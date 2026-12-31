using System.Globalization;
using System.Text;
using System.Text.Json;
using MPAudit.Collector;
using MPAudit.Contracts;
using Npgsql;

namespace MPAudit.Integrity;

/// <summary>What a verification found.</summary>
/// <param name="Product">The product of the log. Null when nothing is sealed yet.</param>
/// <param name="LastCheckpoint">The last checkpoint, as <c>number:hash</c>. Write it down somewhere else, and give it to a later verification.</param>
/// <param name="Checkpoints">How many checkpoints there are.</param>
/// <param name="Events">How many sealed events are in the log.</param>
/// <param name="Removed">How many sealed events were removed because their period had passed.</param>
/// <param name="Waiting">How many events are not sealed yet.</param>
/// <param name="WaitingSince">Since when the oldest of them waits.</param>
/// <param name="ProblemCount">How many problems there are.</param>
/// <param name="Problems">The first hundred of them.</param>
public sealed record AuditVerification(string? Product, string? LastCheckpoint, long Checkpoints, long Events, long Removed, long Waiting, DateTimeOffset? WaitingSince, long ProblemCount, IReadOnlyList<string> Problems);

/// <summary>
/// Checks the whole audit log against its seals: every signature and chain, and every stored event. It finds an event that
/// was changed, added or taken away. It cannot find that the newest checkpoints were taken away together with
/// everything they seal, unless it is told one of them. See HLD 12.3.
/// </summary>
public static class AuditVerifier
{
    private const int Shown = 100;

    /// <summary>Reads the whole log, or its archive, once, on one snapshot. It changes nothing.</summary>
    /// <param name="readerConnectionString">The audit database, with the user of the search, or the archive, with its reader.</param>
    /// <param name="keys">Every key that has signed a checkpoint. From a place that the administrators of the database cannot change.</param>
    /// <param name="expected">A checkpoint that was written down, or the last one of the ledger, as <c>number:hash</c>. It must still be there.</param>
    /// <param name="cancellationToken">Ends the verification.</param>
    public static async Task<AuditVerification> VerifyAsync(string readerConnectionString, IEnumerable<AuditPublicKey> keys, string? expected = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(keys);
        var known = keys.DistinctBy(key => key.Id).ToDictionary(key => key.Id);
        if (known.Count == 0) throw new ArgumentException("A verification needs at least one public key.", nameof(keys));
        var (number, _) = expected is null ? default : Expected(expected);

        await using var connection = new NpgsqlConnection(readerConnectionString);
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
        var version = await AuditDatabase.InstalledVersionAsync(connection, cancellationToken).ConfigureAwait(false);
        if (version < AuditDatabase.CurrentVersion) throw new InvalidOperationException($"The audit database has schema version {version} and this package needs {AuditDatabase.CurrentVersion}.");
        await using var transaction = await connection.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead, cancellationToken).ConfigureAwait(false);
        await using (var open = new NpgsqlCommand("SET TRANSACTION READ ONLY; SELECT set_config('mpaudit.verify', 'on', true), mpaudit.is_sealing() OR mpaudit.is_archive()", connection, transaction))
        {
            await using var reader = await open.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            await reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            if (!reader.GetBoolean(1)) throw new InvalidOperationException("The events of this audit log are not sealed: the sealing was never started, or somebody stopped it.");
        }

        var run = new Run(connection, transaction, known, expected, number);
        return await run.VerifyAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Compares the end of a log or an archive with a ledger. An archive may be behind it, and the log may not.</summary>
    internal static async Task<AuditVerification> CompareAsync(AuditVerification result, string readerConnectionString, IAuditLedger ledger, AuditLedgerEntry last, CancellationToken cancellationToken)
    {
        await using var connection = new NpgsqlConnection(readerConnectionString);
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var kind = new NpgsqlCommand("SELECT mpaudit.is_archive()", connection);
        var isArchive = (bool)(await kind.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false))!;
        var (number, hash) = result.LastCheckpoint is null ? (0, null) : Expected(result.LastCheckpoint);
        string? problem = null;
        if (!isArchive && number < last.Number) problem = $"The checkpoints end with number {number}, and the ledger has number {last.Number}.";
        else if (number > 0 && await ledger.FindAsync(Math.Min(number, last.Number), cancellationToken).ConfigureAwait(false) is var entry && entry?.Hash != (number <= last.Number ? hash : await HashAsync().ConfigureAwait(false)))
        {
            problem = $"Checkpoint {Math.Min(number, last.Number)} is not the one in the ledger.";
        }

        return problem is null ? result : result with { ProblemCount = result.ProblemCount + 1, Problems = [problem, .. result.Problems] };

        async Task<string?> HashAsync()
        {
            await using var command = new NpgsqlCommand("SELECT hash FROM mpaudit.checkpoints WHERE number = $1", connection) { Parameters = { new() { Value = last.Number } } };
            return await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) as string;
        }
    }

    internal static (long Number, string Hash) Expected(string text) =>
        text.Split(':', 2) is [var number, { Length: > 0 } hash] && long.TryParse(number, NumberStyles.None, CultureInfo.InvariantCulture, out var value)
            ? (value, hash) : throw new ArgumentException($"'{text}' is not a checkpoint: it is a number, a colon and a hash.");

    /// <summary>The content of a checkpoint, when it has this hash.</summary>
    internal static CheckpointContent? Content(string json, string hash)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            return PayloadHash.ComputeOf(document.RootElement) == hash ? document.RootElement.Deserialize<CheckpointContent>() : null;
        }
        catch (Exception exception) when (exception is JsonException or NotSupportedException or InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>Whether a stored event is the one with this hash.</summary>
    internal static bool Same(string json, string source, Guid id, DateTimeOffset time, string hash)
    {
        try
        {
            var auditEvent = JsonSerializer.Deserialize<AuditEvent>(json)!;
            return auditEvent.Hash == hash && PayloadHash.IsValid(auditEvent) && auditEvent.Source == source && Guid.TryParse(auditEvent.Id, out var own) && own == id
                // PostgreSQL keeps microseconds.
                && auditEvent.Time.UtcTicks / 10 == time.UtcTicks / 10;
        }
        catch (Exception exception) when (exception is JsonException or NotSupportedException)
        {
            return false;
        }
    }

    private sealed class Run(NpgsqlConnection connection, NpgsqlTransaction transaction, Dictionary<string, AuditPublicKey> keys, string? expected, long expectedNumber)
    {
        private readonly Dictionary<(string Class, DateOnly Month), Dictionary<(string Scope, long Number), SignedBatch>> _signed = [];
        private readonly Dictionary<(string Class, DateOnly Month, int Round), (SignedRemoval Removal, long Checkpoint)> _signedRemovals = [];
        private readonly List<string> _problems = [];
        private long _problemCount, _events, _removed, _waiting;
        private DateTimeOffset? _waitingSince;

        private void Problem(string text)
        {
            if (_problemCount++ < Shown) _problems.Add(text);
        }

        public async Task<AuditVerification> VerifyAsync(CancellationToken cancellationToken)
        {
            var (product, last, count) = await CheckpointsAsync(cancellationToken).ConfigureAwait(false);
            var removals = await RemovalsAsync(cancellationToken).ConfigureAwait(false);

            HashSet<(string Class, DateOnly Month)> months = [.. _signed.Keys];
            await foreach (var reader in RowsAsync("""
                SELECT retention_class, month FROM mpaudit.months UNION SELECT retention_class, month FROM mpaudit.batches UNION SELECT retention_class, month FROM mpaudit.unsealed
                """, cancellationToken).ConfigureAwait(false))
            {
                months.Add((reader.GetString(0), reader.GetFieldValue<DateOnly>(1)));
            }

            foreach (var month in months.OrderBy(month => month.Month).ThenBy(month => month.Class, StringComparer.Ordinal))
            {
                await MonthAsync(month.Class, month.Month, removals.GetValueOrDefault(month) ?? [], cancellationToken).ConfigureAwait(false);
            }

            return new(product, last, count, _events, _removed, _waiting, _waitingSince, _problemCount, _problems);
        }

        private async Task<(string? Product, string? Last, long Count)> CheckpointsAsync(CancellationToken cancellationToken)
        {
            string? product = null, previous = null;
            long last = 0, count = 0;
            await foreach (var reader in RowsAsync("SELECT number, previous, hash, content::text, key_id, signature FROM mpaudit.checkpoints ORDER BY number", cancellationToken).ConfigureAwait(false))
            {
                var (number, hash, key) = (reader.GetInt64(0), reader.GetString(2), reader.GetString(4));
                var before = await reader.IsDBNullAsync(1, cancellationToken).ConfigureAwait(false) ? null : reader.GetString(1);
                count++;
                if (number != last + 1) Problem(number == last + 2 ? $"Checkpoint {last + 1} is missing." : $"Checkpoints {last + 1} to {number - 1} are missing.");
                else if (before != previous) Problem($"Checkpoint {number} does not follow the one before it.");
                (last, previous) = (number, hash);
                if (number == expectedNumber && expected is not null && $"{number}:{hash}" != expected) Problem($"Checkpoint {number} is not the one that was written down.");

                // Nothing in it counts until its signature does.
                if (!keys.TryGetValue(key, out var publicKey)) Problem($"Checkpoint {number} is signed with the key {key}, which is not one of the given keys.");
                else if (!publicKey.Verifies(Encoding.UTF8.GetBytes(hash), (byte[])reader[5])) Problem($"The signature of checkpoint {number} is wrong.");
                else if (Content(reader.GetString(3), hash) is not { } content || (content.Number, content.Previous) != (number, before)) Problem($"Checkpoint {number} was changed.");
                else
                {
                    product ??= content.Product;
                    if (content.Product != product) Problem($"Checkpoint {number} belongs to the product {content.Product}, and the ones before it to {product}.");
                    foreach (var batch in content.Batches)
                    {
                        if (!_signed.TryGetValue((batch.RetentionClass, batch.Month), out var month)) _signed[(batch.RetentionClass, batch.Month)] = month = [];
                        if (!month.TryAdd((batch.Scope, batch.Number), batch)) Problem($"Batch {batch.Number} of {batch.Chain} was signed twice.");
                    }

                    foreach (var removal in content.Removals) _signedRemovals[(removal.RetentionClass, removal.Month, removal.Round)] = (removal, number);
                }
            }

            if (expectedNumber > last) Problem($"The checkpoints end with number {last}, and number {expectedNumber} was written down.");
            return (product, previous is null ? null : $"{last}:{previous}", count);
        }

        /// <summary>The removals that the seals have to explain, by month. The records and the checkpoints must say the same.</summary>
        private async Task<Dictionary<(string Class, DateOnly Month), List<SignedRemoval>>> RemovalsAsync(CancellationToken cancellationToken)
        {
            Dictionary<(string, DateOnly), List<SignedRemoval>> removals = [];
            HashSet<(string, DateOnly, int)> recorded = [];
            await foreach (var reader in RowsAsync("""
                SELECT retention_class, month, round, period, events, held, removed_at, checkpoint, (month + interval '1 month' + period::interval) AT TIME ZONE 'UTC' <= removed_at
                FROM mpaudit.removals WHERE state = 'removed' ORDER BY retention_class, month, round
                """, cancellationToken).ConfigureAwait(false))
            {
                var removal = new SignedRemoval(reader.GetString(0), reader.GetFieldValue<DateOnly>(1), reader.GetInt32(2), reader.GetString(3), reader.GetInt64(4), reader.GetInt64(5), reader.GetFieldValue<DateTimeOffset>(6));
                var name = $"The record of the removal of {removal.RetentionClass} in {removal.Month:yyyy-MM} (round {removal.Round})";
                var key = (removal.RetentionClass, removal.Month, removal.Round);
                recorded.Add(key);
                long? checkpoint = await reader.IsDBNullAsync(7, cancellationToken).ConfigureAwait(false) ? null : reader.GetInt64(7);
                if (!reader.GetBoolean(8)) Problem($"{name} is from before the end of the period.");
                if (_signedRemovals.TryGetValue(key, out var signed) ? signed != (removal, checkpoint) : checkpoint is > 0) Problem($"{name} is not the one that was signed.");
                // From before the sealing: no batch ever had these events.
                if (checkpoint == 0) continue;
                if (!removals.TryGetValue((removal.RetentionClass, removal.Month), out var month)) removals[(removal.RetentionClass, removal.Month)] = month = [];
                month.Add(removal);
            }

            foreach (var ((name, month, round), _) in _signedRemovals.Where(entry => !recorded.Contains(entry.Key))) Problem($"The record of the removal of {name} in {month:yyyy-MM} (round {round}) is missing.");
            return removals;
        }

        private async Task MonthAsync(string name, DateOnly month, List<SignedRemoval> removals, CancellationToken cancellationToken)
        {
            var signed = _signed.GetValueOrDefault((name, month)) ?? [];
            var explained = removals.Sum(removal => removal.Events - removal.Held);
            var gone = removals.Count > 0 && removals[^1].Held == 0;
            await BatchesAsync(name, month, gone ? [] : signed, cancellationToken).ConfigureAwait(false);

            // Nothing is left to compare with, so the signed numbers have to agree.
            long missing = gone ? signed.Values.Sum(batch => (long)batch.Events) : 0;
            List<string> lost = [];
            var first = new DateTimeOffset(month.ToDateTime(TimeOnly.MinValue), TimeSpan.Zero);
            await foreach (var reader in RowsAsync("""
                SELECT source, event_id, e.event_time, e.event::text, s.payload_hash, s.scope, u.payload_hash, u.stored_at, e.scope,
                    e.producer IS NOT DISTINCT FROM e.event #>> '{data,producer}' AND e.category IS NOT DISTINCT FROM e.event #>> '{data,category}'
                    AND e.retention_class IS NOT DISTINCT FROM e.event #>> '{data,retentionClass}' AND e.module IS NOT DISTINCT FROM e.event #>> '{data,module}'
                    AND e.action IS NOT DISTINCT FROM e.event #>> '{data,action}' AND e.outcome IS NOT DISTINCT FROM e.event #>> '{data,outcome}'
                    AND e.actor_kind IS NOT DISTINCT FROM e.event #>> '{data,actor,kind}' AND e.actor_subject IS NOT DISTINCT FROM e.event #>> '{data,actor,subjectId}'
                    AND e.actor_client IS NOT DISTINCT FROM e.event #>> '{data,actor,clientId}' AND e.entity_type IS NOT DISTINCT FROM e.event #>> '{data,entity,type}'
                    AND e.entity_id IS NOT DISTINCT FROM e.event #>> '{data,entity,id}' AND e.entity_version::text IS NOT DISTINCT FROM e.event #>> '{data,entity,version}'
                    AND e.position::text IS NOT DISTINCT FROM e.event #>> '{data,position}' AND e.trace_id IS NOT DISTINCT FROM e.event #>> '{data,traceId}'
                    AND e.scope = CASE e.event #>> '{data,scope,kind}' WHEN 'platform' THEN 'platform' ELSE 'tenant:' || (e.event #>> '{data,scope,tenantId}') END
                FROM (SELECT * FROM mpaudit.events WHERE retention_class = $1 AND event_time >= $3 AND event_time < $4) e
                    FULL JOIN (SELECT b.scope, x.* FROM mpaudit.batches b, unnest(b.sources, b.event_ids, b.payload_hashes) x (source, event_id, payload_hash) WHERE b.retention_class = $1 AND b.month = $2) s USING (source, event_id)
                    FULL JOIN (SELECT * FROM mpaudit.unsealed WHERE retention_class = $1 AND month = $2) u USING (source, event_id)
                """, cancellationToken, name, month, first, first.AddMonths(1)).ConfigureAwait(false))
            {
                var (source, id) = (reader.GetString(0), reader.GetGuid(1));
                var at = $"{source} {id} ({name}, {month:yyyy-MM})";
                string? Optional(int column) => reader.IsDBNull(column) ? null : reader.GetString(column);
                var (json, sealedHash, queuedHash) = (Optional(3), Optional(4), Optional(6));
                if (queuedHash is not null && sealedHash is null)
                {
                    _waiting++;
                    var since = reader.GetFieldValue<DateTimeOffset>(7);
                    if (_waitingSince is null || since < _waitingSince) _waitingSince = since;
                }

                if (json is null)
                {
                    if (sealedHash is null) Problem($"Event {at} was stored, and is gone before it was sealed.");
                    else if (missing++ < Shown) lost.Add(at);
                    continue;
                }

                if (sealedHash is not null) _events++;
                if (sealedHash is null && queuedHash is null) Problem($"Event {at} is in no batch and does not wait for one: it did not come from the collector.");
                else if (!(!reader.IsDBNull(9) && reader.GetBoolean(9)) || (sealedHash is not null && Optional(8) != Optional(5)) || !Same(json, source, id, reader.GetFieldValue<DateTimeOffset>(2), sealedHash ?? queuedHash!)) Problem($"Event {at} was changed.");
            }

            _removed += Math.Min(missing, explained);
            if (missing == explained) return;
            if (explained == 0)
            {
                foreach (var at in lost) Problem($"Event {at} is missing.");
                _problemCount += missing - lost.Count;
            }
            else
            {
                Problem($"{missing} sealed events of {name} in {month:yyyy-MM} are gone, and the records of the removals say {explained}.");
            }
        }

        private async Task BatchesAsync(string name, DateOnly month, Dictionary<(string Scope, long Number), SignedBatch> signed, CancellationToken cancellationToken)
        {
            HashSet<(string, long)> found = [];
            var (scope, last, previous) = ("", 0L, (string?)null);
            await foreach (var reader in RowsAsync("SELECT scope, number, previous, hash, sources, event_ids, payload_hashes FROM mpaudit.batches WHERE retention_class = $1 AND month = $2 ORDER BY scope, number", cancellationToken, name, month).ConfigureAwait(false))
            {
                var chain = new Chain(reader.GetString(0), name, month);
                if (chain.Scope != scope) (scope, last, previous) = (chain.Scope, 0, null);
                var (number, before, hash) = (reader.GetInt64(1), await reader.IsDBNullAsync(2, cancellationToken).ConfigureAwait(false) ? null : reader.GetString(2), reader.GetString(3));
                var (sources, ids, hashes) = ((string[])reader[4], (Guid[])reader[5], (string[])reader[6]);
                found.Add((scope, number));
                // A batch that is gone is reported below, by its checkpoint.
                if (number == last + 1 && before != previous) Problem($"Batch {number} of {chain} does not follow the one before it.");
                if (Seals.HashOf(chain, number, before, ids.Select((id, i) => new SealedEvent(sources[i], id, hashes[i]))) != hash) Problem($"Batch {number} of {chain} was changed.");
                else if (!signed.TryGetValue((scope, number), out var batch)) Problem($"Batch {number} of {chain} is in no checkpoint.");
                else if (batch.Hash != hash || batch.Events != ids.Length) Problem($"Batch {number} of {chain} is not the one that was signed.");
                (last, previous) = (number, hash);
            }

            foreach (var batch in signed.Values.Where(batch => !found.Contains((batch.Scope, batch.Number)))) Problem($"Batch {batch.Number} of {batch.Chain} is missing, with {batch.Events} events.");
        }

        private async IAsyncEnumerable<NpgsqlDataReader> RowsAsync(string sql, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken, params object[] values)
        {
            await using var command = new NpgsqlCommand(sql, connection, transaction) { CommandTimeout = 0 };
            foreach (var value in values) command.Parameters.Add(new() { Value = value });
            await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false)) yield return reader;
        }
    }
}
