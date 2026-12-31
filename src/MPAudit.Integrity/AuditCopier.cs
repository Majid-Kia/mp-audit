using System.Globalization;
using System.Text;
using Microsoft.Extensions.Logging;
using MPAudit.Collector;
using MPAudit.Contracts;
using Npgsql;
using NpgsqlTypes;

namespace MPAudit.Integrity;

/// <summary>
/// Brings each signed checkpoint to the ledger, and then its events to the archive. The archive gets a checkpoint with
/// everything it seals in one transaction, in their order, so it is always whole up to its last checkpoint and says itself
/// how far it is. Nothing is copied that is not what was signed. Any number of replicas may run it: one works at a time.
/// </summary>
internal sealed class AuditCopier(AuditIntegrityOptions options, ILogger<AuditCopier> logger) : IAsyncDisposable
{
    private const int ChunkBytes = 4_000_000;
    private const string Checkpoint = "SELECT number, previous, hash, content::text, key_id, signature FROM mpaudit.checkpoints";
    private readonly NpgsqlDataSource _log = NpgsqlDataSource.Create(options.ConnectionString), _events = NpgsqlDataSource.Create(options.ReaderConnectionString);
    private readonly NpgsqlDataSource? _archive = options.Archive is null ? null : NpgsqlDataSource.Create(options.Archive.ConnectionString);

    /// <summary>What was found is not what was signed. Somebody has to look, and nothing more is copied until then.</summary>
    private sealed class NotIntactException(string message) : Exception(message);

    public async Task CopyAsync(CancellationToken cancellationToken)
    {
        await using var log = await _log.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        if (!await ScalarAsync<bool>(log, "SELECT pg_try_advisory_lock(hashtextextended('mpaudit.copy', 0))", cancellationToken).ConfigureAwait(false)) return;
        try
        {
            long? limit = options.Ledger is null ? null : await ToLedgerAsync(log, options.Ledger, cancellationToken).ConfigureAwait(false);
            if (_archive is not null) await ToArchiveAsync(log, _archive, limit, cancellationToken).ConfigureAwait(false);
        }
        catch (NotIntactException exception)
        {
            logger.LogError("{Problem} Nothing more is copied until somebody has looked.", exception.Message);
            await RaiseAsync(log, AuditAlertKinds.NotIntact, options.Product, exception.Message, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            // In the pool the connection stays open, and would keep the lock while nobody copies.
            await using var done = new NpgsqlCommand("SELECT pg_advisory_unlock(hashtextextended('mpaudit.copy', 0))", log);
            await done.ExecuteNonQueryAsync(CancellationToken.None).ConfigureAwait(false);
        }
    }

    /// <summary>Raises an alert when something waits for too long, whatever the reason.</summary>
    public async Task WatchAsync(CancellationToken cancellationToken)
    {
        await using var log = await _log.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        if (await SinceAsync(log, "SELECT min(stored_at) FROM mpaudit.unsealed", null, cancellationToken).ConfigureAwait(false) is { } unsealed && unsealed > options.LongestWait)
        {
            await RaiseAsync(log, AuditAlertKinds.SealingLate, options.Product, $"Events of the audit log have waited longer than {options.LongestWait} for their seal.", cancellationToken).ConfigureAwait(false);
        }

        if (options.Ledger is null && _archive is null) return;
        const string After = "SELECT min((content ->> 'sealedAt')::timestamptz) FROM mpaudit.checkpoints WHERE number > $1";
        // What the archive has is in the ledger too.
        var through = _archive is not null ? await ScalarAsync<long>(log, "SELECT coalesce(max(through), 0) FROM mpaudit.archiving", cancellationToken).ConfigureAwait(false) : 0;
        string? late = null;
        try
        {
            if (_archive is null) through = (await options.Ledger!.LastAsync(cancellationToken).ConfigureAwait(false))?.Number ?? 0;
        }
        catch (Exception exception) when (!cancellationToken.IsCancellationRequested)
        {
            late = $"The ledger of the audit log does not answer: {exception.Message}";
        }

        if (late is null && await SinceAsync(log, After, through, cancellationToken).ConfigureAwait(false) is { } waiting && waiting > options.ArchiveDelay)
        {
            late = $"Checkpoints of the audit log have waited longer than {options.ArchiveDelay} for {(_archive is null ? "the ledger" : "the ledger and the archive")}. The last one there is {through}.";
        }

        if (late is not null) await RaiseAsync(log, AuditAlertKinds.ArchiveLate, options.Product, late, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The last checkpoint that the archive must have, and whether everything it ever got should be there: not while it still catches up with a log that is older than it.</summary>
    public async Task<(long Through, bool Complete)> ArchivedAsync(CancellationToken cancellationToken)
    {
        await using var command = _log.CreateCommand("SELECT through, through >= complete_from FROM mpaudit.archiving");
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        return await reader.ReadAsync(cancellationToken).ConfigureAwait(false) ? (reader.GetInt64(0), reader.GetBoolean(1)) : (0, false);
    }

    /// <summary>A checkpoint of the log.</summary>
    internal async Task<AuditLedgerEntry?> FindAsync(long number)
    {
        await using var log = await _log.OpenConnectionAsync().ConfigureAwait(false);
        return await FindAsync(log, number, default).ConfigureAwait(false);
    }

    /// <returns>The number of its last entry.</returns>
    private async Task<long> ToLedgerAsync(NpgsqlConnection log, IAuditLedger ledger, CancellationToken cancellationToken)
    {
        var last = await ledger.LastAsync(cancellationToken).ConfigureAwait(false);
        if (last is not null && await FindAsync(log, last.Number, cancellationToken).ConfigureAwait(false) is var same && same?.Hash != last.Hash)
        {
            throw new NotIntactException($"The ledger has checkpoint {last.Number}, and the audit log has {(same is null ? "none with this number" : "another one with this number")}.");
        }

        var number = last?.Number ?? 0;
        while (await FindAsync(log, number + 1, cancellationToken).ConfigureAwait(false) is { } next)
        {
            _ = Signed(next);
            await ledger.AppendAsync(next, cancellationToken).ConfigureAwait(false);
            number++;
        }

        return number;
    }

    private async Task ToArchiveAsync(NpgsqlConnection log, NpgsqlDataSource source, long? limit, CancellationToken cancellationToken)
    {
        await using var archive = await source.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        var version = await AuditDatabase.InstalledVersionAsync(archive, cancellationToken).ConfigureAwait(false);
        // Before the first event is held back for it.
        if (version != AuditDatabase.CurrentVersion || !await ScalarAsync<bool>(archive, "SELECT mpaudit.is_archive()", cancellationToken).ConfigureAwait(false))
        {
            throw new InvalidOperationException($"The archive has schema version {version} and this package needs {AuditDatabase.CurrentVersion}. Its administrators run AuditDatabase.MigrateArchiveAsync.");
        }

        await RunAsync(log, "SELECT mpaudit.start_archiving()", cancellationToken).ConfigureAwait(false);
        var last = await FindLastAsync(archive, cancellationToken).ConfigureAwait(false);
        var number = last?.Number ?? 0;
        if (last is not null && (await FindAsync(log, number, cancellationToken).ConfigureAwait(false))?.Hash != last.Hash) throw new NotIntactException($"The archive has a checkpoint {number} that the audit log does not have.");
        var through = await ScalarAsync<long>(log, "SELECT through FROM mpaudit.archiving", cancellationToken).ConfigureAwait(false);
        if (number < through)
        {
            // Copied again as far as the log still can. What it has removed meanwhile is lost, and the removals explain it.
            await RunAsync(log, "UPDATE mpaudit.archiving SET through = $1, complete_from = greatest(complete_from, (SELECT coalesce(max(checkpoint), 0) FROM mpaudit.removals WHERE state = 'removed'))", cancellationToken, number).ConfigureAwait(false);
            var problem = $"The archive had every checkpoint up to {through} and now ends with {number}. Unless a backup was restored, somebody took them away. They are copied again, but for the events that the log has removed.";
            logger.LogError("{Problem}", problem);
            await RaiseAsync(log, AuditAlertKinds.NotIntact, options.Product + " archive", problem, cancellationToken).ConfigureAwait(false);
        }
        else if (number > through)
        {
            // The one before stopped between the two databases.
            await RunAsync(log, "UPDATE mpaudit.archiving SET through = $1", cancellationToken, number).ConfigureAwait(false);
        }

        while ((limit is null || number < limit) && await FindAsync(log, number + 1, cancellationToken).ConfigureAwait(false) is { } next)
        {
            var content = Signed(next);
            await using var transaction = await archive.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
            long events = 0;
            foreach (var batch in content.Batches) events += await CopyAsync(archive, transaction, batch, cancellationToken).ConfigureAwait(false);
            await using (var insert = new NpgsqlCommand("INSERT INTO mpaudit.checkpoints (number, previous, hash, content, key_id, signature) VALUES ($1, $2, $3, $4, $5, $6)", archive, transaction))
            {
                PostgreSqlAuditLedger.AddTo(insert, next);
                await insert.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }

            foreach (var removal in content.Removals) await RemoveAsync(archive, transaction, removal, next.Number, cancellationToken).ConfigureAwait(false);
            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
            number = next.Number;
            await RunAsync(log, "UPDATE mpaudit.archiving SET through = $1", cancellationToken, number).ConfigureAwait(false);
            logger.LogInformation("Audit checkpoint {Checkpoint} with {Events} events is in the archive.", number, events);
        }
    }

    private async Task<int> CopyAsync(NpgsqlConnection archive, NpgsqlTransaction transaction, SignedBatch signed, CancellationToken cancellationToken)
    {
        await using var connection = await _events.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        // One snapshot, or a removal between two questions would look like a loss.
        await using var snapshot = await connection.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead, cancellationToken).ConfigureAwait(false);
        var removed = await ScalarAsync<bool>(connection, "SELECT set_config('mpaudit.verify', 'on', true) IS NOT NULL AND EXISTS (SELECT FROM mpaudit.removals WHERE retention_class = $1 AND month = $2 AND state = 'removed')", cancellationToken, signed.RetentionClass, signed.Month).ConfigureAwait(false);
        string? previous;
        string[] sources, hashes;
        Guid[] ids;
        await using (var batch = Command(connection, "SELECT previous, sources, event_ids, payload_hashes FROM mpaudit.batches WHERE retention_class = $1 AND month = $2 AND scope = $3 AND number = $4", signed.RetentionClass, signed.Month, signed.Scope, signed.Number))
        {
            await using var reader = await batch.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                return removed ? 0 : throw new NotIntactException($"Batch {signed.Number} of {signed.Chain} is missing, with {signed.Events} events.");
            }

            (previous, sources, ids, hashes) = (reader.IsDBNull(0) ? null : reader.GetString(0), (string[])reader[1], (Guid[])reader[2], (string[])reader[3]);
        }

        if (Seals.HashOf(signed.Chain, signed.Number, previous, ids.Select((id, i) => new SealedEvent(sources[i], id, hashes[i]))) != signed.Hash) throw new NotIntactException($"Batch {signed.Number} of {signed.Chain} was changed.");
        var first = new DateTimeOffset(signed.Month.ToDateTime(TimeOnly.MinValue), TimeSpan.Zero);
        await RunAsync(archive, "SELECT mpaudit.ensure_partition($1, $2)", cancellationToken, signed.RetentionClass, first).ConfigureAwait(false);
        await using (var insert = new NpgsqlCommand("INSERT INTO mpaudit.batches (retention_class, month, scope, number, previous, hash, sources, event_ids, payload_hashes) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)", archive, transaction))
        {
            foreach (var value in new object[] { signed.RetentionClass, signed.Month, signed.Scope, signed.Number }) insert.Parameters.Add(new() { Value = value });
            insert.Parameters.Add(AuditStore.Text(previous));
            foreach (var value in new object[] { signed.Hash, sources, ids, hashes }) insert.Parameters.Add(new() { Value = value });
            await insert.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        var expected = ids.Select((id, i) => (Key: (sources[i], id), Hash: hashes[i])).ToDictionary(e => e.Key, e => e.Hash);
        var (found, chunk, size) = (0, new List<string>(), 0L);
        await using (var events = Command(connection, """
            SELECT e.source, e.event_id, e.event_time, e.event::text, to_jsonb(e)::text FROM mpaudit.events e JOIN unnest($4, $5) b (source, event_id) USING (source, event_id)
            WHERE e.retention_class = $1 AND e.event_time >= $2 AND e.event_time < $3
            """, signed.RetentionClass, first, first.AddMonths(1), sources, ids))
        {
            await using var reader = await events.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                var (source, id) = (reader.GetString(0), reader.GetGuid(1));
                if (!AuditVerifier.Same(reader.GetString(3), source, id, reader.GetFieldValue<DateTimeOffset>(2), expected[(source, id)])) throw new NotIntactException($"Event {source} {id} ({signed.Chain}) was changed.");
                found++;
                chunk.Add(reader.GetString(4));
                if ((size += chunk[^1].Length) >= ChunkBytes) await FlushAsync().ConfigureAwait(false);
            }
        }

        if (chunk.Count > 0) await FlushAsync().ConfigureAwait(false);
        return found == ids.Length || removed ? found : throw new NotIntactException($"{ids.Length - found} events of batch {signed.Number} of {signed.Chain} are missing.");

        async Task FlushAsync()
        {
            // By name, so it does not matter in which order the two databases have their columns.
            await using var insert = new NpgsqlCommand("INSERT INTO mpaudit.events SELECT e.* FROM unnest($1) j, jsonb_populate_record(NULL::mpaudit.events, j) e", archive, transaction)
            {
                Parameters = { new() { Value = chunk.ToArray(), NpgsqlDbType = NpgsqlDbType.Array | NpgsqlDbType.Jsonb } },
            };
            await insert.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            chunk.Clear();
            size = 0;
        }
    }

    /// <summary>What the log removed the archive removes too, and keeps what the log still has: the events under a legal hold.</summary>
    private async Task RemoveAsync(NpgsqlConnection archive, NpgsqlTransaction transaction, SignedRemoval removal, long checkpoint, CancellationToken cancellationToken)
    {
        List<(string Source, Guid Id)> kept = [];
        await using (var connection = await _events.OpenConnectionAsync(cancellationToken).ConfigureAwait(false))
        {
            await using var snapshot = await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
            await RunAsync(connection, "SELECT set_config('mpaudit.verify', 'on', true)", cancellationToken).ConfigureAwait(false);
            var first = new DateTimeOffset(removal.Month.ToDateTime(TimeOnly.MinValue), TimeSpan.Zero);
            await using var command = Command(connection, "SELECT source, event_id FROM mpaudit.events WHERE retention_class = $1 AND event_time >= $2 AND event_time < $3", removal.RetentionClass, first, first.AddMonths(1));
            await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false)) kept.Add((reader.GetString(0), reader.GetGuid(1)));
        }

        // The log waits with the next round until this one is here, so the numbers agree. From before the archive there may be more rounds.
        if (kept.Count != removal.Held && (await ArchivedFromAsync(cancellationToken).ConfigureAwait(false)) < checkpoint)
        {
            throw new NotIntactException(string.Create(CultureInfo.InvariantCulture, $"The removal of {removal.RetentionClass} in {removal.Month:yyyy-MM} left {removal.Held} events, and the audit log has {kept.Count}."));
        }

        await using var remove = new NpgsqlCommand("SELECT mpaudit.archive_removal($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)", archive, transaction);
        foreach (var value in new object[] { removal.RetentionClass, removal.Month, removal.Round, removal.Period, removal.Events, removal.Held, removal.RemovedAt.ToUniversalTime(), checkpoint, kept.Select(e => e.Source).ToArray(), kept.Select(e => e.Id).ToArray() })
        {
            remove.Parameters.Add(new() { Value = value });
        }

        await remove.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task<long> ArchivedFromAsync(CancellationToken cancellationToken)
    {
        await using var command = _log.CreateCommand("SELECT complete_from FROM mpaudit.archiving");
        return (long)(await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false))!;
    }

    /// <summary>The content, once the signature says that it is the one that was signed.</summary>
    private CheckpointContent Signed(AuditLedgerEntry entry)
    {
        var key = options.PublicKeys.FirstOrDefault(key => key.Id == entry.KeyId);
        return key is not null && key.Verifies(Encoding.UTF8.GetBytes(entry.Hash), entry.Signature) && AuditVerifier.Content(entry.Content, entry.Hash) is { } content && (content.Number, content.Previous) == (entry.Number, entry.Previous)
            ? content : throw new NotIntactException($"Checkpoint {entry.Number} of the audit log is not what was signed{(key is null ? $", or its key {entry.KeyId} is not one of PublicKeys" : "")}.");
    }

    internal static async Task RaiseAsync(NpgsqlConnection connection, string kind, string subject, string text, CancellationToken cancellationToken) =>
        await RunAsync(connection, "SELECT mpaudit.raise_alert($1, $2, $3)", cancellationToken, kind, subject, text).ConfigureAwait(false);

    private static async Task<AuditLedgerEntry?> FindAsync(NpgsqlConnection connection, long number, CancellationToken cancellationToken)
    {
        await using var command = Command(connection, Checkpoint + " WHERE number = $1", number);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        return await reader.ReadAsync(cancellationToken).ConfigureAwait(false) ? PostgreSqlAuditLedger.Read(reader) : null;
    }

    private static async Task<AuditLedgerEntry?> FindLastAsync(NpgsqlConnection connection, CancellationToken cancellationToken)
    {
        await using var command = Command(connection, Checkpoint + " ORDER BY number DESC LIMIT 1");
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        return await reader.ReadAsync(cancellationToken).ConfigureAwait(false) ? PostgreSqlAuditLedger.Read(reader) : null;
    }

    private static async Task<TimeSpan?> SinceAsync(NpgsqlConnection connection, string first, long? after, CancellationToken cancellationToken)
    {
        await using var command = Command(connection, $"SELECT now() - ({first})", after is { } number ? [number] : []);
        return await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) as TimeSpan?;
    }

    // Not limited: a large batch takes long, and the token ends it.
    private static NpgsqlCommand Command(NpgsqlConnection connection, string sql, params object[] values)
    {
        var command = new NpgsqlCommand(sql, connection) { CommandTimeout = 0 };
        foreach (var value in values) command.Parameters.Add(new() { Value = value });
        return command;
    }

    private static async Task RunAsync(NpgsqlConnection connection, string sql, CancellationToken cancellationToken, params object[] values)
    {
        await using var command = Command(connection, sql, values);
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task<T> ScalarAsync<T>(NpgsqlConnection connection, string sql, CancellationToken cancellationToken, params object[] values)
    {
        await using var command = Command(connection, sql, values);
        return (T)(await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false))!;
    }

    public async ValueTask DisposeAsync()
    {
        await _log.DisposeAsync().ConfigureAwait(false);
        await _events.DisposeAsync().ConfigureAwait(false);
        if (_archive is not null) await _archive.DisposeAsync().ConfigureAwait(false);
    }
}
