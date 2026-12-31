using System.Diagnostics.Metrics;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using MPAudit.Collector;
using Npgsql;
using NpgsqlTypes;

namespace MPAudit.Integrity;

/// <summary>
/// Closes the events that wait into batches, and signs a checkpoint over them. All of a round is one transaction, so a
/// crash or a key that does not answer leaves the events waiting. Any number of replicas may run it: one works at a time.
/// See HLD 10.4.
/// </summary>
internal sealed class AuditSealer(AuditIntegrityOptions options, ILogger<AuditSealer> logger, TimeProvider clock) : IAsyncDisposable
{
    private static readonly Meter Meter = new("MPAudit.Integrity");
    private static readonly Counter<long> Sealed = Meter.CreateCounter<long>("mpaudit.integrity.sealed", description: "Audit events that were sealed.");
    private readonly NpgsqlDataSource _source = NpgsqlDataSource.Create(options.ConnectionString);
    private (long Number, string Hash)? _last;

    /// <summary>The schema version of the database, and whether its events are sealed.</summary>
    public async Task<(int Version, bool Started)> InspectAsync(CancellationToken cancellationToken)
    {
        await using var connection = await _source.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        var version = await AuditDatabase.InstalledVersionAsync(connection, cancellationToken).ConfigureAwait(false);
        if (version < AuditDatabase.CurrentVersion) return (version, false);
        await using var command = new NpgsqlCommand("SELECT mpaudit.is_sealing()", connection);
        return (version, (bool)(await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false))!);
    }

    /// <summary>How long ago a verification finished. Null when there was none.</summary>
    public async Task<TimeSpan?> SinceVerificationAsync(CancellationToken cancellationToken)
    {
        await using var command = _source.CreateCommand("SELECT now() - max(finished_at) FROM mpaudit.verifications");
        return await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) as TimeSpan?;
    }

    /// <summary>Tells somebody that a verification found problems.</summary>
    public async Task RaiseAsync(string subject, string text, CancellationToken cancellationToken)
    {
        await using var connection = await _source.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await AuditCopier.RaiseAsync(connection, AuditAlertKinds.NotIntact, subject, text, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Notes that a verification finished.</summary>
    public async Task NoteAsync(AuditVerification result, CancellationToken cancellationToken)
    {
        await using var command = _source.CreateCommand("INSERT INTO mpaudit.verifications (checkpoint, events, problems) VALUES ($1, $2, $3)");
        command.Parameters.AddRange(new NpgsqlParameter[] { new() { Value = result.Checkpoints }, new() { Value = result.Events }, new() { Value = result.ProblemCount } });
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>One round. Returns how many events it sealed; as many as fit into a round means that more may wait.</summary>
    public async Task<int> SealAsync(CancellationToken cancellationToken)
    {
        await using var connection = await _source.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        await using (var alone = new NpgsqlCommand("SELECT pg_try_advisory_xact_lock(hashtextextended('mpaudit.seal', 0))", connection, transaction))
        {
            if (!(bool)(await alone.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false))!) return 0;
        }

        var waiting = await WaitingAsync(connection, transaction, cancellationToken).ConfigureAwait(false);
        var removals = await RemovalsAsync(connection, transaction, cancellationToken).ConfigureAwait(false);
        var (lastNumber, lastHash) = await LastAsync(connection, transaction, cancellationToken).ConfigureAwait(false);
        if (_last is { } known && (lastNumber < known.Number || (lastNumber == known.Number && lastHash != known.Hash)))
        {
            var problem = $"The checkpoints of the audit log ended with number {known.Number} and now end with {lastNumber}. Unless a backup was restored, somebody took them away.";
            logger.LogError("{Problem}", problem);
            // Not in this transaction, which may still fail.
            await using var alert = await _source.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
            await AuditCopier.RaiseAsync(alert, AuditAlertKinds.NotIntact, options.Product, problem, cancellationToken).ConfigureAwait(false);
        }

        _last = lastHash is null ? null : (lastNumber, lastHash);
        if (waiting.Count == 0 && removals.Count == 0) return 0;

        List<SignedBatch> batches = [];
        foreach (var chain in waiting.GroupBy(entry => entry.Chain, entry => entry.Event))
        {
            batches.Add(await CloseAsync(connection, transaction, chain.Key, [.. chain], cancellationToken).ConfigureAwait(false));
        }

        var content = new CheckpointContent(options.Product, lastNumber + 1, lastHash, clock.GetUtcNow(), batches, removals);
        var hash = Seals.HashOf(content);
        var signature = await options.Signer!.SignAsync(Encoding.UTF8.GetBytes(hash), cancellationToken).ConfigureAwait(false);
        await using (var insert = new NpgsqlCommand("INSERT INTO mpaudit.checkpoints (number, previous, hash, content, key_id, signature) VALUES ($1, $2, $3, $4, $5, $6)", connection, transaction)
        {
            Parameters = { new() { Value = content.Number }, Text(lastHash), Text(hash), new() { Value = JsonSerializer.Serialize(content), NpgsqlDbType = NpgsqlDbType.Jsonb }, Text(options.Signer.KeyId), new() { Value = signature } },
        })
        {
            await insert.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        foreach (var removal in removals)
        {
            await using var mark = new NpgsqlCommand("UPDATE mpaudit.removals SET checkpoint = $1 WHERE retention_class = $2 AND month = $3 AND round = $4", connection, transaction)
            {
                Parameters = { new() { Value = content.Number }, Text(removal.RetentionClass), new() { Value = removal.Month }, new() { Value = removal.Round } },
            };
            await mark.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        _last = (content.Number, hash);
        Sealed.Add(waiting.Count);
        // The log of the host is a second place for it: a verification can ask for this checkpoint by name.
        logger.LogInformation("Audit checkpoint {Checkpoint} seals {Events} events in {Batches} batches.", $"{content.Number}:{hash}", waiting.Count, batches.Count);
        return waiting.Count;
    }

    private async Task<SignedBatch> CloseAsync(NpgsqlConnection connection, NpgsqlTransaction transaction, Chain chain, SealedEvent[] events, CancellationToken cancellationToken)
    {
        long number = 0;
        string? previous = null;
        await using (var last = new NpgsqlCommand("SELECT number, hash FROM mpaudit.batches WHERE retention_class = $1 AND month = $2 AND scope = $3 ORDER BY number DESC LIMIT 1", connection, transaction)
        {
            Parameters = { Text(chain.RetentionClass), new() { Value = chain.Month }, Text(chain.Scope) },
        })
        {
            await using var reader = await last.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            if (await reader.ReadAsync(cancellationToken).ConfigureAwait(false)) (number, previous) = (reader.GetInt64(0), reader.GetString(1));
        }

        var hash = Seals.HashOf(chain, ++number, previous, events);
        string[] sources = [.. events.Select(e => e.Source)], hashes = [.. events.Select(e => e.Hash)];
        Guid[] ids = [.. events.Select(e => e.Id)];
        await using var command = new NpgsqlCommand("""
            WITH closed AS (
                DELETE FROM mpaudit.unsealed u USING unnest($6, $7) AS e (source, event_id)
                WHERE u.retention_class = $1 AND u.month = $2 AND u.scope = $3 AND u.event_id = e.event_id AND u.source = e.source)
            INSERT INTO mpaudit.batches (retention_class, month, scope, number, previous, hash, sources, event_ids, payload_hashes) VALUES ($1, $2, $3, $4, $5, $9, $6, $7, $8)
            """, connection, transaction)
        {
            Parameters =
            {
                Text(chain.RetentionClass), new() { Value = chain.Month }, Text(chain.Scope), new() { Value = number }, Text(previous),
                new() { Value = sources }, new() { Value = ids }, new() { Value = hashes }, Text(hash),
            },
        };
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        return new(chain.Scope, chain.RetentionClass, chain.Month, number, events.Length, hash);
    }

    private async Task<List<(Chain Chain, SealedEvent Event)>> WaitingAsync(NpgsqlConnection connection, NpgsqlTransaction transaction, CancellationToken cancellationToken)
    {
        List<(Chain, SealedEvent)> waiting = [];
        await using var command = new NpgsqlCommand("SELECT scope, retention_class, month, source, event_id, payload_hash FROM mpaudit.unsealed ORDER BY retention_class, month, scope, event_id, source LIMIT $1", connection, transaction) { Parameters = { new() { Value = options.BatchSize } } };
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            waiting.Add((new(reader.GetString(0), reader.GetString(1), reader.GetFieldValue<DateOnly>(2)), new(reader.GetString(3), reader.GetGuid(4), reader.GetString(5))));
        }

        return waiting;
    }

    private static async Task<List<SignedRemoval>> RemovalsAsync(NpgsqlConnection connection, NpgsqlTransaction transaction, CancellationToken cancellationToken)
    {
        await using var command = new NpgsqlCommand($"{Removals} AND checkpoint IS NULL ORDER BY retention_class, month, round", connection, transaction);
        return await ReadRemovalsAsync(command, cancellationToken).ConfigureAwait(false);
    }

    internal const string Removals = "SELECT retention_class, month, round, period, events, held, removed_at FROM mpaudit.removals WHERE state = 'removed'";

    internal static async Task<List<SignedRemoval>> ReadRemovalsAsync(NpgsqlCommand command, CancellationToken cancellationToken)
    {
        List<SignedRemoval> removals = [];
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            removals.Add(new(reader.GetString(0), reader.GetFieldValue<DateOnly>(1), reader.GetInt32(2), reader.GetString(3), reader.GetInt64(4), reader.GetInt64(5), reader.GetFieldValue<DateTimeOffset>(6)));
        }

        return removals;
    }

    private static async Task<(long Number, string? Hash)> LastAsync(NpgsqlConnection connection, NpgsqlTransaction transaction, CancellationToken cancellationToken)
    {
        await using var command = new NpgsqlCommand("SELECT number, hash FROM mpaudit.checkpoints ORDER BY number DESC LIMIT 1", connection, transaction);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        return await reader.ReadAsync(cancellationToken).ConfigureAwait(false) ? (reader.GetInt64(0), reader.GetString(1)) : (0, null);
    }

    private static NpgsqlParameter Text(string? value) => new() { Value = (object?)value ?? DBNull.Value, NpgsqlDbType = NpgsqlDbType.Text };

    public ValueTask DisposeAsync() => _source.DisposeAsync();
}
