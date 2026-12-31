using System.Text;
using Npgsql;
using NpgsqlTypes;

namespace MPAudit.Collector;

internal enum StoreResult { Stored, Repeated, Conflict }

/// <summary>SQLSTATEs of the functions in the audit database.</summary>
internal static class AuditStates
{
    /// <summary>The month of the event was removed. In class 22, so that an older collector puts the event into the quarantine too.</summary>
    public const string MonthRemoved = "22MP1";
}

/// <summary>
/// Writes to the audit database on connections and transactions of its own. The host's context and unit of work are
/// never touched (HLD 5.4).
/// </summary>
internal sealed class AuditStore(string connectionString) : IAsyncDisposable
{
    private readonly NpgsqlDataSource _source = NpgsqlDataSource.Create(connectionString);

    /// <summary>One transaction: the identity and the event, or neither.</summary>
    public async Task<StoreResult> StoreAsync(AcceptedEvent accepted, byte[] body, CancellationToken cancellationToken)
    {
        await using var connection = await _source.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        var result = await StoreAsync(connection, transaction, accepted, body, cancellationToken).ConfigureAwait(false);
        if (result == StoreResult.Stored) await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        return result;
    }

    /// <summary>Within a transaction of the caller, which commits it.</summary>
    public static async Task<StoreResult> StoreAsync(NpgsqlConnection connection, NpgsqlTransaction transaction, AcceptedEvent accepted, byte[] body, CancellationToken cancellationToken)
    {
        var (auditEvent, data) = (accepted.Event, accepted.Event.Data);
        var time = auditEvent.Time.ToUniversalTime();

        // A second copy that arrives at the same moment waits here for the first one to commit or to fail.
        await using (var identity = new NpgsqlCommand("INSERT INTO mpaudit.identities (source, event_id, payload_hash, retention_class, event_time) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING", connection, transaction)
        {
            Parameters = { Text(auditEvent.Source), new() { Value = accepted.Id }, Text(auditEvent.Hash), Text(data.RetentionClass), new() { Value = time } },
        })
        {
            if (await identity.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false) == 0)
            {
                await using var known = new NpgsqlCommand("SELECT payload_hash FROM mpaudit.identities WHERE source = $1 AND event_id = $2", connection, transaction)
                {
                    Parameters = { Text(auditEvent.Source), new() { Value = accepted.Id } },
                };
                return (string?)await known.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) == auditEvent.Hash ? StoreResult.Repeated : StoreResult.Conflict;
            }
        }

        await using (var partition = new NpgsqlCommand("SELECT mpaudit.ensure_partition($1, $2)", connection, transaction) { Parameters = { Text(data.RetentionClass), new() { Value = time } } })
        {
            await partition.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        await using (var insert = new NpgsqlCommand("""
            INSERT INTO mpaudit.events (source, event_id, event_time, producer, scope, retention_class, category, module, action, outcome,
                actor_kind, actor_subject, actor_client, entity_type, entity_id, entity_version, position, trace_id, event)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
            """, connection, transaction)
        {
            Parameters =
            {
                Text(auditEvent.Source), new() { Value = accepted.Id }, new() { Value = time }, Text(data.Producer), Text(accepted.Scope), Text(data.RetentionClass),
                Text(data.Category), Text(data.Module), Text(data.Action), Text(data.Outcome), Text(data.Actor.Kind), Text(data.Actor.SubjectId), Text(data.Actor.ClientId),
                Text(data.Entity?.Type), Text(data.Entity?.Id), new() { Value = (object?)data.Entity?.Version ?? DBNull.Value, NpgsqlDbType = NpgsqlDbType.Bigint },
                new() { Value = (object?)data.Position ?? DBNull.Value, NpgsqlDbType = NpgsqlDbType.Integer }, Text(data.TraceId),
                new() { Value = Encoding.UTF8.GetString(body), NpgsqlDbType = NpgsqlDbType.Jsonb },
            },
        })
        {
            await insert.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        return StoreResult.Stored;
    }

    /// <summary>Keeps a digest until the check has found everything it names. The same digest again adds nothing.</summary>
    public async Task StoreAsync(AcceptedDigest digest, CancellationToken cancellationToken)
    {
        await using var command = _source.CreateCommand("INSERT INTO mpaudit.digests (source, id, number, sent_at, event_ids, payload_hashes, settings) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (source, id) DO UPDATE SET confirmed = false");
        command.Parameters.AddRange(new NpgsqlParameter[]
        {
            Text(digest.Source), new() { Value = digest.Id }, new() { Value = digest.Number }, new() { Value = digest.SentAt.ToUniversalTime() }, new() { Value = digest.EventIds }, new() { Value = digest.Hashes },
            new() { Value = digest.Settings is null ? DBNull.Value : System.Text.Json.JsonSerializer.Serialize(digest.Settings), NpgsqlDbType = NpgsqlDbType.Jsonb },
        });
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    public ValueTask<NpgsqlConnection> OpenAsync(CancellationToken cancellationToken) => _source.OpenConnectionAsync(cancellationToken);

    /// <summary>Keeps a refused message, byte for byte.</summary>
    public async Task QuarantineAsync(ReceivedAuditMessage message, string reason, string? detail, CancellationToken cancellationToken)
    {
        // A detail may hold text of the message, and PostgreSQL stores no NUL.
        detail = detail?.Replace("\0", "", StringComparison.Ordinal);
        await using var command = _source.CreateCommand("INSERT INTO mpaudit.quarantine (destination, reason, detail, body) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING");
        command.Parameters.AddRange(new[] { Text(message.Destination), Text(reason), Text(detail?.Length > 200 ? detail[..200] : detail), new() { Value = message.Body } });
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Keeps an event of a month that was removed. Its identity is registered too: the service did send it and nothing it
    /// could send again would help, so it does not count as missing.
    /// </summary>
    public async Task QuarantineAsync(ReceivedAuditMessage message, AcceptedEvent late, CancellationToken cancellationToken)
    {
        await using var command = _source.CreateCommand("""
            WITH known AS (INSERT INTO mpaudit.identities (source, event_id, payload_hash, retention_class, event_time) VALUES ($5, $6, $7, $8, $9) ON CONFLICT DO NOTHING)
            INSERT INTO mpaudit.quarantine (destination, reason, detail, body) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING
            """);
        var data = late.Event.Data;
        command.Parameters.AddRange(new NpgsqlParameter[]
        {
            Text(message.Destination), Text(QuarantineReasons.MonthRemoved), Text(data.RetentionClass), new() { Value = message.Body },
            Text(late.Event.Source), new() { Value = late.Id }, Text(late.Event.Hash), Text(data.RetentionClass), new() { Value = late.Event.Time.ToUniversalTime() },
        });
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The installed schema version, whether this database user could change or remove a stored event, and whether events are sealed.</summary>
    public async Task<(int Version, bool MayChangeEvents, bool IsSealing)> InspectAsync(CancellationToken cancellationToken)
    {
        await using var connection = await _source.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        var version = await AuditDatabase.InstalledVersionAsync(connection, cancellationToken).ConfigureAwait(false);
        if (version == 0) return (0, false, false);
        await using var rights = new NpgsqlCommand("SELECT has_table_privilege('mpaudit.events', 'UPDATE') OR has_table_privilege('mpaudit.events', 'DELETE') OR coalesce(has_function_privilege(to_regprocedure('mpaudit.remove_month(text, date, interval)'), 'EXECUTE'), false)", connection);
        var mayChange = (bool)(await rights.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false))!;
        if (version < AuditDatabase.CurrentVersion) return (version, mayChange, false);
        await using var seals = new NpgsqlCommand("SELECT mpaudit.is_sealing()", connection);
        return (version, mayChange, (bool)(await seals.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false))!);
    }

    public ValueTask DisposeAsync() => _source.DisposeAsync();

    internal static NpgsqlParameter Text(string? value) => new() { Value = (object?)value ?? DBNull.Value, NpgsqlDbType = NpgsqlDbType.Text };
}
