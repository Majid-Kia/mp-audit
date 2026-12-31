using Npgsql;
using Spike.Contracts;

namespace Spike.Collector;

/// <summary>The audit database, wrapped so that it cannot be confused with a data source of the host.</summary>
public sealed class AuditStore(string connectionString, bool useRegistry = true, string? crashAfterStoring = null) : IAsyncDisposable
{
    private readonly NpgsqlDataSource _source = NpgsqlDataSource.Create(connectionString);

    public const string Ddl = """
        CREATE TABLE IF NOT EXISTS identities (producer text, event_id uuid, fingerprint text NOT NULL, PRIMARY KEY (producer, event_id));
        CREATE TABLE IF NOT EXISTS events (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, producer text, event_id uuid, category text, entity_type text,
            entity_id text, action text, outcome text, occurred_at timestamptz, attempt_id text, changes text, stored_at timestamptz DEFAULT now());
        CREATE TABLE IF NOT EXISTS quarantine (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, producer text, event_id uuid, reason text, stored_at timestamptz DEFAULT now());
        """;

    /// <summary>One transaction on the audit database: the identity and the event, or a skip, or quarantine.</summary>
    public async Task StoreAsync(AuditEvent e, CancellationToken cancellationToken)
    {
        await using (var connection = await _source.OpenConnectionAsync(cancellationToken))
        await using (var transaction = await connection.BeginTransactionAsync(cancellationToken))
        {
            var isNew = true;
            if (useRegistry)
            {
                isNew = await Run("INSERT INTO identities VALUES ($1,$2,$3) ON CONFLICT DO NOTHING", e.Producer, e.EventId, e.Fingerprint()) == 1;
            }

            if (isNew)
            {
                await Run("INSERT INTO events (producer,event_id,category,entity_type,entity_id,action,outcome,occurred_at,attempt_id,changes) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                    e.Producer, e.EventId, e.Category, e.EntityType, e.EntityId, e.Action, e.Outcome, e.OccurredAt, e.AttemptId, e.Changes);
            }
            else
            {
                await Run("INSERT INTO quarantine (producer,event_id,reason) SELECT producer,event_id,'conflict' FROM identities WHERE producer=$1 AND event_id=$2 AND fingerprint<>$3",
                    e.Producer, e.EventId, e.Fingerprint());
            }

            await transaction.CommitAsync(cancellationToken);

            async Task<int> Run(string sql, params object?[] values)
            {
                await using var command = new NpgsqlCommand(sql, connection, transaction);
                foreach (var value in values) command.Parameters.Add(new() { Value = value ?? DBNull.Value });
                return await command.ExecuteNonQueryAsync(cancellationToken);
            }
        }

        // Failure injection: the process dies after the commit and before the broker learns the event was handled.
        if (crashAfterStoring == e.EntityId) System.Diagnostics.Process.GetCurrentProcess().Kill();
    }

    public ValueTask DisposeAsync() => _source.DisposeAsync();
}

/// <summary>The package's handler. It asks for nothing of the host: no DbContext, no IUnitOfWork.</summary>
public static class AuditEventHandler
{
    public static Task Handle(AuditEvent message, AuditStore store, CancellationToken cancellationToken) => store.StoreAsync(message, cancellationToken);
}
