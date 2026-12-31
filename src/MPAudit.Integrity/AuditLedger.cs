using Npgsql;
using NpgsqlTypes;

namespace MPAudit.Integrity;

/// <summary>
/// Keeps the signed checkpoints where the administrators of the audit database cannot reach them. It is the witness of
/// the log: when the newest events and their checkpoints are taken away together, only it can tell. The package has one in
/// PostgreSQL. For another place, such as a store that writes once, write another.
/// </summary>
public interface IAuditLedger
{
    /// <summary>The newest entry, or null when there is none.</summary>
    Task<AuditLedgerEntry?> LastAsync(CancellationToken cancellationToken);

    /// <summary>The entry with this number, or null.</summary>
    Task<AuditLedgerEntry?> FindAsync(long number, CancellationToken cancellationToken);

    /// <summary>Adds the entry after the newest one. Fails when it does not follow that one. Nothing is ever changed or taken away.</summary>
    Task AppendAsync(AuditLedgerEntry entry, CancellationToken cancellationToken);
}

/// <summary>A signed checkpoint. It names every batch of its round with its hash, and every removal.</summary>
/// <param name="Number">Its number, from 1 without a gap.</param>
/// <param name="Previous">The hash of the one before.</param>
/// <param name="Hash">The SHA-256 of the canonical JSON of the content. It is what was signed.</param>
/// <param name="Content">The JSON.</param>
/// <param name="KeyId">The key that signed it.</param>
/// <param name="Signature">The signature.</param>
public sealed record AuditLedgerEntry(long Number, string? Previous, string Hash, string Content, string KeyId, byte[] Signature);

/// <summary>A ledger in a PostgreSQL database of its own, on a server with other administrators than the audit database.</summary>
public sealed class PostgreSqlAuditLedger(string connectionString) : IAuditLedger, IAsyncDisposable
{
    private const string Columns = "number, previous, hash, content::text, key_id, signature";
    private readonly NpgsqlDataSource _source = NpgsqlDataSource.Create(connectionString);

    /// <summary>Makes the ledger. Safe to repeat. Its administrators run this, and nobody else has their password.</summary>
    /// <param name="connectionString">The database, with a user that may change its schema.</param>
    /// <param name="writerRole">The existing database user that adds entries. It can change none.</param>
    /// <param name="readerRole">An existing database user that verifies and only reads, or null.</param>
    /// <param name="cancellationToken">Cancels it; nothing is then changed.</param>
    public static async Task MigrateAsync(string connectionString, string writerRole, string? readerRole = null, CancellationToken cancellationToken = default)
    {
        static string Quoted(string role) => new NpgsqlCommandBuilder().QuoteIdentifier(role);
        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = new NpgsqlCommand($"""
            BEGIN;
            SELECT pg_advisory_xact_lock(hashtextextended('mpaudit.ledger', 0));
            CREATE SCHEMA IF NOT EXISTS mpaudit_ledger;
            CREATE TABLE IF NOT EXISTS mpaudit_ledger.checkpoints (
                number bigint PRIMARY KEY CHECK (number > 0),
                previous text,
                hash text NOT NULL,
                content jsonb NOT NULL,
                key_id text NOT NULL,
                signature bytea NOT NULL,
                written_at timestamptz NOT NULL DEFAULT now()
            );
            CREATE OR REPLACE FUNCTION mpaudit_ledger.follow() RETURNS trigger
            LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            DECLARE
                last record;
            BEGIN
                PERFORM pg_advisory_xact_lock(hashtextextended('mpaudit.ledger', 0));
                SELECT c.number, c.hash INTO last FROM mpaudit_ledger.checkpoints c ORDER BY c.number DESC LIMIT 1;
                IF NEW.number <> coalesce(last.number, 0) + 1 OR NEW.previous IS DISTINCT FROM last.hash THEN
                    RAISE EXCEPTION 'checkpoint % does not follow the last one of the ledger', NEW.number USING ERRCODE = 'integrity_constraint_violation';
                END IF;
                NEW.written_at := now();
                RETURN NEW;
            END $$;
            CREATE OR REPLACE FUNCTION mpaudit_ledger.refuse() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                RAISE EXCEPTION 'the ledger is never changed' USING ERRCODE = 'insufficient_privilege';
            END $$;
            CREATE OR REPLACE TRIGGER follow BEFORE INSERT ON mpaudit_ledger.checkpoints FOR EACH ROW EXECUTE FUNCTION mpaudit_ledger.follow();
            CREATE OR REPLACE TRIGGER refuse BEFORE UPDATE OR DELETE OR TRUNCATE ON mpaudit_ledger.checkpoints FOR EACH STATEMENT EXECUTE FUNCTION mpaudit_ledger.refuse();
            GRANT USAGE ON SCHEMA mpaudit_ledger TO {Quoted(writerRole)};
            GRANT SELECT, INSERT ON mpaudit_ledger.checkpoints TO {Quoted(writerRole)};
            {(readerRole is null ? "" : $"GRANT USAGE ON SCHEMA mpaudit_ledger TO {Quoted(readerRole)}; GRANT SELECT ON mpaudit_ledger.checkpoints TO {Quoted(readerRole)};")}
            COMMIT;
            """, connection);
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public Task<AuditLedgerEntry?> LastAsync(CancellationToken cancellationToken) => ReadAsync($"SELECT {Columns} FROM mpaudit_ledger.checkpoints ORDER BY number DESC LIMIT 1", null, cancellationToken);

    /// <inheritdoc />
    public Task<AuditLedgerEntry?> FindAsync(long number, CancellationToken cancellationToken) => ReadAsync($"SELECT {Columns} FROM mpaudit_ledger.checkpoints WHERE number = $1", number, cancellationToken);

    /// <inheritdoc />
    public async Task AppendAsync(AuditLedgerEntry entry, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(entry);
        await using var command = _source.CreateCommand("INSERT INTO mpaudit_ledger.checkpoints (number, previous, hash, content, key_id, signature) VALUES ($1, $2, $3, $4, $5, $6)");
        AddTo(command, entry);
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    internal static void AddTo(NpgsqlCommand command, AuditLedgerEntry entry) => command.Parameters.AddRange(new NpgsqlParameter[]
    {
        new() { Value = entry.Number }, new() { Value = (object?)entry.Previous ?? DBNull.Value, NpgsqlDbType = NpgsqlDbType.Text }, new() { Value = entry.Hash },
        new() { Value = entry.Content, NpgsqlDbType = NpgsqlDbType.Jsonb }, new() { Value = entry.KeyId }, new() { Value = entry.Signature },
    });

    /// <summary>The columns in the order of <see cref="AuditLedgerEntry"/>.</summary>
    internal static AuditLedgerEntry Read(NpgsqlDataReader reader) => new(reader.GetInt64(0), reader.IsDBNull(1) ? null : reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetString(4), (byte[])reader[5]);

    private async Task<AuditLedgerEntry?> ReadAsync(string sql, long? number, CancellationToken cancellationToken)
    {
        await using var command = _source.CreateCommand(sql);
        if (number is { } value) command.Parameters.Add(new() { Value = value });
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        return await reader.ReadAsync(cancellationToken).ConfigureAwait(false) ? Read(reader) : null;
    }

    /// <inheritdoc />
    public ValueTask DisposeAsync() => _source.DisposeAsync();
}
