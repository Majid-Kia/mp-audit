using Npgsql;

namespace MPAudit.Collector;

/// <summary>
/// The schema of the audit database. Run <see cref="MigrateAsync"/> in the pipeline of the product, with a database
/// user that may change the schema, before the backend that hosts the collector is deployed. The running host never
/// changes the schema.
/// </summary>
public static class AuditDatabase
{
    private static readonly (int Version, string Resource)[] Migrations =
        [.. typeof(AuditDatabase).Assembly.GetManifestResourceNames().Where(name => name.EndsWith(".sql", StringComparison.Ordinal))
            .Select(name => (int.Parse(name[..3], System.Globalization.CultureInfo.InvariantCulture), name)).Order()];

    /// <summary>The schema version this package needs.</summary>
    public static int CurrentVersion => Migrations[^1].Version;

    /// <summary>
    /// Brings the database to <see cref="CurrentVersion"/>, in one transaction. Safe to repeat, and to run twice at once.
    /// </summary>
    /// <param name="connectionString">The audit database, with a user that may change its schema.</param>
    /// <param name="collectorRole">
    /// The existing database user of the running collector. It gets the right to add events and none to change or
    /// delete one, and keeps the record of what is missing. Null when the product grants the rights itself.
    /// </param>
    /// <param name="readerRole">
    /// The existing database user of the running search. It gets the right to read events, of the scopes a query
    /// names, the quarantine, and what is missing, and no other. Null when the product grants the rights itself.
    /// </param>
    /// <param name="holdRole">
    /// The existing database user that keeps the legal holds. It gets the right to add and decide holds, and to
    /// add the event of each step. Null without legal holds.
    /// </param>
    /// <param name="removalRole">
    /// The existing database user that removes events whose period has passed. It can do so only through functions, which
    /// ask the period, the record of the removal and the legal holds. Null when nothing is to be removed.
    /// </param>
    /// <param name="sealerRole">
    /// The existing database user that seals the events, for <c>MPAudit.Integrity</c>. Naming it starts the sealing, also of
    /// the events that are stored already: collectors wait while they are counted in. It cannot be stopped again without
    /// looking like a loss. Null leaves things as they are.
    /// </param>
    /// <param name="frequentDimensions">
    /// The access dimensions that often narrow a search: see <see cref="AuditProfile.FrequentDimensions"/>. Each gets an
    /// index. Collectors wait while one is made. An index of a dimension that is not named any more stays.
    /// </param>
    /// <param name="cancellationToken">Cancels the migration; nothing is then changed.</param>
    /// <returns>How many migrations were applied.</returns>
    public static async Task<int> MigrateAsync(string connectionString, string? collectorRole = null, string? readerRole = null, string? holdRole = null, string? removalRole = null, string? sealerRole = null, IEnumerable<string>? frequentDimensions = null, CancellationToken cancellationToken = default)
    {
        await using var migration = await Migration.StartAsync(connectionString, cancellationToken).ConfigureAwait(false);
        if (await migration.IsAsync("SELECT mpaudit.is_archive()").ConfigureAwait(false)) throw new InvalidOperationException("This is the archive of an audit log: use MigrateArchiveAsync.");
        foreach (var dimension in frequentDimensions ?? [])
        {
            // The name is any text of the product, so the index is called after its hash. PostgreSQL allows no parameter here.
            var name = "events_access_" + Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(dimension)))[..16];
            await migration.RunAsync($"CREATE INDEX IF NOT EXISTS {name} ON mpaudit.events (scope, (event -> 'data' -> 'access' ->> '{dimension.Replace("'", "''", StringComparison.Ordinal)}'), event_time)").ConfigureAwait(false);
        }

        if (collectorRole is not null)
        {
            var role = new NpgsqlCommandBuilder().QuoteIdentifier(collectorRole);
            await migration.RunAsync($"""
                GRANT USAGE ON SCHEMA mpaudit TO {role};
                GRANT SELECT ON mpaudit.schema_versions TO {role};
                GRANT SELECT, INSERT ON mpaudit.identities TO {role};
                GRANT INSERT ON mpaudit.events, mpaudit.quarantine TO {role};
                GRANT SELECT, INSERT, UPDATE, DELETE ON mpaudit.producers, mpaudit.digests, mpaudit.missing_digests TO {role};
                GRANT SELECT, UPDATE, DELETE ON mpaudit.alerts TO {role};
                GRANT EXECUTE ON FUNCTION mpaudit.ensure_partition(text, timestamptz), mpaudit.raise_alert(text, text, text) TO {role};
                """).ConfigureAwait(false);
        }

        if (readerRole is not null)
        {
            var role = new NpgsqlCommandBuilder().QuoteIdentifier(readerRole);
            await migration.RunAsync($"""
                GRANT USAGE ON SCHEMA mpaudit TO {role};
                GRANT SELECT ON mpaudit.schema_versions, mpaudit.events, mpaudit.quarantine, mpaudit.producers, mpaudit.digests, mpaudit.missing_digests,
                    mpaudit.unsealed, mpaudit.batches, mpaudit.checkpoints, mpaudit.removals, mpaudit.months, mpaudit.archiving TO {role};
                """).ConfigureAwait(false);
        }

        if (holdRole is not null)
        {
            var role = new NpgsqlCommandBuilder().QuoteIdentifier(holdRole);
            // A step may be decided once and never rewritten: of a hold and of a request only these columns change.
            await migration.RunAsync($"""
                GRANT USAGE ON SCHEMA mpaudit TO {role};
                GRANT SELECT ON mpaudit.schema_versions TO {role};
                GRANT SELECT, INSERT ON mpaudit.legal_holds, mpaudit.legal_hold_requests, mpaudit.identities TO {role};
                GRANT INSERT ON mpaudit.events TO {role};
                GRANT UPDATE (state, version, selector, released_at) ON mpaudit.legal_holds TO {role};
                GRANT UPDATE (decision, decided_by, decided_at, note) ON mpaudit.legal_hold_requests TO {role};
                GRANT EXECUTE ON FUNCTION mpaudit.ensure_partition(text, timestamptz), mpaudit.raise_alert(text, text, text), mpaudit.take_due_reviews() TO {role};
                """).ConfigureAwait(false);
        }

        if (removalRole is not null)
        {
            var role = new NpgsqlCommandBuilder().QuoteIdentifier(removalRole);
            // It takes events away only through the functions, which check the period, the record and the holds. It adds
            // events only to say what the holds keep.
            await migration.RunAsync($"""
                GRANT USAGE ON SCHEMA mpaudit TO {role};
                GRANT SELECT ON mpaudit.schema_versions, mpaudit.removals, mpaudit.unsealed TO {role};
                GRANT SELECT, INSERT ON mpaudit.events, mpaudit.identities TO {role};
                GRANT SELECT, INSERT, DELETE ON mpaudit.held_events TO {role};
                GRANT EXECUTE ON FUNCTION mpaudit.ensure_partition(text, timestamptz), mpaudit.close_months(text[], text[]), mpaudit.keeping_holds(interval),
                    mpaudit.record_hold_check(text, date, jsonb, boolean), mpaudit.authorize_removal(text, date), mpaudit.remove_month(text, date, interval),
                    mpaudit.forget_identities(text, date), mpaudit.is_archived(text, date) TO {role};
                """).ConfigureAwait(false);
        }

        if (sealerRole is not null)
        {
            var role = new NpgsqlCommandBuilder().QuoteIdentifier(sealerRole);
            // It never reads an event, and cannot change a batch or a checkpoint once it is written.
            await migration.RunAsync($"""
                GRANT USAGE ON SCHEMA mpaudit TO {role};
                GRANT SELECT ON mpaudit.schema_versions, mpaudit.removals TO {role};
                GRANT SELECT, DELETE ON mpaudit.unsealed TO {role};
                GRANT SELECT, INSERT ON mpaudit.batches, mpaudit.checkpoints, mpaudit.verifications TO {role};
                GRANT UPDATE (checkpoint) ON mpaudit.removals TO {role};
                GRANT SELECT, UPDATE ON mpaudit.archiving TO {role};
                GRANT EXECUTE ON FUNCTION mpaudit.raise_alert(text, text, text), mpaudit.start_archiving() TO {role};
                SELECT mpaudit.start_sealing();
                """).ConfigureAwait(false);
        }

        await migration.CommitAsync().ConfigureAwait(false);
        return migration.Applied;
    }

    /// <summary>
    /// Makes or brings up to date the archive: another database, on a server with other administrators, that gets a copy of
    /// every sealed event from <c>MPAudit.Integrity</c>. It has the schema of the audit database, so
    /// <c>mpaudit verify</c> checks it too. Its administrators run this, and nobody else has their password.
    /// </summary>
    /// <param name="connectionString">The archive, with a user that may change its schema.</param>
    /// <param name="periods">How long the archive keeps each retention class at least: see <see cref="AuditProfile.RetentionPeriods"/>. An event under a legal hold stays longer.</param>
    /// <param name="archiverRole">The existing database user that copies. It can add, and remove a month whose period has passed.</param>
    /// <param name="readerRole">The existing database user that verifies.</param>
    /// <param name="cancellationToken">Cancels the migration; nothing is then changed.</param>
    /// <returns>How many migrations were applied.</returns>
    public static async Task<int> MigrateArchiveAsync(string connectionString, IReadOnlyDictionary<string, string> periods, string archiverRole, string readerRole, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(periods);
        if (periods.Count == 0) throw new ArgumentException("The archive needs the period of every retention class.", nameof(periods));
        await using var migration = await Migration.StartAsync(connectionString, cancellationToken).ConfigureAwait(false);
        if (await migration.IsAsync("SELECT mpaudit.is_sealing() OR EXISTS (SELECT FROM mpaudit.identities) OR EXISTS (SELECT FROM mpaudit.producers)").ConfigureAwait(false)) throw new InvalidOperationException("This is an audit database, and not an archive.");
        await using (var set = new NpgsqlCommand("INSERT INTO mpaudit.archive_periods (retention_class, period) SELECT * FROM unnest($1, $2::interval[]) ON CONFLICT (retention_class) DO UPDATE SET period = excluded.period", migration.Connection, migration.Transaction)
        {
            Parameters = { new() { Value = periods.Keys.ToArray() }, new() { Value = periods.Values.ToArray(), NpgsqlDbType = NpgsqlTypes.NpgsqlDbType.Array | NpgsqlTypes.NpgsqlDbType.Text } },
        })
        {
            await set.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        var (archiver, reader) = (new NpgsqlCommandBuilder().QuoteIdentifier(archiverRole), new NpgsqlCommandBuilder().QuoteIdentifier(readerRole));
        await migration.RunAsync($"""
            -- The log has told of these gaps.
            DROP TRIGGER IF EXISTS tell_gap ON mpaudit.events;
            GRANT USAGE ON SCHEMA mpaudit TO {archiver}, {reader};
            GRANT SELECT ON mpaudit.schema_versions, mpaudit.checkpoints TO {archiver};
            GRANT INSERT ON mpaudit.events, mpaudit.batches, mpaudit.checkpoints TO {archiver};
            GRANT EXECUTE ON FUNCTION mpaudit.ensure_partition(text, timestamptz), mpaudit.archive_removal(text, date, integer, text, bigint, bigint, timestamptz, bigint, text[], uuid[]) TO {archiver};
            GRANT SELECT ON mpaudit.schema_versions, mpaudit.events, mpaudit.unsealed, mpaudit.batches, mpaudit.checkpoints, mpaudit.removals, mpaudit.months TO {reader};
            """).ConfigureAwait(false);
        await migration.CommitAsync().ConfigureAwait(false);
        return migration.Applied;
    }

    /// <summary>One transaction that has brought a database to the present version.</summary>
    private sealed class Migration(NpgsqlConnection connection, NpgsqlTransaction transaction, CancellationToken cancellationToken) : IAsyncDisposable
    {
        public NpgsqlConnection Connection => connection;
        public NpgsqlTransaction Transaction => transaction;
        public int Applied { get; private set; }

        public static async Task<Migration> StartAsync(string connectionString, CancellationToken cancellationToken)
        {
            var connection = new NpgsqlConnection(connectionString);
            try
            {
                await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
                var migration = new Migration(connection, await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false), cancellationToken);
                await migration.ApplyAsync().ConfigureAwait(false);
                return migration;
            }
            catch
            {
                await connection.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        private async Task ApplyAsync()
        {
            await RunAsync("SELECT pg_advisory_xact_lock(hashtextextended('mpaudit.migrate', 0))").ConfigureAwait(false);
            await RunAsync("""
                CREATE SCHEMA IF NOT EXISTS mpaudit;
                CREATE TABLE IF NOT EXISTS mpaudit.schema_versions (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());
                """).ConfigureAwait(false);
            var installed = await InstalledVersionAsync(connection, cancellationToken).ConfigureAwait(false);
            foreach (var (version, resource) in Migrations.Where(migration => migration.Version > installed))
            {
                using var script = new StreamReader(typeof(AuditDatabase).Assembly.GetManifestResourceStream(resource)!);
                await RunAsync(await script.ReadToEndAsync(cancellationToken).ConfigureAwait(false)).ConfigureAwait(false);
                await RunAsync($"INSERT INTO mpaudit.schema_versions (version) VALUES ({version})").ConfigureAwait(false);
                Applied++;
            }
        }

        public async Task RunAsync(string sql)
        {
            // Not limited: starting to seal reads the whole log.
            await using var command = new NpgsqlCommand(sql, connection, transaction) { CommandTimeout = 0 };
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        public async Task<bool> IsAsync(string sql)
        {
            await using var command = new NpgsqlCommand(sql, connection, transaction);
            return (bool)(await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false))!;
        }

        public Task CommitAsync() => transaction.CommitAsync(cancellationToken);

        public async ValueTask DisposeAsync()
        {
            await transaction.DisposeAsync().ConfigureAwait(false);
            await connection.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>The version in the database, or 0 without a schema.</summary>
    internal static async Task<int> InstalledVersionAsync(NpgsqlConnection connection, CancellationToken cancellationToken)
    {
        await using var exists = new NpgsqlCommand("SELECT to_regclass('mpaudit.schema_versions') IS NOT NULL", connection);
        if (!(bool)(await exists.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false))!) return 0;
        await using var version = new NpgsqlCommand("SELECT coalesce(max(version), 0) FROM mpaudit.schema_versions", connection);
        return (int)(await version.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false))!;
    }
}
