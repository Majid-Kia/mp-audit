using System.Data;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using MPAudit.Collector;
using MPAudit.Contracts;
using Npgsql;
using NpgsqlTypes;

namespace MPAudit.AspNetCore;

/// <summary>What one caller may see: scopes, and for each dimension the values.</summary>
internal sealed record AuditView(string[] Scopes, IReadOnlyList<(AuditDimension Dimension, string[] Values)> Dimensions);

/// <summary>Reads the audit database. Every query goes through <see cref="OpenAsync"/>, which names the scopes to PostgreSQL.</summary>
internal sealed class AuditReader(AuditApiOptions options) : IAsyncDisposable
{
    /// <summary>The schema of the audit database that has everything used here.</summary>
    public const int RequiredSchema = 9;

    private static readonly UTF8Encoding Exact = new(false, throwOnInvalidBytes: true);
    private readonly NpgsqlDataSource _source = NpgsqlDataSource.Create(options.ConnectionString);

    public async Task<AuditSearchPage> SearchAsync(AuditView view, AuditFilter filter, int limit, SearchPlace? after, CancellationToken cancellationToken)
    {
        // One query for each scope, and the newest of their results. PostgreSQL reads the index in the order of time only
        // within one scope; for several at once it would read and sort every event of the caller for each page.
        var newest = $" ORDER BY event_time DESC, source DESC, event_id DESC LIMIT {limit + 1}";
        var sql = new Query("SELECT stored_at, event::text, event_time, source, event_id FROM (");
        foreach (var scope in view.Scopes)
        {
            sql.Add(scope == view.Scopes[0] ? "(" : " UNION ALL (").Add("SELECT stored_at, event, event_time, source, event_id FROM mpaudit.events WHERE ").Where(view with { Scopes = [scope] }, filter);
            if (after is not null) sql.Add($" AND (event_time, source, event_id) < ({sql.Value(after.Time)}, {sql.Value(after.Source)}, {sql.Value(after.Id)})");
            sql.Add(newest).Add(")");
        }

        sql.Add(") found").Add(newest);

        List<AuditSearchItem> items = [];
        SearchPlace? last = null;
        await using var session = await OpenAsync(view, options.QueryTimeout, cancellationToken).ConfigureAwait(false);
        await using var command = sql.On(session);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            if (items.Count == limit) return new(items, AuditRequests.Cursor(last));
            items.Add(new(reader.GetFieldValue<DateTimeOffset>(0), Event(reader.GetString(1))));
            last = new(reader.GetFieldValue<DateTimeOffset>(2), reader.GetString(3), reader.GetGuid(4));
        }

        return new(items, null);
    }

    /// <summary>
    /// The whole record is read and put in order for each page, because an event without a version takes its place from
    /// the versions before it. A record has few events compared with the log.
    /// </summary>
    public async Task<AuditHistoryPage> HistoryAsync(AuditView view, string producer, string entityType, string entityId, int limit, HistoryPlace? after, CancellationToken cancellationToken)
    {
        var sql = new Query("""
            WITH record AS (
                SELECT stored_at, event, event_time, event_id, entity_version, coalesce(position, 0) AS position, entity_version IS NULL AS unversioned,
                    coalesce(entity_version, max(entity_version) OVER (ORDER BY event_time, position, event_id ROWS UNBOUNDED PRECEDING), 0) AS place,
                    max(entity_version) OVER (ORDER BY entity_version NULLS LAST ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS previous
                FROM mpaudit.events WHERE 
            """).Where(view, new(null, null, [("producer", producer), ("entity_type", entityType), ("entity_id", entityId)]))
            .Add(") SELECT stored_at, event::text, place, unversioned, event_time, position, event_id, previous FROM record");
        if (after is not null)
        {
            sql.Add($" WHERE (place, unversioned, event_time, position, event_id) < ({sql.Value(after.Version)}, {sql.Value(after.Unversioned)}, {sql.Value(after.Time)}, {sql.Value(after.Position)}, {sql.Value(after.Id)})");
        }

        sql.Add($" ORDER BY place DESC, unversioned DESC, event_time DESC, position DESC, event_id DESC LIMIT {limit + 1}");
        List<AuditHistoryItem> items = [];
        HistoryPlace? last = null;
        await using var session = await OpenAsync(view, options.QueryTimeout, cancellationToken).ConfigureAwait(false);
        await using var command = sql.On(session);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            if (items.Count == limit) return new(items, AuditRequests.Cursor(last));
            last = new(reader.GetInt64(2), reader.GetBoolean(3), reader.GetFieldValue<DateTimeOffset>(4), reader.GetInt32(5), reader.GetGuid(6));
            // Before the first known version nothing is missing: the record may be older than its audit.
            var missing = !last.Unversioned && !reader.IsDBNull(7) && last.Version - reader.GetInt64(7) > 1 ? new AuditVersionRange(reader.GetInt64(7) + 1, last.Version - 1) : null;
            items.Add(new(reader.GetFieldValue<DateTimeOffset>(0), last.Unversioned, missing, Event(reader.GetString(1))));
        }

        return new(items, null);
    }

    /// <summary>How many events a caller may see of those a filter finds.</summary>
    public async Task<long> CountAsync(AuditView view, AuditFilter filter, CancellationToken cancellationToken)
    {
        await using var session = await OpenAsync(view, options.QueryTimeout, cancellationToken).ConfigureAwait(false);
        await using var command = new Query("SELECT count(*) FROM mpaudit.events WHERE ").Where(view, filter).On(session);
        return (long)(await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false))!;
    }

    /// <summary>Refused messages, newest first, without their content.</summary>
    public async Task<AuditQuarantinePage> QuarantineAsync(string? destination, string? reason, DateTimeOffset? from, DateTimeOffset? to, long? before, int limit, CancellationToken cancellationToken)
    {
        var sql = new Query("SELECT id, destination, reason, detail, received_at, octet_length(body) FROM mpaudit.quarantine WHERE true");
        if (destination is not null) sql.Add($" AND destination = {sql.Value(destination)}");
        if (reason is not null) sql.Add($" AND reason = {sql.Value(reason)}");
        if (from is { } start) sql.Add($" AND received_at >= {sql.Value(start)}");
        if (to is { } end) sql.Add($" AND received_at < {sql.Value(end)}");
        if (before is { } last) sql.Add($" AND id < {sql.Value(last)}");
        sql.Add($" ORDER BY id DESC LIMIT {limit + 1}");
        List<AuditQuarantineItem> items = [];
        await using var session = await OpenQuarantineAsync(cancellationToken).ConfigureAwait(false);
        await using var command = sql.On(session);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            if (items.Count == limit) return new(items, items[^1].Id.ToString(CultureInfo.InvariantCulture));
            items.Add(new(reader.GetInt64(0), reader.GetString(1), reader.GetString(2), reader.IsDBNull(3) ? null : reader.GetString(3), reader.GetFieldValue<DateTimeOffset>(4), reader.GetInt32(5)));
        }

        return new(items, null);
    }

    /// <summary>One refused message with its content, or null.</summary>
    public async Task<AuditQuarantineItem?> QuarantinedAsync(long id, CancellationToken cancellationToken)
    {
        var sql = new Query("SELECT id, destination, reason, detail, received_at, body FROM mpaudit.quarantine WHERE id = ");
        sql.Add(sql.Value(id));
        await using var session = await OpenQuarantineAsync(cancellationToken).ConfigureAwait(false);
        await using var command = sql.On(session);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false)) return null;
        var body = reader.GetFieldValue<byte[]>(5);
        string? text = null;
        try
        {
            text = Exact.GetString(body);
        }
        catch (DecoderFallbackException)
        {
            // Not text. The bytes are shown as they are.
        }

        return new(reader.GetInt64(0), reader.GetString(1), reader.GetString(2), reader.IsDBNull(3) ? null : reader.GetString(3), reader.GetFieldValue<DateTimeOffset>(4), body.Length,
            text, text is null ? Convert.ToBase64String(body) : null);
    }

    /// <summary>What the collector found out about each producer.</summary>
    public async Task<AuditCompleteness> CompletenessAsync(CancellationToken cancellationToken)
    {
        var sql = new Query("""
            SELECT p.source, valid_until IS NOT NULL AND now() < valid_until AND NOT silent AND missing_events = 0 AND missing_digests = 0, checked_at, last_digest_at, silent, missing_events, missing_digests,
                m.number, m.through, m.sent_at, m.missing, settings_differ
            FROM mpaudit.producers p LEFT JOIN LATERAL (
                SELECT number, NULL::bigint AS through, sent_at, missing FROM mpaudit.digests d WHERE d.source = p.source AND overdue
                UNION ALL SELECT number, nullif(through, number), NULL, NULL FROM mpaudit.missing_digests d WHERE d.source = p.source
                ORDER BY number LIMIT 100) m ON true
            ORDER BY p.source, m.number
            """);
        List<AuditProducerCompleteness> producers = [];
        List<AuditMissingDigest> missing = [];
        await using var session = await OpenAsync(new([], []), options.QueryTimeout, cancellationToken).ConfigureAwait(false);
        await using var command = sql.On(session);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            var source = reader.GetString(0);
            var name = source[(source.LastIndexOf('/') + 1)..];
            if (producers.Count == 0 || producers[^1].Producer != name)
            {
                missing = [];
                producers.Add(new(name, reader.GetBoolean(1), Moment(2), Moment(3), reader.GetBoolean(4), reader.GetInt64(5), reader.GetInt64(6), missing) { SettingsDiffer = reader.GetFieldValue<string[]>(11) });
            }

            if (!reader.IsDBNull(7)) missing.Add(new(reader.GetInt64(7), reader.IsDBNull(8) ? null : reader.GetInt64(8), Moment(9), reader.IsDBNull(10) ? null : reader.GetFieldValue<Guid[]>(10)));
        }

        return new(producers.Count > 0 && producers.TrueForAll(producer => producer.Complete), producers);

        DateTimeOffset? Moment(int column) => reader.IsDBNull(column) ? null : reader.GetFieldValue<DateTimeOffset>(column);
    }

    /// <summary>
    /// Opens an export on one snapshot, so that the count and the events agree. Null when it would hold too many events.
    /// </summary>
    public async Task<Export?> ExportAsync(AuditView view, AuditFilter filter, CancellationToken cancellationToken)
    {
        var session = await OpenAsync(view, options.ExportTimeout, cancellationToken).ConfigureAwait(false);
        try
        {
            var sql = new Query("SELECT count(*) FROM (SELECT FROM mpaudit.events WHERE ").Where(view, filter).Add($" LIMIT {options.MaxExportEvents + 1L}) counted");
            await using var command = sql.On(session);
            var count = (long)(await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false))!;
            if (count <= options.MaxExportEvents) return new Export(session, view, filter, count);
        }
        catch
        {
            await session.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        await session.DisposeAsync().ConfigureAwait(false);
        return null;
    }

    /// <summary>Throws when the database is not one this package may read from. Lets a database that is away throw its own error.</summary>
    public async Task RequireSchemaAsync(CancellationToken cancellationToken)
    {
        await using (var command = _source.CreateCommand("SELECT CASE WHEN to_regclass('mpaudit.schema_versions') IS NULL THEN 0 ELSE 1 END"))
        {
            var version = (int)(await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false))!;
            if (version != 0)
            {
                await using var installed = _source.CreateCommand("SELECT coalesce(max(version), 0) FROM mpaudit.schema_versions");
                version = (int)(await installed.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false))!;
            }

            if (version < RequiredSchema)
            {
                throw new InvalidOperationException($"The audit database has schema version {version} and MPAudit.AspNetCore needs {RequiredSchema}. Run AuditDatabase.MigrateAsync before the deployment, with the database user of the search as readerRole.");
            }
        }

        await using var session = await OpenAsync(new([], []), options.QueryTimeout, cancellationToken).ConfigureAwait(false);
    }

    public ValueTask DisposeAsync() => _source.DisposeAsync();

    /// <summary>Says to PostgreSQL that this transaction is about the quarantine. It names no scope, so it sees no event.</summary>
    private async Task<Session> OpenQuarantineAsync(CancellationToken cancellationToken)
    {
        var session = await OpenAsync(new([], []), options.QueryTimeout, cancellationToken).ConfigureAwait(false);
        await using var command = new Query("SELECT set_config('mpaudit.quarantine', 'on', true)").On(session);
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        return session;
    }

    private Task<Session> OpenAsync(AuditView view, TimeSpan timeout, CancellationToken cancellationToken) =>
        AuditConnections.BeginAsync(_source, () => BeginAsync(view, timeout, cancellationToken));

    private async Task<Session> BeginAsync(AuditView view, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var connection = await _source.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var transaction = await connection.BeginTransactionAsync(IsolationLevel.RepeatableRead, cancellationToken).ConfigureAwait(false);
            // Local to the transaction, so the next user of the pooled connection starts with no scope at all.
            await using var command = new NpgsqlCommand("""
                SELECT set_config('mpaudit.scopes', $1::text, true), set_config('statement_timeout', $2, true), set_config('transaction_read_only', 'on', true),
                    row_security_active('mpaudit.events')
                """, connection, transaction)
            {
                CommandTimeout = Patience(timeout),
                Parameters = { new() { Value = view.Scopes }, new() { Value = ((long)timeout.TotalMilliseconds).ToString(CultureInfo.InvariantCulture) } },
            };
            await using (var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false))
            {
                await reader.ReadAsync(cancellationToken).ConfigureAwait(false);
                if (!reader.GetBoolean(3))
                {
                    throw new InvalidOperationException("PostgreSQL does not separate the tenants for the database user of the audit search: it owns the tables, is a superuser or bypasses row-level security. Give the search a user of its own, the readerRole of AuditDatabase.MigrateAsync.");
                }
            }

            return new(connection, transaction, Patience(timeout));
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// Seconds to wait for an answer. PostgreSQL ends a slow query itself, at <paramref name="timeout"/>. This is for a
    /// server that vanished from the network, which says nothing any more.
    /// </summary>
    private static int Patience(TimeSpan timeout) => (int)Math.Ceiling(timeout.TotalSeconds) + 2;

    private static AuditEvent Event(string json) => JsonSerializer.Deserialize<AuditEvent>(json)!;

    internal sealed record Session(NpgsqlConnection Connection, NpgsqlTransaction Transaction, int CommandTimeout) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            await Transaction.DisposeAsync().ConfigureAwait(false);
            await Connection.DisposeAsync().ConfigureAwait(false);
        }
    }

    internal sealed class Export(Session session, AuditView view, AuditFilter filter, long count) : IAsyncDisposable
    {
        public long Count => count;

        /// <summary>The events, oldest first, each as one line of JSON.</summary>
        public async IAsyncEnumerable<string> LinesAsync([EnumeratorCancellation] CancellationToken cancellationToken)
        {
            await using var command = new Query("SELECT event::text FROM mpaudit.events WHERE ").Where(view, filter).Add(" ORDER BY event_time, source, event_id").On(session);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false)) yield return reader.GetString(0);
        }

        public ValueTask DisposeAsync() => session.DisposeAsync();
    }

    /// <summary>SQL and its parameters. Only names from this file become text; every value is a parameter.</summary>
    private sealed class Query(string start)
    {
        private readonly StringBuilder _sql = new(start);
        private readonly List<NpgsqlParameter> _values = [];

        public Query Add(string sql)
        {
            _sql.Append(sql);
            return this;
        }

        public string Value(object value)
        {
            _values.Add(value is string ? new() { Value = value, NpgsqlDbType = NpgsqlDbType.Text } : new() { Value = value });
            return "$" + _values.Count.ToString(CultureInfo.InvariantCulture);
        }

        /// <summary>The checks of HLD 12.2 in the query itself. PostgreSQL checks the scope once more.</summary>
        public Query Where(AuditView view, AuditFilter filter)
        {
            Add(view.Scopes is [var scope] ? $"scope = {Value(scope)}" : $"scope = ANY ({Value(view.Scopes)})");
            foreach (var (dimension, values) in view.Dimensions)
            {
                var stored = $"(event -> 'data' -> 'access' ->> {Value(dimension.Name)})";
                Add($" AND ({stored} = ANY ({Value(values)}){(dimension.ShowUnknown ? $" OR {stored} IS NULL" : "")})");
            }

            if (filter.From is { } from) Add($" AND event_time >= {Value(from)}");
            if (filter.To is { } to) Add($" AND event_time < {Value(to)}");
            foreach (var (column, value) in filter.Equal) Add($" AND {column} = {Value(value)}");
            if (filter.Hold is { } hold) Add($" AND ({hold.Selector.ToSql(hold.Scope, Value)})");
            return this;
        }

        public NpgsqlCommand On(Session session)
        {
            var command = new NpgsqlCommand(_sql.ToString(), session.Connection, session.Transaction) { CommandTimeout = session.CommandTimeout };
            command.Parameters.AddRange(_values.ToArray());
            return command;
        }
    }
}
