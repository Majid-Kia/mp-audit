using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using MPAudit.Contracts;
using Npgsql;
using NpgsqlTypes;

namespace MPAudit.Collector;

/// <summary>Where the legal holds of one product are kept.</summary>
public sealed class AuditHoldOptions
{
    /// <summary>The audit database, with the database user that <see cref="AuditDatabase.MigrateAsync"/> got as <c>holdRole</c>. Required.</summary>
    public string ConnectionString { get; set; } = "";

    /// <summary>The product key, the same as for the collector. Required.</summary>
    public string Product { get; set; } = "";

    /// <summary>The retention class of the events about the holds themselves: the longest the product has, and one of the <c>RetentionClasses</c> of the collector. Required.</summary>
    public string RetentionClass { get; set; } = "";

    /// <summary>The most records one hold may name.</summary>
    public int MaxEntityIds { get; set; } = 1000;

    /// <summary>Whether a hold needs a date on which somebody looks at it again. On by default.</summary>
    public bool RequireReviewDate { get; set; } = true;

    /// <summary>How long a step may take in the database.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(15);

    /// <summary>Throws when these options cannot work.</summary>
    public void Validate()
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ConnectionString);
        _ = AuditContract.Key(Product);
        if (AuditContract.Key(RetentionClass).Length > 40) throw new ArgumentException($"The retention class '{RetentionClass}' is longer than 40 characters.");
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxEntityIds, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(Timeout, TimeSpan.FromMilliseconds(1));
    }
}

/// <summary>
/// The legal holds of one product. One person asks for a hold, for another selector or for the release, and another
/// person decides. Each step and the event about it in the audit log commit together. The caller has checked the roles.
/// </summary>
/// <remarks>The removal of old events asks the holds first. See <see cref="AuditRemovalOptions"/>.</remarks>
public sealed class AuditHolds : IAsyncDisposable
{
    /// <summary>The producer of the events about the holds. No service may be registered under it.</summary>
    public const string Producer = "mp-audit";

    /// <summary>The entity type of a hold in those events.</summary>
    public const string EntityType = "LegalHold";

    /// <summary>All values of <see cref="AuditHold.State"/>.</summary>
    public static IReadOnlyList<string> States => AuditHoldStates.All;

    private readonly AuditHoldOptions _options;
    private readonly NpgsqlDataSource _source;

    internal AuditHoldOptions Options => _options;

    /// <summary>Opens no connection yet.</summary>
    public AuditHolds(AuditHoldOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _options = options;
        _source = NpgsqlDataSource.Create(options.ConnectionString);
    }

    /// <summary>Asks for a hold. It covers nothing until another person approves it.</summary>
    /// <param name="scope"><c>tenant:</c> and a tenant, or <c>platform</c>.</param>
    /// <param name="details">What it is about.</param>
    /// <param name="actor">Who asks.</param>
    /// <param name="cancellationToken">Cancels the step; nothing is then changed.</param>
    public async Task<AuditHold> RequestAsync(string scope, AuditHoldDetails details, AuditHoldActor actor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(details);
        ArgumentNullException.ThrowIfNull(actor);
        if (Problem(details) is { } problem) throw new ArgumentException($"{problem.Field}: {problem.Rule}", nameof(details));
        var id = Guid.CreateVersion7();
        await using var session = await OpenAsync([scope], cancellationToken).ConfigureAwait(false);
        await session.RunAsync("""
            INSERT INTO mpaudit.legal_holds (id, scope, state, selector, case_reference, reason, authority, review_date, document_reference)
            VALUES ($1, $2, 'requested', $3, $4, $5, $6, $7, $8)
            """, cancellationToken, id, scope, Json(details.Selector), details.CaseReference, details.Reason, details.Authority, details.ReviewDate, details.DocumentReference).ConfigureAwait(false);
        await AskAsync(session, id, "activate", details.Selector, details.Reason, null, actor, cancellationToken).ConfigureAwait(false);
        return await FinishAsync(session, id, scope, 1, "audit.hold.requested", actor, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Asks for another selector. A hold in force stays as it is until that is approved. An open request of the same
    /// kind is replaced, so what is approved is always what was last asked for.
    /// </summary>
    public async Task<AuditHold> RequestChangeAsync(string[] scopes, Guid id, AuditHoldSelector selector, string reason, AuditHoldActor actor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(selector);
        ArgumentNullException.ThrowIfNull(actor);
        if (selector.Problem(_options.MaxEntityIds) is { } problem) throw new ArgumentException($"{problem.Field}: {problem.Rule}", nameof(selector));
        await using var session = await OpenAsync(scopes, cancellationToken).ConfigureAwait(false);
        var hold = await LockAsync(session, id, cancellationToken, AuditHoldStates.Requested, AuditHoldStates.Active, AuditHoldStates.ChangeRequested).ConfigureAwait(false);
        await session.RunAsync("UPDATE mpaudit.legal_hold_requests SET decision = 'replaced', decided_by = $2, decided_at = now() WHERE hold_id = $1 AND decision IS NULL", cancellationToken, id, actor.SubjectId).ConfigureAwait(false);
        var first = hold.State == AuditHoldStates.Requested;
        await AskAsync(session, id, first ? "activate" : "change", selector, reason, null, actor, cancellationToken).ConfigureAwait(false);
        // Until a hold is in force, its selector is the one that is asked for.
        await MoveAsync(session, hold, first ? AuditHoldStates.Requested : AuditHoldStates.ChangeRequested, first ? selector : null, cancellationToken).ConfigureAwait(false);
        return await FinishAsync(session, id, hold.Scope, hold.Version + 1, "audit.hold.change-requested", actor, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Asks to end a hold. It stays in force until that is approved.</summary>
    public async Task<AuditHold> RequestReleaseAsync(string[] scopes, Guid id, string reason, string closingReference, AuditHoldActor actor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        await using var session = await OpenAsync(scopes, cancellationToken).ConfigureAwait(false);
        var hold = await LockAsync(session, id, cancellationToken, AuditHoldStates.Active).ConfigureAwait(false);
        await AskAsync(session, id, "release", null, reason, closingReference, actor, cancellationToken).ConfigureAwait(false);
        await MoveAsync(session, hold, AuditHoldStates.ReleaseRequested, null, cancellationToken).ConfigureAwait(false);
        return await FinishAsync(session, id, hold.Scope, hold.Version + 1, "audit.hold.release-requested", actor, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Approves or rejects the open request of a hold.</summary>
    /// <param name="scopes">The scopes the caller may act in.</param>
    /// <param name="id">The hold.</param>
    /// <param name="request">The request that was read. Another one is not decided.</param>
    /// <param name="approve">Whether it is approved.</param>
    /// <param name="note">What the decider writes.</param>
    /// <param name="actor">Who decides. Not the one who asked.</param>
    /// <param name="cancellationToken">Cancels the step; nothing is then changed.</param>
    public async Task<AuditHold> DecideAsync(string[] scopes, Guid id, Guid request, bool approve, string? note, AuditHoldActor actor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        await using var session = await OpenAsync(scopes, cancellationToken).ConfigureAwait(false);
        var hold = await LockAsync(session, id, cancellationToken, AuditHoldStates.All).ConfigureAwait(false);
        var open = (await RequestsAsync(session, [id], cancellationToken).ConfigureAwait(false)).Select(row => row.Request).SingleOrDefault(row => row.Id == request && row.Decision is null)
            ?? throw new AuditHoldException(AuditHoldProblem.RequestNotOpen);
        if (open.RequestedBy == actor.SubjectId) throw new AuditHoldException(AuditHoldProblem.SamePerson);
        await session.RunAsync("UPDATE mpaudit.legal_hold_requests SET decision = $2, decided_by = $3, decided_at = now(), note = $4 WHERE id = $1", cancellationToken,
            request, approve ? "approved" : "rejected", actor.SubjectId, note).ConfigureAwait(false);
        var (state, step) = (open.Kind, approve) switch
        {
            ("activate", true) => (AuditHoldStates.Active, "approved"),
            ("activate", false) => (AuditHoldStates.Rejected, "rejected"),
            ("change", true) => (AuditHoldStates.Active, "change-approved"),
            ("change", false) => (AuditHoldStates.Active, "change-rejected"),
            ("release", true) => (AuditHoldStates.Released, "released"),
            _ => (AuditHoldStates.Active, "release-rejected"),
        };
        await MoveAsync(session, hold, state, approve ? open.Selector : null, cancellationToken).ConfigureAwait(false);
        return await FinishAsync(session, id, hold.Scope, hold.Version + 1, "audit.hold." + step, actor, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Raises an alert for each hold in force whose review date has come, once for each date, with an event in the audit
    /// log. The hold stays in force. Any number of replicas may call it.
    /// </summary>
    internal async Task<int> TellReviewsAsync(CancellationToken cancellationToken)
    {
        await using var session = await OpenAsync([], cancellationToken).ConfigureAwait(false);
        List<(Guid Id, string Scope, int Version, DateOnly Date)> due = [];
        await using (var command = session.Command("SELECT id, scope, version, review_date FROM mpaudit.take_due_reviews()"))
        {
            await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false)) due.Add((reader.GetGuid(0), reader.GetString(1), reader.GetInt32(2), reader.GetFieldValue<DateOnly>(3)));
        }

        foreach (var (id, scope, version, date) in due)
        {
            await session.RunAsync("SELECT mpaudit.raise_alert($1, $2, $3)", cancellationToken, AuditAlertKinds.HoldReview, id.ToString(), $"The legal hold {id} of {scope} was to be reviewed on {date:yyyy-MM-dd}. It stays in force until somebody releases it.").ConfigureAwait(false);
            await StoreEventAsync(session.Connection, session.Transaction, _options.Product, _options.RetentionClass, "audit.hold.review-due", id, scope, version, new("system", null, null, "review"),
                new Dictionary<string, string> { ["reviewDate"] = date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) }, cancellationToken).ConfigureAwait(false);
        }

        await session.Transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        return due.Count;
    }

    /// <summary>One hold, or null when there is none in these scopes.</summary>
    public async Task<AuditHold?> FindAsync(string[] scopes, Guid id, CancellationToken cancellationToken)
    {
        await using var session = await OpenAsync(scopes, cancellationToken).ConfigureAwait(false);
        return await ReadAsync(session, id, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Holds, newest first.</summary>
    /// <param name="scopes">The scopes the caller may see.</param>
    /// <param name="state">Only holds in this state. Null for all.</param>
    /// <param name="reviewDueOn">Only holds in force whose review date is this day or earlier. Null for all.</param>
    /// <param name="before">Only holds older than this one, for the next page.</param>
    /// <param name="limit">The most to return.</param>
    /// <param name="cancellationToken">Cancels the query.</param>
    public async Task<IReadOnlyList<AuditHold>> ListAsync(string[] scopes, string? state, DateOnly? reviewDueOn, Guid? before, int limit, CancellationToken cancellationToken)
    {
        await using var session = await OpenAsync(scopes, cancellationToken).ConfigureAwait(false);
        return await ReadAsync(session, """
            ($1::text IS NULL OR state = $1) AND ($2::uuid IS NULL OR id < $2)
                AND ($3::date IS NULL OR review_date <= $3 AND state IN ('active', 'change-requested', 'release-requested'))
            """, limit, cancellationToken, state, before, reviewDueOn).ConfigureAwait(false);
    }

    /// <summary>Null, or the field that makes these no details and the rule it breaks.</summary>
    public (string Field, string Rule)? Problem(AuditHoldDetails details)
    {
        ArgumentNullException.ThrowIfNull(details);
        if (!IsText(details.CaseReference, 200)) return ("caseReference", "INVALID_VALUE");
        if (!IsText(details.Reason, 2000)) return ("reason", "INVALID_VALUE");
        if (!IsText(details.Authority, 200)) return ("authority", "INVALID_VALUE");
        if (details.DocumentReference is not null && !IsText(details.DocumentReference, 500)) return ("documentReference", "INVALID_VALUE");
        if (details.ReviewDate is null && _options.RequireReviewDate) return ("reviewDate", "REQUIRED");
        return details.Selector.Problem(_options.MaxEntityIds);
    }

    /// <summary>Whether a value may be stored: not blank, not too long, and no NUL, which PostgreSQL refuses.</summary>
    public static bool IsText(string? value, int maxLength) => !string.IsNullOrWhiteSpace(value) && value.Length <= maxLength && !value.Contains('\0', StringComparison.Ordinal);

    /// <summary>Throws when the database is not one this package may use. Lets a database that is away throw its own error.</summary>
    public async Task RequireDatabaseAsync(CancellationToken cancellationToken)
    {
        await using (var connection = await _source.OpenConnectionAsync(cancellationToken).ConfigureAwait(false))
        {
            var version = await AuditDatabase.InstalledVersionAsync(connection, cancellationToken).ConfigureAwait(false);
            if (version < 9) throw new InvalidOperationException($"The audit database has schema version {version} and the legal holds need 9. Run AuditDatabase.MigrateAsync before the deployment, with their database user as holdRole.");
            await using var rights = new NpgsqlCommand("SELECT row_security_active('mpaudit.legal_holds') AND row_security_active('mpaudit.events')", connection);
            if (!(bool)(await rights.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false))!)
            {
                throw new InvalidOperationException("PostgreSQL does not separate the tenants for the database user of the legal holds: it owns the tables, is a superuser or bypasses row-level security. Give them a user of their own, the holdRole of AuditDatabase.MigrateAsync.");
            }
        }
    }

    /// <inheritdoc/>
    public ValueTask DisposeAsync() => _source.DisposeAsync();

    private static async Task AskAsync(Session session, Guid hold, string kind, AuditHoldSelector? selector, string reason, string? closingReference, AuditHoldActor actor, CancellationToken cancellationToken)
    {
        if (!IsText(reason, 2000)) throw new ArgumentException("reason: INVALID_VALUE", nameof(reason));
        if (kind == "release" && !IsText(closingReference, 200)) throw new ArgumentException("closingReference: INVALID_VALUE", nameof(closingReference));
        if (!IsText(actor.SubjectId, 500)) throw new ArgumentException("A step of a legal hold needs a person.", nameof(actor));
        await session.RunAsync("INSERT INTO mpaudit.legal_hold_requests (id, hold_id, kind, selector, reason, closing_reference, requested_by) VALUES ($1, $2, $3, $4, $5, $6, $7)",
            cancellationToken, Guid.CreateVersion7(), hold, kind, selector is null ? null : Json(selector), reason, closingReference, actor.SubjectId).ConfigureAwait(false);
    }

    /// <summary>Holds the row until the step commits, so two steps at once follow each other.</summary>
    private static async Task<(Guid Id, string Scope, string State, int Version)> LockAsync(Session session, Guid id, CancellationToken cancellationToken, params string[] states)
    {
        await using var command = session.Command("SELECT scope, state, version FROM mpaudit.legal_holds WHERE id = $1 AND scope = ANY ($2) FOR UPDATE", id, session.Scopes);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false)) throw new AuditHoldException(AuditHoldProblem.NotFound);
        var hold = (id, reader.GetString(0), reader.GetString(1), reader.GetInt32(2));
        return states.Contains(hold.Item3) ? hold : throw new AuditHoldException(AuditHoldProblem.WrongState);
    }

    private static Task MoveAsync(Session session, (Guid Id, string Scope, string State, int Version) hold, string state, AuditHoldSelector? selector, CancellationToken cancellationToken) =>
        session.RunAsync("""
            UPDATE mpaudit.legal_holds SET state = $2, version = version + 1, selector = coalesce($3, selector), released_at = CASE WHEN $2 = 'released' THEN now() END WHERE id = $1
            """, cancellationToken, hold.Id, state, selector is null ? new NpgsqlParameter { Value = DBNull.Value, NpgsqlDbType = NpgsqlDbType.Jsonb } : Json(selector));

    /// <summary>
    /// Puts the event of the step into the audit log and commits both. The event names the hold and not its case or its
    /// reason: more people may search the log than may see the holds.
    /// </summary>
    private async Task<AuditHold> FinishAsync(Session session, Guid id, string scope, int version, string step, AuditHoldActor actor, CancellationToken cancellationToken)
    {
        await StoreEventAsync(session.Connection, session.Transaction, _options.Product, _options.RetentionClass, step, id, scope, version, new("user", actor.SubjectId, actor.ClientId, null), new Dictionary<string, string>(), cancellationToken).ConfigureAwait(false);
        var hold = await ReadAsync(session, id, cancellationToken).ConfigureAwait(false);
        await session.Transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        return hold!;
    }

    /// <summary>Puts an event about a hold into the audit log, within a transaction of the caller.</summary>
    internal static async Task StoreEventAsync(NpgsqlConnection connection, NpgsqlTransaction transaction, string product, string retentionClass, string action, Guid hold, string scope, int version,
        AuditEventActor actor, IReadOnlyDictionary<string, string> metadata, CancellationToken cancellationToken)
    {
        var activity = Activity.Current is { IdFormat: ActivityIdFormat.W3C } current ? current : null;
        var auditEvent = PayloadHash.Seal(new AuditEvent
        {
            Id = Guid.CreateVersion7().ToString(), Source = AuditContract.SourceOf(product, Producer), Type = AuditContract.TypeOf(AuditCategories.Action), Time = DateTimeOffset.UtcNow,
            Data = new AuditEventData
            {
                Product = product, Producer = Producer, Category = AuditCategories.Action, Module = "Audit", Action = action, Outcome = AuditOutcomes.Succeeded,
                Scope = scope == "platform" ? new(AuditEventScope.Platform, null) : new(AuditEventScope.Tenant, scope["tenant:".Length..]),
                Actor = actor, RetentionClass = retentionClass, Entity = new(EntityType, hold.ToString(), version), Metadata = metadata,
                TraceId = activity?.TraceId.ToString(), SpanId = activity?.SpanId.ToString(),
            },
        });
        var stored = await AuditStore.StoreAsync(connection, transaction, new(Guid.Parse(auditEvent.Id), scope, auditEvent), JsonSerializer.SerializeToUtf8Bytes(auditEvent), cancellationToken).ConfigureAwait(false);
        if (stored != StoreResult.Stored) throw new InvalidOperationException($"The event of a legal hold was not stored: {stored}.");
    }

    private static async Task<AuditHold?> ReadAsync(Session session, Guid id, CancellationToken cancellationToken) =>
        (await ReadAsync(session, "id = $1", 1, cancellationToken, id).ConfigureAwait(false)).SingleOrDefault();

    /// <param name="session">Names the scopes, here and to PostgreSQL.</param>
    /// <param name="where">A condition of this class, never of a caller.</param>
    /// <param name="limit">The most to return.</param>
    /// <param name="cancellationToken">Cancels the query.</param>
    /// <param name="values">The values of the condition.</param>
    private static async Task<List<AuditHold>> ReadAsync(Session session, string where, int limit, CancellationToken cancellationToken, params object?[] values)
    {
        List<AuditHold> holds = [];
        await using (var command = session.Command($"""
            SELECT id, scope, state, version, selector::text, case_reference, reason, authority, review_date, document_reference, created_at, released_at
            FROM mpaudit.legal_holds WHERE scope = ANY (${values.Length + 1}) AND {where} ORDER BY id DESC LIMIT {limit}
            """, [.. values, session.Scopes]))
        {
            await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                holds.Add(new()
                {
                    Id = reader.GetGuid(0), Scope = reader.GetString(1), State = reader.GetString(2), Version = reader.GetInt32(3), Selector = Selector(reader.GetString(4)),
                    CaseReference = reader.GetString(5), Reason = reader.GetString(6), Authority = reader.GetString(7), ReviewDate = reader.IsDBNull(8) ? null : reader.GetFieldValue<DateOnly>(8),
                    DocumentReference = Text(reader, 9), CreatedAt = reader.GetFieldValue<DateTimeOffset>(10), ReleasedAt = Time(reader, 11), Requests = [],
                });
            }
        }

        var requests = (await RequestsAsync(session, [.. holds.Select(hold => hold.Id)], cancellationToken).ConfigureAwait(false)).ToLookup(row => row.Hold, row => row.Request);
        return [.. holds.Select(hold => hold with { Requests = [.. requests[hold.Id]] })];
    }

    private static async Task<List<(Guid Hold, AuditHoldRequest Request)>> RequestsAsync(Session session, Guid[] holds, CancellationToken cancellationToken)
    {
        List<(Guid, AuditHoldRequest)> requests = [];
        await using var command = session.Command("""
            SELECT hold_id, id, kind, selector::text, reason, closing_reference, requested_by, requested_at, decision, decided_by, decided_at, note
            FROM mpaudit.legal_hold_requests WHERE hold_id = ANY ($1) ORDER BY requested_at, id
            """, holds);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            requests.Add((reader.GetGuid(0), new()
            {
                Id = reader.GetGuid(1), Kind = reader.GetString(2), Selector = reader.IsDBNull(3) ? null : Selector(reader.GetString(3)), Reason = reader.GetString(4), ClosingReference = Text(reader, 5),
                RequestedBy = reader.GetString(6), RequestedAt = reader.GetFieldValue<DateTimeOffset>(7), Decision = Text(reader, 8), DecidedBy = Text(reader, 9), DecidedAt = Time(reader, 10), Note = Text(reader, 11),
            }));
        }

        return requests;
    }

    private Task<Session> OpenAsync(string[] scopes, CancellationToken cancellationToken) => AuditConnections.BeginAsync(_source, () => BeginAsync(scopes, cancellationToken));

    private async Task<Session> BeginAsync(string[] scopes, CancellationToken cancellationToken)
    {
        var connection = await _source.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var transaction = await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
            // PostgreSQL ends a slow statement itself. The longer limit here is for a server that vanished from the network.
            var session = new Session(connection, transaction, scopes, (int)Math.Ceiling(_options.Timeout.TotalSeconds) + 2);
            await session.RunAsync("SELECT set_config('mpaudit.scopes', $1::text, true), set_config('statement_timeout', $2, true)", cancellationToken,
                scopes, ((long)_options.Timeout.TotalMilliseconds).ToString(CultureInfo.InvariantCulture)).ConfigureAwait(false);
            return session;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static AuditHoldSelector Selector(string json) => JsonSerializer.Deserialize<AuditHoldSelector>(json)!;
    private static NpgsqlParameter Json(AuditHoldSelector selector) => new() { Value = JsonSerializer.Serialize(selector), NpgsqlDbType = NpgsqlDbType.Jsonb };
    private static string? Text(NpgsqlDataReader reader, int column) => reader.IsDBNull(column) ? null : reader.GetString(column);
    private static DateTimeOffset? Time(NpgsqlDataReader reader, int column) => reader.IsDBNull(column) ? null : reader.GetFieldValue<DateTimeOffset>(column);

    private static NpgsqlParameter Parameter(object? value) => value switch
    {
        NpgsqlParameter ready => ready,
        null => new() { Value = DBNull.Value },
        string text => AuditStore.Text(text),
        _ => new() { Value = value },
    };

    private sealed record Session(NpgsqlConnection Connection, NpgsqlTransaction Transaction, string[] Scopes, int CommandTimeout) : IAsyncDisposable
    {
        public NpgsqlCommand Command(string sql, params object?[] values)
        {
            var command = new NpgsqlCommand(sql, Connection, Transaction) { CommandTimeout = CommandTimeout };
            foreach (var value in values) command.Parameters.Add(Parameter(value));
            return command;
        }

        public async Task RunAsync(string sql, CancellationToken cancellationToken, params object?[] values)
        {
            await using var command = Command(sql, values);
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        public async ValueTask DisposeAsync()
        {
            await Transaction.DisposeAsync().ConfigureAwait(false);
            await Connection.DisposeAsync().ConfigureAwait(false);
        }
    }
}
