using System.Net;
using System.Text.Json;
using MPAudit.Collector;
using MPAudit.Collector.Tests;
using MPAudit.Contracts;
using MPAudit.Tests;
using Npgsql;
using Xunit;
using static MPAudit.AspNetCore.Tests.Backend;

namespace MPAudit.AspNetCore.Tests;

public sealed class HoldTests : SearchTest
{
    private static string Person(string role, string name, string? tenant = "a") => Token([role], tenant, ("sub", name));
    private static readonly string Legal = Person("legal", "lara"), Lead = Person("lead", "omid"), Viewer = Person("viewer", "vera");

    private static object Body(object selector, bool platform = false) => new { platform, selector, caseReference = "C-1", reason = "a dispute", authority = "customer", reviewDate = "2027-06-30" };

    private static async Task<T> OkAsync<T>(Task<(HttpStatusCode Status, string Body)> answer, HttpStatusCode expected = HttpStatusCode.OK)
    {
        var (status, body) = await answer;
        Assert.True(status == expected, $"{status} {body}");
        return JsonSerializer.Deserialize<T>(body)!;
    }

    private static async Task RefusedAsync(Task<(HttpStatusCode Status, string Body)> answer, HttpStatusCode expected, string code)
    {
        var (status, body) = await answer;
        Assert.True(status == expected && body.Contains(code), $"expected {expected} {code}, got {status} {body}");
    }

    private static Task<AuditHoldResult> AskAsync(Backend backend, object selector) => OkAsync<AuditHoldResult>(backend.PostAsync("legal-holds", Body(selector), Legal), HttpStatusCode.Created);

    private static Task<(HttpStatusCode, string)> DecideAsync(Backend backend, AuditHold hold, string verb, string? token = null, string? note = "read it") =>
        backend.PostAsync($"legal-holds/{hold.Id}/{verb}", new { request = hold.Requests[^1].Id, note }, token ?? Lead);

    private static async Task<string> CoveredAsync(Backend backend, AuditHold hold, string? token = null) =>
        string.Join(",", (await OkAsync<AuditSearchPage>(backend.GetAsync($"legal-holds/{hold.Id}/events", token ?? Viewer))).Items.Select(item => item.Event.Data.Entity?.Id));

    /// <summary>The example of HLD 10.5: a disputed invoice, from the request to the release.</summary>
    [IntegrationFact]
    public async Task A_hold_goes_from_request_to_release_with_two_people_and_every_step_in_the_log()
    {
        const string Trace = "4bf92f3577b34da6a3ce929d0e0e4736";
        AuditEvent Billing(string type, string id, int minute, string? trace, string tenant = "a") => Event(id, minute, tenant, d => d with { Producer = "billing", Entity = new(type, id, 1), TraceId = trace });
        await Audit.StoreAsync(Billing("Invoice", "INV-1", 0, Trace), Billing("Payment", "PAY-1", 1, Trace), Billing("Invoice", "INV-2", 2, null), Billing("Invoice", "INV-1", 3, Trace, "b"));
        await using var backend = await StartAsync(Audit);
        var asked = await AskAsync(backend, new { producer = "billing", entityType = "Invoice", entityIds = new[] { "INV-1" }, includeRelated = true });
        var hold = asked.Hold;
        Assert.Equal((2, "requested", 1, "tenant:a", "lara", "C-1", new DateOnly(2027, 6, 30)), (asked.Matches, hold.State, hold.Version, hold.Scope, hold.Requests[0].RequestedBy, hold.CaseReference, hold.ReviewDate));
        Assert.Equal("PAY-1,INV-1", await CoveredAsync(backend, hold));

        hold = await OkAsync<AuditHold>(DecideAsync(backend, hold, "approve"));
        Assert.Equal(("active", "approved", "omid", "read it"), (hold.State, hold.Requests[0].Decision, hold.Requests[0].DecidedBy, hold.Requests[0].Note));
        // What arrives later is covered too.
        await Audit.StoreAsync(Billing("Invoice", "INV-1", 10, null));
        Assert.Equal("INV-1,PAY-1,INV-1", await CoveredAsync(backend, hold));

        // Another selector is not in force before it is approved, and not at all when it is rejected.
        var wider = new { selector = new { producer = "billing", entityType = "Invoice" }, reason = "all of them" };
        var changed = await OkAsync<AuditHoldResult>(backend.PostAsync($"legal-holds/{hold.Id}/change", wider, Legal));
        Assert.Equal(("change-requested", 3), (changed.Hold.State, changed.Matches));
        Assert.Equal("INV-1,PAY-1,INV-1", await CoveredAsync(backend, hold));
        hold = await OkAsync<AuditHold>(DecideAsync(backend, changed.Hold, "reject"));
        Assert.Equal(("active", "INV-1"), (hold.State, Assert.Single(hold.Selector.EntityIds!)));
        changed = await OkAsync<AuditHoldResult>(backend.PostAsync($"legal-holds/{hold.Id}/change", wider, Legal));
        hold = await OkAsync<AuditHold>(DecideAsync(backend, changed.Hold, "approve"));
        Assert.Equal("INV-1,INV-2,INV-1", await CoveredAsync(backend, hold));

        var end = new { reason = "settled", closingReference = "S-9" };
        hold = await OkAsync<AuditHold>(backend.PostAsync($"legal-holds/{hold.Id}/release", end, Legal));
        Assert.Equal("release-requested", hold.State);
        hold = await OkAsync<AuditHold>(DecideAsync(backend, hold, "reject"));
        Assert.Equal(("active", null), (hold.State, hold.ReleasedAt));
        hold = await OkAsync<AuditHold>(backend.PostAsync($"legal-holds/{hold.Id}/release", end, Legal));
        hold = await OkAsync<AuditHold>(DecideAsync(backend, hold, "approve"));
        Assert.Equal(("released", 10, 5), (hold.State, hold.Version, hold.Requests.Count));
        Assert.NotNull(hold.ReleasedAt);
        foreach (var verb in new[] { "change", "release" }) await RefusedAsync(backend.PostAsync($"legal-holds/{hold.Id}/{verb}", verb == "change" ? wider : end, Legal), HttpStatusCode.Conflict, "HOLD_STATE");

        var history = (await backend.HistoryAsync($"producer=mp-audit&entityType=LegalHold&entityId={hold.Id}")).Items;
        Assert.Equal(["released", "release-requested", "release-rejected", "release-requested", "change-approved", "change-requested", "change-rejected", "change-requested", "approved", "requested"],
            history.Select(item => item.Event.Data.Action["audit.hold.".Length..]));
        Assert.All(history, item => Assert.True(!item.Approximate && item.MissingBefore is null && PayloadHash.IsValid(item.Event) && item.Event.Data.RetentionClass == "legal"));
        Assert.Equal(("omid", "lara"), (history[0].Event.Data.Actor.SubjectId, history[1].Event.Data.Actor.SubjectId));
        // More people may search the log than may see the holds.
        Assert.DoesNotContain("C-1", (await backend.GetAsync("search?producer=mp-audit")).Body);
    }

    [IntegrationFact]
    public async Task A_hold_whose_review_date_has_come_is_told_once_and_stays()
    {
        await using var backend = await StartAsync(Audit);
        var (due, other) = ((await AskAsync(backend, new { actor = "s-1" })).Hold, (await AskAsync(backend, new { actor = "s-2" })).Hold);
        await OkAsync<AuditHold>(DecideAsync(backend, due, "approve"));
        // The other is not in force.
        await Audit.SqlAsync("UPDATE mpaudit.legal_holds SET review_date = (now() AT TIME ZONE 'UTC')::date");
        var holds = backend.Holds;
        Assert.Equal([0, 1], (await Task.WhenAll(holds.TellReviewsAsync(default), holds.TellReviewsAsync(default))).Order());
        Assert.Equal(0, await holds.TellReviewsAsync(default));
        Assert.Equal(1, await Audit.CountAsync($"mpaudit.alerts WHERE kind = 'hold-review' AND subject = '{due.Id}'"));
        var told = (await backend.HistoryAsync($"producer=mp-audit&entityType=LegalHold&entityId={due.Id}")).Items[0].Event;
        Assert.True(PayloadHash.IsValid(told));
        Assert.Equal(("audit.hold.review-due", "system"), (told.Data.Action, told.Data.Actor.Kind));
        Assert.Contains("\"active\"", (await backend.GetAsync($"legal-holds/{due.Id}", Viewer)).Body);
        // Another date is another review.
        await Audit.SqlAsync("UPDATE mpaudit.legal_holds SET review_date = review_date - 1");
        Assert.Equal(1, await holds.TellReviewsAsync(default));
        Assert.Equal(0, await Audit.CountAsync($"mpaudit.alerts WHERE subject = '{other.Id}'"));
    }

    [IntegrationFact]
    public async Task Nobody_decides_what_they_asked_for_and_nobody_approves_what_they_did_not_read()
    {
        await using var backend = await StartAsync(Audit);
        var hold = (await AskAsync(backend, new { actor = "s-1" })).Hold;
        await RefusedAsync(DecideAsync(backend, hold, "approve", Token(["legal", "lead"], "a", ("sub", "lara"))), HttpStatusCode.Forbidden, "HOLD_NEEDS_ANOTHER_PERSON");
        await RefusedAsync(DecideAsync(backend, hold, "reject", Token(["legal", "lead"], "a", ("sub", "lara"))), HttpStatusCode.Forbidden, "HOLD_NEEDS_ANOTHER_PERSON");
        foreach (var verb in new[] { "approve", "reject" }) await RefusedAsync(DecideAsync(backend, hold, verb, Person("legal", "somebody else")), HttpStatusCode.Forbidden, "");
        await RefusedAsync(DecideAsync(backend, hold, "reject", note: null), HttpStatusCode.BadRequest, "note");

        // The selector was changed after the approver had read it.
        var changed = await OkAsync<AuditHoldResult>(backend.PostAsync($"legal-holds/{hold.Id}/change", new { selector = new { actor = "s-2" }, reason = "wrong person" }, Legal));
        Assert.Equal(("requested", "s-2", "replaced"), (changed.Hold.State, changed.Hold.Selector.Actor, changed.Hold.Requests[0].Decision));
        await RefusedAsync(DecideAsync(backend, hold, "approve"), HttpStatusCode.Conflict, "HOLD_REQUEST_NOT_OPEN");

        // Two approvers at the same moment: one step, one event. The lock keeps the first in the middle of its step until the second has begun.
        Task<(HttpStatusCode, string)>[] both;
        await using (var connection = new NpgsqlConnection(Audit.Admin))
        {
            await connection.OpenAsync();
            await using var transaction = await connection.BeginTransactionAsync();
            await new NpgsqlCommand("SELECT id FROM mpaudit.legal_hold_requests FOR UPDATE", connection, transaction).ExecuteNonQueryAsync();
            both = [.. new[] { "omid", "nora" }.Select(name => DecideAsync(backend, changed.Hold, "approve", Person("lead", name)))];
            await Audit.UntilAsync("pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'", 2);
            await transaction.CommitAsync();
        }

        Assert.Equal([HttpStatusCode.OK, HttpStatusCode.Conflict], (await Task.WhenAll(both)).Select(answer => answer.Item1).Order());
        Assert.Equal(1, await Audit.CountAsync("mpaudit.events WHERE action = 'audit.hold.approved'"));

        // The database holds the rule on its own, and nothing that was decided can be rewritten or removed.
        async Task<string?> SqlAsync(string sql) => (await Assert.ThrowsAsync<PostgresException>(() => AuditHost.RunAsync(Audit.HoldConnection, "SET mpaudit.scopes = '{tenant:a}'; " + sql))).SqlState;
        var open = await OkAsync<AuditHold>(backend.PostAsync($"legal-holds/{hold.Id}/release", new { reason = "r", closingReference = "c" }, Legal));
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlAsync($"UPDATE mpaudit.legal_hold_requests SET decision = 'approved', decided_by = 'lara', decided_at = now() WHERE id = '{open.Requests[^1].Id}'"));
        foreach (var sql in new[]
        {
            "DELETE FROM mpaudit.legal_holds", "DELETE FROM mpaudit.legal_hold_requests", "UPDATE mpaudit.legal_hold_requests SET requested_by = 'x'", "UPDATE mpaudit.legal_holds SET reason = 'x'",
            "UPDATE mpaudit.events SET action = 'x'", "DELETE FROM mpaudit.events", "SELECT * FROM mpaudit.events", "SELECT * FROM mpaudit.quarantine",
        })
        {
            Assert.Equal((sql, "42501"), (sql, await SqlAsync(sql)));
        }
    }

    [IntegrationFact]
    public async Task A_hold_belongs_to_its_tenant()
    {
        await Audit.StoreAsync(Event("mine"), Event("theirs", 1, "b"), Event("platform", 2, null));
        await using var backend = await StartAsync(Audit);
        var hold = (await AskAsync(backend, new { from = "2026-01-01", to = "2026-07-01" })).Hold;
        Assert.Equal("mine", await CoveredAsync(backend, hold));
        foreach (var path in new[] { "", "/events" }) await RefusedAsync(backend.GetAsync($"legal-holds/{hold.Id}{path}", Person("viewer", "x", "b")), HttpStatusCode.NotFound, "HOLD_NOT_FOUND");
        await RefusedAsync(DecideAsync(backend, hold, "approve", Person("lead", "x", "b")), HttpStatusCode.NotFound, "HOLD_NOT_FOUND");
        await RefusedAsync(backend.PostAsync($"legal-holds/{hold.Id}/change", new { selector = new { actor = "x" }, reason = "r" }, Person("legal", "x", "b")), HttpStatusCode.NotFound, "HOLD_NOT_FOUND");
        Assert.Empty((await OkAsync<AuditHoldPage>(backend.GetAsync("legal-holds", Person("viewer", "x", "b")))).Items);

        // The platform needs its own role, and is never assumed.
        await RefusedAsync(backend.PostAsync("legal-holds", Body(new { from = "2026-01-01", to = "2026-07-01" }, platform: true), Legal), HttpStatusCode.NotFound, "HOLD_NOT_FOUND");
        var platform = await OkAsync<AuditHoldResult>(backend.PostAsync("legal-holds", Body(new { from = "2026-01-01", to = "2026-07-01" }, platform: true), Token(["legal", "platform-auditor"], "a")), HttpStatusCode.Created);
        Assert.Equal(("platform", 1), (platform.Hold.Scope, platform.Matches));
        await RefusedAsync(backend.GetAsync($"legal-holds/{platform.Hold.Id}", Viewer), HttpStatusCode.NotFound, "HOLD_NOT_FOUND");
        Assert.Equal("platform", await CoveredAsync(backend, platform.Hold, Token(["viewer", "platform-auditor"], "a")));
        // Of the two scopes such a caller has, a hold gets the one it names.
        Assert.Equal("tenant:a", (await OkAsync<AuditHoldResult>(backend.PostAsync("legal-holds", Body(new { from = "2026-01-01", to = "2026-07-01" }), Token(["legal", "platform-auditor"], "a")), HttpStatusCode.Created)).Hold.Scope);

        // The query and PostgreSQL each keep the tenants apart on their own. Here the query, with the policy of PostgreSQL switched off.
        await Audit.SqlAsync("ALTER POLICY keeper ON mpaudit.legal_holds USING (true)");
        await RefusedAsync(DecideAsync(backend, hold, "approve", Person("lead", "x", "b")), HttpStatusCode.NotFound, "HOLD_NOT_FOUND");
        await RefusedAsync(backend.GetAsync($"legal-holds/{hold.Id}", Person("viewer", "x", "b")), HttpStatusCode.NotFound, "HOLD_NOT_FOUND");
        await Audit.SqlAsync("ALTER POLICY keeper ON mpaudit.legal_holds USING (scope = ANY (nullif(current_setting('mpaudit.scopes', true), '')::text[]))");

        // And PostgreSQL alone: without a scope it shows no hold, and no request of one.
        await using var connection = new NpgsqlConnection(Audit.HoldConnection);
        await connection.OpenAsync();
        foreach (var (scopes, count) in new[] { ("", 0L), ("{tenant:b}", 0L), ("{tenant:a}", 2L) })
        {
            foreach (var table in new[] { "legal_holds", "legal_hold_requests" })
            {
                await new NpgsqlCommand($"SET mpaudit.scopes = '{scopes}'", connection).ExecuteNonQueryAsync();
                Assert.Equal((table, scopes, count), (table, scopes, await new NpgsqlCommand("SELECT count(*) FROM mpaudit." + table, connection).ExecuteScalarAsync()));
            }
        }
    }

    [IntegrationFact]
    public async Task Each_role_may_do_its_own_part_and_a_service_account_none()
    {
        await using var backend = await StartAsync(Audit, options => options.AddDimension("city", "cities", showUnknown: false));
        await Audit.StoreAsync(Event("ankara", change: d => With(d, ("city", "ankara"))), Event("izmir", 1, change: d => With(d, ("city", "izmir"))));
        var hold = (await AskAsync(backend, new { producer = "orders" })).Hold;
        string List = "legal-holds", One = $"legal-holds/{hold.Id}";
        foreach (var token in new[] { Legal, Lead, Viewer })
        {
            Assert.Single((await OkAsync<AuditHoldPage>(backend.GetAsync(List, token))).Items);
            await OkAsync<AuditHold>(backend.GetAsync(One, token));
        }

        foreach (var path in new[] { List, One, One + "/events" })
        {
            Assert.Equal(HttpStatusCode.Forbidden, (await backend.GetAsync(path, Token(["auditor"]))).Status);
            Assert.Equal(HttpStatusCode.Unauthorized, (await backend.GetAsync(path, "")).Status);
        }

        foreach (var token in new[] { Legal, Lead }) Assert.Equal(HttpStatusCode.Forbidden, (await backend.GetAsync(One + "/events", token)).Status);
        foreach (var token in new[] { Lead, Viewer, Token(["auditor"]) }) Assert.Equal(HttpStatusCode.Forbidden, (await backend.PostAsync(List, Body(new { producer = "orders" }), token)).Status);
        // The events of a hold are events: the dimensions of the caller apply.
        Assert.Equal("izmir", await CoveredAsync(backend, hold, Token(["viewer"], "a", ("cities", new[] { "izmir" }))));
        Assert.Equal("", await CoveredAsync(backend, hold));
        await RefusedAsync(backend.PostAsync(List, Body(new { producer = "orders" }), Token(["legal"], "a", ("sub", "service-account-x"), ("preferred_username", "service-account-web"), ("client_id", "web"))), HttpStatusCode.Forbidden, "PERSON_REQUIRED");
        Assert.Equal(1, await Audit.CountAsync("mpaudit.legal_holds"));
    }

    [IntegrationFact]
    public async Task A_step_and_its_event_are_stored_together_or_not_at_all()
    {
        await using var backend = await StartAsync(Audit);
        var hold = (await AskAsync(backend, new { actor = "s-1" })).Hold;
        await Audit.SqlAsync($"REVOKE INSERT ON mpaudit.events FROM {Audit.HoldRole}");
        Assert.Equal(HttpStatusCode.InternalServerError, (await DecideAsync(backend, hold, "approve")).Item1);
        Assert.Equal(HttpStatusCode.InternalServerError, (await backend.PostAsync("legal-holds", Body(new { actor = "x" }), Legal)).Status);
        Assert.Equal((1, 1, 1), (await Audit.CountAsync("mpaudit.legal_holds WHERE state = 'requested' AND version = 1"), await Audit.CountAsync("mpaudit.legal_holds"), await Audit.CountAsync("mpaudit.legal_hold_requests WHERE decision IS NULL")));
        await Audit.SqlAsync($"GRANT INSERT ON mpaudit.events TO {Audit.HoldRole}");
        await OkAsync<AuditHold>(DecideAsync(backend, hold, "approve"));
    }

    [IntegrationFact]
    public async Task Holds_are_listed_newest_first_and_by_what_needs_attention()
    {
        await using var backend = await StartAsync(Audit);
        List<Guid> ids = [];
        for (var i = 0; i < 5; i++) ids.Insert(0, (await AskAsync(backend, new { actor = "s-" + i })).Hold.Id);
        List<Guid> found = [];
        for (string? cursor = ""; cursor is not null;)
        {
            var page = await OkAsync<AuditHoldPage>(backend.GetAsync("legal-holds?limit=2" + (cursor == "" ? "" : "&cursor=" + cursor), Viewer));
            found.AddRange(page.Items.Select(hold => hold.Id));
            cursor = page.Next;
        }

        Assert.Equal(ids, found);
        async Task<AuditHold> FindAsync(Guid id) => await OkAsync<AuditHold>(backend.GetAsync($"legal-holds/{id}", Viewer));
        await OkAsync<AuditHold>(DecideAsync(backend, await FindAsync(ids[1]), "approve"));
        await OkAsync<AuditHold>(DecideAsync(backend, await FindAsync(ids[2]), "approve"));
        await Audit.SqlAsync($"UPDATE mpaudit.legal_holds SET review_date = current_date - 1 WHERE id IN ('{ids[0]}', '{ids[1]}')");
        Assert.Equal([ids[1], ids[2]], (await OkAsync<AuditHoldPage>(backend.GetAsync("legal-holds?state=active", Viewer))).Items.Select(hold => hold.Id));
        // A date that has passed changes nothing: the hold is in force until somebody releases it.
        var due = Assert.Single((await OkAsync<AuditHoldPage>(backend.GetAsync("legal-holds?reviewDue=true", Viewer))).Items);
        Assert.Equal((ids[1], "active"), (due.Id, due.State));
        foreach (var query in new[] { "state=open", "reviewDue=yes", "cursor=x", "tenant=b" }) Assert.Equal(HttpStatusCode.BadRequest, (await backend.GetAsync("legal-holds?" + query, Viewer)).Status);
    }

    [IntegrationFact]
    public async Task A_body_that_is_not_understood_is_refused()
    {
        await using var backend = await StartAsync(Audit, options => options.UseLegalHolds(holds => holds.MaxEntityIds = 2));
        static string With(string selector, string rest = "") => $$"""{"selector":{{selector}},"caseReference":"C","reason":"r","authority":"a","reviewDate":"2027-01-01"{{rest}}}""";
        foreach (var (body, field) in new[]
        {
            ("", "body"), ("[]", "body"), ("null", "body"), ("{}", "selector"), (With("{}"), "selector"), (With("null"), "selector"), (With("""{"includeRelated":true}"""), "selector"),
            (With("""{"entityType":"Order"}"""), "producer"), (With("""{"producer":"x","entityIds":["1"]}"""), "entity_type"), (With("""{"producer":"x","entityType":"y","entityIds":[]}"""), "entity_ids"),
            (With("""{"producer":"x","entityType":"y","entityIds":["1","2","3"]}"""), "entity_ids"), (With("""{"producer":"x","entityType":"y","entityIds":[null]}"""), "entity_ids"),
            (With("""{"producer":"x\u0000"}"""), "producer"), (With("""{"from":"2026-02-01","to":"2026-01-01"}"""), "to"), (With("""{"from":"yesterday"}"""), "selector"),
            // A misspelled field would make the hold cover more than was meant.
            (With("""{"producer":"x","entitytype":"y"}"""), "selector"), (With("""{"actor":"x"}""", ",\"tenant\":\"b\""), "tenant"), (With("""{"actor":"x"}""", ",\"reason\":\"again\""), "reason"),
            ("""{"selector":{"actor":"x"},"caseReference":"C","reason":"r","authority":"a"}""", "review_date"), ("""{"selector":{"actor":"x"},"caseReference":" ","reason":"r","authority":"a","reviewDate":"2027-01-01"}""", "case_reference"),
            (With("""{"actor":"x"}""", ",\"documentReference\":\"" + new string('x', 1_100_000) + "\""), "body"),
        })
        {
            var (status, answer) = await backend.PostAsync("legal-holds", body, Legal);
            Assert.True(status == HttpStatusCode.BadRequest && answer.Contains("INVALID_BODY") && answer.Contains($"\"{field}\""), $"{body[..Math.Min(body.Length, 200)]}: {status} {answer}");
        }

        await RefusedAsync(backend.PostAsync("legal-holds", With("""{"actor":"x"}"""), Legal, "text/plain"), HttpStatusCode.BadRequest, "JSON_REQUIRED");
        Assert.Equal(0, await Audit.CountAsync("mpaudit.legal_holds"));
        // A time without an offset is UTC, wherever the server stands.
        var hold = await OkAsync<AuditHoldResult>(backend.PostAsync("legal-holds", With("""{"from":"2026-06-01T00:00:00"}"""), Legal), HttpStatusCode.Created);
        Assert.Equal(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero), hold.Hold.Selector.From);
        foreach (var path in new[] { "legal-holds/x/approve", $"legal-holds/{Guid.NewGuid()}/approve" }) await RefusedAsync(backend.PostAsync(path, new { request = Guid.NewGuid() }, Lead), HttpStatusCode.NotFound, "HOLD_NOT_FOUND");
    }

    [IntegrationFact]
    public async Task Every_field_of_a_selector_narrows_it()
    {
        await Audit.StoreAsync(Event("other"), Event("7", 60, change: d => d with { Producer = "billing", Actor = new("user", "s-9", null, null), Entity = new("Invoice", "7", 3), TraceId = "4bf92f3577b34da6a3ce929d0e0e4736" }));
        await using var reader = new AuditReader(new() { ConnectionString = Audit.ReaderConnection });
        Task<long> CountAsync(string scope, AuditHoldSelector selector) => reader.CountAsync(new([scope], []), new(null, null, [], new()
        {
            Id = Guid.Empty, Scope = scope, State = "requested", Version = 1, Selector = selector, CaseReference = "", Reason = "", Authority = "", CreatedAt = Start, Requests = [],
        }), default);
        var from = Start.AddMinutes(30);
        foreach (var (selector, count) in new (AuditHoldSelector, long)[]
        {
            (new() { Producer = "billing" }, 1), (new() { Producer = "billing", EntityType = "Invoice" }, 1), (new() { Producer = "orders", EntityType = "Invoice" }, 0),
            (new() { Producer = "billing", EntityType = "Invoice", EntityIds = ["6", "7"] }, 1), (new() { Producer = "billing", EntityType = "Invoice", EntityIds = ["6"] }, 0), (new() { Actor = "s-9" }, 1),
            (new() { TraceId = "4bf92f3577b34da6a3ce929d0e0e4736" }, 1), (new() { From = from }, 1), (new() { To = from }, 1), (new() { From = Start, To = Start.AddMinutes(60) }, 1), (new() { From = Start }, 2),
        })
        {
            Assert.Equal((selector, count), (selector, await CountAsync("tenant:a", selector)));
        }

        Assert.Equal(0, await CountAsync("tenant:b", new() { From = Start }));
    }

    /// <summary>The number alone would tell that there are events of another city.</summary>
    [IntegrationFact]
    public async Task What_a_hold_covers_is_counted_like_a_search_of_the_caller_and_may_stay_unknown()
    {
        AuditEvent In(string id, string city) => Event(id, change: d => With(d, ("city", city)));
        await Audit.StoreAsync(In("1", "rome"), In("2", "oslo"), In("3", "oslo"));
        await using var backend = await StartAsync(Audit, options =>
        {
            options.AddDimension("city", "city_ids");
            options.QueryTimeout = TimeSpan.FromSeconds(2);
        });
        async Task<AuditHoldResult> AskInAsync(string city) => await OkAsync<AuditHoldResult>(backend.PostAsync("legal-holds", Body(new { producer = "orders" }), Token(["legal"], "a", ("sub", "lara"), ("city_ids", city))), HttpStatusCode.Created);
        Assert.Equal(1, (await AskInAsync("rome")).Matches);
        Assert.Equal(2, (await AskInAsync("oslo")).Matches);
        Assert.Equal(0, (await AskAsync(backend, new { producer = "orders" })).Matches);

        // Counting takes too long. The hold is there all the same.
        await using var connection = new NpgsqlConnection(Audit.Admin);
        await connection.OpenAsync();
        await using var transaction = await connection.BeginTransactionAsync();
        await new NpgsqlCommand("LOCK TABLE mpaudit.events_standard_202605 IN ACCESS EXCLUSIVE MODE", connection, transaction).ExecuteNonQueryAsync();
        var unknown = await AskInAsync("oslo");
        Assert.Equal((null, "requested"), (unknown.Matches, unknown.Hold.State));
    }

    [IntegrationFact]
    public async Task The_events_about_the_holds_need_a_retention_class_the_collector_has()
    {
        var refused = await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(Audit, options => options.UseLegalHolds(holds => holds.RetentionClass = "forever"), messaging: _ => { }));
        Assert.Contains("retention class 'forever'", refused.Message);
    }
}
