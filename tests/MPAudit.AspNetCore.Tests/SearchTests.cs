using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using MPAudit.Collector;
using MPAudit.Collector.Tests;
using MPAudit.Contracts;
using MPAudit.Tests;
using MPCore.Audit;
using MPCore.Security.AspNetCore;
using MPCore.Tenancy;
using Npgsql;
using Xunit;
using static MPAudit.AspNetCore.Tests.Backend;

namespace MPAudit.AspNetCore.Tests;

public abstract class SearchTest : HostedTest
{
    protected static readonly DateTimeOffset Start = new(2026, 5, 31, 23, 0, 0, TimeSpan.Zero);

    /// <summary>An event of tenant "a", one minute after the one with the number before.</summary>
    protected AuditEvent Event(string id, int minute = 0, string? tenant = "a", Func<AuditEventData, AuditEventData>? change = null) => Audit.Event(id, data =>
    {
        data = data with { Scope = tenant is null ? new(AuditEventScope.Platform, null) : new(AuditEventScope.Tenant, tenant) };
        return change?.Invoke(data) ?? data;
    }, Start.AddMinutes(minute));

    protected static AuditEventData With(AuditEventData data, params (string Name, string? Value)[] access) => data with { Access = access.ToDictionary(a => a.Name, a => a.Value) };
}

public sealed class AccessTests : SearchTest
{
    [IntegrationFact]
    public async Task A_caller_sees_the_events_of_their_own_tenant_and_the_platform_only_with_its_role()
    {
        await Audit.StoreAsync(Event("mine", 3), Event("theirs", 2, "b"), Event("platform", 1, null), Event("lookalike", 0, "a,platform"));
        await using var backend = await StartAsync(Audit);
        Assert.Equal("mine", await backend.FoundAsync());
        Assert.Equal("theirs", await backend.FoundAsync(token: Token(["auditor"], "b")));
        Assert.Equal("mine,platform", await backend.FoundAsync(token: Token(["auditor", "platform-auditor"])));
        Assert.Equal("platform", await backend.FoundAsync(token: Token(["auditor", "platform-auditor"], null)));
        Assert.Equal("lookalike", await backend.FoundAsync(token: Token(["auditor"], "a,platform")));
        Assert.Equal("", await backend.FoundAsync(token: Token(["auditor"], "{a,b}")));

        // Every way in has the same rule, and naming a tenant in the request changes nothing.
        var other = "producer=orders&entityType=Order&entityId=theirs";
        Assert.Empty((await backend.HistoryAsync(other)).Items);
        Assert.Single((await backend.HistoryAsync(other, Token(["auditor"], "b"))).Items);
        var (_, export) = await backend.GetAsync("export?from=2026-01-01&to=2027-01-01");
        Assert.Equal("mine", JsonSerializer.Deserialize<AuditEvent>(Assert.Single(export.Split('\n', StringSplitOptions.RemoveEmptyEntries)))!.Data.Entity!.Id);
    }

    [IntegrationFact]
    public async Task Without_a_token_a_role_or_a_tenant_nothing_is_answered()
    {
        await Audit.StoreAsync(Event("1"));
        await using var backend = await StartAsync(Audit);
        string[] paths = ["search", "history?producer=orders&entityType=Order&entityId=1", "export?from=2026-01-01&to=2027-01-01"];
        foreach (var path in paths)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await backend.GetAsync(path, "")).Status);
            Assert.Equal(HttpStatusCode.Forbidden, (await backend.GetAsync(path, Token(["user", "platform-auditor"]))).Status);
            var (status, body) = await backend.GetAsync(path, Token(["auditor"], null));
            Assert.Equal(HttpStatusCode.Forbidden, status);
            Assert.Contains("NO_READABLE_SCOPE", body);
            // Longer than any tenant MP Core can store.
            Assert.Equal((HttpStatusCode.Forbidden, HttpStatusCode.OK), ((await backend.GetAsync(path, Token(["auditor"], new('a', 129)))).Status, (await backend.GetAsync(path, Token(["auditor"], new('a', 128)))).Status));
            Assert.Equal(HttpStatusCode.OK, (await backend.GetAsync(path)).Status);
        }

        // A role holds only the operations it was given.
        Assert.Equal([HttpStatusCode.OK, HttpStatusCode.Forbidden, HttpStatusCode.Forbidden],
            await Task.WhenAll(paths.Select(async path => (await backend.GetAsync(path, Token(["searcher"]))).Status)));
    }

    [IntegrationFact]
    public async Task A_single_tenant_product_needs_no_tenant_in_the_token()
    {
        await Audit.StoreAsync(Event("mine", 0, "only"), Event("platform", 1, null));
        await using var backend = await StartAsync(Audit, options => options.SingleTenantId = "only", services => services.RemoveAll<ITenantContext>(), defaultTenant: "only");
        Assert.Equal("mine", await backend.FoundAsync(token: Token(["auditor"], null)));
    }

    [IntegrationFact]
    public async Task An_event_is_visible_when_every_dimension_agrees()
    {
        await Audit.StoreAsync(
            Event("ankara-public", 9, change: d => With(d, ("city", "ankara"), ("class", "public"))),
            Event("ankara-secret", 8, change: d => With(d, ("city", "ankara"), ("class", "secret"))),
            Event("izmir-public", 7, change: d => With(d, ("city", "izmir"), ("class", "public"))),
            Event("ankara-odd", 6, change: d => With(d, ("city", "ankara"), ("class", "unheard-of"))),
            Event("ankara-unclassified", 5, change: d => With(d, ("city", "ankara"))),
            Event("ankara-null", 4, change: d => With(d, ("city", "ankara"), ("class", null))),
            Event("nowhere", 3, change: d => With(d, ("class", "public"))));
        static string Caller(string? level, params string[] cities)
        {
            List<(string, object)> claims = [];
            if (cities.Length > 0) claims.Add(("cities", cities));
            if (level is not null) claims.Add(("clearance", level));
            return Token(["auditor"], "a", [.. claims]);
        }

        await using (var strict = await StartAsync(Audit, options => options.AddDimension("city", "cities").AddOrderedDimension("class", "clearance", ["public", "internal", "secret"])))
        {
            Assert.Equal("ankara-public", await strict.FoundAsync(token: Caller("internal", "ankara")));
            Assert.Equal("ankara-public,ankara-secret,izmir-public", await strict.FoundAsync(token: Caller("secret", "ankara", "izmir")));
            Assert.Equal("", await strict.FoundAsync(token: Caller("secret")));
            Assert.Equal("", await strict.FoundAsync(token: Caller(null, "ankara")));
            Assert.Equal("", await strict.FoundAsync(token: Caller("unheard-of", "ankara")));
            Assert.Empty((await strict.HistoryAsync("producer=orders&entityType=Order&entityId=izmir-public", Caller("secret", "ankara"))).Items);
            Assert.Single((await strict.GetAsync("export?from=2026-01-01&to=2027-01-01", Caller("internal", "ankara"))).Body.Split('\n', StringSplitOptions.RemoveEmptyEntries));
        }

        await using var open = await StartAsync(Audit, options => options.AddDimension("city", "cities").AddOrderedDimension("class", "clearance", ["public", "internal", "secret"], showUnknown: true));
        Assert.Equal("ankara-public,ankara-unclassified,ankara-null", await open.FoundAsync(token: Caller("public", "ankara")));
    }

    /// <summary>The database separates the tenants on its own, and so does the query: each is tested with the other one gone.</summary>
    [IntegrationFact]
    public async Task Either_of_the_two_tenant_checks_is_enough()
    {
        await Audit.StoreAsync(Event("mine"), Event("theirs", 1, "b"));
        async Task<long> CountAsync(string? scopes)
        {
            await using var connection = new NpgsqlConnection(Audit.ReaderConnection);
            await connection.OpenAsync();
            await using var transaction = await connection.BeginTransactionAsync();
            if (scopes is not null) await new NpgsqlCommand($"SET LOCAL mpaudit.scopes = '{scopes}'", connection, transaction).ExecuteNonQueryAsync();
            return (long)(await new NpgsqlCommand("SELECT count(*) FROM mpaudit.events", connection, transaction).ExecuteScalarAsync())!;
        }

        Assert.Equal((0, 0, 1, 2), (await CountAsync(null), await CountAsync(""), await CountAsync("{tenant:a}"), await CountAsync("{tenant:a,tenant:b}")));
        Assert.Equal(0, await CountAsync(null));

        await Audit.SqlAsync("ALTER POLICY reader ON mpaudit.events USING (true)");
        await using var backend = await StartAsync(Audit);
        Assert.Equal("mine", await backend.FoundAsync());
    }

    [IntegrationFact]
    public async Task The_reader_can_read_events_and_nothing_else()
    {
        await Audit.StoreAsync(Event("1"));
        foreach (var sql in new[]
        {
            "INSERT INTO mpaudit.events SELECT * FROM mpaudit.events", "UPDATE mpaudit.events SET action = 'x'", "DELETE FROM mpaudit.events", "DELETE FROM mpaudit.quarantine", "DELETE FROM mpaudit.digests", "UPDATE mpaudit.producers SET silent = false", "SELECT * FROM mpaudit.legal_holds",
            "SELECT * FROM mpaudit.identities", "SELECT * FROM mpaudit.\"events_standard_202605\"", "SELECT * FROM mpaudit.events_standard", "SELECT mpaudit.ensure_partition('standard', now())",
        })
        {
            Assert.Equal((sql, "42501"), (sql, (await Assert.ThrowsAsync<PostgresException>(() => AuditHost.RunAsync(Audit.ReaderConnection, sql))).SqlState));
        }
    }

    [IntegrationFact]
    public async Task A_host_that_cannot_protect_the_log_does_not_start()
    {
        async Task<string> Refused(Action<AuditApiOptions>? configure, Action<IServiceCollection>? services = null) =>
            (await Assert.ThrowsAsync<InvalidOperationException>(async () => await (await StartAsync(Audit, configure, services)).DisposeAsync())).Message;
        Assert.Contains("does not separate the tenants", await Refused(options => options.ConnectionString = Audit.Admin));
        Assert.Contains("holdRole", await Refused(options => options.UseLegalHolds(holds => holds.ConnectionString = Audit.Admin)));
        Assert.Contains("AddMPCoreTenancyFromClaim", await Refused(null, services => services.RemoveAll<ITenantContext>()));
        Assert.Contains("AddMPCoreAudit", await Refused(null, services => services.RemoveAll<IAuditReadRecorder>()));
        await Audit.SqlAsync("DELETE FROM mpaudit.schema_versions WHERE version >= 4");
        Assert.Contains("schema version 3", await Refused(null));
    }
}

public sealed class QueryTests : SearchTest
{
    [IntegrationFact]
    public async Task Events_come_newest_first_page_by_page_unchanged_and_each_once()
    {
        // Several in the same instant, so that a page can end between them, and over the edge of a month.
        var events = Enumerable.Range(0, 95).Select(i => Event(i.ToString(), i / 10 * 20)).ToArray();
        await Audit.StoreAsync(events);
        await using var backend = await StartAsync(Audit);
        List<AuditSearchItem> found = [];
        string? cursor = null;
        var pages = 0;
        do
        {
            var page = await backend.SearchAsync("limit=7" + (cursor is null ? "" : "&cursor=" + cursor));
            found.AddRange(page.Items);
            cursor = page.Next;
            pages++;
        }
        while (cursor is not null);

        Assert.Equal(14, pages);
        Assert.Equal(events.OrderByDescending(e => e.Time).ThenByDescending(e => Guid.Parse(e.Id).ToString(), StringComparer.Ordinal).Select(e => e.Id), found.Select(item => item.Event.Id));
        Assert.All(found, item => Assert.True(PayloadHash.IsValid(item.Event)));
        Assert.EndsWith("\"next\":null}", (await backend.GetAsync("search?limit=95")).Body);
        Assert.Equal(50, (await backend.SearchAsync()).Items.Count);
    }

    /// <summary>Whether a page costs as much as the page, or as much as the log. Counted by PostgreSQL, because a time says little.</summary>
    [IntegrationFact]
    public async Task A_page_of_a_large_log_reads_only_a_page()
    {
        await Audit.StoreAsync(Event("tenant"), Event("platform", 0, null));
        await Audit.SqlAsync("""
            INSERT INTO mpaudit.events (source, event_id, event_time, producer, scope, retention_class, category, module, action, outcome, actor_kind, event)
                SELECT source, gen_random_uuid(), event_time - n * interval '10 seconds', producer, scope, retention_class, category, module, action, outcome, actor_kind, event
                FROM mpaudit.events, generate_series(1, 30000) n;
            ANALYZE mpaudit.events;
            SELECT pg_stat_reset();
            """);
        await using (var backend = await StartAsync(Audit))
        {
            foreach (var token in new[] { Token(["auditor"]), Token(["auditor", "platform-auditor"]) })
            {
                var first = await backend.SearchAsync("limit=50", token);
                var second = await backend.SearchAsync("limit=50&cursor=" + first.Next, token);
                Assert.Equal((50, 50), (first.Items.Count, second.Items.Count));
            }
        }

        // PostgreSQL adds up what a connection did when it ends.
        const string Read = "SELECT coalesce(sum(seq_tup_read + idx_tup_fetch), 0)::bigint FROM pg_stat_user_tables WHERE relname LIKE 'events%'";
        for (var end = DateTime.UtcNow.AddSeconds(10); await Audit.ScalarAsync<long>(Read) == 0 && DateTime.UtcNow < end;) await Task.Delay(100);
        Assert.InRange(await Audit.ScalarAsync<long>(Read), 200, 2000);
    }

    [IntegrationFact]
    public async Task Every_filter_narrows_the_search()
    {
        await Audit.StoreAsync(Event("other", 0), Event("7", 60, change: d => d with
        {
            Producer = "billing", Category = AuditCategories.Action, Module = "Billing", Action = "invoice.issue", Outcome = AuditOutcomes.Rejected,
            Actor = new("user", "s-9", "app", null), Entity = new("Invoice", "7", 3), TraceId = "4bf92f3577b34da6a3ce929d0e0e4736",
        }));
        await using var backend = await StartAsync(Audit);
        foreach (var filter in new[]
        {
            "producer=billing", "category=action", "module=Billing", "action=invoice.issue", "outcome=rejected", "actor=s-9", "client=app", "entityType=Invoice", "entityType=Invoice&entityId=7",
            "traceId=4bf92f3577b34da6a3ce929d0e0e4736", "from=2026-06-01", "from=2026-06-01T00:00:00Z", "from=2026-06-01T03:00:00%2B03:00", "from=2026-05-31T23:00:00.001Z&to=2026-06-02",
        })
        {
            Assert.Equal((filter, "7"), (filter, await backend.FoundAsync(filter)));
        }

        Assert.Equal("other", await backend.FoundAsync("to=2026-06-01"));
        Assert.Equal("", await backend.FoundAsync("producer=billing&actor=s-1"));
        Assert.Equal("", await backend.FoundAsync("actor=" + Uri.EscapeDataString("' OR true --")));
    }

    [IntegrationFact]
    public async Task A_request_that_is_not_understood_is_refused_and_not_answered_with_more()
    {
        await using var backend = await StartAsync(Audit);
        static string Cursor(string json) => "search?cursor=" + System.Buffers.Text.Base64Url.EncodeToString(System.Text.Encoding.UTF8.GetBytes(json));
        foreach (var (path, field) in new[]
        {
            (Cursor("""{"Time":"2026-01-01T00:00:00Z","Source":null,"Id":"0197a3c0-0000-7000-8000-000000000000"}"""), "cursor"),
            (Cursor("""{"Time":"2026-01-01T00:00:00Z","Source":"\u0000","Id":"0197a3c0-0000-7000-8000-000000000000"}"""), "cursor"),
            (Cursor("""{"Time":"2026-01-01T00:00:00+03:00","Source":"x","Id":"0197a3c0-0000-7000-8000-000000000000"}"""), "cursor"),
            ("search?entitytipe=Order", "entitytipe"), ("search?tenant=b", "tenant"), ("search?actor=1&actor=2", "actor"), ("search?actor=", "actor"), ("search?actor=a%00b", "actor"),
            ("search?actor=" + new string('x', 501), "actor"), ("search?category=changes", "category"), ("search?outcome=ok", "outcome"), ("search?entityId=7", "entity_type"),
            ("search?from=yesterday", "from"), ("search?from=2026-06-01T03:00:00+03:00", "from"), ("search?from=2026-06-02&to=2026-06-01", "to"), ("search?limit=0", "limit"), ("search?limit=201", "limit"),
            ("search?cursor=%25", "cursor"), ("search?cursor=bnVsbA", "cursor"), ("search?cursor=e30", "cursor"), ("search?%3Cscript%3E=1", "query"),
            ("history?entityType=Order&entityId=1", "producer"), ("history?producer=orders&entityId=1", "entity_type"), ("history?producer=orders&entityType=Order", "entity_id"),
            ("export?to=2026-06-01", "from"), ("export?from=2026-06-01", "to"), ("export?from=2026-01-01&to=2027-01-01&limit=5", "limit"),
        })
        {
            var (status, body) = await backend.GetAsync(path);
            Assert.True(status == HttpStatusCode.BadRequest && body.Contains("INVALID_QUERY") && body.Contains($"\"{field}\""), $"{path}: {status} {body}");
        }
    }

    [IntegrationFact]
    public async Task The_history_of_a_record_follows_its_versions_and_shows_where_one_is_missing()
    {
        AuditEvent Version(long? version, int minute, string name, string producer = "orders") => Event("1", minute, change: d => d with { Producer = producer, Action = name, Entity = new("Order", "1", version) });
        await Audit.StoreAsync(
            Version(4, 1, "v4"), Version(5, 9, "v5"), Version(6, 3, "v6-clock-behind"), Version(null, 10, "after-v6"), Version(9, 20, "v9"), Version(11, 21, "v11"), Version(null, 0, "before-all"),
            Version(7, 5, "of-another-service", "billing"), Event("2", 5));
        await using var backend = await StartAsync(Audit);
        const string Record = "producer=orders&entityType=Order&entityId=1";
        var whole = await backend.HistoryAsync(Record);
        Assert.Equal(["v11", "v9", "after-v6", "v6-clock-behind", "v5", "v4", "before-all"], whole.Items.Select(item => item.Event.Data.Action));
        Assert.Equal([new AuditVersionRange(10, 10), new AuditVersionRange(7, 8), null, null, null, null, null], whole.Items.Select(item => item.MissingBefore));
        Assert.Equal([false, false, true, false, false, false, true], whole.Items.Select(item => item.Approximate));

        List<AuditHistoryItem> paged = [];
        for (string? cursor = ""; cursor is not null;)
        {
            var page = await backend.HistoryAsync($"{Record}&limit=1" + (cursor == "" ? "" : "&cursor=" + cursor));
            paged.Add(Assert.Single(page.Items));
            cursor = page.Next;
        }

        Assert.Equal(whole.Items.Select(item => (item.Event.Id, item.MissingBefore)), paged.Select(item => (item.Event.Id, item.MissingBefore)));
    }

    [IntegrationFact]
    public async Task A_slow_query_and_a_database_that_is_away_are_answered_as_such()
    {
        await using var backend = await StartAsync(Audit, options => options.QueryTimeout = TimeSpan.FromMilliseconds(300));
        await using (var connection = new NpgsqlConnection(Audit.Admin))
        {
            await connection.OpenAsync();
            await using var transaction = await connection.BeginTransactionAsync();
            await new NpgsqlCommand("LOCK TABLE mpaudit.events IN ACCESS EXCLUSIVE MODE", connection, transaction).ExecuteNonQueryAsync();
            var (status, body) = await backend.GetAsync("search");
            Assert.True(status == HttpStatusCode.GatewayTimeout && body.Contains("QUERY_TOO_SLOW"), $"{status} {body}");
        }

        await Audit.TakeDatabaseAwayAsync();
        foreach (var _ in Enumerable.Range(0, 3))
        {
            var (status, body) = await backend.GetAsync("search");
            Assert.True(status == HttpStatusCode.ServiceUnavailable && body.Contains("AUDIT_DATABASE_UNAVAILABLE"), $"{status} {body}");
        }

        // The first request after a restart of PostgreSQL finds only connections that died with it.
        await Audit.GiveDatabaseBackAsync();
        foreach (var path in new[] { "search", "legal-holds" })
        {
            var token = Token(["auditor", "viewer"]);
            Assert.Equal((path, HttpStatusCode.OK), (path, (await backend.GetAsync(path, token)).Status));
            await Audit.TakeDatabaseAwayAsync();
            await Audit.GiveDatabaseBackAsync();
            Assert.Equal((path, HttpStatusCode.OK), (path, (await backend.GetAsync(path, token)).Status));
        }

        await Audit.TakeDatabaseAwayAsync();
        // A business backend starts without the audit database.
        await using var second = await StartAsync(Audit);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await second.GetAsync("search")).Status);
        await Audit.GiveDatabaseBackAsync();
        Assert.Equal(HttpStatusCode.OK, (await second.GetAsync("search")).Status);
    }
}

public sealed class SilentDatabaseTests : SearchTest
{
    /// <summary>A server that lost its power closes no connection. Neither a new nor a pooled one may wait for it forever.</summary>
    [IntegrationFact]
    public async Task A_database_that_falls_silent_does_not_hold_a_search_forever()
    {
        await Audit.StoreAsync(Event("1"));
        var target = new NpgsqlConnectionStringBuilder(Audit.ReaderConnection);
        var (host, port) = (target.Host!, target.Port);
        using var stop = new CancellationTokenSource();
        using var silent = new ManualResetEventSlim();
        using var relay = new TcpListener(IPAddress.Loopback, 0);
        relay.Start();
        _ = Task.Run(async () =>
        {
            while (true)
            {
                var near = await relay.AcceptTcpClientAsync(stop.Token);
                var far = new TcpClient();
                await far.ConnectAsync(host, port, stop.Token);
                _ = PumpAsync(near.GetStream(), far.GetStream());
                _ = PumpAsync(far.GetStream(), near.GetStream());
            }
        });
        async Task PumpAsync(Stream from, Stream to)
        {
            var buffer = new byte[8192];
            while (await from.ReadAsync(buffer, stop.Token) is var read and > 0)
            {
                if (!silent.IsSet) await to.WriteAsync(buffer.AsMemory(0, read), stop.Token);
            }
        }

        (target.Host, target.Port, target.Timeout) = ("127.0.0.1", ((IPEndPoint)relay.LocalEndpoint).Port, 3);
        await using var backend = await StartAsync(Audit, options => (options.ConnectionString, options.QueryTimeout) = (target.ConnectionString, TimeSpan.FromSeconds(1)));
        Assert.Equal("1", await backend.FoundAsync());
        silent.Set();
        var answers = await Task.WhenAll(backend.GetAsync("search"), backend.GetAsync("search")).WaitAsync(TimeSpan.FromSeconds(20));
        Assert.All(answers, answer => Assert.Equal(HttpStatusCode.ServiceUnavailable, answer.Status));
        silent.Reset();
        Assert.Equal("1", await backend.FoundAsync());
        await stop.CancelAsync();
    }
}

public sealed class RecordedReadTests : SearchTest
{
    private const string Year = "from=2026-01-01&to=2027-01-01";

    /// <summary>The search of the log is found in the log: recorded, sent by the relay, collected, searched.</summary>
    [IntegrationFact]
    public async Task Whoever_searches_the_log_of_all_services_is_in_it_too()
    {
        await using var orders = await Service.CreateAsync(Audit.Product);
        await using var backend = await StartAsync(Audit, messaging: collector => collector.AddProducer(orders.Name, ["Order"]));
        await Service.PlaceAsync(await orders.StartAsync(), new PlaceOrder("42"));
        var only = Token(["auditor"], "only");
        await Audit.UntilAsync("mpaudit.events", 2);
        Assert.Equal("42,42", await backend.FoundAsync("entityType=Order&entityId=42", only));
        await backend.GetAsync("search", Token(["auditor", "platform-auditor"], null));

        await Audit.UntilAsync("mpaudit.events", 4);
        var read = Assert.Single((await backend.SearchAsync("category=read", only)).Items).Event;
        Assert.Equal(("backend", "audit.search", "auditor-1", "web", "42", "2"),
            (read.Data.Producer, read.Data.Action, read.Data.Actor.SubjectId, read.Data.Actor.ClientId, read.Data.Metadata["query.entityId"], read.Data.Metadata["events"]));
        Assert.Equal(1, await Audit.CountAsync("mpaudit.events WHERE scope = 'platform' AND action = 'audit.search'"));
        Assert.Equal(0, await Audit.CountAsync("mpaudit.quarantine"));
    }

    [IntegrationFact]
    public async Task Without_its_record_no_data_is_returned()
    {
        await Audit.StoreAsync(Event("secret"));
        await using var backend = await StartAsync(Audit, services: services => services.AddSingleton<IAuditReadRecorder, Recorder>());
        foreach (var path in new[] { "search", "history?producer=orders&entityType=Order&entityId=secret", "export?" + Year })
        {
            var (status, body) = await backend.GetAsync(path);
            Assert.Equal(HttpStatusCode.InternalServerError, status);
            Assert.DoesNotContain("secret", body);
        }

        // Too many records of this host itself wait to be sent. That passes, so it is no defect.
        await using var full = await StartAsync(Audit, services: services => services.AddSingleton<IAuditCapacity, NoRoom>());
        foreach (var path in new[] { "search", "history?producer=orders&entityType=Order&entityId=secret", "export?" + Year })
        {
            var (status, body) = await full.GetAsync(path);
            Assert.True(status == HttpStatusCode.ServiceUnavailable && body.Contains("AUDIT_BACKLOG_FULL") && !body.Contains("secret"), $"{status} {body}");
        }

        await using var silent = await StartAsync(Audit, options => options.RecordReads = false, services => services.RemoveAll<IAuditReadRecorder>());
        Assert.Equal("secret", await silent.FoundAsync());
    }

    [IntegrationFact]
    public async Task An_export_holds_every_event_oldest_first_and_leaves_a_start_and_an_end()
    {
        await Audit.StoreAsync([.. Enumerable.Range(0, 120).Select(i => Event(i.ToString(), i)), Event("late", 0, change: d => d with { Reason = "line\nbreak" })]);
        var recorder = new Recorder { Fails = false };
        await using var backend = await StartAsync(Audit, options => options.MaxExportEvents = 120, services => services.AddSingleton<IAuditReadRecorder>(recorder));
        var (tooLarge, reason) = await backend.GetAsync("export?" + Year);
        Assert.True(tooLarge == HttpStatusCode.UnprocessableEntity && reason.Contains("EXPORT_TOO_LARGE"), $"{tooLarge} {reason}");
        Assert.Empty(recorder.Records);

        var (_, body) = await backend.GetAsync("export?from=2026-05-31T23:01:00Z&to=2027-01-01");
        var lines = body.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(line => JsonSerializer.Deserialize<AuditEvent>(line)!).ToList();
        Assert.Equal(Enumerable.Range(1, 119).Select(i => i.ToString()), lines.Select(e => e.Data.Entity!.Id));
        Assert.All(lines, e => Assert.True(PayloadHash.IsValid(e)));
        Assert.Equal(["start 119", "Succeeded 119"], recorder.Records);
        var (_, two) = await backend.GetAsync("export?from=2026-05-31T23:00:00Z&to=2026-05-31T23:01:00Z");
        Assert.Equal(3, two.Split('\n').Length);
    }

    /// <summary>A file that ends early must not look complete, and the record says how far it came.</summary>
    [IntegrationFact]
    public async Task An_export_that_breaks_off_ends_in_an_error_and_is_recorded_as_failed()
    {
        var filler = new string('x', 100_000);
        await Audit.StoreAsync([.. Enumerable.Range(0, 200).Select(i => Event(i.ToString(), i, change: d => d with { Reason = filler }))]);
        var recorder = new Recorder { Fails = false };
        await using var backend = await StartAsync(Audit, services: services => services.AddSingleton<IAuditReadRecorder>(recorder));
        using var client = new HttpClient { BaseAddress = backend.Address };
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", Token(["auditor"]));
        using var response = await client.GetAsync("/v1/audit/export?" + Year, HttpCompletionOption.ResponseHeadersRead);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        await using var body = await response.Content.ReadAsStreamAsync();
        await body.ReadExactlyAsync(new byte[1000]);
        await Audit.TakeDatabaseAwayAsync();
        // An error, or silence: macOS may lose the reset of a connection whose receiver is behind. Never a normal end.
        using var patience = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var end = await Assert.ThrowsAnyAsync<Exception>(() => body.CopyToAsync(Stream.Null, patience.Token));
        Assert.True(end is IOException or OperationCanceledException, end.ToString());

        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (recorder.Records.Count < 2 && DateTime.UtcNow < deadline) await Task.Delay(50);
        Assert.Equal("start 200", recorder.Records.First());
        Assert.StartsWith("Failed ", recorder.Records.Last());
        Assert.InRange(int.Parse(recorder.Records.Last()[7..]), 1, 199);
    }

    private sealed class NoRoom : IAuditCapacity
    {
        public AuditCapacity Current => AuditCapacity.GapRecordsOnly;
    }

    private sealed class Recorder : IAuditReadRecorder
    {
        public bool Fails { get; init; } = true;
        public ConcurrentQueue<string> Records { get; } = [];

        public ValueTask RecordReadAsync(string module, string action, string? entityType, string? entityId, IReadOnlyDictionary<string, string>? metadata, CancellationToken cancellationToken) =>
            Fails ? throw new TimeoutException("no record") : ValueTask.CompletedTask;

        public ValueTask<AuditReadAttempt> StartReadAsync(string module, string action, string? entityType, string? entityId, IReadOnlyDictionary<string, string>? metadata, CancellationToken cancellationToken)
        {
            if (Fails) throw new TimeoutException("no record");
            Records.Enqueue("start " + metadata!["events"]);
            return ValueTask.FromResult(new AuditReadAttempt(Guid.NewGuid(), module, action, entityType, entityId));
        }

        public ValueTask CompleteReadAsync(AuditReadAttempt attempt, AuditOutcome outcome, AuditFailure? failure, IReadOnlyDictionary<string, string>? metadata, CancellationToken cancellationToken)
        {
            Records.Enqueue($"{outcome} {metadata!["events"]}");
            return ValueTask.CompletedTask;
        }
    }
}

public sealed class ApiOptionsTests
{
    [Fact]
    public void Options_that_cannot_work_are_refused()
    {
        static void Refused<T>(Action<AuditApiOptions> change) where T : Exception
        {
            var options = new AuditApiOptions { ConnectionString = "Host=x" }.AllowRole("auditor", AuditOperations.Search);
            options.Validate();
            Assert.ThrowsAny<T>(() => { change(options); options.Validate(); });
        }

        Refused<ArgumentException>(o => o.ConnectionString = "");
        Refused<ArgumentException>(o => o.SingleTenantId = " ");
        Refused<ArgumentException>(o => o.QueryTimeout = TimeSpan.Zero);
        Refused<ArgumentException>(o => o.MaxExportEvents = 0);
        Refused<ArgumentException>(o => o.AddDimension("city", "cities").AddDimension("city", "towns"));
        Refused<ArgumentException>(o => o.AddOrderedDimension("class", "clearance", []));
        Refused<ArgumentException>(o => o.AddOrderedDimension("class", "clearance", ["a", "a"]));
        Assert.Throws<InvalidOperationException>(() => new AuditApiOptions { ConnectionString = "Host=x" }.Validate());

        // The token of a caller must not cross a network in the clear.
        Refused<ArgumentException>(o => o.AskHistoryOwner("orders", new("http://orders.internal/permission")));
        Refused<ArgumentException>(o => o.AskHistoryOwner("orders", new("/permission", UriKind.Relative)));
        Refused<ArgumentException>(o => o.AskHistoryOwner("orders", new("https://orders.internal/permission")).HistoryByRoleOnly("orders"));
        static void Holds(AuditHoldOptions h) => (h.ConnectionString, h.Product, h.RetentionClass) = ("Host=x", "shop", "legal");
        Refused<InvalidOperationException>(o => o.AllowRole("legal", AuditOperations.RequestHolds));
        Refused<InvalidOperationException>(o => o.UseLegalHolds(Holds));
        Refused<InvalidOperationException>(o => o.UseLegalHolds(Holds).AllowRole("legal", AuditOperations.RequestHolds));
        Refused<ArgumentException>(o => o.UseLegalHolds(h => { Holds(h); h.RetentionClass = ""; }).AllowRole("legal", AuditOperations.RequestHolds | AuditOperations.ApproveHolds));
    }
}
