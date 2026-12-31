using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using MPAudit.Collector;
using MPAudit.Collector.Tests;
using MPAudit.Contracts;
using MPAudit.Tests;
using Npgsql;
using Xunit;
using static MPAudit.AspNetCore.Tests.Backend;

namespace MPAudit.AspNetCore.Tests;

public sealed class CsvTests : SearchTest
{
    [IntegrationFact]
    public async Task An_export_opens_in_a_spreadsheet_and_runs_nothing_there()
    {
        await Audit.StoreAsync(
            Event("1", 0, change: d => d with { TraceId = "4bf92f3577b34da6a3ce929d0e0e4736", Changes = [new("City", "İzmir", "say \"hi\", now")], Metadata = new Dictionary<string, string> { ["a"] = "b" } }),
            Event("=1+1", 1, change: d => d with { Reason = "line\r\nbreak", Entity = new("Order", "=1+1", null) }),
            Event("@x", 2, change: d => d with { Reason = "-2", Actor = new("user", "+s", null, null) }),
            Event("theirs", 3, "b"));
        await using var backend = await StartAsync(Audit);
        var (status, body) = await backend.GetAsync("export?from=2026-01-01&to=2027-01-01&format=csv");
        Assert.Equal(HttpStatusCode.OK, status);
        var ids = (await backend.SearchAsync()).Items.Reverse().Select(item => item.Event.Id).ToArray();
        const string Tail = ",Orders,change,Updated,succeeded,tenant,a,user,";
        Assert.Equal(
            "time,producer,module,category,action,outcome,scope,tenantId,actorKind,actorSubjectId,actorClientId,actorProcess,entityType,entityId,entityVersion,changes,failureDomain,failureCode,reason,metadata,traceId,eventId\r\n"
            + $"2026-05-31T23:00:00Z,orders{Tail}s-1,web,,Order,1,1,\"[{{\"\"name\"\":\"\"City\"\",\"\"before\"\":\"\"İzmir\"\",\"\"after\"\":\"\"say \\\"\"hi\\\"\", now\"\"}}]\",,,,\"{{\"\"a\"\":\"\"b\"\"}}\",4bf92f3577b34da6a3ce929d0e0e4736,{ids[0]}\r\n"
            + $"2026-05-31T23:01:00Z,orders{Tail}s-1,web,,Order,'=1+1,,,,,\"line\r\nbreak\",,,{ids[1]}\r\n"
            + $"2026-05-31T23:02:00Z,orders{Tail}'+s,,,Order,'@x,1,,,,'-2,,,{ids[2]}\r\n", body);

        // Read as text, the byte order mark is gone. Excel needs it.
        using var client = new HttpClient { BaseAddress = backend.Address };
        client.DefaultRequestHeaders.Authorization = new("Bearer", Token(["auditor"]));
        using var raw = await client.GetAsync("/v1/audit/export?from=2026-01-01&to=2027-01-01&format=csv");
        Assert.Equal([0xEF, 0xBB, 0xBF, (byte)'t'], (await raw.Content.ReadAsByteArrayAsync())[..4]);
        Assert.Equal(("text/csv", "audit.csv"), (raw.Content.Headers.ContentType!.MediaType, raw.Content.Headers.ContentDisposition!.FileName!.Trim('"')));

        Assert.StartsWith("{", (await backend.GetAsync("export?from=2026-01-01&to=2027-01-01&format=ndjson")).Body);
        Assert.Equal(HttpStatusCode.BadRequest, (await backend.GetAsync("export?from=2026-01-01&to=2027-01-01&format=xlsx")).Status);
    }
}

public sealed class QuarantineTests : SearchTest
{
    private async Task RefuseAsync(string destination, string reason, byte[] body, bool again = false)
    {
        await using var store = new AuditStore(Audit.CollectorConnection);
        await store.QuarantineAsync(new(destination, body), reason, "why", default);
        if (again) await store.QuarantineAsync(new(destination, body), reason, "why", default);
    }

    [IntegrationFact]
    public async Task Refused_messages_are_shown_to_the_platform_only()
    {
        await RefuseAsync("x.audit.v1.orders", QuarantineReasons.Malformed, "{\"tenant\":\"b\"}"u8.ToArray());
        await RefuseAsync("x.audit.v1.orders", QuarantineReasons.InvalidScope, [0xFF, 0x00]);
        await RefuseAsync("x.audit.v1.billing", QuarantineReasons.Malformed, [], again: true);
        var both = Token(["operator", "platform-auditor"], null);
        await using var backend = await StartAsync(Audit);
        async Task<AuditQuarantinePage> ListAsync(string query)
        {
            var (status, body) = await backend.GetAsync("quarantine?" + query, both);
            Assert.True(status == HttpStatusCode.OK, body);
            return JsonSerializer.Deserialize<AuditQuarantinePage>(body)!;
        }

        var all = await ListAsync("");
        Assert.Equal([("x.audit.v1.billing", "malformed", 0), ("x.audit.v1.orders", "invalid-scope", 2), ("x.audit.v1.orders", "malformed", 14)], all.Items.Select(item => (item.Destination, item.Reason, item.Size)));
        Assert.All(all.Items, item => Assert.True(item is { Text: null, Base64: null, Detail: "why" }));
        Assert.Equal(2, (await ListAsync("destination=x.audit.v1.orders")).Items.Count);
        Assert.Equal(2, (await ListAsync("reason=malformed")).Items.Count);
        Assert.Equal(3, (await ListAsync("from=2026-01-01")).Items.Count);
        Assert.Empty((await ListAsync("to=2026-01-01")).Items);
        var first = await ListAsync("limit=2");
        Assert.Equal(all.Items, [.. first.Items, .. (await ListAsync("limit=2&cursor=" + first.Next)).Items]);

        var text = JsonSerializer.Deserialize<AuditQuarantineItem>((await backend.GetAsync("quarantine/" + all.Items[2].Id, both)).Body)!;
        var bytes = JsonSerializer.Deserialize<AuditQuarantineItem>((await backend.GetAsync("quarantine/" + all.Items[1].Id, both)).Body)!;
        Assert.Equal(("{\"tenant\":\"b\"}", null, null, "/wA="), (text.Text, text.Base64, bytes.Text, bytes.Base64));

        foreach (var path in new[] { "quarantine", "quarantine/" + all.Items[2].Id })
        {
            Assert.Equal(HttpStatusCode.Forbidden, (await backend.GetAsync(path, Token(["auditor", "platform-auditor"]))).Status);
            var (status, body) = await backend.GetAsync(path, Token(["operator"]));
            Assert.True(status == HttpStatusCode.Forbidden && body.Contains("PLATFORM_ROLE_REQUIRED"), $"{status} {body}");
        }

        foreach (var path in new[] { "quarantine/999999", "quarantine/x", "quarantine/-1" }) Assert.Equal(HttpStatusCode.NotFound, (await backend.GetAsync(path, both)).Status);
        foreach (var path in new[] { "quarantine?producer=x", "quarantine?cursor=x", "quarantine?from=x", "quarantine?from=2026-02-01&to=2026-01-01", "quarantine/1?x=1" }) Assert.Equal(HttpStatusCode.BadRequest, (await backend.GetAsync(path, both)).Status);
        Assert.Equal(1, await Audit.BusinessCountAsync("audit.entries WHERE \"Action\" = 'audit.quarantine' AND \"Metadata\"::text LIKE '%path.id%" + all.Items[2].Id + "%'"));

        await using var single = await StartAsync(Audit, options => options.SingleTenantId = "only", defaultTenant: "only");
        Assert.Equal(HttpStatusCode.OK, (await single.GetAsync("quarantine", Token(["operator"], null))).Status);

        // PostgreSQL shows them only to a query that says it is about them.
        await using var connection = new NpgsqlConnection(Audit.ReaderConnection);
        await connection.OpenAsync();
        Assert.Equal(0L, await new NpgsqlCommand("SELECT count(*) FROM mpaudit.quarantine", connection).ExecuteScalarAsync());
    }
}

public sealed class HistoryOwnerTests : SearchTest
{
    /// <summary>The service that owns the orders. What it answers depends on the id of the order.</summary>
    private sealed class Owner : IAsyncDisposable
    {
        private WebApplication _application = null!;
        public ConcurrentQueue<(string Path, string? Token, string Body)> Calls { get; } = [];
        public Uri Endpoint => new(_application.Urls.Single() + "/permission");

        public static async Task<Owner> StartAsync()
        {
            var owner = new Owner();
            var builder = WebApplication.CreateBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            owner._application = builder.Build();
            owner._application.MapFallback(async context =>
            {
                using var reader = new StreamReader(context.Request.Body);
                var body = await reader.ReadToEndAsync();
                owner.Calls.Enqueue((context.Request.Path, context.Request.Headers.Authorization, body));
                if (context.Request.Path != "/permission") { await context.Response.WriteAsJsonAsync(new AuditHistoryAnswer(true)); return; }
                var (status, answer) = JsonSerializer.Deserialize<AuditHistoryQuestion>(body)!.EntityId switch
                {
                    "open" => (200, """{"allowed":true}"""),
                    "part" => (200, """{"allowed":true,"visibleFields":["Status"]}"""),
                    "none" => (200, """{"allowed":true,"visibleFields":[]}"""),
                    "closed" => (200, """{"allowed":false}"""),
                    "forbidden" => (403, ""),
                    "missing" => (404, """{"allowed":true}"""),
                    "broken" => (500, """{"allowed":true}"""),
                    "unclear" => (200, """{"visibleFields":["Status"]}"""),
                    "twice" => (200, """{"allowed":false,"allowed":true}"""),
                    "html" => (200, "<html>"),
                    "null" => (200, "null"),
                    "elsewhere" => (307, ""),
                    _ => (200, """{"allowed":true}"""),
                };
                if (body.Contains("slow")) await Task.Delay(3000, context.RequestAborted);
                context.Response.StatusCode = status;
                if (status == 307) context.Response.Headers.Location = "/other";
                context.Response.ContentType = "application/json";
                await context.Response.WriteAsync(answer);
            });
            await owner._application.StartAsync();
            return owner;
        }

        public async ValueTask DisposeAsync() => await _application.DisposeAsync();
    }

    [IntegrationFact]
    public async Task The_history_opens_only_when_the_owner_of_the_record_says_so()
    {
        string[] shut = ["missing", "broken", "unclear", "twice", "html", "elsewhere", "slow"];
        string[] all = ["open", "closed", "forbidden", "null", .. shut];
        await Audit.StoreAsync([.. all.Select(id => Event(id))]);
        await using var owner = await Owner.StartAsync();
        await using var backend = await StartAsync(Audit, options => options.AskHistoryOwner("orders", owner.Endpoint).HistoryByRoleOnly("billing").HistoryOwnerTimeout = TimeSpan.FromSeconds(1));
        Task<(HttpStatusCode Status, string Body)> AskAsync(string id, string producer = "orders") => backend.GetAsync($"history?producer={producer}&entityType=Order&entityId={id}");

        Assert.Equal("open", Assert.Single((await backend.HistoryAsync("producer=orders&entityType=Order&entityId=open")).Items).Event.Data.Entity!.Id);
        var call = Assert.Single(owner.Calls);
        Assert.Equal("""{"entityType":"Order","entityId":"open"}""", call.Body);
        Assert.StartsWith("Bearer ey", call.Token);
        foreach (var id in new[] { "closed", "forbidden", "null" })
        {
            var (status, body) = await AskAsync(id);
            Assert.True(status == HttpStatusCode.Forbidden && body.Contains("HISTORY_DENIED"), $"{id}: {status} {body}");
        }

        foreach (var (id, (status, body)) in await Task.WhenAll(shut.Select(async id => (id, await AskAsync(id)))))
        {
            Assert.True(status == HttpStatusCode.ServiceUnavailable && body.Contains("HISTORY_OWNER_UNAVAILABLE"), $"{id}: {status} {body}");
        }

        // The token went to the registered address and to no other.
        Assert.All(owner.Calls, c => Assert.Equal("/permission", c.Path));
        Assert.Equal(HttpStatusCode.OK, (await AskAsync("open", "billing")).Status);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await AskAsync("open", "shipping")).Status);
        // A caller without the role does not reach the owner.
        var before = owner.Calls.Count;
        Assert.Equal(HttpStatusCode.Forbidden, (await backend.GetAsync("history?producer=orders&entityType=Order&entityId=open", Token(["searcher"]))).Status);
        Assert.Equal(before, owner.Calls.Count);
        await owner.DisposeAsync();
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await AskAsync("open")).Status);
    }

    [IntegrationFact]
    public async Task The_owner_may_show_a_part()
    {
        AuditEvent Changed(string id) => Event(id, change: d => d with
        {
            Changes = [new("Status", "new", "paid"), new("Price", "10", "secret-20")], Reason = "secret reason", Metadata = new Dictionary<string, string> { ["price"] = "secret-20" },
            Access = new Dictionary<string, string?> { ["price-band"] = "secret-high" }, Unknown = new() { ["later"] = JsonSerializer.SerializeToElement("secret") },
        });
        await Audit.StoreAsync(Changed("part"), Changed("none"), Changed("open"));
        await using var owner = await Owner.StartAsync();
        await using var backend = await StartAsync(Audit, options => options.AskHistoryOwner("orders", owner.Endpoint));
        var (_, part) = await backend.GetAsync("history?producer=orders&entityType=Order&entityId=part");
        Assert.DoesNotContain("secret", part);
        Assert.DoesNotContain("Price", part);
        // With the hash, somebody could try prices until one fits.
        Assert.DoesNotContain("payloadhash", part);
        var item = Assert.Single(JsonSerializer.Deserialize<AuditHistoryPage>(part)!.Items);
        Assert.Equal((true, "paid"), (item.Reduced, Assert.Single(item.Event.Data.Changes).After));
        var none = Assert.Single((await backend.HistoryAsync("producer=orders&entityType=Order&entityId=none")).Items);
        Assert.True(none.Reduced);
        Assert.Empty(none.Event.Data.Changes);
        var open = Assert.Single((await backend.HistoryAsync("producer=orders&entityType=Order&entityId=open")).Items);
        Assert.True(!open.Reduced && PayloadHash.IsValid(open.Event));
    }
}

public sealed class CompletenessApiTests : SearchTest
{
    [IntegrationFact]
    public async Task The_answer_says_what_is_missing_and_never_says_complete_when_nobody_checks()
    {
        var both = Token(["operator", "platform-auditor"], null);
        await using var backend = await StartAsync(Audit);
        async Task<AuditCompleteness> AskAsync()
        {
            var (status, body) = await backend.GetAsync("completeness", both);
            Assert.True(status == HttpStatusCode.OK, body);
            return JsonSerializer.Deserialize<AuditCompleteness>(body)!;
        }

        // Before the collector ran there is nothing to be sure of.
        Assert.Equal((false, 0), ((await AskAsync()).Complete, (await AskAsync()).Producers.Count));
        var missing = Guid.NewGuid();
        await Audit.SqlAsync($"""
            INSERT INTO mpaudit.producers (source, last_digest_at, checked_at, valid_until, missing_events, missing_digests, silent) VALUES
                ('mp://p/fine', now(), now(), now() + interval '1 hour', 0, 0, false),
                ('mp://p/gaps', now(), now(), now() + interval '1 hour', 1, 292, false),
                ('mp://p/old', now(), now(), now() - interval '1 second', 0, 0, false),
                ('mp://p/quiet', NULL, now(), now() + interval '1 hour', 0, 0, true);
            INSERT INTO mpaudit.digests (source, id, number, sent_at, event_ids, payload_hashes, missing, overdue) VALUES
                ('mp://p/gaps', gen_random_uuid(), 7, now(), ARRAY['{missing}']::uuid[], ARRAY['h'], ARRAY['{missing}']::uuid[], true),
                ('mp://p/fine', gen_random_uuid(), 9, now(), ARRAY['{missing}']::uuid[], ARRAY['h'], ARRAY['{missing}']::uuid[], false);
            INSERT INTO mpaudit.missing_digests (source, number, through) VALUES ('mp://p/gaps', 5, 5), ('mp://p/gaps', 10, 300);
            """);
        var answer = await AskAsync();
        Assert.False(answer.Complete);
        Assert.Equal([("fine", true), ("gaps", false), ("old", false), ("quiet", false)], answer.Producers.Select(p => (p.Producer, p.Complete)));
        Assert.Equal((1, 292, false), (answer.Producers[1].MissingEvents, answer.Producers[1].MissingDigests, answer.Producers[1].Silent));
        Assert.Equal([(5, null, true, null), (7, null, false, missing), (10, 300, true, null)], answer.Producers[1].Missing.Select(m => (m.Digest, m.Through, m.SentAt is null, m.Events?.Single())));
        Assert.All([answer.Producers[0], answer.Producers[2], answer.Producers[3]], p => Assert.Empty(p.Missing));

        await Audit.SqlAsync("DELETE FROM mpaudit.producers WHERE source <> 'mp://p/fine'");
        Assert.True((await AskAsync()).Complete);
        Assert.Equal(HttpStatusCode.Forbidden, (await backend.GetAsync("completeness", Token(["auditor", "platform-auditor"]))).Status);
        var (status, body) = await backend.GetAsync("completeness", Token(["operator"]));
        Assert.True(status == HttpStatusCode.Forbidden && body.Contains("PLATFORM_ROLE_REQUIRED"), body);
        Assert.Equal(HttpStatusCode.BadRequest, (await backend.GetAsync("completeness?producer=x", both)).Status);
        Assert.True(await Audit.BusinessCountAsync("audit.entries WHERE \"Action\" = 'audit.completeness'") >= 4);
    }
}
