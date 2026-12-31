using System.Net;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using MPAudit.Collector;
using MPAudit.Collector.Tests;
using MPAudit.Contracts;
using MPAudit.Tests;
using Xunit;
using static MPAudit.AspNetCore.Tests.Backend;

namespace MPAudit.AspNetCore.Tests;

/// <summary>A product that says everything about its audit log in the profile.</summary>
public sealed class ProfileTests : SearchTest
{
    private AuditProfile Profile(string producers, string more = "", string tenancy = "{ mode: multi-with-platform, tenantClaim: tenant_id, platformScope: { readRoles: [platform-auditor] } }") => AuditProfile.Parse($$"""
        schema: mpaudit.profile/v1
        product: { key: {{Audit.Product}} }
        tenancy: {{tenancy}}
        access:
          roles:
            auditor: [search, history, export]
            operator: [quarantine, completeness]
          dimensions:
            - { name: city, claim: cities, unknown: show }
            - { name: secrecy, claim: clearance, ordered: [public, internal, secret], unknown: show }
        retention:
          classes: { standard: P1Y, legal: P5Y }
          default: standard
        legalHold:
          roles: { request: legal, approve: lead, view: [viewer] }
          maxEntityIds: 1
          requireReviewDate: false
        {{more}}
        producers:
        {{producers}}
        """);

    /// <summary>From the change in a service to the search, and the search itself in the log.</summary>
    [IntegrationFact]
    public async Task One_file_connects_the_services_the_collector_and_the_search()
    {
        await using var orders = await Service.CreateAsync(Audit.Product);
        var profile = Profile($$"""
              - { name: {{orders.Name}}, entityTypes: [Order], localRecords: { keepConfirmed: P7D } }
              - { name: backend, entityTypes: [], scopes: [tenant, platform] }
            """);
        var settings = new ConfigurationBuilder().AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(profile.SettingsFor(orders.Name)))).Build();
        TimeSpan? keep = null;
        orders.Configure = audit =>
        {
            (audit.Product, audit.Producer) = ("", "");
            settings.GetSection("MPAudit:Publishing").Bind(audit);
            keep = audit.KeepConfirmed;
        };
        await using var backend = await StartAsync(Audit, messaging: _ => { }, profile: profile);
        await Service.PlaceAsync(await orders.StartAsync(), new PlaceOrder("42"));
        await Audit.UntilAsync("mpaudit.events", 2);
        Assert.Equal(("42,42", TimeSpan.FromDays(7)), (await backend.FoundAsync("entityType=Order", Token(["auditor"], "only")), keep));
        Assert.Equal(HttpStatusCode.OK, (await backend.GetAsync("search", Token(["auditor", "platform-auditor"], null))).Status);
        await Audit.UntilAsync("mpaudit.events", 4);
        Assert.Equal(0, await Audit.CountAsync("mpaudit.quarantine"));
    }

    [IntegrationFact]
    public async Task The_file_decides_who_sees_what()
    {
        await Audit.StoreAsync(
            Event("rome", 5, change: data => With(data, ("city", "rome"))), Event("oslo", 4, change: data => With(data, ("city", "oslo"))),
            Event("public", 6, change: data => With(data, ("secrecy", "public"))), Event("internal", 3, change: data => With(data, ("secrecy", "internal"))), Event("secret", 2, change: data => With(data, ("secrecy", "secret"))),
            Event("other", 1, "b"), Event("platform", 0, null));
        await using var backend = await StartAsync(Audit, profile: Profile("  - { name: orders, entityTypes: [Order] }"));
        Assert.Equal("public,rome,internal", await backend.FoundAsync(token: Token(["auditor"], "a", ("cities", "rome"), ("clearance", "internal"))));
        Assert.Equal("platform", await backend.FoundAsync(token: Token(["auditor", "platform-auditor"], null)));
        foreach (var (role, path, expected) in new[]
        {
            ("operator", "search", HttpStatusCode.Forbidden), ("viewer", "search", HttpStatusCode.Forbidden), ("viewer", "legal-holds", HttpStatusCode.OK),
            ("auditor", "quarantine", HttpStatusCode.Forbidden), ("auditor", "legal-holds", HttpStatusCode.Forbidden), ("auditor", "export?from=2026-01-01&to=2027-01-01", HttpStatusCode.OK),
            ("operator", "completeness", HttpStatusCode.Forbidden),
        })
        {
            Assert.Equal((role, path, expected), (role, path, (await backend.GetAsync(path, Token([role]))).Status));
        }

        Assert.Equal(HttpStatusCode.OK, (await backend.GetAsync("completeness", Token(["operator", "platform-auditor"], null))).Status);

        // The limits of a hold are those of the file, and its events are in the class that is kept longest.
        Assert.Equal(HttpStatusCode.BadRequest, (await AskAsync("rome", "oslo")).Status);
        Assert.Equal(HttpStatusCode.Created, (await AskAsync("rome")).Status);
        Assert.Equal(1, await Audit.CountAsync("mpaudit.events WHERE producer = 'mp-audit' AND retention_class = 'legal'"));

        Task<(HttpStatusCode Status, string Body)> AskAsync(params string[] ids) => backend.PostAsync("legal-holds",
            new { selector = new { producer = "orders", entityType = "Order", entityIds = ids }, caseReference = "C-1", reason = "a dispute", authority = "customer" }, Token(["legal"]));
    }

    [IntegrationFact]
    public async Task The_file_names_who_is_asked_about_a_history()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        await using var owner = builder.Build();
        owner.MapPost("/permission", async (AuditHistoryQuestion question) =>
        {
            if (question.EntityId == "slow") await Task.Delay(3000);
            return new AuditHistoryAnswer(question.EntityId != "closed");
        });
        await owner.StartAsync();
        await using var backend = await StartAsync(Audit, profile: Profile($$"""
              - { name: orders, entityTypes: [Order], historyEndpoint: "{{owner.Urls.Single()}}/permission" }
              - { name: shipping, entityTypes: [Order], historyByRole: true }
            """, "historyPermission: { mode: owner-callback, timeout: PT1S }"));
        Assert.Equal(HttpStatusCode.OK, await HistoryAsync("orders", "open"));
        Assert.Equal(HttpStatusCode.Forbidden, await HistoryAsync("orders", "closed"));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, await HistoryAsync("orders", "slow"));
        Assert.Equal(HttpStatusCode.OK, await HistoryAsync("shipping", "closed"));
        // The holds belong to MP Audit itself.
        Assert.Equal(HttpStatusCode.OK, await HistoryAsync("mp-audit", "closed"));

        async Task<HttpStatusCode> HistoryAsync(string producer, string id) => (await backend.GetAsync($"history?producer={producer}&entityType=Order&entityId={id}")).Status;
    }

    [IntegrationFact]
    public async Task A_host_that_takes_the_tenant_from_another_claim_does_not_start()
    {
        const string Orders = "  - { name: orders, entityTypes: [Order] }";
        var refused = await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(Audit, profile: Profile(Orders), tenantClaim: "company"));
        Assert.Contains("'tenant_id', and this host from 'company'", refused.Message);
        // With one tenant there is no claim to agree on.
        await Audit.StoreAsync(Event("1", tenant: "only"));
        await using var single = await StartAsync(Audit, profile: Profile(Orders, tenancy: "{ mode: single, defaultTenant: only }"), tenantClaim: "company", defaultTenant: "only");
        Assert.Equal("1", await single.FoundAsync(token: Token(["auditor"], null)));
    }
}
