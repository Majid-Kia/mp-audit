using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using MPAudit.Collector;
using MPAudit.Tests;
using MPCore.Audit;
using Wolverine;
using Xunit;

namespace MPAudit.Testing.Tests;

public sealed class AuditChecksTests : IAsyncLifetime
{
    private Service _service = null!;

    public async Task InitializeAsync()
    {
        if (Service.Postgres is not null && Service.Kafka is not null) _service = await Service.CreateAsync();
    }

    public async Task DisposeAsync()
    {
        if (_service is not null) await _service.DisposeAsync();
    }

    private static AuditProfile Profile(string entityTypes = "[Order]", string retention = "standard") => AuditProfile.Parse($$"""
        schema: mpaudit.profile/v1
        product: {key: shop, environment: test}
        tenancy: {mode: single, defaultTenant: only}
        access:
          roles:
            auditor: [search]
        retention:
          classes:
            {{retention}}: P1Y
          default: {{retention}}
        producers:
          - name: orders
            entityTypes: {{entityTypes}}
        """);

    private async Task WithRecordsAsync(Func<OrdersContext, Task> check, bool relay = false, params string[] statuses)
    {
        var host = await _service.StartAsync(relay: relay);
        foreach (var (i, status) in statuses.Index()) await Service.PlaceAsync(host, new PlaceOrder("o-" + i, Status: status));
        await using var scope = host.Services.CreateAsyncScope();
        await check(scope.ServiceProvider.GetRequiredService<OrdersContext>());
    }

    [Fact]
    public void A_field_without_a_decision_is_named_and_the_tables_of_the_packages_are_not()
    {
        using var context = new OrdersContext(new DbContextOptionsBuilder<OrdersContext>().UseNpgsql("Host=unused").Options, TimeProvider.System);
        var policy = new AuditPolicy();
        policy.Entity<Order>("Orders");
        Assert.Equal(["Order.Status"], Assert.Throws<AuditCheckException>(() => AuditChecks.EveryFieldHasADecision(context.Model, policy)).Problems);

        policy.Entity<Order>("Orders").Mask(order => order.Status);
        AuditChecks.EveryFieldHasADecision(context.Model, policy);

        Assert.Equal(["Order"], Assert.Throws<AuditCheckException>(() => AuditChecks.EveryFieldHasADecision(context.Model, new())).Problems);
        AuditChecks.EveryFieldHasADecision(context.Model, new AuditPolicy().NotAudited<Order>());
    }

    [IntegrationFact]
    public Task A_recorded_secret_is_found_and_not_quoted() => WithRecordsAsync(async context =>
    {
        var found = await Assert.ThrowsAsync<AuditCheckException>(() => AuditChecks.NoSecretIsRecordedAsync(context, ["another secret", "geheim-ÄÖ"]));
        Assert.Equal(2, found.Problems.Count);
        Assert.All(found.Problems, problem => Assert.StartsWith("Created of Order: the ", problem));
        Assert.All(found.Problems, problem => Assert.Contains("has secret 2 in ", problem));
        Assert.DoesNotContain("geheim", found.Message, StringComparison.OrdinalIgnoreCase);
        await AuditChecks.NoSecretIsRecordedAsync(context, ["another secret"]);

        // The user name is in the record of the service, and never in the event.
        Assert.Single((await Assert.ThrowsAsync<AuditCheckException>(() => AuditChecks.NoSecretIsRecordedAsync(context, ["ayse.yilmaz"]))).Problems, problem => problem.StartsWith("Created of Order"));
        Assert.Equal(2, await _service.CountAsync("audit.entries WHERE \"SentAtUtc\" IS NULL"));
    }, statuses: "Das ist GEHEIM-äö, ja");

    [IntegrationFact]
    public Task What_the_audit_log_would_refuse_is_named_with_the_reason() => WithRecordsAsync(async context =>
    {
        await AuditChecks.TheAuditLogAcceptsAsync(context, Profile(), "orders");
        var refused = await Assert.ThrowsAsync<AuditCheckException>(() => AuditChecks.TheAuditLogAcceptsAsync(context, Profile(entityTypes: "[Invoice]"), "orders"));
        Assert.Equal(["Created of Order: outside-registration (Order)", "order.place of Order: outside-registration (Order)"], refused.Problems.Order());
        refused = await Assert.ThrowsAsync<AuditCheckException>(() => AuditChecks.TheAuditLogAcceptsAsync(context, Profile(retention: "financial"), "orders"));
        Assert.Contains("Created of Order: unknown-retention-class (standard)", refused.Problems);
        Assert.Contains("It has: orders.", (await Assert.ThrowsAsync<ArgumentException>(() => AuditChecks.TheAuditLogAcceptsAsync(context, Profile(), "payments"))).Message);
    }, statuses: ["placed", "paid"]);

    /// <summary>A check that looked at nothing must not pass.</summary>
    [IntegrationFact]
    public Task Without_a_record_the_check_fails() => WithRecordsAsync(async context =>
    {
        Assert.Contains("no audit record", (await Assert.ThrowsAsync<InvalidOperationException>(() => AuditChecks.NoSecretIsRecordedAsync(context, ["secret"]))).Message);
        Assert.Contains("no audit record", (await Assert.ThrowsAsync<InvalidOperationException>(() => AuditChecks.TheAuditLogAcceptsAsync(context, Profile(), "orders"))).Message);
        await Assert.ThrowsAsync<ArgumentException>(() => AuditChecks.NoSecretIsRecordedAsync(context, []));
        await Assert.ThrowsAsync<ArgumentException>(() => AuditChecks.NoSecretIsRecordedAsync(context, ["1234"]));
    });

    [IntegrationFact]
    public Task Beside_the_relay_the_check_fails() => WithRecordsAsync(async context =>
    {
        await _service.UntilAsync("audit.entries WHERE \"SentAtUtc\" IS NOT NULL", 2);
        Assert.Contains("without AddMPAuditPublishing", (await Assert.ThrowsAsync<InvalidOperationException>(() => AuditChecks.NoSecretIsRecordedAsync(context, ["secret"]))).Message);
    }, relay: true, statuses: "placed");
}
