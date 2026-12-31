using System.Collections.Concurrent;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using MPAudit.Contracts;
using MPAudit.Tests;
using Npgsql;
using Xunit;

namespace MPAudit.Collector.Tests;

/// <summary>What the audit log tells somebody, and that the services run with what the profile says.</summary>
public sealed class AlertTests : CollectorTest
{
    private sealed class Mail : IAuditAlertHandler
    {
        public ConcurrentQueue<AuditAlert> Tried { get; } = [];
        public Func<AuditAlert, bool> Refuses { get; set; } = _ => false;

        public Task HandleAsync(AuditAlert alert, CancellationToken cancellationToken)
        {
            Tried.Enqueue(alert);
            return Refuses(alert) ? throw new InvalidOperationException("the mail server is away") : Task.CompletedTask;
        }
    }

    private readonly Mail _mail = new();

    private AuditProfile Profile(string more = "", string keep = "P7D") => AuditProfile.Parse($$"""
        schema: mpaudit.profile/v1
        product: { key: {{Audit.Product}} }
        tenancy: { mode: single, defaultTenant: only }
        access: { roles: { auditor: [search] } }
        retention: { classes: { standard: P1Y }, default: standard }
        localRecords: { keepConfirmed: {{keep}} }
        producers: [{ name: {{Audit.Producer}}, entityTypes: [Order, Price] }]
        {{more}}
        """);

    private Task StartAsync(AuditProfile? profile = null)
    {
        Audit.Profile = profile;
        return Audit.StartAsync(collector => (collector.CheckInterval, collector.MissingAfter, collector.AlertInterval) = (TimeSpan.FromMilliseconds(100), TimeSpan.FromSeconds(30), TimeSpan.FromMilliseconds(50)),
            services: services => services.AddSingleton<IAuditAlertHandler>(_mail));
    }

    private static Dictionary<string, string> Settings(params (string Name, string Value)[] other)
    {
        Dictionary<string, string> settings = new()
        {
            [AuditSettings.DefaultTenant] = "only", [AuditSettings.DefaultRetentionClass] = "standard", [AuditSettings.KeepConfirmed] = "P7D", [AuditSettings.MaxBacklogBytes] = "5000000000",
            [AuditSettings.FailOpenAllowed] = "", [AuditSettings.AlwaysClosed] = "",
        };
        foreach (var (name, value) in other) settings[name] = value;
        return settings;
    }

    private AuditDigest Digest(long number, Dictionary<string, string>? settings)
    {
        var digest = Audit.Digest(number);
        return digest with { Data = digest.Data with { Settings = settings } };
    }

    private Task UntilDifferAsync(string sentences) => Audit.UntilAsync($"mpaudit.producers WHERE array_to_string(settings_differ, '|') = '{sentences.Replace("'", "''")}'", 1);

    [IntegrationFact]
    public async Task A_service_with_other_settings_than_the_profile_is_named_once_until_it_has_them()
    {
        await StartAsync(Profile());
        await Audit.SendAsync(Digest(1, Settings()));
        await Audit.UntilAsync("mpaudit.producers WHERE settings IS NOT NULL AND settings_differ = '{}'", 1);
        // The size of the backlog is not in this file, so it is not compared.
        await Audit.SendAsync(Digest(2, Settings((AuditSettings.KeepConfirmed, "P30D"), (AuditSettings.DefaultTenant, ""), (AuditSettings.MaxBacklogBytes, "1"))));
        const string Two = "localRecords.keepConfirmed is 'P7D' in the profile and 'P30D' in the service.|tenancy.defaultTenant is 'only' in the profile and '' in the service.";
        await UntilDifferAsync(Two);
        await Audit.SendAsync(Digest(3, Settings((AuditSettings.KeepConfirmed, "P30D"), (AuditSettings.DefaultTenant, ""))), Audit.Digest(4));
        await Audit.UntilAsync("mpaudit.producers WHERE received_through = 4", 1);
        // A digest of an older package says nothing, and what is known stays.
        await UntilDifferAsync(Two);
        await Audit.SendAsync(Digest(5, Settings()));
        await UntilDifferAsync("");
        Assert.Equal(1, await Audit.CountAsync("mpaudit.alerts WHERE kind = 'settings' AND count = 1"));
        Assert.Single(Audit.Log, entry => entry.Text.Contains("does not run with the settings"));

        var alert = Assert.Single(_mail.Tried);
        Assert.Equal((AuditAlertKinds.Settings, "orders", 1), (alert.Kind, alert.Subject, alert.Count));
        Assert.EndsWith(Two.Replace('|', ' '), alert.Text);
    }

    /// <summary>The whole way, with the relay of a real service that got its settings from the file.</summary>
    [IntegrationFact]
    public async Task A_service_that_takes_its_settings_from_the_file_agrees_with_it()
    {
        await using var orders = await Service.CreateAsync(Audit.Product);
        orders.Configure = audit => audit.KeepConfirmed = TimeSpan.FromDays(7);
        Audit.Producer = orders.Name;
        await StartAsync(Profile());
        await orders.StartAsync();
        await Audit.UntilAsync("mpaudit.producers WHERE settings IS NOT NULL AND settings_differ = '{}'", 1);
        Assert.Empty(_mail.Tried);
    }

    [IntegrationFact]
    public async Task A_product_of_level_2_does_not_collect_what_is_not_sealed()
    {
        Assert.Contains("are not sealed", (await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(Profile("adoption: { level: 2 }")))).Message);
        await Audit.StartSealingAsync();
        await StartAsync(Profile("adoption: { level: 2 }"));
    }

    [Fact]
    public void A_setting_the_service_does_not_name_is_a_difference_too() =>
        Assert.Equal(["a is '1' in the profile, and the service does not say what it has."], AuditCompletenessCheck.Differences(new Dictionary<string, string> { ["b"] = "2", ["a"] = "1" }, new Dictionary<string, string> { ["b"] = "2", ["c"] = "3" }));

    [IntegrationFact]
    public async Task Refused_messages_and_gaps_are_told_once_an_hour_with_their_number()
    {
        await StartAsync(Profile("failurePolicy: { gapAlertPerHour: 3 }"));
        await Audit.SendAsync([.. Enumerable.Range(0, 20).Select(i => Encoding.UTF8.GetBytes("no event " + i))]);
        AuditEvent Gap(int i) => Audit.Event(i.ToString(), data => data with { Category = AuditCategories.Gap, Scope = new(AuditEventScope.Tenant, "only") });
        await Audit.SendAsync([.. Enumerable.Range(0, 3).Select(Gap)]);
        await Audit.UntilAsync("mpaudit.alerts WHERE (kind, count) IN (('quarantine', 20), ('capture-gap', 3))", 2);
        await Task.Delay(500);
        Assert.Equal(0, await Audit.CountAsync("mpaudit.alerts WHERE kind = 'many-capture-gaps'"));
        await Audit.SendAsync(Gap(4), Gap(5));
        await Audit.UntilAsync("mpaudit.alerts WHERE kind = 'many-capture-gaps' AND count = 1 AND told_at IS NOT NULL", 1);
        await Task.Delay(500);
        Assert.Equal(["capture-gap", "many-capture-gaps", "quarantine"], _mail.Tried.Select(alert => alert.Kind).Order());
        // Nothing of a message is quoted in an alert.
        Assert.DoesNotContain(_mail.Tried, alert => alert.Text.Contains("no event"));
    }

    [IntegrationFact]
    public async Task An_alert_that_cannot_be_passed_on_comes_again_and_holds_up_no_other()
    {
        _mail.Refuses = alert => alert.Subject == "first" && _mail.Tried.Count(tried => tried.Subject == "first") < 3;
        await Audit.SqlAsync("SELECT mpaudit.raise_alert('silent', 'first', 'x'); INSERT INTO mpaudit.alerts (kind, subject, hour, text, raised_at) VALUES ('silent', 'old', now(), 'x', now() - interval '2 days'), ('silent', 'gone', now(), 'x', now() - interval '91 days')");
        await StartAsync();
        await Audit.SqlAsync("SELECT mpaudit.raise_alert('silent', 'second', 'x')");
        await Audit.UntilAsync("mpaudit.alerts WHERE subject = 'second' AND told_at IS NOT NULL", 1);
        Assert.Single(_mail.Tried, alert => alert.Subject == "first");
        for (var tries = 2; tries <= 3; tries++)
        {
            // The first wait is a minute, and each is longer.
            Assert.Equal(1, await Audit.CountAsync($"mpaudit.alerts WHERE subject = 'first' AND told_at IS NULL AND try_at > now() + interval '{(tries == 2 ? 40 : 100)} seconds'"));
            await Audit.SqlAsync("UPDATE mpaudit.alerts SET try_at = now() WHERE subject = 'first'");
            for (var end = DateTime.UtcNow.AddSeconds(20); _mail.Tried.Count(alert => alert.Subject == "first") < tries; await Task.Delay(50)) Assert.True(DateTime.UtcNow < end);
        }

        await Audit.UntilAsync("mpaudit.alerts WHERE subject = 'first' AND told_at IS NOT NULL", 1);
        Assert.Single(_mail.Tried.Where(alert => alert.Subject == "first").Select(alert => alert.Id).Distinct());
        // Nobody is told of the day before yesterday, and after 90 days it is deleted.
        Assert.DoesNotContain(_mail.Tried, alert => alert.Subject is "old" or "gone");
        await Audit.UntilAsync("mpaudit.alerts WHERE subject IN ('old', 'gone')", 1);
    }

    [IntegrationFact]
    public async Task Two_replicas_pass_each_alert_on_once()
    {
        await Task.WhenAll(StartAsync(), StartAsync());
        await Audit.SqlAsync("SELECT mpaudit.raise_alert('silent', n::text, 'x') FROM generate_series(1, 200) n");
        await Audit.UntilAsync("mpaudit.alerts WHERE told_at IS NOT NULL", 200);
        Assert.Equal((200, 200), (_mail.Tried.Count, _mail.Tried.DistinctBy(alert => alert.Id).Count()));
    }

    /// <summary>The names of dimensions are any text, and PostgreSQL takes no parameter in an index.</summary>
    [IntegrationFact]
    public async Task A_dimension_that_is_often_asked_for_gets_an_index_that_a_search_uses()
    {
        const string Odd = "o'dd \"name\"";
        var profile = AuditProfile.Parse($$"""
            schema: mpaudit.profile/v1
            product: { key: shop }
            tenancy: { mode: multi, tenantClaim: tenant_id }
            access: { roles: { auditor: [search] }, dimensions: [{ name: region, claim: region, frequent: true }, { name: rare, claim: rare }] }
            retention: { classes: { standard: P1Y }, default: standard }
            producers: [{ name: orders, entityTypes: [Order] }]
            """);
        Assert.Equal(["region"], profile.FrequentDimensions);
        await Audit.StoreAsync([.. Enumerable.Range(0, 300).Select(i => Audit.Event(i.ToString(), data => data with { Access = new Dictionary<string, string?> { ["region"] = (i % 100).ToString() } }))]);
        for (var i = 0; i < 2; i++) await AuditDatabase.MigrateAsync(Audit.Admin, frequentDimensions: [.. profile.FrequentDimensions, Odd]);
        Assert.Equal(2, await Audit.CountAsync("pg_indexes WHERE schemaname = 'mpaudit' AND tablename = 'events' AND indexname LIKE 'events_access_%'"));
        await using var connection = new NpgsqlConnection(Audit.Admin);
        await connection.OpenAsync();
        // As AuditReader asks, with the name as a parameter.
        await using var plan = new NpgsqlCommand("SET enable_seqscan = off; ANALYZE mpaudit.events", connection);
        await plan.ExecuteNonQueryAsync();
        await using var search = new NpgsqlCommand("EXPLAIN SELECT event FROM mpaudit.events WHERE scope = ANY ($1) AND (event -> 'data' -> 'access' ->> $2) = ANY ($3) ORDER BY event_time DESC LIMIT 51", connection)
        {
            Parameters = { new() { Value = new[] { "tenant:t-1" } }, new() { Value = "region" }, new() { Value = new[] { "7" } } },
        };
        var lines = new StringBuilder();
        await using var reader = await search.ExecuteReaderAsync();
        while (await reader.ReadAsync()) lines.AppendLine(reader.GetString(0));
        Assert.Matches("Index Cond: .*'access'.*'region'", lines.ToString());
    }
}
