using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using MPAudit.Publishing;
using MPCore.Audit;
using Xunit;

namespace MPAudit.Collector.Tests;

/// <summary>The audit profile: what a file may say, and what the packages make of it.</summary>
public sealed class ProfileTests
{
    private const string Small = """
        schema: mpaudit.profile/v1
        product: { key: shop }
        tenancy: { mode: multi, tenantClaim: tenant_id }
        access:
          roles:
            auditor: [search]
        retention:
          classes: { standard: P1Y }
          default: standard
        producers:
          - name: ordering
            entityTypes: [Order]
        """;

    private static string Example { get; } = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "README.md")).Split("```yaml\n")[1].Split("```")[0];

    private static IReadOnlyList<string> Problems(string yaml) => Assert.Throws<AuditProfileException>(() => AuditProfile.Parse(yaml)).Problems;

    private static string Changed(string old, string by)
    {
        Assert.Contains(old, Small);
        return Small.Replace(old, by);
    }

    [Fact]
    public void The_example_of_the_readme_reaches_the_collector()
    {
        var profile = AuditProfile.Parse(Example);
        var options = new AuditCollectorOptions { ConnectionString = "Host=x" }.UseProfile(profile);
        options.Validate();
        Assert.Equal(("shop", null, "tenant_id", "financial"), (options.Product, options.SingleTenantId, profile.TenantClaim, profile.LongestClass));
        Assert.Equal(["financial", "standard"], options.RetentionClasses.Order());
        Assert.Equal((false, "P1Y", "P5Y", AuditHoldRule.CopyWithProof, TimeSpan.FromDays(30)), (options.Removal.Enabled, options.Removal.Periods["standard"], options.Removal.Periods["financial"], options.Removal.HoldRule, options.Removal.ReleaseGrace));
        Assert.Equal(["ordering:Order,OrderLine,OrderView:False", "audit-backend::True"], options.Producers.Select(p => $"{p.Name}:{string.Join(",", p.EntityTypes)}:{p.MayUsePlatformScope}"));
    }

    [Fact]
    public void The_file_names_the_topics_of_the_identity_provider()
    {
        var single = Changed("mode: multi, tenantClaim: tenant_id", "mode: single, defaultTenant: only");
        var options = new AuditCollectorOptions { ConnectionString = "Host=x" }.UseProfile(AuditProfile.Parse(single + "\nidentityEvents: { adapter: keycloak, topics: [users.v1, admins.v1] }"));
        options.Validate();
        Assert.Equal(("users.v1,admins.v1", "standard"), (string.Join(",", options.IdentityEvents.Topics), options.IdentityEvents.RetentionClass));

        Assert.Equal([
            "identityEvents.retentionClass is 'long', which is not one of retention.classes.",
            "identityEvents belong to no tenant, so nobody could read them: they need tenancy.mode multi-with-platform, or single.",
            "producers 'identity': with identityEvents this is the name of the events of the identity provider.",
        ], Problems(Changed("name: ordering", "name: identity") + "\nidentityEvents: { adapter: keycloak, topics: [users.v1], retentionClass: long }"));
        Assert.Contains("identityEvents.adapter", Assert.Single(Problems(single + "\nidentityEvents: { adapter: okta, topics: [users.v1] }")));
    }

    [Fact]
    public void The_file_says_how_often_the_log_is_sealed_and_verified()
    {
        Assert.Equal(["integrity.batch.maxAge leaves no time between two batches.", "integrity.verifyEvery leaves no time between two verifications."],
            Problems(Small + "\nintegrity: { batch: { maxAge: PT0S }, verifyEvery: P0D }"));
        Assert.EndsWith("must be a whole number, 1 to 100000.", Assert.Single(Problems(Small + "\nintegrity: { batch: { maxEvents: 100001 } }")));
        Assert.Contains("integrity.signingKey is not known", Assert.Single(Problems(Small + "\nintegrity: { signingKey: x }")));
        Assert.Equal((1, 2, 3), (Level(""), Level("\nintegrity: {}"), Level("\nadoption: { level: 3 }")));
        Assert.Equal(["integrity needs adoption.level 2 or 3: level 1 does not seal.", "targets.sealingDelay needs adoption.level 2 or 3: level 1 does not seal.", "targets.archiveDelay needs adoption.level 3: only that has an archive."],
            Problems(Small + "\nadoption: { level: 1 }\nintegrity: {}\ntargets: { sealingDelay: PT5M, archiveDelay: PT5M }"));
        static int Level(string more) => AuditProfile.Parse(Small + more).Content.Level;
    }

    [Fact]
    public void A_single_tenant_product_needs_no_claim()
    {
        var profile = AuditProfile.Parse(Changed("mode: multi, tenantClaim: tenant_id", "mode: single, defaultTenant: only"));
        Assert.Equal(("only", null), (new AuditCollectorOptions().UseProfile(profile).SingleTenantId, profile.TenantClaim));
        Assert.Contains("\"DefaultTenantId\": \"only\"", profile.SettingsFor("ordering"));
    }

    [Fact]
    public void The_file_says_whether_and_how_old_events_are_removed()
    {
        // What the file leaves out keeps the default: nothing is removed.
        Assert.False(new AuditCollectorOptions().UseProfile(AuditProfile.Parse(Small)).Removal.Enabled);
        var file = Changed("default: standard", "default: standard\n  removal: on\n  holdRule: partition") + "\nlegalHold: { roles: { request: a, approve: b }, releaseGrace: P7D }";
        var options = new AuditCollectorOptions { ConnectionString = "Host=x" }.UseProfile(AuditProfile.Parse(file));
        Assert.Equal((true, AuditHoldRule.Partition, TimeSpan.FromDays(7)), (options.Removal.Enabled, options.Removal.HoldRule, options.Removal.ReleaseGrace));
        Assert.Contains("Removal.ConnectionString", Assert.Throws<InvalidOperationException>(options.Validate).Message);
        options.Removal.ConnectionString = "Host=x";
        options.Validate();
    }

    /// <summary>Through the configuration of a real host, because that is where they are used.</summary>
    [Fact]
    public void A_service_gets_its_settings_from_the_same_file()
    {
        var profile = AuditProfile.Parse(Example);
        var (busy, capture) = Read("ordering");
        Assert.Equal(("shop", "ordering", TimeSpan.FromDays(7), 5_000_000_000), (busy.Product, busy.Producer, busy.KeepConfirmed!.Value, busy.MaxBacklogBytes));
        Assert.Equal(("standard", null), (capture.DefaultRetentionClass, capture.DefaultTenantId));
        Assert.Equal(("OrderView", "Order"), (string.Join(",", capture.FailOpenAllowed), string.Join(",", capture.AlwaysClosed)));
        Assert.Equal(TimeSpan.FromDays(30), Read("audit-backend").Publishing.KeepConfirmed);
        // What the file leaves out keeps the default of the package.
        profile = AuditProfile.Parse(Small);
        Assert.Equal((new AuditPublishingOptions().KeepConfirmed, new AuditPublishingOptions().MaxBacklogBytes), (Read("ordering").Publishing.KeepConfirmed, Read("ordering").Publishing.MaxBacklogBytes));
        Assert.Contains("ordering", Assert.Throws<ArgumentException>(() => profile.SettingsFor("orders")).Message);

        (AuditPublishingOptions Publishing, AuditCaptureOptions Capture) Read(string producer)
        {
            var configuration = new ConfigurationBuilder().AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(profile.SettingsFor(producer)))).Build().GetSection("MPAudit");
            var (publishing, capture) = (new AuditPublishingOptions(), new AuditCaptureOptions());
            configuration.GetSection("Publishing").Bind(publishing);
            configuration.GetSection("Capture").Bind(capture);
            return (publishing, capture);
        }
    }

    [Fact]
    public void Which_changes_may_go_unrecorded_is_decided_in_one_place()
    {
        var file = Changed("[Order]", "[Order, Price]\n  - { name: billing, entityTypes: [Invoice] }") + "\nfailurePolicy: { failOpenAllowed: [{ entity: Price, approvedBy: SEC-12 }], alwaysClosed: [Invoice], gapAlertPerHour: 3 }\nmasking: { words: [salary] }";
        var profile = AuditProfile.Parse(file);
        // Each service hears only what is about its own entities, because MP Core refuses the names it does not know.
        var (ordering, billing) = (Read("ordering"), Read("billing"));
        Assert.Equal(("Price", "", "", "Invoice"), (string.Join(",", ordering.FailOpenAllowed), string.Join(",", ordering.AlwaysClosed), string.Join(",", billing.FailOpenAllowed), string.Join(",", billing.AlwaysClosed)));
        Assert.Contains("\"MaskedWords\"", profile.SettingsFor("billing"));
        Assert.Equal(3, new AuditCollectorOptions().UseProfile(profile).GapAlertPerHour);

        AuditCaptureOptions Read(string producer)
        {
            var capture = new AuditCaptureOptions();
            new ConfigurationBuilder().AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(profile.SettingsFor(producer)))).Build().GetSection("MPAudit:Capture").Bind(capture);
            return capture;
        }
    }

    [Theory]
    [InlineData("[Order]", "[Order]\nfailurePolicy: { failOpenAllowed: [{ entity: Order }] }", "line 13: failurePolicy.failOpenAllowed[1].approvedBy is missing.")]
    [InlineData("[Order]", "[Order]\nfailurePolicy: { failOpenAllowed: [{ entity: Order, approvedBy: x }, { entity: Order, approvedBy: y }], alwaysClosed: [Order, Ordr] }", "failurePolicy.failOpenAllowed names 'Order' twice.|failurePolicy names 'Order' as failOpenAllowed and as alwaysClosed.|failurePolicy names 'Ordr', which is no entity type of a producer.")]
    [InlineData("schema: mpaudit.profile/v1", "schema: mpaudit.profile/v2", "line 1: schema is 'mpaudit.profile/v2'. Allowed: mpaudit.profile/v1.")]
    [InlineData("schema: mpaudit.profile/v1\n", "", "schema is missing.")]
    [InlineData("key: shop", "key: Shop", "line 2: product.key does not have the right form: 'Shop'.")]
    [InlineData("key: shop", "key: \"shop\\n\"", "line 2: product.key does not have the right form: 'shop\n'.")]
    [InlineData("key: shop", "key: ", "line 2: product.key has no value.")]
    [InlineData("key: shop", "key: [shop]", "line 2: product.key must be one value.")]
    [InlineData("[search]", "[search, serach]", "line 6: access.roles.auditor[2] is 'serach'. Allowed: search, history, export, quarantine, completeness.")]
    [InlineData("[search]", "[search, search]", "line 6: access.roles.auditor names \"search\" twice.")]
    [InlineData("[search]", "search", "line 6: access.roles.auditor must be a list.")]
    [InlineData("[search]", "[]", "line 6: access.roles.auditor is empty.")]
    [InlineData("[search]", "[search]\n    Auditor: [search]\n    auditor: [export]", "Duplicate key auditor")]
    [InlineData("P1Y", "P0Y", "retention.classes.standard is P0Y, which keeps nothing.")]
    [InlineData("P1Y", "PT12H", "line 8: retention.classes.standard does not have the right form: 'PT12H'.")]
    [InlineData("P1Y", "P", "line 8: retention.classes.standard does not have the right form: 'P'.")]
    [InlineData("{ standard: P1Y }", "{ Standard: P1Y }", "line 8: retention.classes.Standard is not a valid name.")]
    [InlineData("default: standard", "default: standrad", "retention.default is 'standrad', which is not one of retention.classes.")]
    [InlineData("default: standard", "default: standard\n  removal: yes", "line 10: retention.removal is 'yes'. Allowed: on, off.")]
    [InlineData("default: standard", "default: standard\n  storeWindow: P1Y", "line 10: retention.storeWindow is part of the design and not built yet. Leave it out: it would do nothing.")]
    [InlineData("tenantClaim: tenant_id", "defaultTenant: a", "tenancy.defaultTenant is only for mode single.|tenancy.tenantClaim is missing: mode multi needs it.")]
    [InlineData("mode: multi,", "mode: single,", "tenancy.defaultTenant is missing: mode single needs it.|tenancy.tenantClaim is not for mode single: every caller reads the one tenant.")]
    [InlineData("mode: multi,", "mode: multi-with-platform,", "tenancy.platformScope is missing: mode multi-with-platform needs it.")]
    [InlineData("tenant_id }", "tenant_id, platformScope: { readRoles: [a] } }", "tenancy.platformScope is only for mode multi-with-platform.")]
    [InlineData("[search]", "[completeness]", "access.roles.auditor may do 'completeness', which is about all tenants, so nobody could use it: it also needs a role of tenancy.platformScope, and mode multi-with-platform.")]
    [InlineData("[search]", "[search]\n  dimensions: [{ name: a, claim: b }, { name: a, claim: c }]", "access.dimensions names 'a' twice.")]
    [InlineData("[Order]", "[Order]\n  - { name: ordering, entityTypes: [] }", "producers names 'ordering' twice.")]
    [InlineData("name: ordering", "name: mp-audit", "producers 'mp-audit': MP Audit uses this name for its own events.")]
    [InlineData("[Order]", "[Order]\n    scopes: [tenant, platform]", "producers 'ordering': the scope platform needs tenancy.mode multi-with-platform.")]
    [InlineData("[Order]", "[Order]\n    destination: x", "line 13: producers[1].destination is part of the design and not built yet. Leave it out: it would do nothing.")]
    [InlineData("[Order]", "[Order]\n    historyByRole: true", "producers 'ordering': historyEndpoint and historyByRole are only for historyPermission.mode owner-callback.")]
    [InlineData("[Order]", "[Order]\nhistoryPermission: { mode: owner-callback }", "producers 'ordering': historyPermission.mode is owner-callback, so give either historyEndpoint or historyByRole: true.")]
    [InlineData("[Order]", "[Order]\n    historyEndpoint: http://ordering/p\nhistoryPermission: { mode: owner-callback }", "producers 'ordering': historyEndpoint 'http://ordering/p' is not an absolute HTTPS address.")]
    [InlineData("[Order]", "[Order]\n    historyByRole: false\nhistoryPermission: { mode: owner-callback }", "line 13: producers[1].historyByRole is 'false'. Allowed: true.")]
    [InlineData("[Order]", "[Order]\n    historyByRole: true\nhistoryPermission: { mode: owner-callback, timeout: PT0S }", "historyPermission.timeout leaves no time to answer.")]
    [InlineData("[Order]", "[Order]\nlegalHold: { roles: { request: a, approve: b }, maxEntityIds: 0, requireReviewDate: yes }", "line 13: legalHold.maxEntityIds must be a whole number, 1 or more.|line 13: legalHold.requireReviewDate must be true or false.")]
    [InlineData("[Order]", "[Order]\ncapacity: { events: 3 }", "line 13: capacity is part of the design and not built yet. Leave it out: it would do nothing.")]
    [InlineData("[Order]", "[Order]\npassword: x", "line 13: password is not known. Known here: schema, product, adoption, tenancy, access, historyPermission, retention, legalHold, localRecords, identityEvents, integrity, masking, failurePolicy, targets, producers.")]
    [InlineData("[Order]", "[Order]\n---\nschema: x", "The file holds more than one document.")]
    public void What_cannot_be_meant_is_refused_with_its_place(string old, string by, string expected)
    {
        var problems = Problems(Changed(old, by));
        if (expected.StartsWith("Duplicate", StringComparison.Ordinal)) Assert.Contains(expected, Assert.Single(problems));
        else Assert.Equal(expected.StartsWith("schema is missing", StringComparison.Ordinal) ? ["line 1: schema is missing."] : expected.Split('|'), problems);
    }

    [Fact]
    public void All_problems_of_a_file_are_named_at_once_and_in_its_order()
    {
        var problems = Problems(Small.Replace("key: shop", "key: 1").Replace("[search]", "[find]").Replace("name: ordering", "nmae: ordering"));
        Assert.Equal(["line 2", "line 6", "line 11", "line 11"], problems.Select(problem => problem.Split(':')[0]));
        Assert.Equal(["The file is empty."], Problems("# nothing"));
        Assert.StartsWith("line ", Assert.Single(Problems("a: [")));
    }

    /// <summary>YAML 1.1 reads some words as something else. Here the schema decides.</summary>
    [Fact]
    public void A_word_stays_a_word()
    {
        var profile = AuditProfile.Parse(Changed("auditor:", "no:").Replace("[Order]", "[Off, 12]"));
        Assert.Equal(("no", "Off,12"), (profile.Content.Access.Roles.Keys.Single(), string.Join(",", profile.Content.Producers[0].EntityTypes)));
    }

    /// <summary>P11M and P330D are written differently from P1Y, and none is longer.</summary>
    [Theory]
    [InlineData("a: P1Y, b: P11M, c: P330D", "a")]
    [InlineData("a: P1Y, b: P13M, c: P330D", "b")]
    [InlineData("a: P1Y, b: P1M, c: P1Y1D", "c")]
    public void The_longest_class_is_found_whatever_its_unit(string classes, string longest) =>
        Assert.Equal(longest, AuditProfile.Parse(Changed("standard: P1Y", classes).Replace("default: standard", "default: a")).LongestClass);

    [Fact]
    public void The_schema_is_open_to_editors()
    {
        using var schema = JsonDocument.Parse(AuditProfile.OpenSchema());
        Assert.Equal("urn:mp-audit:schema:audit-profile:v1", schema.RootElement.GetProperty("$id").GetString());
    }
}
