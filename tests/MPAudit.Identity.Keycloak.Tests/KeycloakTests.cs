using System.Text;
using System.Text.Json;
using Confluent.Kafka;
using Confluent.Kafka.Admin;
using MPAudit.Collector;
using MPAudit.Collector.Kafka;
using MPAudit.Collector.Tests;
using MPAudit.Contracts;
using MPAudit.Tests;
using Wolverine;
using Xunit;

namespace MPAudit.Identity.Keycloak.Tests;

public sealed class KeycloakTests : HostedTest
{
    // As IdentityEventMapper of tiffin-keycloak writes them.
    private static string User(string id = "7d1f", string type = "LOGIN", string outcome = "success", string more = "\"userId\":\"u-1\",", string realm = "r-1", string classification = "authentication") => $$$"""
        {"specversion":"1.0","id":"keycloak-user-{{{id}}}","source":"urn:keycloak:tiffin","type":"identity.user-event.v1","time":"2026-12-30T10:00:01.250Z","datacontenttype":"application/json","dataschema":"urn:portable:keycloak:identity:user-event:v1","subject":"r-1:u-1","data":{"schemaVersion":"1.0","realmId":"{{{realm}}}",{{{more}}}"clientId":"web","sessionId":"s-9","keycloakEventType":"{{{type}}}","outcome":"{{{outcome}}}","classification":"{{{classification}}}","occurredAt":"2026-12-30T10:00:00.123Z","capturedAt":"2026-12-30T10:00:01.250Z","ipAddress":"203.0.113.7"}}
        """;

    private const string Admin = """
        {"specversion":"1.0","id":"keycloak-admin-42","source":"urn:keycloak:tiffin","type":"identity.admin-event.v1","time":"2026-12-30T11:00:01Z","datacontenttype":"application/json","dataschema":"urn:portable:keycloak:identity:admin-event:v1","subject":"r-1:boss","data":{"schemaVersion":"1.0","realmId":"r-1","authRealmId":"master","authClientId":"console","authUserId":"boss","keycloakEventType":"CREATE","resourceType":"USER","resourcePath":"USER/sha256:ab12","outcome":"success","classification":"administration","occurredAt":"2026-12-30T11:00:00Z","capturedAt":"2026-12-30T11:00:01Z"}}
        """;

    private static AuditCollectorOptions Options(Action<AuditCollectorOptions>? configure = null)
    {
        var options = new AuditCollectorOptions { Product = "shop", ConnectionString = "Host=x" };
        options.RetentionClasses.Add("security");
        options.AddProducer("orders", []);
        options.IdentityEvents.Topics.Add("users.v1");
        options.IdentityEvents.RetentionClass = "security";
        configure?.Invoke(options);
        options.Validate();
        return options;
    }

    /// <summary>Through the translator and the check of the collector.</summary>
    private static (AuditEvent? Event, string? Reason, string Destination) Receive(string message, AuditCollectorOptions? options = null)
    {
        options ??= Options();
        var translated = new KeycloakTranslator(options).Translate("users.v1", Encoding.UTF8.GetBytes(message));
        var (accepted, reason, _) = new AuditGate(options, TimeProvider.System).Check(translated);
        return ((accepted as AcceptedEvent)?.Event, reason, translated.Destination);
    }

    [Fact]
    public void A_sign_in_says_who_when_and_how_it_ended_and_no_address()
    {
        var e = Receive(User()).Event!;
        Assert.Equal(("mp://shop/identity", "mp.audit.identity.v2", DateTimeOffset.Parse("2026-12-30T10:00:00.123Z"), "authentication", "LOGIN", "succeeded", "platform", "security"),
            (e.Source, e.Type, e.Time, e.Data.Module, e.Data.Action, e.Data.Outcome, e.Data.Scope.Kind, e.Data.RetentionClass));
        Assert.Equal(new AuditEventActor("user", "u-1", "web", null), e.Data.Actor);
        Assert.Equal("classification=authentication,providerEventId=keycloak-user-7d1f,realmId=r-1,sessionId=s-9", string.Join(",", e.Data.Metadata.OrderBy(m => m.Key).Select(m => $"{m.Key}={m.Value}")));
        Assert.DoesNotContain("203.0.113.7", JsonSerializer.Serialize(e));
        Assert.True(PayloadHash.IsValid(e));

        // Again the same event, and another one for another id.
        Assert.Equal((e.Id, e.Hash), (Receive(User()).Event!.Id, Receive(User()).Event!.Hash));
        Assert.NotEqual(e.Id, Receive(User(id: "7d20")).Event!.Id);
    }

    [Fact]
    public void An_administrator_a_failure_and_a_client_are_told_apart()
    {
        var admin = Receive(Admin).Event!.Data;
        Assert.Equal(("administration", "CREATE_USER", new AuditEventActor("user", "boss", "console", null), "USER/sha256:ab12", "master"), (admin.Module, admin.Action, admin.Actor, admin.Metadata["resourcePath"], admin.Metadata["authRealmId"]));
        var failed = Receive(User(type: "LOGIN_ERROR", outcome: "failure", more: "")).Event!.Data;
        Assert.Equal(("failed", new AuditEventActor("anonymous", null, "web", null)), (failed.Outcome, failed.Actor));
        Assert.Equal("service", Receive(User(type: "CLIENT_LOGIN")).Event!.Data.Actor.Kind);
    }

    [Fact]
    public void A_realm_may_belong_to_a_tenant()
    {
        var options = Options(collector => collector.IdentityEvents.TenantOfRealm = realm => realm == "r-1" ? "blue" : null);
        Assert.Equal(new AuditEventScope("tenant", "blue"), Receive(User(), options).Event!.Data.Scope);
        Assert.Equal(new AuditEventScope("platform", null), Receive(User(realm: "master"), options).Event!.Data.Scope);
        Assert.Equal(new AuditEventScope("tenant", "only"), Receive(User(), Options(collector => collector.SingleTenantId = "only")).Event!.Data.Scope);
        // Code of the product that fails must not cost the event.
        Assert.Equal("users.v1", Receive(User(), Options(collector => collector.IdentityEvents.TenantOfRealm = _ => throw new KeyNotFoundException())).Destination);
    }

    [Theory]
    [InlineData("identity.user-event.v1", "identity.user-event.v2")]
    [InlineData("\"schemaVersion\":\"1.0\"", "\"schemaVersion\":\"2.0\"")]
    [InlineData("\"outcome\":\"success\"", "\"outcome\":\"perhaps\"")]
    [InlineData("2026-12-30T10:00:00.123Z", "yesterday")]
    [InlineData("\"keycloakEventType\":\"LOGIN\",", "")]
    [InlineData("\"realmId\":\"r-1\"", "\"realmId\":7")]
    [InlineData("{\"specversion\"", "[{\"specversion\"")]
    public void What_is_not_understood_goes_to_the_quarantine_under_its_topic(string old, string by)
    {
        Assert.Contains(old, User());
        var (accepted, reason, destination) = Receive(User().Replace(old, by));
        Assert.Equal((null, "users.v1"), (accepted, destination));
        Assert.NotNull(reason);
    }

    [Fact]
    public void Nothing_on_the_topic_passes_for_a_finished_audit_event()
    {
        var forged = JsonSerializer.Serialize(PayloadHash.Seal(Receive(User()).Event! with { Hash = null }));
        Assert.Equal(QuarantineReasons.WrongProducer, Receive(forged).Reason);
    }

    [Fact]
    public void What_does_not_fit_is_refused_at_the_start()
    {
        Assert.Throws<ArgumentException>(() => Options(collector => collector.IdentityEvents.RetentionClass = "none"));
        Assert.Throws<ArgumentException>(() => Options(collector => collector.AddProducer("identity", [])));
        Assert.Throws<InvalidOperationException>(() => new WolverineOptions().ListenToKeycloakOnKafka(new()));
    }

    [IntegrationFact]
    public async Task Sign_ins_reach_the_audit_log_once_and_nobody_waits_for_a_digest_of_them()
    {
        var topic = Audit.Product + ".users.v1";
        using (var admin = new AdminClientBuilder(new AdminClientConfig { BootstrapServers = Service.Kafka }).Build())
        {
            await admin.CreateTopicsAsync([new TopicSpecification { Name = topic, NumPartitions = 1, ReplicationFactor = 1 }]);
        }

        void Identity(AuditCollectorOptions collector)
        {
            collector.IdentityEvents.Topics.Add(topic);
            collector.IdentityEvents.RetentionClass = "standard";
            (collector.MissingAfter, collector.CheckInterval) = (TimeSpan.FromMilliseconds(500), TimeSpan.FromMilliseconds(100));
        }

        Assert.Contains($"does not listen to '{topic}'", (await Assert.ThrowsAsync<InvalidOperationException>(() => Audit.StartAsync(Identity))).Message);
        await Audit.StartAsync(Identity, (options, collector) => options.ListenToMPAuditOnKafka(collector).ListenToKeycloakOnKafka(collector));
        using (var producer = new ProducerBuilder<string?, string>(new ProducerConfig { BootstrapServers = Service.Kafka }).Build())
        {
            foreach (var message in new[] { User(), User(), "nonsense", Admin }) await producer.ProduceAsync(topic, new Message<string?, string> { Value = message });
        }

        await Audit.UntilAsync("mpaudit.events WHERE category = 'identity' AND producer = 'identity' AND scope = 'platform'", 2);
        await Audit.UntilAsync($"mpaudit.quarantine WHERE destination = '{topic}' AND reason = 'malformed'", 1);
        await Audit.UntilAsync("mpaudit.producers WHERE silent", 1);
        Assert.Equal(0, await Audit.CountAsync("mpaudit.producers WHERE source LIKE '%identity'"));
    }
}
