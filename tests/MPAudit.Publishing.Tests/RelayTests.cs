using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using MPAudit.Contracts;
using MPAudit.Tests;
using MPCore.Audit;
using Wolverine;
using Xunit;

namespace MPAudit.Publishing.Tests;

public sealed class RelayTests : IAsyncLifetime
{
    private const string Outgoing = "wolverine.wolverine_outgoing_envelopes";
    private const string Unsent = "audit.entries WHERE \"SentAtUtc\" IS NULL";
    private Service _service = null!;

    public async Task InitializeAsync()
    {
        if (Service.Postgres is not null && Service.Kafka is not null) _service = await Service.CreateAsync();
    }

    public async Task DisposeAsync()
    {
        if (_service is not null) await _service.DisposeAsync();
    }

    [IntegrationFact]
    public async Task A_committed_change_and_its_action_reach_the_broker_as_valid_events_without_the_user_name()
    {
        var host = await _service.StartAsync();
        await Service.PlaceAsync(host, new PlaceOrder("42"));

        var messages = _service.Received(2);
        Assert.Equal(2, messages.Count);
        Assert.All(messages, message => Assert.Equal("Order|42", message.Key));
        Assert.All(messages, message => Assert.DoesNotContain("ayse", message.Value));
        var events = messages.Select(message => Service.Event(message.Value)).OrderBy(e => e.Data.Category).ToList();
        Assert.All(events, e => Assert.True(PayloadHash.IsValid(e)));
        Assert.All(events, e => Assert.Equal(("1.0", $"mp://shop/{_service.Name}", "only", "s-1", "standard"),
            (e.SpecVersion, e.Source, e.Data.Scope.TenantId, e.Data.Actor.SubjectId, e.Data.RetentionClass)));
        Assert.Equal(["mp.audit.action.v2", "mp.audit.change.v2"], events.Select(e => e.Type));
        Assert.Equal(["order.place", "Created"], events.Select(e => e.Data.Action));
        Assert.Equal(new AuditEventChange("Status", null, "placed"), Assert.Single(events[1].Data.Changes));
        await _service.UntilAsync(Outgoing, 0);
        Assert.Equal(0, await _service.CountAsync(Unsent));
    }

    [IntegrationFact]
    public async Task A_change_that_was_rolled_back_sends_nothing()
    {
        var host = await _service.StartAsync();
        await Assert.ThrowsAsync<InvalidOperationException>(() => Service.PlaceAsync(host, new PlaceOrder("lost", Fail: true)));
        await Service.PlaceAsync(host, new PlaceOrder("kept"));
        Assert.All(_service.Received(2), message => Assert.Equal("kept", Service.Event(message.Value).Data.Entity!.Id));
    }

    /// <summary>The first process never reaches a broker and stops. The second one sends what the first one left.</summary>
    [IntegrationFact]
    public async Task Events_survive_a_broker_that_is_down_and_a_restart_of_the_service()
    {
        var first = await _service.StartAsync(kafka: Service.DeadBroker);
        await Service.PlaceAsync(first, new PlaceOrder("1"));
        await _service.UntilAsync(Outgoing, 2);
        Assert.Equal(0, await _service.CountAsync(Unsent));
        await first.StopAsync();
        Assert.Equal(2, await _service.CountAsync(Outgoing));

        await _service.StartAsync();
        Assert.Equal(2, Distinct(_service.Received(2)));
        await _service.UntilAsync(Outgoing, 0);
    }

    /// <summary>
    /// The transaction of a batch fails at its third message, or after its messages, at the sent marks. Either way
    /// no mark, no stored message and no sent message of the batch may stay.
    /// </summary>
    [IntegrationTheory]
    [InlineData("INSERT ON " + Outgoing, "(SELECT count(*) FROM " + Outgoing + ") >= 2")]
    [InlineData("UPDATE ON audit.entries", "true")]
    public async Task A_batch_that_fails_half_way_leaves_nothing_behind_and_is_sent_later(string when, string condition)
    {
        var writer = await _service.StartAsync(relay: false);
        for (var i = 0; i < 2; i++) await Service.PlaceAsync(writer, new PlaceOrder(i.ToString()));
        await writer.StopAsync();
        await _service.SqlAsync($"""
            CREATE SEQUENCE refused;
            CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
                IF {condition} THEN PERFORM nextval('refused'); RAISE EXCEPTION 'refused'; END IF; RETURN NEW; END $$;
            CREATE TRIGGER refuse BEFORE {when} FOR EACH ROW EXECUTE FUNCTION refuse();
            """);

        await _service.StartAsync();
        // A sequence keeps its value through a rollback, so it counts the failed attempts. Three show that the relay goes on.
        await _service.UntilAsync("refused WHERE last_value >= 3", 1);
        Assert.Equal((4, 0), (await _service.CountAsync(Unsent), await _service.CountAsync(Outgoing)));
        Assert.Empty(_service.Received(0));

        await _service.SqlAsync("DROP FUNCTION refuse CASCADE");
        var messages = _service.Received(4);
        Assert.Equal((4, 4), (messages.Count, Distinct(messages)));
    }

    [IntegrationFact]
    public async Task Two_replicas_send_a_backlog_larger_than_a_batch_once()
    {
        var writer = await _service.StartAsync(relay: false);
        for (var i = 0; i < 100; i++) await Service.PlaceAsync(writer, new PlaceOrder(i.ToString()));
        await writer.StopAsync();
        Assert.Equal(200, await _service.CountAsync(Unsent));

        await Task.WhenAll(_service.StartAsync(mode: DurabilityMode.Balanced), _service.StartAsync(mode: DurabilityMode.Balanced));
        var messages = _service.Received(200);
        Assert.Equal((200, 200), (messages.Count, Distinct(messages)));
    }

    [IntegrationFact]
    public async Task A_host_that_would_lose_events_does_not_start()
    {
        Assert.Contains("is not durable", (await Assert.ThrowsAsync<InvalidOperationException>(() => _service.StartAsync(route: RouteKind.NotDurable))).Message);
        Assert.Contains("nowhere to send", (await Assert.ThrowsAsync<InvalidOperationException>(() => _service.StartAsync(route: RouteKind.None))).Message);
        Assert.Contains("AuditCaptureOptions", (await Assert.ThrowsAsync<InvalidOperationException>(() => _service.StartAsync(collected: false))).Message);
    }

    private static int Distinct(List<(string? Key, string Value)> messages) => messages.Select(message => Service.Event(message.Value).Id).Distinct().Count();
}

public sealed class MappingTests
{
    private static AuditEntry Entry(AuditActor? actor = null) => new()
    {
        EventId = Guid.Parse("0198c0de-0000-7000-8000-000000000001"), OccurredAtUtc = DateTimeOffset.UnixEpoch, Actor = actor ?? AuditActor.Anonymous, Module = "m",
        Category = AuditCategory.BusinessAction, Action = "a", Outcome = AuditOutcome.Succeeded, Scope = AuditScopeKind.Platform, RetentionClass = "standard",
    };

    [Fact]
    public void Only_a_system_actor_keeps_its_name_because_that_names_a_process()
    {
        Assert.Equal("nightly", AuditEventMapper.Map(Entry(AuditActor.SystemActor("nightly")), "shop", "orders").Data.Actor.Process);
        var person = AuditEventMapper.Map(Entry(new AuditActor(AuditActorKind.User, "s", "c", "a person")), "shop", "orders");
        Assert.DoesNotContain("a person", PayloadHash.Canonical(person));
    }

    /// <summary>A category or an outcome added to MP Core must get a name in the contract, and not reach a service as an error.</summary>
    [Fact]
    public void Every_category_outcome_and_actor_of_MP_Core_has_a_name_in_the_contract()
    {
        foreach (var category in Enum.GetValues<AuditCategory>()) AuditEventMapper.Map(Entry() with { Category = category }, "shop", "orders");
        foreach (var outcome in Enum.GetValues<AuditOutcome>()) AuditEventMapper.Map(Entry() with { Outcome = outcome }, "shop", "orders");
        foreach (var kind in Enum.GetValues<AuditActorKind>()) AuditEventMapper.Map(Entry(new AuditActor(kind, null, null, null)), "shop", "orders");
    }

    [Fact]
    public void The_same_record_always_gives_the_same_hash_and_a_tenant_event_without_a_tenant_is_refused()
    {
        Assert.Equal(AuditEventMapper.Map(Entry(), "shop", "orders").Hash, AuditEventMapper.Map(Entry(), "shop", "orders").Hash);
        Assert.Throws<InvalidOperationException>(() => AuditEventMapper.Map(Entry() with { Scope = AuditScopeKind.Tenant }, "shop", "orders"));
    }

    [Fact]
    public void A_wrong_name_or_a_second_registration_is_refused()
    {
        Assert.Throws<ArgumentException>(() => new ServiceCollection().AddMPAuditPublishing(audit => audit.Product = "shop"));
        var services = new ServiceCollection().AddMPAuditPublishing(audit => (audit.Product, audit.Producer) = ("shop", "orders"));
        Assert.Throws<InvalidOperationException>(() => services.AddMPAuditPublishing(audit => (audit.Product, audit.Producer) = ("shop", "other")));
    }
}
