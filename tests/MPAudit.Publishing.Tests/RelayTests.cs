using Microsoft.EntityFrameworkCore;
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
        // Two events, their digest, and the one that says the service is there.
        await _service.UntilAsync(Outgoing, 4);
        Assert.Equal(0, await _service.CountAsync(Unsent));
        await first.StopAsync();
        Assert.Equal(4, await _service.CountAsync(Outgoing));

        await _service.StartAsync();
        Assert.Equal(2, Distinct(_service.Received(2)));
        await _service.UntilAsync(Outgoing, 0);
    }

    /// <summary>
    /// Kafka refuses a message above about 1 MB each time. Wolverine would send it for ever, and everything that was
    /// sent together with it too.
    /// </summary>
    [IntegrationFact]
    public async Task A_record_too_large_for_the_broker_is_shortened_and_holds_up_nothing()
    {
        using var log = new Recorder();
        _service.Logs = log;
        var host = await _service.StartAsync();
        // Six bytes for each of them, when the serializer of the host escapes what is not ASCII.
        var text = new string('ü', 600_000);
        await Service.PlaceAsync(host, new PlaceOrder("large", Status: text));
        for (var i = 0; i < 5; i++) await Service.PlaceAsync(host, new PlaceOrder(i.ToString()));

        var messages = _service.Received(12);
        Assert.Equal((12, 12), (messages.Count, Distinct(messages)));
        AssertReported(messages, _service.Digests(12));
        await _service.UntilAsync(Outgoing, 0);
        var events = messages.Select(message => Service.Event(message.Value)).ToList();
        Assert.All(events, e => Assert.True(PayloadHash.IsValid(e)));
        var large = Assert.Single(events, e => e.Data.Shortened);
        Assert.Equal(("large", new string('ü', 10_000) + "… [cut, 600000 characters]"), (large.Data.Entity!.Id, Assert.Single(large.Data.Changes).After));
        Assert.Single(log.Entries, entry => entry.Contains(large.Id) && entry.Contains("too large for one message"));
        // The service still has all of it.
        Assert.Equal(1, await _service.CountAsync("audit.entries WHERE length(\"Changes\"::text) > 600000"));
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
        Assert.Equal((4, 0, 0), (await _service.CountAsync(Unsent), await _service.CountAsync(Outgoing), await _service.CountAsync("mpaudit.sent_digests")));
        Assert.Empty(_service.Received(0));

        await _service.SqlAsync("DROP FUNCTION refuse CASCADE");
        var messages = _service.Received(4);
        Assert.Equal((4, 4), (messages.Count, Distinct(messages)));
        // The number of a digest that failed is used again. A gap would be reported as a loss.
        AssertReported(messages, _service.Digests(4));
    }

    /// <summary>A record can be changed before it is sent, and then nobody would notice: so PostgreSQL refuses it.</summary>
    [IntegrationFact]
    public async Task A_record_of_the_service_can_only_be_marked_as_sent_and_deleted_only_by_the_relay()
    {
        var writer = await _service.StartAsync(relay: false);
        await Service.PlaceAsync(writer, new PlaceOrder("1"));
        await writer.StopAsync();
        const string Clean = "SELECT set_config('mpaudit.cleanup', 'on', true); ", Delete = "DELETE FROM audit.entries";
        foreach (var sql in new[]
        {
            "UPDATE audit.entries SET \"Changes\" = '[]'", "UPDATE audit.entries SET \"SentAtUtc\" = now(), \"EntityId\" = '9'", Delete, "TRUNCATE audit.entries",
            // Not even the relay deletes what is not sent, or empties the table.
            Clean + Delete, Clean + "TRUNCATE audit.entries",
        }) Assert.Contains("never changed or deleted", (await Assert.ThrowsAsync<Npgsql.PostgresException>(() => _service.SqlAsync(sql))).MessageText);
        await _service.SqlAsync("UPDATE audit.entries SET \"SentAtUtc\" = now()");
        await Assert.ThrowsAsync<Npgsql.PostgresException>(() => _service.SqlAsync(Delete));
        await _service.SqlAsync(Clean + Delete);
        // The permission ends with its transaction.
        await writer.StopAsync();
        Assert.Equal(0, await _service.CountAsync("audit.entries"));
    }

    [IntegrationFact]
    public async Task A_service_without_that_protection_says_so_and_a_migration_can_add_and_remove_it()
    {
        Assert.Empty(await WarningsAsync());
        await RunAsync(migration => migration.UnprotectMPAuditRecords());
        Assert.Single(await WarningsAsync());
        await RunAsync(migration => migration.ProtectMPAuditRecords());
        await RunAsync(migration => migration.ProtectMPAuditRecords());
        Assert.Empty(await WarningsAsync());

        async Task RunAsync(Action<Microsoft.EntityFrameworkCore.Migrations.MigrationBuilder> migrate)
        {
            var builder = new Microsoft.EntityFrameworkCore.Migrations.MigrationBuilder("Npgsql.EntityFrameworkCore.PostgreSQL");
            migrate(builder);
            await _service.SqlAsync(Assert.IsType<Microsoft.EntityFrameworkCore.Migrations.Operations.SqlOperation>(Assert.Single(builder.Operations)).Sql);
        }

        async Task<IEnumerable<string>> WarningsAsync()
        {
            var log = new Recorder();
            _service.Logs = log;
            var host = await _service.StartAsync();
            // The second start sees the warning after about this long, so its absence in the others means something.
            await Task.Delay(2000);
            await host.StopAsync();
            return log.Entries.Where(entry => entry.Contains("ProtectMPAuditRecords"));
        }
    }

    [IntegrationFact]
    public async Task A_digest_says_what_the_service_runs_with()
    {
        _service.Configure = audit => (audit.KeepConfirmed, audit.MaxBacklogBytes) = (null, 7_000_000);
        await _service.StartAsync();
        var settings = Assert.Single(_service.Digests(0)).Data.Settings!;
        Assert.Equal("failurePolicy.alwaysClosed=;failurePolicy.failOpenAllowed=;localRecords.keepConfirmed=none;localRecords.maxBacklogBytes=7000000;retention.default=standard;tenancy.defaultTenant=only",
            string.Join(";", settings.OrderBy(setting => setting.Key, StringComparer.Ordinal).Select(setting => $"{setting.Key}={setting.Value}")));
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
        AssertReported(messages, _service.Digests(200));
    }

    /// <summary>The numbers have no gap, and the digests name each event once, with its hash.</summary>
    private static void AssertReported(List<(string? Key, string Value)> messages, List<AuditDigest> digests)
    {
        Assert.Equal(Enumerable.Range(1, digests.Count).Select(number => (long)number), digests.Select(digest => digest.Data.Number));
        Assert.Equal(messages.Select(message => Service.Event(message.Value)).Select(e => (e.Id, e.Hash!)).Order(), digests.SelectMany(digest => digest.Data.Events).Select(e => (e.Key, e.Value)).Order());
    }

    [IntegrationFact]
    public async Task A_service_with_nothing_to_send_still_says_that_it_is_there()
    {
        _service.DigestInterval = TimeSpan.FromSeconds(1);
        // Two replicas say it no more often than one.
        await Task.WhenAll(_service.StartAsync(mode: DurabilityMode.Balanced), _service.StartAsync(mode: DurabilityMode.Balanced));
        await _service.UntilAsync("mpaudit.sent_digests WHERE \"Number\" = 4", 1);
        var digests = _service.Digests(0);
        Assert.True(digests.Count >= 4);
        AssertReported([], digests);
        Assert.All(digests.Zip(digests.Skip(1)), pair => Assert.True(pair.Second.Time - pair.First.Time >= TimeSpan.FromSeconds(1)));
        Assert.All(digests, digest => Assert.Equal(AuditContract.SourceOf("shop", _service.Name), digest.Source));

        // A clock that ran far ahead must not keep the service silent afterwards.
        await _service.SqlAsync("UPDATE mpaudit.sent_digests SET \"SentAtUtc\" = \"SentAtUtc\" + interval '1 year'");
        var last = digests.Count;
        await _service.UntilAsync($"mpaudit.sent_digests WHERE \"Number\" = {last + 3}", 1);
    }

    [IntegrationFact]
    public async Task Records_and_their_digest_can_be_sent_again()
    {
        var host = await _service.StartAsync();
        await Service.PlaceAsync(host, new PlaceOrder("1"));
        await Service.PlaceAsync(host, new PlaceOrder("2"));
        var events = _service.Received(4);
        var before = _service.Digests(4);
        var one = before.First(digest => digest.Data.Events.Count > 0);

        Assert.Equal(0, await host.Services.GetRequiredService<IAuditResend>().ResendAsync([999]));
        Assert.Equal(one.Data.Events.Count, await host.Services.GetRequiredService<IAuditResend>().ResendAsync([one.Data.Number, one.Data.Number]));
        var again = _service.Received(4 + one.Data.Events.Count);
        Assert.Equal((4 + one.Data.Events.Count, 4), (again.Count, Distinct(again)));
        Assert.Equal(events.Select(e => Service.Event(e.Value).Hash).Order(), again.Select(e => Service.Event(e.Value).Hash).Distinct().Order());
        var after = _service.Digests(again.Count);
        // The same digest under its own number. The records that went out again are not in a new one.
        Assert.Equal([one.Id, one.Id], after.Where(digest => digest.Data.Number == one.Data.Number).Select(digest => digest.Id));
        Assert.Equal((before.Count, 0), (after[^1].Data.Number, await _service.CountAsync("mpaudit.repeated_records")));
        // The next new record goes into a digest as always.
        await Service.PlaceAsync(host, new PlaceOrder("3"));
        AssertReported(_service.Received(again.Count + 2)[^2..], [.. _service.Digests(again.Count + 2).Skip(after.Count).Select((digest, i) => digest with { Data = digest.Data with { Number = digest.Data.Number - before.Count } })]);
    }

    [IntegrationFact]
    public async Task A_host_that_would_lose_events_does_not_start()
    {
        Assert.Contains("is not durable", (await Assert.ThrowsAsync<InvalidOperationException>(() => _service.StartAsync(route: RouteKind.NotDurable))).Message);
        Assert.Contains("nowhere to send", (await Assert.ThrowsAsync<InvalidOperationException>(() => _service.StartAsync(route: RouteKind.None))).Message);
        Assert.Contains("nowhere to send its messages: add a route for AuditDigest", (await Assert.ThrowsAsync<InvalidOperationException>(() => _service.StartAsync(route: RouteKind.EventsOnly))).Message);
        Assert.Contains($"listen to '{AuditContract.ReceiptsDestination("shop")}'", (await Assert.ThrowsAsync<InvalidOperationException>(() => _service.StartAsync(route: RouteKind.NoAnswers))).Message);
        Assert.Contains("ApplyMPAuditPublishing", (await Assert.ThrowsAsync<InvalidOperationException>(() => _service.StartAsync(relay: false, configure: services => services
            .AddDbContext<ForgetfulContext>(options => options.UseNpgsql(_service.Connection)).AddMPAuditPublishing<ForgetfulContext>(audit => (audit.Product, audit.Producer) = ("shop", _service.Name))))).Message);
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
    public void Only_an_event_that_is_too_large_is_cut_and_as_little_as_is_enough()
    {
        static AuditEvent Map(AuditEntry entry)
        {
            var (first, second) = (AuditEventMapper.Map(entry, "shop", "orders"), AuditEventMapper.Map(entry, "shop", "orders"));
            Assert.Equal(first.Hash, second.Hash);
            Assert.True(PayloadHash.IsValid(first));
            Assert.InRange(System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(first).Length, 1, 900_200);
            return first;
        }

        static AuditFieldChange[] Changes(int count, int length) => [.. Enumerable.Range(0, count).Select(i => new AuditFieldChange("Field" + i, null, new string('x', length)))];

        var fits = Map(Entry() with { Changes = Changes(1, 890_000) }).Data;
        Assert.Equal((false, 890_000), (fits.Shortened, fits.Changes[0].After!.Length));

        // The first half of an emoji at the end would be no text any more.
        var one = Map(Entry() with { Changes = [new("Text", "y", string.Concat(Enumerable.Repeat("😀", 500_000)).Insert(0, "x"))], Reason = "kept", Metadata = new Dictionary<string, string> { ["why"] = "kept" } }).Data;
        Assert.Equal((true, "kept", "kept", "y"), (one.Shortened, one.Reason, one.Metadata["why"], one.Changes[0].Before));
        Assert.EndsWith("😀… [cut, 1000001 characters]", one.Changes[0].After);

        var several = Map(Entry() with { Changes = Changes(100, 20_000), Reason = new string('r', 20_000), Metadata = new Dictionary<string, string> { ["why"] = new string('m', 20_000) } }).Data;
        Assert.All([.. several.Changes.Select(change => change.After!), several.Reason!, several.Metadata["why"]], text => Assert.EndsWith("[cut, 20000 characters]", text));
        Assert.Equal((100, 1_000), (several.Changes.Count, several.Changes[0].After!.IndexOf('…')));

        // Not long texts but very many.
        var many = Map(Entry() with { Changes = Changes(50_000, 50) }).Data;
        Assert.Equal((true, 200, 50), (many.Shortened, many.Changes.Count, many.Changes[0].After!.Length));
    }

    [Fact]
    public void A_wrong_name_or_a_second_registration_is_refused()
    {
        Assert.Throws<ArgumentException>(() => new ServiceCollection().AddMPAuditPublishing<OrdersContext>(audit => audit.Product = "shop"));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ServiceCollection().AddMPAuditPublishing<OrdersContext>(audit => (audit.Product, audit.Producer, audit.BatchSize) = ("shop", "orders", 5001)));
        var services = new ServiceCollection().AddMPAuditPublishing<OrdersContext>(audit => (audit.Product, audit.Producer) = ("shop", "orders"));
        Assert.Throws<InvalidOperationException>(() => services.AddMPAuditPublishing<OrdersContext>(audit => (audit.Product, audit.Producer) = ("shop", "other")));
    }
}
