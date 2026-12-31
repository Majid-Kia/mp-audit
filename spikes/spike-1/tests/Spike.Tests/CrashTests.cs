using Confluent.Kafka;
using System.Text.Json;
using Spike.Contracts;

namespace Spike.Tests;

public sealed class OutboxKill() : Kill("outbox");
public sealed class RelayKill() : Kill("relay");
public sealed class OutboxLoad() : Load("outbox");
public sealed class RelayLoad() : Load("relay");

public abstract class Kill(string mode)
{
    [Fact]
    public async Task Producer_killed_after_the_broker_acknowledged_sends_twice_and_is_stored_once()
    {
        await using var rig = await Rig.CreateAsync();
        var hosts = await Task.WhenAll(rig.Orders(mode), rig.AuditHost());
        // The envelope's deletion hangs, so the process dies after Kafka said yes and before Wolverine wrote it down.
        await Rig.Sql(rig.ServiceDb, """
            CREATE FUNCTION public.hang() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(60); RETURN OLD; END $$;
            CREATE TRIGGER hang BEFORE DELETE ON wolverine.wolverine_outgoing_envelopes FOR EACH ROW EXECUTE FUNCTION public.hang();
            """);
        Assert.Equal(200, (await hosts[0].Post("/orders/o1")).Status);
        // One event is enough: the hanging deletion may hold the second one back in the sender.
        Assert.True(await Rig.Until(async () => (await rig.Stored("o1")).Count >= 1, 20), "nothing reached the broker");
        hosts[0].Kill();
        await Rig.Sql(rig.ServiceDb, "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=current_database() AND wait_event='PgSleep'");
        await Rig.Sql(rig.ServiceDb, "DROP TRIGGER hang ON wolverine.wolverine_outgoing_envelopes");
        Assert.True(await rig.Outgoing() > 0, "nothing was left to resend: the test did not reach the window");

        await rig.Orders(mode);
        Assert.True(await Rig.Until(async () => await rig.Outgoing() == 0, 40), "the envelopes were not recovered");
        await rig.AssertStored("o1", ["change|Succeeded", "action|Succeeded"]);
        Assert.True(rig.OnTopic("o1") > 2, "the broker holds no duplicate: the test proves nothing");
        await Task.Delay(1500);
        Assert.Equal(2, (await rig.Stored("o1")).Count);
    }

    [Fact]
    public async Task Critical_action_that_dies_leaves_its_start_and_no_outcome()
    {
        await using var rig = await Rig.CreateAsync();
        var hosts = await Task.WhenAll(rig.Orders(mode), rig.AuditHost());
        await hosts[0].Post("/orders/o1");
        await Assert.ThrowsAnyAsync<HttpRequestException>(() => hosts[0].Post("/orders/o1/refund?end=crash"));
        await rig.Orders(mode);
        await rig.AssertStored("o1", ["change|Succeeded", "action|Succeeded", "critical|Started"], 40);
        Assert.Equal(["Placed"], await Rig.Query(rig.ServiceDb, "SELECT \"Status\" FROM orders"));
    }
}

/// <summary>
/// What the direct outbox does with a save that no Wolverine handler owns, and with a fail-open row whose
/// message cannot be stored. Each test states the behaviour that was seen, good or bad.
/// </summary>
public sealed class DirectOutboxLimits
{
    [Theory]
    [InlineData("naive", "commit", true)]     // delivered, but by luck: it left before the commit
    [InlineData("naive", "rollback", true)]   // WRONG: an event for a change that never happened
    [InlineData("enlist", "save", true)]      // enrolling the context by hand covers the plain save
    [InlineData("enlist", "rollback", false)]
    [InlineData("enlist", "commit", false)]   // WRONG: a caller's own transaction commits and nobody flushes
    public async Task Save_outside_a_handler(string direct, string end, bool arrives)
    {
        await using var rig = await Rig.CreateAsync();
        var hosts = await Task.WhenAll(rig.Orders("outbox", ("DIRECT", direct)), rig.AuditHost());
        Assert.Equal(200, (await hosts[0].Post($"/direct/o1?end={end}")).Status);
        Assert.Equal(arrives, await Rig.Until(async () => (await rig.Stored("o1")).Count == 1, arrives ? 15 : 8));
        Assert.Equal(end == "rollback" ? 0 : 1, (await rig.Local("o1")).Count);
        if (direct == "enlist" && end == "commit")
        {
            Assert.Equal(1, await rig.Outgoing()); // stored, owned by a live node, sent by nobody
            hosts[0].Kill();
            await rig.Orders("outbox");
            await rig.AssertStored("o1", ["change|Succeeded"], 40); // until that node dies
        }
    }

    [Theory]
    [InlineData("outbox")]
    [InlineData("relay")]
    public async Task Fail_open_row_whose_message_cannot_be_stored(string mode)
    {
        await using var rig = await Rig.CreateAsync();
        var hosts = await Task.WhenAll(rig.Orders(mode), rig.AuditHost());
        // The first envelope that names this layout is refused; the gap record that follows is not.
        await Rig.Sql(rig.ServiceDb, """
            CREATE SEQUENCE public.refusals;
            CREATE FUNCTION public.refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
                IF position('layout-1'::bytea IN NEW.body) > 0 AND nextval('public.refusals') = 1 THEN RAISE EXCEPTION 'injected' USING ERRCODE = '22001'; END IF;
                RETURN NEW; END $$;
            CREATE TRIGGER refuse BEFORE INSERT ON wolverine.wolverine_outgoing_envelopes FOR EACH ROW EXECUTE FUNCTION public.refuse();
            """);
        Assert.Equal((200, "layout-1"), await hosts[0].Post("/layouts/layout-1?theme=dark"));
        await Rig.Until(async () => (await rig.Stored("layout-1")).Count > (mode == "outbox" ? 1 : 0), 15);
        await Task.Delay(1500);
        if (mode == "outbox")
        {
            // WRONG: the row was rolled back and a gap recorded, yet the detail event was sent as well.
            Assert.Equal(["gap|NotCaptured"], await rig.Local("layout-1"));
            Assert.Equal(["change|Succeeded", "gap|NotCaptured"], await rig.Stored("layout-1"));
        }
        else
        {
            // The relay's attempt fails, not the business save; it tries again and nothing is lost.
            Assert.Equal(["change|Succeeded"], await rig.Local("layout-1"));
            Assert.Equal(["change|Succeeded"], await rig.Stored("layout-1"));
        }
    }

    /// <summary>
    /// Npgsql breaks the connection on "disk full", so there is no transaction left to return to a savepoint in.
    /// Fail-open cannot keep the business change alive in the very case 13.2 names first.
    /// </summary>
    [Fact]
    public async Task Fail_open_does_not_survive_a_full_disk()
    {
        await using var rig = await Rig.CreateAsync();
        var orders = await rig.Orders("relay");
        await rig.Fault("layout-1", "change", Rig.DiskFull);
        var (status, body) = await orders.Post("/layouts/layout-1?theme=dark");
        Assert.Equal(500, status);
        Assert.Contains("ObjectDisposedException", body);
        Assert.Equal(0, await rig.Count(rig.ServiceDb, "layouts"));
        Assert.Empty(await rig.Local("layout-1"));
    }
}

/// <summary>Wolverine's own recovery periods, to know what an operator will see.</summary>
public sealed class RecoveryByRestart() : DefaultRecovery("restart");
public sealed class RecoveryByReplica() : DefaultRecovery("other-replica");

public abstract class DefaultRecovery(string how)
{
    [Fact]
    public async Task Time_to_recover_a_killed_producers_envelopes_with_default_settings()
    {
        await using var rig = await Rig.CreateAsync();
        var hosts = await Task.WhenAll(rig.Orders("outbox", ("FAST_RECOVERY", "false")), rig.AuditHost());
        if (how == "other-replica") await rig.Orders("outbox", ("FAST_RECOVERY", "false"));
        await Rig.Sql(rig.ServiceDb, """
            CREATE FUNCTION public.hang() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(60); RETURN OLD; END $$;
            CREATE TRIGGER hang BEFORE DELETE ON wolverine.wolverine_outgoing_envelopes FOR EACH ROW EXECUTE FUNCTION public.hang();
            """);
        await hosts[0].Post("/orders/o1");
        Assert.True(await Rig.Until(async () => (await rig.Stored("o1")).Count >= 1, 20), "nothing reached the broker");
        hosts[0].Kill();
        var clock = System.Diagnostics.Stopwatch.StartNew();
        await Rig.Sql(rig.ServiceDb, "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=current_database() AND wait_event='PgSleep'");
        await Rig.Sql(rig.ServiceDb, "DROP TRIGGER hang ON wolverine.wolverine_outgoing_envelopes");
        Assert.True(await rig.Outgoing() > 0);
        if (how == "restart") await rig.Orders("outbox", ("FAST_RECOVERY", "false"));
        var recovered = await Rig.Until(async () => await rig.Outgoing() == 0, 240);
        await File.AppendAllTextAsync(Path.Combine(Rig.Root, ".run", "recovery.txt"), $"{how}: recovered={recovered} after {clock.Elapsed.TotalSeconds:F0} s\n");
        Assert.True(recovered);
        await rig.AssertStored("o1", ["change|Succeeded", "action|Succeeded"]);
    }
}

public abstract class Load(string mode)
{
    [Fact]
    public async Task Replicas_killed_under_load_lose_nothing_and_store_nothing_twice()
    {
        await using var rig = await Rig.CreateAsync();
        var orders = await Task.WhenAll(rig.Orders(mode), rig.Orders(mode));
        var audit = await Task.WhenAll(rig.AuditHost(), rig.AuditHost());
        using var stop = new CancellationTokenSource();
        var n = 0;
        var writers = Enumerable.Range(0, 8).Select(async w =>
        {
            while (!stop.IsCancellationRequested)
            {
                var i = Interlocked.Increment(ref n);
                var target = orders[w % 2];
                try { await target.Post(i % 5 == 0 ? $"/orders/o{i}?end=refuse" : $"/orders/o{i}"); }
                catch (Exception e) when (e is HttpRequestException or TaskCanceledException) { await Task.Delay(100); }
            }
        }).ToArray();

        for (var round = 0; round < 3; round++)
        {
            await Task.Delay(1500);
            orders[round % 2].Kill();
            audit[round % 2].Kill();
            await Task.Delay(500);
            var again = await Task.WhenAll(rig.Orders(mode), rig.AuditHost());
            (orders[round % 2], audit[round % 2]) = (again[0], again[1]);
        }

        await Task.Delay(1000);
        await stop.CancelAsync();
        await Task.WhenAll(writers);

        var local = await rig.Count(rig.ServiceDb, "audit.local_events");
        Assert.True(local > 500, $"only {local} events: not a load");
        await Rig.Until(async () => await rig.Count(rig.AuditDb, "events") >= local, 60);
        await Task.Delay(1500);
        var saved = (await Rig.Query(rig.ServiceDb, "SELECT event_id FROM audit.local_events")).ToHashSet();
        var stored = await Rig.Query(rig.AuditDb, "SELECT event_id FROM events");
        Assert.Equal(stored.Count, stored.Distinct().Count());
        Assert.Empty(saved.Except(stored));   // nothing missing
        Assert.Empty(stored.Except(saved));   // nothing that never committed
        Assert.Equal(0, await rig.Count(rig.AuditDb, "quarantine"));
        await File.AppendAllTextAsync(Path.Combine(Rig.Root, ".run", "load.txt"), $"{mode}: {local} events saved, {stored.Count} stored\n");
    }
}

public sealed class CollectorTests
{
    [Fact]
    public async Task Collector_killed_between_its_commit_and_the_offset_sees_the_event_again_and_skips_it()
    {
        await using var rig = await Rig.CreateAsync();
        var hosts = await Task.WhenAll(rig.Orders("relay"), rig.AuditHost(("CRASH_AFTER_STORING", "o1")));
        await hosts[0].Post("/orders/o1/denied");
        Assert.True(await Rig.Until(() => Task.FromResult(hosts[1].Process.HasExited), 20), "the collector did not die");
        Assert.Single(await rig.Stored("o1"));
        await rig.AuditHost();
        await hosts[0].Post("/orders/o2");
        await rig.AssertStored("o2", ["change|Succeeded", "action|Succeeded"], 30);
        await Task.Delay(1500);
        Assert.Single(await rig.Stored("o1"));
    }

    [Fact]
    public async Task Control_without_the_identity_registry_the_same_crash_stores_the_event_twice()
    {
        await using var rig = await Rig.CreateAsync();
        var hosts = await Task.WhenAll(rig.Orders("relay"), rig.AuditHost(("CRASH_AFTER_STORING", "o1"), ("REGISTRY", "false")));
        await hosts[0].Post("/orders/o1/denied");
        Assert.True(await Rig.Until(() => Task.FromResult(hosts[1].Process.HasExited), 20), "the collector did not die");
        await rig.AuditHost(("REGISTRY", "false"));
        Assert.True(await Rig.Until(async () => (await rig.Stored("o1")).Count == 2, 30), "no duplicate: the crash test above proves nothing");
    }

    [Fact]
    public async Task Another_event_under_a_known_identity_goes_to_quarantine()
    {
        await using var rig = await Rig.CreateAsync();
        await rig.AuditHost();
        var original = new AuditEvent(Guid.NewGuid(), "ordering", "action", "Order", "o1", "order.place", "Succeeded", DateTimeOffset.UnixEpoch, null, "[]");
        using var producer = new ProducerBuilder<string, string>(new ProducerConfig { BootstrapServers = rig.Kafka }).Build();
        foreach (var e in new[] { original, original, original with { Outcome = "Failed" } })
        {
            await producer.ProduceAsync(rig.Topic, new() { Key = "k", Value = JsonSerializer.Serialize(e, JsonSerializerOptions.Web) });
        }

        Assert.True(await Rig.Until(async () => await rig.Count(rig.AuditDb, "quarantine") == 1, 20));
        Assert.Equal(["action|Succeeded"], await rig.Stored("o1"));
    }

    /// <summary>The collector dies while it waits for the audit database. Is the event it was holding still in the broker?</summary>
    [Fact]
    public async Task Collector_killed_while_it_waits_for_the_audit_database_loses_nothing()
    {
        await using var rig = await Rig.CreateAsync();
        var hosts = await Task.WhenAll(rig.Orders("relay"), rig.AuditHost());
        await hosts[0].Post("/orders/o0/denied");
        await rig.AssertStored("o0", ["denial|Rejected"]);
        var admin = rig.AuditDb.Replace($"Database={rig.Name}_audit", "Database=spike");
        await Rig.Sql(admin, $"ALTER DATABASE {rig.Name}_audit ALLOW_CONNECTIONS false");
        await Rig.Sql(admin, $"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='{rig.Name}_audit'");
        for (var i = 0; i < 20; i++) await hosts[0].Post($"/orders/w{i}/denied");
        await Task.Delay(7000); // longer than the 5 s automatic offset commit
        hosts[1].Kill();
        await Rig.Sql(admin, $"ALTER DATABASE {rig.Name}_audit ALLOW_CONNECTIONS true");
        await rig.AuditHost();
        await Rig.Until(async () => await rig.Count(rig.AuditDb, "events WHERE entity_id LIKE 'w%'") == 20, 25);
        Assert.Equal(20, await rig.Count(rig.AuditDb, "events WHERE entity_id LIKE 'w%'"));
    }

    [Theory]
    [InlineData("wait", true, 300000, 8)]
    [InlineData("wait", true, 7000, 20)]   // the outage outlasts Kafka's poll limit: the collector is put out of its group
    [InlineData("default", false, 300000, 8)]
    public async Task Audit_database_outage(string policy, bool delivered, int maxPollMs, int outageSeconds)
    {
        await using var rig = await Rig.CreateAsync();
        var hosts = await Task.WhenAll(rig.Orders("relay"), rig.AuditHost(("OUTAGE_POLICY", policy), ("MAX_POLL_MS", maxPollMs.ToString())));
        await hosts[0].Post("/orders/o0/denied");
        await rig.AssertStored("o0", ["denial|Rejected"]);
        var admin = rig.AuditDb.Replace($"Database={rig.Name}_audit", "Database=spike");
        await Rig.Sql(admin, $"ALTER DATABASE {rig.Name}_audit ALLOW_CONNECTIONS false");
        await Rig.Sql(admin, $"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='{rig.Name}_audit'");

        Assert.Equal(200, (await hosts[0].Post("/orders/o1")).Status);       // the product does not notice
        Assert.Equal(200, (await hosts[1].Post("/notes/n1")).Status);        // nor does the host's own business
        await Task.Delay(outageSeconds * 1000);
        await Rig.Sql(admin, $"ALTER DATABASE {rig.Name}_audit ALLOW_CONNECTIONS true");

        var arrived = await Rig.Until(async () => (await rig.Stored("o1")).Count == 2, delivered ? 20 : 6);
        Assert.Equal(delivered, arrived);
        Assert.Equal(delivered ? 0 : 2, await rig.Count(rig.HostDb, "wolverine.wolverine_dead_letters"));
        if (delivered)
        {
            await hosts[0].Post("/orders/after"); // and the collector goes on afterwards
            await rig.AssertStored("after", ["change|Succeeded", "action|Succeeded"]);
            Assert.Equal(2, (await rig.Stored("o1")).Count);
        }
    }
}

/// <summary>These stop a broker of their own, one after another.</summary>
public sealed class BrokerOutageTests
{
    private static async Task Broker(string action)
    {
        using var process = System.Diagnostics.Process.Start("docker", ["compose", "-p", "mpaudit-spike1", action, "kafka-outage"])!;
        await process.WaitForExitAsync();
        Assert.Equal(0, process.ExitCode);
    }

    [Fact]
    public async Task Committed_captures_survive_broker_downtime_and_a_killed_producer()
    {
        var rigs = await Task.WhenAll(new[] { "outbox", "relay", "not-durable" }.Select(async mode =>
        {
            var rig = await Rig.CreateAsync(Rig.OutageKafka);
            var orders = await rig.Orders(mode == "relay" ? "relay" : "outbox", ("DURABLE", mode == "not-durable" ? "false" : "true"));
            await orders.Post("/orders/before");
            return (mode, rig, orders);
        }));
        try
        {
            await Broker("stop");
            foreach (var (_, _, orders) in rigs)
            {
                Assert.Equal(200, (await orders.Post("/orders/o1")).Status);            // business goes on
                Assert.Equal(500, (await orders.Post("/orders/o2?end=refuse")).Status); // and its attempt is recorded
            }

            await Task.Delay(1000);
            foreach (var (_, _, orders) in rigs) orders.Kill();
            await Broker("start");
            await Task.WhenAll(rigs.Select(r => r.rig.Orders(r.mode == "relay" ? "relay" : "outbox", ("DURABLE", r.mode == "not-durable" ? "false" : "true"))));
            await Task.WhenAll(rigs.Select(r => r.rig.AuditHost()));

            foreach (var (mode, rig, _) in rigs.Where(r => r.mode != "not-durable"))
            {
                await rig.AssertStored("o1", ["change|Succeeded", "action|Succeeded"], 40);
                await rig.AssertStored("o2", ["attempt|Rejected"], 40);
            }

            // The control: the same service with a Kafka route that nobody declared durable.
            var control = rigs.Single(r => r.mode == "not-durable").rig;
            await Task.Delay(3000);
            Assert.Equal(2, (await control.Local("o1")).Count);
            Assert.Empty(await control.Stored("o1"));
        }
        finally
        {
            await Broker("start");
            foreach (var (_, rig, _) in rigs) await rig.DisposeAsync();
        }
    }
}
