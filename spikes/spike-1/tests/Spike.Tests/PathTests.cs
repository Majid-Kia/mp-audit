namespace Spike.Tests;

public sealed class OutboxRig() : PathRig("outbox");
public sealed class RelayRig() : PathRig("relay");

public abstract class PathRig(string mode) : IAsyncLifetime
{
    public string Mode => mode;
    public Rig Rig = null!;
    public Rig.Proc Orders = null!, AuditHost = null!;

    public async Task InitializeAsync()
    {
        Rig = await Rig.CreateAsync();
        var both = await Task.WhenAll(Rig.Orders(mode, ("DIRECT", "enlist")), Rig.AuditHost());
        (Orders, AuditHost) = (both[0], both[1]);
    }

    public async Task DisposeAsync() => await Rig.DisposeAsync();
}

public sealed class OutboxPaths(OutboxRig rig) : Paths(rig), IClassFixture<OutboxRig>;
public sealed class RelayPaths(RelayRig rig) : Paths(rig), IClassFixture<RelayRig>;

/// <summary>Every capture path and every delivery class of HLD 13.1, run the same way in both delivery modes.</summary>
public abstract class Paths(PathRig host)
{
    private Rig Rig => host.Rig;
    private Rig.Proc Orders => host.Orders;
    private static string Id([System.Runtime.CompilerServices.CallerMemberName] string name = "") => name[..Math.Min(20, name.Length)] + Guid.NewGuid().ToString("N")[..8];

    private async Task<bool> OrderExists(string id) => await Rig.Count(Rig.ServiceDb, $"orders WHERE \"Id\"='{id}'") == 1;

    [Fact]
    public async Task Committed_change_reaches_the_audit_log_once_and_masked()
    {
        var id = Id();
        Assert.Equal(200, (await Orders.Post($"/orders/{id}?phone=%2B905551112233")).Status);
        await Rig.AssertStored(id, ["change|Succeeded", "action|Succeeded"]);
        Assert.DoesNotContain("5551112233", string.Join("", await Rig.Query(Rig.AuditDb, $"SELECT changes FROM events WHERE entity_id='{id}'")));
    }

    [Theory]
    [InlineData("throw", 500)]
    public async Task Rollback_leaves_no_success_event_and_no_message(string end, int status)
    {
        var id = Id();
        Assert.Equal(status, (await Orders.Post($"/orders/{id}?end={end}")).Status);
        Assert.False(await OrderExists(id));
        Assert.Empty(await Rig.Local(id));
        await Rig.AssertNeverStored(Orders, id);
        Assert.Equal(0, Rig.OnTopic(id));
    }

    [Fact]
    public async Task Save_that_fails_leaves_no_second_event()
    {
        var id = Id();
        Assert.Equal(200, (await Orders.Post($"/orders/{id}")).Status);
        Assert.Equal(500, (await Orders.Post($"/orders/{id}")).Status); // the primary key refuses it at the save
        await Rig.AssertStored(id, ["change|Succeeded", "action|Succeeded"]);
        await Task.Delay(1500);
        Assert.Equal(2, Rig.OnTopic(id));
    }

    [Fact]
    public async Task Attempt_record_survives_the_business_rollback()
    {
        var id = Id();
        Assert.Equal(500, (await Orders.Post($"/orders/{id}?end=refuse")).Status); // ResultFailureException: failure after a change
        Assert.False(await OrderExists(id));
        Assert.Equal(["attempt|Rejected"], await Rig.Local(id));
        await Rig.AssertStored(id, ["attempt|Rejected"]);
        await Task.Delay(1000);
        Assert.Equal(1, Rig.OnTopic(id));
    }

    [Fact]
    public async Task Attempt_record_that_cannot_be_written_changes_nothing_but_the_counter()
    {
        var id = Id();
        await Rig.Fault(id, "attempt");
        var before = await Orders.Metric("lostAttempts");
        Assert.Contains("ResultFailureException", (await Orders.Post($"/orders/{id}?end=refuse")).Body);
        Assert.Equal(before + 1, await Orders.Metric("lostAttempts"));
        await Rig.AssertNeverStored(Orders, id);
    }

    [Fact]
    public async Task Denial_is_recorded_and_still_denied_when_the_record_fails()
    {
        var (id, broken) = (Id(), Id() + "x");
        await Rig.Fault(broken, "denial");
        Assert.Equal(403, (await Orders.Post($"/orders/{id}/denied")).Status);
        Assert.Equal(403, (await Orders.Post($"/orders/{broken}/denied")).Status);
        await Rig.AssertStored(id, ["denial|Rejected"]);
        await Rig.AssertNeverStored(Orders, broken);
    }

    [Fact]
    public async Task Marked_read_is_recorded_before_data_returns_and_no_record_means_no_data()
    {
        var (id, broken) = (Id(), Id() + "x");
        await Orders.Post($"/orders/{id}?phone=123456");
        await Orders.Post($"/orders/{broken}?phone=123456");
        await Rig.Fault(broken, "read");
        Assert.Equal((200, "123456"), await Orders.Get($"/orders/{id}/phone"));
        Assert.Contains("read|Succeeded", await Rig.Local(id));
        var (status, body) = await Orders.Get($"/orders/{broken}/phone");
        Assert.Equal(500, status);
        Assert.DoesNotContain("123456", body);
        await Rig.AssertStored(id, ["change|Succeeded", "action|Succeeded", "read|Succeeded"]);
    }

    [Fact]
    public async Task Critical_action_has_a_start_and_an_outcome_and_does_not_run_without_its_start()
    {
        var (id, broken) = (Id(), Id() + "x");
        await Orders.Post($"/orders/{id}");
        await Orders.Post($"/orders/{broken}");
        await Rig.Fault(broken, "critical");
        Assert.Equal(200, (await Orders.Post($"/orders/{id}/refund")).Status);
        Assert.Equal(500, (await Orders.Post($"/orders/{broken}/refund")).Status);
        Assert.Equal(["Placed"], await Rig.Query(Rig.ServiceDb, $"SELECT \"Status\" FROM orders WHERE \"Id\"='{broken}'"));
        await Rig.AssertStored(id, ["change|Succeeded", "action|Succeeded", "critical|Started", "critical|Succeeded", "change|Succeeded"]);
        Assert.Equal(1, await Rig.Count(Rig.AuditDb, $"(SELECT attempt_id FROM events WHERE entity_id='{id}' AND category='critical' GROUP BY 1 HAVING count(*)=2) x"));
    }

    [Theory]
    [InlineData("build")]
    [InlineData("write")]
    public async Task Fail_closed_entry_that_cannot_be_captured_rolls_back(string cause)
    {
        var id = Id();
        if (cause == "write") await Rig.Fault(id, "change");
        Assert.Equal(500, (await Orders.Post($"/orders/{id}?phone={(cause == "build" ? "mapping-bug" : "1")}")).Status);
        Assert.False(await OrderExists(id));
        Assert.Empty(await Rig.Local(id));
        await Rig.AssertNeverStored(Orders, id);
    }

    [Theory]
    [InlineData("build")]
    [InlineData("write")]
    public async Task Fail_open_entry_that_cannot_be_captured_commits_and_leaves_exactly_one_gap(string cause)
    {
        var id = Id();
        if (cause == "write") await Rig.Fault(id, "change");
        Assert.Equal((200, id), await Orders.Post($"/layouts/{id}?theme={(cause == "build" ? "mapping-bug" : "dark")}"));
        Assert.Equal(1, await Rig.Count(Rig.ServiceDb, $"layouts WHERE \"Id\"='{id}'"));
        await Rig.AssertStored(id, ["gap|NotCaptured"]);
        await Task.Delay(1500);
        Assert.Equal(["gap|NotCaptured"], await Rig.Stored(id));
        Assert.Equal(1, Rig.OnTopic(id));
    }

    [Fact]
    public async Task Fail_open_entry_that_can_be_captured_is_captured()
    {
        var id = Id();
        Assert.Equal(200, (await Orders.Post($"/layouts/{id}?theme=dark")).Status);
        await Rig.AssertStored(id, ["change|Succeeded"]);
    }

    [Fact]
    public async Task Save_outside_a_handler_is_delivered()
    {
        var id = Id();
        await Orders.Post($"/direct/{id}?end=save");
        await Rig.AssertStored(id, ["change|Succeeded"]);
    }

    [Fact]
    public async Task Rollback_outside_a_handler_leaves_no_event()
    {
        var id = Id();
        await Orders.Post($"/direct/{id}?end=rollback");
        Assert.False(await OrderExists(id));
        Assert.Empty(await Rig.Local(id));
        await Rig.AssertNeverStored(Orders, id);
    }

    [Fact]
    public async Task Collector_does_not_touch_the_hosts_transaction_or_database()
    {
        var id = Id();
        Assert.Equal("transactional=True", (await host.AuditHost.Get("/code/note")).Body);
        Assert.Equal("transactional=False", (await host.AuditHost.Get("/code/audit")).Body);
        // The host's own work succeeds, fails and rolls back beside the collector.
        var notes = Task.WhenAll(Enumerable.Range(0, 20).Select(i => host.AuditHost.Post($"/notes/{id}{i}?end={(i % 2 == 0 ? "ok" : "throw")}")));
        var orders = Task.WhenAll(Enumerable.Range(0, 20).Select(i => Orders.Post($"/orders/{id}{i}")));
        await Task.WhenAll(notes, orders);
        Assert.Equal(10, await Rig.Count(Rig.HostDb, $"notes WHERE \"Id\" LIKE '{id}%'"));
        Assert.True(await Rig.Until(async () => await Rig.Count(Rig.AuditDb, $"events WHERE entity_id LIKE '{id}%'") == 40, 20));
        Assert.Equal(["notes"], await Rig.Query(Rig.HostDb, "SELECT table_name FROM information_schema.tables WHERE table_schema='public'"));
    }
}
