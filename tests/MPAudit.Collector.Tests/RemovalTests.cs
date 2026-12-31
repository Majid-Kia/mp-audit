using System.Diagnostics;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using MPAudit.Contracts;
using MPAudit.Tests;
using Npgsql;
using Xunit;

namespace MPAudit.Collector.Tests;

public sealed class RemovalTests : CollectorTest
{
    private static readonly DateTimeOffset March = new(2020, 3, 10, 8, 0, 0, TimeSpan.Zero);
    private const string Trace = "4bf92f3577b34da6a3ce929d0e0e4736";
    private const string HoldEvents = "mpaudit.events WHERE producer = 'mp-audit' AND action = ";

    private AuditRemoval Removal(Action<AuditRemovalOptions>? change = null)
    {
        var options = new AuditCollectorOptions { Product = Audit.Product, ConnectionString = Audit.CollectorConnection };
        options.RetentionClasses.UnionWith(["standard", "financial"]);
        options.AddProducer(Audit.Producer, ["Order"]);
        (options.Removal.Enabled, options.Removal.ConnectionString, options.Removal.Periods["standard"]) = (true, Audit.RemovalConnection, "P1Y");
        change?.Invoke(options.Removal);
        options.Validate();
        return new(options, LoggerFactory.Create(logging => logging.AddProvider(Audit.LogProvider)).CreateLogger<AuditRemoval>());
    }

    private async Task<bool> RunAsync(Action<AuditRemovalOptions>? change = null)
    {
        using var removal = Removal(change);
        return await removal.RunAsync(default);
    }

    private AuditEvent Old(string id, string tenant = "t-1", DateTimeOffset? time = null, string? trace = null, string retention = "standard") =>
        Audit.Event(id, data => data with { Scope = new(AuditEventScope.Tenant, tenant), TraceId = trace, RetentionClass = retention }, time ?? March);

    /// <summary>The ids of the records whose events are in the log, as its reader finds them.</summary>
    private async Task<string> InLogAsync(string tenant = "t-1")
    {
        await using var connection = new NpgsqlConnection(Audit.ReaderConnection);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand($$"""
            SELECT set_config('mpaudit.scopes', '{tenant:{{tenant}}}', false);
            SELECT coalesce(string_agg(entity_id, ',' ORDER BY entity_id), '') FROM mpaudit.events WHERE producer <> 'mp-audit'
            """, connection);
        await using var reader = await command.ExecuteReaderAsync();
        await reader.NextResultAsync();
        await reader.ReadAsync();
        return reader.GetString(0);
    }

    private AuditHolds Holds() => new(new() { ConnectionString = Audit.HoldConnection, Product = Audit.Product, RetentionClass = "financial" });

    private static readonly AuditHoldActor Lara = new("lara", "web"), Omid = new("omid", "web");

    private static async Task<AuditHold> ApprovedAsync(AuditHolds holds, AuditHoldSelector selector, string scope = "tenant:t-1")
    {
        var asked = await holds.RequestAsync(scope, new(selector, "C-1", "a dispute", "court", new(2030, 1, 1), null), Lara, default);
        return await holds.DecideAsync([scope], asked.Id, asked.Requests[^1].Id, true, null, Omid, default);
    }

    private async Task ReleasedAsync(AuditHolds holds, AuditHold hold, int daysAgo)
    {
        var asked = await holds.RequestReleaseAsync([hold.Scope], hold.Id, "settled", "S-1", Lara, default);
        await holds.DecideAsync([hold.Scope], hold.Id, asked.Requests[^1].Id, true, null, Omid, default);
        await Audit.SqlAsync($"UPDATE mpaudit.legal_holds SET released_at = now() - interval '{daysAgo} days' WHERE id = '{hold.Id}'");
    }

    private AuditHoldSelector Orders(params string[] ids) => new() { Producer = Audit.Producer, EntityType = "Order", EntityIds = ids };

    private Task<string> RecordAsync(int round = 1) =>
        Audit.ScalarAsync<string>($"SELECT concat_ws(' ', retention_class, month, period, state, events, held) FROM mpaudit.removals WHERE round = {round}");

    /// <summary>A month is kept for its whole period from its end: an event of its last day no shorter than its class says.</summary>
    [IntegrationFact]
    public async Task A_month_goes_when_its_period_has_passed_and_not_before()
    {
        var now = DateTime.UtcNow;
        var month = new DateTimeOffset(now.Year, now.Month, 1, 0, 0, 0, TimeSpan.Zero);
        await Audit.StoreAsync(Old("before", time: month.AddMonths(-1).AddTicks(-10)), Old("last", time: month.AddMonths(-1)), Old("this", time: month),
            Old("forever", retention: "financial"), Old("ancient"));
        Assert.True(await RunAsync(removal => removal.Periods["standard"] = "P1M"));
        Assert.Equal("forever,last,this", await InLogAsync());
        // The month that has not passed yet is closed, the current one is not, and a class without a period is left alone.
        Assert.Equal(2, await Audit.CountAsync("mpaudit.removals WHERE state = 'removed' AND events = 1 AND held = 0 AND holds = '[]' AND checked_at IS NOT NULL AND authorized_at IS NOT NULL"));
        Assert.Equal(1, await Audit.CountAsync("mpaudit.removals WHERE state = 'closed' AND removed_at IS NULL"));
        Assert.Equal(3, await Audit.CountAsync("mpaudit.removals"));
        Assert.True(await RunAsync(removal => removal.Periods["standard"] = "P1M"));
        Assert.Equal(3, await Audit.CountAsync("mpaudit.removals"));
    }

    /// <summary>Whoever shortens a period cannot take away what was closed under a longer one, and whoever makes it longer keeps what is still there.</summary>
    [IntegrationFact]
    public async Task Of_the_period_at_the_close_and_the_period_now_the_longer_one_counts()
    {
        await Audit.StoreAsync(Old("1"));
        Assert.True(await RunAsync(removal => removal.Periods["standard"] = "P90Y"));
        Assert.True(await RunAsync(removal => removal.Periods["standard"] = "P1D"));
        Assert.Equal(("1", "standard 2020-03-01 P90Y closed"), (await InLogAsync(), await RecordAsync()));
        await Audit.SqlAsync("UPDATE mpaudit.removals SET period = 'P1D'");
        Assert.True(await RunAsync(removal => removal.Periods["standard"] = "P90Y"));
        Assert.Equal("1", await InLogAsync());
        Assert.True(await RunAsync(removal => removal.Periods["standard"] = "P1Y"));
        Assert.Equal("", await InLogAsync());
    }

    /// <summary>The whole life of a hold: it keeps its events after their period, through its release and the time after it.</summary>
    [IntegrationFact]
    public async Task Events_under_a_hold_stay_as_they_are_until_its_release_is_old_enough()
    {
        var disputed = Old("1", trace: Trace);
        await Audit.StoreAsync(disputed, Old("2", trace: Trace), Old("3"), Old("1", "t-2", trace: Trace));
        // The payment is in another class and month, and only shares the trace.
        await Audit.StoreAsync(Old("payment", trace: Trace, time: March.AddMonths(1)));
        await using var holds = Holds();
        var hold = await ApprovedAsync(holds, Orders("1") with { IncludeRelated = true });
        var other = await ApprovedAsync(holds, Orders("2"));
        var before = await Audit.ScalarAsync<string>("SELECT to_jsonb(e)::text FROM mpaudit.events e WHERE entity_id = '1' AND scope = 'tenant:t-1'");

        Assert.True(await RunAsync());
        Assert.Equal(("1,2,payment", ""), (await InLogAsync(), await InLogAsync("t-2")));
        Assert.Equal(before, await Audit.ScalarAsync<string>("SELECT to_jsonb(e)::text FROM mpaudit.events e WHERE entity_id = '1'"));
        Assert.Equal("standard 2020-03-01 P1Y removed 4 2", await Audit.ScalarAsync<string>("SELECT concat_ws(' ', retention_class, month, period, state, events, held) FROM mpaudit.removals WHERE month = '2020-03-01'"));
        Assert.Equal("2 1", await Audit.ScalarAsync<string>($"SELECT string_agg(h ->> 'events', ' ' ORDER BY h ->> 'id' = '{other.Id}') FROM mpaudit.removals, jsonb_array_elements(holds) h WHERE month = '2020-03-01'"));
        Assert.Equal(2, await Audit.CountAsync("pg_tables WHERE schemaname = 'mpaudit_held'") + await Audit.CountAsync("pg_tables WHERE schemaname = 'mpaudit' AND tablename = 'events_standard_202004'"));
        Assert.Equal(0, await Audit.CountAsync("mpaudit.held_events WHERE month = '2020-03-01'"));
        // One event for each hold and month it kept: two holds in March, and the first in April.
        Assert.Equal(1, await Audit.CountAsync($$"""
            {{HoldEvents}}'audit.hold.events-kept' AND entity_id = '{{hold.Id}}' AND scope = 'tenant:t-1' AND actor_kind = 'system' AND retention_class = 'financial'
                AND event -> 'data' -> 'metadata' = '{"retentionClass":"standard","month":"2020-03","events":"2"}'
            """));
        Assert.Equal(3, await Audit.CountAsync(HoldEvents + "'audit.hold.events-kept'"));

        // Nothing changes while nothing changes.
        Assert.True(await RunAsync());
        Assert.Equal((2, 3), (await Audit.CountAsync("mpaudit.removals"), await Audit.CountAsync(HoldEvents + "'audit.hold.events-kept'")));

        await ReleasedAsync(holds, hold, daysAgo: 29);
        Assert.True(await RunAsync());
        Assert.Equal("1,2,payment", await InLogAsync());
        await Audit.SqlAsync("UPDATE mpaudit.legal_holds SET released_at = now() - interval '31 days' WHERE released_at IS NOT NULL");
        Assert.True(await RunAsync());
        // The second hold still covers one of them.
        Assert.Equal("2", await InLogAsync());
        Assert.Equal("2 removed 2 1", await Audit.ScalarAsync<string>("SELECT concat_ws(' ', round, state, events, held) FROM mpaudit.removals WHERE month = '2020-03-01' ORDER BY round DESC LIMIT 1"));
        Assert.Equal(2, await Audit.CountAsync(HoldEvents + $"'audit.hold.events-given-up' AND entity_id = '{hold.Id}'"));

        await ReleasedAsync(holds, other, daysAgo: 31);
        Assert.True(await RunAsync());
        Assert.Equal("", await InLogAsync());
        Assert.Equal(1, await Audit.CountAsync(HoldEvents + $"'audit.hold.events-given-up' AND entity_id = '{other.Id}'"));
        Assert.Equal(0, await Audit.CountAsync("pg_tables WHERE schemaname = 'mpaudit_held'"));
        Assert.Equal((3, 0), (await Audit.CountAsync("mpaudit.removals WHERE month = '2020-03-01'"), await Audit.CountAsync("mpaudit.removals WHERE state <> 'removed'")));
    }

    /// <summary>A request that nobody approved protects nothing; one about a hold in force leaves it in force.</summary>
    [IntegrationFact]
    public async Task Only_a_hold_in_force_keeps_events()
    {
        await Audit.StoreAsync(Old("asked"), Old("refused"), Old("changing"), Old("ending"), Old("unknown"));
        await using var holds = Holds();
        await holds.RequestAsync("tenant:t-1", new(Orders("asked"), "C", "r", "a", new(2030, 1, 1), null), Lara, default);
        var refused = await holds.RequestAsync("tenant:t-1", new(Orders("refused"), "C", "r", "a", new(2030, 1, 1), null), Lara, default);
        await holds.DecideAsync(["tenant:t-1"], refused.Id, refused.Requests[0].Id, false, "no", Omid, default);
        await holds.RequestChangeAsync(["tenant:t-1"], (await ApprovedAsync(holds, Orders("changing"))).Id, Orders("asked"), "r", Lara, default);
        await holds.RequestReleaseAsync(["tenant:t-1"], (await ApprovedAsync(holds, Orders("ending"))).Id, "r", "S", Lara, default);
        // A state of a later version of the package.
        var unknown = await ApprovedAsync(holds, Orders("unknown"));
        await Audit.SqlAsync($"ALTER TABLE mpaudit.legal_holds DROP CONSTRAINT legal_holds_state_check; UPDATE mpaudit.legal_holds SET state = 'suspended' WHERE id = '{unknown.Id}'");
        Assert.True(await RunAsync());
        Assert.Equal("changing,ending,unknown", await InLogAsync());
    }

    [IntegrationFact]
    public async Task With_the_rule_partition_one_event_under_a_hold_keeps_the_whole_month()
    {
        await Audit.StoreAsync(Old("1"), Old("2"), Old("1", "t-2"), Old("later", time: March.AddMonths(1)));
        await using var holds = Holds();
        var hold = await ApprovedAsync(holds, Orders("1"));
        for (var run = 0; run < 2; run++) Assert.True(await RunAsync(removal => removal.HoldRule = AuditHoldRule.Partition));
        Assert.Equal(("1,2", "1"), (await InLogAsync(), await InLogAsync("t-2")));
        Assert.Equal(1, await Audit.CountAsync("mpaudit.removals WHERE month = '2020-03-01' AND state = 'hold-checked' AND events = 3 AND held = 1"));
        // Said once, and not in every run.
        Assert.Equal(1, await Audit.CountAsync(HoldEvents + "'audit.hold.events-kept'"));
        // Nothing of the month is gone, so what comes late is still welcome.
        await Audit.StoreAsync(Old("3"));
        await ReleasedAsync(holds, hold, daysAgo: 31);
        Assert.True(await RunAsync(removal => removal.HoldRule = AuditHoldRule.Partition));
        Assert.Equal(("", ""), (await InLogAsync(), await InLogAsync("t-2")));
        Assert.Equal(1, await Audit.CountAsync(HoldEvents + "'audit.hold.events-given-up'"));
    }

    /// <summary>In doubt the events stay, all of them, and somebody hears of it.</summary>
    [IntegrationFact]
    public async Task A_hold_that_cannot_be_read_stops_the_removal()
    {
        await Audit.StoreAsync(Old("1"), Old("2"));
        await using var holds = Holds();
        var hold = await ApprovedAsync(holds, Orders("1"));
        await Audit.SqlAsync("UPDATE mpaudit.legal_holds SET selector = selector || '{\"orClient\":\"web\"}'");
        await Assert.ThrowsAsync<JsonException>(() => RunAsync());
        await Audit.SqlAsync($"UPDATE mpaudit.legal_holds SET selector = '{{}}' WHERE id = '{hold.Id}'");
        await Assert.ThrowsAsync<InvalidOperationException>(() => RunAsync());
        await Audit.SqlAsync($"REVOKE EXECUTE ON FUNCTION mpaudit.keeping_holds(interval) FROM {Audit.RemovalRole}");
        using (var removal = Removal(options => options.Interval = TimeSpan.FromMilliseconds(100)))
        {
            await removal.StartAsync(default);
            await UntilLoggedAsync("Old audit events could not be removed", 2);
            await removal.StopAsync(default);
        }

        Assert.Equal(("1,2", "standard 2020-03-01 P1Y closed"), (await InLogAsync(), await RecordAsync()));
    }

    private async Task AuthorizedAsync()
    {
        await AuditHost.RunAsync(Audit.RemovalConnection, "SELECT mpaudit.close_months('{standard}', '{P1Y}')");
        await AuditHost.RunAsync(Audit.RemovalConnection, "SELECT mpaudit.record_hold_check('standard', '2020-03-01', '[]', false)");
        await AuditHost.RunAsync(Audit.RemovalConnection, "SELECT mpaudit.authorize_removal('standard', '2020-03-01')");
    }

    private async Task<bool> RemoveAsync()
    {
        await using var source = NpgsqlDataSource.Create(Audit.RemovalConnection);
        await using var command = source.CreateCommand("SELECT mpaudit.remove_month('standard', '2020-03-01', '30 days')");
        return (bool)(await command.ExecuteScalarAsync())!;
    }

    /// <summary>The answer of the hold check is old when the month goes. What changed in between must count.</summary>
    [IntegrationTheory]
    [InlineData("approved")]
    [InlineData("changed")]
    [InlineData("added")]
    public async Task What_changes_after_the_hold_check_stops_the_removal(string what)
    {
        await Audit.StoreAsync(Old("1"), Old("2"));
        await using var holds = Holds();
        if (what == "changed")
        {
            // It covered nothing of this month when the check asked it.
            var hold = await ApprovedAsync(holds, Orders("9"));
            await AuditHost.RunAsync(Audit.RemovalConnection, "SELECT mpaudit.close_months('{standard}', '{P1Y}')");
            await AuditHost.RunAsync(Audit.RemovalConnection, $$"""SELECT mpaudit.record_hold_check('standard', '2020-03-01', '[{"id":"{{hold.Id}}","scope":"tenant:t-1","version":{{hold.Version}}}]', false)""");
            await AuditHost.RunAsync(Audit.RemovalConnection, "SELECT mpaudit.authorize_removal('standard', '2020-03-01')");
            var asked = await holds.RequestChangeAsync([hold.Scope], hold.Id, Orders("1"), "r", Lara, default);
            await holds.DecideAsync([hold.Scope], hold.Id, asked.Requests[^1].Id, true, null, Omid, default);
        }
        else
        {
            await AuthorizedAsync();
            if (what == "approved") await ApprovedAsync(holds, Orders("1"));
            else await Audit.StoreAsync(Old("3"));
        }

        Assert.False(await RemoveAsync());
        Assert.Equal(what == "added" ? "1,2,3" : "1,2", await InLogAsync());
        Assert.StartsWith("standard 2020-03-01 P1Y closed", await RecordAsync());
        Assert.True(await RunAsync());
        Assert.Equal(what == "added" ? "" : "1", await InLogAsync());
    }

    /// <summary>An approval that has not committed yet is not visible, and must still not be overtaken.</summary>
    [IntegrationFact]
    public async Task A_hold_that_is_being_approved_is_waited_for()
    {
        await Audit.StoreAsync(Old("1"), Old("2"));
        await using var holds = Holds();
        var asked = await holds.RequestAsync("tenant:t-1", new(Orders("1"), "C", "r", "a", new(2030, 1, 1), null), Lara, default);
        await AuthorizedAsync();
        await using var approval = new NpgsqlConnection(Audit.Admin);
        await approval.OpenAsync();
        await using var transaction = await approval.BeginTransactionAsync();
        await using (var approve = new NpgsqlCommand($"UPDATE mpaudit.legal_holds SET state = 'active', version = 2 WHERE id = '{asked.Id}'", approval, transaction)) await approve.ExecuteNonQueryAsync();

        var removing = RemoveAsync();
        await Task.Delay(500);
        Assert.False(removing.IsCompleted);
        await transaction.CommitAsync();
        Assert.False(await removing);
        // And one that takes too long puts the month off.
        await using var next = await approval.BeginTransactionAsync();
        await using (var lockIt = new NpgsqlCommand($"UPDATE mpaudit.legal_holds SET version = version WHERE id = '{asked.Id}'", approval, next)) await lockIt.ExecuteNonQueryAsync();
        Assert.False(await RunAsync());
        Assert.Equal("1,2", await InLogAsync());
        await next.RollbackAsync();
        Assert.True(await RunAsync());
        Assert.Equal("1", await InLogAsync());
    }

    /// <summary>An event under a hold that arrives after the search for such events and before all are counted.</summary>
    [IntegrationFact]
    public async Task An_event_that_arrives_in_the_middle_of_the_hold_check_is_not_lost()
    {
        await Audit.StoreAsync(Old("1"), Old("2"));
        await using var holds = Holds();
        await ApprovedAsync(holds, Orders("1"));
        // The first lock stops the check before it begins, and the second one between the search and the count.
        await using var first = await LockedAsync("mpaudit.held_events");
        var removing = RunAsync();
        await WaitingAsync("mpaudit.held_events");
        await using var second = await LockedAsync("mpaudit.removals");
        await first.CloseAsync();
        await WaitingAsync("mpaudit.removals");
        await Audit.StoreAsync(Old("1"));
        await second.CloseAsync();
        Assert.False(await removing);
        Assert.Equal("1,1,2", await InLogAsync());
        Assert.True(await RunAsync());
        Assert.Equal("1,1", await InLogAsync());

        async Task<NpgsqlConnection> LockedAsync(string table)
        {
            var connection = new NpgsqlConnection(Audit.Admin);
            await connection.OpenAsync();
            await using var command = new NpgsqlCommand($"BEGIN; LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE", connection);
            await command.ExecuteNonQueryAsync();
            return connection;
        }

        Task WaitingAsync(string table) => Audit.UntilAsync($"pg_locks WHERE NOT granted AND relation = '{table}'::regclass", 1);
    }

    /// <summary>PostgreSQL has no statistics of what was written a moment ago, and once took minutes for this.</summary>
    [IntegrationFact]
    public async Task A_hold_on_very_many_events_does_not_take_long()
    {
        await Audit.StoreAsync(Old("1"), Old("other", "t-2"));
        await Audit.SqlAsync("""
            INSERT INTO mpaudit.events (source, event_id, event_time, producer, scope, retention_class, category, module, action, outcome, actor_kind, entity_type, entity_id, event)
            SELECT source, gen_random_uuid(), event_time + i * interval '1 second', producer, scope, retention_class, category, module, action, outcome, actor_kind, entity_type, 'many', event
            FROM mpaudit.events, generate_series(1, 30000) i WHERE entity_id = '1'
            """);
        await using var holds = Holds();
        await ApprovedAsync(holds, new() { Producer = Audit.Producer });
        var watch = Stopwatch.StartNew();
        Assert.True(await RunAsync().WaitAsync(TimeSpan.FromSeconds(60)));
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(12), $"It took {watch.Elapsed}.");
        Assert.Equal(30001, await Audit.CountAsync("mpaudit.events WHERE scope = 'tenant:t-1' AND producer <> 'mp-audit'"));
        Assert.Equal(0, await Audit.CountAsync("mpaudit.events WHERE scope = 'tenant:t-2'"));
    }

    /// <summary>A long export holds on to the month. The removal waits a moment and gives way, so others can read and write.</summary>
    [IntegrationFact]
    public async Task A_month_that_is_being_read_is_removed_later()
    {
        await Audit.StoreAsync(Old("1"));
        await using var export = new NpgsqlConnection(Audit.ReaderConnection);
        await export.OpenAsync();
        await using var transaction = await export.BeginTransactionAsync();
        await using (var read = new NpgsqlCommand("SELECT count(*) FROM mpaudit.events", export, transaction)) await read.ExecuteScalarAsync();

        var watch = Stopwatch.StartNew();
        var removing = RunAsync();
        while (!removing.IsCompleted) await InLogAsync();
        Assert.False(await removing);
        Assert.InRange(watch.Elapsed, TimeSpan.FromSeconds(1.5), TimeSpan.FromSeconds(10));
        Assert.Equal("1", await InLogAsync());
        await Audit.StoreAsync(Old("new", time: DateTimeOffset.UtcNow));
        await transaction.CommitAsync();
        Assert.True(await RunAsync());
        Assert.Equal("new", await InLogAsync());
    }

    /// <summary>A process that dies after any step leaves something the next run can start from.</summary>
    [IntegrationFact]
    public async Task A_removal_that_broke_off_is_taken_up_from_the_hold_check()
    {
        await Audit.StoreAsync(Old("1"), Old("2"), Old("3"));
        await using var holds = Holds();
        var hold = await ApprovedAsync(holds, Orders("1"));
        // The dead process had copied an event for a hold, and that is no longer all.
        await AuditHost.RunAsync(Audit.RemovalConnection, "SELECT mpaudit.close_months('{standard}', '{P1Y}')");
        await AuditHost.RunAsync(Audit.RemovalConnection, $"INSERT INTO mpaudit.held_events SELECT 'standard', '2020-03-01', source, event_id, '{hold.Id}' FROM mpaudit.identities WHERE retention_class = 'standard' ORDER BY event_id LIMIT 1");
        await AuditHost.RunAsync(Audit.RemovalConnection, $$"""SELECT mpaudit.record_hold_check('standard', '2020-03-01', '[{"id":"{{hold.Id}}","scope":"tenant:t-1","version":{{hold.Version}}}]', false)""");
        await AuditHost.RunAsync(Audit.RemovalConnection, "SELECT mpaudit.authorize_removal('standard', '2020-03-01')");
        await ApprovedAsync(holds, Orders("2"));
        // Two replicas start at the same moment.
        Assert.All(await Task.WhenAll(RunAsync(), RunAsync()), Assert.True);
        Assert.Equal("1,2", await InLogAsync());
        Assert.Equal(1, await Audit.CountAsync("mpaudit.removals WHERE state = 'removed' AND held = 2 AND events = 3"));
        Assert.Equal(1, await Audit.CountAsync("pg_tables WHERE schemaname = 'mpaudit_held'"));
    }

    /// <summary>The functions protect the log against a mistake of this package too.</summary>
    [IntegrationFact]
    public async Task The_user_of_the_removal_can_only_go_the_whole_way_and_others_cannot_go_it_at_all()
    {
        await Audit.StoreAsync(Old("1"), Old("2"));
        var month = "'standard', '2020-03-01'";
        await RefusedAsync(Audit.RemovalConnection, "42501", "UPDATE mpaudit.events SET action = 'x'", "DELETE FROM mpaudit.events", "TRUNCATE mpaudit.events", "DROP TABLE mpaudit.events", "DROP TABLE mpaudit.events_standard_202003",
            "DELETE FROM mpaudit.identities", "INSERT INTO mpaudit.removals (retention_class, month, period) VALUES ('standard', '2020-03-01', 'P1D')", "UPDATE mpaudit.removals SET state = 'authorized'", "DELETE FROM mpaudit.removals",
            "UPDATE mpaudit.legal_holds SET state = 'released'", "SELECT * FROM mpaudit.legal_holds");
        await RefusedAsync(Audit.RemovalConnection, "P0001", $"SELECT mpaudit.record_hold_check({month}, '[]', false)", $"SELECT mpaudit.authorize_removal({month})", $"SELECT mpaudit.remove_month({month}, '0')");
        await AuditHost.RunAsync(Audit.RemovalConnection, "SELECT mpaudit.close_months('{standard}', '{P90Y}')");
        await RefusedAsync(Audit.RemovalConnection, "P0001", $"SELECT mpaudit.authorize_removal({month})", $"SELECT mpaudit.remove_month({month}, '0')");
        // A match that names no event of the month: the copy cannot be complete.
        await AuditHost.RunAsync(Audit.RemovalConnection, $"INSERT INTO mpaudit.held_events VALUES ({month}, 'x', gen_random_uuid(), gen_random_uuid()); SELECT mpaudit.record_hold_check({month}, '[]', false)");
        await RefusedAsync(Audit.RemovalConnection, "P0001", $"SELECT mpaudit.authorize_removal({month})");
        await AuditHost.RunAsync(Audit.RemovalConnection, $"DELETE FROM mpaudit.held_events; SELECT mpaudit.record_hold_check({month}, '[]', false); SELECT mpaudit.authorize_removal({month})");
        await RefusedAsync(Audit.RemovalConnection, "P0001", $"SELECT mpaudit.remove_month({month}, '0')");
        foreach (var other in new[] { Audit.CollectorConnection, Audit.ReaderConnection, Audit.HoldConnection })
        {
            await RefusedAsync(other, "42501", "SELECT mpaudit.close_months('{standard}', '{P1D}')", $"SELECT mpaudit.record_hold_check({month}, '[]', false)", $"SELECT mpaudit.authorize_removal({month})",
                $"SELECT mpaudit.remove_month({month}, '0')", "SELECT mpaudit.forget_identities('standard', '2020-03-10')", "SELECT mpaudit.keeping_holds('0')", "DELETE FROM mpaudit.held_events");
        }

        Assert.Equal("1,2", await InLogAsync());
        // A collector with this user could remove what it stores, and the host says so.
        await using var store = new AuditStore(Audit.RemovalConnection);
        Assert.True((await store.InspectAsync(default)).MayChangeEvents);

        static async Task RefusedAsync(string connection, string state, params string[] commands)
        {
            foreach (var sql in commands)
            {
                var refused = await Assert.ThrowsAsync<PostgresException>(() => AuditHost.RunAsync(connection, sql));
                Assert.Equal((sql, state), (sql, refused.SqlState));
            }
        }
    }

    /// <summary>The whole way through the broker: what comes for a removed month is kept apart, is not missing, and does not bring the month back.</summary>
    [IntegrationTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task An_event_for_a_removed_month_goes_to_the_quarantine_and_is_not_asked_for_again(bool somethingIsHeld)
    {
        var known = Old("1");
        await Audit.StoreAsync(known, Old("2"));
        await using var holds = Holds();
        if (somethingIsHeld) await ApprovedAsync(holds, Orders("2"));
        Assert.True(await RunAsync());
        await Audit.StartAsync(collector => (collector.CheckInterval, collector.MissingAfter) = (TimeSpan.FromMilliseconds(100), TimeSpan.FromSeconds(1)));
        var late = Old("late");
        await Audit.SendAsync(known, late, late, Old("new", time: DateTimeOffset.UtcNow));
        await Audit.SendAsync(Audit.Digest(1, known, late));
        await Audit.UntilAsync("mpaudit.producers WHERE received_through = 1", 1);
        await UntilOffsetAsync(5);
        Assert.Equal(somethingIsHeld ? "2,new" : "new", await InLogAsync());
        Assert.Equal((1, 1), (await Audit.CountAsync("mpaudit.quarantine WHERE reason = 'month-removed' AND detail = 'standard'"), await Audit.CountAsync("mpaudit.quarantine")));
        await Audit.UntilAsync("mpaudit.producers WHERE missing_events = 0 AND NOT EXISTS (SELECT FROM mpaudit.digests)", 1);
    }

    /// <summary>Nothing an event may meet on its way in makes it disappear.</summary>
    [IntegrationFact]
    public async Task An_event_that_arrives_during_the_removal_is_in_the_log_or_in_the_quarantine_or_was_removed_with_its_month()
    {
        await Audit.StoreAsync(Old("first"));
        await using var store = new AuditStore(Audit.CollectorConnection);
        var options = new AuditCollectorOptions { Product = Audit.Product, ConnectionString = Audit.CollectorConnection };
        options.RetentionClasses.Add("standard");
        options.AddProducer(Audit.Producer, ["Order"]);
        var collector = new AuditCollector(options, new AuditGate(options, TimeProvider.System), store, default, Microsoft.Extensions.Logging.Abstractions.NullLogger<AuditCollector>.Instance);
        var sent = 0;
        using var enough = new CancellationTokenSource();
        var writers = Enumerable.Range(0, 4).Select(_ => Task.Run(async () =>
        {
            while (!enough.IsCancellationRequested)
            {
                var message = new ReceivedAuditMessage(Audit.Topic, JsonSerializer.SerializeToUtf8Bytes(Old("x")));
                try { await collector.CollectAsync(message, default); }
                catch (Exception exception) { Assert.True(await collector.PersistAsync(message, exception)); }
                Interlocked.Increment(ref sent);
                // Without a pause the events never stay as the hold check saw them, and the month waits for ever.
                await Task.Delay(Random.Shared.Next(200));
            }
        })).ToArray();
        for (var watch = Stopwatch.StartNew(); await Audit.CountAsync("mpaudit.removals WHERE state = 'removed'") == 0;)
        {
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(30), "The month was never removed.");
            await RunAsync();
        }

        await Task.Delay(500);
        await enough.CancelAsync();
        await Task.WhenAll(writers);
        var refused = await Audit.CountAsync("mpaudit.quarantine");
        Assert.True(refused > 0);
        Assert.Equal(sent + 1, refused + await Audit.CountAsync("mpaudit.events WHERE producer <> 'mp-audit'") + await Audit.ScalarAsync<long>("SELECT events FROM mpaudit.removals"));
    }

    [IntegrationFact]
    public async Task The_identities_of_removed_events_go_thirty_days_later_and_those_of_held_events_stay()
    {
        await Audit.StoreAsync(Old("1"), Old("2"), Old("last", time: new(2020, 3, 31, 23, 59, 59, TimeSpan.Zero)), Old("next", time: March.AddMonths(1), retention: "financial"));
        await using var holds = Holds();
        await ApprovedAsync(holds, Orders("1"));
        Assert.True(await RunAsync());
        Assert.True(await RunAsync());
        const string Old2020 = "mpaudit.identities WHERE event_time < '2021-01-01'";
        Assert.Equal(4, await Audit.CountAsync(Old2020));
        Assert.Equal(1, await Audit.CountAsync("mpaudit.removals WHERE identities_until > now() + interval '29 days'"));
        await Audit.SqlAsync("UPDATE mpaudit.removals SET identities_until = now()");
        Assert.True(await RunAsync());
        Assert.Equal(2, await Audit.CountAsync(Old2020));
        Assert.Equal(1, await Audit.CountAsync(Old2020 + " AND event_id = (SELECT event_id FROM mpaudit.events WHERE entity_id = '1')"));
        Assert.Equal(1, await Audit.CountAsync("mpaudit.removals WHERE identities_until IS NULL"));
    }

    /// <summary>The backend does it by itself, from the file of the product, and only when the file says so.</summary>
    [IntegrationTheory]
    [InlineData("on")]
    [InlineData("off")]
    public async Task The_backend_removes_what_the_profile_says(string removal)
    {
        await Audit.StoreAsync(Old("1"), Old("2"), Old("3", retention: "financial"));
        await using var holds = Holds();
        await ApprovedAsync(holds, Orders("1"));
        var profile = AuditProfile.Parse($$"""
            schema: mpaudit.profile/v1
            product: { key: {{Audit.Product}}, environment: test }
            tenancy: { mode: single, defaultTenant: t-1 }
            access: { roles: { auditor: [search] } }
            retention: { classes: { standard: P1Y, financial: P90Y }, default: standard, removal: {{removal}} }
            producers: [{ name: other, entityTypes: [] }]
            """);
        await Audit.StartAsync(collector =>
        {
            collector.UseProfile(profile).Removal.ConnectionString = Audit.RemovalConnection;
            (collector.Product, collector.Removal.Interval) = (Audit.Product, TimeSpan.FromMilliseconds(100));
        });
        if (removal == "on") await Audit.UntilAsync("mpaudit.removals WHERE state = 'removed'", 1);
        else await Task.Delay(1500);
        Assert.Equal(removal == "on" ? "1,3" : "1,2,3", await InLogAsync());
        Assert.Equal(removal == "on" ? 2 : 0, await Audit.CountAsync("mpaudit.removals"));
    }

    [Theory]
    [InlineData("standard", "P1Y", "", "set Removal.ConnectionString")]
    [InlineData("standard", "1 year", "x", "The period '1 year' of the retention class 'standard' is not one of")]
    [InlineData("standard", "P0D", "x", "The period 'P0D' of the retention class 'standard' is not one of")]
    [InlineData("standrad", "P1Y", "x", "Removal.Periods names 'standrad'")]
    [InlineData(null, "", "x", "no retention class has a period")]
    public void A_removal_that_cannot_work_is_refused(string? name, string period, string connection, string expected)
    {
        var options = new AuditCollectorOptions { Product = "p", ConnectionString = "x" };
        options.RetentionClasses.Add("standard");
        options.AddProducer("orders", []);
        (options.Removal.Enabled, options.Removal.ConnectionString) = (true, connection);
        if (name is not null) options.Removal.Periods[name] = period;
        Assert.Contains(expected, Assert.ThrowsAny<Exception>(options.Validate).Message);
    }

    [Fact]
    public void What_is_said_about_the_holds_is_in_the_class_that_stays_longest()
    {
        var removal = new AuditRemovalOptions { Periods = { ["a"] = "P100M", ["b"] = "P8Y", ["c"] = "P3000D" } };
        Assert.Equal("a", removal.LongestClass(["a", "b", "c"]));
        // Without a period it is kept for ever.
        Assert.Equal("d", removal.LongestClass(["a", "b", "c", "d"]));
    }
}
