using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using MPAudit.Contracts;
using MPAudit.Tests;
using MPCore.Audit;
using Xunit;
using static MPAudit.Publishing.AuditBacklog;

namespace MPAudit.Publishing.Tests;

/// <summary>What a service does while its records cannot leave it.</summary>
public sealed class BacklogTests : IAsyncLifetime
{
    private const string Unsent = "audit.entries WHERE \"SentAtUtc\" IS NULL";
    private const string Outgoing = "wolverine.wolverine_outgoing_envelopes";

    /// <summary>Seconds. After a restart Wolverine takes up what waits in the outbox a hundred at a time, every five seconds.</summary>
    private const int Drained = 60;
    private readonly Recorder _log = new();
    private Service _service = null!;

    public async Task InitializeAsync()
    {
        if (Service.Postgres is null) return;
        _service = await Service.CreateAsync();
        _service.Logs = _log;
        _service.Configure = audit => (audit.MeasureInterval, audit.MaxInOutbox) = (TimeSpan.FromMilliseconds(100), 200);
    }

    public async Task DisposeAsync()
    {
        if (_service is not null) await _service.DisposeAsync();
    }

    /// <summary>
    /// Wolverine keeps each message of its outbox in memory as well. Without a limit there, a long outage would end the
    /// service long before its disk is full. The second start finds what the first one left, and adds nothing to it.
    /// </summary>
    [IntegrationFact]
    public async Task While_the_broker_is_away_the_records_wait_once_and_not_in_memory()
    {
        await FillAsync(1000);
        long left = 0;
        for (var start = 0; start < 2; start++)
        {
            var host = await _service.StartAsync(kafka: Service.DeadBroker);
            await _service.UntilAsync($"(SELECT count(*) AS found FROM {Outgoing}) AS outbox WHERE found >= 200", 1, Drained);
            await UntilAsync(() => Backlog(host).Records > 950);
            await Task.Delay(1500);
            Assert.DoesNotContain(_log.Entries, entry => entry.Contains("The audit relay failed"));
            // The batch that went over it, with its digest, and no other.
            var waiting = await _service.CountAsync(Outgoing);
            Assert.InRange(waiting, 200, 220);
            if (start == 1) Assert.Equal(left, waiting);
            left = waiting;
            await host.StopAsync();
            // Nobody has confirmed the digests, so it is time to repeat them. Not while the broker is away.
            await _service.SqlAsync("UPDATE mpaudit.sent_digests SET \"SendAgainAtUtc\" = now()");
        }

        await _service.StartAsync();
        await _service.UntilAsync(Unsent, 0, Drained);
        await _service.UntilAsync(Outgoing, 0, Drained);
        var messages = _service.Received(1001);
        Assert.Equal((1001, 1001), (messages.Count, messages.Select(message => Service.Event(message.Value).Id).Distinct().Count()));
        Assert.Equal(1001, _service.Digests(1001).DistinctBy(digest => digest.Id).Sum(digest => digest.Data.Events.Count));
    }

    [IntegrationFact]
    public async Task At_the_limit_a_change_that_needs_its_record_is_refused_until_the_records_have_left()
    {
        _service.Configure += audit => audit.MaxBacklogBytes = 1_000_000;
        await FillAsync(2500);
        var host = await _service.StartAsync(kafka: Service.DeadBroker);
        await UntilAsync(() => Backlog(host).Level >= Level.Full);
        await Assert.ThrowsAsync<AuditCapacityExceededException>(() => Service.PlaceAsync(host, new PlaceOrder("refused")));
        Assert.Equal(0, await _service.CountAsync("orders WHERE \"Id\" = 'refused'"));
        await host.StopAsync();
        Assert.Single(_log.Entries, entry => entry.Contains("and the limit is reached") || entry.Contains("no room for gap records"));

        host = await _service.StartAsync();
        await _service.UntilAsync(Unsent, 0, Drained);
        await UntilAsync(() => Backlog(host) is { Level: Level.Calm, Bytes: 0 });
        await Service.PlaceAsync(host, new PlaceOrder("accepted"));
        Assert.Equal(1, await _service.CountAsync("orders WHERE \"Id\" = 'accepted'"));
    }

    /// <summary>A service that records little has everything in the outbox, where the audit table does not show it.</summary>
    [IntegrationFact]
    public async Task One_record_that_waits_too_long_is_enough_for_a_warning()
    {
        _service.Configure += audit => audit.WarnAfter = TimeSpan.FromSeconds(2);
        var host = await _service.StartAsync(kafka: Service.DeadBroker);
        await _service.SqlAsync(Insert(1));
        await _service.UntilAsync(Outgoing, 2);
        Assert.Equal(Level.Calm, Backlog(host).Level);
        await UntilAsync(() => Backlog(host).Level == Level.Warning);
        Assert.Equal((1, 0), (Backlog(host).Records, Backlog(host).Bytes));
        Assert.Equal(0, await _service.CountAsync(Unsent));
        await Task.Delay(500);
        Assert.Single(_log.Entries, entry => entry.Contains("the oldest has waited"));
        await host.StopAsync();

        host = await _service.StartAsync();
        await _service.UntilAsync(Outgoing, 0, Drained);
        await UntilAsync(() => Backlog(host) is { Records: 0, Level: Level.Calm });
    }

    /// <summary>The audit log may ask for a record of last month. That record has waited since it was asked for.</summary>
    [IntegrationFact]
    public async Task A_record_that_is_sent_again_does_not_count_as_waiting_since_it_was_made()
    {
        await FillAsync(500);
        var host = await _service.StartAsync(kafka: Service.DeadBroker);
        await UntilAsync(() => Backlog(host).Records > 450);
        const string Last = "(SELECT \"EventId\" FROM audit.entries ORDER BY \"Id\" DESC LIMIT 1)";
        await _service.SqlAsync($"ALTER TABLE audit.entries DISABLE TRIGGER {AuditProtection.Trigger}; INSERT INTO mpaudit.repeated_records VALUES ({Last}); UPDATE audit.entries SET \"OccurredAtUtc\" = now() - interval '30 days' WHERE \"EventId\" = {Last}");
        await Task.Delay(1000);
        Assert.InRange(Backlog(host).Age, TimeSpan.Zero, TimeSpan.FromMinutes(1));
        await _service.SqlAsync("DELETE FROM mpaudit.repeated_records");
        await UntilAsync(() => Backlog(host).Age > TimeSpan.FromDays(29));
    }

    /// <summary>Each level is said once, and left only when the backlog is clearly below it.</summary>
    [Fact]
    public void A_level_is_said_once_and_does_not_flutter()
    {
        var log = new Recorder();
        var backlog = new AuditBacklog(new() { MaxBacklogBytes = 1_000_000 }, new Logger<AuditBacklog>(new LoggerFactory([log])));
        (long Bytes, int Minutes, Level Level, AuditCapacity Capacity, int Said)[] steps =
        [
            (0, 0, Level.Calm, AuditCapacity.Available, 0), (499_999, 9, Level.Calm, AuditCapacity.Available, 0),
            (1000, 10, Level.Warning, AuditCapacity.Available, 1), (1000, 0, Level.Calm, AuditCapacity.Available, 2),
            (500_000, 0, Level.Warning, AuditCapacity.Available, 3), (450_000, 0, Level.Warning, AuditCapacity.Available, 3),
            (999_999, 0, Level.Warning, AuditCapacity.Available, 3), (1_000_000, 0, Level.Full, AuditCapacity.GapRecordsOnly, 4),
            (900_000, 0, Level.Full, AuditCapacity.GapRecordsOnly, 4), (1_100_000, 0, Level.Exhausted, AuditCapacity.Exhausted, 5),
            (990_000, 0, Level.Exhausted, AuditCapacity.Exhausted, 5), (989_999, 0, Level.Full, AuditCapacity.GapRecordsOnly, 6),
            (899_999, 0, Level.Warning, AuditCapacity.Available, 7), (0, 0, Level.Calm, AuditCapacity.Available, 8),
        ];
        foreach (var (bytes, minutes, level, capacity, said) in steps)
        {
            backlog.Take(1, bytes, TimeSpan.FromMinutes(minutes));
            Assert.Equal((bytes, level, capacity, said), (bytes, backlog.Last.Level, backlog.Current, log.Entries.Count));
        }

        var unlimited = new AuditBacklog(new() { MaxBacklogBytes = null }, new Logger<AuditBacklog>(new LoggerFactory([log])));
        unlimited.Take(1, long.MaxValue, TimeSpan.Zero);
        Assert.Equal(AuditCapacity.Available, unlimited.Current);
        Assert.Throws<ArgumentOutOfRangeException>(() => new AuditPublishingOptions { Product = "shop", Producer = "a", MaxBacklogBytes = 999_999 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new AuditPublishingOptions { Product = "shop", Producer = "a", WarnAfter = TimeSpan.Zero }.Validate());
    }

    private static Measured Backlog(IHost host) => host.Services.GetRequiredService<AuditBacklog>().Last;

    /// <summary>One order, and copies of its record.</summary>
    private async Task FillAsync(int records)
    {
        var host = await _service.StartAsync(relay: false);
        await Service.PlaceAsync(host, new PlaceOrder("first"));
        await host.StopAsync();
        await _service.SqlAsync($"ALTER TABLE audit.entries DISABLE TRIGGER {AuditProtection.Trigger}; DELETE FROM audit.entries WHERE \"Id\" > (SELECT min(\"Id\") FROM audit.entries); ALTER TABLE audit.entries ENABLE TRIGGER {AuditProtection.Trigger}");
        await _service.SqlAsync(Insert(records));
    }

    private static string Insert(int records) => $$"""
        INSERT INTO audit.entries ("OccurredAtUtc", "ActorKind", "Module", "Category", "EntityType", "EntityId", "Action", "Outcome", "Changes", "Metadata", "EventId", "Scope", "TenantId", "RetentionClass", "AccessAttributes")
        SELECT now(), 1, 'Orders', 0, 'Order', n::text, 'Created', 0, '[{"name": "Status", "after": "placed"}]', '{}', gen_random_uuid(), 0, 'only', 'standard', '{}' FROM generate_series(1, {{records}}) n
        """;

    private static async Task UntilAsync(Func<bool> reached)
    {
        for (var end = DateTime.UtcNow.AddSeconds(20); !reached(); await Task.Delay(50)) Assert.True(DateTime.UtcNow < end, "It took too long.");
    }
}
