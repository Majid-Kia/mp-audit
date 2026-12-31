using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using MPAudit.Contracts;
using MPAudit.Tests;
using Xunit;

namespace MPAudit.Publishing.Tests;

/// <summary>What a service does with the answers of the audit log. The answers are given by hand; the whole way is tested with the collector.</summary>
public sealed class ReceiptTests : IAsyncLifetime
{
    private const string Digests = "mpaudit.sent_digests WHERE ";
    private const string Records = "audit.entries";
    private Service _service = null!;

    public async Task InitializeAsync()
    {
        if (new IntegrationFactAttribute().Skip is null) _service = await Service.CreateAsync();
    }

    public async Task DisposeAsync()
    {
        if (_service is not null) await _service.DisposeAsync();
    }

    private Task HearAsync(IHost host, Guid[]? confirmed = null, long[]? numbers = null, AuditDigestRange[]? ranges = null, Dictionary<Guid, IReadOnlyList<Guid>>? events = null, string product = "shop", string? producer = null) =>
        host.Services.GetRequiredService<AuditReceiver>().HearAsync(new AuditReceipt
        {
            Id = Guid.NewGuid().ToString(), Source = AuditContract.SourceOf(product), Time = DateTimeOffset.UtcNow, Data = new(producer ?? _service.Name, confirmed ?? [], [.. (numbers ?? []).Select(number => new AuditDigestRange(number, number)), .. ranges ?? []], events ?? []),
        }, default);

    /// <summary>Places orders one after the other, so that each has a digest of its own.</summary>
    private async Task<List<AuditDigest>> PlaceAsync(IHost host, int orders)
    {
        for (var i = 1; i <= orders; i++)
        {
            await Service.PlaceAsync(host, new PlaceOrder(i.ToString()));
            await _service.UntilAsync(Records + " WHERE \"SentAtUtc\" IS NULL", 0);
        }

        // One may have come twice already.
        return [.. _service.Digests(orders * 2).Where(digest => digest.Data.Events.Count > 0).DistinctBy(digest => digest.Id)];
    }

    [IntegrationFact]
    public async Task A_copy_is_deleted_only_when_it_is_confirmed_and_old_enough()
    {
        _service.Configure = audit => (audit.ConfirmAfter, audit.KeepConfirmed) = (TimeSpan.FromMinutes(5), TimeSpan.FromHours(1));
        var host = await _service.StartAsync();
        var digests = await PlaceAsync(host, 3);
        await HearAsync(host, [Guid.Parse(digests[0].Id)], producer: "another");
        await HearAsync(host, [Guid.Parse(digests[0].Id)], product: "another");
        Assert.Equal(0, await _service.CountAsync(Digests + "\"ConfirmedAtUtc\" IS NOT NULL"));

        // The first and the last are confirmed, the second is not.
        await HearAsync(host, [Guid.Parse(digests[0].Id), Guid.Parse(digests[2].Id), Guid.NewGuid()]);
        Assert.Equal(2, await _service.CountAsync(Digests + "\"ConfirmedAtUtc\" IS NOT NULL AND \"SendAgainAtUtc\" IS NULL"));
        await host.StopAsync();

        _service.Configure = audit => (audit.ConfirmAfter, audit.KeepConfirmed) = (TimeSpan.FromSeconds(10), null);
        host = await _service.StartAsync();
        await _service.SqlAsync("UPDATE mpaudit.sent_digests SET \"ConfirmedAtUtc\" = \"ConfirmedAtUtc\" - interval '59 minutes'");
        await Task.Delay(1500);
        Assert.Equal(6, await _service.CountAsync(Records));
        await host.StopAsync();

        _service.Configure = audit => (audit.ConfirmAfter, audit.KeepConfirmed) = (TimeSpan.FromSeconds(10), TimeSpan.FromHours(1));
        host = await _service.StartAsync();
        await Task.Delay(1500);
        Assert.Equal(6, await _service.CountAsync(Records));
        await _service.SqlAsync("UPDATE mpaudit.sent_digests SET \"ConfirmedAtUtc\" = \"ConfirmedAtUtc\" - interval '2 minutes'");
        await _service.UntilAsync($"{Digests}\"Number\" = {digests[0].Data.Number}", 0);
        await Task.Delay(1500);
        // The last digest stays with its records, because the next number follows it.
        Assert.Equal((4, 1, 1), (await _service.CountAsync(Records), await _service.CountAsync($"{Digests}\"Number\" = {digests[1].Data.Number}"), await _service.CountAsync($"{Digests}\"Number\" = {digests[2].Data.Number}")));
        Assert.Equal(0, await _service.CountAsync($"{Records} WHERE \"EventId\" IN ({string.Join(",", digests[0].Data.Events.Keys.Select(id => $"'{id}'"))})"));
        await Service.PlaceAsync(host, new PlaceOrder("next"));
        await _service.UntilAsync($"{Digests}\"Number\" = {digests[2].Data.Number + 1}", 1);
    }

    [IntegrationFact]
    public async Task A_digest_that_nobody_confirms_is_sent_again_less_and_less_often()
    {
        _service.Configure = audit => audit.ConfirmAfter = TimeSpan.FromSeconds(2);
        // Two replicas do it no more often than one.
        var host = await _service.StartAsync(mode: Wolverine.DurabilityMode.Balanced);
        await _service.StartAsync(mode: Wolverine.DurabilityMode.Balanced);
        var digest = (await PlaceAsync(host, 1)).Single();
        await Task.Delay(TimeSpan.FromSeconds(11));
        // After 2, 4 and 8 seconds. Without the events, and with the identity they had.
        var sent = _service.Digests(2).Where(d => d.Id == digest.Id).ToList();
        Assert.Equal((4, 2), (sent.Count, _service.Received(2).Count));
        Assert.All(sent, d => Assert.Equal((digest.Data.Number, digest.Time), (d.Data.Number, d.Time)));

        await HearAsync(host, [Guid.Parse(digest.Id)]);
        await _service.SqlAsync($"UPDATE mpaudit.sent_digests SET \"SentAtUtc\" = now() - interval '9 days', \"SendAgainAtUtc\" = now() WHERE \"ConfirmedAtUtc\" IS NULL");
        await _service.UntilAsync(Digests + "\"SendAgainAtUtc\" BETWEEN now() + interval '23 hours' AND now() + interval '24 hours'", await _service.CountAsync(Digests + "\"ConfirmedAtUtc\" IS NULL"));
        Assert.Equal(1, await _service.CountAsync(Digests + "\"SendAgainAtUtc\" IS NULL"));
    }

    [IntegrationFact]
    public async Task What_the_audit_log_asks_for_is_sent_again_and_not_deleted_meanwhile()
    {
        using var log = new Recorder();
        _service.Logs = log;
        _service.Configure = audit => (audit.ConfirmAfter, audit.KeepConfirmed) = (TimeSpan.FromMinutes(5), TimeSpan.Zero);
        var host = await _service.StartAsync();
        var digests = await PlaceAsync(host, 3);
        await host.StopAsync();
        // Nothing can leave, so the state in between stays.
        host = await _service.StartAsync(kafka: Service.DeadBroker);
        await _service.SqlAsync("UPDATE mpaudit.sent_digests SET \"ConfirmedAtUtc\" = now() + interval '1 hour', \"SendAgainAtUtc\" = NULL");
        var (first, second) = (digests[0], digests[1]);
        var wanted = Guid.Parse(first.Data.Events.Keys.First());
        // One event of the first digest, and one it never named. The second digest as a whole.
        await HearAsync(host, numbers: [second.Data.Number, 999], events: new() { [Guid.Parse(first.Id)] = [wanted, Guid.Parse(digests[2].Data.Events.Keys.First())], [Guid.NewGuid()] = [wanted] });
        Assert.Equal(2, await _service.CountAsync($"{Digests}\"Number\" IN ({first.Data.Number}, {second.Data.Number}) AND \"ConfirmedAtUtc\" IS NULL AND \"SendAgainAtUtc\" > now()"));
        Assert.Equal(3, log.Entries.Count(entry => entry.Contains("does not have any more")));
        Assert.Single(log.Entries, entry => entry.Contains("the digests 999 to 999"));
        await _service.UntilAsync(Records + " WHERE \"SentAtUtc\" IS NULL", 0);
        await _service.UntilAsync("mpaudit.repeated_records", 0);
        await host.StopAsync();
        await _service.StartAsync();
        var received = _service.Received(6 + 1 + 2);
        Assert.Equal(9, received.Count);
        Assert.Equal(second.Data.Events.Keys.Append(wanted.ToString()).Order(), received[6..].Select(message => Service.Event(message.Value).Id).Order());
    }

    /// <summary>After a restore of the audit database. The service has more of these digests than fit in one transaction, and not all.</summary>
    [IntegrationFact]
    public async Task Of_a_long_row_of_digests_everything_that_is_still_here_is_sent_again()
    {
        using var log = new Recorder();
        _service.Logs = log;
        _service.Configure = audit => audit.KeepConfirmed = null;
        var host = await _service.StartAsync();
        var last = (await PlaceAsync(host, 1)).Single().Data.Number;
        await _service.SqlAsync($"INSERT INTO mpaudit.sent_digests (\"Number\", \"Id\", \"SentAtUtc\", \"Events\", \"ConfirmedAtUtc\") SELECT 5000 + n, gen_random_uuid(), now(), '{{}}', now() FROM generate_series(1, 250) n");
        await HearAsync(host, ranges: [new(last + 1, 1_000_000_000)]);
        Assert.Equal(0, await _service.CountAsync(Digests + "\"Number\" > 5000 AND \"SendAgainAtUtc\" IS NULL"));
        await _service.UntilAsync("wolverine.wolverine_outgoing_envelopes", 0);
        Assert.Equal(Enumerable.Range(5001, 250), _service.Digests(2).Where(digest => digest.Data.Number > 5000).Select(digest => (int)digest.Data.Number));
        // It is asked once more for the rest, and only then is that lost.
        Assert.DoesNotContain(log.Entries, entry => entry.Contains("does not have any more"));
        await HearAsync(host, ranges: [new(last + 1, 5000)]);
        Assert.Single(log.Entries, entry => entry.Contains($"the digests {last + 1} to 5000"));
    }

    [IntegrationFact]
    public async Task An_answer_that_cannot_be_handled_does_not_reach_the_error_queue()
    {
        using var log = new Recorder();
        _service.Logs = log;
        var host = await _service.StartAsync();
        await _service.SqlAsync("ALTER TABLE mpaudit.sent_digests RENAME TO away");
        await HearAsync(host, [Guid.NewGuid()]);
        Assert.Contains(log.Entries, entry => entry.Contains("could not be handled"));
        Assert.Equal(0, await _service.CountAsync("wolverine.wolverine_dead_letters"));
    }
}
