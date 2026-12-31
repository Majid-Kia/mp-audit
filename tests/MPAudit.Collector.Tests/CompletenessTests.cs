using System.Diagnostics.Metrics;
using System.Text;
using System.Text.Json;
using Confluent.Kafka;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using MPAudit.Contracts;
using MPAudit.Tests;
using Npgsql;
using Xunit;

namespace MPAudit.Collector.Tests;

public sealed class CompletenessTests : CollectorTest
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(1.5);
    private const string Producers = "mpaudit.producers WHERE ";
    private const string Fine = Producers + "missing_events = 0 AND missing_digests = 0 AND NOT silent AND valid_until > now()";

    private Task<IHost> StartAsync() => Audit.StartAsync(collector => (collector.CheckInterval, collector.MissingAfter) = (TimeSpan.FromMilliseconds(100), Patience));

    private Task UntilThroughAsync(long number) => Audit.UntilAsync($"{Producers}received_through = {number} AND NOT EXISTS (SELECT FROM mpaudit.digests) AND NOT EXISTS (SELECT FROM mpaudit.missing_digests)", 1);

    /// <summary>Keeps the producer talking, so that only what a test is about goes wrong.</summary>
    private async Task WaitAsync(TimeSpan time, long number)
    {
        for (var end = DateTime.UtcNow + time; DateTime.UtcNow < end; await Task.Delay(200)) await Audit.SendAsync(Audit.Digest(number++));
    }

    /// <summary>The whole way: messages are lost between a service and the collector, noticed, asked for, sent again
    /// and confirmed. Nobody does anything by hand.</summary>
    [IntegrationFact]
    public async Task What_a_service_lost_on_the_way_is_noticed_and_sent_again_and_then_its_copies_go()
    {
        await using var orders = await Service.CreateAsync(Audit.Product);
        orders.DigestInterval = TimeSpan.FromMilliseconds(500);
        orders.Logs = Audit.LogProvider;
        Audit.Producer = orders.Name;
        // The first process reaches no broker, and then somebody empties its outbox.
        var first = await orders.StartAsync(kafka: Service.DeadBroker);
        await Service.PlaceAsync(first, new PlaceOrder("lost"));
        await orders.UntilAsync("audit.entries WHERE \"SentAtUtc\" IS NULL", 0);
        await first.StopAsync();
        await orders.SqlAsync("DELETE FROM wolverine.wolverine_outgoing_envelopes");
        var lost = await orders.CountAsync("mpaudit.sent_digests");

        await StartAsync();
        orders.Configure = audit => (audit.ConfirmAfter, audit.KeepConfirmed) = (TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(4));
        var second = await orders.StartAsync();
        await Service.PlaceAsync(second, new PlaceOrder("kept"));
        await UntilLoggedAsync($"{lost} audit digests of {orders.Name} are missing", 1);
        await Audit.UntilAsync("mpaudit.events", 4);
        await Audit.UntilAsync("mpaudit.missing_digests", 0);
        await Audit.UntilAsync(Fine, 1);
        await orders.UntilAsync("audit.entries", 0);
        Assert.Equal((4, 0), (await Audit.CountAsync("mpaudit.events"), await Audit.CountAsync("mpaudit.quarantine")));
        // The service goes on as before.
        await Service.PlaceAsync(second, new PlaceOrder("after"));
        await Audit.UntilAsync("mpaudit.events", 6);
        Assert.Equal(0, await orders.CountAsync("wolverine.wolverine_dead_letters"));
    }

    /// <summary>In turn with the check, whose locks it would otherwise meet in another order.</summary>
    private Task EmptyAsync() => Audit.SqlAsync("""
        SELECT pg_advisory_xact_lock(hashtextextended('mpaudit.completeness', 0));
        TRUNCATE mpaudit.events, mpaudit.identities, mpaudit.producers, mpaudit.digests, mpaudit.missing_digests;
        """);

    /// <summary>The audit database comes back from a backup that is older than what the service has had confirmed.</summary>
    [IntegrationFact]
    public async Task A_hole_after_a_restore_of_the_audit_database_is_filled_from_the_copies_of_the_service()
    {
        await using var orders = await Service.CreateAsync(Audit.Product);
        orders.DigestInterval = TimeSpan.FromMilliseconds(500);
        orders.Logs = Audit.LogProvider;
        Audit.Producer = orders.Name;
        orders.Configure = audit => audit.ConfirmAfter = TimeSpan.FromSeconds(2);
        await StartAsync();
        var host = await orders.StartAsync();
        await Service.PlaceAsync(host, new PlaceOrder("1"));
        await Audit.UntilAsync("mpaudit.events", 2);
        await orders.UntilAsync("mpaudit.sent_digests WHERE \"ConfirmedAtUtc\" IS NULL AND \"Events\" <> '{}'", 0);
        await EmptyAsync();
        await Audit.UntilAsync("mpaudit.events", 2);
        await Audit.UntilAsync("mpaudit.missing_digests", 0);
        await Audit.UntilAsync(Fine, 1);
        Assert.Equal(2, await orders.CountAsync("audit.entries"));
    }

    /// <summary>The same, when the service deleted most of its copies long ago. What it still has comes back all the same.</summary>
    [IntegrationFact]
    public async Task A_hole_older_than_the_copies_of_the_service_does_not_hide_what_it_still_has()
    {
        await using var orders = await Service.CreateAsync(Audit.Product);
        orders.Logs = Audit.LogProvider;
        Audit.Producer = orders.Name;
        await StartAsync();
        var host = await orders.StartAsync();
        await Service.PlaceAsync(host, new PlaceOrder("1"));
        await Audit.UntilAsync("mpaudit.events", 2);
        // Nothing is on its way any more: one with an old number would divide the hole.
        await orders.UntilAsync("wolverine.wolverine_outgoing_envelopes", 0);
        await Audit.UntilAsync($"{Producers}received_through = {await orders.CountAsync("mpaudit.sent_digests")}", 1);
        await host.StopAsync();
        await orders.SqlAsync("UPDATE mpaudit.sent_digests SET \"Number\" = \"Number\" + 3000000");
        await EmptyAsync();
        orders.DigestInterval = TimeSpan.FromMilliseconds(500);
        await orders.StartAsync();
        await Audit.UntilAsync("mpaudit.events", 2);
        // What is gone is one row, is counted in full, and the service says that it is gone.
        await Audit.UntilAsync("mpaudit.missing_digests WHERE number = 1 AND through = 3000000", 1);
        await Audit.UntilAsync(Producers + "missing_events = 0 AND missing_digests = 3000000 AND received_through > 3000000", 1);
        await UntilLoggedAsync("asks for the digests 1 to 3000000, which this service does not have any more", 1);
        await Audit.SqlAsync("DELETE FROM mpaudit.missing_digests WHERE number = 1");
        await Audit.UntilAsync(Fine, 1);
        Assert.Equal(1, await Audit.CountAsync("mpaudit.producers"));
    }

    private async Task MissingAsync(string rows)
    {
        for (var end = DateTime.UtcNow.AddSeconds(15); ; await Task.Delay(50))
        {
            var now = await Audit.ScalarAsync<string>("SELECT coalesce(string_agg(number || '-' || through, ' ' ORDER BY number), '') FROM mpaudit.missing_digests");
            if (now == rows) return;
            Assert.True(DateTime.UtcNow < end, $"expected {rows}, found {now}");
        }
    }

    /// <summary>
    /// A round has several statements, and a digest may arrive between two of them. Here the first one waits for a lock
    /// until that has happened.
    /// </summary>
    [IntegrationTheory]
    [InlineData(15, "1-2 4-9 12-14 16-19")]
    [InlineData(12, "1-2 4-9 13-19")]
    public async Task A_digest_that_comes_in_the_middle_of_a_round_closes_its_own_gap_and_no_other(int number, string rows)
    {
        await StartAsync();
        await Audit.SendAsync(Audit.Digest(20));
        await MissingAsync("1-19");
        await Audit.SendAsync(Audit.Digest(10), Audit.Digest(11));
        await MissingAsync("1-9 12-19");
        await using (var connection = new NpgsqlConnection(Audit.Admin))
        {
            await connection.OpenAsync();
            await using var transaction = await connection.BeginTransactionAsync();
            await new NpgsqlCommand("SELECT FROM mpaudit.missing_digests WHERE number = 1 FOR UPDATE", connection, transaction).ExecuteNonQueryAsync();
            await Audit.SendAsync(Audit.Digest(3));
            await Audit.UntilAsync("pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'", 1);
            await Audit.SendAsync(Audit.Digest(number));
            await Audit.UntilAsync($"mpaudit.digests WHERE number = {number}", 1);
            await transaction.CommitAsync();
        }

        await MissingAsync(rows);
        await Task.Delay(500);
        await MissingAsync(rows);
    }

    [IntegrationFact]
    public async Task A_row_of_missing_numbers_shrinks_and_splits_as_its_digests_come()
    {
        await StartAsync();
        await Audit.SendAsync(Audit.Digest(20));
        await MissingAsync("1-19");
        await Audit.SendAsync(Audit.Digest(10), Audit.Digest(11));
        await MissingAsync("1-9 12-19");
        await Audit.SendAsync(Audit.Digest(1), Audit.Digest(19), Audit.Digest(15));
        await MissingAsync("2-9 12-14 16-18");
        await Audit.UntilAsync(Producers + "missing_digests = 14 AND received_through = 20", 1);
        await Audit.SendAsync([.. Enumerable.Range(2, 17).Select(number => Audit.Digest(number))]);
        await UntilThroughAsync(20);
    }

    /// <summary>The database of an earlier version, with one row for each number.</summary>
    [IntegrationFact]
    public async Task A_database_that_already_misses_digests_is_brought_up_to_date()
    {
        await Audit.SqlAsync("""
            DROP TRIGGER archived ON mpaudit.removals;
            DROP TABLE mpaudit.archiving, mpaudit.archive_periods;
            DROP FUNCTION mpaudit.start_archiving, mpaudit.is_archived, mpaudit.require_archived, mpaudit.is_archive, mpaudit.archive_removal;
            ALTER TABLE mpaudit.missing_digests DROP COLUMN through;
            DELETE FROM mpaudit.schema_versions WHERE version >= 6;
            DROP POLICY verifier ON mpaudit.events;
            DROP TABLE mpaudit.unsealed, mpaudit.batches, mpaudit.checkpoints, mpaudit.verifications;
            DROP FUNCTION mpaudit.queue_for_seal, mpaudit.start_sealing, mpaudit.is_sealing;
            DROP SCHEMA mpaudit_held;
            DROP VIEW mpaudit.months;
            DROP TABLE mpaudit.removals, mpaudit.held_events;
            DROP INDEX mpaudit.identities_time;
            DROP FUNCTION mpaudit.close_months, mpaudit.keeping_holds, mpaudit.record_hold_check, mpaudit.authorize_removal, mpaudit.remove_month, mpaudit.forget_identities;
            INSERT INTO mpaudit.missing_digests (source, number) VALUES ('mp://p/orders', 4), ('mp://p/orders', 9);
            ALTER TABLE mpaudit.digests DROP COLUMN settings;
            ALTER TABLE mpaudit.producers DROP COLUMN settings, DROP COLUMN settings_differ;
            ALTER TABLE mpaudit.legal_holds DROP COLUMN review_told;
            DROP TABLE mpaudit.alerts;
            DROP TRIGGER tell ON mpaudit.quarantine;
            DROP TRIGGER tell_gap ON mpaudit.events;
            DROP FUNCTION mpaudit.raise_alert, mpaudit.tell_quarantine, mpaudit.tell_gap, mpaudit.take_due_reviews;
            """);
        Assert.Equal(AuditDatabase.CurrentVersion - 5, await AuditDatabase.MigrateAsync(Audit.Admin, Audit.Role, Audit.ReaderRole, Audit.HoldRole));
        Assert.Equal(2, await Audit.CountAsync("mpaudit.missing_digests WHERE through = number"));
    }

    /// <summary>A digest that is complete stays until no number before it is open, and may come again in that time.</summary>
    [IntegrationFact]
    public async Task A_digest_that_comes_again_while_it_is_open_is_confirmed_again()
    {
        await StartAsync();
        var waiting = Audit.Digest(2);
        await Audit.SendAsync(waiting);
        await Audit.UntilAsync("mpaudit.digests WHERE number = 2 AND confirmed", 1);
        await Audit.SendAsync(waiting);
        Assert.Equal(2, Receipts(all => all.SelectMany(r => r.Confirmed).Count() >= 2).SelectMany(r => r.Confirmed).Count(id => id == Guid.Parse(waiting.Id)));
    }

    /// <summary>Every receipt on the topic, once <paramref name="enough"/> says so and none has followed for a second. Fails after half a minute.</summary>
    private List<AuditReceiptData> Receipts(Func<List<AuditReceiptData>, bool> enough)
    {
        using var consumer = new ConsumerBuilder<Ignore, string>(new ConsumerConfig { BootstrapServers = Service.Kafka, GroupId = Guid.NewGuid().ToString("N"), EnableAutoCommit = false }).SetErrorHandler(static (_, _) => { }).Build();
        consumer.Assign(new TopicPartitionOffset(AuditContract.ReceiptsDestination(Audit.Product), 0, Offset.Beginning));
        List<AuditReceiptData> receipts = [];
        for (var end = DateTime.UtcNow.AddSeconds(30); ;)
        {
            try
            {
                if (consumer.Consume(TimeSpan.FromSeconds(1))?.Message is not { } message)
                {
                    if (enough(receipts)) return receipts;
                    Assert.True(DateTime.UtcNow < end, JsonSerializer.Serialize(receipts));
                    continue;
                }

                var receipt = JsonSerializer.Deserialize<AuditReceipt>(message.Value)!;
                Assert.Equal((AuditContract.SourceOf(Audit.Product), Audit.Producer), (receipt.Source, receipt.Data.Producer));
                receipts.Add(receipt.Data);
                Assert.True(DateTime.UtcNow < end, "The answers do not stop.");
            }
            catch (ConsumeException) { /* The topic is not there yet. */ }
        }
    }

    [IntegrationFact]
    public async Task The_answers_confirm_what_is_complete_and_ask_for_the_rest_less_and_less_often()
    {
        await StartAsync();
        var (here, lost) = (Audit.Event("here"), Audit.Event("lost"));
        await Audit.SendAsync(here);
        var (complete, open, after) = (Audit.Digest(1, here), Audit.Digest(2, here, lost), Audit.Digest(4));
        await Audit.SendAsync(complete, open, after);
        Receipts(all => all.SelectMany(r => r.Confirmed).Contains(Guid.Parse(complete.Id)));
        // A digest that comes again is confirmed again, because the first answer may be lost.
        await Audit.SendAsync(complete);
        // Events are asked for after the 1.5 seconds of the test, then after 3, 6 and 12. A number that was skipped is
        // noticed after 1.5 seconds and asked for then, and again 1.5, 3 and 6 seconds later.
        await WaitAsync(TimeSpan.FromSeconds(9), 5);
        var receipts = Receipts(all => all.SelectMany(r => r.Confirmed).Count(id => id == Guid.Parse(complete.Id)) == 2 && all.Count(r => r.MissingDigests.Count > 0) >= 2);
        Assert.Contains(Guid.Parse(after.Id), receipts.SelectMany(r => r.Confirmed));
        Assert.DoesNotContain(Guid.Parse(open.Id), receipts.SelectMany(r => r.Confirmed));
        Assert.All(receipts.SelectMany(r => r.MissingEvents), missing => Assert.Equal((Guid.Parse(open.Id), Guid.Parse(lost.Id)), (missing.Key, missing.Value.Single())));
        // A busy computer may read long enough to see one more. Without the growing wait it would be dozens.
        Assert.InRange(receipts.Count(r => r.MissingEvents.Count > 0), 3, 4);
        Assert.All(receipts.SelectMany(r => r.MissingDigests), range => Assert.Equal(new(3, 3), range));
        Assert.InRange(receipts.Count(r => r.MissingDigests.Count > 0), 3, 5);

        // What is lost for good is accepted by an administrator. The service hears that it is complete.
        await Audit.SqlAsync("UPDATE mpaudit.digests SET missing = '{}' WHERE number = 2");
        await Audit.SqlAsync("DELETE FROM mpaudit.missing_digests WHERE number = 3");
        Receipts(all => all.SelectMany(r => r.Confirmed).Contains(Guid.Parse(open.Id)));
        await Audit.UntilAsync("mpaudit.digests WHERE number = 2", 0);
        await Audit.UntilAsync(Producers + "missing_events = 0 AND missing_digests = 0", 1);

        // At least once a day, however long it has been missing.
        await Audit.SqlAsync($"INSERT INTO mpaudit.missing_digests (source, number, through, noticed_at, asked_at) SELECT source, 1000000, 1000000, now() - interval '9 days', now() - interval '25 hours' FROM mpaudit.producers");
        Receipts(all => all.SelectMany(r => r.MissingDigests).Contains(new(1000000, 1000000)));
    }

    [IntegrationFact]
    public async Task An_event_that_does_not_arrive_is_named_once_and_forgotten_when_it_comes()
    {
        long Gauge(string kind)
        {
            long value = -1;
            using var listener = new MeterListener { InstrumentPublished = (instrument, l) => { if (instrument.Name == "mpaudit.collector.missing") l.EnableMeasurementEvents(instrument); } };
            listener.SetMeasurementEventCallback<long>((_, measured, tags, _) =>
            {
                var found = tags.ToArray().ToDictionary(tag => tag.Key, tag => (string?)tag.Value);
                if (found["producer"] == Audit.Producer && found["kind"] == kind) value = Math.Max(value, measured);
            });
            listener.Start();
            listener.RecordObservableInstruments();
            return value;
        }

        // Other tests measure at the same time.
        Audit.Producer = "orders-" + Guid.NewGuid().ToString("N");
        await StartAsync();
        var (here, late, other) = (Audit.Event("here"), Audit.Event("late"), Audit.Event("other"));
        // The log has another event under this identity than the service sent.
        var changed = PayloadHash.Seal(other with { Data = other.Data with { Action = "Deleted" } });
        await Audit.SendAsync(here, changed);
        await Audit.SendAsync(Audit.Digest(1, here, late), Audit.Digest(2, other));
        await Audit.UntilAsync("mpaudit.digests WHERE cardinality(missing) = 1", 2);
        Assert.Equal((0, 0), (await Audit.CountAsync(Producers + "missing_events > 0"), Gauge("events")));

        await WaitAsync(Patience + TimeSpan.FromSeconds(1), 3);
        await Audit.UntilAsync(Producers + "missing_events = 2 AND missing_digests = 0 AND NOT silent", 1);
        Assert.Equal((2, 0, 0), (Gauge("events"), Gauge("digests"), Gauge("silent")));
        Assert.Equal(1, await Audit.CountAsync($"mpaudit.digests WHERE overdue AND number = 1 AND missing = ARRAY['{late.Id}']::uuid[]"));
        // Said once, however many rounds have passed.
        Assert.Single(Audit.Log, entry => entry.Text.Contains("did not reach the audit log"));

        await Audit.SendAsync(late);
        await Audit.UntilAsync(Producers + "missing_events = 1", 1);
        Assert.Equal((0, 1), (await Audit.CountAsync("mpaudit.digests WHERE number = 1"), await Audit.CountAsync("mpaudit.digests WHERE number = 2")));
    }

    [IntegrationFact]
    public async Task A_missing_number_is_noticed_and_closed_when_its_digest_comes()
    {
        await StartAsync();
        var (one, two, four) = (Audit.Event("1"), Audit.Event("2"), Audit.Event("4"));
        await Audit.SendAsync(one, two, four);
        // The first number of a producer is 1, so a digest before the first that came is missing too.
        var (second, third) = (Audit.Digest(2, two), Audit.Digest(3));
        await Audit.SendAsync(second, Audit.Digest(4, four), Audit.Digest(6));
        await Audit.UntilAsync("mpaudit.digests WHERE missing IS NOT NULL", 3);
        // They may still be on their way.
        Assert.Equal(0, await Audit.CountAsync("mpaudit.missing_digests"));
        await Audit.UntilAsync("mpaudit.missing_digests", 3);
        Assert.Equal("1,3,5", await Audit.ScalarAsync<string>("SELECT string_agg(number::text, ',' ORDER BY number) FROM mpaudit.missing_digests"));
        await Audit.UntilAsync(Producers + "missing_digests = 3 AND missing_events = 0 AND received_through = 6", 1);
        Assert.Equal(0, await Audit.CountAsync("mpaudit.digests"));

        await Audit.SendAsync(Audit.Digest(1, one), third, third, Audit.Digest(5));
        await UntilThroughAsync(6);
        // Again, and a service that uses numbers again because its database was restored: what they name is checked all the same.
        await Audit.SendAsync(second, Audit.Digest(2, Audit.Event("never sent")));
        await Audit.UntilAsync(Producers + "missing_events = 1 AND received_through = 6", 1);
        Assert.Equal(1, await Audit.CountAsync("mpaudit.digests"));
    }

    [IntegrationFact]
    public async Task A_producer_that_says_nothing_is_silent_but_not_right_after_an_outage_of_the_audit_log()
    {
        await StartAsync();
        await Audit.UntilAsync(Producers + "silent AND last_digest_at IS NULL", 1);
        await UntilLoggedAsync("orders has told the audit log nothing", 1);
        await Audit.SendAsync(Audit.Digest(1));
        await Audit.UntilAsync(Fine, 1);

        await Audit.TakeDatabaseAwayAsync();
        await Task.Delay(Patience + TimeSpan.FromSeconds(1));
        await Audit.GiveDatabaseBackAsync();
        var check = await Audit.ScalarAsync<DateTime>("SELECT checked_at FROM mpaudit.producers");
        await Audit.UntilAsync($"{Producers}checked_at > '{check:O}'", 1);
        // Nothing has come for longer than the limit. What was sent meanwhile may still wait in the broker.
        Assert.Equal(1, await Audit.CountAsync(Producers + "NOT silent"));
        await Audit.UntilAsync(Producers + "silent", 1);
    }

    /// <summary>What the README tells an administrator to do.</summary>
    [IntegrationFact]
    public async Task A_service_that_is_gone_for_good_can_be_taken_out()
    {
        await AuditHost.RunAsync(Audit.Admin, "INSERT INTO mpaudit.producers (source) SELECT 'mp://x/gone'");
        var readme = await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "README.md"));
        var statements = readme.Split('\n').Select(line => line.Trim()).Where(line => line.StartsWith("DELETE FROM mpaudit.") && line.Contains("'mp://shop/old'")).ToList();
        Assert.Equal(3, statements.Count);
        await Audit.SqlAsync(string.Join('\n', statements).Replace("mp://shop/old", "mp://x/gone"));
        await StartAsync();
        await Audit.SendAsync(Audit.Digest(1));
        await Audit.UntilAsync(Fine, 1);
        Assert.Equal(1, await Audit.CountAsync("mpaudit.producers"));
    }

    [Fact]
    public void An_answer_stays_small_enough_for_the_broker()
    {
        // The largest batch a relay may have, in every digest.
        var digests = Enumerable.Range(0, 30).Select(i => (Guid.NewGuid(), Enumerable.Range(0, i % 3 == 0 ? 5000 : 1).Select(_ => Guid.NewGuid()).ToArray())).ToList();
        var parts = AuditCompletenessCheck.Parts(digests).ToList();
        Assert.Equal(digests, parts.SelectMany(part => part));
        Assert.All(parts, part => Assert.InRange(part.Count, 1, 10));
        Assert.All(parts, part => Assert.InRange(JsonSerializer.SerializeToUtf8Bytes(part.ToDictionary(p => p.Digest, p => p.Events)).Length, 1, 900_000));
        Assert.Equal([10, 10, 1], AuditCompletenessCheck.Parts([.. Enumerable.Range(0, 21).Select(_ => (Guid.NewGuid(), new[] { Guid.NewGuid() }))]).Select(part => part.Count));
        Assert.Empty(AuditCompletenessCheck.Parts([]));
    }

    [IntegrationFact]
    public async Task Two_collectors_check_in_turns_and_a_large_backlog_is_worked_off()
    {
        var events = Enumerable.Range(0, 60).Select(i => Audit.Event(i.ToString())).ToArray();
        await Audit.StoreAsync(events);
        await using (var store = new AuditStore(Audit.CollectorConnection))
        {
            var hashes = events.Select(e => e.Hash!).ToArray();
            for (var number = 1; number <= 1200; number++)
            {
                await store.StoreAsync(new AcceptedDigest(Guid.NewGuid(), events[0].Source, number, DateTimeOffset.UtcNow, [.. events.Select(e => Guid.Parse(e.Id))], hashes), default);
            }
        }

        await Task.WhenAll(StartAsync(), StartAsync());
        await UntilThroughAsync(1200);
        await Audit.SendAsync(Audit.Digest(1201, Audit.Event("never sent")));
        await WaitAsync(Patience + TimeSpan.FromSeconds(1), 1202);
        await Audit.UntilAsync(Producers + "missing_events = 1", 1);
        await Task.Delay(500);
        Assert.Single(Audit.Log, entry => entry.Text.Contains("did not reach the audit log"));
        Assert.DoesNotContain(Audit.Log, entry => entry.Text.Contains("could not be checked"));
    }

    [IntegrationFact]
    public async Task A_digest_that_is_not_accepted_is_quarantined()
    {
        await StartAsync();
        var good = JsonSerializer.Serialize(Audit.Digest(1, Audit.Event()));
        byte[] Edit(string from, string to)
        {
            Assert.Contains(from, good);
            return Encoding.UTF8.GetBytes(good.Replace(from, to));
        }

        await Audit.SendAsync(
            Edit("\"number\":1", "\"number\":0"), Edit("\"number\":1,", ""), Edit("\"events\":{", "\"events\":null,\"x\":{"), Edit("\"events\":{", "\"events\":{\"1\":\"a\","), Edit("\"sha256:", "\"\\u0000"),
            Edit("mp.audit.digest.v1", "mp.audit.change.v2"), Edit("/orders\"", "/rates\""), Edit("\"number\":1", "\"number\":1,\"number\":2"));
        await Audit.UntilAsync("mpaudit.quarantine", 8);
        Assert.Equal("malformed 6,refused-by-database 1,wrong-producer 1", await Audit.ScalarAsync<string>("SELECT string_agg(reason || ' ' || n, ',' ORDER BY reason) FROM (SELECT reason, count(*) n FROM mpaudit.quarantine GROUP BY reason) r"));
        Assert.Equal(0, await Audit.CountAsync("mpaudit.digests"));
    }
}
