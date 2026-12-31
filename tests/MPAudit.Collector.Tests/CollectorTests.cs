using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using MPAudit.Collector.Kafka;
using MPAudit.Contracts;
using MPAudit.Tests;
using Npgsql;
using Wolverine;
using Wolverine.Kafka;
using Wolverine.Runtime;
using Xunit;

namespace MPAudit.Collector.Tests;

public abstract class CollectorTest : HostedTest
{
    protected async Task UntilLoggedAsync(string text, int times)
    {
        var deadline = DateTime.UtcNow.AddSeconds(30);
        while (Audit.Log.Count(entry => entry.Text.Contains(text)) < times)
        {
            Assert.True(DateTime.UtcNow < deadline, $"'{text}' was not logged {times} times.");
            await Task.Delay(50);
        }
    }

    protected async Task UntilOffsetAsync(long offset)
    {
        var deadline = DateTime.UtcNow.AddSeconds(20);
        while (await Audit.CommittedOffsetAsync() != offset)
        {
            Assert.True(DateTime.UtcNow < deadline, $"The offset is {await Audit.CommittedOffsetAsync()}, not {offset}.");
            await Task.Delay(100);
        }
    }
}

public sealed class CollectorTests : CollectorTest
{
    /// <summary>The whole way: a real service saves, its relay sends, and the collector in another backend stores.</summary>
    [IntegrationFact]
    public async Task A_change_saved_in_a_service_is_found_in_the_audit_log_of_the_product()
    {
        await using var orders = await Service.CreateAsync(Audit.Product);
        Audit.Producer = orders.Name;
        await Audit.StartAsync(collector => collector.SingleTenantId = "only");
        var service = await orders.StartAsync();
        await Service.PlaceAsync(service, new PlaceOrder("42"));

        await Audit.UntilAsync("mpaudit.events", 2);
        Assert.Equal(1, await Audit.CountAsync($"""
            mpaudit.events WHERE producer = '{orders.Name}' AND scope = 'tenant:only' AND category = 'change' AND module = 'Orders' AND action = 'Created'
              AND outcome = 'succeeded' AND actor_kind = 'user' AND actor_subject = 's-1' AND actor_client = 'web' AND entity_type = 'Order' AND entity_id = '42'
              AND retention_class = 'standard' AND position IS NOT NULL AND event->'data'->'changes'->0->>'after' = 'placed'
            """));
        Assert.Equal(1, await Audit.CountAsync("mpaudit.events WHERE action = 'order.place'"));
        Assert.Equal(0, await Audit.CountAsync("mpaudit.quarantine"));

        // What is stored still proves itself, although jsonb does not keep the order of members.
        var stored = await Audit.ScalarAsync<string>("SELECT event::text FROM mpaudit.events LIMIT 1");
        Assert.True(PayloadHash.IsValid(JsonSerializer.Deserialize<AuditEvent>(stored)!));
    }

    [IntegrationFact]
    public async Task An_event_that_arrives_again_is_stored_once_and_another_event_under_its_identity_is_quarantined()
    {
        await Audit.CreateTopicAsync();
        var first = Audit.Event();
        var forged = PayloadHash.Seal(first with { Data = first.Data with { Action = "Deleted" } });
        // Sent before the collector ran for the first time: a new group must begin at the start of the topic.
        await Audit.SendAsync(first);
        await Audit.StartAsync();
        await Audit.SendAsync(first, forged, forged, first, Audit.Event("last"));

        await Audit.UntilAsync("mpaudit.events WHERE entity_id = 'last'", 1);
        Assert.Equal(2, await Audit.CountAsync("mpaudit.events"));
        Assert.Equal("Updated", await Audit.ScalarAsync<string>("SELECT action FROM mpaudit.events WHERE entity_id = '1'"));
        Assert.Equal(1, await Audit.CountAsync("mpaudit.quarantine WHERE reason = 'identity-conflict'"));
    }

    /// <summary>One bad message of every kind, and a good one behind them: nothing is lost and nothing blocks.</summary>
    [IntegrationFact]
    public async Task Every_message_that_is_not_accepted_is_kept_with_its_reason_and_does_not_stop_the_next_one()
    {
        await Audit.StartAsync(collector => collector.AddProducer("rates", ["Rate"], mayUsePlatformScope: true));
        static byte[] Json(AuditEvent e) => JsonSerializer.SerializeToUtf8Bytes(e);
        static byte[] Edit(AuditEvent e, string from, string to)
        {
            var json = Encoding.UTF8.GetString(Json(e));
            Assert.Contains(from, json);
            return Encoding.UTF8.GetBytes(json.Replace(from, to));
        }

        var good = Audit.Event();
        (string Reason, byte[]? Body)[] bad =
        [
            ("malformed", "not json"u8.ToArray()),
            ("malformed", null),
            ("malformed", "[]"u8.ToArray()),
            ("malformed", "{\"dataschema\":5}"u8.ToArray()),
            ("malformed", [0xFF, 0x00, 0xFE]),
            ("malformed", Edit(good, "\"module\":\"Orders\",", "")),
            ("malformed", Edit(good, "\"scope\":{", "\"scope\":null,\"x\":{")),
            ("malformed", Edit(good, "\"module\":\"Orders\"", "\"module\":\"Orders\",\"module\":\"Other\"")),
            ("malformed", Json(Audit.Event(change: d => d with { Category = "unheard-of" }))),
            ("malformed", Json(PayloadHash.Seal(good with { Id = "1" }))),
            ("malformed", Json(PayloadHash.Seal(good with { Type = "mp.audit.read.v2" }))),
            ("unsupported-contract", Edit(good, "audit-event:v2", "audit-event:v3")),
            ("hash-mismatch", Edit(good, "\"action\":\"Updated\"", "\"action\":\"Deleted\"")),
            ("hash-mismatch", Json(good with { Hash = null })),
            ("wrong-producer", Json(Audit.Event(change: d => d with { Producer = "rates" }))),
            ("wrong-producer", Json(PayloadHash.Seal(good with { Source = AuditContract.SourceOf(Audit.Product, "rates") }))),
            ("wrong-producer", Json(Audit.Event(change: d => d with { Product = "other" }))),
            ("invalid-scope", Json(Audit.Event(change: d => d with { Scope = new(AuditEventScope.Platform, null) }))),
            ("invalid-scope", Json(Audit.Event(change: d => d with { Scope = new(AuditEventScope.Tenant, " ") }))),
            ("invalid-scope", Json(Audit.Event(change: d => d with { Scope = new(AuditEventScope.Tenant, null) }))),
            ("outside-registration", Json(Audit.Event(change: d => d with { Entity = new("Rate", "1", 1) }))),
            ("unknown-retention-class", Json(Audit.Event(change: d => d with { RetentionClass = "forever" }))),
            ("invalid-time", Json(Audit.Event(time: DateTimeOffset.UtcNow.AddDays(2)))),
            ("invalid-time", Json(Audit.Event(time: new DateTimeOffset(1999, 12, 31, 0, 0, 0, TimeSpan.Zero)))),
            ("refused-by-database", Json(Audit.Event(change: d => d with { Reason = "a\0b" }))),
            ("refused-by-database", Json(Audit.Event(Incompressible(9000)))),
        ];
        await Audit.SendAsync([.. bad.Select(message => message.Body)]);
        // What Wolverine sends to find out whether Kafka is back is not a bad message. A producer in trouble sends many.
        await Audit.SendAsync(Envelope.ForPing(new Uri("kafka://topic/x")).Data);
        await Audit.SendAsync(good);

        await Audit.UntilAsync("mpaudit.events", 1);
        Assert.Equal(good.Id, await Audit.ScalarAsync<string>("SELECT event_id::text FROM mpaudit.events"));
        Assert.Equal(string.Join(",", bad.Select(message => message.Reason).Order(StringComparer.Ordinal)),
            await Audit.ScalarAsync<string>("SELECT string_agg(reason, ',' ORDER BY reason COLLATE \"C\") FROM mpaudit.quarantine"));
        foreach (var (_, body) in bad)
        {
            Assert.Equal(1, await Audit.CountAsync($"mpaudit.quarantine WHERE body = '\\x{Convert.ToHexString(body ?? [])}'"));
        }

        Assert.Equal((0, 1), (await Audit.DeadLettersAsync(), await Audit.CountAsync("mpaudit.identities")));
    }

    /// <summary>A new service comes after the collector, and an operator creates its topic.</summary>
    [IntegrationFact]
    public async Task A_topic_that_is_created_after_the_collector_started_is_read_within_seconds()
    {
        Audit.CreatesTopics = false;
        await Audit.StartAsync();
        await Task.Delay(3000);
        await Audit.CreateTopicAsync();
        await Audit.SendAsync(Audit.Event());
        await Audit.UntilAsync("mpaudit.events", 1, seconds: 25);
    }

    [IntegrationFact]
    public async Task A_platform_event_is_accepted_from_a_producer_that_may_send_it_and_a_foreign_tenant_is_not_in_a_single_tenant_product()
    {
        Audit.Producer = "rates";
        await Audit.StartAsync(collector =>
        {
            collector.SingleTenantId = "only";
            collector.AddProducer("fees", ["Fee"], mayUsePlatformScope: true);
        }, (options, audit) => options.ListenToMPAuditOnKafka(audit));
        Audit.Producer = "fees";
        await Audit.SendAsync(
            Audit.Event(change: d => d with { Entity = null, Scope = new(AuditEventScope.Tenant, "stranger") }),
            Audit.Event(change: d => d with { Entity = null, Scope = new(AuditEventScope.Platform, null) }),
            Audit.Event(change: d => d with { Entity = null, Scope = new(AuditEventScope.Tenant, "only") }));
        await Audit.UntilAsync("mpaudit.events", 2);
        Assert.Equal("platform,tenant:only", await Audit.ScalarAsync<string>("SELECT string_agg(scope, ',' ORDER BY scope) FROM mpaudit.events"));
        Assert.Equal(1, await Audit.CountAsync("mpaudit.quarantine WHERE reason = 'invalid-scope'"));
    }

    [IntegrationFact]
    public async Task A_host_that_does_not_collect_safely_does_not_start()
    {
        async Task<string> Refused(Func<Task> start) => (await Assert.ThrowsAsync<InvalidOperationException>(start)).Message;
        Assert.Contains("does not listen", await Refused(() => Audit.StartAsync(listen: (_, _) => { })));
        Assert.Contains("cannot answer the services", await Refused(() => Audit.StartAsync(listen: (options, _) =>
        {
            options.ListenToKafkaTopic(Audit.Topic).ProcessInline();
            options.PublishMessage<AuditReceipt>().ToKafkaTopic(Audit.Product + ".elsewhere");
        })));
        Assert.Contains("must be Inline", await Refused(() => Audit.StartAsync(listen: (options, audit) =>
            options.ListenToKafkaTopic(Audit.Topic).BufferedInMemory())));

        await using var empty = await AuditHost.CreateAsync(migrate: false);
        Assert.Contains("schema version 0", await Refused(() => empty.StartAsync()));
    }

    /// <summary>Random text, so that PostgreSQL cannot compress it to a size its index takes.</summary>
    private static string Incompressible(int length) => Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(length / 2));
}

public sealed class CollectorOutageTests : CollectorTest
{
    /// <summary>
    /// While the audit database is away, Kafka must not be told that any event was received. That is what keeps the
    /// events when the host dies in the outage, so the offset itself is looked at, and the host is replaced meanwhile.
    /// </summary>
    [IntegrationFact]
    public async Task Events_of_an_outage_of_the_audit_database_stay_in_the_broker_and_are_all_stored_after_it()
    {
        await Audit.CreateTopicAsync();
        var first = await Audit.StartAsync();
        await Audit.SendAsync(Audit.Event("before"));
        await Audit.UntilAsync("mpaudit.events", 1);
        await UntilOffsetAsync(1);

        await Audit.TakeDatabaseAwayAsync();
        await Audit.SendAsync([.. Enumerable.Range(0, 20).Select(i => Audit.Event(i.ToString()))]);
        await UntilLoggedAsync("could not be stored", 3);
        Assert.Equal(1, await Audit.CommittedOffsetAsync());
        await first.StopAsync();
        Assert.Equal(1, await Audit.CommittedOffsetAsync());

        // The second host starts in the outage: a business backend must not depend on the audit database.
        await Audit.StartAsync();
        await UntilLoggedAsync("does not answer", 1);
        await Task.Delay(1500);
        Assert.Equal(1, await Audit.CommittedOffsetAsync());

        await Audit.GiveDatabaseBackAsync();
        await Audit.UntilAsync("mpaudit.events", 21);
        await UntilOffsetAsync(21);
        Assert.Equal((0, 0), (await Audit.CountAsync("mpaudit.quarantine"), await Audit.DeadLettersAsync()));
    }

    /// <summary>A missing right is a mistake of the operator. The events wait for its repair and are not quarantined.</summary>
    [IntegrationFact]
    public async Task Events_wait_while_the_collector_lacks_a_right()
    {
        await Audit.CreateTopicAsync();
        await Audit.SqlAsync($"REVOKE INSERT ON mpaudit.events FROM {Audit.Role}");
        await Audit.StartAsync();
        await Audit.SendAsync(Audit.Event());
        await UntilLoggedAsync("could not be stored", 2);
        Assert.Equal((0, 0), (await Audit.CountAsync("mpaudit.identities"), await Audit.CountAsync("mpaudit.quarantine")));
        await Audit.SqlAsync($"GRANT INSERT ON mpaudit.events TO {Audit.Role}");
        await Audit.UntilAsync("mpaudit.events", 1);
        await UntilOffsetAsync(1);
    }

    [IntegrationFact]
    public async Task Two_replicas_of_which_one_leaves_store_every_event_once()
    {
        await Audit.CreateTopicAsync(partitions: 4);
        var hosts = await Task.WhenAll(Audit.StartAsync(), Audit.StartAsync());
        var events = Enumerable.Range(0, 400).Select(i => Audit.Event(i.ToString(), d => d with { RetentionClass = i % 2 == 0 ? "standard" : "financial" },
            new DateTimeOffset(2026, 1 + i % 12, 1, 0, 0, 0, TimeSpan.Zero))).ToArray();
        await Audit.SendAsync(events[..200]);
        await hosts[0].StopAsync();
        await Audit.SendAsync(events[200..]);
        await Audit.UntilAsync("mpaudit.events", 400, seconds: 60);
        Assert.Equal(400, await Audit.ScalarAsync<long>("SELECT count(DISTINCT event_id) FROM mpaudit.events"));
        Assert.Equal(0, await Audit.CountAsync("mpaudit.quarantine"));
    }
}

public sealed class CollectorKafkaSettingsTests : CollectorTest
{
    /// <summary>
    /// Kafka's client can lose its first question about a topic. In a probe 14 of 1,200 consumers then read nothing until
    /// the next question, by default five minutes later. Too rare to provoke here, so this checks the setting.
    /// </summary>
    [IntegrationTheory]
    [InlineData(null, 10_000)]
    [InlineData(3_000, 3_000)]
    public async Task A_consumer_asks_for_its_topic_every_ten_seconds_unless_the_host_says_otherwise(int? host, int expected)
    {
        if (host is not null) Audit.ConfigureConsumers = consumer => consumer.TopicMetadataRefreshIntervalMs = host;
        var options = (await Audit.StartAsync()).Services.GetRequiredService<IWolverineRuntime>().Options;
        var group = Assert.Single(options.Transports.AllEndpoints().OfType<KafkaTopicGroup>());
        Assert.Equal(expected, group.ConsumerConfig?.TopicMetadataRefreshIntervalMs);
    }
}

/// <summary>In a class of its own, so that it runs beside the others.</summary>
public sealed class CollectorLongOutageTests : CollectorTest
{
    /// <summary>
    /// Kafka puts a consumer that is silent for too long out of its group. The limit is shortened here to less than
    /// the outage. The retry is as fast as it can be, because each one once made the stack deeper until it overflowed.
    /// </summary>
    [IntegrationFact]
    public async Task An_outage_longer_than_the_poll_limit_of_Kafka_and_thousands_of_retries_lose_nothing()
    {
        await Audit.CreateTopicAsync();
        Audit.ConfigureConsumers = consumer => (consumer.ClientId, consumer.SessionTimeoutMs, consumer.MaxPollIntervalMs) = ("set-by-the-host", 6000, 6000);
        await Audit.StartAsync(collector => collector.RetryDelay = TimeSpan.FromMilliseconds(0.1));
        await Audit.SendAsync(Audit.Event("before"));
        await Audit.UntilAsync("mpaudit.events", 1);
        // What the host sets for its consumers holds here too. Its credentials go the same way.
        Assert.Equal("set-by-the-host", await Audit.ConsumerClientIdAsync());
        await Audit.TakeDatabaseAwayAsync();
        await Audit.SendAsync([.. Enumerable.Range(0, 5).Select(i => Audit.Event(i.ToString()))]);
        await Task.Delay(9000);
        // As many as the stack once took, however busy the computer is.
        await UntilLoggedAsync("could not be stored", 1000);
        await Audit.GiveDatabaseBackAsync();
        await Audit.UntilAsync("mpaudit.events", 6);
        await UntilOffsetAsync(6);
        await Audit.SendAsync(Audit.Event("after"));
        await Audit.UntilAsync("mpaudit.events", 7);
        Assert.Equal((0, 0), (await Audit.CountAsync("mpaudit.quarantine"), await Audit.DeadLettersAsync()));
    }
}

public sealed class AuditDatabaseTests : CollectorTest
{
    [IntegrationFact]
    public async Task The_collector_can_add_an_event_and_cannot_read_change_or_remove_one()
    {
        await using var store = new AuditStore(Audit.CollectorConnection);
        var auditEvent = Audit.Event();
        Assert.Equal(StoreResult.Stored, await store.StoreAsync(new AcceptedEvent(Guid.Parse(auditEvent.Id), "tenant:t-1", auditEvent), JsonSerializer.SerializeToUtf8Bytes(auditEvent), default));
        Assert.Equal((AuditDatabase.CurrentVersion, false, false), await store.InspectAsync(default));
        foreach (var sql in new[]
        {
            "UPDATE mpaudit.events SET action = 'x'", "DELETE FROM mpaudit.events", "TRUNCATE mpaudit.events", "SELECT event FROM mpaudit.events", "DROP TABLE mpaudit.events",
            "UPDATE mpaudit.identities SET payload_hash = 'x'", "DELETE FROM mpaudit.identities", "DELETE FROM mpaudit.quarantine", "DELETE FROM mpaudit.schema_versions",
            "CREATE TABLE mpaudit.x (i int)", $"DELETE FROM mpaudit.\"events_standard_{auditEvent.Time.UtcDateTime.ToString("yyyyMM", System.Globalization.CultureInfo.InvariantCulture)}\"",
        })
        {
            var refused = await Assert.ThrowsAsync<PostgresException>(() => AuditHost.RunAsync(Audit.CollectorConnection, sql));
            Assert.Equal((sql, "42501"), (sql, refused.SqlState));
        }

        await using var admin = new AuditStore(Audit.Admin);
        Assert.True((await admin.InspectAsync(default)).MayChangeEvents);
    }

    /// <summary>
    /// Kafka keeps one position for a partition. Once a message is left behind at shutdown, a later one must not be
    /// brought to an end, not even when the database has come back in between.
    /// </summary>
    [IntegrationFact]
    public async Task After_a_message_is_left_in_the_broker_no_later_one_is_accepted()
    {
        await using var store = new AuditStore(Audit.CollectorConnection);
        var options = new AuditCollectorOptions { Product = Audit.Product, ConnectionString = Audit.CollectorConnection };
        options.RetentionClasses.Add("standard");
        options.AddProducer(Audit.Producer, ["Order"]);
        using var stopping = new CancellationTokenSource();
        var collector = new AuditCollector(options, new AuditGate(options, TimeProvider.System), store, stopping.Token, Microsoft.Extensions.Logging.Abstractions.NullLogger<AuditCollector>.Instance);
        ReceivedAuditMessage Message(string id) => new(Audit.Topic, JsonSerializer.SerializeToUtf8Bytes(Audit.Event(id)));

        await collector.CollectAsync(Message("1"), default);
        Assert.True(await collector.PersistAsync(Message("2"), new TimeoutException()));
        await stopping.CancelAsync();
        Assert.False(await collector.PersistAsync(Message("3"), new TimeoutException()));
        await Assert.ThrowsAsync<OperationCanceledException>(() => collector.CollectAsync(Message("4"), default));
        Assert.Equal(2, await Audit.CountAsync("mpaudit.events"));
    }

    [IntegrationFact]
    public async Task Migrating_twice_at_once_and_again_changes_nothing_more()
    {
        await using var empty = await AuditHost.CreateAsync(migrate: false);
        var applied = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => AuditDatabase.MigrateAsync(empty.Admin, empty.Role)));
        Assert.Equal(AuditDatabase.CurrentVersion, applied.Sum());
        Assert.Equal(0, await AuditDatabase.MigrateAsync(empty.Admin, empty.Role));
    }

    /// <summary>What a product stored under any earlier version is still there after the migration, and is found and used as before.</summary>
    [IntegrationTheory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    public async Task A_database_with_data_keeps_all_of_it_in_a_migration(int from)
    {
        await using var old = await AuditHost.CreateAsync(migrate: false);
        await old.SqlAsync("CREATE SCHEMA mpaudit; CREATE TABLE mpaudit.schema_versions (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())");
        foreach (var name in typeof(AuditDatabase).Assembly.GetManifestResourceNames().Where(name => name.EndsWith(".sql")).Order().Take(from))
        {
            using var script = new StreamReader(typeof(AuditDatabase).Assembly.GetManifestResourceStream(name)!);
            await old.SqlAsync(await script.ReadToEndAsync());
            await old.SqlAsync($"INSERT INTO mpaudit.schema_versions (version) VALUES ({int.Parse(name[..3])})");
        }

        var (first, lost) = (old.Event("first"), old.Event("lost"));
        await using (var store = new AuditStore(old.Admin))
        {
            Assert.Equal(StoreResult.Stored, await store.StoreAsync(new AcceptedEvent(Guid.Parse(first.Id), "tenant:t-1", first), JsonSerializer.SerializeToUtf8Bytes(first), default));
            await store.QuarantineAsync(new(old.Topic, "x"u8.ToArray()), "malformed", null, default);
        }

        if (from >= 3) await old.SqlAsync("INSERT INTO mpaudit.legal_holds (id, scope, state, selector, case_reference, reason, authority) VALUES (gen_random_uuid(), 'tenant:t-1', 'active', '{\"producer\":\"orders\"}', 'c', 'r', 'a')");
        if (from >= 4)
        {
            await old.SqlAsync($"""
                INSERT INTO mpaudit.producers (source, received_through) VALUES ('{first.Source}', 3);
                INSERT INTO mpaudit.digests (source, id, number, sent_at, event_ids, payload_hashes, received_at) VALUES ('{first.Source}', gen_random_uuid(), 2, now(), ARRAY['{lost.Id}']::uuid[], ARRAY['{lost.Hash}'], now() - interval '1 day');
                INSERT INTO mpaudit.missing_digests (source, number{(from >= 6 ? ", through" : "")}) VALUES ('{first.Source}', 1{(from >= 6 ? ", 1" : "")});
                """);
        }

        Assert.Equal(AuditDatabase.CurrentVersion - from, await AuditDatabase.MigrateAsync(old.Admin, old.Role, old.ReaderRole, old.HoldRole, old.RemovalRole));
        await old.StartAsync(collector => collector.CheckInterval = TimeSpan.FromMilliseconds(100));
        // The same event is known, and another one is stored next to it.
        await old.SendAsync(first, old.Event("second"));
        await old.UntilAsync("mpaudit.events", 2);
        Assert.Equal((1, from >= 3 ? 1 : 0), (await old.CountAsync("mpaudit.quarantine"), await old.CountAsync("mpaudit.legal_holds")));
        Assert.True(PayloadHash.IsValid(JsonSerializer.Deserialize<AuditEvent>(await old.ScalarAsync<string>("SELECT event::text FROM mpaudit.events WHERE entity_id = 'first'"))!));
        if (from < 4) return;
        await old.UntilAsync("mpaudit.producers WHERE missing_events = 1 AND missing_digests = 1", 1);
        await old.SendAsync(lost);
        await old.SendAsync(old.Digest(1));
        await old.UntilAsync("mpaudit.producers WHERE missing_events = 0 AND missing_digests = 0 AND received_through = 3", 1);
    }

    /// <summary>
    /// Months begin at midnight UTC, whatever the time zone of the session, and events that need the same missing
    /// partitions at the same moment do not fail each other.
    /// </summary>
    [IntegrationFact]
    public async Task Partitions_are_made_on_demand_by_month_in_UTC_also_under_concurrency()
    {
        await using var store = new AuditStore(new NpgsqlConnectionStringBuilder(Audit.CollectorConnection) { Timezone = "Asia/Tokyo" }.ConnectionString);
        var edge = new DateTimeOffset(2026, 3, 1, 0, 0, 0, TimeSpan.Zero);
        var events = Enumerable.Range(0, 120).Select(i => Audit.Event(i.ToString(), d => d with { RetentionClass = i % 3 == 0 ? "financial" : "standard" },
            i % 2 == 0 ? edge : edge.AddMicroseconds(-1))).ToList();
        await Parallel.ForEachAsync(events, new ParallelOptions { MaxDegreeOfParallelism = 16 }, async (e, token) =>
            Assert.Equal(StoreResult.Stored, await store.StoreAsync(new AcceptedEvent(Guid.Parse(e.Id), "tenant:t-1", e), JsonSerializer.SerializeToUtf8Bytes(e), token)));
        Assert.Equal("events_financial_202602:20,events_financial_202603:20,events_standard_202602:40,events_standard_202603:40",
            await Audit.ScalarAsync<string>("SELECT string_agg(name || ':' || n, ',' ORDER BY name) FROM (SELECT trim(both '\"' from replace(tableoid::regclass::text, 'mpaudit.', '')) AS name, count(*) AS n FROM mpaudit.events GROUP BY 1) p"));
    }

    /// <summary>An export reads for minutes. An event of a new month must not wait for it, nor the reader for the event.</summary>
    [IntegrationFact]
    public async Task A_long_read_does_not_hold_up_an_event_that_needs_a_new_partition()
    {
        await using var store = new AuditStore(Audit.CollectorConnection);
        Task<StoreResult> StoreAsync(int month)
        {
            var e = Audit.Event(time: new DateTimeOffset(2026, month, 5, 0, 0, 0, TimeSpan.Zero));
            return store.StoreAsync(new AcceptedEvent(Guid.Parse(e.Id), "tenant:t-1", e), JsonSerializer.SerializeToUtf8Bytes(e), default);
        }

        await StoreAsync(1);
        await using var reader = new NpgsqlConnection(Audit.Admin);
        await reader.OpenAsync();
        await using var transaction = await reader.BeginTransactionAsync();
        await using var read = new NpgsqlCommand("SELECT count(*) FROM mpaudit.events", reader, transaction);
        await read.ExecuteScalarAsync();
        Assert.Equal(StoreResult.Stored, await StoreAsync(2).WaitAsync(TimeSpan.FromSeconds(5)));
    }
}

public sealed class CollectorOptionsTests
{
    [Fact]
    public void Options_that_cannot_work_are_refused()
    {
        static void Refused<T>(Action<AuditCollectorOptions> change) where T : Exception
        {
            var options = new AuditCollectorOptions { Product = "shop", ConnectionString = "Host=x" };
            options.RetentionClasses.Add("standard");
            options.AddProducer("orders", ["Order"]);
            options.Validate();
            Assert.ThrowsAny<T>(() => { change(options); options.Validate(); });
        }

        Refused<ArgumentException>(o => o.Product = "Shop");
        Refused<ArgumentException>(o => o.ConnectionString = " ");
        Refused<ArgumentException>(o => o.SingleTenantId = "");
        Refused<ArgumentException>(o => o.AddProducer("orders", []));
        Refused<ArgumentException>(o => o.AddProducer("mp-audit", ["LegalHold"]));
        Refused<ArgumentException>(o => o.RetentionClasses.Add("Standard"));
        Refused<ArgumentException>(o => o.RetentionClasses.Add("a" + new string('b', 40)));
        Refused<InvalidOperationException>(o => o.RetentionClasses.Clear());
        Assert.Throws<InvalidOperationException>(() => new AuditCollectorOptions { Product = "shop", ConnectionString = "Host=x" }.Validate());
    }
}
