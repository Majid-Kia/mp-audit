using System.Text.Json;
using Microsoft.Extensions.Hosting;
using MPAudit.Collector.Tests;
using MPAudit.Contracts;
using MPAudit.Tests;
using MPCore.Messaging.Wolverine.RabbitMQ;
using RabbitMQ.Client;
using Wolverine;
using Wolverine.RabbitMQ;
using Xunit;

namespace MPAudit.Collector.RabbitMQ.Tests;

public sealed class RabbitFactAttribute : FactAttribute
{
    public static readonly string? Broker = Environment.GetEnvironmentVariable("MPAUDIT_TEST_RABBITMQ");
    public RabbitFactAttribute() => Skip = new IntegrationFactAttribute().Skip ?? (Broker is null ? "Run eng/test.sh: MPAUDIT_TEST_RABBITMQ is not set." : null);
}

/// <summary>A service and a backend with the collector, on RabbitMQ alone.</summary>
public sealed class RabbitMqTests : IAsyncLifetime
{
    private AuditHost _audit = null!;
    private Service _service = null!;

    public async Task InitializeAsync()
    {
        if (new RabbitFactAttribute().Skip is not null) return;
        _audit = await AuditHost.CreateAsync();
        _service = await Service.CreateAsync(_audit.Product);
        _audit.Producer = _service.Name;
        _audit.Transport = Use;
        _service.Transport = options =>
        {
            Use(options);
            options.PublishMessage<AuditEvent>().ToRabbitQueue(_service.Topic).UseDurableOutbox();
            options.PublishMessage<AuditDigest>().ToRabbitQueue(_service.Topic).UseDurableOutbox();
            var receipts = AuditContract.ReceiptsDestination(_service.Product);
            options.ConfigureRabbitMq().BindExchange(receipts, Wolverine.RabbitMQ.ExchangeType.Fanout).ToQueue($"{receipts}.{_service.Name}");
            options.ListenToRabbitQueue($"{receipts}.{_service.Name}");
        };
    }

    public async Task DisposeAsync()
    {
        if (_audit is null) return;
        await _service.DisposeAsync();
        await _audit.DisposeAsync();
        await OnBrokerAsync(async channel =>
        {
            await channel.QueueDeleteAsync(_service.Topic);
            await channel.QueueDeleteAsync($"{AuditContract.ReceiptsDestination(_service.Product)}.{_service.Name}");
            await channel.ExchangeDeleteAsync(AuditContract.ReceiptsDestination(_service.Product));
            return 0;
        });
    }

    private static void Use(WolverineOptions options) => options.UseMPCoreRabbitMq(new RabbitMqTransportOptions { ConnectionString = RabbitFactAttribute.Broker!, AutoProvision = true });

    private static async Task<T> OnBrokerAsync<T>(Func<IChannel, Task<T>> work)
    {
        await using var connection = await new ConnectionFactory { Uri = new Uri(RabbitFactAttribute.Broker!) }.CreateConnectionAsync();
        await using var channel = await connection.CreateChannelAsync();
        return await work(channel);
    }

    private Task<IHost> CollectAsync(TimeSpan? missingAfter = null) => _audit.StartAsync(collector =>
    {
        (collector.MissingAfter, collector.CheckInterval) = (missingAfter ?? TimeSpan.FromMinutes(1), TimeSpan.FromMilliseconds(200));
    }, (options, audit) => options.ListenToMPAuditOnRabbitMq(audit));

    /// <summary>What waits, whether delivered or not. A consumer that has gone gives back what it did not confirm.</summary>
    private Task<uint> WaitingAsync() => OnBrokerAsync(async channel => (await channel.QueueDeclarePassiveAsync(_service.Topic)).MessageCount);

    private async Task UntilWaitingAsync(uint count)
    {
        var deadline = DateTime.UtcNow.AddSeconds(20);
        uint found;
        while ((found = await WaitingAsync()) != count)
        {
            Assert.True(DateTime.UtcNow < deadline, $"expected {count} waiting messages, found {found}");
            await Task.Delay(100);
        }
    }

    [RabbitFact]
    public async Task An_event_goes_from_the_service_into_the_audit_log_and_the_service_hears_of_it()
    {
        await CollectAsync();
        var service = await _service.StartAsync();
        await Service.PlaceAsync(service, new PlaceOrder("42"));
        await _audit.UntilAsync("mpaudit.events WHERE entity_id = '42'", 2);
        await _service.UntilAsync("mpaudit.sent_digests WHERE \"ConfirmedAtUtc\" IS NULL", 0);
        Assert.Equal(0, await _audit.CountAsync("mpaudit.quarantine"));
        await UntilWaitingAsync(0);
    }

    [RabbitFact]
    public async Task What_no_one_can_read_is_kept_in_the_quarantine_and_holds_nothing_up()
    {
        await CollectAsync();
        await OnBrokerAsync(async channel =>
        {
            foreach (var body in new[] { "not json"u8.ToArray(), [], JsonSerializer.SerializeToUtf8Bytes(_audit.Event("1", data => data with { Producer = "another" })), JsonSerializer.SerializeToUtf8Bytes(_audit.Event("2")) })
            {
                // Properties that would steer Wolverine if anybody believed them.
                await channel.BasicPublishAsync("", _service.Topic, false, new BasicProperties { Type = "wolverine-ping", MessageId = Guid.NewGuid().ToString() }, body);
            }

            return 0;
        });
        await _audit.UntilAsync("mpaudit.events", 1);
        await _audit.UntilAsync("mpaudit.quarantine", 3);
        Assert.Equal(0, await _audit.DeadLettersAsync());
    }

    /// <summary>The host stops in the middle of the outage. RabbitMQ gives what was not confirmed to the next one.</summary>
    [RabbitFact]
    public async Task While_the_audit_database_is_away_events_wait_in_the_queue_also_across_a_restart()
    {
        var first = await CollectAsync();
        var service = await _service.StartAsync();
        await _audit.TakeDatabaseAwayAsync();
        for (var i = 0; i < 5; i++) await Service.PlaceAsync(service, new PlaceOrder("o-" + i));
        await _service.UntilAsync("wolverine.wolverine_outgoing_envelopes", 0);
        await Task.Delay(1000);
        await first.StopAsync();
        first.Dispose();
        // The events and at least one digest, none of them confirmed.
        Assert.True(await WaitingAsync() > 10, "messages were taken from the queue before they were stored");

        await _audit.GiveDatabaseBackAsync();
        await CollectAsync();
        await _audit.UntilAsync("mpaudit.events", 10);
        await UntilWaitingAsync(0);
        Assert.Equal(0, await _audit.DeadLettersAsync());
    }

    /// <summary>
    /// Wolverine does not ask RabbitMQ to confirm what it sends, so a broker that dies can lose messages that have left
    /// the outbox. Here they are thrown away.
    /// </summary>
    [RabbitFact]
    public async Task What_RabbitMQ_loses_is_noticed_and_sent_again()
    {
        _service.Configure = relay => relay.ConfirmAfter = TimeSpan.FromSeconds(3);
        var service = await _service.StartAsync();
        for (var i = 0; i < 3; i++) await Service.PlaceAsync(service, new PlaceOrder("o-" + i));
        await _service.UntilAsync("audit.entries WHERE \"SentAtUtc\" IS NOT NULL", 6);
        await _service.UntilAsync("wolverine.wolverine_outgoing_envelopes", 0);
        Assert.True(await OnBrokerAsync(channel => channel.QueuePurgeAsync(_service.Topic)) >= 7);

        await CollectAsync(missingAfter: TimeSpan.FromSeconds(1));
        await _audit.UntilAsync("mpaudit.events", 6);
        await _service.UntilAsync("mpaudit.sent_digests WHERE \"ConfirmedAtUtc\" IS NULL", 0);
    }

    /// <summary>The backend with the collector reports events too, about its own searches.</summary>
    [RabbitFact]
    public async Task A_backend_that_collects_may_report_through_an_exchange_and_not_through_the_queue_itself()
    {
        var other = _service.Transport!;
        _service.Transport = options =>
        {
            other(options);
            Collector(options);
        };
        Assert.Contains("not durable", (await Assert.ThrowsAsync<InvalidOperationException>(() => _service.StartAsync())).Message);

        _service.Transport = options =>
        {
            Use(options);
            options.PublishMessage<AuditEvent>().ToRabbitExchange(_service.Topic, exchange => exchange.BindQueue(_service.Topic)).UseDurableOutbox();
            options.PublishMessage<AuditDigest>().ToRabbitExchange(_service.Topic).UseDurableOutbox();
            var receipts = AuditContract.ReceiptsDestination(_service.Product);
            options.ConfigureRabbitMq().BindExchange(receipts, Wolverine.RabbitMQ.ExchangeType.Fanout).ToQueue($"{receipts}.{_service.Name}");
            options.ListenToRabbitQueue($"{receipts}.{_service.Name}");
            Collector(options);
        };
        var backend = await _service.StartAsync();
        await Service.PlaceAsync(backend, new PlaceOrder("7"));
        await _audit.UntilAsync("mpaudit.events WHERE entity_id = '7'", 2);
        await _service.UntilAsync("mpaudit.sent_digests WHERE \"ConfirmedAtUtc\" IS NULL", 0);
        await OnBrokerAsync(async channel => { await channel.ExchangeDeleteAsync(_service.Topic); return 0; });

        void Collector(WolverineOptions options) => options.ListenToMPAuditOnRabbitMq(options.AddMPAuditCollector(collector =>
        {
            (collector.Product, collector.ConnectionString, collector.CheckInterval) = (_audit.Product, _audit.CollectorConnection, TimeSpan.FromMilliseconds(200));
            collector.RetentionClasses.Add("standard");
            collector.AddProducer(_service.Name, ["Order"]);
        }));
    }
}
