using System.Text.Json;
using Confluent.Kafka;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using MPAudit.Contracts;
using MPAudit.Publishing;
using MPCore.Audit;
using MPCore.Audit.EntityFrameworkCore;
using MPCore.Messaging.Wolverine;
using MPCore.Messaging.Wolverine.Kafka;
using MPCore.Persistence.EntityFrameworkCore.PostgreSql;
using MPCore.Security;
using Npgsql;
using Wolverine;
using Wolverine.Kafka;
using Xunit;

namespace MPAudit.Tests;

/// <summary>Runs only against the services of eng/compose.test.yaml; eng/test.sh starts them.</summary>
public sealed class IntegrationFactAttribute : FactAttribute
{
    public IntegrationFactAttribute()
    {
        if (Service.Postgres is null || Service.Kafka is null) Skip = "Run eng/test.sh: MPAUDIT_TEST_POSTGRESQL and MPAUDIT_TEST_KAFKA are not set.";
    }
}

/// <summary>Like <see cref="IntegrationFactAttribute"/>, for a theory.</summary>
public sealed class IntegrationTheoryAttribute : TheoryAttribute
{
    public IntegrationTheoryAttribute() => Skip = new IntegrationFactAttribute().Skip;
}

public sealed class Order
{
    public string Id { get; set; } = "";
    public string Status { get; set; } = "";
}

public class OrdersContext : MPCoreDbContext
{
    public OrdersContext(DbContextOptions<OrdersContext> options, TimeProvider clock) : base(options, clock) { }
    protected OrdersContext(DbContextOptions options, TimeProvider clock) : base(options, clock) { }

    protected virtual bool WithDigests => true;

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<Order>().ToTable("orders");
        modelBuilder.ApplyMPCoreAudit(AuditTableShape.Collected);
        if (WithDigests) modelBuilder.ApplyMPAuditPublishing();
    }
}

internal sealed class Actor : ICurrentActorAccessor
{
    public CurrentActor Current { get; } = new CurrentActorBuilder(ActorKind.User) { SubjectId = "s-1", UserName = "ayse.yilmaz", ClientId = "web" }.Build();
}

public sealed record PlaceOrder(string Id, bool Fail = false, string Status = "placed");

public static class PlaceOrderHandler
{
    public static async Task Handle(PlaceOrder command, OrdersContext context, IBusinessAuditRecorder audit, CancellationToken cancellationToken)
    {
        context.Add(new Order { Id = command.Id, Status = command.Status });
        await audit.RecordAsync("Orders", "order.place", nameof(Order), command.Id, cancellationToken: cancellationToken);
        if (!command.Fail) return;
        await context.SaveChangesAsync(cancellationToken);
        throw new InvalidOperationException("after the save");
    }
}

/// <summary>A context whose owner forgot the table of the relay.</summary>
public sealed class ForgetfulContext(DbContextOptions<ForgetfulContext> options, TimeProvider clock) : OrdersContext(options, clock)
{
    protected override bool WithDigests => false;
}

public enum RouteKind { Durable, NotDurable, None, EventsOnly, NoAnswers }

/// <summary>One service of a product, wired as a product wires it, with a database and a topic of its own.</summary>
public sealed class Service : IAsyncDisposable
{
    public const string DeadBroker = "localhost:1";
    public static readonly string? Postgres = Environment.GetEnvironmentVariable("MPAUDIT_TEST_POSTGRESQL");
    public static readonly string? Kafka = Environment.GetEnvironmentVariable("MPAUDIT_TEST_KAFKA");
    private readonly List<IHost> _hosts = [];

    private Service(string product, string name) => (Product, Name) = (product, name);

    public string Product { get; }
    public string Name { get; }
    public ILoggerProvider? Logs { get; set; }
    public TimeSpan DigestInterval { get; set; } = TimeSpan.FromMinutes(5);
    public Action<AuditPublishingOptions>? Configure { get; set; }
    /// <summary>Another broker than Kafka, with its routes.</summary>
    public Action<WolverineOptions>? Transport { get; set; }
    public string Topic => AuditContract.EventsDestination(Product, Name);
    public string Connection => new NpgsqlConnectionStringBuilder(Postgres) { Database = Name.Replace('-', '_') }.ConnectionString;

    public static async Task<Service> CreateAsync(string product = "shop")
    {
        var service = new Service(product, "orders-" + Guid.NewGuid().ToString("N"));
        await RunAsync(Postgres!, $"CREATE DATABASE {service.Name.Replace('-', '_')}");
        await using var context = new OrdersContext(new DbContextOptionsBuilder<OrdersContext>().UseNpgsql(service.Connection).Options, TimeProvider.System);
        await service.SqlAsync(context.Database.GenerateCreateScript());
        await service.SqlAsync(AuditProtection.Sql);
        return service;
    }

    public async Task<IHost> StartAsync(string? kafka = null, bool relay = true, RouteKind route = RouteKind.Durable, bool collected = true, DurabilityMode mode = DurabilityMode.Solo, Action<IServiceCollection>? configure = null)
    {
        var host = Host.CreateDefaultBuilder()
            .ConfigureLogging(logging => { logging.ClearProviders(); if (Logs is not null) logging.AddProvider(Logs); })
            .UseMPCoreWolverine<OrdersContext>(
                new WolverineFoundationOptions { ServiceName = Name, PersistenceConnectionString = Connection, PersistenceSchemaName = "wolverine", ApplicationAssembly = typeof(Service).Assembly },
                options =>
                {
                    options.Durability.Mode = mode;
                    if (Transport is not null)
                    {
                        Transport(options);
                        return;
                    }

                    options.UseMPCoreKafka(new KafkaTransportOptions { BootstrapServers = kafka ?? Kafka!, AutoProvision = kafka is null });
                    if (route == RouteKind.None) return;
                    var topic = options.PublishMessage<AuditEvent>().ToKafkaTopic(Topic);
                    if (route == RouteKind.NotDurable) topic.BufferedInMemory();
                    else topic.UseDurableOutbox();
                    if (route != RouteKind.EventsOnly) options.PublishMessage<AuditDigest>().ToKafkaTopic(Topic);
                    // A backend with the collector writes to this topic. That does not mean that it reads it.
                    if (route == RouteKind.NoAnswers) options.PublishMessage<AuditReceipt>().ToKafkaTopic(AuditContract.ReceiptsDestination(Product));
                    else options.ListenToKafkaTopic(AuditContract.ReceiptsDestination(Product));
                })
            .ConfigureServices(services =>
            {
                services.AddSingleton(TimeProvider.System);
                services.AddSingleton<ICurrentActorAccessor, Actor>();
                services.AddMPCoreWolverineDbContext<OrdersContext>((provider, options) => options.UseNpgsql(Connection).UseMPCoreAudit(provider));
                static void Policy(AuditPolicy policy) => policy.Entity<Order>("Orders").Include(o => o.Status);
                static void Capture(AuditCaptureOptions capture) => (capture.DefaultTenantId, capture.DefaultRetentionClass) = ("only", "standard");
                if (collected) services.AddMPCoreAudit<OrdersContext>(Policy, Capture);
                else services.AddMPCoreAudit<OrdersContext>(Policy);
                if (relay)
                {
                    services.AddMPAuditPublishing<OrdersContext>(audit =>
                    {
                        (audit.Product, audit.Producer) = (Product, Name);
                        audit.BatchSize = 20;
                        audit.PollInterval = audit.RetryDelay = TimeSpan.FromMilliseconds(100);
                        audit.DigestInterval = DigestInterval;
                        audit.Capture = Capture;
                        Configure?.Invoke(audit);
                    });
                }

                configure?.Invoke(services);
            })
            .Build();
        _hosts.Add(host);
        await host.StartAsync();
        return host;
    }

    public static async Task PlaceAsync(IHost host, PlaceOrder command)
    {
        await using var scope = host.Services.CreateAsyncScope();
        await scope.ServiceProvider.GetRequiredService<IMessageBus>().InvokeAsync(command);
    }

    /// <summary>
    /// Every event on the topic, once <paramref name="count"/> are there and no message has followed for a second.
    /// </summary>
    public List<(string? Key, string Value)> Received(int count) => Consume(count).Events;

    /// <summary>Every digest on the topic, in the order of their numbers, once <paramref name="events"/> events are there.</summary>
    public List<AuditDigest> Digests(int events) => [.. Consume(events).Digests.OrderBy(digest => digest.Data.Number)];

    private (List<(string? Key, string Value)> Events, List<AuditDigest> Digests) Consume(int count)
    {
        using var consumer = new ConsumerBuilder<string?, string>(new ConsumerConfig
        {
            BootstrapServers = Kafka, GroupId = Guid.NewGuid().ToString("N"), EnableAutoCommit = false, AllowAutoCreateTopics = true,
        }).SetErrorHandler(static (_, _) => { }).Build();
        consumer.Assign(new TopicPartitionOffset(Topic, 0, Offset.Beginning));
        List<(string?, string)> messages = [];
        List<AuditDigest> digests = [];
        var deadline = DateTime.UtcNow.AddSeconds(30);
        while (DateTime.UtcNow < deadline)
        {
            ConsumeResult<string?, string>? result;
            try { result = consumer.Consume(TimeSpan.FromSeconds(1)); }
            catch (ConsumeException) { continue; }
            if (result?.Message is { } message && message.Value.Contains(AuditContract.DigestSchema)) digests.Add(JsonSerializer.Deserialize<AuditDigest>(message.Value)!);
            else if (result?.Message is { } other) messages.Add((other.Key, other.Value));
            else if (messages.Count >= count) break;
        }

        return (messages, digests);
    }

    public static AuditEvent Event(string json) => JsonSerializer.Deserialize<AuditEvent>(json)!;

    public Task SqlAsync(string sql) => RunAsync(Connection, sql);

    public async Task<long> CountAsync(string from)
    {
        await using var connection = new NpgsqlConnection(Connection);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand("SELECT count(*) FROM " + from, connection);
        return (long)(await command.ExecuteScalarAsync())!;
    }

    public async Task UntilAsync(string from, long count, int seconds = 20)
    {
        var deadline = DateTime.UtcNow.AddSeconds(seconds);
        long found;
        while ((found = await CountAsync(from)) != count)
        {
            Assert.True(DateTime.UtcNow < deadline, $"{from}: expected {count}, found {found}");
            await Task.Delay(50);
        }
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var host in _hosts)
        {
            try { await host.StopAsync(); } catch (Exception) { /* Stopped by the test, or never started. */ }
            host.Dispose();
        }

        await RunAsync(Postgres!, $"DROP DATABASE {Name.Replace('-', '_')} WITH (FORCE)");
    }

    private static async Task RunAsync(string connectionString, string sql)
    {
        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand(sql, connection);
        await command.ExecuteNonQueryAsync();
    }
}
