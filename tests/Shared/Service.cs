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

public sealed class OrdersContext(DbContextOptions<OrdersContext> options, TimeProvider clock) : MPCoreDbContext(options, clock)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<Order>().ToTable("orders");
        modelBuilder.ApplyMPCoreAudit(AuditTableShape.Collected);
    }
}

internal sealed class Actor : ICurrentActorAccessor
{
    public CurrentActor Current { get; } = new CurrentActorBuilder(ActorKind.User) { SubjectId = "s-1", UserName = "ayse.yilmaz", ClientId = "web" }.Build();
}

public sealed record PlaceOrder(string Id, bool Fail = false);

public static class PlaceOrderHandler
{
    public static async Task Handle(PlaceOrder command, OrdersContext context, IBusinessAuditRecorder audit, CancellationToken cancellationToken)
    {
        context.Add(new Order { Id = command.Id, Status = "placed" });
        await audit.RecordAsync("Orders", "order.place", nameof(Order), command.Id, cancellationToken: cancellationToken);
        if (!command.Fail) return;
        await context.SaveChangesAsync(cancellationToken);
        throw new InvalidOperationException("after the save");
    }
}

public enum RouteKind { Durable, NotDurable, None }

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
    public string Topic => AuditContract.EventsDestination(Product, Name);
    public string Connection => new NpgsqlConnectionStringBuilder(Postgres) { Database = Name.Replace('-', '_') }.ConnectionString;

    public static async Task<Service> CreateAsync(string product = "shop")
    {
        var service = new Service(product, "orders-" + Guid.NewGuid().ToString("N"));
        await RunAsync(Postgres!, $"CREATE DATABASE {service.Name.Replace('-', '_')}");
        await using var context = new OrdersContext(new DbContextOptionsBuilder<OrdersContext>().UseNpgsql(service.Connection).Options, TimeProvider.System);
        await service.SqlAsync(context.Database.GenerateCreateScript());
        return service;
    }

    public async Task<IHost> StartAsync(string? kafka = null, bool relay = true, RouteKind route = RouteKind.Durable, bool collected = true, DurabilityMode mode = DurabilityMode.Solo)
    {
        var host = Host.CreateDefaultBuilder()
            .ConfigureLogging(static logging => logging.ClearProviders())
            .UseMPCoreWolverine<OrdersContext>(
                new WolverineFoundationOptions { ServiceName = Name, PersistenceConnectionString = Connection, PersistenceSchemaName = "wolverine", ApplicationAssembly = typeof(Service).Assembly },
                options =>
                {
                    options.Durability.Mode = mode;
                    options.UseMPCoreKafka(new KafkaTransportOptions { BootstrapServers = kafka ?? Kafka!, AutoProvision = kafka is null });
                    if (route == RouteKind.None) return;
                    var topic = options.PublishMessage<AuditEvent>().ToKafkaTopic(Topic);
                    if (route == RouteKind.Durable) topic.UseDurableOutbox();
                    else topic.BufferedInMemory();
                })
            .ConfigureServices(services =>
            {
                services.AddSingleton(TimeProvider.System);
                services.AddSingleton<ICurrentActorAccessor, Actor>();
                services.AddMPCoreWolverineDbContext<OrdersContext>((provider, options) => options.UseNpgsql(Connection).UseMPCoreAudit(provider));
                static void Policy(AuditPolicy policy) => policy.Entity<Order>("Orders").Include(o => o.Status);
                if (collected) services.AddMPCoreAudit<OrdersContext>(Policy, capture => { capture.DefaultTenantId = "only"; capture.DefaultRetentionClass = "standard"; });
                else services.AddMPCoreAudit<OrdersContext>(Policy);
                if (relay)
                {
                    services.AddMPAuditPublishing(audit =>
                    {
                        (audit.Product, audit.Producer) = (Product, Name);
                        audit.BatchSize = 20;
                        audit.PollInterval = audit.RetryDelay = TimeSpan.FromMilliseconds(100);
                    });
                }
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
    /// Everything on the topic, once <paramref name="count"/> messages are there and none has followed for a second.
    /// </summary>
    public List<(string? Key, string Value)> Received(int count)
    {
        using var consumer = new ConsumerBuilder<string?, string>(new ConsumerConfig
        {
            BootstrapServers = Kafka, GroupId = Guid.NewGuid().ToString("N"), EnableAutoCommit = false, AllowAutoCreateTopics = true,
        }).SetErrorHandler(static (_, _) => { }).Build();
        consumer.Assign(new TopicPartitionOffset(Topic, 0, Offset.Beginning));
        List<(string?, string)> messages = [];
        var deadline = DateTime.UtcNow.AddSeconds(30);
        while (DateTime.UtcNow < deadline)
        {
            ConsumeResult<string?, string>? result;
            try { result = consumer.Consume(TimeSpan.FromSeconds(1)); }
            catch (ConsumeException) { continue; }
            if (result?.Message is { } message) messages.Add((message.Key, message.Value));
            else if (messages.Count >= count) break;
        }

        return messages;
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

    public async Task UntilAsync(string from, long count)
    {
        var deadline = DateTime.UtcNow.AddSeconds(20);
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
