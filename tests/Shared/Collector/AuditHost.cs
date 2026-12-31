using System.Collections.Concurrent;
using System.Text.Json;
using Confluent.Kafka;
using Confluent.Kafka.Admin;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using MPAudit.Collector.Kafka;
using MPAudit.Contracts;
using MPAudit.Tests;
using MPCore.Messaging.Wolverine;
using MPCore.Messaging.Wolverine.Kafka;
using MPCore.Persistence.EntityFrameworkCore.PostgreSql;
using Npgsql;
using Wolverine;
using Wolverine.Kafka;

namespace MPAudit.Collector.Tests;

public sealed class Note
{
    public string Id { get; set; } = "";
}

/// <summary>The business of the backend that hosts the collector.</summary>
public sealed class HostContext(DbContextOptions<HostContext> options, TimeProvider clock) : MPCoreDbContext(options, clock)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) => modelBuilder.Entity<Note>().ToTable("notes");
}

/// <summary>One product: an audit database, and a backend with a business and a database of its own that hosts the collector.</summary>
public sealed class AuditHost : IAsyncDisposable
{
    private const string Password = "collector";
    private readonly string _suffix = Guid.NewGuid().ToString("N");
    private readonly List<IHost> _hosts = [];

    public string Product => "p" + _suffix;
    public string Producer { get; set; } = "orders";
    public string Topic => AuditContract.EventsDestination(Product, Producer);
    /// <summary>Whether the host creates missing topics itself. In production an operator often does it.</summary>
    public bool CreatesTopics { get; set; } = true;
    /// <summary>What the collector takes instead of what this class says.</summary>
    public AuditProfile? Profile { get; set; }
    /// <summary>Another broker than Kafka, with its routes.</summary>
    public Action<WolverineOptions>? Transport { get; set; }
    /// <summary>Kafka settings the host makes for all its consumers, as it would make its credentials.</summary>
    public Action<ConsumerConfig>? ConfigureConsumers { get; set; }
    public string Role => "collector_" + _suffix;
    public string ReaderRole => "reader_" + _suffix;
    public string HoldRole => "holds_" + _suffix;
    public string RemovalRole => "removal_" + _suffix;
    public string SealerRole => "sealer_" + _suffix;
    public ConcurrentBag<(LogLevel Level, string Text)> Log { get; } = [];
    public string AuditDatabaseName => "audit_" + _suffix;
    public string Admin => Database(AuditDatabaseName);
    public string CollectorConnection => new NpgsqlConnectionStringBuilder(Admin) { Username = Role, Password = Password, Pooling = true }.ConnectionString;
    public string ReaderConnection => new NpgsqlConnectionStringBuilder(CollectorConnection) { Username = ReaderRole }.ConnectionString;
    public string HoldConnection => new NpgsqlConnectionStringBuilder(CollectorConnection) { Username = HoldRole }.ConnectionString;
    public string RemovalConnection => new NpgsqlConnectionStringBuilder(CollectorConnection) { Username = RemovalRole }.ConnectionString;
    public string SealerConnection => new NpgsqlConnectionStringBuilder(CollectorConnection) { Username = SealerRole }.ConnectionString;
    public string Business => Database("host_" + _suffix);

    // Not pooled: a test cuts every connection to a database, and must not find a dead one of its own afterwards.
    private static string Database(string name) => new NpgsqlConnectionStringBuilder(Service.Postgres) { Database = name, Pooling = false }.ConnectionString;

    public static async Task<AuditHost> CreateAsync(bool migrate = true)
    {
        var host = new AuditHost();
        await RunAsync(Service.Postgres!, $"CREATE ROLE {host.Role} LOGIN PASSWORD '{Password}'");
        await RunAsync(Service.Postgres!, $"CREATE ROLE {host.ReaderRole} LOGIN PASSWORD '{Password}'");
        await RunAsync(Service.Postgres!, $"CREATE ROLE {host.HoldRole} LOGIN PASSWORD '{Password}'");
        await RunAsync(Service.Postgres!, $"CREATE ROLE {host.RemovalRole} LOGIN PASSWORD '{Password}'");
        await RunAsync(Service.Postgres!, $"CREATE DATABASE {host.AuditDatabaseName}");
        await RunAsync(Service.Postgres!, $"CREATE DATABASE host_{host._suffix}");
        await RunAsync(host.Business, "CREATE TABLE notes (\"Id\" text PRIMARY KEY)");
        if (migrate) await AuditDatabase.MigrateAsync(host.Admin, host.Role, host.ReaderRole, host.HoldRole, host.RemovalRole);
        return host;
    }

    public async Task StartSealingAsync()
    {
        await RunAsync(Service.Postgres!, $"CREATE ROLE {SealerRole} LOGIN PASSWORD '{Password}'");
        await AuditDatabase.MigrateAsync(Admin, sealerRole: SealerRole);
    }

    /// <summary>Creates the topic, so that a test may send before a host listens.</summary>
    public async Task CreateTopicAsync(int partitions = 1)
    {
        using var admin = new AdminClientBuilder(new AdminClientConfig { BootstrapServers = Service.Kafka }).Build();
        await admin.CreateTopicsAsync([new TopicSpecification { Name = Topic, NumPartitions = partitions, ReplicationFactor = 1 }]);
    }

    public async Task<IHost> StartAsync(Action<AuditCollectorOptions>? configure = null, Action<WolverineOptions, AuditCollectorOptions>? listen = null, Action<IServiceCollection>? services = null)
    {
        var host = Host.CreateDefaultBuilder()
            .ConfigureLogging(logging => logging.ClearProviders().AddProvider(new Recorder(Log)))
            .UseMPCoreWolverine<HostContext>(
                new WolverineFoundationOptions { ServiceName = "audit-host", PersistenceConnectionString = Business, PersistenceSchemaName = "wolverine", ApplicationAssembly = typeof(AuditHost).Assembly },
                options =>
                {
                    if (Transport is not null) Transport(options);
                    else options.UseMPCoreKafka(new KafkaTransportOptions { BootstrapServers = Service.Kafka!, AutoProvision = CreatesTopics });
                    if (ConfigureConsumers is not null) options.UseKafka(Service.Kafka!).ConfigureConsumers(ConfigureConsumers);
                    var audit = options.AddMPAuditCollector(collector =>
                    {
                        (collector.Product, collector.ConnectionString, collector.RetryDelay) = (Product, CollectorConnection, TimeSpan.FromMilliseconds(200));
                        if (Profile is null)
                        {
                            collector.RetentionClasses.UnionWith(["standard", "financial"]);
                            collector.AddProducer(Producer, ["Order"]);
                        }
                        else collector.UseProfile(Profile);

                        configure?.Invoke(collector);
                    });
                    if (listen is null) options.ListenToMPAuditOnKafka(audit);
                    else listen(options, audit);
                })
            .ConfigureServices(all =>
            {
                services?.Invoke(all);
                all.AddSingleton(TimeProvider.System);
                all.AddMPCoreWolverineDbContext<HostContext>((_, options) => options.UseNpgsql(Business));
            })
            .Build();
        _hosts.Add(host);
        await host.StartAsync();
        return host;
    }

    public AuditEvent Event(string entityId = "1", Func<AuditEventData, AuditEventData>? change = null, DateTimeOffset? time = null)
    {
        var data = new AuditEventData
        {
            Product = Product, Producer = Producer, Category = AuditCategories.Change, Module = "Orders", Action = "Updated", Outcome = AuditOutcomes.Succeeded,
            Scope = new(AuditEventScope.Tenant, "t-1"), Actor = new("user", "s-1", "web", null), RetentionClass = "standard", Entity = new("Order", entityId, 1),
        };
        data = change?.Invoke(data) ?? data;
        return PayloadHash.Seal(new AuditEvent
        {
            Id = Guid.CreateVersion7().ToString(), Source = AuditContract.SourceOf(Product, Producer), Type = AuditContract.TypeOf(data.Category ?? "change"),
            Time = time ?? DateTimeOffset.UtcNow, Data = data,
        });
    }

    /// <summary>Stores events as the collector does, without a broker.</summary>
    public async Task StoreAsync(params AuditEvent[] events)
    {
        await using var store = new AuditStore(CollectorConnection);
        foreach (var e in events)
        {
            var scope = e.Data.Scope.Kind == AuditEventScope.Platform ? "platform" : "tenant:" + e.Data.Scope.TenantId;
            Xunit.Assert.Equal(StoreResult.Stored, await store.StoreAsync(new AcceptedEvent(Guid.Parse(e.Id), scope, e), JsonSerializer.SerializeToUtf8Bytes(e), default));
        }
    }

    /// <summary>A digest as the relay of a service sends it.</summary>
    public AuditDigest Digest(long number, params AuditEvent[] events) => new()
    {
        Id = Guid.CreateVersion7().ToString(), Source = AuditContract.SourceOf(Product, Producer), Time = DateTimeOffset.UtcNow, Data = new(number, events.ToDictionary(e => e.Id, e => e.Hash!)),
    };

    public Task SendAsync(params AuditDigest[] digests) => SendAsync([.. digests.Select(digest => JsonSerializer.SerializeToUtf8Bytes(digest))]);

    public Task SendAsync(params AuditEvent[] events) => SendAsync([.. events.Select(e => JsonSerializer.SerializeToUtf8Bytes(e))]);

    /// <summary>In order; each message is acknowledged before this returns.</summary>
    public async Task SendAsync(params byte[]?[] bodies)
    {
        using var producer = new ProducerBuilder<string?, byte[]?>(new ProducerConfig { BootstrapServers = Service.Kafka, LingerMs = 1 }).Build();
        await Task.WhenAll(bodies.Select((body, i) => producer.ProduceAsync(Topic, new Message<string?, byte[]?> { Key = i.ToString(), Value = body })));
    }

    /// <summary>How far the group has told Kafka that it received the first partition. Null means nothing yet.</summary>
    public async Task<long?> CommittedOffsetAsync()
    {
        using var admin = new AdminClientBuilder(new AdminClientConfig { BootstrapServers = Service.Kafka }).Build();
        var groups = await admin.ListConsumerGroupOffsetsAsync([new ConsumerGroupTopicPartitions(Product + ".audit-collector", [new TopicPartition(Topic, 0)])]);
        var offset = groups[0].Partitions[0].Offset;
        return offset == Offset.Unset ? null : offset.Value;
    }

    public async Task<string> ConsumerClientIdAsync()
    {
        using var admin = new AdminClientBuilder(new AdminClientConfig { BootstrapServers = Service.Kafka }).Build();
        var groups = await admin.DescribeConsumerGroupsAsync([Product + ".audit-collector"]);
        return groups.ConsumerGroupDescriptions[0].Members[0].ClientId;
    }

    public Task SqlAsync(string sql) => RunAsync(Admin, sql);

    /// <summary>Takes the audit database away from everybody, and cuts the open connections.</summary>
    public async Task TakeDatabaseAwayAsync()
    {
        await RunAsync(Service.Postgres!, $"ALTER DATABASE {AuditDatabaseName} ALLOW_CONNECTIONS false");
        await RunAsync(Service.Postgres!, $"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{AuditDatabaseName}'");
    }

    public Task GiveDatabaseBackAsync() => RunAsync(Service.Postgres!, $"ALTER DATABASE {AuditDatabaseName} ALLOW_CONNECTIONS true");

    public Task<T> ScalarAsync<T>(string sql) => ReadAsync<T>(Admin, sql);
    public Task<long> CountAsync(string from) => ScalarAsync<long>("SELECT count(*) FROM " + from);
    public Task<long> BusinessCountAsync(string from) => ReadAsync<long>(Business, "SELECT count(*) FROM " + from);
    public Task<long> DeadLettersAsync() => BusinessCountAsync("wolverine.wolverine_dead_letters");

    public async Task UntilAsync(string from, long count, int seconds = 30)
    {
        var deadline = DateTime.UtcNow.AddSeconds(seconds);
        long found;
        while ((found = await CountAsync(from)) != count)
        {
            Xunit.Assert.True(DateTime.UtcNow < deadline, $"{from}: expected {count}, found {found}. Log: {string.Join(" | ", Log.Where(l => l.Level >= LogLevel.Warning).Select(l => l.Text).Distinct().Take(5))}");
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

        await RunAsync(Service.Postgres!, $"DROP DATABASE {AuditDatabaseName} WITH (FORCE)");
        await RunAsync(Service.Postgres!, $"DROP DATABASE host_{_suffix} WITH (FORCE)");
        await RunAsync(Service.Postgres!, $"DROP ROLE {Role}, {ReaderRole}, {HoldRole}, {RemovalRole}");
        await RunAsync(Service.Postgres!, $"DROP ROLE IF EXISTS {SealerRole}");
    }

    public static async Task RunAsync(string connectionString, string sql)
    {
        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand(sql, connection);
        await command.ExecuteNonQueryAsync();
    }

    private static async Task<T> ReadAsync<T>(string connectionString, string sql)
    {
        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand(sql, connection);
        return (T)(await command.ExecuteScalarAsync())!;
    }

    public ILoggerProvider LogProvider => new Recorder(Log);

    private sealed class Recorder(ConcurrentBag<(LogLevel, string)> log) : ILoggerProvider, ILogger
    {
        public ILogger CreateLogger(string categoryName) => this;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Warning;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (IsEnabled(logLevel)) log.Add((logLevel, formatter(state, exception) + (exception is null ? "" : " " + exception.GetType().Name + ": " + exception.Message)));
        }

        public void Dispose() { }
    }
}
