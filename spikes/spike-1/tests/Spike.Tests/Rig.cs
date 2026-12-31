using System.Diagnostics;
using System.Text.Json;
using Confluent.Kafka;
using Confluent.Kafka.Admin;
using Npgsql;
using Spike.Contracts;

namespace Spike.Tests;

/// <summary>
/// One isolated copy of the system: its own databases and topic, and hosts that run as real processes, so that
/// a test can kill one the way an operating system does.
/// </summary>
public sealed class Rig : IAsyncDisposable
{
    public const string MainKafka = "localhost:59461", OutageKafka = "localhost:59462";
    private const string Admin = "Host=localhost;Port=55461;Username=spike;Password=spike;Database=spike;Pooling=false";
    private static int _port = int.Parse(Environment.GetEnvironmentVariable("PORT_BASE") ?? "21000");
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(60) };
    private readonly List<Proc> _processes = [];

    public static string Root { get; } = FindRoot();
    private static string FindRoot()
    {
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "compose.yaml"))) root = Path.GetDirectoryName(root)!;
        return root;
    }

    public string Name { get; } = "s" + Guid.NewGuid().ToString("N")[..10];
    public string Kafka { get; private init; } = MainKafka;
    public string Topic => $"spike.audit.v1.{Name}";
    public string ServiceDb => Db("svc");
    public string HostDb => Db("host");
    public string AuditDb => Db("audit");
    private string Db(string kind) => $"Host=localhost;Port=55461;Username=spike;Password=spike;Database={Name}_{kind};Maximum Pool Size=15";

    public static async Task<Rig> CreateAsync(string kafka = MainKafka)
    {
        var rig = new Rig { Kafka = kafka };
        foreach (var kind in new[] { "svc", "host", "audit" }) await Sql(Admin, $"CREATE DATABASE {rig.Name}_{kind}");
        using var admin = new AdminClientBuilder(new AdminClientConfig { BootstrapServers = kafka }).Build();
        await admin.CreateTopicsAsync([new TopicSpecification { Name = rig.Topic, NumPartitions = 4, ReplicationFactor = 1 }]);
        return rig;
    }

    public sealed class Proc(Process process, int port)
    {
        public Process Process => process;
        public int Port => port;
        public void Kill() { process.Kill(); process.WaitForExit(); }
        public async Task<(int Status, string Body)> Post(string path) { using var r = await Http.PostAsync($"http://127.0.0.1:{port}{path}", null); return ((int)r.StatusCode, await r.Content.ReadAsStringAsync()); }
        public async Task<(int Status, string Body)> Get(string path) { using var r = await Http.GetAsync($"http://127.0.0.1:{port}{path}"); return ((int)r.StatusCode, await r.Content.ReadAsStringAsync()); }
        public async Task<int> Metric(string name) => JsonDocument.Parse((await Get("/metrics")).Body).RootElement.GetProperty(name).GetInt32();
    }

    public Task<Proc> Orders(string mode, params (string, string)[] more) =>
        Start("orders", "Spike.Orders", [("SERVICE_DB", ServiceDb), ("MODE", mode), .. more]);

    public Task<Proc> AuditHost(params (string, string)[] more) =>
        Start("audithost", "Spike.AuditHost", [("HOST_DB", HostDb), ("AUDIT_DB", AuditDb), .. more]);

    private async Task<Proc> Start(string folder, string assembly, (string, string)[] environment)
    {
        var root = Root;
        var bin = Path.Combine(root, ".run", folder);
        var port = Interlocked.Increment(ref _port);
        var logs = Directory.CreateDirectory(Path.Combine(root, ".run", "logs"));
        var log = Path.Combine(logs.FullName, $"{Name}-{folder}-{port}.log");
        var start = new ProcessStartInfo("/bin/sh") { WorkingDirectory = bin, UseShellExecute = false };
        start.ArgumentList.Add("-c");
        start.ArgumentList.Add($"exec dotnet {assembly}.dll > '{log}' 2>&1");
        foreach (var (key, value) in environment.Append(("KAFKA", Kafka)).Append(("TOPIC", Topic))
                     .Append(("ASPNETCORE_URLS", $"http://127.0.0.1:{port}")).Append(("Logging__LogLevel__Default", "Warning")))
        {
            start.Environment[key] = value;
        }

        var proc = new Proc(Process.Start(start)!, port);
        _processes.Add(proc);
        for (var i = 0; i < 300; i++)
        {
            if (proc.Process.HasExited) throw new InvalidOperationException($"{assembly} exited:\n" + await File.ReadAllTextAsync(log));
            try { if ((await proc.Get("/ready")).Status == 200) return proc; } catch (HttpRequestException) { }
            await Task.Delay(100);
        }

        throw new TimeoutException($"{assembly} did not start:\n" + await File.ReadAllTextAsync(log));
    }

    // ---- what the databases and the broker hold ----

    public static async Task Sql(string database, string sql)
    {
        await using var connection = new NpgsqlConnection(database);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand(sql, connection);
        await command.ExecuteNonQueryAsync();
    }

    public static async Task<List<string>> Query(string database, string sql)
    {
        await using var connection = new NpgsqlConnection(database);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand(sql, connection);
        await using var reader = await command.ExecuteReaderAsync();
        var rows = new List<string>();
        while (await reader.ReadAsync()) rows.Add(string.Join('|', Enumerable.Range(0, reader.FieldCount).Select(i => reader.GetValue(i).ToString())));
        return rows;
    }

    public async Task<long> Count(string database, string from) => long.Parse((await Query(database, $"SELECT count(*) FROM {from}"))[0]);
    public Task<List<string>> Local(string entity) => Query(ServiceDb, $"SELECT category, outcome FROM audit.local_events WHERE entity_id='{entity}' ORDER BY seq");
    public Task<List<string>> Stored(string entity) => Query(AuditDb, $"SELECT category, outcome FROM events WHERE entity_id='{entity}' ORDER BY occurred_at, event_id");
    public Task Fault(string entity, string category, string sqlState = ValueTooLong) => Sql(ServiceDb, $"INSERT INTO audit.fault VALUES ('{entity}','{category}','{sqlState}')");
    public const string ValueTooLong = "22001", DiskFull = "53100";
    public Task<long> Outgoing() => Count(ServiceDb, "wolverine.wolverine_outgoing_envelopes");

    public static async Task<bool> Until(Func<Task<bool>> condition, double seconds)
    {
        var deadline = Stopwatch.StartNew();
        while (deadline.Elapsed.TotalSeconds < seconds)
        {
            try { if (await condition()) return true; } catch (NpgsqlException) { }
            await Task.Delay(100);
        }

        return false;
    }

    public async Task AssertStored(string entity, string[] expected, double seconds = 20)
    {
        await Until(async () => (await Stored(entity)).Count >= expected.Length, seconds);
        Assert.Equal(expected.Order(), (await Stored(entity)).Order());
    }

    /// <summary>Proves an absence: waits for a later event of the same service to be stored, then looks.</summary>
    public async Task AssertNeverStored(Proc orders, string entity)
    {
        var marker = "marker-" + Guid.NewGuid().ToString("N")[..8];
        Assert.Equal(200, (await orders.Post($"/orders/{marker}")).Status);
        await AssertStored(marker, ["change|Succeeded", "action|Succeeded"]);
        await Task.Delay(1500);
        Assert.Empty(await Stored(entity));
    }

    /// <summary>How many copies of an entity's events the topic holds.</summary>
    public int OnTopic(string entity)
    {
        using var consumer = new ConsumerBuilder<Ignore, string>(new ConsumerConfig
        {
            BootstrapServers = Kafka, GroupId = Guid.NewGuid().ToString(), AutoOffsetReset = AutoOffsetReset.Earliest, EnablePartitionEof = true,
        }).Build();
        consumer.Assign(Enumerable.Range(0, 4).Select(p => new TopicPartitionOffset(Topic, p, Offset.Beginning)));
        var (count, ends) = (0, 0);
        while (ends < 4)
        {
            var result = consumer.Consume(TimeSpan.FromSeconds(10)) ?? throw new TimeoutException("topic read");
            if (result.IsPartitionEOF) ends++;
            else if (result.Message.Value.Contains($"\"{entity}\"")) count++;
        }

        return count;
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var process in _processes.Where(p => !p.Process.HasExited)) process.Kill();
        if (Environment.GetEnvironmentVariable("KEEP") is null)
        {
            foreach (var kind in new[] { "svc", "host", "audit" }) await Sql(Admin, $"DROP DATABASE IF EXISTS {Name}_{kind} WITH (FORCE)");
        }
    }
}
