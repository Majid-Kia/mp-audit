using System.Diagnostics;
using System.Diagnostics.Metrics;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using MPAudit.Contracts;
using MPCore.Audit;
using Npgsql;
using Wolverine.EntityFrameworkCore;
using Wolverine.RDBMS;
using Wolverine.Runtime;
using Wolverine.Runtime.Routing;

namespace MPAudit.Publishing;

/// <summary>
/// Remembers which messages of this process are still in Wolverine's outbox. When many are, the relay hands over no
/// more. Otherwise all records of a long outage would be there a second time, and in the memory of the service too:
/// Wolverine keeps each outgoing message in both.
/// </summary>
internal sealed class AuditOutbox(AuditPublishingOptions options, IWolverineRuntime runtime)
{
    private readonly Lock _lock = new();
    private Dictionary<Guid, (DateTimeOffset Since, bool IsEvent)>? _waiting;

    /// <summary>Whether something has left since the look before.</summary>
    public bool IsMoving { get; private set; }

    /// <summary>Whether nothing waits, as far as this process knows without looking.</summary>
    public bool IsEmpty
    {
        get { lock (_lock) return _waiting is { Count: 0 }; }
    }

    /// <summary>The table of the outbox. Wolverine keeps it in the schema that the host gave to its message store.</summary>
    public static string TableOf(IWolverineRuntime runtime) => runtime.Storage is IMessageDatabase store
        ? $"\"{store.SchemaName.Replace("\"", "\"\"", StringComparison.Ordinal)}\".{DatabaseConstants.OutgoingTable}"
        : throw new InvalidOperationException("MP Audit cannot see what waits in Wolverine's outbox: the message store must be one PostgreSQL database, the one with the audit records.");

    /// <summary>Sends what a committed transaction has stored.</summary>
    public async Task FlushAsync(DbContextOutbox outbox)
    {
        var now = DateTimeOffset.UtcNow;
        lock (_lock)
        {
            foreach (var message in outbox.Outstanding) (_waiting ??= [])[message.Id] = (now, message.Message is AuditEvent);
        }

        await outbox.FlushOutgoingMessagesAsync().ConfigureAwait(false);
    }

    /// <summary>Looks which messages have left, and says whether there is room for another batch.</summary>
    public async Task<bool> HasRoomAsync(NpgsqlConnection connection, CancellationToken cancellationToken)
    {
        Guid[]? known;
        lock (_lock) known = _waiting is null ? null : [.. _waiting.Keys];
        // By identity, so that a long queue of the service's own messages does not make this slow. Only the first look
        // after a start goes through the table, for what the process before this one left.
        await using var command = known is not null
            ? new NpgsqlCommand($"SELECT id FROM {TableOf(runtime)} WHERE id = ANY ($1)", connection) { Parameters = { new() { Value = known } } }
            : new NpgsqlCommand($"SELECT id FROM {TableOf(runtime)} WHERE destination = ANY ($1) LIMIT $2", connection) { Parameters = { new() { Value = Destinations() }, new() { Value = options.MaxInOutbox } } };
        HashSet<Guid> still = [];
        await using (var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false))
        {
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false)) still.Add(reader.GetGuid(0));
        }

        var now = DateTimeOffset.UtcNow;
        lock (_lock)
        {
            _waiting ??= [];
            IsMoving = false;
            if (known is null) foreach (var id in still) _waiting.TryAdd(id, (now, true));
            else foreach (var id in known) if (!still.Contains(id)) IsMoving |= _waiting.Remove(id);
            return _waiting.Count < options.MaxInOutbox;
        }
    }

    /// <summary>How many events wait here, and since when the oldest message does. After a restart: since then.</summary>
    public (int Events, DateTimeOffset? Since) Waiting()
    {
        lock (_lock)
        {
            return _waiting is not { Count: > 0 } ? (0, null) : (_waiting.Values.Count(message => message.IsEvent), _waiting.Values.Min(message => message.Since));
        }
    }

    private string[] Destinations() => [.. new[] { typeof(AuditEvent), typeof(AuditDigest) }
        .SelectMany(message => runtime.RoutingFor(message).Routes).OfType<MessageRoute>().Select(route => route.Sender.Destination.ToString()).Distinct()];
}

/// <summary>What waits in this service, how serious that is, and whether MP Core may still record.</summary>
internal sealed class AuditBacklog(AuditPublishingOptions options, ILogger<AuditBacklog> logger) : IAuditCapacity
{
    internal enum Level { Calm, Warning, Full, Exhausted }

    /// <summary>The room for gap records, as a part of the limit.</summary>
    private const double Reserve = 0.1;
    private volatile Measured _last = new(0, 0, TimeSpan.Zero, Level.Calm);

    public Measured Last => _last;

    public AuditCapacity Current => _last.Level switch
    {
        Level.Exhausted => AuditCapacity.Exhausted,
        Level.Full => AuditCapacity.GapRecordsOnly,
        _ => AuditCapacity.Available,
    };

    /// <summary>Takes in a measurement, and says it when the level has changed.</summary>
    public void Take(long records, long bytes, TimeSpan age)
    {
        var before = _last.Level;
        var level = Reached(Level.Exhausted, options.MaxBacklogBytes * (1 + Reserve)) ? Level.Exhausted
            : Reached(Level.Full, options.MaxBacklogBytes) ? Level.Full
            : Reached(Level.Warning, options.MaxBacklogBytes / 2d) || age >= options.WarnAfter ? Level.Warning
            : Level.Calm;
        _last = new(records, bytes, age, level);
        if (level == before) return;
        var megabytes = bytes / 1_000_000d;
        switch (level)
        {
            case Level.Exhausted:
                logger.LogCritical("{Records} audit records wait in this service, about {Size:F0} MB, and there is no room for gap records any more either. Changes of fail-open entities now leave no trace in the audit log.", records, megabytes);
                break;
            case Level.Full when before < level:
                logger.LogError("{Records} audit records wait in this service, about {Size:F0} MB, and the limit is reached. Every change that needs an audit record is refused until fewer wait. The oldest has waited for {Age}.", records, megabytes, age);
                break;
            case Level.Warning when before < level:
                logger.LogWarning("{Records} audit records wait in this service, about {Size:F0} MB, and the oldest has waited for {Age}. The broker may be away, or the relay fails.", records, megabytes, age);
                break;
            case Level.Full or Level.Warning when before > level:
                logger.LogInformation("Fewer audit records wait in this service: {Records}, about {Size:F0} MB. {State}", records, megabytes, level == Level.Full ? "There is room for gap records again." : "Changes are accepted again.");
                break;
            default:
                logger.LogInformation("The audit records of this service leave it again. {Records} wait.", records);
                break;
        }

        // Left only when clearly below it, so that a backlog near a limit does not open and close it all the time.
        bool Reached(Level wanted, double? limit) => limit is { } most && bytes >= most * (before >= wanted ? 0.9 : 1);
    }

    internal sealed record Measured(long Records, long Bytes, TimeSpan Age, Level Level);
}

/// <summary>Measures the backlog every few seconds, apart from the relay, so that it also sees a relay that fails or hangs.</summary>
internal sealed class AuditBacklogMeter<TContext>(AuditPublishingOptions options, AuditBacklog backlog, AuditOutbox outbox, IServiceScopeFactory scopes, ILogger<AuditBacklog> logger) : BackgroundService
    where TContext : DbContext
{
    // The columns that can be long, as PostgreSQL has stored them, and about 500 bytes for the rest of a row and its
    // indexes. The condition is that of the index of unsent records. A record that is sent again is as old as it is,
    // and has not waited that long.
    private const string Unsent = """
        SELECT count(*), coalesce(sum(500 + pg_column_size("Changes") + pg_column_size("Metadata") + pg_column_size("AccessAttributes")), 0)::bigint,
            min("OccurredAtUtc") FILTER (WHERE r."EventId" IS NULL)
        FROM audit.entries e LEFT JOIN mpaudit.repeated_records r ON r."EventId" = e."EventId"
        WHERE "SentAtUtc" IS NULL AND "Scope" IS NOT NULL
        """;
    private readonly Meter _meter = new("MPAudit.Publishing");

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _meter.CreateObservableGauge("mpaudit.relay.backlog.records", () => backlog.Last.Records, description: "Audit records that have not left this service.");
        _meter.CreateObservableGauge("mpaudit.relay.backlog.bytes", () => backlog.Last.Bytes, "By", "About how much the records take that are not in the outbox yet.");
        _meter.CreateObservableGauge("mpaudit.relay.backlog.age", () => backlog.Last.Age.TotalSeconds, "s", "How long the oldest of them has waited.");
        if (options.MaxBacklogBytes is { } most) _meter.CreateObservableGauge("mpaudit.relay.backlog.limit", () => most, "By", "At how many bytes changes that need an audit record are refused.");
        while (!stoppingToken.IsCancellationRequested)
        {
            var time = Stopwatch.StartNew();
            try
            {
                await MeasureAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (!stoppingToken.IsCancellationRequested)
            {
                logger.LogWarning(exception, "How many audit records wait in this service could not be measured. It is tried again.");
            }
            catch (Exception)
            {
                return;
            }

            // A large backlog takes a while to read. The database is to be busy with it for a small part of the time only.
            await Task.Delay(TimeSpan.FromTicks(Math.Max(options.MeasureInterval.Ticks, time.Elapsed.Ticks * 20)), stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    public override void Dispose()
    {
        _meter.Dispose();
        base.Dispose();
    }

    private async Task MeasureAsync(CancellationToken cancellationToken)
    {
        await using var scope = scopes.CreateAsyncScope();
        await using var connection = RelayContext.ConnectionOf(scope.ServiceProvider.GetRequiredService<TContext>());
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = new NpgsqlCommand(Unsent, connection) { CommandTimeout = 300 };
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        await reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        DateTimeOffset? oldest = await reader.IsDBNullAsync(2, cancellationToken).ConfigureAwait(false) ? null : reader.GetFieldValue<DateTimeOffset>(2);
        var (events, since) = outbox.Waiting();
        if (since < oldest || oldest is null) oldest = since;
        var age = oldest is { } start ? DateTimeOffset.UtcNow - start : TimeSpan.Zero;
        backlog.Take(reader.GetInt64(0) + events, reader.GetInt64(1), age > TimeSpan.Zero ? age : TimeSpan.Zero);
    }
}
