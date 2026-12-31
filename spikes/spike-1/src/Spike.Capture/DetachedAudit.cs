using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Wolverine.EntityFrameworkCore;
using Wolverine.Runtime;

namespace Spike.Capture;

/// <summary>
/// Records that must not share the business transaction: rejected attempts, denials, marked reads and the
/// start of a critical action. One connection and one transaction of its own.
/// </summary>
public sealed class DetachedAudit(CaptureOptions options, CaptureMetrics metrics, IWolverineRuntime runtime, ILogger<DetachedAudit> logger)
{
    /// <summary>The record is committed when this returns; a failure reaches the caller.</summary>
    public async Task RequireAsync(LocalAuditRow row, CancellationToken cancellationToken = default)
    {
        await using var context = LocalAuditContext.Open(options.ConnectionString);
        context.Rows.Add(row);
        if (options.Mode == DeliveryMode.Relay)
        {
            await context.SaveChangesAsync(cancellationToken);
            return;
        }

        var outbox = new DbContextOutbox(runtime, []);
        outbox.Enroll(context);
        await outbox.PublishAsync(row.ToEvent(options.Producer));
        await outbox.SaveChangesAndFlushMessagesAsync(cancellationToken);
    }

    /// <summary>Best effort: a failure is counted and logged, and the caller's answer does not change.</summary>
    public async Task TryAsync(LocalAuditRow row)
    {
        try { await RequireAsync(row); }
        catch (Exception exception)
        {
            Interlocked.Increment(ref metrics.LostAttempts);
            logger.LogError(exception, "An audit attempt record was lost: {EntityType} {EntityId} {Action}", row.EntityType, row.EntityId, row.Action);
        }
    }
}

/// <summary>
/// Moves committed rows into Wolverine's outbox: the row is marked and the envelope stored in one transaction.
/// Any number of replicas may run it; SKIP LOCKED gives each row to one of them.
/// </summary>
public sealed class AuditRelay(CaptureOptions options, IWolverineRuntime runtime, ILogger<AuditRelay> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var moved = 0;
            try { moved = await MoveAsync(stoppingToken); }
            catch (Exception exception) when (!stoppingToken.IsCancellationRequested) { logger.LogWarning(exception, "The audit relay failed; it tries again."); }
            if (moved == 0) await Task.Delay(100, stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    private async Task<int> MoveAsync(CancellationToken cancellationToken)
    {
        await using var context = LocalAuditContext.Open(options.ConnectionString);
        await using var transaction = await context.Database.BeginTransactionAsync(cancellationToken);
        var rows = await context.Rows
            .FromSqlRaw("SELECT * FROM audit.local_events WHERE relayed_at IS NULL ORDER BY seq LIMIT 200 FOR UPDATE SKIP LOCKED")
            .ToListAsync(cancellationToken);
        if (rows.Count == 0) return 0;

        var outbox = new DbContextOutbox(runtime, []);
        outbox.Enroll(context);
        foreach (var row in rows)
        {
            row.RelayedAt = DateTimeOffset.UtcNow;
            await outbox.PublishAsync(row.ToEvent(options.Producer));
        }

        await outbox.SaveChangesAndFlushMessagesAsync(cancellationToken);
        return rows.Count;
    }
}
