using System.Diagnostics.Metrics;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using MPAudit.Contracts;
using MPCore.Audit;
using Wolverine;
using Wolverine.Configuration;
using Wolverine.EntityFrameworkCore;
using Wolverine.Runtime;
using Wolverine.Runtime.Routing;

namespace MPAudit.Publishing;

internal static class RelayMetrics
{
    private static readonly Meter Meter = new("MPAudit.Publishing");
    public static readonly Counter<long> Relayed = Meter.CreateCounter<long>("mpaudit.relay.records", description: "Audit records handed to the outbox.");
    public static readonly Counter<long> Shortened = Meter.CreateCounter<long>("mpaudit.relay.shortened", description: "Audit events whose long texts were cut, because they were too large for one message.");
    public static readonly Counter<long> Failures = Meter.CreateCounter<long>("mpaudit.relay.failures", description: "Attempts of the relay that failed. The records stay and are tried again.");
    public static readonly Counter<long> Removed = Meter.CreateCounter<long>("mpaudit.relay.removed", description: "Audit records deleted in this service, because the audit log has them.");
}

/// <summary>
/// Moves the committed audit records of this service into Wolverine's durable outbox. The sent mark and the outgoing
/// message commit in one transaction, so a crash leaves both or neither. Any number of replicas may run it.
/// </summary>
/// <remarks>
/// It starts after every other hosted service, because only then does Wolverine know its routes, and stops before
/// them, so that Wolverine is still there for the last batch.
/// </remarks>
internal sealed class AuditRelay<TContext>(AuditPublishingOptions options, AuditDigests<TContext> digests, AuditOutbox sending, IServiceScopeFactory scopes, IWolverineRuntime runtime, ILogger<AuditRelay<TContext>> logger)
    : IHostedLifecycleService, IDisposable
    where TContext : DbContext
{
    private readonly CancellationTokenSource _stopping = new();
    private Task _loop = Task.CompletedTask;

    public Task StartedAsync(CancellationToken cancellationToken)
    {
        CheckHost();
        _loop = Task.Run(RunAsync, CancellationToken.None);
        return Task.CompletedTask;
    }

    public async Task StoppingAsync(CancellationToken cancellationToken)
    {
        await _stopping.CancelAsync().ConfigureAwait(false);
        await _loop.WaitAsync(cancellationToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
    }

    public Task StartingAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public Task StoppedAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public void Dispose() => _stopping.Dispose();

    /// <summary>
    /// Refuses a host that would lose events in silence: Wolverine drops a message that has no route, and one on a
    /// route that is not durable is gone when the broker is down and the process dies.
    /// </summary>
    private void CheckHost()
    {
        using (var scope = scopes.CreateScope())
        {
            if (scope.ServiceProvider.GetService<IAuditUnsentRecords>() is null)
            {
                throw new InvalidOperationException("MP Audit has no records to send: call AddMPCoreAudit with AuditCaptureOptions.");
            }

            if (scope.ServiceProvider.GetRequiredService<TContext>().Model.FindEntityType(typeof(AuditSentDigest)) is null)
            {
                throw new InvalidOperationException($"{typeof(TContext).Name} has no table for what MP Audit has sent: call ApplyMPAuditPublishing in its OnModelCreating and add a migration.");
            }
        }

        _ = AuditOutbox.TableOf(runtime);
        CheckRoute(typeof(AuditEvent));
        CheckRoute(typeof(AuditDigest));
        // By containing: a broker without topics needs one queue for each service.
        var receipts = AuditContract.ReceiptsDestination(options.Product);
        if (!runtime.Options.Transports.AllEndpoints().Any(endpoint => endpoint.IsListener && endpoint.Uri.AbsolutePath.Contains(receipts, StringComparison.Ordinal)))
        {
            throw new InvalidOperationException($"MP Audit does not hear what the audit log answers, so it could never send lost records again or delete confirmed ones: listen to '{receipts}'.");
        }
    }

    private void CheckRoute(Type message)
    {
        var routes = runtime.RoutingFor(message).Routes;
        if (routes.Length == 0)
        {
            throw new InvalidOperationException($"MP Audit has nowhere to send its messages: add a route for {message.Name} to '{options.Destination}' and make it durable with UseDurableOutbox().");
        }

        foreach (var route in routes)
        {
            if (route is not MessageRoute { Sender.Endpoint.Mode: EndpointMode.Durable })
            {
                throw new InvalidOperationException($"The route of {message.Name} is not durable, so audit events could be lost: {route}. Add UseDurableOutbox() to it.");
            }
        }
    }

    private async Task RunAsync()
    {
        while (!_stopping.IsCancellationRequested)
        {
            var wait = options.PollInterval;
            try
            {
                var room = await HasRoomAsync(_stopping.Token).ConfigureAwait(false);
                var moved = room ? await MoveAsync(_stopping.Token).ConfigureAwait(false) : 0;
                await digests.MaintainAsync(send: room, _stopping.Token).ConfigureAwait(false);
                if (moved == options.BatchSize) continue;
                if (!room && sending.IsMoving) wait = Shorter(wait, TimeSpan.FromMilliseconds(20));
                if (moved == 0 && room) await digests.ReportNothingAsync(_stopping.Token).ConfigureAwait(false);
            }
            catch (Exception exception) when (!_stopping.IsCancellationRequested)
            {
                RelayMetrics.Failures.Add(1);
                logger.LogError(exception, "The audit relay failed. What it could not hand over stays; it tries again in {Delay}.", options.RetryDelay);
                wait = options.RetryDelay;
            }
            catch (Exception)
            {
                return;
            }

            await Task.Delay(wait, _stopping.Token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    private static TimeSpan Shorter(TimeSpan one, TimeSpan other) => one < other ? one : other;

    private async Task<bool> HasRoomAsync(CancellationToken cancellationToken)
    {
        if (sending.IsEmpty) return true;
        await using var scope = scopes.CreateAsyncScope();
        await using var connection = RelayContext.ConnectionOf(scope.ServiceProvider.GetRequiredService<TContext>());
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
        return await sending.HasRoomAsync(connection, cancellationToken).ConfigureAwait(false);
    }

    internal async Task<int> MoveAsync(CancellationToken cancellationToken)
    {
        await using var scope = scopes.CreateAsyncScope();
        var unsent = scope.ServiceProvider.GetRequiredService<IAuditUnsentRecords>();
        DbContextOutbox? outbox = null;
        var moved = await unsent.HandOverAsync(options.BatchSize, async (entries, transaction, token) =>
        {
            await using var context = new RelayContext(transaction.Connection!);
            await context.Database.UseTransactionAsync(transaction, token).ConfigureAwait(false);
            outbox = digests.Outbox(context);
            Dictionary<string, string> events = [];
            foreach (var entry in entries)
            {
                // The events of one record keep one key, so a broker with partitions keeps them in one of them.
                var auditEvent = AuditEventMapper.Map(entry, options.Product, options.Producer);
                await outbox.PublishAsync(auditEvent, new DeliveryOptions { PartitionKey = $"{entry.EntityType}|{entry.EntityId}" }).ConfigureAwait(false);
                events.Add(auditEvent.Id, auditEvent.Hash!);
                if (!auditEvent.Data.Shortened) continue;
                RelayMetrics.Shortened.Add(1);
                logger.LogWarning("Audit event {Id} about {EntityType} is too large for one message, so its long texts were cut. The whole record is only in this service.", auditEvent.Id, entry.EntityType);
            }

            // A repeated record is named by the digest it was first sent with. In a new one it would keep that one open
            // too, as long as the audit log refuses it.
            Guid[] ids = [.. events.Keys.Select(Guid.Parse)];
            var repeated = await context.Set<AuditRepeatedRecord>().Where(record => ids.Contains(record.EventId)).ToListAsync(token).ConfigureAwait(false);
            context.RemoveRange(repeated);
            foreach (var record in repeated) events.Remove(record.EventId.ToString());
            await context.SaveChangesAsync(token).ConfigureAwait(false);
            if (events.Count > 0) await digests.ReportAsync(context, outbox, events, token).ConfigureAwait(false);
        }, cancellationToken).ConfigureAwait(false);

        if (outbox is not null)
        {
            RelayMetrics.Relayed.Add(moved);
            // Committed. Sending may begin; what is not sent now is sent from the outbox later.
            await sending.FlushAsync(outbox).ConfigureAwait(false);
        }

        return moved;
    }
}
