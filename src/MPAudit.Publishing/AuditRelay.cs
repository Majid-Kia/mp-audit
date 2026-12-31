using System.Data.Common;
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

/// <summary>
/// Moves the committed audit records of this service into Wolverine's durable outbox. The sent mark and the outgoing
/// message commit in one transaction, so a crash leaves both or neither. Any number of replicas may run it.
/// </summary>
/// <remarks>
/// It starts after every other hosted service, because only then does Wolverine know its routes, and stops before
/// them, so that Wolverine is still there for the last batch.
/// </remarks>
internal sealed class AuditRelay(AuditPublishingOptions options, IServiceScopeFactory scopes, IWolverineRuntime runtime, ILogger<AuditRelay> logger)
    : IHostedLifecycleService, IDisposable
{
    private static readonly Meter Meter = new("MPAudit.Publishing");
    private static readonly Counter<long> Relayed = Meter.CreateCounter<long>("mpaudit.relay.records", description: "Audit records handed to the outbox.");
    private static readonly Counter<long> Failures = Meter.CreateCounter<long>("mpaudit.relay.failures", description: "Attempts of the relay that failed. The records stay and are tried again.");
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
        }

        var routes = runtime.RoutingFor(typeof(AuditEvent)).Routes;
        if (routes.Length == 0)
        {
            throw new InvalidOperationException($"MP Audit has nowhere to send its events: add a route for {nameof(AuditEvent)} to '{options.Destination}' and make it durable with UseDurableOutbox().");
        }

        foreach (var route in routes)
        {
            if (route is not MessageRoute { Sender.Endpoint.Mode: EndpointMode.Durable })
            {
                throw new InvalidOperationException($"The route of {nameof(AuditEvent)} is not durable, so audit events could be lost: {route}. Add UseDurableOutbox() to it.");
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
                var moved = await MoveAsync(_stopping.Token).ConfigureAwait(false);
                if (moved == options.BatchSize) continue;
            }
            catch (Exception exception) when (!_stopping.IsCancellationRequested)
            {
                Failures.Add(1);
                logger.LogError(exception, "The audit relay failed. No record was marked sent; it tries again in {Delay}.", options.RetryDelay);
                wait = options.RetryDelay;
            }
            catch (Exception)
            {
                return;
            }

            await Task.Delay(wait, _stopping.Token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    internal async Task<int> MoveAsync(CancellationToken cancellationToken)
    {
        await using var scope = scopes.CreateAsyncScope();
        var unsent = scope.ServiceProvider.GetRequiredService<IAuditUnsentRecords>();
        DbContextOutbox? outbox = null;
        var moved = await unsent.HandOverAsync(options.BatchSize, async (entries, transaction, token) =>
        {
            await using var context = new OutboxContext(transaction.Connection!);
            await context.Database.UseTransactionAsync(transaction, token).ConfigureAwait(false);
            outbox = new DbContextOutbox(runtime, []);
            outbox.Enroll(context);
            foreach (var entry in entries)
            {
                // The events of one record keep one key, so a broker with partitions keeps them in one of them.
                await outbox.PublishAsync(AuditEventMapper.Map(entry, options.Product, options.Producer),
                    new DeliveryOptions { PartitionKey = $"{entry.EntityType}|{entry.EntityId}" }).ConfigureAwait(false);
            }
        }, cancellationToken).ConfigureAwait(false);

        if (outbox is not null)
        {
            Relayed.Add(moved);
            // Committed. Sending may begin; what is not sent now is sent from the outbox later.
            await outbox.FlushOutgoingMessagesAsync().ConfigureAwait(false);
        }

        return moved;
    }

    /// <summary>Maps nothing. It carries the transaction of the records to Wolverine's outbox.</summary>
    private sealed class OutboxContext(DbConnection connection) : DbContext
    {
        protected override void OnConfiguring(DbContextOptionsBuilder optionsBuilder) => optionsBuilder.UseNpgsql(connection);
    }
}
