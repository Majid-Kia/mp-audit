using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using MPAudit.Contracts;
using Npgsql;
using Wolverine;
using Wolverine.Configuration;
using Wolverine.Runtime;
using Wolverine.Runtime.Routing;

namespace MPAudit.Collector;

/// <summary>Registration of the collector.</summary>
public static class AuditCollectorExtensions
{
    /// <summary>
    /// Runs the collector in this backend. Then listen to the destinations of the producers with the package of the
    /// broker, such as <c>ListenToMPAuditOnKafka</c>. The host does not start when a producer has no listener, when
    /// the answers to the services have no route, or when the audit database has an older schema than this package needs.
    /// </summary>
    /// <returns>The options, for the package of the broker.</returns>
    public static AuditCollectorOptions AddMPAuditCollector(this WolverineOptions wolverine, Action<AuditCollectorOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(wolverine);
        ArgumentNullException.ThrowIfNull(configure);
        if (wolverine.Services.Any(service => service.ServiceType == typeof(AuditCollector)))
        {
            throw new InvalidOperationException("AddMPAuditCollector was called twice. A host collects for one product.");
        }

        var options = new AuditCollectorOptions();
        configure(options);
        options.Validate();
        wolverine.Discovery.IncludeType(typeof(ReceivedAuditMessageHandler));
        wolverine.Services.AddSingleton(_ => new AuditStore(options.ConnectionString));
        wolverine.Services.AddSingleton(provider => new AuditCollector(options, new AuditGate(options, provider.GetService<TimeProvider>() ?? TimeProvider.System),
            provider.GetRequiredService<AuditStore>(), provider.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping, provider.GetRequiredService<ILogger<AuditCollector>>()));
        wolverine.Services.AddSingleton<IHostedService, CollectorStartup>();
        wolverine.Services.AddSingleton<IHostedService>(provider => new AuditCompletenessCheck(options, provider.GetRequiredService<AuditStore>(), provider.GetRequiredService<IWolverineRuntime>(), provider.GetRequiredService<ILogger<AuditCompletenessCheck>>()));
        wolverine.Services.AddSingleton<IHostedService>(provider => new AuditAlertSender(provider.GetRequiredService<AuditStore>(), provider.GetRequiredService<IServiceScopeFactory>(), options, provider.GetRequiredService<ILogger<AuditAlertSender>>()));
        if (options.Removal.Enabled) wolverine.Services.AddSingleton<IHostedService>(provider => new AuditRemoval(options, provider.GetRequiredService<ILogger<AuditRemoval>>()));
        return options;
    }
}

/// <summary>Refuses a host that would not collect, or would lose what it collects. Runs once Wolverine knows its listeners.</summary>
internal sealed class CollectorStartup(AuditCollector collector, AuditStore store, IWolverineRuntime runtime, ILogger<CollectorStartup> logger, AuditHolds? holds = null) : IHostedLifecycleService
{
    public async Task StartedAsync(CancellationToken cancellationToken)
    {
        var listeners = runtime.Options.Transports.AllEndpoints().Where(endpoint => endpoint.IsListener).ToList();
        foreach (var destination in collector.Options.Producers.Select(collector.Options.DestinationOf).Concat(collector.Options.IdentityEvents.Topics))
        {
            var listener = listeners.Find(endpoint => endpoint.Uri.AbsolutePath.EndsWith("/" + destination, StringComparison.Ordinal))
                ?? throw new InvalidOperationException($"The audit collector does not listen to '{destination}', the destination of a registered producer or a topic of the identity provider.");
            if (listener.Mode != EndpointMode.Inline)
            {
                throw new InvalidOperationException($"The listener of '{destination}' is {listener.Mode}. It must be Inline: otherwise the broker counts an event as received before it is stored.");
            }
        }

        var receipts = AuditContract.ReceiptsDestination(collector.Options.Product);
        if (!runtime.RoutingFor(typeof(AuditReceipt)).Routes.OfType<MessageRoute>().Any(route => route.Sender.Destination.AbsolutePath.EndsWith("/" + receipts, StringComparison.Ordinal)))
        {
            throw new InvalidOperationException($"The audit collector cannot answer the services: add a route for {nameof(AuditReceipt)} to '{receipts}'.");
        }

        // The events about the holds are stored without the check that every other event passes.
        if (holds is not null && holds.Options.Product == collector.Options.Product && !collector.Options.RetentionClasses.Contains(holds.Options.RetentionClass))
        {
            throw new InvalidOperationException($"The legal holds use the retention class '{holds.Options.RetentionClass}', which the audit collector does not have: add it to RetentionClasses, or give the holds another.");
        }

        int version;
        bool mayChangeEvents, sealing;
        try
        {
            (version, mayChangeEvents, sealing) = await store.InspectAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (NpgsqlException exception)
        {
            // The host may be a business backend. It starts without the audit database, and events wait in the broker.
            logger.LogError(exception, "The audit database does not answer. Events wait in the broker until it does.");
            return;
        }

        if (version < AuditDatabase.CurrentVersion)
        {
            throw new InvalidOperationException($"The audit database has schema version {version} and this package needs {AuditDatabase.CurrentVersion}. Run AuditDatabase.MigrateAsync before the deployment, with the database user of the collector as collectorRole.");
        }

        if (collector.Options.RequireSealing && !sealing)
        {
            throw new InvalidOperationException("The audit profile says level 2 or 3, and the events of the audit log are not sealed: run AuditDatabase.MigrateAsync with the database user of the sealer as sealerRole, and add MPAudit.Integrity to a backend.");
        }

        if (mayChangeEvents)
        {
            logger.LogWarning("The database user of the audit collector may change, delete or remove stored events. Give it a user of its own: see the collectorRole of AuditDatabase.MigrateAsync.");
        }
    }

    public Task StartingAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public Task StoppingAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public Task StoppedAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
