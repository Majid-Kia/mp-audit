using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using MPAudit.Contracts;

namespace MPAudit.Publishing;

/// <summary>What the relay of one service needs to know.</summary>
public sealed class AuditPublishingOptions
{
    /// <summary>The product key, the same in every service of the product. Required.</summary>
    public string Product { get; set; } = "";

    /// <summary>The name of this service in the audit log. Never change it: it is part of every event identity. Required.</summary>
    public string Producer { get; set; } = "";

    /// <summary>The largest number of records moved in one transaction.</summary>
    public int BatchSize { get; set; } = 200;

    /// <summary>How long the relay waits before it looks again, when it found nothing to send.</summary>
    public TimeSpan PollInterval { get; set; } = TimeSpan.FromSeconds(1);

    /// <summary>How long the relay waits before it tries again after a failure.</summary>
    public TimeSpan RetryDelay { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>Where the events of this service go. Give the route this name.</summary>
    public string Destination => AuditContract.EventsDestination(Product, Producer);

    internal void Validate()
    {
        _ = Destination;
        ArgumentOutOfRangeException.ThrowIfLessThan(BatchSize, 1);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(PollInterval, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(RetryDelay, TimeSpan.Zero);
    }
}

/// <summary>Registration of the relay.</summary>
public static class AuditPublishingExtensions
{
    /// <summary>
    /// Runs the relay in this service. The host also needs MP Core business audit with <c>AuditCaptureOptions</c>,
    /// and a durable Wolverine route for <see cref="AuditEvent"/> to <see cref="AuditPublishingOptions.Destination"/>,
    /// whose message store is the database that holds the audit records. Without them it does not start.
    /// </summary>
    public static IServiceCollection AddMPAuditPublishing(this IServiceCollection services, Action<AuditPublishingOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        if (services.Any(service => service.ServiceType == typeof(AuditPublishingOptions)))
        {
            throw new InvalidOperationException("AddMPAuditPublishing was called twice. A service has one name in the audit log.");
        }

        var options = new AuditPublishingOptions();
        configure(options);
        options.Validate();
        services.AddSingleton(options);
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IHostedService, AuditRelay>());
        return services;
    }
}
