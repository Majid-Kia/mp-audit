using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using MPAudit.Contracts;
using MPCore.Audit;
using Wolverine;

namespace MPAudit.Publishing;

/// <summary>What the relay of one service needs to know.</summary>
public sealed class AuditPublishingOptions
{
    /// <summary>The product key, the same in every service of the product. Required.</summary>
    public string Product { get; set; } = "";

    /// <summary>The name of this service in the audit log. Never change it: it is part of every event identity. Required.</summary>
    public string Producer { get; set; } = "";

    /// <summary>The largest number of records moved in one transaction. At most 5,000, because one message names them all.</summary>
    public int BatchSize { get; set; } = 200;

    /// <summary>How long the relay waits before it looks again, when it found nothing to send.</summary>
    public TimeSpan PollInterval { get; set; } = TimeSpan.FromSeconds(1);

    /// <summary>
    /// How often this service tells the audit log that it is there, when it has nothing to send. Keep it well below the
    /// <c>MissingAfter</c> of the collector.
    /// </summary>
    public TimeSpan DigestInterval { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// After how long a digest is sent again when the audit log has not confirmed it. Then after twice that time, and so
    /// on, up to a day. Without its events: the audit log asks for those that are missing.
    /// </summary>
    public TimeSpan ConfirmAfter { get; set; } = TimeSpan.FromHours(1);

    /// <summary>
    /// How long this service keeps its own copy of a record after the audit log has confirmed it. Then the copy is
    /// deleted, and the local history of MP Core does not show it any more. Keep it longer than the audit database
    /// may lose in a restore of its backup: within this time the services fill such a hole by themselves. Null keeps
    /// every copy.
    /// </summary>
    public TimeSpan? KeepConfirmed { get; set; } = TimeSpan.FromDays(30);

    /// <summary>
    /// How much the records may take that wait in this service, for example while the broker is away. About five million
    /// records of 1 KB fit into the default of 5 GB. When it is reached, every change that needs an audit record is refused with
    /// <c>AuditCapacityExceededException</c>, before the disk is full and PostgreSQL refuses everything. A tenth more is
    /// kept for the gap records of fail-open entities. It is measured every ten seconds or less often, so leave room on
    /// the disk beyond it. Null sets no limit.
    /// </summary>
    public long? MaxBacklogBytes { get; set; } = 5_000_000_000;

    /// <summary>
    /// How long a record may wait in this service before a warning is logged. One is also logged when half of
    /// <see cref="MaxBacklogBytes"/> is reached.
    /// </summary>
    public TimeSpan WarnAfter { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>
    /// The same action as in <c>AddMPCoreAudit</c>. With it this service also tells the audit log its default tenant, its
    /// default retention class and which entities must never be fail-open, and the audit log compares them with the
    /// audit profile. Without it the audit log says that it does not know them.
    /// </summary>
    public Action<AuditCaptureOptions>? Capture { get; set; }

    /// <summary>What the digests say about this service.</summary>
    internal Dictionary<string, string> Settings(AuditPolicy policy)
    {
        Dictionary<string, string> settings = new()
        {
            [AuditSettings.KeepConfirmed] = AuditSettings.Text(KeepConfirmed), [AuditSettings.MaxBacklogBytes] = AuditSettings.Text(MaxBacklogBytes),
            // From the audit list itself. MP Core has checked it against the approved ones.
            [AuditSettings.FailOpenAllowed] = AuditSettings.Text(policy.Entities.Values.Where(entity => !entity.Required).Select(entity => entity.EntityType.Name)),
        };
        if (Capture is null) return settings;
        var capture = new AuditCaptureOptions();
        Capture(capture);
        settings[AuditSettings.DefaultTenant] = capture.DefaultTenantId ?? "";
        settings[AuditSettings.DefaultRetentionClass] = capture.DefaultRetentionClass ?? "";
        settings[AuditSettings.AlwaysClosed] = AuditSettings.Text(capture.AlwaysClosed);
        return settings;
    }

    internal TimeSpan MeasureInterval { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Messages of one process. A thousand keep Kafka busy and are nothing in memory. After a restart Wolverine takes up
    /// what the process before left there only a hundred at a time, every few seconds.
    /// </summary>
    internal int MaxInOutbox { get => field > 0 ? field : Math.Max(1000, 5 * BatchSize); set; }

    internal TimeSpan MaintenanceInterval => ConfirmAfter < TimeSpan.FromMinutes(10) ? ConfirmAfter / 10 : TimeSpan.FromMinutes(1);

    /// <summary>How long the relay waits before it tries again after a failure.</summary>
    public TimeSpan RetryDelay { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>Where the events and digests of this service go. Give both routes this name.</summary>
    public string Destination => AuditContract.EventsDestination(Product, Producer);

    /// <summary>Where the audit log answers. Listen to it.</summary>
    public string ReceiptsDestination => AuditContract.ReceiptsDestination(Product);

    internal void Validate()
    {
        _ = Destination;
        ArgumentOutOfRangeException.ThrowIfLessThan(BatchSize, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(BatchSize, 5000);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(DigestInterval, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(ConfirmAfter, TimeSpan.Zero);
        if (KeepConfirmed is { } keep) ArgumentOutOfRangeException.ThrowIfLessThan(keep, TimeSpan.Zero);
        if (MaxBacklogBytes is { } most) ArgumentOutOfRangeException.ThrowIfLessThan(most, 1_000_000, nameof(MaxBacklogBytes));
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(WarnAfter, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(PollInterval, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(RetryDelay, TimeSpan.Zero);
    }
}

/// <summary>Registration of the relay.</summary>
public static class AuditPublishingExtensions
{
    /// <summary>
    /// Runs the relay in this service, for the audit records of <typeparamref name="TContext"/>. The host also needs MP
    /// Core business audit with <c>AuditCaptureOptions</c>, <c>ApplyMPAuditPublishing</c> in the model of that context,
    /// and durable Wolverine routes for <see cref="AuditEvent"/> and <see cref="AuditDigest"/> to
    /// <see cref="AuditPublishingOptions.Destination"/>, whose message store is the database that holds the audit
    /// records, and a listener on <see cref="AuditPublishingOptions.ReceiptsDestination"/>. Without them it does not
    /// start. Registers <see cref="IAuditResend"/>.
    /// </summary>
    public static IServiceCollection AddMPAuditPublishing<TContext>(this IServiceCollection services, Action<AuditPublishingOptions> configure)
        where TContext : DbContext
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
        services.AddSingleton<AuditOutbox>();
        services.AddSingleton<AuditBacklog>();
        services.AddSingleton<IAuditCapacity>(provider => provider.GetRequiredService<AuditBacklog>());
        services.AddSingleton<AuditDigests<TContext>>();
        services.AddSingleton<IAuditResend>(provider => provider.GetRequiredService<AuditDigests<TContext>>());
        services.AddSingleton(provider => new AuditReceiver(provider.GetRequiredService<AuditDigests<TContext>>().HearAsync));
        services.AddSingleton<IWolverineExtension, AuditReceiptExtension>();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IHostedService, AuditRelay<TContext>>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IHostedService, AuditBacklogMeter<TContext>>());
        return services;
    }
}
