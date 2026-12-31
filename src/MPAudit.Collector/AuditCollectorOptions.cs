using System.Xml;
using MPAudit.Contracts;

namespace MPAudit.Collector;

/// <summary>What the collector of one product accepts, and where it stores it.</summary>
public sealed class AuditCollectorOptions
{
    private readonly Dictionary<string, AuditProducer> _producers = new(StringComparer.Ordinal);
    private readonly Dictionary<string, IReadOnlyDictionary<string, string>> _expected = new(StringComparer.Ordinal);

    /// <summary>The product key, the same as in the services of the product. Required.</summary>
    public string Product { get; set; } = "";

    /// <summary>
    /// The audit database of the product, with the database user that <see cref="AuditDatabase.MigrateAsync"/> gave
    /// its rights to. Never a database of the business. Required.
    /// </summary>
    public string ConnectionString { get; set; } = "";

    /// <summary>For a single-tenant product: the only tenant whose events are accepted. Null accepts any tenant.</summary>
    public string? SingleTenantId { get; set; }

    /// <summary>
    /// The retention classes of the product, each a lowercase letter and then lowercase letters, digits and hyphens,
    /// 40 characters at most. An event of another class is quarantined. At least one.
    /// </summary>
    public ISet<string> RetentionClasses { get; } = new HashSet<string>(StringComparer.Ordinal);

    /// <summary>How long the collector waits before it tries again, when the audit database does not answer.</summary>
    public TimeSpan RetryDelay { get; set; } = TimeSpan.FromSeconds(1);

    /// <summary>
    /// After how long something is called missing: an event or a digest that another digest speaks of, or any word from a
    /// producer. Keep it well above the <c>DigestInterval</c> of the services and the usual delay of the broker.
    /// </summary>
    public TimeSpan MissingAfter { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>How often the collector looks for what is missing.</summary>
    public TimeSpan CheckInterval { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>How many changes one service may save in an hour without recording them before another alert is raised. The first one always raises one.</summary>
    public int GapAlertPerHour { get; set; } = 10;

    /// <summary>Whether the events must be sealed: from level 2 of the audit profile on. The host then does not start while they are not.</summary>
    public bool RequireSealing { get; set; }

    /// <summary>How often the collector looks for alerts to pass on to every <see cref="IAuditAlertHandler"/>.</summary>
    public TimeSpan AlertInterval { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>What the profile says a producer runs with. Empty for one that code has added.</summary>
    internal IReadOnlyDictionary<string, string> ExpectedOf(string producer) => _expected.GetValueOrDefault(producer) ?? new Dictionary<string, string>();

    /// <summary>Whether and when old events leave the audit log. Off by default.</summary>
    public AuditRemovalOptions Removal { get; } = new();

    /// <summary>The events of the identity provider. None by default.</summary>
    public AuditIdentityEventOptions IdentityEvents { get; } = new();

    /// <summary>The registered producers.</summary>
    public IReadOnlyCollection<AuditProducer> Producers => _producers.Values;

    /// <summary>
    /// Takes the product, its tenant, its retention classes, their removal and its producers from the audit profile. What
    /// code adds comes on top. The connection strings, of <see cref="Removal"/> too, are not in the profile.
    /// </summary>
    public AuditCollectorOptions UseProfile(AuditProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        (Product, SingleTenantId) = (profile.Product, profile.Content.Tenancy.DefaultTenant);
        var retention = profile.Content.Retention;
        RetentionClasses.UnionWith(retention.Classes.Keys);
        foreach (var (name, period) in retention.Classes) Removal.Periods[name] = period;
        (Removal.Enabled, Removal.HoldRule) = (retention.Removal == "on", retention.HoldRule == "partition" ? AuditHoldRule.Partition : AuditHoldRule.CopyWithProof);
        if (profile.Content.LegalHold is { } holds) Removal.ReleaseGrace = XmlConvert.ToTimeSpan(holds.ReleaseGrace);
        if (profile.Content.IdentityEvents is { } identity)
        {
            foreach (var topic in identity.Topics) IdentityEvents.Topics.Add(topic);
            IdentityEvents.RetentionClass = identity.RetentionClass ?? retention.Default;
        }

        (GapAlertPerHour, RequireSealing) = (profile.Content.FailurePolicy.GapAlertPerHour, profile.Content.Level >= 2);
        foreach (var producer in profile.Content.Producers)
        {
            AddProducer(producer.Name, producer.EntityTypes, producer.Scopes.Contains("platform"));
            _expected[producer.Name] = profile.ExpectedOf(producer);
        }

        return this;
    }

    /// <summary>Registers a service that may report events.</summary>
    /// <param name="name">Its name, the same as in its <c>AddMPAuditPublishing</c>.</param>
    /// <param name="entityTypes">The entity types it may report. An event about another type is quarantined.</param>
    /// <param name="mayUsePlatformScope">Whether it may report events that belong to no tenant.</param>
    public AuditCollectorOptions AddProducer(string name, IEnumerable<string> entityTypes, bool mayUsePlatformScope = false)
    {
        ArgumentNullException.ThrowIfNull(entityTypes);
        // Its events are written by this package itself, together with the legal hold they are about.
        if (name == AuditHolds.Producer) throw new ArgumentException($"'{name}' is the name MP Audit uses for its own events.", nameof(name));
        if (!_producers.TryAdd(AuditContract.Key(name), new AuditProducer(name, entityTypes.ToHashSet(StringComparer.Ordinal), mayUsePlatformScope)))
        {
            throw new ArgumentException($"The producer '{name}' is registered twice.", nameof(name));
        }

        return this;
    }

    /// <summary>The destination of one registered producer: its topic or queue.</summary>
    public string DestinationOf(AuditProducer producer)
    {
        ArgumentNullException.ThrowIfNull(producer);
        return AuditContract.EventsDestination(Product, producer.Name);
    }

    internal void Validate()
    {
        _ = AuditContract.Key(Product);
        ArgumentException.ThrowIfNullOrWhiteSpace(ConnectionString);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(RetryDelay, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(MissingAfter, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(CheckInterval, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(AlertInterval, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThan(GapAlertPerHour, 1);
        if (SingleTenantId is { Length: 0 }) throw new ArgumentException("SingleTenantId is empty. Leave it null to accept any tenant.");
        if (_producers.Count == 0) throw new InvalidOperationException("The audit collector has no producer: call AddProducer for each service.");
        if (RetentionClasses.Count == 0) throw new InvalidOperationException("The audit collector has no retention class.");
        foreach (var name in RetentionClasses)
        {
            if (AuditContract.Key(name).Length > 40) throw new ArgumentException($"The retention class '{name}' is longer than 40 characters.");
        }

        Removal.Validate(RetentionClasses);
        IdentityEvents.Validate(this);
    }
}

/// <summary>A registered producer.</summary>
/// <param name="Name">Its name in the audit log.</param>
/// <param name="EntityTypes">The entity types it may report.</param>
/// <param name="MayUsePlatformScope">Whether it may report events that belong to no tenant.</param>
public sealed record AuditProducer(string Name, IReadOnlySet<string> EntityTypes, bool MayUsePlatformScope);
