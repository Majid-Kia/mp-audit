namespace MPAudit.Collector;

/// <summary>
/// The events of the identity provider: who signed in, and what its administrators did. A package for that provider, such
/// as <c>MPAudit.Identity.Keycloak</c>, reads them and turns them into audit events of the producer <c>identity</c>.
/// </summary>
public sealed class AuditIdentityEventOptions
{
    /// <summary>The producer of these events in the audit log. No service may have this name while there are topics.</summary>
    public const string Producer = "identity";

    /// <summary>The topics of the identity provider. Empty: its events are not in the audit log. Only the identity provider may write to them.</summary>
    public IList<string> Topics { get; } = [];

    /// <summary>The retention class of these events. Required when there are topics.</summary>
    public string RetentionClass { get; set; } = "";

    /// <summary>
    /// The tenant of a realm, by the id of the realm, for a product with a realm for each tenant. Null means that the realm
    /// belongs to no tenant, and its events to the platform. Not used in a single-tenant product. It must always give the
    /// same answer for a realm: with another one, an event that arrives twice would look like a forged one.
    /// </summary>
    public Func<string, string?> TenantOfRealm { get; set; } = static _ => null;

    internal void Validate(AuditCollectorOptions collector)
    {
        if (Topics.Count == 0) return;
        if (Topics.Any(string.IsNullOrWhiteSpace)) throw new ArgumentException("A topic of the identity provider has no name.");
        if (!collector.RetentionClasses.Contains(RetentionClass)) throw new ArgumentException($"IdentityEvents.RetentionClass is '{RetentionClass}', which is not one of RetentionClasses.");
        if (collector.Producers.Any(producer => producer.Name == Producer)) throw new ArgumentException($"A service is called '{Producer}', which is the name of the events of the identity provider.");
    }
}
