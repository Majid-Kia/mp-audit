using MPAudit.Collector;
using MPAudit.Collector.Kafka;
using Wolverine;

namespace MPAudit.Identity.Keycloak;

/// <summary>Registration of the events of Keycloak.</summary>
public static class KeycloakListenerExtensions
{
    /// <summary>
    /// Listens to the topics in <see cref="AuditCollectorOptions.IdentityEvents"/>, or in <c>identityEvents</c> of the audit
    /// profile. Reads the events <c>identity.user-event.v1</c> and <c>identity.admin-event.v1</c>, which the event provider
    /// of tiffin-keycloak sends. Any other message there goes to the quarantine.
    /// </summary>
    public static WolverineOptions ListenToKeycloakOnKafka(this WolverineOptions wolverine, AuditCollectorOptions collector)
    {
        ArgumentNullException.ThrowIfNull(wolverine);
        ArgumentNullException.ThrowIfNull(collector);
        if (collector.IdentityEvents.Topics.Count == 0) throw new InvalidOperationException("There is no topic of Keycloak: name them in IdentityEvents.Topics, or in identityEvents of the audit profile.");
        var translator = new KeycloakTranslator(collector);
        foreach (var topic in collector.IdentityEvents.Topics.Distinct(StringComparer.Ordinal)) wolverine.ListenToAuditTopic(collector, topic, translator.Translate);
        return wolverine;
    }
}
