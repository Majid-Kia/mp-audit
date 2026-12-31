using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using MPAudit.Collector;
using MPAudit.Contracts;

namespace MPAudit.Identity.Keycloak;

/// <summary>
/// Turns an event of Keycloak into an audit event. The same bytes always give the same event and the same hash, so one that
/// Keycloak sends again is recognised as a repeat.
/// </summary>
internal sealed class KeycloakTranslator(AuditCollectorOptions options)
{
    // What the event says besides the who and the when. An address in clear text is not among them: it is personal, and an
    // audit event cannot be changed later. The keyed hash of it, which the provider can send instead, is kept.
    private static readonly string[] Metadata = ["realmId", "authRealmId", "sessionId", "classification", "resourceType", "resourcePath", "ipAddressHmac"];
    private readonly string _destination = AuditContract.EventsDestination(options.Product, AuditIdentityEventOptions.Producer);

    /// <summary>
    /// The translated message. One that cannot be read keeps its bytes and the name of its topic, which is no producer, so
    /// the collector puts it into the quarantine whatever it says about itself.
    /// </summary>
    public ReceivedAuditMessage Translate(string topic, byte[] body)
    {
        try
        {
            using var json = JsonDocument.Parse(body, new JsonDocumentOptions { AllowDuplicateProperties = false });
            return Event(json.RootElement) is { } auditEvent ? new(_destination, JsonSerializer.SerializeToUtf8Bytes(auditEvent)) : new(topic, body);
        }
        catch (Exception)
        {
            // TenantOfRealm may be code of the product. An exception out of here would drop the message.
            return new(topic, body);
        }
    }

    private AuditEvent? Event(JsonElement json)
    {
        if (json.ValueKind != JsonValueKind.Object || Text(json, "specversion") != "1.0" || !json.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Object || Text(data, "schemaVersion") != "1.0") return null;
        var admin = Text(json, "type") switch { "identity.user-event.v1" => false, "identity.admin-event.v1" => true, _ => (bool?)null };
        var outcome = Text(data, "outcome") switch { "success" => AuditOutcomes.Succeeded, "failure" => AuditOutcomes.Failed, _ => null };
        if (admin is null || outcome is null
            || Text(json, "id") is not { } id || Text(json, "source") is not { } source
            || Text(data, "realmId") is not { } realm || Text(data, "keycloakEventType") is not { } type
            || !DateTimeOffset.TryParse(Text(data, "occurredAt"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time)) return null;
        if (admin.Value && Text(data, "resourceType") is null) return null;

        var metadata = Metadata.Select(name => (name, value: Text(data, name))).Where(entry => entry.value is not null).ToDictionary(entry => entry.name, entry => entry.value!, StringComparer.Ordinal);
        metadata["providerEventId"] = id;
        var tenant = options.SingleTenantId ?? options.IdentityEvents.TenantOfRealm(realm);
        return PayloadHash.Seal(new AuditEvent
        {
            Id = IdOf(source, id).ToString(),
            Source = AuditContract.SourceOf(options.Product, AuditIdentityEventOptions.Producer),
            Type = AuditContract.TypeOf(AuditCategories.Identity),
            Time = time.ToUniversalTime(),
            Data = new AuditEventData
            {
                Product = options.Product,
                Producer = AuditIdentityEventOptions.Producer,
                Category = AuditCategories.Identity,
                Module = admin.Value ? "administration" : "authentication",
                Action = admin.Value ? $"{type}_{Text(data, "resourceType")}" : type,
                Outcome = outcome,
                Scope = tenant is null ? new(AuditEventScope.Platform, null) : new(AuditEventScope.Tenant, tenant),
                Actor = admin.Value ? Actor(Text(data, "authUserId"), Text(data, "authClientId"), false) : Actor(Text(data, "userId"), Text(data, "clientId"), type.StartsWith("CLIENT_LOGIN", StringComparison.Ordinal)),
                RetentionClass = options.IdentityEvents.RetentionClass,
                Metadata = metadata,
            },
        });
    }

    /// <summary>Without a user the client only asked. It signed itself in when the event says so.</summary>
    private static AuditEventActor Actor(string? user, string? client, bool service) => new(service ? "service" : user is null ? "anonymous" : "user", user, client, null);

    /// <summary>The identity of Keycloak is a text, and the one of an audit event a UUID. One always gives the same other.</summary>
    private static Guid IdOf(string source, string id)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes($"{source}\n{id}")).AsSpan(0, 16);
        // Version 8 of RFC 9562: made by a rule of its own.
        hash[6] = (byte)((hash[6] & 0x0F) | 0x80);
        hash[8] = (byte)((hash[8] & 0x3F) | 0x80);
        return new Guid(hash, bigEndian: true);
    }

    private static string? Text(JsonElement json, string name) => json.TryGetProperty(name, out var value) && value.ValueKind != JsonValueKind.Null && value.GetString() is { Length: > 0 } text ? text : null;
}
