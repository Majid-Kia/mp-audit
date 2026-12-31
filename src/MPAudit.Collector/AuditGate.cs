using System.Text.Json;
using MPAudit.Contracts;

namespace MPAudit.Collector;

/// <summary>Why a message was not accepted. The values are stored in the quarantine.</summary>
public static class QuarantineReasons
{
    /// <summary>Not an event of the contract.</summary>
    public const string Malformed = "malformed";
    /// <summary>A version of the contract this package does not know.</summary>
    public const string UnsupportedContract = "unsupported-contract";
    /// <summary>The content does not match its hash.</summary>
    public const string HashMismatch = "hash-mismatch";
    /// <summary>It names another product or producer than the destination it came through.</summary>
    public const string WrongProducer = "wrong-producer";
    /// <summary>No tenant, a tenant this product does not have, or the platform from a producer that may not use it.</summary>
    public const string InvalidScope = "invalid-scope";
    /// <summary>An entity type the producer may not report.</summary>
    public const string OutsideRegistration = "outside-registration";
    /// <summary>A retention class the product does not have.</summary>
    public const string UnknownRetentionClass = "unknown-retention-class";
    /// <summary>A time before the year 2000, or more than a day ahead.</summary>
    public const string InvalidTime = "invalid-time";
    /// <summary>Another event was accepted under the same identity.</summary>
    public const string IdentityConflict = "identity-conflict";
    /// <summary>PostgreSQL refused a value in it.</summary>
    public const string RefusedByDatabase = "refused-by-database";
}

/// <summary>A message as it arrived, before anything about it is believed.</summary>
/// <param name="Destination">The topic or queue it came through. Only the broker knows this, so it identifies the producer.</param>
/// <param name="Body">Its bytes.</param>
public sealed record ReceivedAuditMessage(string Destination, byte[] Body);

/// <summary>Decides whether a message is an event this product accepts. Reads nothing but the message and the options.</summary>
internal sealed class AuditGate
{
    private static readonly DateTimeOffset Earliest = new(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly JsonSerializerOptions Strict = new() { AllowDuplicateProperties = false };
    private static readonly HashSet<string> Categories = [AuditCategories.Change, AuditCategories.Action, AuditCategories.Read, AuditCategories.Gap, AuditCategories.Identity];
    private static readonly HashSet<string> Outcomes = [AuditOutcomes.Succeeded, AuditOutcomes.Rejected, AuditOutcomes.Failed, AuditOutcomes.Started];
    private readonly AuditCollectorOptions _options;
    private readonly TimeProvider _clock;
    private readonly Dictionary<string, AuditProducer> _producers;

    public AuditGate(AuditCollectorOptions options, TimeProvider clock)
    {
        _options = options;
        _clock = clock;
        _producers = options.Producers.ToDictionary(options.DestinationOf, StringComparer.Ordinal);
    }

    /// <summary>The accepted event, or the reason it is refused and, for the operator, a detail.</summary>
    public (AcceptedEvent? Accepted, string? Reason, string? Detail) Check(ReceivedAuditMessage message)
    {
        AuditEvent auditEvent;
        Guid id;
        try
        {
            // The version comes first: a later contract need not be readable as this one.
            using (var document = JsonDocument.Parse(message.Body, new JsonDocumentOptions { AllowDuplicateProperties = false }))
            {
                if (document.RootElement.ValueKind != JsonValueKind.Object || !document.RootElement.TryGetProperty("dataschema", out var schema))
                {
                    return Refuse(QuarantineReasons.Malformed, "no dataschema");
                }

                if (schema.GetString() != AuditContract.Schema) return Refuse(QuarantineReasons.UnsupportedContract, schema.GetString());
            }

            auditEvent = JsonSerializer.Deserialize<AuditEvent>(message.Body, Strict)!;
            if (Incomplete(auditEvent, out id) is { } problem) return Refuse(QuarantineReasons.Malformed, problem);
            if (!PayloadHash.IsValid(auditEvent)) return Refuse(QuarantineReasons.HashMismatch, null);
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException or NotSupportedException or FormatException)
        {
            // The type only: the text of the exception may quote the message.
            return Refuse(QuarantineReasons.Malformed, exception is JsonException { Path: { } path } ? $"unreadable at {path}" : exception.GetType().Name);
        }

        var data = auditEvent.Data;
        if (!_producers.TryGetValue(message.Destination, out var producer) || data.Producer != producer.Name || data.Product != _options.Product
            || auditEvent.Source != AuditContract.SourceOf(_options.Product, producer.Name))
        {
            return Refuse(QuarantineReasons.WrongProducer, auditEvent.Source);
        }

        string scope;
        switch (data.Scope)
        {
            case { Kind: AuditEventScope.Platform, TenantId: null } when producer.MayUsePlatformScope:
                scope = "platform";
                break;
            case { Kind: AuditEventScope.Tenant, TenantId: { } tenant } when !string.IsNullOrWhiteSpace(tenant) && (_options.SingleTenantId is null || tenant == _options.SingleTenantId):
                scope = "tenant:" + tenant;
                break;
            default:
                return Refuse(QuarantineReasons.InvalidScope, data.Scope.Kind);
        }

        if (data.Entity is { } entity && !producer.EntityTypes.Contains(entity.Type)) return Refuse(QuarantineReasons.OutsideRegistration, entity.Type);
        if (!_options.RetentionClasses.Contains(data.RetentionClass)) return Refuse(QuarantineReasons.UnknownRetentionClass, data.RetentionClass);
        if (auditEvent.Time < Earliest || auditEvent.Time > _clock.GetUtcNow().AddDays(1)) return Refuse(QuarantineReasons.InvalidTime, auditEvent.Time.ToString("O"));
        return (new AcceptedEvent(id, scope, auditEvent), null, null);
    }

    /// <summary>
    /// What the types cannot say. "required" makes the serializer ask for a member and lets it be null, so each one
    /// is looked at here.
    /// </summary>
    private static string? Incomplete(AuditEvent e, out Guid id)
    {
        id = default;
        if (e.SpecVersion != "1.0") return "specversion";
        if (!Guid.TryParseExact(e.Id, "D", out id)) return "id";
        if (e.Data is not { } data) return "data";
        if (data.Category is null || !Categories.Contains(data.Category)) return "category";
        if (e.Type != AuditContract.TypeOf(data.Category)) return "type";
        if (data.Outcome is null || !Outcomes.Contains(data.Outcome)) return "outcome";
        if (string.IsNullOrEmpty(data.Module)) return "module";
        if (string.IsNullOrEmpty(data.Action)) return "action";
        if (data.Scope is null) return "scope";
        if (string.IsNullOrEmpty(data.Actor?.Kind)) return "actor";
        if (data.RetentionClass is null) return "retentionClass";
        if (data.Entity is { } entity && string.IsNullOrEmpty(entity.Type)) return "entity";
        return data.Changes is null || data.Access is null || data.Metadata is null ? "changes, access or metadata" : null;
    }

    private static (AcceptedEvent?, string?, string?) Refuse(string reason, string? detail) => (null, reason, detail);
}

/// <summary>An event that passed every check.</summary>
internal sealed record AcceptedEvent(Guid Id, string Scope, AuditEvent Event);
