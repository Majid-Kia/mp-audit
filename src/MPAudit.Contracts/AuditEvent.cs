using System.Text.Json;
using System.Text.Json.Serialization;

namespace MPAudit.Contracts;

/// <summary>
/// One audit event, contract version 2: a CloudEvents 1.0 event in the structured JSON form, whose
/// <see cref="Data"/> says who did what to which record.
/// </summary>
/// <remarks>
/// Every name is fixed by an attribute, so the serializer settings of a host cannot change the contract. Within
/// version 2 members are only added, and only to this type and to <see cref="AuditEventData"/>: those two keep
/// members they do not know, so an older receiver still computes the sender's hash.
/// </remarks>
public sealed record AuditEvent
{
    /// <summary>The version of the CloudEvents specification.</summary>
    [JsonPropertyName("specversion")] public string SpecVersion { get; init; } = "1.0";
    /// <summary>Identity of the event. Unique together with <see cref="Source"/>.</summary>
    [JsonPropertyName("id")] public required string Id { get; init; }
    /// <summary>The product and the producer: <c>mp://product/producer</c>.</summary>
    [JsonPropertyName("source")] public required string Source { get; init; }
    /// <summary>The kind of event: <c>mp.audit.category.v2</c>.</summary>
    [JsonPropertyName("type")] public required string Type { get; init; }
    /// <summary>When it happened at the source, UTC.</summary>
    [JsonPropertyName("time")] public required DateTimeOffset Time { get; init; }
    /// <summary>The media type of <see cref="Data"/>.</summary>
    [JsonPropertyName("datacontenttype")] public string DataContentType { get; init; } = "application/json";
    /// <summary>The schema of this contract version.</summary>
    [JsonPropertyName("dataschema")] public string DataSchema { get; init; } = AuditContract.Schema;
    /// <summary>Hash of everything else in the event. See <see cref="PayloadHash"/>.</summary>
    [JsonPropertyName("payloadhash"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Hash { get; init; }
    /// <summary>What happened.</summary>
    [JsonPropertyName("data")] public required AuditEventData Data { get; init; }
    /// <summary>Members this version of the package does not know.</summary>
    [JsonExtensionData] public Dictionary<string, JsonElement>? Unknown { get; init; }
}

/// <summary>What happened, to which record, by whom, and who may see it. Carries no user name, e-mail address or phone number.</summary>
public sealed record AuditEventData
{
    /// <summary>The product key.</summary>
    [JsonPropertyName("product")] public required string Product { get; init; }
    /// <summary>The service that recorded the event.</summary>
    [JsonPropertyName("producer")] public required string Producer { get; init; }
    /// <summary>One of <see cref="AuditCategories"/>.</summary>
    [JsonPropertyName("category")] public required string Category { get; init; }
    /// <summary>The bounded context or module inside the producer.</summary>
    [JsonPropertyName("module")] public required string Module { get; init; }
    /// <summary>Created, Updated or Deleted for a change; otherwise the product's own name for the action.</summary>
    [JsonPropertyName("action")] public required string Action { get; init; }
    /// <summary>One of <see cref="AuditOutcomes"/>.</summary>
    [JsonPropertyName("outcome")] public required string Outcome { get; init; }
    /// <summary>The tenant, or the platform. Never missing.</summary>
    [JsonPropertyName("scope")] public required AuditEventScope Scope { get; init; }
    /// <summary>Who acted.</summary>
    [JsonPropertyName("actor")] public required AuditEventActor Actor { get; init; }
    /// <summary>Name of the product's retention class.</summary>
    [JsonPropertyName("retentionClass")] public required string RetentionClass { get; init; }
    /// <summary>The product's access dimensions. A null value means the product could not tell.</summary>
    [JsonPropertyName("access")] public IReadOnlyDictionary<string, string?> Access { get; init; } = new Dictionary<string, string?>();
    /// <summary>The record concerned, when there is one.</summary>
    [JsonPropertyName("entity"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public AuditEventEntity? Entity { get; init; }
    /// <summary>Changed fields, masked at the source.</summary>
    [JsonPropertyName("changes")] public IReadOnlyList<AuditEventChange> Changes { get; init; } = [];
    /// <summary>The failure of a rejected or failed action, or of a lost record.</summary>
    [JsonPropertyName("failure"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public AuditEventFailure? Failure { get; init; }
    /// <summary>Short reason of a rejection or a failure.</summary>
    [JsonPropertyName("reason"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Reason { get; init; }
    /// <summary>Trace of the operation.</summary>
    [JsonPropertyName("traceId"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? TraceId { get; init; }
    /// <summary>Span within the trace.</summary>
    [JsonPropertyName("spanId"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? SpanId { get; init; }
    /// <summary>Place among the events of one save, from zero.</summary>
    [JsonPropertyName("position"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public int? Position { get; init; }
    /// <summary>Context the product recorded, such as the attempt that links the start of a read with its end.</summary>
    [JsonPropertyName("metadata")] public IReadOnlyDictionary<string, string> Metadata { get; init; } = new Dictionary<string, string>();
    /// <summary>
    /// True when the record was too large for one message, so the service cut its long texts. A text that was cut ends
    /// with its real length. The whole record is only in the service.
    /// </summary>
    [JsonPropertyName("shortened"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool Shortened { get; init; }
    /// <summary>Members this version of the package does not know.</summary>
    [JsonExtensionData] public Dictionary<string, JsonElement>? Unknown { get; init; }
}

/// <summary>What an event belongs to.</summary>
/// <param name="Kind"><see cref="Tenant"/> or <see cref="Platform"/>.</param>
/// <param name="TenantId">The tenant. Null for the platform.</param>
public sealed record AuditEventScope(
    [property: JsonPropertyName("kind")] string Kind,
    [property: JsonPropertyName("tenantId"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? TenantId)
{
    /// <summary>One tenant.</summary>
    public const string Tenant = "tenant";
    /// <summary>The platform as a whole.</summary>
    public const string Platform = "platform";
}

/// <summary>Who acted.</summary>
/// <param name="Kind">user, service, system or anonymous.</param>
/// <param name="SubjectId">The subject of the token.</param>
/// <param name="ClientId">The client of the token.</param>
/// <param name="Process">Name of the job or process, for kind system only.</param>
public sealed record AuditEventActor(
    [property: JsonPropertyName("kind")] string Kind,
    [property: JsonPropertyName("subjectId"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? SubjectId,
    [property: JsonPropertyName("clientId"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ClientId,
    [property: JsonPropertyName("process"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Process);

/// <summary>The record concerned.</summary>
/// <param name="Type">Its type name.</param>
/// <param name="Id">Its key.</param>
/// <param name="Version">Its version after the change, when it has one.</param>
public sealed record AuditEventEntity(
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("id"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Id,
    [property: JsonPropertyName("version"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? Version);

/// <summary>One changed field.</summary>
/// <param name="Name">The field.</param>
/// <param name="Before">Its old value.</param>
/// <param name="After">Its new value.</param>
public sealed record AuditEventChange(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("before"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Before,
    [property: JsonPropertyName("after"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? After);

/// <summary>The identity of a failure.</summary>
/// <param name="Domain">Where the code comes from.</param>
/// <param name="Code">The code.</param>
public sealed record AuditEventFailure(
    [property: JsonPropertyName("domain")] string Domain,
    [property: JsonPropertyName("code")] string Code);
