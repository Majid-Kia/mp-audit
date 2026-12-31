using System.Text.Json.Serialization;

namespace MPAudit.Contracts;

/// <summary>
/// What the audit log asks the service that owns a record, before it shows the history of that record: a POST to the
/// endpoint the product registered, with the bearer token of the caller.
/// </summary>
/// <param name="EntityType">The type of the record.</param>
/// <param name="EntityId">Its key.</param>
public sealed record AuditHistoryQuestion(
    [property: JsonPropertyName("entityType")] string EntityType,
    [property: JsonPropertyName("entityId")] string EntityId);

/// <summary>
/// The answer of the owning service, with status 200. Any other answer, or none in time, keeps the history closed.
/// </summary>
/// <param name="Allowed">Whether the caller may see the history. Also for a record that was deleted, so keep what decides it.</param>
/// <param name="VisibleFields">The changed fields the caller may see. Null for all of them.</param>
public sealed record AuditHistoryAnswer(
    [property: JsonPropertyName("allowed"), JsonRequired] bool Allowed,
    [property: JsonPropertyName("visibleFields"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? VisibleFields = null);
