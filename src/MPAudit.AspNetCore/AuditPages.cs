using System.Text.Json.Serialization;
using MPAudit.Contracts;

namespace MPAudit.AspNetCore;

/// <summary>Found events, newest first.</summary>
/// <param name="Items">The events.</param>
/// <param name="Next">Give this as <c>cursor</c>, with the same filters, for the next page. Null on the last page.</param>
public sealed record AuditSearchPage(
    [property: JsonPropertyName("items")] IReadOnlyList<AuditSearchItem> Items,
    [property: JsonPropertyName("next")] string? Next);

/// <summary>One found event.</summary>
/// <param name="StoredAt">When it reached the audit log.</param>
/// <param name="Event">The event, as its service sent it.</param>
public sealed record AuditSearchItem(
    [property: JsonPropertyName("storedAt")] DateTimeOffset StoredAt,
    [property: JsonPropertyName("event")] AuditEvent Event);

/// <summary>The history of one record, last change first.</summary>
/// <param name="Items">The events.</param>
/// <param name="Next">Give this as <c>cursor</c>, for the same record, for the next page. Null on the last page.</param>
public sealed record AuditHistoryPage(
    [property: JsonPropertyName("items")] IReadOnlyList<AuditHistoryItem> Items,
    [property: JsonPropertyName("next")] string? Next);

/// <summary>One event in the history of a record.</summary>
/// <param name="StoredAt">When it reached the audit log.</param>
/// <param name="Approximate">
/// True when the event has no record version and so was placed by its time. Clocks differ, so its neighbours may be wrong.
/// </param>
/// <param name="MissingBefore">
/// Versions right before this one that have no event here. The caller may not see them, no audited field changed in
/// them, or their event is late or lost: the log cannot tell which.
/// </param>
/// <param name="Event">The event, as its service sent it.</param>
public sealed record AuditHistoryItem(
    [property: JsonPropertyName("storedAt")] DateTimeOffset StoredAt,
    [property: JsonPropertyName("approximate")] bool Approximate,
    [property: JsonPropertyName("missingBefore")] AuditVersionRange? MissingBefore,
    [property: JsonPropertyName("event")] AuditEvent Event);

/// <summary>Versions of a record, both ends included.</summary>
/// <param name="From">The first.</param>
/// <param name="To">The last.</param>
public sealed record AuditVersionRange([property: JsonPropertyName("from")] long From, [property: JsonPropertyName("to")] long To);
