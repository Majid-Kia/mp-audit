using System.Text.Json.Serialization;
using MPAudit.Collector;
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
/// <param name="Event">The event, as its service sent it unless <paramref name="Reduced"/> is true.</param>
/// <param name="Reduced">True when the owner of the record lets the caller see only a part, so the hash no longer fits.</param>
public sealed record AuditHistoryItem(
    [property: JsonPropertyName("storedAt")] DateTimeOffset StoredAt,
    [property: JsonPropertyName("approximate")] bool Approximate,
    [property: JsonPropertyName("missingBefore")] AuditVersionRange? MissingBefore,
    [property: JsonPropertyName("event")] AuditEvent Event,
    [property: JsonPropertyName("reduced")] bool Reduced = false);

/// <summary>Versions of a record, both ends included.</summary>
/// <param name="From">The first.</param>
/// <param name="To">The last.</param>
public sealed record AuditVersionRange([property: JsonPropertyName("from")] long From, [property: JsonPropertyName("to")] long To);

/// <summary>Messages the collector refused, newest first.</summary>
/// <param name="Items">The messages.</param>
/// <param name="Next">Give this as <c>cursor</c>, with the same filters, for the next page. Null on the last page.</param>
public sealed record AuditQuarantinePage(
    [property: JsonPropertyName("items")] IReadOnlyList<AuditQuarantineItem> Items,
    [property: JsonPropertyName("next")] string? Next);

/// <summary>
/// One refused message. Nothing in it was accepted, so nothing in it may be believed, the tenant included. Its content
/// is only in the answer for one message.
/// </summary>
/// <param name="Id">Its number in the quarantine.</param>
/// <param name="Destination">The topic or queue it came through, which tells the service that sent it.</param>
/// <param name="Reason">One of <see cref="QuarantineReasons"/>.</param>
/// <param name="Detail">What exactly was wrong, when that is known.</param>
/// <param name="ReceivedAt">When it was refused first. The same message again adds nothing.</param>
/// <param name="Size">Its size in bytes.</param>
/// <param name="Text">Its content, when it is text.</param>
/// <param name="Base64">Its content, when it is not.</param>
public sealed record AuditQuarantineItem(
    [property: JsonPropertyName("id")] long Id,
    [property: JsonPropertyName("destination")] string Destination,
    [property: JsonPropertyName("reason")] string Reason,
    [property: JsonPropertyName("detail")] string? Detail,
    [property: JsonPropertyName("receivedAt")] DateTimeOffset ReceivedAt,
    [property: JsonPropertyName("size")] int Size,
    [property: JsonPropertyName("text"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Text = null,
    [property: JsonPropertyName("base64"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Base64 = null);

/// <summary>Legal holds, newest first.</summary>
/// <param name="Items">The holds.</param>
/// <param name="Next">Give this as <c>cursor</c>, with the same filters, for the next page. Null on the last page.</param>
public sealed record AuditHoldPage(
    [property: JsonPropertyName("items")] IReadOnlyList<AuditHold> Items,
    [property: JsonPropertyName("next")] string? Next);

/// <summary>A hold after something was asked about what it covers.</summary>
/// <param name="Hold">The hold.</param>
/// <param name="Matches">How many stored events the asked selector covers today, of those the caller may see. Null when that is not known.</param>
public sealed record AuditHoldResult(
    [property: JsonPropertyName("hold")] AuditHold Hold,
    [property: JsonPropertyName("matches")] long? Matches);
