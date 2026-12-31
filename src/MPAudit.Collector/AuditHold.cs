using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace MPAudit.Collector;

/// <summary>
/// The events a legal hold covers: those that match every field that is set, stored already or later. At least one is.
/// </summary>
public sealed record AuditHoldSelector
{
    /// <summary>The service that reported the event. Required with <see cref="EntityType"/>.</summary>
    [JsonPropertyName("producer")] public string? Producer { get; init; }
    /// <summary>The type of the record. Two services may each have a type of the same name.</summary>
    [JsonPropertyName("entityType")] public string? EntityType { get; init; }
    /// <summary>The records of that type. Null for all.</summary>
    [JsonPropertyName("entityIds")] public IReadOnlyList<string>? EntityIds { get; init; }
    /// <summary>Events at this time and later.</summary>
    [JsonPropertyName("from"), JsonConverter(typeof(UtcTime))] public DateTimeOffset? From { get; init; }
    /// <summary>Events before this time. Null also covers what is still to come.</summary>
    [JsonPropertyName("to"), JsonConverter(typeof(UtcTime))] public DateTimeOffset? To { get; init; }
    /// <summary>The subject id of who acted.</summary>
    [JsonPropertyName("actor")] public string? Actor { get; init; }
    /// <summary>Everything one request did.</summary>
    [JsonPropertyName("traceId")] public string? TraceId { get; init; }
    /// <summary>Also covers every event that shares a trace with a matching one, such as the payment of an invoice.</summary>
    [JsonPropertyName("includeRelated")] public bool IncludeRelated { get; init; }

    /// <summary>Null, or the field that makes this no selector and the rule it breaks.</summary>
    public (string Field, string Rule)? Problem(int maxEntityIds)
    {
        foreach (var (name, value) in new[] { ("producer", Producer), ("entityType", EntityType), ("actor", Actor), ("traceId", TraceId) })
        {
            if (value is not null && !AuditHolds.IsText(value, 500)) return (name, "INVALID_VALUE");
        }

        if (EntityType is not null && Producer is null) return ("producer", "REQUIRED_WITH_ENTITY_TYPE");
        if (EntityIds is not null)
        {
            if (EntityType is null) return ("entityType", "REQUIRED_WITH_ENTITY_IDS");
            if (EntityIds.Count == 0 || EntityIds.Count > maxEntityIds) return ("entityIds", "OUT_OF_RANGE");
            if (!EntityIds.All(id => AuditHolds.IsText(id, 500))) return ("entityIds", "INVALID_VALUE");
        }

        if (From >= To) return ("to", "NOT_AFTER_FROM");
        return Producer is null && From is null && To is null && Actor is null && TraceId is null ? ("selector", "REQUIRED") : null;
    }

    /// <summary>
    /// The condition a row of <c>mpaudit.events</c> meets when this covers it, in one scope. The only place that says
    /// what a hold covers.
    /// </summary>
    /// <param name="scope">The scope of the hold.</param>
    /// <param name="parameter">Adds a value to the command and returns its placeholder.</param>
    public string ToSql(string scope, Func<object, string> parameter)
    {
        ArgumentNullException.ThrowIfNull(parameter);
        List<string> all = [];
        if (Producer is not null) all.Add($"producer = {parameter(Producer)}");
        if (EntityType is not null) all.Add($"entity_type = {parameter(EntityType)}");
        if (EntityIds is not null) all.Add($"entity_id = ANY ({parameter(EntityIds.ToArray())})");
        if (From is { } from) all.Add($"event_time >= {parameter(from.ToUniversalTime())}");
        if (To is { } to) all.Add($"event_time < {parameter(to.ToUniversalTime())}");
        if (Actor is not null) all.Add($"actor_subject = {parameter(Actor)}");
        if (TraceId is not null) all.Add($"trace_id = {parameter(TraceId)}");
        if (all.Count == 0) throw new InvalidOperationException("A legal hold without a field would cover everything.");
        var (within, matches) = ($"scope = {parameter(scope)}", string.Join(" AND ", all));
        return IncludeRelated
            ? $"{within} AND (({matches}) OR trace_id IN (SELECT trace_id FROM mpaudit.events WHERE {within} AND trace_id IS NOT NULL AND {matches}))"
            : $"{within} AND {matches}";
    }
}

/// <summary>A date or a time of ISO 8601. Without an offset it is UTC, never the time zone of the server.</summary>
internal sealed class UtcTime : JsonConverter<DateTimeOffset>
{
    private static readonly string[] Formats = ["yyyy-MM-dd", "yyyy-MM-dd'T'HH:mm:ssK", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK"];

    public override DateTimeOffset Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        reader.TokenType == JsonTokenType.String && DateTimeOffset.TryParseExact(reader.GetString(), Formats, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time)
            ? time : throw new JsonException();

    public override void Write(Utf8JsonWriter writer, DateTimeOffset value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'", CultureInfo.InvariantCulture));
}

/// <summary>Values of <see cref="AuditHold.State"/>.</summary>
public static class AuditHoldStates
{
    /// <summary>Asked for. It covers nothing yet.</summary>
    public const string Requested = "requested";
    /// <summary>In force.</summary>
    public const string Active = "active";
    /// <summary>Refused. The end.</summary>
    public const string Rejected = "rejected";
    /// <summary>In force as it was, while another selector is asked for.</summary>
    public const string ChangeRequested = "change-requested";
    /// <summary>In force, while its release is asked for.</summary>
    public const string ReleaseRequested = "release-requested";
    /// <summary>No longer in force. The end.</summary>
    public const string Released = "released";

    internal static readonly string[] All = [Requested, Active, Rejected, ChangeRequested, ReleaseRequested, Released];
}

/// <summary>A legal hold. It never ends by itself.</summary>
public sealed record AuditHold
{
    /// <summary>Its identity.</summary>
    [JsonPropertyName("id")] public required Guid Id { get; init; }
    /// <summary><c>tenant:</c> and a tenant, or <c>platform</c>.</summary>
    [JsonPropertyName("scope")] public required string Scope { get; init; }
    /// <summary>One of <see cref="AuditHoldStates"/>.</summary>
    [JsonPropertyName("state")] public required string State { get; init; }
    /// <summary>How many steps it has taken.</summary>
    [JsonPropertyName("version")] public required int Version { get; init; }
    /// <summary>What it covers, or would.</summary>
    [JsonPropertyName("selector")] public required AuditHoldSelector Selector { get; init; }
    /// <summary>The case.</summary>
    [JsonPropertyName("caseReference")] public required string CaseReference { get; init; }
    /// <summary>Why.</summary>
    [JsonPropertyName("reason")] public required string Reason { get; init; }
    /// <summary>Who demands it, such as a court, a regulator or the legal department.</summary>
    [JsonPropertyName("authority")] public required string Authority { get; init; }
    /// <summary>When somebody must look at it again. It stays in force on that day.</summary>
    [JsonPropertyName("reviewDate")] public DateOnly? ReviewDate { get; init; }
    /// <summary>Where the legal document is. MP Audit does not store documents.</summary>
    [JsonPropertyName("documentReference")] public string? DocumentReference { get; init; }
    /// <summary>When it was first asked for.</summary>
    [JsonPropertyName("createdAt")] public required DateTimeOffset CreatedAt { get; init; }
    /// <summary>When it was released.</summary>
    [JsonPropertyName("releasedAt")] public DateTimeOffset? ReleasedAt { get; init; }
    /// <summary>Everything that was asked and decided, oldest first.</summary>
    [JsonPropertyName("requests")] public required IReadOnlyList<AuditHoldRequest> Requests { get; init; }
}

/// <summary>One thing that was asked about a hold, and its decision.</summary>
public sealed record AuditHoldRequest
{
    /// <summary>Its identity. Whoever decides names it, so that nobody approves something other than what they read.</summary>
    [JsonPropertyName("id")] public required Guid Id { get; init; }
    /// <summary>activate, change or release.</summary>
    [JsonPropertyName("kind")] public required string Kind { get; init; }
    /// <summary>What the hold is to cover. Null for a release.</summary>
    [JsonPropertyName("selector")] public AuditHoldSelector? Selector { get; init; }
    /// <summary>Why.</summary>
    [JsonPropertyName("reason")] public required string Reason { get; init; }
    /// <summary>What ended the case. Only for a release.</summary>
    [JsonPropertyName("closingReference")] public string? ClosingReference { get; init; }
    /// <summary>The subject id of who asked.</summary>
    [JsonPropertyName("requestedBy")] public required string RequestedBy { get; init; }
    /// <summary>When.</summary>
    [JsonPropertyName("requestedAt")] public required DateTimeOffset RequestedAt { get; init; }
    /// <summary>approved, rejected, or replaced by a later request. Null while it is open.</summary>
    [JsonPropertyName("decision")] public string? Decision { get; init; }
    /// <summary>The subject id of who decided.</summary>
    [JsonPropertyName("decidedBy")] public string? DecidedBy { get; init; }
    /// <summary>When.</summary>
    [JsonPropertyName("decidedAt")] public DateTimeOffset? DecidedAt { get; init; }
    /// <summary>What they wrote.</summary>
    [JsonPropertyName("note")] public string? Note { get; init; }
}

/// <summary>What a new hold is about.</summary>
/// <param name="Selector">The events it is to cover.</param>
/// <param name="CaseReference">The case.</param>
/// <param name="Reason">Why.</param>
/// <param name="Authority">Who demands it.</param>
/// <param name="ReviewDate">When somebody must look at it again.</param>
/// <param name="DocumentReference">Where the legal document is.</param>
public sealed record AuditHoldDetails(AuditHoldSelector Selector, string CaseReference, string Reason, string Authority, DateOnly? ReviewDate, string? DocumentReference);

/// <summary>Who takes a step.</summary>
/// <param name="SubjectId">The subject of their token. Two people are told apart by it.</param>
/// <param name="ClientId">The client of their token.</param>
public sealed record AuditHoldActor(string SubjectId, string? ClientId);

/// <summary>Why a step was not taken.</summary>
public enum AuditHoldProblem
{
    /// <summary>No such hold in these scopes.</summary>
    NotFound,
    /// <summary>The hold is in a state that does not allow the step.</summary>
    WrongState,
    /// <summary>The request was decided or replaced in the meantime.</summary>
    RequestNotOpen,
    /// <summary>Whoever asked for something may not decide it.</summary>
    SamePerson,
}

/// <summary>A step that was not taken. Nothing has changed.</summary>
public sealed class AuditHoldException(AuditHoldProblem problem) : Exception($"The step of the legal hold was not taken: {problem}.")
{
    /// <summary>Why.</summary>
    public AuditHoldProblem Problem { get; } = problem;
}
