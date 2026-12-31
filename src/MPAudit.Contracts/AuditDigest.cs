using System.Text.Json.Serialization;

namespace MPAudit.Contracts;

/// <summary>
/// What one producer handed over in one step: the identities and hashes of the events, and a number that follows the
/// number of the step before without a gap. It goes to the same destination as the events. So the collector can tell
/// that an event is missing, that a digest is missing, and that a producer has gone silent.
/// </summary>
/// <remarks>A producer with nothing to hand over sends one without events from time to time.</remarks>
public sealed record AuditDigest
{
    /// <summary>The version of the CloudEvents specification.</summary>
    [JsonPropertyName("specversion")] public string SpecVersion { get; init; } = "1.0";
    /// <summary>Its identity. The same digest sent again keeps it.</summary>
    [JsonPropertyName("id")] public required string Id { get; init; }
    /// <summary>The product and the producer, as in <see cref="AuditEvent.Source"/>.</summary>
    [JsonPropertyName("source")] public required string Source { get; init; }
    /// <summary>Always <see cref="AuditContract.DigestType"/>.</summary>
    [JsonPropertyName("type")] public string Type { get; init; } = AuditContract.DigestType;
    /// <summary>When the events were handed over, UTC, by the clock of the producer.</summary>
    [JsonPropertyName("time")] public required DateTimeOffset Time { get; init; }
    /// <summary>The media type of <see cref="Data"/>.</summary>
    [JsonPropertyName("datacontenttype")] public string DataContentType { get; init; } = "application/json";
    /// <summary>The schema of this version.</summary>
    [JsonPropertyName("dataschema")] public string DataSchema { get; init; } = AuditContract.DigestSchema;
    /// <summary>The number and the events.</summary>
    [JsonPropertyName("data")] public required AuditDigestData Data { get; init; }
}

/// <summary>The content of an <see cref="AuditDigest"/>.</summary>
/// <param name="Number">The first digest of a producer has 1.</param>
/// <param name="Events">The <see cref="AuditEvent.Hash"/> of each event, by its <see cref="AuditEvent.Id"/>.</param>
public sealed record AuditDigestData(
    [property: JsonPropertyName("number"), JsonRequired] long Number,
    [property: JsonPropertyName("events"), JsonRequired] IReadOnlyDictionary<string, string> Events)
{
    /// <summary>What the producer runs with at the moment of sending, by the names of <see cref="AuditSettings"/>.</summary>
    [JsonPropertyName("settings"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public IReadOnlyDictionary<string, string>? Settings { get; init; }
}
