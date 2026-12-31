using System.Text.Json.Serialization;

namespace MPAudit.Contracts;

/// <summary>
/// The answer of the audit log to one producer: which of its digests are complete, and what is missing. It may get
/// lost. The producer sends a digest again that nobody confirmed, and the audit log asks again for what does not come.
/// </summary>
public sealed record AuditReceipt
{
    /// <summary>The version of the CloudEvents specification.</summary>
    [JsonPropertyName("specversion")] public string SpecVersion { get; init; } = "1.0";
    /// <summary>Its identity.</summary>
    [JsonPropertyName("id")] public required string Id { get; init; }
    /// <summary>The audit log of the product: <see cref="AuditContract.SourceOf(string)"/>.</summary>
    [JsonPropertyName("source")] public required string Source { get; init; }
    /// <summary>Always <see cref="AuditContract.ReceiptType"/>.</summary>
    [JsonPropertyName("type")] public string Type { get; init; } = AuditContract.ReceiptType;
    /// <summary>When it was written, UTC, by the clock of the audit log.</summary>
    [JsonPropertyName("time")] public required DateTimeOffset Time { get; init; }
    /// <summary>The media type of <see cref="Data"/>.</summary>
    [JsonPropertyName("datacontenttype")] public string DataContentType { get; init; } = "application/json";
    /// <summary>The schema of this version.</summary>
    [JsonPropertyName("dataschema")] public string DataSchema { get; init; } = AuditContract.ReceiptSchema;
    /// <summary>The answer.</summary>
    [JsonPropertyName("data")] public required AuditReceiptData Data { get; init; }
}

/// <summary>The content of an <see cref="AuditReceipt"/>.</summary>
/// <param name="Producer">For whom it is. All producers of a product share one destination.</param>
/// <param name="Confirmed">The <see cref="AuditDigest.Id"/> of digests whose events are all stored.</param>
/// <param name="MissingDigests">Digests that did not arrive. Asks for them and their events.</param>
/// <param name="MissingEvents">Events that did not arrive, by the <see cref="AuditDigest.Id"/> of the digest that names them. Asks for them.</param>
public sealed record AuditReceiptData(
    [property: JsonPropertyName("producer"), JsonRequired] string Producer,
    [property: JsonPropertyName("confirmed"), JsonRequired] IReadOnlyList<Guid> Confirmed,
    [property: JsonPropertyName("missingdigests"), JsonRequired] IReadOnlyList<AuditDigestRange> MissingDigests,
    [property: JsonPropertyName("missingevents"), JsonRequired] IReadOnlyDictionary<Guid, IReadOnlyList<Guid>> MissingEvents);

/// <summary>Digests with numbers that follow each other.</summary>
/// <param name="First">The number of the first.</param>
/// <param name="Last">The number of the last, included. The same as the first for a single one.</param>
public sealed record AuditDigestRange(
    [property: JsonPropertyName("first"), JsonRequired] long First,
    [property: JsonPropertyName("last"), JsonRequired] long Last);
