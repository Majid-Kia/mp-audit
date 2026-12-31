using System.Text.Json;
using System.Text.Json.Serialization;
using MPAudit.Contracts;

namespace MPAudit.Integrity;

/// <summary>One event in a batch.</summary>
internal readonly record struct SealedEvent(string Source, Guid Id, string Hash);

/// <summary>The chain of one scope, retention class and month.</summary>
internal sealed record Chain(string Scope, string RetentionClass, DateOnly Month)
{
    public override string ToString() => $"{RetentionClass} {Month:yyyy-MM} of {Scope}";
}

/// <summary>A batch as a checkpoint names it.</summary>
internal sealed record SignedBatch(
    [property: JsonPropertyName("scope")] string Scope, [property: JsonPropertyName("retentionClass")] string RetentionClass, [property: JsonPropertyName("month")] DateOnly Month,
    [property: JsonPropertyName("number")] long Number, [property: JsonPropertyName("events")] int Events, [property: JsonPropertyName("hash")] string Hash)
{
    [JsonIgnore] public Chain Chain => new(Scope, RetentionClass, Month);
}

/// <summary>A removal as a checkpoint names it.</summary>
internal sealed record SignedRemoval(
    [property: JsonPropertyName("retentionClass")] string RetentionClass, [property: JsonPropertyName("month")] DateOnly Month, [property: JsonPropertyName("round")] int Round,
    [property: JsonPropertyName("period")] string Period, [property: JsonPropertyName("events")] long Events, [property: JsonPropertyName("held")] long Held,
    [property: JsonPropertyName("removedAt")] DateTimeOffset RemovedAt);

/// <summary>What is signed. Its hash covers the checkpoint before.</summary>
internal sealed record CheckpointContent(
    [property: JsonPropertyName("product")] string Product, [property: JsonPropertyName("number")] long Number, [property: JsonPropertyName("previous")] string? Previous,
    [property: JsonPropertyName("sealedAt")] DateTimeOffset SealedAt, [property: JsonPropertyName("batches")] IReadOnlyList<SignedBatch> Batches, [property: JsonPropertyName("removals")] IReadOnlyList<SignedRemoval> Removals);

/// <summary>
/// The hashes. Each is SHA-256 over the canonical JSON of <see cref="PayloadHash"/>, so anybody can compute them again
/// without this package.
/// </summary>
internal static class Seals
{
    public static string HashOf(Chain chain, long number, string? previous, IEnumerable<SealedEvent> events) => PayloadHash.ComputeOf(JsonSerializer.SerializeToElement(new
    {
        scope = chain.Scope, retentionClass = chain.RetentionClass, month = chain.Month, number, previous,
        events = events.Select(e => new[] { e.Source, e.Id.ToString(), e.Hash }),
    }));

    public static string HashOf(CheckpointContent content) => PayloadHash.ComputeOf(JsonSerializer.SerializeToElement(content));
}
