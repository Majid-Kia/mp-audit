using System.Text.Json.Serialization;

namespace MPAudit.AspNetCore;

/// <summary>Whether everything the services sent has reached the audit log.</summary>
/// <param name="Complete">True when that is so for every producer.</param>
/// <param name="Producers">One for each producer that was ever registered.</param>
public sealed record AuditCompleteness(
    [property: JsonPropertyName("complete")] bool Complete,
    [property: JsonPropertyName("producers")] IReadOnlyList<AuditProducerCompleteness> Producers);

/// <summary>What is known about one producer.</summary>
/// <param name="Producer">Its name in the audit log.</param>
/// <param name="Complete">True when nothing is missing, the producer is not silent, and the check runs.</param>
/// <param name="CheckedAt">When that was last checked. Null when it never was.</param>
/// <param name="LastDigestAt">When the producer last said what it had sent.</param>
/// <param name="Silent">True when that is too long ago. Nobody knows then what it may have failed to send.</param>
/// <param name="MissingEvents">How many events were sent and are not stored. They may be in the quarantine.</param>
/// <param name="MissingDigests">How many digests did not arrive. How many events they named is not known.</param>
/// <param name="Missing">The digests from which something is missing, by number. The first 100.</param>
public sealed record AuditProducerCompleteness(
    [property: JsonPropertyName("producer")] string Producer,
    [property: JsonPropertyName("complete")] bool Complete,
    [property: JsonPropertyName("checkedAt")] DateTimeOffset? CheckedAt,
    [property: JsonPropertyName("lastDigestAt")] DateTimeOffset? LastDigestAt,
    [property: JsonPropertyName("silent")] bool Silent,
    [property: JsonPropertyName("missingEvents")] long MissingEvents,
    [property: JsonPropertyName("missingDigests")] long MissingDigests,
    [property: JsonPropertyName("missing")] IReadOnlyList<AuditMissingDigest> Missing)
{
    /// <summary>One sentence for each setting of the service that is not what the audit profile says. It does not make the log incomplete.</summary>
    [JsonPropertyName("settingsDiffer")] public IReadOnlyList<string> SettingsDiffer { get; init; } = [];
}

/// <summary>A digest from which something is missing. Give its number to <c>IAuditResend</c> in the service.</summary>
/// <param name="Digest">Its number.</param>
/// <param name="Through">When all digests from <paramref name="Digest"/> to this number are missing. Otherwise null.</param>
/// <param name="SentAt">When its events were sent. Null when the digest itself is missing.</param>
/// <param name="Events">The ids of the missing events. Null when the digest itself is missing.</param>
public sealed record AuditMissingDigest(
    [property: JsonPropertyName("digest")] long Digest,
    [property: JsonPropertyName("through"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? Through,
    [property: JsonPropertyName("sentAt")] DateTimeOffset? SentAt,
    [property: JsonPropertyName("events")] IReadOnlyList<Guid>? Events);
