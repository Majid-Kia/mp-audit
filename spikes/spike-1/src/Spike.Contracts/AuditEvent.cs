using System.Security.Cryptography;
using System.Text;

namespace Spike.Contracts;

/// <summary>The spike's stand-in for contract v2: enough to test identity, delivery and conflict.</summary>
public sealed record AuditEvent(
    Guid EventId, string Producer, string Category, string EntityType, string EntityId, string Action,
    string Outcome, DateTimeOffset OccurredAt, string? AttemptId, string Changes)
{
    public string Fingerprint() => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n',
        EventId, Producer, Category, EntityType, EntityId, Action, Outcome,
        OccurredAt.ToUniversalTime().ToString("O"), AttemptId, Changes))));
}
