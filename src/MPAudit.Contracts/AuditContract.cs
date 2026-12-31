using System.Text.RegularExpressions;

namespace MPAudit.Contracts;

/// <summary>Names that both ends of the contract must agree on.</summary>
public static partial class AuditContract
{
    /// <summary>Identifies the schema of contract version 2, in <see cref="AuditEvent.DataSchema"/>.</summary>
    public const string Schema = "urn:mp-audit:schema:audit-event:v2";

    /// <summary>Identifies the schema of <see cref="AuditDigest"/>.</summary>
    public const string DigestSchema = "urn:mp-audit:schema:audit-digest:v1";

    /// <summary>The <see cref="AuditDigest.Type"/> of every digest.</summary>
    public const string DigestType = "mp.audit.digest.v1";

    /// <summary>Identifies the schema of <see cref="AuditReceipt"/>.</summary>
    public const string ReceiptSchema = "urn:mp-audit:schema:audit-receipt:v1";

    /// <summary>The <see cref="AuditReceipt.Type"/> of every receipt.</summary>
    public const string ReceiptType = "mp.audit.receipt.v1";

    /// <summary>The destination one producer writes its events and digests to: a topic or a queue.</summary>
    public static string EventsDestination(string product, string producer) => $"{Key(product)}.audit.v1.{Key(producer)}";

    /// <summary>
    /// The destination the audit log writes its receipts to, one for the product. Every service reads all of it, each
    /// as a consumer group of its own. Only the backend with the collector may write to it: a service deletes its own
    /// copy of a record when a receipt confirms it.
    /// </summary>
    public static string ReceiptsDestination(string product) => $"{Key(product)}.audit-receipts.v1";

    /// <summary>The <see cref="AuditReceipt.Source"/>: the audit log of the product.</summary>
    public static string SourceOf(string product) => $"mp://{Key(product)}";

    /// <summary>The <see cref="AuditEvent.Source"/> of one producer.</summary>
    public static string SourceOf(string product, string producer) => $"mp://{Key(product)}/{Key(producer)}";

    /// <summary>The <see cref="AuditEvent.Type"/> of a category.</summary>
    public static string TypeOf(string category) => $"mp.audit.{category}.v2";

    /// <summary>The JSON Schema of contract version 2.</summary>
    public static Stream OpenSchema() => typeof(AuditContract).Assembly.GetManifestResourceStream("audit-event.v2.schema.json")!;

    /// <summary>The JSON Schema of <see cref="AuditDigest"/>.</summary>
    public static Stream OpenDigestSchema() => typeof(AuditContract).Assembly.GetManifestResourceStream("audit-digest.v1.schema.json")!;

    /// <summary>The JSON Schema of <see cref="AuditReceipt"/>.</summary>
    public static Stream OpenReceiptSchema() => typeof(AuditContract).Assembly.GetManifestResourceStream("audit-receipt.v1.schema.json")!;

    /// <summary>
    /// Returns <paramref name="key"/> when it can name a product or a producer: a lowercase letter, then lowercase
    /// letters, digits and hyphens, 63 characters at most. Throws otherwise, because the key becomes part of a
    /// destination and of every event identity, and a dot in it could make two producers look like one.
    /// </summary>
    public static string Key(string key) => key is not null && KeyPattern().IsMatch(key)
        ? key
        : throw new ArgumentException($"'{key}' cannot name a product or a producer. Use a lowercase letter, then lowercase letters, digits and hyphens, 63 characters at most.", nameof(key));

    [GeneratedRegex(@"\A[a-z][a-z0-9-]{0,62}\z")]
    private static partial Regex KeyPattern();
}

/// <summary>Values of <see cref="AuditEventData.Category"/>.</summary>
public static class AuditCategories
{
    /// <summary>A record was created, updated or deleted.</summary>
    public const string Change = "change";
    /// <summary>A business action was attempted.</summary>
    public const string Action = "action";
    /// <summary>Data was read whose reading is audited.</summary>
    public const string Read = "read";
    /// <summary>A change was committed whose detail record was lost.</summary>
    public const string Gap = "gap";
    /// <summary>An identity provider reported an event.</summary>
    public const string Identity = "identity";
}

/// <summary>Values of <see cref="AuditEventData.Outcome"/>.</summary>
public static class AuditOutcomes
{
    /// <summary>Completed and committed.</summary>
    public const string Succeeded = "succeeded";
    /// <summary>Refused by a rule or by authorization.</summary>
    public const string Rejected = "rejected";
    /// <summary>Failed for another reason.</summary>
    public const string Failed = "failed";
    /// <summary>Begun. Alone, it means the outcome is unknown.</summary>
    public const string Started = "started";
}
