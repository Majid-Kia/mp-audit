using System.Xml;

namespace MPAudit.Contracts;

/// <summary>
/// The settings of a service that a product decides once for all of them. A service names what it runs with in every
/// digest, by the place each has in the audit profile, and the audit log compares.
/// </summary>
public static class AuditSettings
{
    /// <summary>The tenant of a record that names none. Empty in a product with many tenants.</summary>
    public const string DefaultTenant = "tenancy.defaultTenant";
    /// <summary>The retention class of a record whose entity names none.</summary>
    public const string DefaultRetentionClass = "retention.default";
    /// <summary>How long the service keeps its own copy of a confirmed record.</summary>
    public const string KeepConfirmed = "localRecords.keepConfirmed";
    /// <summary>How much may wait in the service.</summary>
    public const string MaxBacklogBytes = "localRecords.maxBacklogBytes";
    /// <summary>The entities whose changes are saved even when they cannot be recorded.</summary>
    public const string FailOpenAllowed = "failurePolicy.failOpenAllowed";
    /// <summary>The entities that may never be among those.</summary>
    public const string AlwaysClosed = "failurePolicy.alwaysClosed";

    /// <summary>A time as text, the same for the same time. "none" for no limit.</summary>
    public static string Text(TimeSpan? time) => time is { } value ? XmlConvert.ToString(value) : "none";

    /// <summary>A size as text. "none" for no limit.</summary>
    public static string Text(long? size) => size?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "none";

    /// <summary>Names as text, the same in whatever order they come.</summary>
    public static string Text(IEnumerable<string> names) => string.Join(", ", names.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal));
}
