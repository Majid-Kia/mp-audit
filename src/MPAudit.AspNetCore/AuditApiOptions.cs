namespace MPAudit.AspNetCore;

/// <summary>What a role may do with the audit log.</summary>
[Flags]
public enum AuditOperations
{
    /// <summary>Nothing.</summary>
    None = 0,
    /// <summary>Search the events.</summary>
    Search = 1,
    /// <summary>Read the history of one record.</summary>
    History = 2,
    /// <summary>Download many events at once.</summary>
    Export = 4,
}

/// <summary>Who may read what in the audit log of one product. Nobody may read anything until a role is allowed to.</summary>
public sealed class AuditApiOptions
{
    private readonly Dictionary<string, AuditOperations> _roles = new(StringComparer.Ordinal);
    private readonly List<AuditDimension> _dimensions = [];

    /// <summary>
    /// The audit database, with the database user that <c>AuditDatabase.MigrateAsync</c> got as <c>readerRole</c>.
    /// The owner of the tables does not work: PostgreSQL does not separate the tenants for it. Required.
    /// </summary>
    public string ConnectionString { get; set; } = "";

    /// <summary>
    /// For a single-tenant product: its tenant, and every caller reads that one. Null for a multi-tenant product,
    /// where a caller reads the tenant MP Core finds for the request.
    /// </summary>
    public string? SingleTenantId { get; set; }

    /// <summary>The roles that also see events of the platform, which belong to no tenant. They need an operation as well.</summary>
    public ISet<string> PlatformRoles { get; } = new HashSet<string>(StringComparer.Ordinal);

    /// <summary>
    /// Whether each search, history and export is itself recorded, before any data is returned. On by default. It uses
    /// the business audit of the host (<c>AddMPCoreAudit</c>), under the module <c>Audit</c>. The record reaches the
    /// audit log when the host is a producer too. In a single-tenant product that audit needs its <c>DefaultTenantId</c>.
    /// </summary>
    public bool RecordReads { get; set; } = true;

    /// <summary>How long a search or a history may take in the database.</summary>
    public TimeSpan QueryTimeout { get; set; } = TimeSpan.FromSeconds(15);

    /// <summary>How long an export may take, the time its receiver needs included.</summary>
    public TimeSpan ExportTimeout { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>The most events one export may hold. A larger one is refused, never cut off.</summary>
    public int MaxExportEvents { get; set; } = 100_000;

    internal IReadOnlyList<AuditDimension> Dimensions => _dimensions;

    /// <summary>Allows a role to do something. The name is a normalized role of MP Core. Repeated calls add up.</summary>
    public AuditApiOptions AllowRole(string role, AuditOperations operations)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(role);
        _roles[role] = _roles.GetValueOrDefault(role) | operations;
        return this;
    }

    /// <summary>
    /// Narrows what a caller sees by an access dimension, such as a city: an event is visible when its value is among
    /// the values of the claim in the caller's token. With several dimensions all of them must agree.
    /// </summary>
    /// <param name="name">The name of the dimension in the event, as the resolver of the product fills it.</param>
    /// <param name="claim">The claim with the caller's values. A caller without it sees no event that has a value.</param>
    /// <param name="showUnknown">Whether an event without a value is visible. Hidden by default.</param>
    public AuditApiOptions AddDimension(string name, string claim, bool showUnknown = false) => Add(new(name, claim, showUnknown, null));

    /// <summary>
    /// Like <see cref="AddDimension"/>, for values with an order, such as a classification: the claim holds the
    /// caller's level, and an event is visible at that level and below. A value that is not in the list is never visible.
    /// </summary>
    /// <param name="name">The name of the dimension in the event.</param>
    /// <param name="claim">The claim with the caller's level.</param>
    /// <param name="levels">All levels, lowest first.</param>
    /// <param name="showUnknown">Whether an event without a value is visible. Hidden by default.</param>
    public AuditApiOptions AddOrderedDimension(string name, string claim, IEnumerable<string> levels, bool showUnknown = false)
    {
        string[] order = [.. levels];
        if (order.Length == 0 || order.Distinct(StringComparer.Ordinal).Count() != order.Length) throw new ArgumentException("The levels are empty or repeat.", nameof(levels));
        return Add(new(name, claim, showUnknown, order));
    }

    internal string[] RolesFor(AuditOperations operation) => [.. _roles.Where(role => role.Value.HasFlag(operation)).Select(role => role.Key)];

    internal void Validate()
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ConnectionString);
        if (SingleTenantId is not null) ArgumentException.ThrowIfNullOrWhiteSpace(SingleTenantId);
        ArgumentOutOfRangeException.ThrowIfLessThan(QueryTimeout, TimeSpan.FromMilliseconds(1));
        ArgumentOutOfRangeException.ThrowIfLessThan(ExportTimeout, TimeSpan.FromMilliseconds(1));
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxExportEvents, 1);
        if (_roles.Values.All(operations => operations == AuditOperations.None)) throw new InvalidOperationException("No role may read the audit log: call AllowRole.");
    }

    private AuditApiOptions Add(AuditDimension dimension)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dimension.Name);
        ArgumentException.ThrowIfNullOrWhiteSpace(dimension.Claim);
        if (_dimensions.Exists(known => known.Name == dimension.Name)) throw new ArgumentException($"The dimension '{dimension.Name}' is added twice.");
        _dimensions.Add(dimension);
        return this;
    }
}

internal sealed record AuditDimension(string Name, string Claim, bool ShowUnknown, string[]? Levels)
{
    /// <summary>The values of an event a caller with these claims may see.</summary>
    public string[] Visible(IEnumerable<string> claims)
    {
        if (Levels is null) return [.. claims];
        var highest = claims.Select(claim => Array.IndexOf(Levels, claim)).DefaultIfEmpty(-1).Max();
        return Levels[..(highest + 1)];
    }
}
