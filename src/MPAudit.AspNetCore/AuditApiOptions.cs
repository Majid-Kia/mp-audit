using System.Xml;
using MPAudit.Collector;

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
    /// <summary>
    /// Read the messages the collector refused. They may hold data of any tenant, so in a multi-tenant product the
    /// caller also needs one of the <see cref="AuditApiOptions.PlatformRoles"/>.
    /// </summary>
    Quarantine = 8,
    /// <summary>Ask for a legal hold, for a change of one, or for its release.</summary>
    RequestHolds = 16,
    /// <summary>Approve or reject what somebody else asked for.</summary>
    ApproveHolds = 32,
    /// <summary>See legal holds and the events they cover.</summary>
    ViewHolds = 64,
    /// <summary>
    /// See whether everything the services sent has arrived. That is about the whole product, so in a multi-tenant product
    /// the caller also needs one of the <see cref="AuditApiOptions.PlatformRoles"/>.
    /// </summary>
    Completeness = 128,
}

/// <summary>Who may read what in the audit log of one product. Nobody may read anything until a role is allowed to.</summary>
public sealed class AuditApiOptions
{
    private readonly Dictionary<string, AuditOperations> _roles = new(StringComparer.Ordinal);
    private readonly List<AuditDimension> _dimensions = [];
    private readonly Dictionary<string, Uri?> _historyOwners = new(StringComparer.Ordinal);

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

    /// <summary>How long the owner of a record may take to say who sees its history. Then the history stays closed.</summary>
    public TimeSpan HistoryOwnerTimeout { get; set; } = TimeSpan.FromSeconds(2);

    internal IReadOnlyList<AuditDimension> Dimensions => _dimensions;
    internal IReadOnlyDictionary<string, Uri?> HistoryOwners => _historyOwners;
    internal AuditHoldOptions? Holds { get; private set; }

    /// <summary>The claim the profile names for the tenant. The host has to use the same.</summary>
    internal string? TenantClaim { get; private set; }

    /// <summary>
    /// Takes the tenancy, the roles, the access dimensions, who decides about a history, and the legal holds from the
    /// audit profile. What code adds comes on top. The connection strings are not in the profile: set
    /// <see cref="ConnectionString"/> and, when the profile has legal holds, theirs with <see cref="UseLegalHolds"/>.
    /// </summary>
    public AuditApiOptions UseProfile(AuditProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        var content = profile.Content;
        (SingleTenantId, TenantClaim) = (content.Tenancy.DefaultTenant, content.Tenancy.TenantClaim);
        PlatformRoles.UnionWith(content.Tenancy.PlatformScope?.ReadRoles ?? []);
        foreach (var (role, operations) in content.Access.Roles)
        {
            foreach (var operation in operations) AllowRole(role, Enum.Parse<AuditOperations>(operation, ignoreCase: true));
        }

        foreach (var dimension in content.Access.Dimensions)
        {
            if (dimension.Ordered is { } levels) AddOrderedDimension(dimension.Name, dimension.Claim, levels, dimension.Unknown == "show");
            else AddDimension(dimension.Name, dimension.Claim, dimension.Unknown == "show");
        }

        if (content.HistoryPermission.Mode == "owner-callback")
        {
            HistoryOwnerTimeout = XmlConvert.ToTimeSpan(content.HistoryPermission.Timeout);
            foreach (var producer in content.Producers) AddOwner(producer.Name, producer.HistoryEndpoint is { } endpoint ? new Uri(endpoint) : null);
            // No service owns a legal hold. Without this the history of one would be closed.
            if (content.LegalHold is not null) HistoryByRoleOnly(AuditHolds.Producer);
        }

        if (content.LegalHold is not { } hold) return this;
        AllowRole(hold.Roles.Request, AuditOperations.RequestHolds).AllowRole(hold.Roles.Approve, AuditOperations.ApproveHolds);
        foreach (var role in hold.Roles.View) AllowRole(role, AuditOperations.ViewHolds);
        return UseLegalHolds(holds => (holds.Product, holds.RetentionClass, holds.MaxEntityIds, holds.RequireReviewDate) = (profile.Product, profile.LongestClass, hold.MaxEntityIds, hold.RequireReviewDate));
    }

    /// <summary>Allows a role to do something. The name is a normalized role of MP Core. Repeated calls add up.</summary>
    public AuditApiOptions AllowRole(string role, AuditOperations operations)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(role);
        _roles[role] = _roles.GetValueOrDefault(role) | operations;
        return this;
    }

    /// <summary>
    /// Asks the service that owns a record before its history is shown: an <c>AuditHistoryQuestion</c> is posted to
    /// <paramref name="endpoint"/> with the bearer token of the caller, and an <c>AuditHistoryAnswer</c> comes back.
    /// Once one producer has an owner, the history of a producer that is not named here is closed.
    /// </summary>
    /// <remarks>
    /// A search and an export do not ask the owner, and they hold the same events. Give a role that the owner is to
    /// limit <see cref="AuditOperations.History"/> only.
    /// </remarks>
    /// <param name="producer">The service, by its name in the audit log.</param>
    /// <param name="endpoint">HTTPS, because the token of the caller goes there. HTTP only on this machine.</param>
    public AuditApiOptions AskHistoryOwner(string producer, Uri endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (!endpoint.IsAbsoluteUri || (endpoint.Scheme != Uri.UriSchemeHttps && !(endpoint.Scheme == Uri.UriSchemeHttp && endpoint.IsLoopback)))
        {
            throw new ArgumentException($"'{endpoint}' is not an absolute HTTPS address.", nameof(endpoint));
        }

        return AddOwner(producer, endpoint);
    }

    /// <summary>For a producer without such an endpoint, next to others that have one: the role alone decides.</summary>
    public AuditApiOptions HistoryByRoleOnly(string producer) => AddOwner(producer, null);

    /// <summary>
    /// Serves legal holds under <c>legal-holds</c>. Needs roles that may <see cref="AuditOperations.RequestHolds"/> and
    /// <see cref="AuditOperations.ApproveHolds"/>. Whoever asks and whoever approves are always two people.
    /// </summary>
    public AuditApiOptions UseLegalHolds(Action<AuditHoldOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(configure);
        configure(Holds ??= new());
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
        ArgumentOutOfRangeException.ThrowIfLessThan(HistoryOwnerTimeout, TimeSpan.FromMilliseconds(1));
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxExportEvents, 1);
        Holds?.Validate();
        const AuditOperations HoldOperations = AuditOperations.RequestHolds | AuditOperations.ApproveHolds | AuditOperations.ViewHolds;
        if (Holds is null && _roles.Values.Any(operations => (operations & HoldOperations) != 0)) throw new InvalidOperationException("A role may work with legal holds, but they are not set up: call UseLegalHolds.");
        if (Holds is not null && (RolesFor(AuditOperations.RequestHolds).Length == 0 || RolesFor(AuditOperations.ApproveHolds).Length == 0)) throw new InvalidOperationException("Legal holds need a role that asks for them and a role that approves them: call AllowRole.");
        if (_roles.Values.All(operations => operations == AuditOperations.None)) throw new InvalidOperationException("No role may read the audit log: call AllowRole.");
    }

    private AuditApiOptions AddOwner(string producer, Uri? endpoint)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(producer);
        if (!_historyOwners.TryAdd(producer, endpoint)) throw new ArgumentException($"The producer '{producer}' is named twice.", nameof(producer));
        return this;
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
