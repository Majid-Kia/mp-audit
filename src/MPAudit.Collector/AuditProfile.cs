using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml;
using MPAudit.Contracts;

namespace MPAudit.Collector;

/// <summary>
/// The audit profile of one product: the one reviewed file that says what is particular to its audit log. The backend
/// with the collector and the search reads it at startup. A service does not: it gets its part as
/// <see cref="SettingsFor">settings</see>, which the pipeline of the product writes.
/// </summary>
public sealed class AuditProfile
{
    private const string Schema = "audit-profile.v1.schema.json";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };

    private AuditProfile(ProfileContent content) => Content = content;

    /// <summary>The product key.</summary>
    public string Product => Content.Product.Key;

    /// <summary>The names of the services that send events.</summary>
    public IReadOnlyList<string> Producers => [.. Content.Producers.Select(producer => producer.Name)];

    /// <summary>
    /// The claim that names the tenant of a caller, for <c>AddMPCoreTenancyFromClaim</c> of MP Core. Null in a
    /// single-tenant product.
    /// </summary>
    public string? TenantClaim => Content.Tenancy.TenantClaim;

    internal ProfileContent Content { get; }

    /// <summary>The class that is kept longest. The events about legal holds are in it.</summary>
    internal string LongestClass => Content.Retention.Classes.MaxBy(entry => AuditPeriod.DaysOf(entry.Value)).Key;

    /// <summary>The JSON Schema of the file. Editors use it for hints, and this package checks the file by it.</summary>
    public static Stream OpenSchema() => typeof(AuditProfile).Assembly.GetManifestResourceStream(Schema)!;

    /// <summary>Reads and checks a file.</summary>
    /// <exception cref="AuditProfileException">Something in it is wrong. It names every value that cannot stand where it stands, or, when there is none, every part that does not fit another.</exception>
    public static AuditProfile Load(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        return Parse(File.ReadAllText(path), Path.GetFileName(path));
    }

    /// <summary>Reads and checks the text of a file.</summary>
    /// <param name="yaml">The text.</param>
    /// <param name="name">What to call it when something is wrong.</param>
    /// <exception cref="AuditProfileException">Something in it is wrong. It names every value that cannot stand where it stands, or, when there is none, every part that does not fit another.</exception>
    public static AuditProfile Parse(string yaml, string name = "audit-profile.yaml")
    {
        ArgumentNullException.ThrowIfNull(yaml);
        using var schema = JsonDocument.Parse(OpenSchema());
        var reader = new AuditProfileReader(schema.RootElement);
        var json = reader.Read(yaml);
        if (reader.Problems.Count > 0) throw new AuditProfileException(name, reader.Problems);
        var content = json.Deserialize<ProfileContent>(Json)!;
        string[] problems = [.. ProblemsOf(content)];
        return problems.Length == 0 ? new(content) : throw new AuditProfileException(name, problems);
    }

    /// <summary>
    /// The settings of one service as JSON, for the configuration of its host. <c>MPAudit:Publishing</c> fits
    /// <c>AuditPublishingOptions</c>, and <c>MPAudit:Capture</c> fits <c>AuditCaptureOptions</c> of MP Core.
    /// </summary>
    public string SettingsFor(string producer)
    {
        var service = Content.Producers.FirstOrDefault(known => known.Name == producer) ?? throw new ArgumentException($"The profile has no producer '{producer}'. It has: {string.Join(", ", Producers)}.");
        var publishing = new JsonObject { ["Product"] = Product, ["Producer"] = service.Name };
        if ((service.LocalRecords?.KeepConfirmed ?? Content.LocalRecords?.KeepConfirmed) is { } keep) publishing["KeepConfirmed"] = XmlConvert.ToTimeSpan(keep).ToString("c", CultureInfo.InvariantCulture);
        if ((service.LocalRecords?.MaxBacklogBytes ?? Content.LocalRecords?.MaxBacklogBytes) is { } most) publishing["MaxBacklogBytes"] = most;
        var capture = new JsonObject { ["DefaultRetentionClass"] = Content.Retention.Default };
        if (Content.Tenancy.DefaultTenant is { } tenant) capture["DefaultTenantId"] = tenant;
        return new JsonObject { ["MPAudit"] = new JsonObject { ["Publishing"] = publishing, ["Capture"] = capture } }.ToJsonString(Indented);
    }

    /// <summary>What the schema cannot say: parts that must fit together.</summary>
    private static IEnumerable<string> ProblemsOf(ProfileContent profile)
    {
        var (tenancy, retention) = (profile.Tenancy, profile.Retention);
        var (single, platform) = (tenancy.Mode == "single", tenancy.Mode == "multi-with-platform");
        if (single != tenancy.DefaultTenant is not null) yield return single ? "tenancy.defaultTenant is missing: mode single needs it." : "tenancy.defaultTenant is only for mode single.";
        if (single == tenancy.TenantClaim is not null) yield return single ? "tenancy.tenantClaim is not for mode single: every caller reads the one tenant." : $"tenancy.tenantClaim is missing: mode {tenancy.Mode} needs it.";
        if (platform != tenancy.PlatformScope is not null) yield return platform ? "tenancy.platformScope is missing: mode multi-with-platform needs it." : "tenancy.platformScope is only for mode multi-with-platform.";

        if (tenancy.Mode == "multi")
        {
            foreach (var (role, operations) in profile.Access.Roles)
            {
                foreach (var operation in operations.Where(operation => operation is "quarantine" or "completeness"))
                {
                    yield return $"access.roles.{role} may do '{operation}', which is about all tenants, so nobody could use it: it also needs a role of tenancy.platformScope, and mode multi-with-platform.";
                }
            }
        }

        foreach (var twice in Repeated(profile.Access.Dimensions.Select(dimension => dimension.Name))) yield return $"access.dimensions names '{twice}' twice.";
        foreach (var (name, period) in retention.Classes.Where(entry => AuditPeriod.DaysOf(entry.Value) == 0)) yield return $"retention.classes.{name} is {period}, which keeps nothing.";
        if (!retention.Classes.ContainsKey(retention.Default)) yield return $"retention.default is '{retention.Default}', which is not one of retention.classes.";
        if (IsZero(profile.HistoryPermission.Timeout)) yield return "historyPermission.timeout leaves no time to answer.";

        if (profile.IdentityEvents is { } identity)
        {
            if (identity.RetentionClass is { } identityClass && !retention.Classes.ContainsKey(identityClass)) yield return $"identityEvents.retentionClass is '{identityClass}', which is not one of retention.classes.";
            if (tenancy.Mode == "multi") yield return "identityEvents belong to no tenant, so nobody could read them: they need tenancy.mode multi-with-platform, or single.";
            if (profile.Producers.Any(producer => producer.Name == AuditIdentityEventOptions.Producer)) yield return $"producers '{AuditIdentityEventOptions.Producer}': with identityEvents this is the name of the events of the identity provider.";
        }

        if (profile.Integrity?.Batch?.MaxAge is { } age && IsZero(age)) yield return "integrity.batch.maxAge leaves no time between two batches.";
        if (profile.Integrity?.VerifyEvery is { } every && IsZero(every)) yield return "integrity.verifyEvery leaves no time between two verifications.";

        foreach (var twice in Repeated(profile.Producers.Select(producer => producer.Name))) yield return $"producers names '{twice}' twice.";
        foreach (var producer in profile.Producers)
        {
            var at = $"producers '{producer.Name}'";
            if (producer.Name == AuditHolds.Producer) yield return $"{at}: MP Audit uses this name for its own events.";
            if (!producer.Scopes.Contains("tenant")) yield return $"{at}: scopes must name tenant. A service for the platform only is not possible yet.";
            if (producer.Scopes.Contains("platform") && !platform) yield return $"{at}: the scope platform needs tenancy.mode multi-with-platform.";
            if (profile.HistoryPermission.Mode != "owner-callback")
            {
                if (producer.HistoryEndpoint is not null || producer.HistoryByRole) yield return $"{at}: historyEndpoint and historyByRole are only for historyPermission.mode owner-callback.";
            }
            else if (producer.HistoryEndpoint is null != producer.HistoryByRole)
            {
                yield return $"{at}: historyPermission.mode is owner-callback, so give either historyEndpoint or historyByRole: true.";
            }
            else if (producer.HistoryEndpoint is { } endpoint && !IsSafe(endpoint))
            {
                yield return $"{at}: historyEndpoint '{endpoint}' is not an absolute HTTPS address.";
            }
        }
    }

    private static IEnumerable<string> Repeated(IEnumerable<string> names) => names.GroupBy(name => name, StringComparer.Ordinal).Where(group => group.Count() > 1).Select(group => group.Key);

    /// <summary>The token of the caller goes there. Without encryption only on this machine.</summary>
    internal static bool IsSafe(string endpoint) => Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback));

    private static bool IsZero(string duration) => XmlConvert.ToTimeSpan(duration) == TimeSpan.Zero;
}

/// <summary>A profile that cannot be used, and why.</summary>
public sealed class AuditProfileException : Exception
{
    internal AuditProfileException(string name, IReadOnlyList<string> problems)
        : base($"The audit profile {name} is refused:{string.Concat(problems.Select(problem => Environment.NewLine + "- " + problem))}") => Problems = problems;

    /// <summary>What is wrong, one entry for each problem.</summary>
    public IReadOnlyList<string> Problems { get; }
}

// The content as the schema describes it. What a file leaves out has its default here.
internal sealed record ProfileContent(ProfileProduct Product, ProfileTenancy Tenancy, ProfileAccess Access, ProfileRetention Retention, ProfileProducer[] Producers, ProfileLegalHold? LegalHold, ProfileLocalRecords? LocalRecords, ProfileIdentityEvents? IdentityEvents, ProfileIntegrity? Integrity)
{
    public ProfileHistoryPermission HistoryPermission { get; init; } = new();
}

internal sealed record ProfileProduct(string Key);
internal sealed record ProfileTenancy(string Mode, string? TenantClaim, string? DefaultTenant, ProfilePlatformScope? PlatformScope);
internal sealed record ProfilePlatformScope(string[] ReadRoles);

internal sealed record ProfileAccess(Dictionary<string, string[]> Roles)
{
    public ProfileDimension[] Dimensions { get; init; } = [];
}

internal sealed record ProfileDimension(string Name, string Claim, string[]? Ordered, string? Unknown);

internal sealed record ProfileHistoryPermission
{
    public string Mode { get; init; } = "roles";
    public string Timeout { get; init; } = "PT2S";
}

internal sealed record ProfileRetention(Dictionary<string, string> Classes, string Default)
{
    public string Removal { get; init; } = "off";
    public string HoldRule { get; init; } = "copy-with-proof";
}

internal sealed record ProfileLegalHold(ProfileHoldRoles Roles)
{
    public int MaxEntityIds { get; init; } = 1000;
    public bool RequireReviewDate { get; init; } = true;
    public string ReleaseGrace { get; init; } = "P30D";
}

internal sealed record ProfileHoldRoles(string Request, string Approve)
{
    public string[] View { get; init; } = [];
}

internal sealed record ProfileIdentityEvents(string[] Topics, string? RetentionClass);
internal sealed record ProfileLocalRecords(string? KeepConfirmed, long? MaxBacklogBytes);

internal sealed record ProfileProducer(string Name, string[] EntityTypes, string? HistoryEndpoint, bool HistoryByRole, ProfileLocalRecords? LocalRecords)
{
    public string[] Scopes { get; init; } = ["tenant"];
}

internal sealed record ProfileIntegrity(ProfileBatch? Batch, string? VerifyEvery);

internal sealed record ProfileBatch(int? MaxEvents, string? MaxAge);
