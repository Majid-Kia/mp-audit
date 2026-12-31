using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using MPAudit.Collector;
using MPAudit.Contracts;
using MPCore.Application.Results;
using MPCore.Audit;
using MPCore.Security;
using MPCore.Security.AspNetCore;
using MPCore.Tenancy;
using MPCore.Transport.Http;
using Npgsql;

namespace MPAudit.AspNetCore;

/// <summary>Registration of the audit search.</summary>
public static class AuditApiExtensions
{
    private static readonly AuditOperations[] Operations = [.. Enum.GetValues<AuditOperations>().Where(operation => operation != AuditOperations.None)];
    private const string AnyHoldRole = "MPAudit.AnyHoldRole";

    /// <summary>
    /// Registers the audit search and its own named policies. The policies and the fallback policy of the host stay as
    /// they are. The host brings its bearer authentication and <c>AddMPCoreAuthorization</c>.
    /// </summary>
    public static IServiceCollection AddMPAuditApi(this IServiceCollection services, Action<AuditApiOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        if (services.Any(service => service.ServiceType == typeof(AuditApi))) throw new InvalidOperationException("AddMPAuditApi was called twice. A host serves the audit log of one product.");
        var options = new AuditApiOptions();
        configure(options);
        options.Validate();
        services.AddMPCoreHttpFailureHandling();
        services.Configure<AuthorizationOptions>(authorization =>
        {
            foreach (var operation in Operations)
            {
                Allow(PolicyOf(operation), options.RolesFor(operation));
            }

            // Whoever asks or approves must be able to read what it is about.
            Allow(AnyHoldRole, [.. new[] { AuditOperations.RequestHolds, AuditOperations.ApproveHolds, AuditOperations.ViewHolds }.SelectMany(options.RolesFor).Distinct()]);

            void Allow(string name, string[] roles) => authorization.AddPolicy(name, policy =>
            {
                policy.RequireAuthenticatedUser();
                if (roles.Length > 0) policy.RequireMPCoreRole(roles);
                else policy.RequireAssertion(static _ => false);
            });
        });
        services.AddSingleton(options);
        services.AddSingleton<AuditReader>();
        // The token of a caller goes to the registered address and nowhere else, so no redirect is followed.
        services.AddHttpClient(HistoryOwners.Client, client => client.MaxResponseContentBufferSize = 256 * 1024)
            .ConfigurePrimaryHttpMessageHandler(static () => new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false });
        services.AddSingleton<HistoryOwners>();
        if (options.Holds is { } holds)
        {
            services.AddSingleton(_ => new AuditHolds(holds));
            services.AddSingleton<AuditHoldApi>();
            services.AddSingleton<IHostedService, AuditHoldReviews>();
        }

        services.AddSingleton<AuditApi>();
        services.AddSingleton<IHostedService, AuditApiStartup>();
        return services;
    }

    /// <summary>
    /// Maps <c>search</c>, <c>history</c>, <c>export</c>, <c>quarantine</c>, <c>completeness</c> and, with <c>UseLegalHolds</c>,
    /// <c>legal-holds</c> under <paramref name="prefix"/>. Refuses a host that lacks a part the checks depend on.
    /// </summary>
    public static RouteGroupBuilder MapMPAudit(this IEndpointRouteBuilder endpoints, string prefix = "/v1/audit")
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        var options = Require(endpoints.ServiceProvider);
        var api = endpoints.ServiceProvider.GetRequiredService<AuditApi>();
        var group = endpoints.MapGroup(prefix).WithTags("Audit");
        group.MapGet("search", ([AsParameters] FilterParameters filter, string? limit, string? cursor, HttpContext context) => api.SearchAsync(context, filter, limit, cursor))
            .RequireAuthorization(PolicyOf(AuditOperations.Search)).Produces<AuditSearchPage>();
        group.MapGet("history", (string? producer, string? entityType, string? entityId, string? limit, string? cursor, HttpContext context) => api.HistoryAsync(context, producer, entityType, entityId, limit, cursor))
            .RequireAuthorization(PolicyOf(AuditOperations.History)).Produces<AuditHistoryPage>();
        group.MapGet("export", ([AsParameters] FilterParameters filter, string? format, HttpContext context) => api.ExportAsync(context, filter, format))
            .RequireAuthorization(PolicyOf(AuditOperations.Export)).Produces(StatusCodes.Status200OK, contentType: AuditApi.Lines, additionalContentTypes: AuditApi.Csv);
        group.MapGet("quarantine", (string? destination, string? reason, string? from, string? to, string? limit, string? cursor, HttpContext context) => api.QuarantineAsync(context, destination, reason, from, to, limit, cursor))
            .RequireAuthorization(PolicyOf(AuditOperations.Quarantine)).Produces<AuditQuarantinePage>();
        group.MapGet("quarantine/{id}", (string id, HttpContext context) => api.QuarantinedAsync(context, id))
            .RequireAuthorization(PolicyOf(AuditOperations.Quarantine)).Produces<AuditQuarantineItem>();
        group.MapGet("completeness", (Delegate)((HttpContext context) => api.CompletenessAsync(context)))
            .RequireAuthorization(PolicyOf(AuditOperations.Completeness)).Produces<AuditCompleteness>();
        if (options.Holds is null) return group;

        var holds = endpoints.ServiceProvider.GetRequiredService<AuditHoldApi>();
        var hold = group.MapGroup("legal-holds");
        hold.MapGet("", (string? state, string? reviewDue, string? limit, string? cursor, HttpContext context) => holds.ListAsync(context, state, reviewDue, limit, cursor)).RequireAuthorization(AnyHoldRole).Produces<AuditHoldPage>();
        hold.MapGet("{id}", (string id, HttpContext context) => holds.FindAsync(context, id)).RequireAuthorization(AnyHoldRole).Produces<AuditHold>();
        hold.MapGet("{id}/events", (string id, string? limit, string? cursor, HttpContext context) => holds.EventsAsync(context, id, limit, cursor)).RequireAuthorization(PolicyOf(AuditOperations.ViewHolds)).Produces<AuditSearchPage>();
        hold.MapPost("", (Delegate)((HttpContext context) => holds.RequestAsync(context))).RequireAuthorization(PolicyOf(AuditOperations.RequestHolds)).Produces<AuditHoldResult>(StatusCodes.Status201Created);
        hold.MapPost("{id}/change", (string id, HttpContext context) => holds.ChangeAsync(context, id)).RequireAuthorization(PolicyOf(AuditOperations.RequestHolds)).Produces<AuditHoldResult>();
        hold.MapPost("{id}/release", (string id, HttpContext context) => holds.ReleaseAsync(context, id)).RequireAuthorization(PolicyOf(AuditOperations.RequestHolds)).Produces<AuditHold>();
        hold.MapPost("{id}/approve", (string id, HttpContext context) => holds.DecideAsync(context, id, approve: true)).RequireAuthorization(PolicyOf(AuditOperations.ApproveHolds)).Produces<AuditHold>();
        hold.MapPost("{id}/reject", (string id, HttpContext context) => holds.DecideAsync(context, id, approve: false)).RequireAuthorization(PolicyOf(AuditOperations.ApproveHolds)).Produces<AuditHold>();
        return group;
    }

    /// <summary>The options, of a host that has every part the checks depend on.</summary>
    internal static AuditApiOptions Require(IServiceProvider services)
    {
        var known = services.GetRequiredService<IServiceProviderIsService>();
        var options = services.GetService<AuditApiOptions>() ?? throw new InvalidOperationException("The audit search is not registered: call AddMPAuditApi.");
        if (services.GetRequiredService<IOptions<AuthorizationOptions>>().Value.GetPolicy(MPCoreAuthorizationPolicies.Authenticated) is null)
        {
            throw new InvalidOperationException("The audit search needs the roles of MP Core: call AddMPCoreAuthorization.");
        }

        if (options.SingleTenantId is null && !known.IsService(typeof(ITenantContext)))
        {
            throw new InvalidOperationException("The audit search does not know the tenant of a caller: call AddMPCoreTenancyFromClaim, or set SingleTenantId.");
        }

        // Two claims for one thing: the search would show the tenant of the one the reviewed file does not name.
        if (options.TenantClaim is { } claim && services.GetRequiredService<IOptions<TenantClaimOptions>>().Value.ClaimType is var used && used != claim)
        {
            throw new InvalidOperationException($"The audit profile takes the tenant from the claim '{claim}', and this host from '{used}': call AddMPCoreTenancyFromClaim with the TenantClaim of the profile.");
        }

        if (options.RecordReads && !known.IsService(typeof(IAuditReadRecorder)))
        {
            throw new InvalidOperationException("Reads of the audit log are recorded with the business audit of the host: call AddMPCoreAudit, or set RecordReads to false.");
        }

        return options;
    }

    /// <summary>The names of the policies, for the attributes of the gRPC service.</summary>
    internal const string SearchPolicy = "MPAudit.Search", HistoryPolicy = "MPAudit.History", ExportPolicy = "MPAudit.Export";

    private static string PolicyOf(AuditOperations operation) => "MPAudit." + operation;
}

/// <summary>The endpoints. The role is checked before they run; tenant and dimensions are checked here.</summary>
internal sealed class AuditApi(AuditApiOptions options, AuditReader reader, HistoryOwners owners, ICurrentActorAccessor actors, ILogger<AuditApi> logger, AuditHolds? holds = null)
{
    public const string Lines = "application/x-ndjson", Csv = "text/csv";
    private const string Module = "Audit";

    public AuditHolds? Holds => holds;

    public Task<IResult> SearchAsync(HttpContext context, FilterParameters parameters, string? limit, string? cursor) => AnswerAsync(context, async view =>
    {
        AuditRequests.RequireKnown(context.Request.Query, [.. FilterParameters.Names, "limit", "cursor"]);
        return Json(await FindAsync(context, Asked(context), view, parameters, limit, cursor).ConfigureAwait(false));
    });

    /// <summary>The answer and its record, for every way to ask. <paramref name="asked"/> is checked already.</summary>
    public async Task<AuditSearchPage> FindAsync(HttpContext context, IReadOnlyDictionary<string, string> asked, AuditView view, FilterParameters parameters, string? limit, string? cursor)
    {
        var page = await reader.SearchAsync(view, AuditRequests.Check(parameters), AuditRequests.Limit(limit), AuditRequests.Cursor<SearchPlace>(cursor), context.RequestAborted).ConfigureAwait(false);
        await RecordAsync(context, "audit.search", page.Items.Count, asked).ConfigureAwait(false);
        return page;
    }

    public Task<IResult> HistoryAsync(HttpContext context, string? producer, string? entityType, string? entityId, string? limit, string? cursor) => AnswerAsync(context, async view =>
    {
        AuditRequests.RequireKnown(context.Request.Query, "producer", "entityType", "entityId", "limit", "cursor");
        return Json(await FollowAsync(context, Asked(context), view, producer, entityType, entityId, limit, cursor).ConfigureAwait(false));
    });

    /// <summary>As <see cref="FindAsync"/>, for the history of a record.</summary>
    public async Task<AuditHistoryPage> FollowAsync(HttpContext context, IReadOnlyDictionary<string, string> asked, AuditView view, string? producer, string? entityType, string? entityId, string? limit, string? cursor)
    {
        // The producer is part of the question: two services may each have a type of the same name.
        var (owner, type, id) = (Required(nameof(producer), producer), Required(nameof(entityType), entityType), Required(nameof(entityId), entityId));
        var (most, after) = (AuditRequests.Limit(limit), AuditRequests.Cursor<HistoryPlace>(cursor));
        // Before the log is read, so that the answer does not tell whether it holds anything about the record.
        var (verdict, visible) = await owners.AskAsync(context, owner, type, id).ConfigureAwait(false);
        if (verdict == HistoryOwners.Verdict.Denied) throw Refused("HISTORY_DENIED", ErrorCategory.Forbidden);
        if (verdict != HistoryOwners.Verdict.Allowed) throw Refused("HISTORY_OWNER_UNAVAILABLE", ErrorCategory.DependencyUnavailable);
        var page = await reader.HistoryAsync(view, owner, type, id, most, after, context.RequestAborted).ConfigureAwait(false);
        if (visible is not null) page = page with { Items = [.. page.Items.Select(item => HistoryOwners.Reduce(item, visible))] };
        await RecordAsync(context, "audit.history", page.Items.Count, asked).ConfigureAwait(false);
        return page;
    }

    public Task<IResult> QuarantineAsync(HttpContext context, string? destination, string? reason, string? from, string? to, string? limit, string? cursor) => PlatformAsync(context, async () =>
    {
        AuditRequests.RequireKnown(context.Request.Query, "destination", "reason", "from", "to", "limit", "cursor");
        var before = cursor is null ? (long?)null : long.TryParse(cursor, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var place) ? place : throw new InvalidAuditRequestException("cursor", "INVALID_VALUE");
        var (start, end) = AuditRequests.Period(from, to);
        var page = await reader.QuarantineAsync(destination, reason, start, end, before, AuditRequests.Limit(limit), context.RequestAborted).ConfigureAwait(false);
        await RecordAsync(context, "audit.quarantine", page.Items.Count).ConfigureAwait(false);
        return Json(page);
    });

    public Task<IResult> QuarantinedAsync(HttpContext context, string id) => PlatformAsync(context, async () =>
    {
        AuditRequests.RequireKnown(context.Request.Query);
        var item = long.TryParse(id, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var number) ? await reader.QuarantinedAsync(number, context.RequestAborted).ConfigureAwait(false) : null;
        if (item is null) return Failure("MESSAGE_NOT_FOUND", ErrorCategory.NotFound);
        await RecordAsync(context, "audit.quarantine", 1).ConfigureAwait(false);
        return Json(item);
    });

    public Task<IResult> CompletenessAsync(HttpContext context) => PlatformAsync(context, async () =>
    {
        AuditRequests.RequireKnown(context.Request.Query);
        var answer = await reader.CompletenessAsync(context.RequestAborted).ConfigureAwait(false);
        await RecordAsync(context, "audit.completeness", answer.Producers.Count).ConfigureAwait(false);
        return Json(answer);
    });

    /// <summary>
    /// For what is not separated by tenant: a service serves them all, and a refused message may belong to any of them,
    /// whatever it says. So a tenant's own auditor does not see it.
    /// </summary>
    private Task<IResult> PlatformAsync(HttpContext context, Func<Task<IResult>> answer) => AnswerAsync(context, view =>
        options.SingleTenantId is not null || view.Scopes.Contains("platform") ? answer() : Task.FromResult(Failure("PLATFORM_ROLE_REQUIRED", ErrorCategory.Forbidden)));

    public Task<IResult> ExportAsync(HttpContext context, FilterParameters parameters, string? format) => AnswerAsync(context, async view =>
    {
        AuditRequests.RequireKnown(context.Request.Query, [.. FilterParameters.Names, "format"]);
        if (format is not (null or "ndjson" or "csv")) throw new InvalidAuditRequestException("format", "INVALID_VALUE");
        var (export, attempt) = await OpenAsync(context, Asked(context), view, parameters).ConfigureAwait(false);
        return new ExportResult(this, export, attempt, format == "csv");
    });

    /// <summary>Opens an export and records it, committed before the first byte leaves. Give it to <see cref="SendAsync"/>.</summary>
    public async Task<(AuditReader.Export Export, AuditReadAttempt? Attempt)> OpenAsync(HttpContext context, IReadOnlyDictionary<string, string> asked, AuditView view, FilterParameters parameters)
    {
        var filter = AuditRequests.Check(parameters);
        _ = Required("from", parameters.From);
        _ = Required("to", parameters.To);
        var export = await reader.ExportAsync(view, filter, context.RequestAborted).ConfigureAwait(false) ?? throw Refused("EXPORT_TOO_LARGE", ErrorCategory.Precondition);
        try
        {
            return (export, await StartAsync(context, export.Count, asked).ConfigureAwait(false));
        }
        catch
        {
            await export.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Sends an export event by event, and records how it ended. False when it broke off: the caller must not close the answer in order then.</summary>
    public async Task<bool> SendAsync(HttpContext context, AuditReader.Export export, AuditReadAttempt? attempt, Func<string, Task> send, Func<Task>? last = null)
    {
        await using var owned = export.ConfigureAwait(false);
        long sent = 0;
        try
        {
            await foreach (var line in export.LinesAsync(context.RequestAborted).ConfigureAwait(false))
            {
                await send(line).ConfigureAwait(false);
                sent++;
            }

            if (last is not null) await last().ConfigureAwait(false);
            await CompleteAsync(context, attempt, AuditOutcome.Succeeded, sent).ConfigureAwait(false);
            return true;
        }
        catch (Exception exception)
        {
            logger.LogError(exception, "An export of the audit log broke off after {Sent} of {Count} events.", sent, export.Count);
            await CompleteAsync(context, attempt, AuditOutcome.Failed, sent).ConfigureAwait(false);
            return false;
        }
    }

    public async Task<IResult> AnswerAsync(HttpContext context, Func<AuditView, Task<IResult>> answer)
    {
        context.Response.Headers.CacheControl = "no-store";
        try
        {
            return await GuardAsync(context, answer).ConfigureAwait(false);
        }
        catch (ResultFailureException refused)
        {
            return Result.FromFailure(refused.Failure).ToHttpResult();
        }
    }

    /// <summary>Runs <paramref name="answer"/> with what the caller may see. Whatever is not a defect comes out as a <see cref="ResultFailureException"/>.</summary>
    public async Task<T> GuardAsync<T>(HttpContext context, Func<AuditView, Task<T>> answer)
    {
        if (ViewOf(context) is not { } view) throw Refused("NO_READABLE_SCOPE", ErrorCategory.Forbidden);
        try
        {
            return await answer(view).ConfigureAwait(false);
        }
        catch (InvalidAuditRequestException invalid)
        {
            throw new ResultFailureException(invalid.ToFailure());
        }
        catch (PostgresException exception) when (exception.SqlState == PostgresErrorCodes.QueryCanceled)
        {
            throw Refused("QUERY_TOO_SLOW", ErrorCategory.Deadline);
        }
        catch (NpgsqlException exception) when (IsAway(exception))
        {
            logger.LogError(exception, "The audit database does not answer.");
            throw Refused("AUDIT_DATABASE_UNAVAILABLE", ErrorCategory.DependencyUnavailable);
        }
        catch (AuditCapacityExceededException)
        {
            // Not logged for each request: whoever keeps the limit has said it once.
            throw Refused("AUDIT_BACKLOG_FULL", ErrorCategory.DependencyUnavailable);
        }
    }

    /// <summary>No connection, or PostgreSQL shuts down, starts or takes no more connections. Any other error is a defect and stays one.</summary>
    private static bool IsAway(NpgsqlException exception) => exception is not PostgresException { SqlState: var state } || state is
        PostgresErrorCodes.AdminShutdown or PostgresErrorCodes.CannotConnectNow or PostgresErrorCodes.ObjectNotInPrerequisiteState or PostgresErrorCodes.TooManyConnections;

    /// <summary>Null when the caller has no scope to read: no tenant, and no role for the platform.</summary>
    private AuditView? ViewOf(HttpContext context)
    {
        List<string> scopes = [];
        if (TenantOf(context) is { } tenant) scopes.Add("tenant:" + tenant);
        if (options.PlatformRoles.Any(actors.Current.HasRole)) scopes.Add("platform");
        return scopes.Count == 0 ? null : new([.. scopes],
            [.. options.Dimensions.Select(dimension => (dimension, dimension.Visible(context.User.FindAll(dimension.Claim).Select(claim => claim.Value))))]);
    }

    private string? TenantOf(HttpContext context)
    {
        if (options.SingleTenantId is { } only) return only;
        // MP Core cannot store a record of a longer one, so no event has it and no read by it could be recorded.
        return context.RequestServices.GetRequiredService<ITenantContext>().TenantId is { Length: <= TenantHeader.MaximumLength } tenant && !string.IsNullOrWhiteSpace(tenant) ? tenant : null;
    }

    /// <summary>Records a read, then lets its data go. A failure leaves the caller without data.</summary>
    public async Task RecordAsync(HttpContext context, string action, long count, IReadOnlyDictionary<string, string>? asked = null)
    {
        if (!options.RecordReads) return;
        using var scope = PlatformScope(context);
        await context.RequestServices.GetRequiredService<IAuditReadRecorder>().RecordReadAsync(Module, action, metadata: Described(asked ?? Asked(context), count), cancellationToken: context.RequestAborted).ConfigureAwait(false);
    }

    private async Task<AuditReadAttempt?> StartAsync(HttpContext context, long count, IReadOnlyDictionary<string, string> asked)
    {
        if (!options.RecordReads) return null;
        using var scope = PlatformScope(context);
        return await context.RequestServices.GetRequiredService<IAuditReadRecorder>().StartReadAsync(Module, "audit.export", metadata: Described(asked, count), cancellationToken: context.RequestAborted).ConfigureAwait(false);
    }

    private async Task CompleteAsync(HttpContext context, AuditReadAttempt? attempt, AuditOutcome outcome, long sent)
    {
        if (attempt is null) return;
        using var scope = PlatformScope(context);
        // Not cancelled with the request: that a receiver went away is what must be recorded.
        await context.RequestServices.GetRequiredService<IAuditReadRecorder>().CompleteReadAsync(attempt, outcome,
            outcome == AuditOutcome.Succeeded ? null : new AuditFailure("mpaudit", "EXPORT_INTERRUPTED"),
            new Dictionary<string, string> { ["events"] = sent.ToString(System.Globalization.CultureInfo.InvariantCulture) }, CancellationToken.None).ConfigureAwait(false);
    }

    /// <summary>A reader without a tenant reads the platform, and MP Core must be told so: it refuses a record that belongs nowhere.</summary>
    private IDisposable? PlatformScope(HttpContext context) => TenantOf(context) is null ? AuditPlatformScope.Enter() : null;

    /// <summary>What was asked over HTTP: "query.name" and "path.name". Without the place a page begins, which says nothing to a person.</summary>
    private static Dictionary<string, string> Asked(HttpContext context)
    {
        var asked = context.Request.Query.Where(parameter => !parameter.Key.Equals("cursor", StringComparison.OrdinalIgnoreCase))
            .ToDictionary(parameter => "query." + parameter.Key, parameter => parameter.Value.ToString());
        foreach (var (name, value) in context.Request.RouteValues) asked["path." + name] = value?.ToString() ?? "";
        return asked;
    }

    /// <summary>
    /// What was asked, and how much was returned. The record that was looked at is described here and not as the entity
    /// of the event: the collector accepts from a producer only the entity types it owns.
    /// </summary>
    private static Dictionary<string, string> Described(IReadOnlyDictionary<string, string> asked, long count) =>
        new(asked) { ["events"] = count.ToString(System.Globalization.CultureInfo.InvariantCulture) };

    private static string Required(string name, string? value) => value ?? throw new InvalidAuditRequestException(name, "REQUIRED");

    /// <summary>With settings of its own: those of the host must not change the contract.</summary>
    public static IResult Json<T>(T page) => Results.Json(page, JsonSerializerOptions.Default);

    public static IResult Failure(string code, ErrorCategory category) => Result.FromFailure(Refused(code, category).Failure).ToHttpResult();

    private static ResultFailureException Refused(string code, ErrorCategory category) =>
        new(new FailureDescriptor(new ErrorIdentity("mpaudit", code), category, new FailureMessageDescriptor("mpaudit." + code.ToLowerInvariant())));

    /// <summary>
    /// Sends an export line by line. When it breaks off, the connection is cut and not closed in order, because a file
    /// that ends early looks like a complete one.
    /// </summary>
    private sealed class ExportResult(AuditApi api, AuditReader.Export export, AuditReadAttempt? attempt, bool csv) : IResult
    {
        public async Task ExecuteAsync(HttpContext context)
        {
            var response = context.Response;
            response.ContentType = csv ? Csv + "; charset=utf-8" : Lines;
            response.Headers.ContentDisposition = $"attachment; filename=\"audit.{(csv ? "csv" : "ndjson")}\"";
            var header = csv ? AuditCsv.Header + "\r\n" : "";
            var whole = await api.SendAsync(context, export, attempt, line => WriteAsync(csv ? AuditCsv.Row(JsonSerializer.Deserialize<AuditEvent>(line)!) + "\r\n" : line + "\n"), async () =>
            {
                // Of an export without an event.
                await WriteAsync("").ConfigureAwait(false);
                await response.Body.FlushAsync(context.RequestAborted).ConfigureAwait(false);
            }).ConfigureAwait(false);

            async Task WriteAsync(string text)
            {
                await response.WriteAsync(header + text, Encoding.UTF8, context.RequestAborted).ConfigureAwait(false);
                header = "";
            }

            if (!whole) context.Abort();
        }
    }
}

/// <summary>Checks the audit database before the host takes requests.</summary>
internal sealed class AuditApiStartup(AuditReader reader, ILogger<AuditApiStartup> logger, AuditHolds? holds = null) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            await reader.RequireSchemaAsync(cancellationToken).ConfigureAwait(false);
            if (holds is not null) await holds.RequireDatabaseAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (NpgsqlException exception)
        {
            // The host may be a business backend, which must not depend on the audit database.
            logger.LogError(exception, "The audit database does not answer. Until it does, the audit search does not either.");
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
