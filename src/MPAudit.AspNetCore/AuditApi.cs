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
    private static readonly AuditOperations[] Operations = [AuditOperations.Search, AuditOperations.History, AuditOperations.Export];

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
                var roles = options.RolesFor(operation);
                authorization.AddPolicy(PolicyOf(operation), policy =>
                {
                    policy.RequireAuthenticatedUser();
                    if (roles.Length > 0) policy.RequireMPCoreRole(roles);
                    else policy.RequireAssertion(static _ => false);
                });
            }
        });
        services.AddSingleton(options);
        services.AddSingleton<AuditReader>();
        services.AddSingleton<AuditApi>();
        services.AddSingleton<IHostedService, AuditApiStartup>();
        return services;
    }

    /// <summary>
    /// Maps <c>GET search</c>, <c>GET history</c> and <c>GET export</c> under <paramref name="prefix"/>. Refuses a host
    /// that lacks a part the checks depend on.
    /// </summary>
    public static RouteGroupBuilder MapMPAudit(this IEndpointRouteBuilder endpoints, string prefix = "/v1/audit")
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        var known = endpoints.ServiceProvider.GetRequiredService<IServiceProviderIsService>();
        var options = endpoints.ServiceProvider.GetService<AuditApiOptions>() ?? throw new InvalidOperationException("MapMPAudit needs AddMPAuditApi.");
        if (endpoints.ServiceProvider.GetRequiredService<IOptions<AuthorizationOptions>>().Value.GetPolicy(MPCoreAuthorizationPolicies.Authenticated) is null)
        {
            throw new InvalidOperationException("The audit search needs the roles of MP Core: call AddMPCoreAuthorization.");
        }

        if (options.SingleTenantId is null && !known.IsService(typeof(ITenantContext)))
        {
            throw new InvalidOperationException("The audit search does not know the tenant of a caller: call AddMPCoreTenancyFromClaim, or set SingleTenantId.");
        }

        if (options.RecordReads && !known.IsService(typeof(IAuditReadRecorder)))
        {
            throw new InvalidOperationException("Reads of the audit log are recorded with the business audit of the host: call AddMPCoreAudit, or set RecordReads to false.");
        }

        var api = endpoints.ServiceProvider.GetRequiredService<AuditApi>();
        var group = endpoints.MapGroup(prefix).WithTags("Audit");
        group.MapGet("search", ([AsParameters] FilterParameters filter, string? limit, string? cursor, HttpContext context) => api.SearchAsync(context, filter, limit, cursor))
            .RequireAuthorization(PolicyOf(AuditOperations.Search)).Produces<AuditSearchPage>();
        group.MapGet("history", (string? producer, string? entityType, string? entityId, string? limit, string? cursor, HttpContext context) => api.HistoryAsync(context, producer, entityType, entityId, limit, cursor))
            .RequireAuthorization(PolicyOf(AuditOperations.History)).Produces<AuditHistoryPage>();
        group.MapGet("export", ([AsParameters] FilterParameters filter, HttpContext context) => api.ExportAsync(context, filter))
            .RequireAuthorization(PolicyOf(AuditOperations.Export)).Produces(StatusCodes.Status200OK, contentType: AuditApi.Lines);
        return group;
    }

    private static string PolicyOf(AuditOperations operation) => "MPAudit." + operation;
}

/// <summary>The endpoints. The role is checked before they run; tenant and dimensions are checked here.</summary>
internal sealed class AuditApi(AuditApiOptions options, AuditReader reader, ICurrentActorAccessor actors, ILogger<AuditApi> logger)
{
    public const string Lines = "application/x-ndjson";
    private const string Module = "Audit";

    public Task<IResult> SearchAsync(HttpContext context, FilterParameters parameters, string? limit, string? cursor) => AnswerAsync(context, async view =>
    {
        AuditRequests.RequireKnown(context.Request.Query, [.. FilterParameters.Names, "limit", "cursor"]);
        var page = await reader.SearchAsync(view, AuditRequests.Check(parameters), AuditRequests.Limit(limit), AuditRequests.Cursor<SearchPlace>(cursor), context.RequestAborted).ConfigureAwait(false);
        await RecordAsync(context, "audit.search", page.Items.Count).ConfigureAwait(false);
        return Json(page);
    });

    public Task<IResult> HistoryAsync(HttpContext context, string? producer, string? entityType, string? entityId, string? limit, string? cursor) => AnswerAsync(context, async view =>
    {
        AuditRequests.RequireKnown(context.Request.Query, "producer", "entityType", "entityId", "limit", "cursor");
        // The producer is part of the question: two services may each have a type of the same name.
        var page = await reader.HistoryAsync(view, Required(nameof(producer), producer), Required(nameof(entityType), entityType), Required(nameof(entityId), entityId),
            AuditRequests.Limit(limit), AuditRequests.Cursor<HistoryPlace>(cursor), context.RequestAborted).ConfigureAwait(false);
        await RecordAsync(context, "audit.history", page.Items.Count).ConfigureAwait(false);
        return Json(page);
    });

    public Task<IResult> ExportAsync(HttpContext context, FilterParameters parameters) => AnswerAsync(context, async view =>
    {
        AuditRequests.RequireKnown(context.Request.Query, FilterParameters.Names);
        var filter = AuditRequests.Check(parameters);
        _ = Required("from", parameters.From);
        _ = Required("to", parameters.To);
        var export = await reader.ExportAsync(view, filter, context.RequestAborted).ConfigureAwait(false);
        if (export is null) return Failure("EXPORT_TOO_LARGE", ErrorCategory.Precondition);
        try
        {
            // Committed before the first byte leaves.
            var attempt = await StartAsync(context, export.Count).ConfigureAwait(false);
            return new ExportResult(this, export, attempt);
        }
        catch
        {
            await export.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    });

    private async Task<IResult> AnswerAsync(HttpContext context, Func<AuditView, Task<IResult>> answer)
    {
        context.Response.Headers.CacheControl = "no-store";
        if (ViewOf(context) is not { } view) return Failure("NO_READABLE_SCOPE", ErrorCategory.Forbidden);
        try
        {
            return await answer(view).ConfigureAwait(false);
        }
        catch (InvalidAuditRequestException invalid)
        {
            return invalid.ToResult().ToHttpResult();
        }
        catch (PostgresException exception) when (exception.SqlState == PostgresErrorCodes.QueryCanceled)
        {
            return Failure("QUERY_TOO_SLOW", ErrorCategory.Deadline);
        }
        catch (NpgsqlException exception) when (IsAway(exception))
        {
            logger.LogError(exception, "The audit database does not answer.");
            return Failure("AUDIT_DATABASE_UNAVAILABLE", ErrorCategory.DependencyUnavailable);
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
        var tenant = options.SingleTenantId ?? context.RequestServices.GetRequiredService<ITenantContext>().TenantId;
        return string.IsNullOrWhiteSpace(tenant) ? null : tenant;
    }

    /// <summary>Records a read, then lets its data go. A failure leaves the caller without data.</summary>
    private async Task RecordAsync(HttpContext context, string action, long count)
    {
        if (!options.RecordReads) return;
        using var scope = PlatformScope(context);
        await context.RequestServices.GetRequiredService<IAuditReadRecorder>().RecordReadAsync(Module, action, metadata: Described(context, count), cancellationToken: context.RequestAborted).ConfigureAwait(false);
    }

    private async Task<AuditReadAttempt?> StartAsync(HttpContext context, long count)
    {
        if (!options.RecordReads) return null;
        using var scope = PlatformScope(context);
        return await context.RequestServices.GetRequiredService<IAuditReadRecorder>().StartReadAsync(Module, "audit.export", metadata: Described(context, count), cancellationToken: context.RequestAborted).ConfigureAwait(false);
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

    /// <summary>
    /// What was asked, and how much was returned. The record that was looked at is described here and not as the entity
    /// of the event: the collector accepts from a producer only the entity types it owns.
    /// </summary>
    private static Dictionary<string, string> Described(HttpContext context, long count)
    {
        var asked = context.Request.Query.Where(parameter => !parameter.Key.Equals("cursor", StringComparison.OrdinalIgnoreCase))
            .ToDictionary(parameter => "query." + parameter.Key, parameter => parameter.Value.ToString());
        asked["events"] = count.ToString(System.Globalization.CultureInfo.InvariantCulture);
        return asked;
    }

    private static string Required(string name, string? value) => value ?? throw new InvalidAuditRequestException(name, "REQUIRED");

    /// <summary>With settings of its own: those of the host must not change the contract.</summary>
    private static IResult Json<T>(T page) => Results.Json(page, JsonSerializerOptions.Default);

    private static IResult Failure(string code, ErrorCategory category) =>
        Result.FromFailure(new FailureDescriptor(new ErrorIdentity("mpaudit", code), category, new FailureMessageDescriptor("mpaudit." + code.ToLowerInvariant()))).ToHttpResult();

    /// <summary>
    /// Sends an export line by line. When it breaks off, the connection is cut and not closed in order, because a file
    /// that ends early looks like a complete one.
    /// </summary>
    private sealed class ExportResult(AuditApi api, AuditReader.Export export, AuditReadAttempt? attempt) : IResult
    {
        public async Task ExecuteAsync(HttpContext context)
        {
            await using var owned = export.ConfigureAwait(false);
            long sent = 0;
            try
            {
                context.Response.ContentType = Lines;
                context.Response.Headers.ContentDisposition = "attachment; filename=\"audit.ndjson\"";
                await foreach (var line in export.LinesAsync(context.RequestAborted).ConfigureAwait(false))
                {
                    await context.Response.WriteAsync(line + "\n", Encoding.UTF8, context.RequestAborted).ConfigureAwait(false);
                    sent++;
                }

                await context.Response.Body.FlushAsync(context.RequestAborted).ConfigureAwait(false);
                await api.CompleteAsync(context, attempt, AuditOutcome.Succeeded, sent).ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                context.Abort();
                api.Logger.LogError(exception, "An export of the audit log broke off after {Sent} of {Count} events.", sent, export.Count);
                await api.CompleteAsync(context, attempt, AuditOutcome.Failed, sent).ConfigureAwait(false);
            }
        }
    }

    private ILogger Logger => logger;
}

/// <summary>Checks the audit database before the host takes requests.</summary>
internal sealed class AuditApiStartup(AuditReader reader, ILogger<AuditApiStartup> logger) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            await reader.RequireSchemaAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (NpgsqlException exception)
        {
            // The host may be a business backend, which must not depend on the audit database.
            logger.LogError(exception, "The audit database does not answer. Until it does, the audit search does not either.");
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
