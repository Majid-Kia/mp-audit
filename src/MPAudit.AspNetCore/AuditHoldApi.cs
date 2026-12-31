using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Http;
using MPAudit.Collector;
using MPCore.Application.Results;
using MPCore.Security;

namespace MPAudit.AspNetCore;

/// <summary>The legal holds. The role is checked before these run; who may decide what is checked by <see cref="AuditHolds"/> and by the database.</summary>
internal sealed class AuditHoldApi(AuditApi api, AuditApiOptions options, AuditReader reader, ICurrentActorAccessor actors, TimeProvider? clock = null)
{
    private const string Action = "audit.holds";

    public Task<IResult> RequestAsync(HttpContext context) => StepAsync(context, async (holds, view, actor) =>
    {
        var body = await AuditRequests.BodyAsync<HoldBody>(context).ConfigureAwait(false);
        var details = new AuditHoldDetails(body.Selector ?? throw Invalid("selector", "REQUIRED"), body.CaseReference!, body.Reason!, body.Authority!, body.ReviewDate, body.DocumentReference);
        if (holds.Problem(details) is { } problem) throw Invalid(problem.Field, problem.Rule);
        // Never guessed: a caller with both roles says which of the two they mean.
        var scope = view.Scopes.FirstOrDefault(scope => scope == "platform" == body.Platform) ?? throw new AuditHoldException(AuditHoldProblem.NotFound);
        var hold = await holds.RequestAsync(scope, details, actor, context.RequestAborted).ConfigureAwait(false);
        return Results.Json(await CountedAsync(context, view, hold, hold.Selector).ConfigureAwait(false), JsonSerializerOptions.Default, statusCode: StatusCodes.Status201Created);
    });

    public Task<IResult> ChangeAsync(HttpContext context, string id) => StepAsync(context, async (holds, view, actor) =>
    {
        var body = await AuditRequests.BodyAsync<ChangeBody>(context).ConfigureAwait(false);
        var selector = body.Selector ?? throw Invalid("selector", "REQUIRED");
        if (selector.Problem(options.Holds!.MaxEntityIds) is { } problem) throw Invalid(problem.Field, problem.Rule);
        var hold = await holds.RequestChangeAsync(view.Scopes, Id(id), selector, Text("reason", body.Reason, 2000), actor, context.RequestAborted).ConfigureAwait(false);
        return AuditApi.Json(await CountedAsync(context, view, hold, selector).ConfigureAwait(false));
    });

    public Task<IResult> ReleaseAsync(HttpContext context, string id) => StepAsync(context, async (holds, view, actor) =>
    {
        var body = await AuditRequests.BodyAsync<ReleaseBody>(context).ConfigureAwait(false);
        return AuditApi.Json(await holds.RequestReleaseAsync(view.Scopes, Id(id), Text("reason", body.Reason, 2000), Text("closingReference", body.ClosingReference, 200), actor, context.RequestAborted).ConfigureAwait(false));
    });

    public Task<IResult> DecideAsync(HttpContext context, string id, bool approve) => StepAsync(context, async (holds, view, actor) =>
    {
        var body = await AuditRequests.BodyAsync<DecisionBody>(context).ConfigureAwait(false);
        var note = body.Note is null && approve ? null : Text("note", body.Note, 2000);
        return AuditApi.Json(await holds.DecideAsync(view.Scopes, Id(id), body.Request ?? throw Invalid("request", "REQUIRED"), approve, note, actor, context.RequestAborted).ConfigureAwait(false));
    });

    public Task<IResult> ListAsync(HttpContext context, string? state, string? reviewDue, string? limit, string? cursor) => ReadAsync(context, async (holds, view) =>
    {
        AuditRequests.RequireKnown(context.Request.Query, "state", "reviewDue", "limit", "cursor");
        if (state is not null && !AuditHolds.States.Contains(state)) throw new InvalidAuditRequestException("state", "INVALID_VALUE");
        if (reviewDue is not (null or "true")) throw new InvalidAuditRequestException("reviewDue", "INVALID_VALUE");
        var most = AuditRequests.Limit(limit);
        var today = DateOnly.FromDateTime((clock ?? TimeProvider.System).GetUtcNow().UtcDateTime);
        var found = await holds.ListAsync(view.Scopes, state, reviewDue is null ? null : today, cursor is null ? null : Id(cursor, "cursor"), most + 1, context.RequestAborted).ConfigureAwait(false);
        await api.RecordAsync(context, Action, Math.Min(found.Count, most)).ConfigureAwait(false);
        return AuditApi.Json(new AuditHoldPage([.. found.Take(most)], found.Count > most ? found[most - 1].Id.ToString() : null));
    });

    public Task<IResult> FindAsync(HttpContext context, string id) => ReadAsync(context, async (holds, view) =>
    {
        AuditRequests.RequireKnown(context.Request.Query);
        var hold = await holds.FindAsync(view.Scopes, Id(id), context.RequestAborted).ConfigureAwait(false) ?? throw new AuditHoldException(AuditHoldProblem.NotFound);
        await api.RecordAsync(context, Action, 1).ConfigureAwait(false);
        return AuditApi.Json(hold);
    });

    /// <summary>The events themselves, so the access dimensions of the caller apply as in a search.</summary>
    public Task<IResult> EventsAsync(HttpContext context, string id, string? limit, string? cursor) => ReadAsync(context, async (holds, view) =>
    {
        AuditRequests.RequireKnown(context.Request.Query, "limit", "cursor");
        var (most, after) = (AuditRequests.Limit(limit), AuditRequests.Cursor<SearchPlace>(cursor));
        var hold = await holds.FindAsync(view.Scopes, Id(id), context.RequestAborted).ConfigureAwait(false) ?? throw new AuditHoldException(AuditHoldProblem.NotFound);
        var page = await reader.SearchAsync(view, new(null, null, [], hold), most, after, context.RequestAborted).ConfigureAwait(false);
        await api.RecordAsync(context, "audit.hold-events", page.Items.Count).ConfigureAwait(false);
        return AuditApi.Json(page);
    });

    private Task<IResult> StepAsync(HttpContext context, Func<AuditHolds, AuditView, AuditHoldActor, Task<IResult>> step) => ReadAsync(context, async (holds, view) =>
    {
        AuditRequests.RequireKnown(context.Request.Query);
        // Two people are needed, and a service account may be used by one person as if it were another.
        return actors.Current is { Kind: ActorKind.User, SubjectId: { } subject } actor
            ? await step(holds, view, new(subject, actor.ClientId)).ConfigureAwait(false)
            : AuditApi.Failure("PERSON_REQUIRED", ErrorCategory.Forbidden);
    });

    private Task<IResult> ReadAsync(HttpContext context, Func<AuditHolds, AuditView, Task<IResult>> read) => api.AnswerAsync(context, async view =>
    {
        try
        {
            return await read(api.Holds!, view).ConfigureAwait(false);
        }
        catch (AuditHoldException exception)
        {
            return exception.Problem switch
            {
                AuditHoldProblem.NotFound => AuditApi.Failure("HOLD_NOT_FOUND", ErrorCategory.NotFound),
                AuditHoldProblem.SamePerson => AuditApi.Failure("HOLD_NEEDS_ANOTHER_PERSON", ErrorCategory.Forbidden),
                AuditHoldProblem.RequestNotOpen => AuditApi.Failure("HOLD_REQUEST_NOT_OPEN", ErrorCategory.Conflict),
                _ => AuditApi.Failure("HOLD_STATE", ErrorCategory.Conflict),
            };
        }
    });

    /// <summary>
    /// The step is committed. How many events it covers helps to check the selector, and must not undo it. Counted like a
    /// search, because the number alone would tell about events the caller may not see.
    /// </summary>
    private async Task<AuditHoldResult> CountedAsync(HttpContext context, AuditView view, AuditHold hold, AuditHoldSelector selector)
    {
        long? count = null;
        try
        {
            count = await reader.CountAsync(view with { Scopes = [hold.Scope] }, new(null, null, [], hold with { Selector = selector }), context.RequestAborted).ConfigureAwait(false);
        }
        catch (Npgsql.NpgsqlException)
        {
            // Unknown, as when counting takes too long.
        }

        return new(hold, count);
    }

    private static Guid Id(string value, string name = "id") => Guid.TryParseExact(value, "D", out var id) ? id
        : name == "id" ? throw new AuditHoldException(AuditHoldProblem.NotFound) : throw new InvalidAuditRequestException(name, "INVALID_VALUE");

    private static string Text(string name, string? value, int maxLength) => AuditHolds.IsText(value, maxLength) ? value! : throw Invalid(name, value is null ? "REQUIRED" : "INVALID_VALUE");
    private static InvalidAuditRequestException Invalid(string field, string rule) => new(field, rule, AuditRequests.InvalidBody);
}

internal sealed record HoldBody
{
    [JsonPropertyName("platform")] public bool Platform { get; init; }
    [JsonPropertyName("selector")] public AuditHoldSelector? Selector { get; init; }
    [JsonPropertyName("caseReference")] public string? CaseReference { get; init; }
    [JsonPropertyName("reason")] public string? Reason { get; init; }
    [JsonPropertyName("authority")] public string? Authority { get; init; }
    [JsonPropertyName("reviewDate")] public DateOnly? ReviewDate { get; init; }
    [JsonPropertyName("documentReference")] public string? DocumentReference { get; init; }
}

internal sealed record ChangeBody([property: JsonPropertyName("selector")] AuditHoldSelector? Selector, [property: JsonPropertyName("reason")] string? Reason);
internal sealed record ReleaseBody([property: JsonPropertyName("reason")] string? Reason, [property: JsonPropertyName("closingReference")] string? ClosingReference);
internal sealed record DecisionBody([property: JsonPropertyName("request")] Guid? Request, [property: JsonPropertyName("note")] string? Note);
