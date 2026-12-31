using System.Buffers.Text;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http;
using MPAudit.Contracts;
using MPCore.Application.Results;

namespace MPAudit.AspNetCore;

/// <summary>The filters of a search and an export, as they arrive. All of them must match.</summary>
internal sealed record FilterParameters(string? From, string? To, string? Producer, string? Module, string? Category, string? Action, string? Outcome,
    string? Actor, string? Client, string? EntityType, string? EntityId, string? TraceId)
{
    public static readonly string[] Names = [.. typeof(FilterParameters).GetConstructors()[0].GetParameters().Select(parameter => JsonNamingPolicy.CamelCase.ConvertName(parameter.Name!))];
}

/// <summary>The checked filters. <see cref="Equal"/> holds a column and the value it must have.</summary>
internal sealed record AuditFilter(DateTimeOffset? From, DateTimeOffset? To, IReadOnlyList<(string Column, string Value)> Equal);

/// <summary>A request that cannot be answered as it was asked.</summary>
internal sealed class InvalidAuditRequestException(string parameter, string rule) : Exception($"{parameter}: {rule}")
{
    public Result ToResult()
    {
        var path = JsonNamingPolicy.SnakeCaseLower.ConvertName(Parameter);
        var message = new FailureMessageDescriptor("mpaudit.invalid_query");
        return Result.FromFailure(new FailureDescriptor(new ErrorIdentity("mpaudit", "INVALID_QUERY"), ErrorCategory.Validation, message,
            details: [new ValidationFailureDetail([new FieldViolation(Regex.IsMatch(path, "^[a-z][a-z0-9_]{0,99}$") ? path : "query", rule, message)])]));
    }

    public string Parameter { get; } = parameter;
}

internal static class AuditRequests
{
    public const int DefaultLimit = 50, MaxLimit = 200, MaxValueLength = 500;
    private static readonly JsonSerializerOptions Complete = new() { RespectRequiredConstructorParameters = true, RespectNullableAnnotations = true };
    private static readonly string[] TimeFormats = ["yyyy-MM-dd", "yyyy-MM-dd'T'HH:mm:ssK", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK"];

    /// <summary>
    /// A misspelled filter must not be ignored: the answer would hold more than was asked for, and nobody would notice.
    /// </summary>
    public static void RequireKnown(IQueryCollection query, params IEnumerable<string> names)
    {
        var known = names.ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, values) in query)
        {
            if (!known.Contains(name)) throw new InvalidAuditRequestException(name, "UNKNOWN_PARAMETER");
            if (values.Count != 1) throw new InvalidAuditRequestException(name, "REPEATED_PARAMETER");
            if (string.IsNullOrEmpty(values[0])) throw new InvalidAuditRequestException(name, "EMPTY_VALUE");
            if (values[0]!.Length > MaxValueLength || values[0]!.Contains('\0', StringComparison.Ordinal)) throw new InvalidAuditRequestException(name, "INVALID_VALUE");
        }
    }

    public static AuditFilter Check(FilterParameters p)
    {
        List<(string, string)> equal = [];
        void Add(string column, string? value) { if (value is not null) equal.Add((column, value)); }
        void OneOf(string name, string? value, params string[] allowed) { if (value is not null && !allowed.Contains(value)) throw new InvalidAuditRequestException(name, "INVALID_VALUE"); }

        OneOf("category", p.Category, AuditCategories.Change, AuditCategories.Action, AuditCategories.Read, AuditCategories.Gap, AuditCategories.Identity);
        OneOf("outcome", p.Outcome, AuditOutcomes.Succeeded, AuditOutcomes.Rejected, AuditOutcomes.Failed, AuditOutcomes.Started);
        if (p.EntityId is not null && p.EntityType is null) throw new InvalidAuditRequestException("entityType", "REQUIRED_WITH_ENTITY_ID");
        Add("producer", p.Producer);
        Add("module", p.Module);
        Add("category", p.Category);
        Add("action", p.Action);
        Add("outcome", p.Outcome);
        Add("actor_subject", p.Actor);
        Add("actor_client", p.Client);
        Add("entity_type", p.EntityType);
        Add("entity_id", p.EntityId);
        Add("trace_id", p.TraceId);
        var filter = new AuditFilter(Time("from", p.From), Time("to", p.To), equal);
        return filter.From >= filter.To ? throw new InvalidAuditRequestException("to", "NOT_AFTER_FROM") : filter;
    }

    public static int Limit(string? value) =>
        value is null ? DefaultLimit
        : int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var limit) && limit is >= 1 and <= MaxLimit ? limit
        : throw new InvalidAuditRequestException("limit", "OUT_OF_RANGE");

    /// <summary>
    /// The place after which the next page begins. It is no secret and is not believed: whatever it says, the same
    /// tenant, role and dimension checks apply.
    /// </summary>
    public static string Cursor<T>(T place) => Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(place));

    public static T? Cursor<T>(string? value) where T : Place
    {
        if (value is null) return null;
        try
        {
            var place = JsonSerializer.Deserialize<T>(Base64Url.DecodeFromChars(value), Complete);
            // Npgsql and PostgreSQL would refuse these later, as an error of the server.
            return place is null || place.Time.Offset != TimeSpan.Zero || place is SearchPlace { Source: var source } && source.Contains('\0', StringComparison.Ordinal) ? throw new FormatException() : place;
        }
        catch (Exception exception) when (exception is FormatException or JsonException)
        {
            throw new InvalidAuditRequestException("cursor", "INVALID_VALUE");
        }
    }

    /// <summary>A date or a time of ISO 8601. Without an offset it is UTC, never the time zone of the server.</summary>
    private static DateTimeOffset? Time(string name, string? value) =>
        value is null ? null
        : DateTimeOffset.TryParseExact(value, TimeFormats, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time) ? time
        : throw new InvalidAuditRequestException(name, "INVALID_TIME");
}

/// <summary>Where a page ended.</summary>
internal abstract record Place(DateTimeOffset Time);

internal sealed record SearchPlace(DateTimeOffset Time, string Source, Guid Id) : Place(Time);

internal sealed record HistoryPlace(long Version, bool Unversioned, DateTimeOffset Time, int Position, Guid Id) : Place(Time);
