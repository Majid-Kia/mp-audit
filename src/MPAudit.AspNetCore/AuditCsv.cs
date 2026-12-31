using System.Globalization;
using System.Text;
using System.Text.Json;
using MPAudit.Contracts;

namespace MPAudit.AspNetCore;

/// <summary>
/// Events as rows for a spreadsheet: RFC 4180, UTF-8 with a byte order mark, because Excel otherwise guesses another
/// encoding. For people. The JSON lines are the exact form, and the only one whose hash can be checked.
/// </summary>
internal static class AuditCsv
{
    private static readonly (string Name, Func<AuditEvent, string?> Value)[] Columns =
    [
        ("time", e => e.Time.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'", CultureInfo.InvariantCulture)),
        ("producer", e => e.Data.Producer), ("module", e => e.Data.Module), ("category", e => e.Data.Category), ("action", e => e.Data.Action), ("outcome", e => e.Data.Outcome),
        ("scope", e => e.Data.Scope.Kind), ("tenantId", e => e.Data.Scope.TenantId),
        ("actorKind", e => e.Data.Actor.Kind), ("actorSubjectId", e => e.Data.Actor.SubjectId), ("actorClientId", e => e.Data.Actor.ClientId), ("actorProcess", e => e.Data.Actor.Process),
        ("entityType", e => e.Data.Entity?.Type), ("entityId", e => e.Data.Entity?.Id), ("entityVersion", e => e.Data.Entity?.Version?.ToString(CultureInfo.InvariantCulture)),
        ("changes", e => Json(e.Data.Changes.Count, e.Data.Changes)), ("failureDomain", e => e.Data.Failure?.Domain), ("failureCode", e => e.Data.Failure?.Code), ("reason", e => e.Data.Reason),
        ("metadata", e => Json(e.Data.Metadata.Count, e.Data.Metadata)), ("traceId", e => e.Data.TraceId), ("eventId", e => e.Id),
    ];

    private static readonly JsonSerializerOptions Readable = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    public static string Header { get; } = "\uFEFF" + string.Join(',', Columns.Select(column => column.Name));

    public static string Row(AuditEvent auditEvent)
    {
        var row = new StringBuilder();
        foreach (var (_, value) in Columns)
        {
            if (row.Length > 0) row.Append(',');
            Append(row, value(auditEvent));
        }

        return row.ToString();
    }

    private static string? Json<T>(int count, T value) => count == 0 ? null : JsonSerializer.Serialize(value, Readable);

    /// <summary>
    /// A spreadsheet runs a cell that begins like a formula, and the values here were typed by people. An apostrophe in
    /// front makes it text.
    /// </summary>
    private static void Append(StringBuilder row, string? value)
    {
        if (string.IsNullOrEmpty(value)) return;
        if (value[0] is '=' or '+' or '-' or '@' or '\t' or '\r' or '\n') value = "'" + value;
        if (value.AsSpan().IndexOfAny("\",\r\n") < 0) row.Append(value);
        else row.Append('"').Append(value.Replace("\"", "\"\"", StringComparison.Ordinal)).Append('"');
    }
}
