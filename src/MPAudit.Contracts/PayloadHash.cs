using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace MPAudit.Contracts;

/// <summary>
/// The payload hash of an event: SHA-256 over one canonical encoding of everything in it but the hash itself.
/// </summary>
/// <remarks>
/// The encoding is the JSON Canonicalization Scheme (RFC 8785) for the values the contract uses: objects, arrays,
/// strings, whole numbers, booleans and null. Members are sorted by the UTF-16 code units of their names, and
/// there is no white space. The contract has no fractions, so the number formatting of the RFC is not needed.
/// </remarks>
public static class PayloadHash
{
    private const string Prefix = "sha256:";

    /// <summary>The event with its hash filled in.</summary>
    public static AuditEvent Seal(AuditEvent auditEvent)
    {
        ArgumentNullException.ThrowIfNull(auditEvent);
        return auditEvent with { Hash = Compute(auditEvent) };
    }

    /// <summary>Whether the event carries the hash of its own content.</summary>
    public static bool IsValid(AuditEvent auditEvent)
    {
        ArgumentNullException.ThrowIfNull(auditEvent);
        return auditEvent.Hash is not null && auditEvent.Hash == Compute(auditEvent);
    }

    /// <summary>The hash of an event, whatever <see cref="AuditEvent.Hash"/> says.</summary>
    public static string Compute(AuditEvent auditEvent) => Prefix + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Canonical(auditEvent))));

    /// <summary>The text that is hashed.</summary>
    public static string Canonical(AuditEvent auditEvent)
    {
        ArgumentNullException.ThrowIfNull(auditEvent);
        return Canonical(JsonSerializer.SerializeToElement(auditEvent with { Hash = null }, JsonSerializerOptions.Default));
    }

    /// <summary>The same for what is sealed: batches and checkpoints.</summary>
    internal static string ComputeOf(JsonElement value) => Prefix + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Canonical(value))));

    private static string Canonical(JsonElement value)
    {
        var text = new StringBuilder();
        Write(value, text);
        return text.ToString();
    }

    private static void Write(JsonElement value, StringBuilder text)
    {
        switch (value.ValueKind)
        {
            case JsonValueKind.Object:
                text.Append('{');
                var first = true;
                foreach (var member in value.EnumerateObject().OrderBy(member => member.Name, StringComparer.Ordinal))
                {
                    if (!first) text.Append(',');
                    first = false;
                    Write(member.Name, text);
                    text.Append(':');
                    Write(member.Value, text);
                }

                text.Append('}');
                break;
            case JsonValueKind.Array:
                text.Append('[');
                for (var i = 0; i < value.GetArrayLength(); i++)
                {
                    if (i > 0) text.Append(',');
                    Write(value[i], text);
                }

                text.Append(']');
                break;
            case JsonValueKind.String:
                Write(value.GetString()!, text);
                break;
            case JsonValueKind.Number:
                text.Append(value.TryGetInt64(out var number)
                    ? number.ToString(CultureInfo.InvariantCulture)
                    : throw new NotSupportedException("The audit contract has whole numbers only."));
                break;
            default:
                text.Append(value.GetRawText());
                break;
        }
    }

    private static void Write(string value, StringBuilder text)
    {
        text.Append('"');
        foreach (var character in value)
        {
            _ = character switch
            {
                '"' => text.Append("\\\""),
                '\\' => text.Append("\\\\"),
                '\b' => text.Append("\\b"),
                '\t' => text.Append("\\t"),
                '\n' => text.Append("\\n"),
                '\f' => text.Append("\\f"),
                '\r' => text.Append("\\r"),
                < ' ' => text.Append("\\u").Append(((int)character).ToString("x4", CultureInfo.InvariantCulture)),
                _ => text.Append(character),
            };
        }

        text.Append('"');
    }
}
