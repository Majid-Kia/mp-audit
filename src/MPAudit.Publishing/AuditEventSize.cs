using System.Globalization;
using System.Text.Json;
using MPAudit.Contracts;

namespace MPAudit.Publishing;

/// <summary>
/// Keeps an event small enough for one message. A broker refuses a larger one each time, and the messages that are sent
/// together with it are then sent again and again.
/// </summary>
/// <remarks>
/// The limit is no option: the same record must give the same event and the same hash for as long as it may be sent again.
/// </remarks>
internal static class AuditEventSize
{
    /// <summary>Bytes. Kafka and its client accept about 1,000,000 by default, with the key and the headers.</summary>
    public const int Most = 900_000;

    /// <summary>The event as it is, or with its long texts cut as little as is enough.</summary>
    public static AuditEvent Fit(AuditEvent auditEvent)
    {
        if (Fits(auditEvent)) return auditEvent;
        foreach (var length in (int[])[10_000, 1_000, 100])
        {
            var shorter = Cut(auditEvent, length);
            if (Fits(shorter)) return shorter;
        }

        // Not long texts but very many of them.
        var least = Cut(auditEvent, 100);
        return least with { Data = least.Data with { Changes = [.. least.Data.Changes.Take(200)], Metadata = new Dictionary<string, string>() } };
    }

    /// <summary>Measured with every character that is not ASCII escaped. A host whose serializer does not escape them sends less.</summary>
    private static bool Fits(AuditEvent auditEvent) => JsonSerializer.SerializeToUtf8Bytes(auditEvent).Length <= Most;

    private static AuditEvent Cut(AuditEvent auditEvent, int length)
    {
        var data = auditEvent.Data;
        return auditEvent with
        {
            Data = data with
            {
                Shortened = true,
                Changes = [.. data.Changes.Select(change => change with { Before = Text(change.Before), After = Text(change.After) })],
                Reason = Text(data.Reason),
                Metadata = data.Metadata.ToDictionary(pair => pair.Key, pair => Text(pair.Value)!),
            },
        };

        string? Text(string? value)
        {
            if (value is null || value.Length <= length) return value;
            // Not between the two halves of one character.
            var end = char.IsHighSurrogate(value[length - 1]) ? length - 1 : length;
            return string.Create(CultureInfo.InvariantCulture, $"{value.AsSpan(0, end)}… [cut, {value.Length} characters]");
        }
    }
}
