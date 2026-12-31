using System.Globalization;
using System.Text.RegularExpressions;

namespace MPAudit.Collector;

/// <summary>How long a retention class is kept, as in ISO 8601: years, months and days, such as P1Y or P18M.</summary>
internal static partial class AuditPeriod
{
    public static bool IsValid(string period) => Form().IsMatch(period) && DaysOf(period) > 0;

    /// <summary>To compare periods only. A year has 365.25 days here and a month a twelfth of it.</summary>
    public static double DaysOf(string period)
    {
        var parts = Form().Match(period);
        return (Part(1) * 12 + Part(2)) * 365.25 / 12 + Part(3);

        int Part(int group) => parts.Groups[group].Success ? int.Parse(parts.Groups[group].ValueSpan, NumberStyles.None, CultureInfo.InvariantCulture) : 0;
    }

    // The same limits as in the schema of the profile.
    [GeneratedRegex(@"\AP(?:([0-9]{1,3})Y)?(?:([0-9]{1,4})M)?(?:([0-9]{1,5})D)?\z")]
    private static partial Regex Form();
}
