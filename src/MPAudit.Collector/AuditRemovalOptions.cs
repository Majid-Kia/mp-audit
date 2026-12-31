namespace MPAudit.Collector;

/// <summary>What happens to a month of which a legal hold covers a part, when its period has passed.</summary>
public enum AuditHoldRule
{
    /// <summary>The events under a hold stay and the others go.</summary>
    CopyWithProof,
    /// <summary>The whole month stays, for every tenant, until no hold covers an event of it.</summary>
    Partition,
}

/// <summary>Whether and when old events leave the audit log. A legal hold always comes first.</summary>
public sealed class AuditRemovalOptions
{
    /// <summary>Whether events are removed when their period has passed. Off by default: what is removed does not come back.</summary>
    public bool Enabled { get; set; }

    /// <summary>The audit database, with the database user that <see cref="AuditDatabase.MigrateAsync"/> got as <c>removalRole</c>. Required when <see cref="Enabled"/>.</summary>
    public string ConnectionString { get; set; } = "";

    /// <summary>
    /// How long each retention class is kept, in years, months and days as in ISO 8601, such as P5Y or P18M. It counts
    /// from the end of the month of the event. A class without a period is kept for ever.
    /// </summary>
    public IDictionary<string, string> Periods { get; } = new Dictionary<string, string>(StringComparer.Ordinal);

    /// <summary>What happens to a month of which a legal hold covers a part.</summary>
    public AuditHoldRule HoldRule { get; set; }

    /// <summary>How long a released hold still keeps its events, so that a release by mistake can be put right.</summary>
    public TimeSpan ReleaseGrace { get; set; } = TimeSpan.FromDays(30);

    /// <summary>How often it looks for months whose period has passed.</summary>
    public TimeSpan Interval { get; set; } = TimeSpan.FromDays(1);

    /// <summary>The class that is kept longest. What is reported about the holds is in it.</summary>
    internal string LongestClass(IEnumerable<string> classes) => classes.OrderBy(name => name, StringComparer.Ordinal).MaxBy(name => Periods.TryGetValue(name, out var period) ? AuditPeriod.DaysOf(period) : double.MaxValue)!;

    internal void Validate(ISet<string> classes)
    {
        foreach (var (name, period) in Periods)
        {
            if (!classes.Contains(name)) throw new ArgumentException($"Removal.Periods names '{name}', which is not one of the RetentionClasses.");
            if (!AuditPeriod.IsValid(period)) throw new ArgumentException($"The period '{period}' of the retention class '{name}' is not one of years, months and days, such as P5Y or P18M.");
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(ReleaseGrace, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(Interval, TimeSpan.Zero);
        if (!Enabled) return;
        if (Periods.Count == 0) throw new InvalidOperationException("The removal of old events is on and no retention class has a period: set Removal.Periods, or turn it off.");
        if (string.IsNullOrWhiteSpace(ConnectionString)) throw new InvalidOperationException("The removal of old events is on and has no database user: set Removal.ConnectionString, with the removalRole of AuditDatabase.MigrateAsync.");
    }
}
