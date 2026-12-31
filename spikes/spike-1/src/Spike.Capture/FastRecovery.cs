using Wolverine;

namespace Spike.Capture;

/// <summary>
/// Wolverine's recovery periods, shortened so that a test sees a crash repaired in seconds. The mechanism is the
/// same; one test runs with the defaults to say how long they take.
/// </summary>
public static class FastRecovery
{
    public static void Apply(WolverineOptions options)
    {
        options.Durability.FirstHealthCheckExecution = TimeSpan.FromMilliseconds(500);
        options.Durability.HealthCheckPollingTime = TimeSpan.FromSeconds(1);
        options.Durability.StaleNodeTimeout = TimeSpan.FromSeconds(4);
        options.Durability.CheckAssignmentPeriod = TimeSpan.FromSeconds(2);
        options.Durability.NodeReassignmentPollingTime = TimeSpan.FromSeconds(1);
        options.Durability.OrphanedMessageSweepPollingTime = TimeSpan.FromSeconds(1);
        options.Durability.ScheduledJobFirstExecution = TimeSpan.FromMilliseconds(500);
        options.Durability.ScheduledJobPollingTime = TimeSpan.FromSeconds(1);
    }
}
