using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using MPAudit.Collector;

namespace MPAudit.AspNetCore;

/// <summary>Looks for legal holds whose review date has come.</summary>
internal sealed class AuditHoldReviews(AuditHolds holds, ILogger<AuditHoldReviews> logger) : BackgroundService
{
    internal static TimeSpan Interval { get; set; } = TimeSpan.FromMinutes(15);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (await holds.TellReviewsAsync(stoppingToken).ConfigureAwait(false) is > 0 and var due) logger.LogWarning("The review date of {Count} legal holds has come. They stay in force.", due);
            }
            catch (Exception exception) when (!stoppingToken.IsCancellationRequested)
            {
                logger.LogWarning(exception, "Whether a legal hold is due for review could not be checked. It is tried again.");
            }
            catch (Exception)
            {
                return;
            }

            await Task.Delay(Interval, stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }
}
