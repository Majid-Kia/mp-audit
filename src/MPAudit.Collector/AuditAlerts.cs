using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace MPAudit.Collector;

/// <summary>
/// Tells somebody that something is wrong with the audit log, for example by mail or in a chat. Register as many as you
/// need: <c>services.AddScoped&lt;IAuditAlertHandler, MailAlerts&gt;()</c> in the backend with the collector.
/// </summary>
public interface IAuditAlertHandler
{
    /// <summary>
    /// Passes an alert on, within half a minute. When it throws, the alert comes again, to every handler: so an alert may
    /// come twice, and none is lost. One that could not be passed on for a day is given up.
    /// </summary>
    Task HandleAsync(AuditAlert alert, CancellationToken cancellationToken);
}

/// <summary>Something that somebody should know. The same trouble raises one alert in an hour.</summary>
/// <param name="Id">The same when the alert comes again.</param>
/// <param name="Kind">One of <see cref="AuditAlertKinds"/>.</param>
/// <param name="Subject">What it is about, such as a service.</param>
/// <param name="Text">A sentence for a person. It names no tenant but in the alert about a legal hold, and quotes no event.</param>
/// <param name="Count">How often it happened in this hour so far.</param>
/// <param name="RaisedAt">When it first did.</param>
public sealed record AuditAlert(long Id, string Kind, string Subject, string Text, long Count, DateTimeOffset RaisedAt);

/// <summary>The kinds of alerts.</summary>
public static class AuditAlertKinds
{
    /// <summary>The audit log refused messages.</summary>
    public const string Quarantine = "quarantine";
    /// <summary>A service saved changes that it could not record.</summary>
    public const string CaptureGap = "capture-gap";
    /// <summary>One did so more often in an hour than <see cref="AuditCollectorOptions.GapAlertPerHour"/>.</summary>
    public const string ManyCaptureGaps = "many-capture-gaps";
    /// <summary>Events of a service did not arrive.</summary>
    public const string MissingEvents = "missing-events";
    /// <summary>Digests of a service did not arrive.</summary>
    public const string MissingDigests = "missing-digests";
    /// <summary>A service says nothing any more.</summary>
    public const string Silent = "silent";
    /// <summary>A service runs with other settings than the audit profile says.</summary>
    public const string Settings = "settings";
    /// <summary>The review date of a legal hold has come.</summary>
    public const string HoldReview = "hold-review";
    /// <summary>The audit log is not what was sealed. Somebody should look at once.</summary>
    public const string NotIntact = "not-intact";
    /// <summary>Events wait too long for their seal.</summary>
    public const string SealingLate = "sealing-late";
    /// <summary>Sealed batches wait too long for their copy in the archive, or checkpoints for the ledger.</summary>
    public const string ArchiveLate = "archive-late";
}

/// <summary>Passes the alerts on, each by one of the replicas. Without a handler they stay in the table and in the log of the host.</summary>
internal sealed class AuditAlertSender(AuditStore store, IServiceScopeFactory scopes, AuditCollectorOptions options, ILogger<AuditAlertSender> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await using (var scope = scopes.CreateAsyncScope())
        {
            if (!scope.ServiceProvider.GetServices<IAuditAlertHandler>().Any()) return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                while (await SendAsync(stoppingToken).ConfigureAwait(false))
                {
                }
            }
            catch (Exception exception) when (!stoppingToken.IsCancellationRequested)
            {
                logger.LogError(exception, "Audit alerts could not be read. It is tried again.");
            }
            catch (Exception)
            {
                return;
            }

            await Task.Delay(options.AlertInterval, stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    /// <summary>One alert. False when none waits.</summary>
    private async Task<bool> SendAsync(CancellationToken cancellationToken)
    {
        await using var connection = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        AuditAlert alert;
        // Taken and committed first. A lock during the work of the handlers would let the collector wait for a mail server.
        await using (var next = new NpgsqlCommand("""
            UPDATE mpaudit.alerts SET tries = tries + 1, try_at = now() + least(interval '1 minute' * power(2, tries), interval '1 hour')
            WHERE id = (SELECT id FROM mpaudit.alerts WHERE told_at IS NULL AND try_at <= now() AND raised_at > now() - interval '1 day' ORDER BY try_at, id LIMIT 1 FOR UPDATE SKIP LOCKED)
            RETURNING id, kind, subject, text, count, raised_at
            """, connection))
        {
            await using var reader = await next.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false)) return false;
            alert = new(reader.GetInt64(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetInt64(4), reader.GetFieldValue<DateTimeOffset>(5));
        }

        try
        {
            await using var scope = scopes.CreateAsyncScope();
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            limit.CancelAfter(TimeSpan.FromSeconds(30));
            foreach (var handler in scope.ServiceProvider.GetServices<IAuditAlertHandler>()) await handler.HandleAsync(alert, limit.Token).WaitAsync(limit.Token).ConfigureAwait(false);
        }
        catch (Exception exception) when (!cancellationToken.IsCancellationRequested)
        {
            // The others do not wait for this one.
            logger.LogError(exception, "The audit alert {Id} ({Kind}, {Subject}) could not be passed on. It is tried again.", alert.Id, alert.Kind, alert.Subject);
            return true;
        }

        await using var told = new NpgsqlCommand("UPDATE mpaudit.alerts SET told_at = now() WHERE id = $1", connection) { Parameters = { new() { Value = alert.Id } } };
        await told.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        return true;
    }
}
