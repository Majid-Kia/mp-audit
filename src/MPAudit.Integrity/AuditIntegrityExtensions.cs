using System.Diagnostics.Metrics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using MPAudit.Collector;
using Npgsql;

namespace MPAudit.Integrity;

/// <summary>Registration of the sealing and the verification.</summary>
public static class AuditIntegrityExtensions
{
    /// <summary>
    /// Seals the events of the audit log and verifies it, in the backend that runs the collector or in another one. The
    /// host does not start when the sealing was not started in the database: name a <c>sealerRole</c> to
    /// <see cref="AuditDatabase.MigrateAsync"/>.
    /// </summary>
    public static IServiceCollection AddMPAuditIntegrity(this IServiceCollection services, Action<AuditIntegrityOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        var options = new AuditIntegrityOptions();
        configure(options);
        options.Validate();
        return services.AddSingleton<IHostedService>(provider => new AuditIntegrityJob(options,
            new AuditSealer(options, provider.GetRequiredService<ILogger<AuditSealer>>(), provider.GetService<TimeProvider>() ?? TimeProvider.System), provider.GetRequiredService<ILogger<AuditIntegrityJob>>()));
    }
}

/// <summary>Seals and verifies, each at its own pace: a verification of a large log takes long, and new events do not wait for it.</summary>
internal sealed class AuditIntegrityJob(AuditIntegrityOptions options, AuditSealer sealer, ILogger<AuditIntegrityJob> logger) : BackgroundService
{
    private static readonly Meter Meter = new("MPAudit.Integrity");
    private static readonly Counter<long> Failures = Meter.CreateCounter<long>("mpaudit.integrity.failures", description: "Rounds of the sealing and verifications that stopped with an error, by job. Events wait unsealed until a round succeeds.");
    private static readonly Counter<long> Problems = Meter.CreateCounter<long>("mpaudit.integrity.problems", description: "Problems found by verifications. Anything but zero means that the audit log is not what was sealed.");
    private static readonly Counter<long> Verified = Meter.CreateCounter<long>("mpaudit.integrity.verifications", description: "Verifications that finished, by result.");

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            var (version, started) = await sealer.InspectAsync(cancellationToken).ConfigureAwait(false);
            if (version < AuditDatabase.CurrentVersion) throw new InvalidOperationException($"The audit database has schema version {version} and this package needs {AuditDatabase.CurrentVersion}. Run AuditDatabase.MigrateAsync before the deployment, with the database user of the sealer as sealerRole.");
            if (!started) throw new InvalidOperationException("The events of the audit log are not sealed: run AuditDatabase.MigrateAsync with the database user of the sealer as sealerRole. If that was done before, somebody stopped the sealing in the database.");
        }
        catch (NpgsqlException exception)
        {
            // The host may be a business backend. It starts without the audit database.
            logger.LogError(exception, "The audit database does not answer. Nothing is sealed until it does.");
        }

        await base.StartAsync(cancellationToken).ConfigureAwait(false);
    }

    protected override Task ExecuteAsync(CancellationToken stoppingToken) => Task.WhenAll(
        RepeatAsync("seal", options.SealInterval, async () =>
        {
            while (await sealer.SealAsync(stoppingToken).ConfigureAwait(false) == options.BatchSize)
            {
            }
        }, stoppingToken),
        // Looks often whether it is time, because another replica may have done it, or have stopped in the middle.
        RepeatAsync("verify", TimeSpan.FromTicks(Math.Min(options.VerifyInterval.Ticks, TimeSpan.FromMinutes(5).Ticks)), () => VerifyAsync(stoppingToken), stoppingToken));

    private async Task RepeatAsync(string job, TimeSpan interval, Func<Task> work, CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await work().ConfigureAwait(false);
            }
            catch (Exception exception) when (!stoppingToken.IsCancellationRequested)
            {
                Failures.Add(1, new KeyValuePair<string, object?>("job", job));
                logger.LogError(exception, "The audit log could not be {Job}. It is tried again.", job == "seal" ? "sealed" : "verified");
            }
            catch (OperationCanceledException)
            {
                return;
            }

            await Task.Delay(interval, stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    internal async Task VerifyAsync(CancellationToken cancellationToken)
    {
        await using var connection = new NpgsqlConnection(options.ReaderConnectionString);
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
        // Before the look at the last one, so that two replicas do not both find that it is time.
        await using (var alone = new NpgsqlCommand("SELECT pg_try_advisory_lock(hashtextextended('mpaudit.verify', 0))", connection))
        {
            if (!(bool)(await alone.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false))!) return;
        }

        try
        {
            if (!(await sealer.SinceVerificationAsync(cancellationToken).ConfigureAwait(false) < options.VerifyInterval)) await VerifyNowAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            // In the pool the connection stays open, and would keep the lock while nobody verifies.
            await using var done = new NpgsqlCommand("SELECT pg_advisory_unlock(hashtextextended('mpaudit.verify', 0))", connection);
            await done.ExecuteNonQueryAsync(CancellationToken.None).ConfigureAwait(false);
        }
    }

    private async Task VerifyNowAsync(CancellationToken cancellationToken)
    {
        var result = await AuditVerifier.VerifyAsync(options.ReaderConnectionString, options.PublicKeys, cancellationToken: cancellationToken).ConfigureAwait(false);
        if (result.Product is { } product && product != options.Product) result = result with { ProblemCount = result.ProblemCount + 1, Problems = [$"The audit log is sealed for the product {product}, and this is {options.Product}.", .. result.Problems] };
        Verified.Add(1, new KeyValuePair<string, object?>("result", result.ProblemCount == 0 ? "intact" : "problems"));
        if (result.ProblemCount == 0)
        {
            logger.LogInformation("The audit log is intact: {Events} sealed events, {Waiting} not sealed yet, last checkpoint {Checkpoint}.", result.Events, result.Waiting, result.LastCheckpoint);
        }
        else
        {
            Problems.Add(result.ProblemCount);
            logger.LogError("The audit log is not what was sealed. Problems: {Count}. {Problems}", result.ProblemCount, string.Join(" ", result.Problems.Take(10)));
        }

        await sealer.NoteAsync(result, cancellationToken).ConfigureAwait(false);
    }

    public override void Dispose()
    {
        sealer.DisposeAsync().AsTask().GetAwaiter().GetResult();
        base.Dispose();
    }
}
