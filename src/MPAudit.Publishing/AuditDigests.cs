using System.Diagnostics;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using MPAudit.Contracts;
using MPCore.Audit;
using MPCore.Audit.EntityFrameworkCore;
using Wolverine;
using Wolverine.EntityFrameworkCore;
using Wolverine.Runtime;

namespace MPAudit.Publishing;

/// <summary>Sends records again that did not reach the audit log.</summary>
public interface IAuditResend
{
    /// <summary>
    /// Sends the records of these digests again, and the digests themselves. The audit log asks for what is missing by
    /// itself; this is for when somebody does not want to wait for it. What it has already is not stored twice.
    /// </summary>
    /// <param name="digests">Their numbers. A number this service never used is ignored.</param>
    /// <param name="cancellationToken">Cancels the call; nothing is then sent again.</param>
    /// <returns>How many records will be sent again. Fewer than the digests name when some were deleted here.</returns>
    Task<int> ResendAsync(IReadOnlyCollection<long> digests, CancellationToken cancellationToken = default);
}

/// <summary>Hears the answers of the audit log. Public only because Wolverine writes the code that calls the handler.</summary>
public sealed class AuditReceiver
{
    private readonly Func<AuditReceipt, CancellationToken, Task> _hear;

    internal AuditReceiver(Func<AuditReceipt, CancellationToken, Task> hear) => _hear = hear;

    internal Task HearAsync(AuditReceipt receipt, CancellationToken cancellationToken) => _hear(receipt, cancellationToken);
}

/// <summary>The Wolverine handler of the package.</summary>
public static class AuditReceiptHandler
{
    /// <summary>Handles one answer of the audit log.</summary>
    public static Task HandleAsync(AuditReceipt receipt, AuditReceiver receiver, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(receiver);
        return receiver.HearAsync(receipt, cancellationToken);
    }
}

/// <summary>Makes the handler known to Wolverine, which looks for handlers only in the assembly of the application.</summary>
internal sealed class AuditReceiptExtension : IWolverineExtension
{
    public void Configure(WolverineOptions options) => options.Discovery.IncludeType(typeof(AuditReceiptHandler));
}

/// <summary>Numbers and sends the digests, always in the transaction of what they report, and does what the audit log answers.</summary>
internal sealed class AuditDigests<TContext>(AuditPublishingOptions options, AuditOutbox sending, IServiceScopeFactory scopes, IWolverineRuntime runtime, ILogger<AuditDigests<TContext>> logger, AuditPolicy policy, TimeProvider? time = null) : IAuditResend
    where TContext : DbContext
{
    private readonly TimeProvider _clock = time ?? TimeProvider.System;
    private static readonly TimeSpan LongestWait = TimeSpan.FromDays(1);
    private DateTimeOffset _nextLook;
    private DateTimeOffset _nextMaintenance;
    private bool _protectionKnown;

    /// <summary>Call it last: from here to the commit, other replicas wait for the number.</summary>
    public async Task ReportAsync(RelayContext context, DbContextOutbox outbox, IReadOnlyDictionary<string, string> events, CancellationToken cancellationToken)
    {
        await LockAsync(context, cancellationToken).ConfigureAwait(false);
        var last = await context.Set<AuditSentDigest>().MaxAsync(digest => (long?)digest.Number, cancellationToken).ConfigureAwait(false) ?? 0;
        var sent = new AuditSentDigest { Number = last + 1, Id = Guid.CreateVersion7(), SentAtUtc = Now, SendAgainAtUtc = Now + options.ConfirmAfter, Events = JsonSerializer.Serialize(events) };
        context.Add(sent);
        await context.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await PublishAsync(outbox, sent).ConfigureAwait(false);
    }

    /// <summary>Sends a digest without events when this service has sent none for a while, so that silence means trouble.</summary>
    public async Task ReportNothingAsync(CancellationToken cancellationToken)
    {
        if (_clock.GetUtcNow() < _nextLook) return;
        await using var scope = scopes.CreateAsyncScope();
        await using var connection = RelayContext.ConnectionOf(scope.ServiceProvider.GetRequiredService<TContext>());
        await using var context = new RelayContext(connection);
        if (await RecentAsync(context, cancellationToken).ConfigureAwait(false)) return;
        await using var transaction = await context.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        await LockAsync(context, cancellationToken).ConfigureAwait(false);
        // Another replica may have sent one while this one waited.
        if (await RecentAsync(context, cancellationToken).ConfigureAwait(false)) return;
        var outbox = Outbox(context);
        await ReportAsync(context, outbox, new Dictionary<string, string>(), cancellationToken).ConfigureAwait(false);
        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        await sending.FlushAsync(outbox).ConfigureAwait(false);
    }

    public async Task<int> ResendAsync(IReadOnlyCollection<long> digests, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(digests);
        return await InTransactionAsync(async (context, outbox) =>
        {
            var found = 0;
            foreach (var number in digests.Distinct())
            {
                if (await context.Set<AuditSentDigest>().SingleOrDefaultAsync(digest => digest.Number == number, cancellationToken).ConfigureAwait(false) is not { } sent) continue;
                found += await RepeatAsync(context, sent, EventsOf(sent), cancellationToken).ConfigureAwait(false);
                await PublishAsync(outbox, sent).ConfigureAwait(false);
            }

            return found;
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Sends what this service still has of these digests, the oldest first, in several transactions.</summary>
    private async Task ResendAsync(AuditDigestRange range, Stopwatch time, CancellationToken cancellationToken)
    {
        const int Most = 100;
        var (next, found) = (range.First, 0);
        while (time.Elapsed < TimeSpan.FromSeconds(20))
        {
            var numbers = await InTransactionAsync(async (context, outbox) =>
            {
                var digests = await context.Set<AuditSentDigest>().Where(digest => digest.Number >= next && digest.Number <= range.Last).OrderBy(digest => digest.Number).Take(Most).ToListAsync(cancellationToken).ConfigureAwait(false);
                foreach (var sent in digests)
                {
                    await RepeatAsync(context, sent, EventsOf(sent), cancellationToken).ConfigureAwait(false);
                    await PublishAsync(outbox, sent).ConfigureAwait(false);
                }

                return digests.ConvertAll(digest => digest.Number);
            }, cancellationToken).ConfigureAwait(false);
            found += numbers.Count;
            if (numbers.Count == Most)
            {
                next = numbers[^1] + 1;
                continue;
            }

            // When some were found, the audit log asks once more for the others, and then this is said.
            if (found == 0) logger.LogError("The audit log asks for the digests {First} to {Last}, which this service does not have any more. The records they named may be missing there.", range.First, range.Last);
            return;
        }
    }

    /// <summary>Does what the audit log answers.</summary>
    public async Task HearAsync(AuditReceipt receipt, CancellationToken cancellationToken)
    {
        var data = receipt.Data;
        if (receipt.Source != AuditContract.SourceOf(options.Product) || data.Producer != options.Producer) return;
        try
        {
            // Wolverine gives a handler a minute. What does not fit in this time is asked for again.
            var time = Stopwatch.StartNew();
            foreach (var range in data.MissingDigests) await ResendAsync(range, time, cancellationToken).ConfigureAwait(false);
            if (data.Confirmed.Count == 0 && data.MissingEvents.Count == 0) return;
            await InTransactionAsync(async (context, _) =>
            {
                var now = Now;
                Guid[] ids = [.. data.Confirmed];
                await context.Set<AuditSentDigest>().Where(digest => ids.Contains(digest.Id) && digest.ConfirmedAtUtc == null)
                    .ExecuteUpdateAsync(set => set.SetProperty(digest => digest.ConfirmedAtUtc, now).SetProperty(digest => digest.SendAgainAtUtc, (DateTimeOffset?)null), cancellationToken).ConfigureAwait(false);
                foreach (var (id, events) in data.MissingEvents)
                {
                    var sent = await context.Set<AuditSentDigest>().SingleOrDefaultAsync(digest => digest.Id == id, cancellationToken).ConfigureAwait(false);
                    var found = sent is null ? 0 : await RepeatAsync(context, sent, [.. EventsOf(sent).Intersect(events)], cancellationToken).ConfigureAwait(false);
                    if (found < events.Count) logger.LogError("The audit log asks for {Count} records of digest {Digest} that this service does not have any more.", events.Count - found, id);
                }

                return 0;
            }, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (!cancellationToken.IsCancellationRequested)
        {
            // Not for the error queue of the host: the audit log asks again, and confirms again when it is asked to.
            logger.LogWarning(exception, "An answer of the audit log could not be handled. The next one says the same.");
        }
    }

    /// <summary>
    /// Sends a digest again that nobody confirmed, in case the digest or its confirmation was lost, and deletes what
    /// was confirmed long enough ago. One replica at a time.
    /// </summary>
    public async Task MaintainAsync(bool send, CancellationToken cancellationToken)
    {
        const int Most = 100;
        var now = Now;
        if (now < _nextMaintenance) return;
        // First, so that a failure here does not come back before its time.
        _nextMaintenance = now + options.MaintenanceInterval;
        var full = await InTransactionAsync(async (context, outbox) =>
        {
            if (!_protectionKnown && !await AuditProtection.IsOnAsync(context, cancellationToken).ConfigureAwait(false))
            {
                logger.LogWarning("PostgreSQL does not protect the audit records of this service: a statement could change one before it is sent. Call ProtectMPAuditRecords in a migration.");
            }

            _protectionKnown = true;
            if (!await context.Database.SqlQueryRaw<bool>("SELECT pg_try_advisory_xact_lock(hashtextextended('mpaudit.maintenance', 0)) AS \"Value\"").SingleAsync(cancellationToken).ConfigureAwait(false)) return false;
            var unconfirmed = !send ? [] : await context.Set<AuditSentDigest>().Where(digest => digest.SendAgainAtUtc <= now).OrderBy(digest => digest.SendAgainAtUtc).Take(Most).ToListAsync(cancellationToken).ConfigureAwait(false);
            foreach (var digest in unconfirmed)
            {
                // After twice the time, and at least once a day.
                var wait = now - digest.SentAtUtc;
                digest.SendAgainAtUtc = now + (wait < options.ConfirmAfter ? options.ConfirmAfter : wait > LongestWait ? LongestWait : wait);
                await PublishAsync(outbox, digest).ConfigureAwait(false);
            }

            await context.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            return await RemoveAsync(context, now, Most, cancellationToken).ConfigureAwait(false) || unconfirmed.Count == Most;
        }, cancellationToken).ConfigureAwait(false);
        if (full) _nextMaintenance = now;
    }

    /// <returns>Whether there may be more.</returns>
    private async Task<bool> RemoveAsync(RelayContext context, DateTimeOffset now, int most, CancellationToken cancellationToken)
    {
        if (options.KeepConfirmed is not { } keep) return false;
        var before = now - keep;
        // The last one stays, because the next number follows it.
        var last = await context.Set<AuditSentDigest>().MaxAsync(digest => (long?)digest.Number, cancellationToken).ConfigureAwait(false);
        var old = await context.Set<AuditSentDigest>().AsNoTracking().Where(digest => digest.ConfirmedAtUtc <= before && digest.Number < last)
            .OrderBy(digest => digest.ConfirmedAtUtc).Take(most).ToListAsync(cancellationToken).ConfigureAwait(false);
        if (old.Count == 0) return false;
        await AuditProtection.AllowCleanupAsync(context, cancellationToken).ConfigureAwait(false);
        Guid[] ids = [.. old.SelectMany(EventsOf)];
        long[] numbers = [.. old.Select(digest => digest.Number)];
        // The digests first: one that is being sent again at this moment is not confirmed any more, and stays with its records.
        var removed = await context.Set<AuditSentDigest>().Where(digest => numbers.Contains(digest.Number) && digest.ConfirmedAtUtc <= before).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        if (removed < numbers.Length) throw new DbUpdateConcurrencyException("A digest was asked for while it was being removed.");
        RelayMetrics.Removed.Add(await context.Set<AuditRecord>().Where(record => ids.Contains(record.EventId)).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false));
        return old.Count == most;
    }

    /// <summary>
    /// Takes the sent mark off the records, so that the relay sends them like new ones, and remembers that they are
    /// not. Their digest is open again and is not removed.
    /// </summary>
    private async Task<int> RepeatAsync(RelayContext context, AuditSentDigest sent, Guid[] events, CancellationToken cancellationToken)
    {
        (sent.ConfirmedAtUtc, sent.SendAgainAtUtc) = (null, Now + options.ConfirmAfter);
        await context.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        var ids = await context.Set<AuditRecord>().Where(record => events.Contains(record.EventId)).Select(record => record.EventId).ToArrayAsync(cancellationToken).ConfigureAwait(false);
        await context.Set<AuditRecord>().Where(record => ids.Contains(record.EventId))
            .ExecuteUpdateAsync(set => set.SetProperty(record => record.SentAtUtc, (DateTimeOffset?)null), cancellationToken).ConfigureAwait(false);
        await context.Database.ExecuteSqlAsync($"INSERT INTO mpaudit.repeated_records (\"EventId\") SELECT unnest({ids}) ON CONFLICT DO NOTHING", cancellationToken).ConfigureAwait(false);
        return ids.Length;
    }

    private static Guid[] EventsOf(AuditSentDigest sent) => [.. JsonSerializer.Deserialize<Dictionary<string, string>>(sent.Events)!.Keys.Select(Guid.Parse)];

    private DateTimeOffset Now => _clock.GetUtcNow().ToUniversalTime();

    /// <summary>On a connection of its own. What goes to the outbox is sent after the commit.</summary>
    private async Task<T> InTransactionAsync<T>(Func<RelayContext, DbContextOutbox, Task<T>> work, CancellationToken cancellationToken)
    {
        await using var scope = scopes.CreateAsyncScope();
        await using var connection = RelayContext.ConnectionOf(scope.ServiceProvider.GetRequiredService<TContext>());
        await using var context = new RelayContext(connection);
        await using var transaction = await context.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        var outbox = Outbox(context);
        var result = await work(context, outbox).ConfigureAwait(false);
        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        await sending.FlushAsync(outbox).ConfigureAwait(false);
        return result;
    }

    public DbContextOutbox Outbox(RelayContext context)
    {
        var outbox = new DbContextOutbox(runtime, []);
        outbox.Enroll(context);
        return outbox;
    }

    /// <summary>
    /// One replica at a time takes a number, until its transaction ends. Without this the key of the table would refuse
    /// the second one, and its whole batch would have to wait for the next try. A sequence would leave a gap after a rollback.
    /// </summary>
    private static Task LockAsync(RelayContext context, CancellationToken cancellationToken) =>
        context.Database.ExecuteSqlRawAsync("SELECT pg_advisory_xact_lock(hashtextextended('mpaudit.sent_digests', 0))", cancellationToken);

    private async Task<bool> RecentAsync(RelayContext context, CancellationToken cancellationToken)
    {
        var last = await context.Set<AuditSentDigest>().OrderByDescending(digest => digest.Number).Select(digest => (DateTimeOffset?)digest.SentAtUtc)
            .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        // In both directions: a digest from a clock that ran far ahead must not keep this service silent.
        if (last is null || (_clock.GetUtcNow() - last.Value).Duration() >= options.DigestInterval) return false;
        _nextLook = last.Value + options.DigestInterval;
        return true;
    }

    private ValueTask PublishAsync(DbContextOutbox outbox, AuditSentDigest sent) => outbox.PublishAsync(new AuditDigest
    {
        Id = sent.Id.ToString(), Source = AuditContract.SourceOf(options.Product, options.Producer), Time = sent.SentAtUtc.ToUniversalTime(),
        Data = new(sent.Number, JsonSerializer.Deserialize<Dictionary<string, string>>(sent.Events)!) { Settings = _settings },
    }, new DeliveryOptions { PartitionKey = "digest" });

    private readonly Dictionary<string, string> _settings = options.Settings(policy);
}
