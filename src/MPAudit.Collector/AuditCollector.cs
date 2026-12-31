using System.Diagnostics.Metrics;
using Microsoft.Extensions.Logging;
using Npgsql;
using Wolverine;
using Wolverine.ErrorHandling;
using Wolverine.Runtime.Handlers;

namespace MPAudit.Collector;

/// <summary>
/// Takes one received message to its end: stored, known already, or quarantined. Whatever else happens is a reason
/// to wait and try again, never to drop the message.
/// </summary>
public sealed class AuditCollector
{
    private static readonly Meter Meter = new("MPAudit.Collector");
    private static readonly Counter<long> Received = Meter.CreateCounter<long>("mpaudit.collector.messages", description: "Messages brought to an end, by result: stored, repeated, digest or quarantined.");
    private static readonly Counter<long> Waits = Meter.CreateCounter<long>("mpaudit.collector.waits", description: "Attempts to store a message that failed and are tried again.");
    /// <summary>What Wolverine sends to a topic to find out whether the broker is back. It is no message of a producer.</summary>
    private static readonly byte[] Probe = [1, 2, 3, 4];
    private readonly AuditGate _gate;
    private readonly AuditStore _store;
    private readonly CancellationToken _stopping;
    private readonly ILogger<AuditCollector> _logger;
    private volatile bool _abandoned;

    internal AuditCollector(AuditCollectorOptions options, AuditGate gate, AuditStore store, CancellationToken stopping, ILogger<AuditCollector> logger)
    {
        Options = options;
        _gate = gate;
        _store = store;
        _stopping = stopping;
        _logger = logger;
    }

    internal AuditCollectorOptions Options { get; }

    /// <summary>Stores or quarantines a message. Throws when neither was possible.</summary>
    public async Task CollectAsync(ReceivedAuditMessage message, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (_abandoned) throw new OperationCanceledException("The host is stopping, and an earlier message was left in the broker.");
        if (message.Body.AsSpan().SequenceEqual(Probe)) return;
        var (accepted, reason, detail) = _gate.Check(message);
        if (accepted is not null)
        {
            try
            {
                if (accepted is AcceptedDigest digest)
                {
                    await _store.StoreAsync(digest, cancellationToken).ConfigureAwait(false);
                    Count("digest");
                    return;
                }

                switch (await _store.StoreAsync((AcceptedEvent)accepted, message.Body, cancellationToken).ConfigureAwait(false))
                {
                    case StoreResult.Stored:
                        Count("stored");
                        return;
                    case StoreResult.Repeated:
                        Count("repeated");
                        return;
                    default:
                        (reason, detail) = (QuarantineReasons.IdentityConflict, accepted.Id.ToString());
                        break;
                }
            }
            catch (PostgresException exception) when (exception.SqlState == AuditStates.MonthRemoved)
            {
                var late = (AcceptedEvent)accepted;
                await _store.QuarantineAsync(message, late, cancellationToken).ConfigureAwait(false);
                Report(message, QuarantineReasons.MonthRemoved, late.Event.Data.RetentionClass);
                return;
            }
            catch (PostgresException exception) when (IsAboutTheValue(exception.SqlState))
            {
                (reason, detail) = (QuarantineReasons.RefusedByDatabase, exception.SqlState);
            }
        }

        await _store.QuarantineAsync(message, reason!, detail, cancellationToken).ConfigureAwait(false);
        Report(message, reason!, detail);
    }

    private void Report(ReceivedAuditMessage message, string reason, string? detail)
    {
        Count("quarantined", reason);
        _logger.LogError("An audit message from {Destination} was quarantined: {Reason} ({Detail}).", message.Destination, reason, detail);
    }

    /// <summary>
    /// Tries a message that failed again and again until it reaches its end. Returns false when the host stops first.
    /// The message then stays in the broker, and so must every later one: Kafka keeps one position for a partition,
    /// so a later message that is reported as received would take this one with it.
    /// </summary>
    internal async Task<bool> PersistAsync(ReceivedAuditMessage message, Exception failure)
    {
        while (!_stopping.IsCancellationRequested && !_abandoned)
        {
            Waits.Add(1);
            _logger.LogWarning(failure, "An audit message from {Destination} could not be stored. It is kept and tried again in {Delay}.", message.Destination, Options.RetryDelay);
            await Task.Delay(Options.RetryDelay, _stopping).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            try
            {
                await CollectAsync(message, _stopping).ConfigureAwait(false);
                return true;
            }
            catch (Exception exception)
            {
                failure = exception;
            }
        }

        _abandoned = true;
        return false;
    }

    /// <summary>
    /// SQLSTATE classes that trying again cannot cure: 22 a bad value, 23 a broken constraint, 54 a value too large.
    /// Everything else, a missing right or table included, is about the database and may be repaired.
    /// </summary>
    private static bool IsAboutTheValue(string sqlState) => sqlState[..2] is "22" or "23" or "54";

    private static void Count(string result, string? reason = null) =>
        Received.Add(1, new KeyValuePair<string, object?>("result", result), new KeyValuePair<string, object?>("reason", reason));
}

/// <summary>The Wolverine handler of the package. It asks the host for nothing: no context and no unit of work.</summary>
public static class ReceivedAuditMessageHandler
{
    /// <summary>
    /// Under Wolverine's own rules a message that fails goes to the dead letters of the host and needs a manual
    /// replay. This rule belongs to this handler alone, so the rules of the host stay as they are.
    /// </summary>
    /// <remarks>
    /// The rule tries again in a loop of its own. Wolverine's DeferAsync would run the handler from inside this rule,
    /// one level deeper each time, and a long outage would end in a stack overflow.
    /// </remarks>
    public static void Configure(HandlerChain chain)
    {
        ArgumentNullException.ThrowIfNull(chain);
        chain.OnAnyException().CustomActionIndefinitely(static async (runtime, lifecycle, exception) =>
        {
            var collector = (AuditCollector)runtime.Services.GetService(typeof(AuditCollector))!;
            if (await collector.PersistAsync((ReceivedAuditMessage)lifecycle.Envelope!.Message!, exception).ConfigureAwait(false))
            {
                await lifecycle.CompleteAsync().ConfigureAwait(false);
            }
        }, "Wait until the audit message is stored");
    }

    /// <summary>Handles one message.</summary>
    public static Task Handle(ReceivedAuditMessage message, AuditCollector collector, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(collector);
        return collector.CollectAsync(message, cancellationToken);
    }
}
