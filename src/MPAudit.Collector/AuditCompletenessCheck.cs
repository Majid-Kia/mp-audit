using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Text.Json;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using MPAudit.Contracts;
using Npgsql;
using Wolverine.Runtime;

namespace MPAudit.Collector;

/// <summary>
/// Compares the digests of the producers with what is stored, and says when an event or a digest is missing or a
/// producer is silent. It tells the producers what is complete and asks them for what is missing. Any number of
/// replicas may run it.
/// </summary>
internal sealed class AuditCompletenessCheck(AuditCollectorOptions options, AuditStore store, IWolverineRuntime runtime, ILogger<AuditCompletenessCheck> logger) : BackgroundService
{
    private const int Batch = 500;
    private static readonly TimeSpan LongestWait = TimeSpan.FromDays(1);
    private readonly Meter _meter = new("MPAudit.Collector");
    private readonly string[] _sources = [.. options.Producers.Select(producer => AuditContract.SourceOf(options.Product, producer.Name))];
    private volatile IReadOnlyList<State> _last = [];
    private Stopwatch? _undisturbed;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _meter.CreateObservableGauge("mpaudit.collector.missing", Observe, description: "What did not reach the audit log, by producer and kind: events, digests, silent as 1, or settings that are not what the profile says.");
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await CheckAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (!stoppingToken.IsCancellationRequested)
            {
                // Whatever the producers sent meanwhile waits in the broker, so none of them may be called silent yet.
                _undisturbed = null;
                logger.LogWarning(exception, "Whether audit events are missing could not be checked. It is tried again in {Interval}.", options.CheckInterval);
            }

            await Task.Delay(options.CheckInterval, stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    public override void Dispose()
    {
        _meter.Dispose();
        base.Dispose();
    }

    private IEnumerable<Measurement<long>> Observe() => _last.SelectMany(state => new[]
    {
        Measure(state, "events", state.Events), Measure(state, "digests", state.Digests), Measure(state, "silent", state.Silent ? 1 : 0), Measure(state, "settings", state.Differ.Length),
    });

    private static Measurement<long> Measure(State state, string kind, long value) => new(value, new KeyValuePair<string, object?>("producer", state.Producer), new KeyValuePair<string, object?>("kind", kind));

    /// <summary>One round, in one transaction. "now()" is the same moment in every statement of it.</summary>
    private async Task CheckAsync(CancellationToken cancellationToken)
    {
        await using var connection = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        await using var turn = new NpgsqlCommand("SELECT pg_try_advisory_xact_lock(hashtextextended('mpaudit.completeness', 0))", connection, transaction);
        if (!(bool)(await turn.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false))!)
        {
            // Another replica is checking. This one only shows the result.
            _last = await StatesAsync().ConfigureAwait(false);
            return;
        }

        _undisturbed ??= Stopwatch.StartNew();
        await RunAsync("INSERT INTO mpaudit.producers (source) SELECT unnest($1) ON CONFLICT DO NOTHING").ConfigureAwait(false);
        var before = await StatesAsync().ConfigureAwait(false);

        // Digests that were missing have come. What is left of their row counts as noticed and asked for now: more may be
        // on its way, and the service sends a long row in several parts. In one statement, because a digest that arrives
        // between two would end a row that is not complete.
        await RunAsync("""
            WITH came AS (
                SELECT m.source, m.number, int8multirange(int8range(m.number, m.through, '[]')) - range_agg(int8range(d.number, d.number, '[]')) AS missing
                FROM mpaudit.missing_digests m JOIN mpaudit.digests d ON d.source = m.source AND d.number BETWEEN m.number AND m.through
                WHERE m.source = ANY ($1) GROUP BY m.source, m.number),
            ended AS (DELETE FROM mpaudit.missing_digests m USING came WHERE m.source = came.source AND m.number = came.number AND NOT came.missing @> came.number)
            INSERT INTO mpaudit.missing_digests (source, number, through, noticed_at, asked_at)
            SELECT source, lower(part), upper(part) - 1, now(), now() FROM came, unnest(missing) part
            ON CONFLICT (source, number) DO UPDATE SET through = excluded.through, noticed_at = excluded.noticed_at, asked_at = excluded.asked_at
            """).ConfigureAwait(false);

        // In parts, until every open digest was looked at in this round. An event under the identity of another one is
        // missing too: the log holds something else.
        while (await RunAsync($"""
            WITH due AS (
                SELECT source, id FROM mpaudit.digests WHERE source = ANY ($1) AND missing IS DISTINCT FROM '{"{}"}' AND (checked_at IS NULL OR checked_at < now()) LIMIT {Batch})
            UPDATE mpaudit.digests d SET checked_at = now(), missing = ARRAY(
                SELECT e.id FROM unnest(d.event_ids, d.payload_hashes) e (id, hash) LEFT JOIN mpaudit.identities i ON i.source = d.source AND i.event_id = e.id
                WHERE i.payload_hash IS DISTINCT FROM e.hash)
            FROM due WHERE d.source = due.source AND d.id = due.id
            """).ConfigureAwait(false) == Batch)
        {
        }

        await RunAsync("""
            UPDATE mpaudit.digests SET overdue = NOT overdue
            WHERE source = ANY ($1) AND overdue <> (cardinality(missing) > 0 AND received_at < now() - $2)
            """, options.MissingAfter).ConfigureAwait(false);

        // A number is missing when a later one has been here for long enough.
        await RunAsync("""
            WITH known AS (
                SELECT source, number, number AS through, received_at < now() - $2 AS old FROM mpaudit.digests
                UNION ALL SELECT source, number, through, true FROM mpaudit.missing_digests),
            steps AS (
                SELECT p.source, k.number, k.old,
                    coalesce(max(k.through) OVER (PARTITION BY p.source ORDER BY k.number ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING), p.received_through) AS previous
                FROM mpaudit.producers p JOIN known k ON k.source = p.source AND k.number > p.received_through
                WHERE p.source = ANY ($1))
            INSERT INTO mpaudit.missing_digests (source, number, through)
            SELECT source, previous + 1, number - 1 FROM steps WHERE old AND number > previous + 1
            ON CONFLICT DO NOTHING
            """, options.MissingAfter).ConfigureAwait(false);

        // The end of the unbroken row of numbers that begins after received_through.
        await RunAsync("""
            UPDATE mpaudit.producers p SET
                received_through = coalesce((
                    SELECT upper(run) - 1 FROM unnest((
                        SELECT range_agg(int8range(number, through, '[]')) FROM (
                            SELECT number, number AS through FROM mpaudit.digests d WHERE d.source = p.source AND d.number > p.received_through
                            UNION ALL SELECT number, through FROM mpaudit.missing_digests m WHERE m.source = p.source AND m.number > p.received_through) known)) run
                    WHERE lower(run) = p.received_through + 1), p.received_through),
                last_digest_at = greatest(p.last_digest_at, (SELECT max(received_at) FROM mpaudit.digests d WHERE d.source = p.source)),
                settings = coalesce((SELECT d.settings FROM mpaudit.digests d WHERE d.source = p.source AND d.settings IS NOT NULL AND d.received_at >= coalesce(p.last_digest_at, '-infinity') ORDER BY d.received_at DESC, d.number DESC LIMIT 1), p.settings)
            WHERE p.source = ANY ($1)
            """).ConfigureAwait(false);

        var confirmed = await ReadAsync("UPDATE mpaudit.digests SET confirmed = true WHERE source = ANY ($1) AND missing = '{}' AND NOT confirmed RETURNING source, id", reader => reader.GetGuid(1)).ConfigureAwait(false);
        // One that arrived during this round still has to end its gap, in the next.
        await RunAsync("""
            DELETE FROM mpaudit.digests d USING mpaudit.producers p
            WHERE p.source = ANY ($1) AND d.source = p.source AND d.number <= p.received_through AND d.missing = '{}'
                AND NOT EXISTS (SELECT FROM mpaudit.missing_digests m WHERE m.source = d.source AND d.number BETWEEN m.number AND m.through)
            """).ConfigureAwait(false);

        await RunAsync("""
            UPDATE mpaudit.producers p SET
                missing_events = (SELECT count(DISTINCT event_id) FROM mpaudit.digests d, unnest(d.missing) event_id WHERE d.source = p.source AND d.overdue),
                missing_digests = (SELECT coalesce(sum(through - number + 1), 0)::bigint FROM mpaudit.missing_digests m WHERE m.source = p.source),
                silent = CASE WHEN coalesce(last_digest_at, registered_at) >= now() - $2 THEN false WHEN $3 THEN true ELSE silent END,
                checked_at = now(), valid_until = now() + $4
            WHERE p.source = ANY ($1)
            """, options.MissingAfter, _undisturbed.Elapsed >= options.MissingAfter, options.CheckInterval + options.CheckInterval + TimeSpan.FromMinutes(1)).ConfigureAwait(false);

        // Asked for again after twice the time, and at least once a day: what is missing may wait for somebody to repair
        // its cause, and until then each try is refused again.
        var events = await ReadAsync("""
            UPDATE mpaudit.digests SET asked_at = now()
            WHERE source = ANY ($1) AND overdue AND (asked_at IS NULL OR now() >= asked_at + least(asked_at - received_at, $2)) RETURNING source, id, missing
            """, reader => (Digest: reader.GetGuid(1), Events: reader.GetFieldValue<Guid[]>(2)), LongestWait).ConfigureAwait(false);
        var digests = await ReadAsync("""
            UPDATE mpaudit.missing_digests SET asked_at = now()
            WHERE source = ANY ($1) AND (asked_at IS NULL OR now() >= asked_at + least(greatest(asked_at - noticed_at, $3), $2)) RETURNING source, number, through
            """, reader => new AuditDigestRange(reader.GetInt64(1), reader.GetInt64(2)), LongestWait, options.MissingAfter).ConfigureAwait(false);

        foreach (var (source, settings) in (await ReadAsync("SELECT source, settings::text FROM mpaudit.producers WHERE source = ANY ($1) AND settings IS NOT NULL", reader => reader.GetString(1)).ConfigureAwait(false)).Select(row => (row.Key, row.Single())))
        {
            string[] differ = [.. Differences(options.ExpectedOf(ProducerOf(source)), JsonSerializer.Deserialize<Dictionary<string, string>>(settings)!)];
            await RunAsync("UPDATE mpaudit.producers SET settings_differ = $3 WHERE source = ANY ($1) AND source = $2 AND settings_differ <> $3", source, differ).ConfigureAwait(false);
        }

        var after = await StatesAsync().ConfigureAwait(false);
        foreach (var (kind, producer, text) in before.Zip(after).SelectMany(pair => Troubles(pair.First, pair.Second))) await RunAsync("SELECT mpaudit.raise_alert($2, $3, $4) FROM (SELECT $1) sources", kind, producer, text).ConfigureAwait(false);
        await RunAsync("""
            WITH many AS (
                SELECT a.subject, a.count FROM mpaudit.alerts a WHERE a.kind = 'capture-gap' AND a.hour = date_trunc('hour', now(), 'UTC') AND a.count > $2
                    AND NOT EXISTS (SELECT FROM mpaudit.alerts m WHERE m.kind = 'many-capture-gaps' AND m.subject = a.subject AND m.hour = a.hour))
            SELECT mpaudit.raise_alert('many-capture-gaps', subject, format('%s saved %s changes in one hour that it could not record.', subject, count)) FROM many, (SELECT $1) sources
            """, (long)options.GapAlertPerHour).ConfigureAwait(false);
        await RunAsync("DELETE FROM mpaudit.alerts USING (SELECT $1) sources WHERE raised_at < now() - interval '90 days'").ConfigureAwait(false);
        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        _last = after;
        foreach (var (old, now) in before.Zip(after)) Tell(old, now);

        // After the commit, and not again when one gets lost: the producer repeats what nobody confirms, and the
        // questions are repeated above.
        foreach (var source in _sources)
        {
            foreach (var ids in confirmed[source].Chunk(1000)) await AnswerAsync(source, new("", ids, [], None)).ConfigureAwait(false);
            foreach (var ranges in digests[source].Chunk(100)) await AnswerAsync(source, new("", [], ranges, None)).ConfigureAwait(false);
            foreach (var part in Parts(events[source])) await AnswerAsync(source, new("", [], [], part.ToDictionary(p => p.Digest, IReadOnlyList<Guid> (p) => p.Events))).ConfigureAwait(false);
        }

        async Task<int> RunAsync(string sql, params object[] values)
        {
            await using var command = new NpgsqlCommand(sql, connection, transaction) { Parameters = { new() { Value = _sources } } };
            foreach (var value in values) command.Parameters.Add(new() { Value = value });
            return await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        async Task<ILookup<string, T>> ReadAsync<T>(string sql, Func<NpgsqlDataReader, T> map, params object[] values)
        {
            List<(string Source, T Value)> rows = [];
            await using var command = new NpgsqlCommand(sql, connection, transaction) { Parameters = { new() { Value = _sources } } };
            foreach (var value in values) command.Parameters.Add(new() { Value = value });
            await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false)) rows.Add((reader.GetString(0), map(reader)));
            return rows.ToLookup(row => row.Source, row => row.Value);
        }

        async Task<List<State>> StatesAsync()
        {
            List<State> states = [];
            await using var command = new NpgsqlCommand("SELECT source, missing_events, missing_digests, silent, settings_differ FROM mpaudit.producers WHERE source = ANY ($1) ORDER BY source", connection, transaction) { Parameters = { new() { Value = _sources } } };
            await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                states.Add(new(ProducerOf(reader.GetString(0)), reader.GetInt64(1), reader.GetInt64(2), reader.GetBoolean(3), reader.GetFieldValue<string[]>(4)));
            }

            return states;
        }
    }

    private static readonly Dictionary<Guid, IReadOnlyList<Guid>> None = [];

    /// <summary>At most ten digests in one answer, and fewer when they miss many events: the broker refuses about a megabyte.</summary>
    internal static IEnumerable<IReadOnlyList<(Guid Digest, Guid[] Events)>> Parts(IEnumerable<(Guid Digest, Guid[] Events)> digests)
    {
        List<(Guid, Guid[])> part = [];
        var ids = 0;
        foreach (var digest in digests)
        {
            if (part.Count == 10 || (part.Count > 0 && ids + digest.Events.Length > 10_000))
            {
                yield return part;
                (part, ids) = ([], 0);
            }

            part.Add(digest);
            ids += digest.Events.Length;
        }

        if (part.Count > 0) yield return part;
    }

    private static string ProducerOf(string source) => source[(source.LastIndexOf('/') + 1)..];

    private ValueTask AnswerAsync(string source, AuditReceiptData data) => new MessageBus(runtime).PublishAsync(new AuditReceipt
    {
        Id = Guid.CreateVersion7().ToString(), Source = AuditContract.SourceOf(options.Product), Time = DateTimeOffset.UtcNow, Data = data with { Producer = ProducerOf(source) },
    });

    /// <summary>Once for each change, and not in every round.</summary>
    private void Tell(State before, State after)
    {
        foreach (var (kind, _, text) in Troubles(before, after)) logger.LogError("{Text} ({Kind})", text, kind);
        if (before.IsTrouble && !after.IsTrouble) logger.LogInformation("Nothing of {Producer} is missing in the audit log any more.", after.Producer);
        if (before.Differ.Length > 0 && after.Differ.Length == 0) logger.LogInformation("{Producer} runs with the settings of the audit profile again.", after.Producer);
    }

    private IEnumerable<(string Kind, string Producer, string Text)> Troubles(State before, State after)
    {
        var name = after.Producer;
        if (after.Events > before.Events) yield return (AuditAlertKinds.MissingEvents, name, $"{after.Events} audit events of {name} did not reach the audit log. The service is asked to send them again. If that does not help, look in the quarantine.");
        if (after.Digests > before.Digests) yield return (AuditAlertKinds.MissingDigests, name, $"{after.Digests} audit digests of {name} are missing, and with them perhaps events. The service is asked to send them again.");
        if (after.Silent && !before.Silent) yield return (AuditAlertKinds.Silent, name, $"{name} has told the audit log nothing for more than {options.MissingAfter}. Its relay may have stopped, or its messages do not arrive.");
        if (after.Differ.Length > 0 && !after.Differ.SequenceEqual(before.Differ)) yield return (AuditAlertKinds.Settings, name, $"{name} does not run with the settings of the audit profile. {string.Join(" ", after.Differ)}");
    }

    /// <summary>One sentence for each setting that is not what the profile says. What the profile leaves out is not compared.</summary>
    internal static IEnumerable<string> Differences(IReadOnlyDictionary<string, string> expected, IReadOnlyDictionary<string, string> found)
    {
        foreach (var (name, value) in expected.OrderBy(setting => setting.Key, StringComparer.Ordinal))
        {
            if (!found.TryGetValue(name, out var own)) yield return $"{name} is '{value}' in the profile, and the service does not say what it has.";
            else if (own != value) yield return $"{name} is '{value}' in the profile and '{own}' in the service.";
        }
    }

    private sealed record State(string Producer, long Events, long Digests, bool Silent, string[] Differ)
    {
        public bool IsTrouble => Events > 0 || Digests > 0 || Silent;
    }
}
