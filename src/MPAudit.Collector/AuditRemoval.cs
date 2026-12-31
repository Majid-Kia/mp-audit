using System.Diagnostics.Metrics;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;
using NpgsqlTypes;

namespace MPAudit.Collector;

/// <summary>
/// Removes the events whose period has passed, one retention class and month at a time, after asking the legal holds.
/// Each step commits, so a run that breaks off is taken up by the next from the hold check. When anything is in doubt the
/// events stay. Any number of replicas may run it. See HLD 10.4 and 10.5.
/// </summary>
internal sealed class AuditRemoval(AuditCollectorOptions options, ILogger<AuditRemoval> logger) : BackgroundService
{
    private static readonly TimeSpan Soon = TimeSpan.FromMinutes(15);
    private static readonly Meter Meter = new("MPAudit.Collector");
    private static readonly Counter<long> Removed = Meter.CreateCounter<long>("mpaudit.collector.removed", description: "Events removed because their period had passed, by retention class.");
    private static readonly Counter<long> Failures = Meter.CreateCounter<long>("mpaudit.collector.removal.failures", description: "Runs of the removal that stopped with an error. Nothing is removed until one succeeds.");
    /// <summary>A selector with a field this version does not know may cover more than it seems to.</summary>
    private static readonly JsonSerializerOptions Strict = new() { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow };
    private readonly AuditRemovalOptions _removal = options.Removal;
    private readonly NpgsqlDataSource _source = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(options.Removal.ConnectionString) { Pooling = false });

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var finished = false;
            try
            {
                finished = await RunAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (!stoppingToken.IsCancellationRequested)
            {
                Failures.Add(1);
                logger.LogError(exception, "Old audit events could not be removed. They stay until a later run succeeds.");
            }

            await Task.Delay(finished || _removal.Interval < Soon ? _removal.Interval : Soon, stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    public override void Dispose()
    {
        _source.Dispose();
        base.Dispose();
    }

    /// <summary>One run. False when a month has to wait for a later one.</summary>
    internal async Task<bool> RunAsync(CancellationToken cancellationToken)
    {
        await using var connection = await _source.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
        // Held until the connection closes or breaks. In a pool it would stay open, and the lock with it. Every step runs on it, so no step outlives it.
        if (!await ScalarAsync<bool>(connection, null, "SELECT pg_try_advisory_lock(hashtextextended('mpaudit.removal', 0))", cancellationToken).ConfigureAwait(false)) return true;

        string[] classes = [.. _removal.Periods.Keys], periods = [.. _removal.Periods.Values];
        var finished = true;
        foreach (var (name, month) in await MonthsAsync(connection, "SELECT retention_class, month FROM mpaudit.close_months($1, $2)", cancellationToken, classes, periods).ConfigureAwait(false))
        {
            finished &= await RemoveAsync(connection, name, month, cancellationToken).ConfigureAwait(false);
        }

        foreach (var (name, month) in await MonthsAsync(connection, "SELECT DISTINCT retention_class, month FROM mpaudit.removals WHERE identities_until <= now()", cancellationToken).ConfigureAwait(false))
        {
            for (var day = month; day.Month == month.Month; day = day.AddDays(1))
            {
                await ScalarAsync<long>(connection, null, "SELECT mpaudit.forget_identities($1, $2)", cancellationToken, name, day).ConfigureAwait(false);
            }
        }

        return finished;
    }

    private async Task<bool> RemoveAsync(NpgsqlConnection connection, string name, DateOnly month, CancellationToken cancellationToken)
    {
        if (await ScalarAsync<bool>(connection, null, "SELECT EXISTS (SELECT FROM mpaudit.unsealed WHERE retention_class = $1 AND month = $2)", cancellationToken, name, month).ConfigureAwait(false))
        {
            logger.LogInformation("Some events of {Class} in {Month:yyyy-MM} are not sealed yet, so the month is removed later.", name, month);
            return false;
        }

        if (!await ScalarAsync<bool>(connection, null, "SELECT mpaudit.is_archived($1, $2)", cancellationToken, name, month).ConfigureAwait(false))
        {
            logger.LogInformation("Some events of {Class} in {Month:yyyy-MM} are not in the archive yet, so the month is removed later.", name, month);
            return false;
        }

        if (!await CheckHoldsAsync(connection, name, month, cancellationToken).ConfigureAwait(false)) return true;
        await RunAsync(connection, null, "SELECT mpaudit.authorize_removal($1, $2)", cancellationToken, name, month).ConfigureAwait(false);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!await ScalarAsync<bool>(connection, transaction, "SELECT mpaudit.remove_month($1, $2, $3)", cancellationToken, name, month, _removal.ReleaseGrace).ConfigureAwait(false))
            {
                await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
                logger.LogInformation("A legal hold or the events of {Class} in {Month:yyyy-MM} changed while they were about to be removed. The holds are asked again.", name, month);
                return false;
            }
        }
        catch (PostgresException exception) when (exception.SqlState is PostgresErrorCodes.LockNotAvailable or PostgresErrorCodes.DeadlockDetected or "22MP2")
        {
            logger.LogInformation("The events of {Class} in {Month:yyyy-MM} are in use or not in the archive yet, so they are removed later.", name, month);
            return false;
        }

        await using var record = new NpgsqlCommand("SELECT events - held, held, holds::text FROM mpaudit.removals WHERE retention_class = $1 AND month = $2 ORDER BY round DESC LIMIT 1", connection, transaction) { Parameters = { AuditStore.Text(name), new() { Value = month } } };
        long removed, held;
        CheckedHold[] holds;
        await using (var reader = await record.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false))
        {
            await reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            (removed, held, holds) = (reader.GetInt64(0), reader.GetInt64(1), Holds(reader.GetString(2)));
        }

        await TellAsync(connection, transaction, holds, name, month, cancellationToken).ConfigureAwait(false);
        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        Removed.Add(removed, new KeyValuePair<string, object?>("retention_class", name));
        logger.LogInformation("{Removed} audit events of {Class} in {Month:yyyy-MM} were removed, because their period has passed. Legal holds keep {Held}.", removed, name, month, held);
        return true;
    }

    /// <summary>
    /// Finds what the legal holds cover, on one snapshot, and records it. False when nothing may go. A hold that cannot be
    /// read ends the run.
    /// </summary>
    private async Task<bool> CheckHoldsAsync(NpgsqlConnection connection, string name, DateOnly month, CancellationToken cancellationToken)
    {
        await using var transaction = await connection.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead, cancellationToken).ConfigureAwait(false);
        await RunAsync(connection, transaction, "DELETE FROM mpaudit.held_events WHERE retention_class = $1 AND month = $2", cancellationToken, name, month).ConfigureAwait(false);
        List<(CheckedHold Hold, AuditHoldSelector Selector)> keeping = [];
        await using (var command = new NpgsqlCommand("SELECT id, scope, version, selector FROM mpaudit.keeping_holds($1)", connection, transaction) { Parameters = { new() { Value = _removal.ReleaseGrace } } })
        {
            await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                keeping.Add((new(reader.GetGuid(0), reader.GetString(1), reader.GetInt32(2), 0, false), JsonSerializer.Deserialize<AuditHoldSelector>(reader.GetString(3), Strict)!));
            }
        }

        foreach (var (hold, selector) in keeping)
        {
            await RunAsync(connection, transaction, "SELECT set_config('mpaudit.scopes', $1::text, true)", cancellationToken, new object[] { new[] { hold.Scope } }).ConfigureAwait(false);
            await using var command = new NpgsqlCommand { Connection = connection, Transaction = transaction, CommandTimeout = 0 };
            string Value(object value)
            {
                command.Parameters.Add(value is string text ? AuditStore.Text(text) : new() { Value = value });
                return "$" + command.Parameters.Count.ToString(System.Globalization.CultureInfo.InvariantCulture);
            }

            var first = new DateTimeOffset(month.ToDateTime(TimeOnly.MinValue), TimeSpan.Zero);
            var (@class, start, id) = (Value(name), Value(month), Value(hold.Id));
            command.CommandText = $"""
                INSERT INTO mpaudit.held_events (retention_class, month, source, event_id, hold_id)
                SELECT {@class}, {start}, source, event_id, {id} FROM mpaudit.events
                WHERE retention_class = {@class} AND event_time >= {Value(first)} AND event_time < {Value(first.AddMonths(1))} AND ({selector.ToSql(hold.Scope, Value)})
                """;
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        await using var check = new NpgsqlCommand("SELECT removable, changed, holds::text FROM mpaudit.record_hold_check($1, $2, $3, $4)", connection, transaction)
        {
            CommandTimeout = 0,
            Parameters =
            {
                AuditStore.Text(name), new() { Value = month }, new() { Value = JsonSerializer.Serialize(keeping.Select(entry => entry.Hold)), NpgsqlDbType = NpgsqlDbType.Jsonb },
                new() { Value = _removal.HoldRule == AuditHoldRule.Partition },
            },
        };
        bool removable, changed;
        CheckedHold[] holds;
        await using (var reader = await check.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false))
        {
            await reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            (removable, changed, holds) = (reader.GetBoolean(0), reader.GetBoolean(1), Holds(reader.GetString(2)));
        }

        if (!removable && changed) await TellAsync(connection, transaction, holds, name, month, cancellationToken).ConfigureAwait(false);
        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        return removable;
    }

    /// <summary>One event for each hold that keeps events of the month beyond their period, or does not any more.</summary>
    private async Task TellAsync(NpgsqlConnection connection, NpgsqlTransaction transaction, CheckedHold[] holds, string name, DateOnly month, CancellationToken cancellationToken)
    {
        foreach (var hold in holds.Where(hold => hold.Events > 0))
        {
            Dictionary<string, string> about = new() { ["retentionClass"] = name, ["month"] = month.ToString("yyyy-MM", System.Globalization.CultureInfo.InvariantCulture) };
            if (!hold.Ended) about["events"] = hold.Events.ToString(System.Globalization.CultureInfo.InvariantCulture);
            await AuditHolds.StoreEventAsync(connection, transaction, options.Product, _removal.LongestClass(options.RetentionClasses), hold.Ended ? "audit.hold.events-given-up" : "audit.hold.events-kept",
                hold.Id, hold.Scope, hold.Version, new("system", null, null, "retention"), about, cancellationToken).ConfigureAwait(false);
        }
    }

    private static CheckedHold[] Holds(string json) => JsonSerializer.Deserialize<CheckedHold[]>(json)!;

    private static async Task<List<(string Class, DateOnly Month)>> MonthsAsync(NpgsqlConnection connection, string sql, CancellationToken cancellationToken, params object[] values)
    {
        List<(string, DateOnly)> months = [];
        await using var command = Command(connection, null, sql, values);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false)) months.Add((reader.GetString(0), reader.GetFieldValue<DateOnly>(1)));
        return months;
    }

    private static async Task RunAsync(NpgsqlConnection connection, NpgsqlTransaction? transaction, string sql, CancellationToken cancellationToken, params object[] values)
    {
        await using var command = Command(connection, transaction, sql, values);
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task<T> ScalarAsync<T>(NpgsqlConnection connection, NpgsqlTransaction? transaction, string sql, CancellationToken cancellationToken, params object[] values)
    {
        await using var command = Command(connection, transaction, sql, values);
        return (T)(await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false))!;
    }

    // A month may hold many millions of events, and nobody waits for the answer.
    private static NpgsqlCommand Command(NpgsqlConnection connection, NpgsqlTransaction? transaction, string sql, object[] values)
    {
        var command = new NpgsqlCommand(sql, connection, transaction) { CommandTimeout = 0 };
        foreach (var value in values) command.Parameters.Add(value is string text ? AuditStore.Text(text) : new() { Value = value });
        return command;
    }

    private sealed record CheckedHold(
        [property: JsonPropertyName("id")] Guid Id, [property: JsonPropertyName("scope")] string Scope, [property: JsonPropertyName("version")] int Version,
        [property: JsonPropertyName("events")] long Events, [property: JsonPropertyName("ended")] bool Ended);
}
