using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using MPAudit.Collector;
using MPAudit.Collector.Tests;
using MPAudit.Contracts;
using MPAudit.Tests;
using Npgsql;
using Xunit;

namespace MPAudit.Integrity.Tests;

/// <summary>Level 3. The ledger and the archive are databases of their own; in the tests they share a server with the log.</summary>
public sealed class ArchiveTests : IntegrityTest, IAsyncLifetime
{
    private static readonly Dictionary<string, string> Periods = new() { ["standard"] = "P1Y", ["financial"] = "P5Y" };
    private string ArchiveName => Audit.AuditDatabaseName.Replace("audit_", "archive_");
    private string LedgerName => Audit.AuditDatabaseName.Replace("audit_", "ledger_");
    // The users of the log get the same work there. In a product they are others.
    private string ArchiveAdmin => On(Audit.Admin, ArchiveName);
    private string LedgerAdmin => On(Audit.Admin, LedgerName);
    private AuditArchive Archive => new(On(Audit.SealerConnection, ArchiveName), On(Audit.ReaderConnection, ArchiveName));
    private PostgreSqlAuditLedger _ledger = null!;

    private static string On(string connection, string database) => new NpgsqlConnectionStringBuilder(connection) { Database = database, Pooling = false }.ConnectionString;

    async Task IAsyncLifetime.InitializeAsync()
    {
        await InitializeAsync();
        if (Audit is null) return;
        await Audit.SqlAsync($"CREATE DATABASE {ArchiveName}");
        await Audit.SqlAsync($"CREATE DATABASE {LedgerName}");
        await AuditHost.RunAsync(Audit.Admin, "SELECT 1");
        _ledger = new(On(Audit.SealerConnection, LedgerName));
    }

    async Task IAsyncLifetime.DisposeAsync()
    {
        if (Audit is not null)
        {
            await _ledger.DisposeAsync();
            foreach (var name in new[] { ArchiveName, LedgerName }) await AuditHost.RunAsync(Service.Postgres!, $"DROP DATABASE IF EXISTS {name} WITH (FORCE)");
        }

        await DisposeAsync();
    }

    /// <summary>Starts the sealing, and makes the archive and the ledger twice.</summary>
    private async Task PrepareAsync()
    {
        await Audit.StartSealingAsync();
        for (var i = 0; i < 2; i++)
        {
            await AuditDatabase.MigrateArchiveAsync(ArchiveAdmin, Periods, Audit.SealerRole, Audit.ReaderRole);
            await PostgreSqlAuditLedger.MigrateAsync(LedgerAdmin, Audit.SealerRole, Audit.ReaderRole);
        }
    }

    private AuditCopier Copier(Action<AuditIntegrityOptions>? change = null) => new(Options(options =>
    {
        (options.Ledger, options.Archive) = (_ledger, Archive);
        change?.Invoke(options);
    }), Logger<AuditCopier>());

    private async Task CopyAsync()
    {
        await using var copier = Copier();
        await copier.CopyAsync(default);
    }

    private async Task<string> StateAsync() => $"{await Audit.ScalarAsync<long>("SELECT max(number) FROM mpaudit.checkpoints")} {(await _ledger.LastAsync(default))?.Number ?? 0} {await ScalarAsync<long>("SELECT coalesce(max(number), 0) FROM mpaudit.checkpoints")}";

    private async Task<T> ScalarAsync<T>(string sql, string? database = null)
    {
        await using var connection = new NpgsqlConnection(database ?? ArchiveAdmin);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand(sql, connection);
        return (T)(await command.ExecuteScalarAsync())!;
    }

    private Task<long> CountAsync(string from) => ScalarAsync<long>("SELECT count(*) FROM " + from);

    /// <summary>The archive verifies by itself, and has the events of the log to the last column.</summary>
    private async Task SameAsync()
    {
        const string All = "SELECT coalesce(md5(string_agg(to_jsonb(e)::text, '|' ORDER BY event_time, source, event_id)), '') FROM mpaudit.events e";
        var result = await AuditVerifier.VerifyAsync(Archive.ReaderConnectionString, [_signer.Public], $"{(await _ledger.LastAsync(default))!.Number}:{(await _ledger.LastAsync(default))!.Hash}");
        Assert.Equal(("", 0L), (string.Join("|", result.Problems), result.Waiting));
        Assert.Equal(await Audit.CountAsync("mpaudit.events"), result.Events);
        Assert.Equal(await Audit.ScalarAsync<string>(All), await ScalarAsync<string>(All));
    }

    [IntegrationFact]
    public async Task Every_checkpoint_goes_to_the_ledger_and_its_events_to_the_archive()
    {
        await PrepareAsync();
        await CopyAsync();
        await Audit.StoreAsync(Event("1"), Event("2", April), Event("3", tenant: "t-2"), Event("4", retention: "financial"));
        await SealAsync();
        // Larger than one insert, and time in microseconds, NUL-free text of every kind.
        await Audit.StoreAsync([.. Enumerable.Range(0, 12).Select(i => Audit.Event("large " + i, data => data with { Scope = new(AuditEventScope.Tenant, "t-1"), Reason = string.Concat(Enumerable.Repeat("ü\"\\\n😀", 60_000)) }, March.AddTicks(i * 17)))]);
        await SealAsync(batchSize: 5);
        await SealAsync();
        Assert.Equal("3 0 0", await StateAsync());
        await Task.WhenAll(CopyAsync(), CopyAsync(), CopyAsync());
        await CopyAsync();
        Assert.Equal("3 3 3", await StateAsync());
        await SameAsync();
        Assert.Equal(0, await Audit.CountAsync("mpaudit.alerts"));
        // Not one event is waiting for a seal there, because nothing is ever sealed there.
        Assert.Contains("is the archive", (await Assert.ThrowsAsync<InvalidOperationException>(() => AuditDatabase.MigrateAsync(ArchiveAdmin, sealerRole: Audit.SealerRole))).Message);
        Assert.Contains("not an archive", (await Assert.ThrowsAsync<InvalidOperationException>(() => AuditDatabase.MigrateArchiveAsync(Audit.Admin, Periods, Audit.SealerRole, Audit.ReaderRole))).Message);
    }

    [IntegrationFact]
    public async Task No_month_leaves_the_log_before_the_archive_has_it_and_then_it_leaves_both()
    {
        await PrepareAsync();
        await Audit.StoreAsync(Event("1"), Event("2"), Event("3"), Event("4", April));
        await using var holds = Holds();
        var hold = await HeldAsync(holds, "2");
        await SealAsync();
        await using (var copier = Copier(options => options.Archive = null))
        {
            await copier.CopyAsync(default);
            // Without an archive a month waits for the seals only. The first copy starts it.
            Assert.Equal(0, await Audit.CountAsync("mpaudit.archiving"));
        }

        await Audit.SqlAsync("SELECT mpaudit.start_archiving()");
        Assert.Equal(0, await RemoveAsync());
        // Whoever calls the functions by themselves is refused too.
        var refused = await Assert.ThrowsAsync<PostgresException>(() => AuditHost.RunAsync(Audit.RemovalConnection, """
            SELECT * FROM mpaudit.close_months('{standard}', '{P1Y}');
            SELECT * FROM mpaudit.record_hold_check('standard', '2020-04-01', '[]', false);
            SELECT mpaudit.authorize_removal('standard', '2020-04-01');
            UPDATE mpaudit.removals SET holds = holds WHERE false;
            """));
        Assert.Equal("42501", refused.SqlState);
        await Audit.SqlAsync("UPDATE mpaudit.legal_holds SET review_date = review_date");
        refused = await Assert.ThrowsAsync<PostgresException>(() => Audit.SqlAsync("""
            SELECT * FROM mpaudit.close_months('{standard}', '{P1Y}');
            SELECT * FROM mpaudit.record_hold_check('standard', '2020-04-01', (SELECT jsonb_agg(jsonb_build_object('id', id, 'scope', scope, 'version', version)) FROM mpaudit.legal_holds), false);
            SELECT mpaudit.authorize_removal('standard', '2020-04-01');
            SELECT mpaudit.remove_month('standard', '2020-04-01', '0');
            """));
        Assert.Equal("22MP2", refused.SqlState);

        await CopyAsync();
        await SameAsync();
        Assert.Equal(2, await RemoveAsync());
        // The log has removed them, and the archive still has all of them until it gets the signed record.
        Assert.Equal((1L, 4L), (await Audit.CountAsync("mpaudit.events WHERE retention_class = 'standard'"), await CountAsync("mpaudit.events WHERE retention_class = 'standard'")));
        Assert.Empty((await AuditVerifier.VerifyAsync(Archive.ReaderConnectionString, [_signer.Public])).Problems);
        await SealAsync();
        await CopyAsync();
        await SameAsync();
        Assert.Equal(1, await CountAsync("mpaudit.events WHERE retention_class = 'standard'"));

        // The hold ends. The next round goes the same way.
        var asked = await holds.RequestReleaseAsync(["tenant:t-1"], hold.Id, "settled", "S-1", new("lara", "web"), default);
        await holds.DecideAsync(["tenant:t-1"], hold.Id, asked.Requests[^1].Id, true, null, new("omid", "web"), default);
        await Audit.SqlAsync("UPDATE mpaudit.legal_holds SET released_at = now() - interval '90 days'");
        await SealAsync();
        Assert.Equal(3, await RemoveAsync());
        await SealAsync();
        await CopyAsync();
        await SameAsync();
        Assert.Equal((0L, 0L), (await CountAsync("mpaudit.events WHERE retention_class = 'standard'"), await CountAsync("mpaudit.batches WHERE retention_class = 'standard'")));
        Assert.Equal(0, await Audit.CountAsync("mpaudit.alerts"));
    }

    /// <summary>The archive of a log that has run, and removed, for years.</summary>
    [IntegrationFact]
    public async Task An_archive_that_comes_later_gets_what_is_left()
    {
        await PrepareAsync();
        await Audit.StoreAsync(Event("1"), Event("2"), Event("3", April));
        await using var holds = Holds();
        var hold = await HeldAsync(holds, "2");
        await SealAsync();
        await Audit.StoreAsync(Event("4", April.AddYears(4)));
        await SealAsync();
        Assert.True(await RemoveAsync() >= 2);
        await SealAsync();
        var asked = await holds.RequestReleaseAsync(["tenant:t-1"], hold.Id, "settled", "S-1", new("lara", "web"), default);
        await holds.DecideAsync(["tenant:t-1"], hold.Id, asked.Requests[^1].Id, true, null, new("omid", "web"), default);
        await Audit.SqlAsync("UPDATE mpaudit.legal_holds SET released_at = now() - interval '90 days'");
        await SealAsync();
        await RemoveAsync();
        await SealAsync();
        await Audit.SqlAsync("SELECT mpaudit.start_archiving()");
        await using var copier = Copier();
        Assert.Equal((0, false), await copier.ArchivedAsync(default));
        await copier.CopyAsync(default);
        Assert.Equal((5, true), await copier.ArchivedAsync(default));
        await SameAsync();
        Assert.Equal(0, await Audit.CountAsync("mpaudit.alerts"));
    }

    public static TheoryData<string, string> Damage => new()
    {
        { "UPDATE mpaudit.events SET event = jsonb_set(event, '{data,action}', '\"Deleted\"') WHERE entity_id = '2'", "Event * was changed." },
        { "DELETE FROM mpaudit.events WHERE entity_id = '2'", "1 events of batch 1 of standard 2020-04 of tenant:t-1 are missing." },
        { "DELETE FROM mpaudit.batches WHERE month = '2020-04-01'", "Batch 1 of standard 2020-04 of tenant:t-1 is missing, with 1 events." },
        { "UPDATE mpaudit.batches SET payload_hashes[1] = 'x' WHERE month = '2020-04-01'", "Batch 1 of standard 2020-04 of tenant:t-1 was changed." },
        { "UPDATE mpaudit.checkpoints SET content = jsonb_set(content, '{batches}', '[]') WHERE number = 2", "Checkpoint 2 of the audit log is not what was signed." },
        { "UPDATE mpaudit.checkpoints SET hash = 'x' WHERE number = 1", "The ledger has checkpoint 1, and the audit log has another one with this number." },
        { "DELETE FROM mpaudit.checkpoints", "The ledger has checkpoint 1, and the audit log has none with this number." },
    };

    [IntegrationTheory]
    [MemberData(nameof(Damage))]
    public async Task What_is_not_what_was_signed_is_not_copied_and_told(string sql, string expected)
    {
        await PrepareAsync();
        await Audit.StoreAsync(Event("1"));
        await SealAsync();
        await CopyAsync();
        await Audit.StoreAsync(Event("2", April));
        await SealAsync();
        await Audit.SqlAsync(sql);
        await CopyAsync();
        Assert.Equal((1L, 1L), (await CountAsync("mpaudit.checkpoints"), await CountAsync("mpaudit.events")));
        var text = await Audit.ScalarAsync<string>("SELECT string_agg(text, '|') FROM mpaudit.alerts WHERE kind = 'not-intact'");
        Assert.Matches("^" + System.Text.RegularExpressions.Regex.Escape(expected).Replace("\\*", ".*") + "$", text);
    }

    /// <summary>What nobody can see in the log alone: its end was taken away, and it goes on from there.</summary>
    [IntegrationFact]
    public async Task The_ledger_knows_that_the_newest_events_were_taken_away()
    {
        await PrepareAsync();
        await Audit.StoreAsync(Event("1"));
        await SealAsync();
        await Audit.StoreAsync(Event("2", April));
        await SealAsync();
        await CopyAsync();
        await Audit.SqlAsync("DELETE FROM mpaudit.events WHERE entity_id = '2'; DELETE FROM mpaudit.batches WHERE month = '2020-04-01'; DELETE FROM mpaudit.checkpoints WHERE number = 2");
        Assert.Empty((await VerifyAsync()).Problems);
        var last = (await _ledger.LastAsync(default))!;
        Assert.Equal(["The checkpoints end with number 1, and number 2 was written down."], (await VerifyAsync($"{last.Number}:{last.Hash}")).Problems);
        // Sealed again with the right key, which the host has.
        await Audit.StoreAsync(Event("3", April));
        await SealAsync();
        await CopyAsync();
        Assert.Contains("another one with this number", await Audit.ScalarAsync<string>("SELECT text FROM mpaudit.alerts WHERE kind = 'not-intact'"));
        Assert.Equal(1, await CountAsync("mpaudit.events WHERE entity_id = '2'"));
    }

    [IntegrationFact]
    public async Task An_archive_that_stopped_in_the_middle_or_came_back_from_a_backup_goes_on()
    {
        await PrepareAsync();
        for (var i = 1; i <= 3; i++)
        {
            await Audit.StoreAsync(Event($"{i}", March.AddMonths(i)));
            await SealAsync();
        }

        await CopyAsync();
        // The copy was committed, and the note in the log was not.
        await Audit.SqlAsync("UPDATE mpaudit.archiving SET through = 1");
        await CopyAsync();
        Assert.Equal((3, 0), (await Audit.ScalarAsync<long>("SELECT through FROM mpaudit.archiving"), await Audit.CountAsync("mpaudit.alerts")));

        // The backup is from before the last two.
        await AuditHost.RunAsync(ArchiveAdmin, "DELETE FROM mpaudit.checkpoints WHERE number > 1; DELETE FROM mpaudit.batches WHERE month > '2020-04-01'; DELETE FROM mpaudit.events WHERE event_time > '2020-05-01'");
        await CopyAsync();
        Assert.Equal(1, await Audit.CountAsync("mpaudit.alerts WHERE kind = 'not-intact' AND subject LIKE '% archive'"));
        Assert.Equal("3 3 3", await StateAsync());
        await SameAsync();
    }

    [IntegrationFact]
    public async Task The_archive_and_the_ledger_defend_themselves_against_the_audit_host()
    {
        await PrepareAsync();
        await Audit.StoreAsync(Event("1"), Event("2", DateTimeOffset.UtcNow));
        await SealAsync();
        await CopyAsync();
        var last = (await _ledger.LastAsync(default))!;
        async Task Refused(string state, string connection, string sql) => Assert.Equal((state, sql), ((await Assert.ThrowsAsync<PostgresException>(() => AuditHost.RunAsync(connection, sql))).SqlState, sql));
        foreach (var sql in new[] { "DELETE FROM mpaudit.events", "UPDATE mpaudit.events SET action = 'x'", "DELETE FROM mpaudit.batches", "DELETE FROM mpaudit.checkpoints", "DELETE FROM mpaudit.removals", "UPDATE mpaudit.archive_periods SET period = '0'", "TRUNCATE mpaudit.events" })
        {
            await Refused("42501", Archive.ConnectionString, sql);
            await Refused("42501", Archive.ReaderConnectionString, sql);
        }

        // It can say that a period of a day has passed. The archive has a period of its own.
        static string Remove(string name, string month, string period) => $"SELECT mpaudit.archive_removal('{name}', '{month}', 1, '{period}', 1, 0, now(), 1, '{{}}', '{{}}')";
        await Refused("22MP3", Archive.ConnectionString, Remove("standard", $"{DateTime.UtcNow.AddMonths(-3):yyyy-MM}-01", "P1D"));
        await Refused("22MP3", Archive.ConnectionString, Remove("unknown", "2020-03-01", "P1D"));
        await Refused("22MP3", Archive.ConnectionString, Remove("standard", "2020-03-01", "P99Y"));

        var ledger = On(Audit.SealerConnection, LedgerName);
        foreach (var sql in new[] { "DELETE FROM mpaudit_ledger.checkpoints", "UPDATE mpaudit_ledger.checkpoints SET hash = 'x'", "TRUNCATE mpaudit_ledger.checkpoints" })
        {
            await Refused("42501", ledger, sql);
            await Refused("42501", LedgerAdmin, sql);
        }

        foreach (var wrong in new[] { last with { Number = 3, Previous = last.Hash }, last with { Number = 2, Previous = "x" }, last with { Number = 1 } })
        {
            Assert.Equal("23000", (await Assert.ThrowsAsync<PostgresException>(() => _ledger.AppendAsync(wrong, default))).SqlState);
        }

        await _ledger.AppendAsync(last with { Number = 2, Previous = last.Hash }, default);
    }

    [IntegrationFact]
    public async Task The_backend_copies_and_verifies_by_itself_and_says_when_it_is_late()
    {
        await PrepareAsync();
        IHost Host(Action<AuditIntegrityOptions>? change = null) => new HostBuilder().ConfigureLogging(logging => logging.AddProvider(Audit.LogProvider)).ConfigureServices(services => services.AddMPAuditIntegrity(options =>
        {
            (options.Product, options.ConnectionString, options.ReaderConnectionString, options.Signer, options.Ledger, options.Archive) = (Audit.Product, Audit.SealerConnection, Audit.ReaderConnection, _signer, _ledger, Archive);
            (options.SealInterval, options.CopyInterval, options.VerifyInterval, options.SealingDelay, options.ArchiveDelay) = (TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(100), TimeSpan.FromMilliseconds(200), TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(2));
            options.PublicKeys.Add(_signer.Public);
            change?.Invoke(options);
        })).Build();

        using IHost first = Host(), second = Host();
        await Task.WhenAll(first.StartAsync(), second.StartAsync());
        for (var i = 0; i < 20; i++) await Audit.StoreAsync(Event($"{i}"));
        await Audit.UntilAsync("(SELECT FROM mpaudit.archiving a WHERE through = (SELECT max(number) FROM mpaudit.checkpoints) AND NOT EXISTS (SELECT FROM mpaudit.unsealed)) x", 1);
        await Audit.UntilAsync("(SELECT FROM mpaudit.verifications WHERE events = 20 LIMIT 1) v", 1);
        await SameAsync();
        Assert.Equal((0L, 0L), (await Audit.CountAsync("mpaudit.alerts"), await Audit.CountAsync("mpaudit.verifications WHERE problems > 0")));

        // Somebody with every right on the archive.
        await AuditHost.RunAsync(ArchiveAdmin, "DELETE FROM mpaudit.events WHERE entity_id = '3'");
        await Audit.UntilAsync("mpaudit.alerts WHERE kind = 'not-intact' AND subject LIKE '% archive'", 1);

        await AuditHost.RunAsync(Service.Postgres!, $"DROP DATABASE {ArchiveName} WITH (FORCE)");
        await Audit.StoreAsync(Event("while it is away"));
        await Audit.UntilAsync("mpaudit.alerts WHERE kind = 'archive-late'", 1);
        // The log goes on, and so does the ledger.
        await Audit.UntilAsync("mpaudit.unsealed", 0);
        _signer.Broken = true;
        await Audit.StoreAsync(Event("without a key"));
        await Audit.UntilAsync("mpaudit.alerts WHERE kind = 'sealing-late'", 1);

        // The ledger has a checkpoint that the log does not have any more.
        Assert.Equal(0, await Audit.CountAsync("mpaudit.verifications WHERE problems > 0"));
        var last = (await _ledger.LastAsync(default))!;
        await _ledger.AppendAsync(last with { Number = last.Number + 1, Previous = last.Hash, Hash = new('0', last.Hash.Length) }, default);
        await Audit.UntilAsync("(SELECT FROM mpaudit.verifications WHERE problems > 0 LIMIT 1) v", 1);
        await Task.WhenAll(first.StopAsync(), second.StopAsync());
    }

    [Fact]
    public void Level_3_needs_both_and_level_1_nothing_of_this()
    {
        static AuditIntegrityOptions Read(int level) => new AuditIntegrityOptions { ConnectionString = "Host=x", ReaderConnectionString = "Host=x" }.UseProfile(AuditProfile.Parse($$"""
            schema: mpaudit.profile/v1
            product: { key: shop }
            adoption: { level: {{level}} }
            tenancy: { mode: single, defaultTenant: only }
            access: { roles: { auditor: [search] } }
            retention: { classes: { standard: P1Y }, default: standard }
            {{(level == 3 ? "targets: { sealingDelay: PT3M, archiveDelay: PT4M }" : "")}}
            producers: [{ name: orders, entityTypes: [Order] }]
            """));
        Assert.Contains("level 1", Assert.Throws<InvalidOperationException>(() => Read(1)).Message);
        var options = Read(3);
        options.Signer = _signer;
        options.PublicKeys.Add(_signer.Public);
        Assert.Equal((TimeSpan.FromMinutes(3), TimeSpan.FromMinutes(4)), (options.SealingDelay, options.ArchiveDelay));
        Assert.Contains("level 3", Assert.Throws<InvalidOperationException>(options.Validate).Message);
        options.Ledger = new PostgreSqlAuditLedger("Host=x");
        Assert.Contains("level 3", Assert.Throws<InvalidOperationException>(options.Validate).Message);
        options.Archive = new("Host=x", "Host=x");
        options.Validate();
        Assert.Equal(TimeSpan.FromMinutes(7), Read(2).LongestWait);
    }
}
