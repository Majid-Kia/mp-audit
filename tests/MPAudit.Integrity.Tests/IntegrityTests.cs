using System.Security.Cryptography;
using System.Text;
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

/// <summary>Whoever changes the stored events is the administrator of the database here, whom no right and no trigger stops.</summary>
public abstract class IntegrityTest : HostedTest, IDisposable
{
    protected static readonly DateTimeOffset March = new(2020, 3, 10, 8, 0, 0, TimeSpan.Zero), April = March.AddMonths(1);
    protected readonly TestSigner _signer = new();

    public void Dispose() => _signer.Dispose();

    protected sealed class TestSigner : IAuditSigner, IDisposable
    {
        private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        public string KeyId => Public.Id;
        public AuditPublicKey Public => AuditPublicKey.FromPem(_key.ExportSubjectPublicKeyInfoPem());
        public bool Broken { get; set; }
        public TaskCompletionSource? Asked { get; set; }
        public TaskCompletionSource? Answer { get; set; }

        public async ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
        {
            Asked?.TrySetResult();
            if (Answer is not null) await Answer.Task;
            return Broken ? throw new IOException("the vault does not answer") : Sign(data.Span);
        }

        public byte[] Sign(ReadOnlySpan<byte> data) => _key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        public void Dispose() => _key.Dispose();
    }

    protected AuditIntegrityOptions Options(Action<AuditIntegrityOptions>? change = null)
    {
        var options = new AuditIntegrityOptions { Product = Audit.Product, ConnectionString = Audit.SealerConnection, ReaderConnectionString = Audit.ReaderConnection, Signer = _signer };
        options.PublicKeys.Add(_signer.Public);
        change?.Invoke(options);
        options.Validate();
        return options;
    }

    private protected AuditSealer Sealer(int batchSize = 10_000) => new(Options(options => options.BatchSize = batchSize), Logger<AuditSealer>(), TimeProvider.System);

    protected ILogger<T> Logger<T>() => LoggerFactory.Create(logging => logging.AddProvider(Audit.LogProvider)).CreateLogger<T>();

    protected async Task<int> SealAsync(int batchSize = 10_000)
    {
        await using var sealer = Sealer(batchSize);
        return await sealer.SealAsync(default);
    }

    protected Task<AuditVerification> VerifyAsync(string? expected = null) => AuditVerifier.VerifyAsync(Audit.ReaderConnection, [_signer.Public], expected);

    protected async Task IntactAsync(long events, long removed = 0, long waiting = 0)
    {
        var result = await VerifyAsync();
        Assert.Equal(("", 0L, events, removed, waiting), (string.Join("|", result.Problems), result.ProblemCount, result.Events, result.Removed, result.Waiting));
    }

    protected AuditEvent Event(string id, DateTimeOffset? time = null, string tenant = "t-1", string retention = "standard") =>
        Audit.Event(id, data => data with { Scope = new(AuditEventScope.Tenant, tenant), RetentionClass = retention }, time ?? March.AddTicks(1234567));

    protected async Task<int> RemoveAsync(string period = "P1Y")
    {
        var options = new AuditCollectorOptions { Product = Audit.Product, ConnectionString = Audit.CollectorConnection };
        options.RetentionClasses.UnionWith(["standard", "financial"]);
        options.AddProducer(Audit.Producer, ["Order"]);
        (options.Removal.Enabled, options.Removal.ConnectionString, options.Removal.Periods["standard"]) = (true, Audit.RemovalConnection, period);
        options.Validate();
        using var removal = new AuditRemoval(options, Logger<AuditRemoval>());
        await removal.RunAsync(default);
        return (int)await Audit.CountAsync("mpaudit.removals WHERE state = 'removed'");
    }

    protected async Task<AuditHold> HeldAsync(AuditHolds holds, string entity)
    {
        var asked = await holds.RequestAsync("tenant:t-1", new(new() { Producer = Audit.Producer, EntityType = "Order", EntityIds = [entity] }, "C-1", "a dispute", "court", new(2030, 1, 1), null), new("lara", "web"), default);
        return await holds.DecideAsync(["tenant:t-1"], asked.Id, asked.Requests[^1].Id, true, null, new("omid", "web"), default);
    }

    protected AuditHolds Holds() => new(new() { ConnectionString = Audit.HoldConnection, Product = Audit.Product, RetentionClass = "financial" });
}

public sealed class TamperingTests : IntegrityTest
{
    public static TheoryData<string, string> Tampering => new()
    {
        { "UPDATE mpaudit.events SET event = jsonb_set(event, '{data,action}', '\"Deleted\"') WHERE entity_id = '1'", "Event * was changed." },
        // Only in the event itself: no search column has it.
        { "UPDATE mpaudit.events SET event = jsonb_set(event, '{data,reason}', '\"Another one\"') WHERE entity_id = '1'", "Event * was changed." },
        { "UPDATE mpaudit.events SET action = 'Deleted' WHERE entity_id = '1'", "Event * was changed." },
        { "UPDATE mpaudit.events SET actor_subject = NULL WHERE entity_id = '1'", "Event * was changed." },
        { "UPDATE mpaudit.events SET scope = 'tenant:t-2' WHERE entity_id = '1'", "Event * was changed." },
        { "UPDATE mpaudit.events SET event_time = event_time + interval '1 hour' WHERE entity_id = '1'", "Event * was changed." },
        { "UPDATE mpaudit.events SET event = '[]' WHERE entity_id = '1'", "Event * was changed." },
        { "UPDATE mpaudit.events SET action = 'Deleted' WHERE entity_id = 'new'", "Event * was changed." },
        { "DELETE FROM mpaudit.events WHERE entity_id = '1'", "Event * is missing." },
        { "DELETE FROM mpaudit.events WHERE entity_id = 'new'", "Event * was stored, and is gone before it was sealed." },
        { "DELETE FROM mpaudit.unsealed", "Event * is in no batch and does not wait for one: it did not come from the collector." },
        { "ALTER TABLE mpaudit.events DISABLE TRIGGER USER; UPDATE mpaudit.events SET event_id = gen_random_uuid() WHERE entity_id = 'new'; ALTER TABLE mpaudit.events ENABLE TRIGGER USER",
          "Event * is in no batch and does not wait for one: it did not come from the collector.|Event * was stored, and is gone before it was sealed." },
        { "DELETE FROM mpaudit.batches WHERE number = 1; DELETE FROM mpaudit.events WHERE entity_id IN ('1', '2')", "Batch 1 of standard 2020-03 of tenant:t-1 is missing, with 2 events." },
        { "UPDATE mpaudit.batches SET payload_hashes[1] = 'sha256:0' WHERE number = 1", "Batch 1 of standard 2020-03 of tenant:t-1 was changed.|Event * was changed." },
        { "INSERT INTO mpaudit.batches SELECT retention_class, month, scope, 3, hash, 'sha256:0', sources, event_ids, payload_hashes FROM mpaudit.batches WHERE number = 2", "Batch 3 of standard 2020-03 of tenant:t-1 was changed." },
        { "DELETE FROM mpaudit.checkpoints WHERE number = 1", "Checkpoint 1 is missing.|Batch 1 of standard 2020-03 of tenant:t-1 is in no checkpoint." },
        { "UPDATE mpaudit.checkpoints SET content = jsonb_set(content, '{batches}', '[]') WHERE number = 2", "Checkpoint 2 was changed.|Batch 2 of standard 2020-03 of tenant:t-1 is in no checkpoint." },
        { "UPDATE mpaudit.checkpoints SET previous = 'sha256:0' WHERE number = 2", "Checkpoint 2 does not follow the one before it.|Checkpoint 2 was changed.|Batch 2 of standard 2020-03 of tenant:t-1 is in no checkpoint." },
        { "UPDATE mpaudit.checkpoints SET signature = sha256(signature) WHERE number = 2", "The signature of checkpoint 2 is wrong.|Batch 2 of standard 2020-03 of tenant:t-1 is in no checkpoint." },
        { "DELETE FROM mpaudit.events WHERE entity_id = '1'; INSERT INTO mpaudit.removals (retention_class, month, period, state, events, held, holds, removed_at) VALUES ('standard', '2020-03-01', 'P1Y', 'removed', 4, 1, '[]', now())",
          "1 sealed events of standard in 2020-03 are gone, and the records of the removals say 3." },
        { "DELETE FROM mpaudit.events WHERE entity_id = '1'; INSERT INTO mpaudit.removals (retention_class, month, period, state, events, held, holds, removed_at) VALUES ('standard', '2020-03-01', 'P99Y', 'removed', 4, 3, '[]', now())",
          "The record of the removal of standard in 2020-03 (round 1) is from before the end of the period." },
        { "INSERT INTO mpaudit.removals (retention_class, month, period, state, events, held, holds, removed_at, checkpoint) VALUES ('standard', '2020-03-01', 'P1Y', 'removed', 4, 3, '[]', now(), 2); DELETE FROM mpaudit.events WHERE entity_id = '1'",
          "The record of the removal of standard in 2020-03 (round 1) is not the one that was signed." },
        // A record that says it is from before the sealing explains nothing that was sealed.
        { "INSERT INTO mpaudit.removals (retention_class, month, period, state, events, held, holds, removed_at, checkpoint) VALUES ('standard', '2020-03-01', 'P1Y', 'removed', 4, 3, '[]', now(), 0); DELETE FROM mpaudit.events WHERE entity_id = '1'",
          "Event * is missing." },
    };

    [IntegrationTheory]
    [MemberData(nameof(Tampering))]
    public async Task Whatever_is_done_to_the_stored_events_is_found(string sql, string expected)
    {
        await Audit.StartSealingAsync();
        await Audit.StoreAsync(Event("1"), Event("2"));
        await SealAsync();
        await Audit.StoreAsync(Event("3"));
        await SealAsync();
        await Audit.StoreAsync(Event("new"));
        await IntactAsync(3, waiting: 1);
        await Audit.SqlAsync(sql);
        var result = await VerifyAsync();
        var problems = result.Problems.Select(problem => System.Text.RegularExpressions.Regex.Replace(problem, "^Event .*\\)", "Event *")).Distinct();
        Assert.Equal(expected.Split('|').Order(), problems.Order());
    }

    [IntegrationFact]
    public async Task An_event_that_was_sealed_into_the_chain_of_another_tenant_is_found()
    {
        await Audit.StartSealingAsync();
        await Audit.StoreAsync(Event("1"));
        await Audit.SqlAsync("UPDATE mpaudit.unsealed SET scope = 'tenant:t-2'");
        await SealAsync();
        Assert.EndsWith("was changed.", Assert.Single((await VerifyAsync()).Problems));
    }

    /// <summary>Somebody who knows how the hashes are made makes them all again. What they lack is the signing key.</summary>
    [IntegrationFact]
    public async Task An_event_with_a_new_hash_in_a_batch_with_a_new_hash_is_not_what_was_signed()
    {
        await Audit.StartSealingAsync();
        await Audit.StoreAsync(Event("1"));
        await SealAsync();
        var real = Event("2");
        await Audit.StoreAsync(real);
        await SealAsync();
        await IntactAsync(2);

        var forged = PayloadHash.Seal(real with { Data = real.Data with { Actor = real.Data.Actor with { SubjectId = "somebody-else" } } });
        Assert.NotEqual(real.Hash, forged.Hash);
        var first = await Audit.ScalarAsync<string>("SELECT hash FROM mpaudit.batches WHERE number = 1");
        var hash = Seals.HashOf(new Chain("tenant:t-1", "standard", new DateOnly(2020, 3, 1)), 2, first, [new(forged.Source, Guid.Parse(forged.Id), forged.Hash!)]);
        await Audit.SqlAsync($"""
            UPDATE mpaudit.events SET event = '{System.Text.Json.JsonSerializer.Serialize(forged).Replace("'", "''", StringComparison.Ordinal)}', actor_subject = 'somebody-else' WHERE entity_id = '2';
            UPDATE mpaudit.batches SET payload_hashes = ARRAY['{forged.Hash}'], hash = '{hash}' WHERE number = 2
            """);
        Assert.Equal(["Batch 2 of standard 2020-03 of tenant:t-1 is not the one that was signed."], (await VerifyAsync()).Problems);
    }
}

public sealed class SealingTests : IntegrityTest
{
    [IntegrationFact]
    public async Task Events_from_before_and_after_the_start_are_sealed_into_chains()
    {
        await Audit.StoreAsync(Event("1"), Event("2", tenant: "t-2"));
        await Audit.StartSealingAsync();
        await Audit.StoreAsync(Event("3"), Event("4", April), Event("5", retention: "financial"));
        await IntactAsync(0, waiting: 5);
        Assert.Equal(5, await SealAsync());
        // One chain for each scope, class and month.
        Assert.Equal(4, await Audit.CountAsync("mpaudit.batches WHERE number = 1 AND previous IS NULL"));
        await Audit.StoreAsync(Event("6"));
        Assert.Equal(1, await SealAsync());
        Assert.Equal(1, await Audit.CountAsync("mpaudit.batches b JOIN mpaudit.batches a USING (retention_class, month, scope) WHERE b.number = 2 AND a.number = 1 AND b.previous = a.hash"));
        Assert.Equal(0, await SealAsync());
        Assert.Equal(2, await Audit.CountAsync("mpaudit.checkpoints"));
        await IntactAsync(6);

        // Naming the sealer again changes nothing, and neither does a batch that is full.
        await AuditDatabase.MigrateAsync(Audit.Admin, sealerRole: Audit.SealerRole);
        await Audit.StoreAsync([.. Enumerable.Range(10, 5).Select(i => Event($"{i}"))]);
        Assert.Equal((2, 2, 1, 0), (await SealAsync(2), await SealAsync(2), await SealAsync(2), await SealAsync(2)));
        await IntactAsync(11);
    }

    [IntegrationFact]
    public async Task What_the_database_cannot_show_alone_is_found_with_a_checkpoint_that_was_written_down()
    {
        await Audit.StartSealingAsync();
        await Audit.StoreAsync(Event("1"));
        await using var sealer = Sealer();
        await sealer.SealAsync(default);
        await Audit.StoreAsync(Event("2"));
        await sealer.SealAsync(default);
        var written = (await VerifyAsync()).LastCheckpoint!;
        Assert.StartsWith("2:sha256:", written);

        // The end of every chain, and nothing else.
        await Audit.SqlAsync("DELETE FROM mpaudit.checkpoints WHERE number = 2; DELETE FROM mpaudit.batches WHERE number = 2; DELETE FROM mpaudit.events WHERE entity_id = '2'");
        await IntactAsync(1);
        Assert.Equal(["The checkpoints end with number 1, and number 2 was written down."], (await VerifyAsync(written)).Problems);

        // The sealer remembers its last one, and goes on in a way that the written one still tells apart.
        await Audit.StoreAsync(Event("3"));
        await sealer.SealAsync(default);
        Assert.Contains(Audit.Log, line => line.Level == LogLevel.Error && line.Text.Contains("ended with number 2 and now end with 1"));
        Assert.Equal(["Checkpoint 2 is not the one that was written down."], (await VerifyAsync(written)).Problems);
        await Assert.ThrowsAsync<ArgumentException>(() => VerifyAsync("2"));
    }

    [IntegrationFact]
    public async Task Another_key_seals_nothing()
    {
        await Audit.StartSealingAsync();
        await Audit.StoreAsync(Event("1"));
        await SealAsync();
        using var forger = new TestSigner();
        var hash = await Audit.ScalarAsync<string>("SELECT hash FROM mpaudit.checkpoints");
        await Audit.SqlAsync($"UPDATE mpaudit.checkpoints SET signature = '\\x{Convert.ToHexString(forger.Sign(Encoding.UTF8.GetBytes(hash)))}'");
        Assert.Contains("The signature of checkpoint 1 is wrong.", (await VerifyAsync()).Problems);
        await Audit.SqlAsync($"UPDATE mpaudit.checkpoints SET key_id = '{forger.KeyId}'");
        Assert.Contains($"Checkpoint 1 is signed with the key {forger.KeyId}, which is not one of the given keys.", (await VerifyAsync()).Problems);
    }

    [IntegrationFact]
    public async Task An_event_that_commits_during_the_sealing_joins_the_next_batch()
    {
        await Audit.StartSealingAsync();
        await using var connection = new NpgsqlConnection(Audit.CollectorConnection);
        await connection.OpenAsync();
        var late = Event("late");
        // The first event of a month makes others wait: it creates the table.
        await Audit.StoreAsync(Event("first"));
        await using (var transaction = await connection.BeginTransactionAsync())
        {
            await AuditStore.StoreAsync(connection, transaction, new(Guid.Parse(late.Id), "tenant:t-1", late), System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(late), default);
            await Audit.StoreAsync(Event("early"));
            Assert.Equal(2, await SealAsync());
            await transaction.CommitAsync();
        }

        await IntactAsync(2, waiting: 1);
        Assert.Equal(1, await SealAsync());
        await IntactAsync(3);
    }

    [IntegrationFact]
    public async Task Sealers_at_the_same_time_make_one_chain()
    {
        await Audit.StartSealingAsync();
        await Audit.StoreAsync([.. Enumerable.Range(0, 40).Select(i => Event($"{i}"))]);
        // The first holds the round open while the second comes.
        (_signer.Asked, _signer.Answer) = (new(), new());
        var first = SealAsync(3);
        await _signer.Asked.Task;
        Assert.Equal(0, await SealAsync(3).WaitAsync(TimeSpan.FromSeconds(10)));
        _signer.Answer.SetResult();
        Assert.Equal(3, await first);

        var sealers = Enumerable.Range(0, 4).Select(async _ =>
        {
            while (await Audit.CountAsync("mpaudit.unsealed") > 0) await SealAsync(3);
        });
        await Task.WhenAll(sealers);
        Assert.Equal(14, await Audit.CountAsync("mpaudit.batches"));
        await IntactAsync(40);
    }

    [IntegrationFact]
    public async Task A_key_that_does_not_answer_leaves_the_events_waiting()
    {
        await Audit.StartSealingAsync();
        await Audit.StoreAsync(Event("1"));
        _signer.Broken = true;
        await Assert.ThrowsAsync<IOException>(() => SealAsync());
        Assert.Equal(0, await Audit.CountAsync("mpaudit.batches"));
        await IntactAsync(0, waiting: 1);
        _signer.Broken = false;
        Assert.Equal(1, await SealAsync());
        await IntactAsync(1);
    }

    [IntegrationFact]
    public async Task A_removal_waits_for_the_seals_and_is_sealed_itself()
    {
        await Audit.StoreAsync(Event("ancient", March.AddYears(-1)));
        Assert.Equal(1, await RemoveAsync());
        await Audit.StartSealingAsync();
        await Audit.StoreAsync(Event("1"), Event("2"), Event("3"), Event("4", April));
        Assert.Equal(1, await RemoveAsync());
        Assert.Equal(4, await SealAsync());

        await using var holds = Holds();
        var hold = await HeldAsync(holds, "2");
        Assert.Equal(3, await RemoveAsync());
        // Before and after the checkpoint that has them. The events about the hold are sealed too.
        Assert.Equal(("", 3L), (string.Join("|", (await VerifyAsync()).Problems), (await VerifyAsync()).Removed));
        await SealAsync();
        await IntactAsync(1 + (int)await Audit.CountAsync("mpaudit.events WHERE producer = 'mp-audit'"), removed: 3);
        Assert.Equal(2, await Audit.CountAsync("mpaudit.removals WHERE checkpoint = 2"));
        // The month that is gone has no batches any more, and the one with a held event keeps them.
        Assert.Equal("2020-03-01", await Audit.ScalarAsync<string>("SELECT string_agg(DISTINCT month::text, ',') FROM mpaudit.batches WHERE retention_class = 'standard'"));

        // An event more than the record says, the held one, and the record itself.
        await Audit.SqlAsync("UPDATE mpaudit.removals SET events = 4 WHERE month = '2020-03-01'");
        Assert.Contains("The record of the removal of standard in 2020-03 (round 1) is not the one that was signed.", (await VerifyAsync()).Problems);
        await Audit.SqlAsync("UPDATE mpaudit.removals SET events = 3 WHERE month = '2020-03-01'");

        // When the hold ends the rest goes, and the numbers of both rounds agree with the seals.
        var asked = await holds.RequestReleaseAsync(["tenant:t-1"], hold.Id, "settled", "S-1", new("lara", "web"), default);
        await holds.DecideAsync(["tenant:t-1"], hold.Id, asked.Requests[^1].Id, true, null, new("omid", "web"), default);
        await Audit.SqlAsync("UPDATE mpaudit.legal_holds SET released_at = now() - interval '90 days'");
        await SealAsync();
        Assert.Equal(4, await RemoveAsync());
        await SealAsync();
        await IntactAsync((int)await Audit.CountAsync("mpaudit.events"), removed: 4);

        await Audit.SqlAsync("DELETE FROM mpaudit.removals WHERE month = '2020-04-01'");
        Assert.Equal(["The record of the removal of standard in 2020-04 (round 1) is missing.", "Batch 1 of standard 2020-04 of tenant:t-1 is missing, with 1 events."], (await VerifyAsync()).Problems);
    }

    [IntegrationFact]
    public async Task A_month_that_was_partly_removed_before_the_sealing_is_sealed_as_it_is()
    {
        await Audit.StoreAsync(Event("1"), Event("2"), Event("3"));
        await using var holds = Holds();
        var hold = await HeldAsync(holds, "2");
        Assert.Equal(1, await RemoveAsync());
        Assert.Equal(1, await Audit.CountAsync("mpaudit.events WHERE retention_class = 'standard'"));

        // Nobody can prove the two that went before, so they are neither missing nor explained.
        await Audit.StartSealingAsync();
        await SealAsync();
        await IntactAsync((int)await Audit.CountAsync("mpaudit.events"));

        // The one that stayed goes later, with a record that is sealed.
        var asked = await holds.RequestReleaseAsync(["tenant:t-1"], hold.Id, "settled", "S-1", new("lara", "web"), default);
        await holds.DecideAsync(["tenant:t-1"], hold.Id, asked.Requests[^1].Id, true, null, new("omid", "web"), default);
        await Audit.SqlAsync("UPDATE mpaudit.legal_holds SET released_at = now() - interval '90 days'");
        await SealAsync();
        Assert.Equal(2, await RemoveAsync());
        await SealAsync();
        await IntactAsync((int)await Audit.CountAsync("mpaudit.events"), removed: 1);
    }

    [IntegrationFact]
    public async Task An_event_that_arrives_during_a_removal_is_not_taken_unsealed()
    {
        await Audit.StartSealingAsync();
        await Audit.StoreAsync(Event("1"));
        await SealAsync();
        await Audit.SqlAsync("""
            SELECT * FROM mpaudit.close_months('{standard}', '{P1Y}');
            SELECT * FROM mpaudit.record_hold_check('standard', '2020-03-01', '[]', false);
            SELECT mpaudit.authorize_removal('standard', '2020-03-01');
            -- As many events as the check saw, and one of them in no batch.
            INSERT INTO mpaudit.unsealed (retention_class, month, scope, event_id, source, payload_hash) SELECT retention_class, '2020-03-01', scope, event_id, source, 'x' FROM mpaudit.events;
            """);
        Assert.False(await Audit.ScalarAsync<bool>("SELECT mpaudit.remove_month('standard', '2020-03-01', '0')"));
        Assert.Equal(1, await Audit.CountAsync("mpaudit.events"));
    }
}

public sealed class IntegrityHostTests : IntegrityTest
{
    [IntegrationFact]
    public async Task Each_database_user_can_do_its_own_part_only()
    {
        await Audit.StartSealingAsync();
        await Audit.StoreAsync(Event("1"));
        await SealAsync();
        async Task Refused(string connection, string sql) => Assert.Equal("42501", (await Assert.ThrowsAsync<PostgresException>(() => AuditHost.RunAsync(connection, sql))).SqlState);
        await Task.WhenAll(
            Refused(Audit.SealerConnection, "SELECT FROM mpaudit.events"), Refused(Audit.SealerConnection, "UPDATE mpaudit.batches SET hash = 'x'"), Refused(Audit.SealerConnection, "DELETE FROM mpaudit.batches"),
            Refused(Audit.SealerConnection, "UPDATE mpaudit.checkpoints SET hash = 'x'"), Refused(Audit.SealerConnection, "DELETE FROM mpaudit.checkpoints"), Refused(Audit.SealerConnection, "UPDATE mpaudit.removals SET events = 1"),
            Refused(Audit.CollectorConnection, "INSERT INTO mpaudit.unsealed DEFAULT VALUES"), Refused(Audit.CollectorConnection, "DELETE FROM mpaudit.unsealed"), Refused(Audit.CollectorConnection, "SELECT mpaudit.start_sealing()"),
            Refused(Audit.RemovalConnection, "DELETE FROM mpaudit.batches"), Refused(Audit.RemovalConnection, "DELETE FROM mpaudit.unsealed"), Refused(Audit.ReaderConnection, "DELETE FROM mpaudit.batches"));
        // A search that forgets its tenant still finds nothing.
        await using var connection = new NpgsqlConnection(Audit.ReaderConnection);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand("SELECT count(*) FROM mpaudit.events", connection);
        Assert.Equal(0L, await command.ExecuteScalarAsync());
    }

    [IntegrationFact]
    public async Task The_backend_seals_and_verifies_by_itself()
    {
        IHost Host(Action<AuditIntegrityOptions>? change = null) => new HostBuilder().ConfigureLogging(logging => logging.AddProvider(Audit.LogProvider)).ConfigureServices(services => services.AddMPAuditIntegrity(options =>
        {
            (options.Product, options.ConnectionString, options.ReaderConnectionString, options.Signer) = (Audit.Product, Audit.SealerConnection, Audit.ReaderConnection, _signer);
            (options.SealInterval, options.VerifyInterval) = (TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(200));
            options.PublicKeys.Add(_signer.Public);
            change?.Invoke(options);
        })).Build();

        await AuditHost.RunAsync(Service.Postgres!, $"CREATE ROLE {Audit.SealerRole} LOGIN PASSWORD 'collector'");
        await Audit.SqlAsync($"GRANT USAGE ON SCHEMA mpaudit TO {Audit.SealerRole}; GRANT SELECT ON mpaudit.schema_versions TO {Audit.SealerRole}");
        using (var early = Host()) Assert.Contains("are not sealed", (await Assert.ThrowsAsync<InvalidOperationException>(() => early.StartAsync())).Message);
        await AuditDatabase.MigrateAsync(Audit.Admin, sealerRole: Audit.SealerRole);

        using IHost first = Host(), second = Host(options => options.BatchSize = 2);
        await Task.WhenAll(first.StartAsync(), second.StartAsync());
        await Audit.StoreAsync([.. Enumerable.Range(0, 7).Select(i => Event($"{i}"))]);
        await Audit.UntilAsync("(SELECT FROM mpaudit.verifications WHERE events = 7 AND problems = 0 LIMIT 1) v", 1);
        Assert.Equal(0, await Audit.CountAsync("mpaudit.verifications WHERE problems > 0"));
        await Audit.SqlAsync("DELETE FROM mpaudit.events WHERE entity_id = '3'");
        await Audit.UntilAsync("(SELECT FROM mpaudit.verifications WHERE events = 6 AND problems = 1 LIMIT 1) v", 1);
        Assert.Contains(Audit.Log, line => line.Level == LogLevel.Error && line.Text.Contains("is missing."));
        await Task.WhenAll(first.StopAsync(), second.StopAsync());

        // Once in a while, and not once for each replica. A backlog does not wait for the next round.
        var before = await Audit.CountAsync("mpaudit.verifications");
        await Audit.StoreAsync([.. Enumerable.Range(10, 5).Select(i => Event($"{i}"))]);
        using var rare = Host(options => (options.SealInterval, options.VerifyInterval, options.BatchSize) = (TimeSpan.FromHours(1), TimeSpan.FromDays(1), 2));
        await rare.StartAsync();
        await Audit.UntilAsync("mpaudit.unsealed", 0);
        await rare.StopAsync();
        var worker = Assert.Single(rare.Services.GetServices<IHostedService>().OfType<AuditIntegrityJob>());
        await worker.VerifyAsync(default);
        Assert.Equal(0, await Audit.CountAsync("pg_locks WHERE locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname = current_database())"));
        Assert.Equal(before, await Audit.CountAsync("mpaudit.verifications"));
        await Audit.SqlAsync("UPDATE mpaudit.verifications SET finished_at = finished_at - interval '25 hours'");
        await worker.VerifyAsync(default);
        Assert.Equal(before + 1, await Audit.CountAsync("mpaudit.verifications"));
    }

    [Fact]
    public void Keys_and_settings_that_cannot_work_are_refused()
    {
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            string File_(string name, string text)
            {
                var path = Path.Combine(folder.FullName, name);
                File.WriteAllText(path, text);
                return path;
            }

            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var other = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            var (own, open) = (File_("private.pem", key.ExportPkcs8PrivateKeyPem()), File_("public.pem", key.ExportSubjectPublicKeyInfoPem()));
            using var signer = new FileAuditSigner(own);
            Assert.Equal(AuditPublicKey.FromFile(open).Id, signer.KeyId);
            Assert.Equal(signer.KeyId, AuditPublicKey.FromFile(File_("copy.pem", signer.PublicKey)).Id);
            Assert.Contains("no private key", Assert.Throws<ArgumentException>(() => new FileAuditSigner(open)).Message);
            Assert.Contains("P-256", Assert.Throws<ArgumentException>(() => new FileAuditSigner(File_("p384.pem", other.ExportPkcs8PrivateKeyPem()))).Message);
            Assert.DoesNotContain("secret", Assert.Throws<ArgumentException>(() => new FileAuditSigner(File_("text.pem", "secret"))).ToString().Split("at MPAudit")[0]);

            void Refused<T>(string expected, Action<AuditIntegrityOptions> change) where T : Exception
            {
                var options = new AuditIntegrityOptions { Product = "shop", ConnectionString = "Host=x", ReaderConnectionString = "Host=x", Signer = signer };
                options.PublicKeys.Add(AuditPublicKey.FromFile(open));
                options.Validate();
                change(options);
                Assert.Contains(expected, Assert.ThrowsAny<T>(options.Validate).Message);
            }

            Refused<InvalidOperationException>("set Signer", options => options.Signer = null);
            Refused<InvalidOperationException>("PublicKeys does not have", options => options.PublicKeys.Clear());
            Refused<ArgumentException>("BatchSize", options => options.BatchSize = 0);
            Refused<ArgumentException>("SealInterval", options => options.SealInterval = TimeSpan.Zero);
            Refused<ArgumentException>("ReaderConnectionString", options => options.ReaderConnectionString = "");
        }
        finally
        {
            folder.Delete(true);
        }
    }

    [Fact]
    public void The_hashes_can_be_computed_without_this_package()
    {
        var chain = new Chain("tenant:t-1", "standard", new(2020, 3, 1));
        var id = Guid.Parse("0197a2b4-0000-7000-8000-000000000001");
        const string text = """{"events":[["mp://shop/orders","0197a2b4-0000-7000-8000-000000000001","sha256:ab"]],"month":"2020-03-01","number":2,"previous":"sha256:cd","retentionClass":"standard","scope":"tenant:t-1"}""";
        Assert.Equal("sha256:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text))), Seals.HashOf(chain, 2, "sha256:cd", [new("mp://shop/orders", id, "sha256:ab")]));
    }

    [Fact]
    public void The_product_file_sets_the_pace()
    {
        var options = new AuditIntegrityOptions().UseProfile(AuditProfile.Parse("""
            schema: mpaudit.profile/v1
            product: { key: shop }
            tenancy: { mode: single, defaultTenant: only }
            access: { roles: { auditor: [search] } }
            retention: { classes: { standard: P1Y }, default: standard }
            integrity: { batch: { maxEvents: 500, maxAge: PT5M }, verifyEvery: P7D }
            producers: [{ name: orders, entityTypes: [Order] }]
            """));
        Assert.Equal(("shop", 500, TimeSpan.FromMinutes(5), TimeSpan.FromDays(7)), (options.Product, options.BatchSize, options.SealInterval, options.VerifyInterval));
    }
}
