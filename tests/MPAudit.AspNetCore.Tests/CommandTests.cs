using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using MPAudit.Cli;
using Microsoft.Extensions.Logging.Abstractions;
using MPAudit.Collector;
using MPAudit.Integrity;
using MPAudit.Tests;
using Npgsql;
using Xunit;
using static MPAudit.AspNetCore.Tests.Backend;

namespace MPAudit.AspNetCore.Tests;

public sealed class CommandTests : SearchTest
{
    private static async Task<(int Exit, string Output, string Error)> RunAsync(Dictionary<string, string> environment, params string[] args)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await Commands.RunAsync(args, output, error, name => environment.GetValueOrDefault(name));
        return (exit, output.ToString(), error.ToString());
    }

    [IntegrationFact]
    public async Task The_database_is_migrated_with_the_rights_of_its_users_and_again_without_harm()
    {
        var name = "cli_" + Guid.NewGuid().ToString("N");
        await Audit.SqlAsync($"CREATE DATABASE {name}");
        try
        {
            var admin = new NpgsqlConnectionStringBuilder(Audit.Admin) { Database = name, Pooling = false }.ConnectionString;
            string[] command = ["db", "migrate", "--collector", Audit.Role, "--reader", Audit.ReaderRole, "--holds", Audit.HoldRole, "--removal", Audit.RemovalRole];
            var (exit, output, _) = await RunAsync(new() { [Commands.Database] = admin }, command);
            Assert.Equal((0, $"The audit database has schema version {AuditDatabase.CurrentVersion}. Migrations applied: {AuditDatabase.CurrentVersion}."), (exit, output.Trim()));
            Assert.EndsWith("applied: 0.", (await RunAsync(new() { [Commands.Database] = admin }, command)).Output.Trim());

            await using var connection = new NpgsqlConnection(admin);
            await connection.OpenAsync();
            foreach (var (role, right) in new[] { (Audit.Role, "'mpaudit.quarantine', 'INSERT'"), (Audit.ReaderRole, "'mpaudit.quarantine', 'SELECT'"), (Audit.HoldRole, "'mpaudit.legal_holds', 'INSERT'"), (Audit.RemovalRole, "'mpaudit.removals', 'SELECT'") })
            {
                await using var may = new NpgsqlCommand($"SELECT has_table_privilege('{role}', {right})", connection);
                Assert.True((bool)(await may.ExecuteScalarAsync())!, role);
            }
        }
        finally
        {
            await Audit.SqlAsync($"DROP DATABASE {name} WITH (FORCE)");
        }
    }

    /// <summary>Level 3 from the command line: the archive, the ledger, and the verification of both with it.</summary>
    [IntegrationFact]
    public async Task The_archive_and_the_ledger_are_made_and_compared_from_the_command_line()
    {
        var name = Guid.NewGuid().ToString("N");
        var folder = Directory.CreateTempSubdirectory();
        string On(string connection, string database) => new NpgsqlConnectionStringBuilder(connection) { Database = database + "_" + name, Pooling = false }.ConnectionString;
        await Audit.SqlAsync($"CREATE DATABASE archive_{name}");
        await Audit.SqlAsync($"CREATE DATABASE ledger_{name}");
        try
        {
            using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
            string own = Path.Combine(folder.FullName, "private.pem"), profile = Path.Combine(folder.FullName, "audit-profile.yaml");
            await File.WriteAllTextAsync(own, key.ExportPkcs8PrivateKeyPem());
            await File.WriteAllTextAsync(profile, """
                schema: mpaudit.profile/v1
                product: { key: shop }
                tenancy: { mode: single, defaultTenant: only }
                access: { roles: { auditor: [search] }, dimensions: [{ name: region, claim: region, frequent: true }] }
                retention: { classes: { standard: P1Y, financial: P5Y }, default: standard }
                producers: [{ name: orders, entityTypes: [Order] }]
                """);
            await Audit.StartSealingAsync();
            Dictionary<string, string> admin = new() { [Commands.Database] = On(Audit.Admin, "archive"), [Commands.Ledger] = On(Audit.Admin, "ledger") };
            Assert.EndsWith($"applied: {AuditDatabase.CurrentVersion}.", (await RunAsync(admin, "archive", "migrate", "--archiver", Audit.SealerRole, "--reader", Audit.ReaderRole, "--profile", profile)).Output.Trim());
            Assert.Equal((0, "The ledger is ready.", ""), (await RunAsync(admin, "ledger", "migrate", "--writer", Audit.SealerRole, "--reader", Audit.ReaderRole)) is var (made, said, wrong) ? (made, said.Trim(), wrong) : default);
            Assert.Equal((2, 2), ((await RunAsync(admin, "archive", "migrate", "--archiver", Audit.SealerRole)).Exit, (await RunAsync(admin, "ledger", "migrate", "--reader", Audit.ReaderRole)).Exit));
            Assert.Equal(0, (await RunAsync(new() { [Commands.Database] = Audit.Admin }, "db", "migrate", "--profile", profile)).Exit);
            Assert.Equal(1, await Audit.CountAsync("pg_indexes WHERE tablename = 'events' AND indexname LIKE 'events_access_%'"));

            using var signer = new FileAuditSigner(own);
            await using var ledger = new PostgreSqlAuditLedger(On(Audit.SealerConnection, "ledger"));
            var options = new AuditIntegrityOptions
            {
                Product = Audit.Product, ConnectionString = Audit.SealerConnection, ReaderConnectionString = Audit.ReaderConnection, Signer = signer, Ledger = ledger,
                Archive = new(On(Audit.SealerConnection, "archive"), On(Audit.ReaderConnection, "archive")),
            };
            options.PublicKeys.Add(AuditPublicKey.FromFile(own));
            await using var sealer = new AuditSealer(options, NullLogger<AuditSealer>.Instance, TimeProvider.System);
            await using var copier = new AuditCopier(options, NullLogger<AuditCopier>.Instance);
            async Task SealAsync(string id)
            {
                await Audit.StoreAsync(Audit.Event(id));
                await sealer.SealAsync(default);
            }

            await SealAsync("1");
            await copier.CopyAsync(default);
            await SealAsync("2");
            Dictionary<string, string> log = new() { [Commands.Database] = Audit.ReaderConnection, [Commands.Ledger] = On(Audit.ReaderConnection, "ledger") };
            Dictionary<string, string> archive = new(log) { [Commands.Database] = On(Audit.ReaderConnection, "archive") };
            // The log is ahead of the ledger, and the archive behind it.
            Assert.Equal((0, ""), (await RunAsync(log, "verify", own)) is var (exit, _, error) ? (exit, error) : default);
            await ledger.AppendAsync((await copier.FindAsync(2))!, default);
            Assert.Equal((0, 0), ((await RunAsync(log, "verify", own)).Exit, (await RunAsync(archive, "verify", own)).Exit));

            // The newest are taken away, and other ones sealed in their place.
            await Audit.SqlAsync("DELETE FROM mpaudit.events WHERE entity_id = '2'; DELETE FROM mpaudit.batches WHERE number = 2; DELETE FROM mpaudit.checkpoints WHERE number = 2");
            Assert.Contains("The checkpoints end with number 1, and the ledger has number 2.", (await RunAsync(log, "verify", own)).Error);
            await SealAsync("3");
            await SealAsync("4");
            Assert.Equal(0, (await RunAsync(new() { [Commands.Database] = Audit.ReaderConnection }, "verify", own)).Exit);
            Assert.Contains("Checkpoint 2 is not the one in the ledger.", (await RunAsync(log, "verify", own)).Error);
        }
        finally
        {
            folder.Delete(true);
            await Audit.SqlAsync($"DROP DATABASE archive_{name} WITH (FORCE)");
            await Audit.SqlAsync($"DROP DATABASE ledger_{name} WITH (FORCE)");
        }
    }

    [IntegrationFact]
    public async Task The_log_is_verified_from_the_command_line()
    {
        using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            string own = Path.Combine(folder.FullName, "private.pem"), open = Path.Combine(folder.FullName, "public.pem");
            await File.WriteAllTextAsync(own, key.ExportPkcs8PrivateKeyPem());
            await File.WriteAllTextAsync(open, key.ExportSubjectPublicKeyInfoPem());
            Dictionary<string, string> reader = new() { [Commands.Database] = Audit.ReaderConnection };
            Assert.Contains("are not sealed", (await RunAsync(reader, "verify", open)).Error);
            await Audit.StartSealingAsync();
            await Audit.StoreAsync(Audit.Event("1"), Audit.Event("2"));
            using var signer = new FileAuditSigner(own);
            var options = new AuditIntegrityOptions { Product = Audit.Product, ConnectionString = Audit.SealerConnection, ReaderConnectionString = Audit.ReaderConnection, Signer = signer };
            await using (var sealer = new AuditSealer(options, NullLogger<AuditSealer>.Instance, TimeProvider.System)) await sealer.SealAsync(default);

            var (exit, output, error) = await RunAsync(reader, "verify", open);
            Assert.Equal((0, ""), (exit, error));
            Assert.Contains("Sealed events: 2, and 0 removed", output);
            Assert.EndsWith("The audit log is intact.", output.Trim());
            var checkpoint = output.Split("the last is ")[1].Split('\n')[0].Trim();
            Assert.Equal(0, (await RunAsync(reader, "verify", open, "--expect", checkpoint)).Exit);

            await Audit.SqlAsync("DELETE FROM mpaudit.events WHERE entity_id = '2'");
            (exit, _, error) = await RunAsync(reader, "verify", open, "--expect", checkpoint);
            Assert.Equal(1, exit);
            Assert.Contains("is missing.", error);
            Assert.EndsWith("Problems: 1.", error.Trim());
            Assert.Equal((2, 2, 1), ((await RunAsync(reader, "verify")).Exit, (await RunAsync(reader, "verify", "--expect", checkpoint)).Exit, (await RunAsync(reader, "verify", open, "--expect", "x")).Exit));
        }
        finally
        {
            folder.Delete(true);
        }
    }

    [IntegrationFact]
    public async Task A_hold_is_requested_approved_and_listed_from_the_command_line()
    {
        await using var backend = await StartAsync(Audit);
        Dictionary<string, string> As(string role, string person) => new() { [Commands.Url] = new Uri(backend.Address, "v1/audit/").ToString(), [Commands.Token] = Token([role], "a", ("sub", person)) };
        var file = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(file, """{"selector": {"producer": "orders", "entityType": "Order"}, "caseReference": "C-7", "reason": "a dispute", "authority": "customer", "reviewDate": "2027-06-30"}""");
            var (exit, output, error) = await RunAsync(As("legal", "lara"), "hold", "request", file);
            Assert.True(exit == 0, error);
            var hold = JsonSerializer.Deserialize<AuditHoldResult>(output)!.Hold;
            var (id, request) = (hold.Id.ToString(), hold.Requests[0].Id.ToString());

            // The refusal of the backend is said, and is a failure of the command.
            (exit, output, error) = await RunAsync(As("legal", "lara"), "hold", "approve", id, request);
            Assert.Equal((1, ""), (exit, output));
            Assert.StartsWith("The backend answered 403", error);

            Assert.Equal(0, (await RunAsync(As("lead", "omid"), "hold", "approve", id, request, "read it")).Exit);
            Assert.Contains("\"caseReference\": \"C-7\"", (await RunAsync(As("viewer", "vera"), "hold", "show", id)).Output);
            Assert.Contains(id, (await RunAsync(As("viewer", "vera"), "hold", "list", "--state", "active")).Output);
            Assert.DoesNotContain(id, (await RunAsync(As("viewer", "vera"), "hold", "list", "--state", "released")).Output);
            Assert.DoesNotContain(id, (await RunAsync(As("viewer", "vera"), "hold", "list", "--review-due")).Output);

            await File.WriteAllTextAsync(file, """{"reason": "settled", "closingReference": "C-7/end"}""");
            var asked = JsonSerializer.Deserialize<AuditHold>((await RunAsync(As("legal", "lara"), "hold", "release", id, file)).Output)!;
            Assert.Equal(1, (await RunAsync(As("lead", "omid"), "hold", "reject", id, request, "too early")).Exit);
            Assert.Equal(0, (await RunAsync(As("lead", "omid"), "hold", "reject", id, asked.Requests[^1].Id.ToString(), "too early")).Exit);
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Fact]
    public async Task A_hold_is_not_sent_on_to_another_address()
    {
        await using var elsewhere = WebApplication.CreateSlimBuilder().Build();
        var received = 0;
        elsewhere.Urls.Add("http://127.0.0.1:0");
        elsewhere.MapFallback(() => { received++; return "{}"; });
        await elsewhere.StartAsync();
        await using var backend = WebApplication.CreateSlimBuilder().Build();
        backend.Urls.Add("http://127.0.0.1:0");
        backend.MapFallback(() => Results.Redirect(elsewhere.Urls.Single(), preserveMethod: true));
        await backend.StartAsync();

        var file = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(file, """{"caseReference": "C-7"}""");
            var (exit, output, error) = await RunAsync(new() { [Commands.Url] = backend.Urls.Single(), [Commands.Token] = "secret-token" }, "hold", "request", file);
            Assert.Equal((1, "", 0), (exit, output, received));
            Assert.StartsWith("The backend answered 307", error);
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Theory]
    [InlineData(2, "mpaudit hold list")]
    [InlineData(2, "mpaudit hold list", "hold", "list", "--state")]
    [InlineData(2, "mpaudit hold list", "db", "migrate", "--colector", "x")]
    [InlineData(2, "mpaudit hold list", "hold", "reject", "1", "2")]
    [InlineData(1, "MPAUDIT_DATABASE", "db", "migrate")]
    [InlineData(1, "HTTPS", "hold", "show", "1")]
    public async Task What_cannot_work_is_said_and_nothing_is_sent(int expected, string text, params string[] args)
    {
        var (exit, output, error) = await RunAsync(new() { [Commands.Url] = "http://shop.example/v1/audit", [Commands.Token] = "secret-token" }, args);
        Assert.Equal((expected, ""), (exit, output));
        Assert.Contains(text, error);
        Assert.DoesNotContain("secret-token", error);
    }
}
