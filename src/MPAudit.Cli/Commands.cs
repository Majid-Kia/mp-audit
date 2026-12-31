using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using MPAudit.Collector;
using MPAudit.Integrity;
using Npgsql;

namespace MPAudit.Cli;

/// <summary>The mpaudit command.</summary>
internal static class Commands
{
    public const string Database = "MPAUDIT_DATABASE", Url = "MPAUDIT_URL", Token = "MPAUDIT_TOKEN", Ledger = "MPAUDIT_LEDGER";

    private const string Usage = $"""
        mpaudit profile validate <file>            Checks an audit profile.
        mpaudit profile render <file> <producer>   Writes the settings of one service as JSON.

        mpaudit db migrate [--collector <user>] [--reader <user>] [--holds <user>] [--removal <user>] [--sealer <user>] [--profile <file>]
                                                   Brings the audit database to the schema of this version, and gives the
                                                   existing database users their rights. Naming a
                                                   sealer starts the sealing, for good. The profile says
                                                   which access dimensions get an index.
          {Database}   The connection string, with a user that may change the schema.

        mpaudit archive migrate --archiver <user> --reader <user> --profile <file>
                                                   Makes or brings up to date the archive of level 3, with the periods of
                                                   the profile.
          {Database}   The connection string of the archive, with a user that may change its schema.

        mpaudit ledger migrate --writer <user> [--reader <user>]
                                                   Makes the ledger of level 3.
          {Ledger}     The connection string of the ledger, with a user that may change its schema.

        mpaudit verify <key file>... [--expect <checkpoint>]
                                                   Checks every stored event and every seal with the public keys. Give it
                                                   a checkpoint that an earlier run printed: it must still be there.
          {Database}   The connection string, with the user of the search; or that of the archive, with its reader.
          {Ledger}     If set, the connection string of the ledger. Its last checkpoint must be there too, or in the
                       archive the one with the same number.

        mpaudit hold list [--state <state>] [--review-due]
        mpaudit hold show <id>
        mpaudit hold request <file>                Asks for a legal hold. The file is the JSON body of the API.
        mpaudit hold change <id> <file>            Asks for another selector.
        mpaudit hold release <id> <file>           Asks for the release.
        mpaudit hold approve <id> <request> [note]
        mpaudit hold reject <id> <request> <note>  Another person decides about a request.
          {Url}        Where the backend serves the audit log, such as https://shop.example/v1/audit.
          {Token}      The access token of the person. Never an argument: other users of the machine see those.
        """;

    /// <returns>0 when it worked, 1 when it was refused or failed, 2 when the command was not understood.</returns>
    public static async Task<int> RunAsync(string[] args, TextWriter output, TextWriter error, Func<string, string?> environment, CancellationToken cancellationToken = default)
    {
        try
        {
            switch (args)
            {
                case ["profile", "validate", var file]:
                    var profile = AuditProfile.Load(file);
                    await output.WriteLineAsync($"{file} is valid: product {profile.Product} with {string.Join(", ", profile.Producers)}.").ConfigureAwait(false);
                    return 0;
                case ["profile", "render", var file, var producer]:
                    await output.WriteLineAsync(AuditProfile.Load(file).SettingsFor(producer)).ConfigureAwait(false);
                    return 0;
                case ["db", "migrate", .. var options] when Options(options, "--collector", "--reader", "--holds", "--removal", "--sealer", "--profile") is { } users:
                    var applied = await AuditDatabase.MigrateAsync(Required(Database), users.GetValueOrDefault("--collector"), users.GetValueOrDefault("--reader"), users.GetValueOrDefault("--holds"), users.GetValueOrDefault("--removal"), users.GetValueOrDefault("--sealer"),
                        users.TryGetValue("--profile", out var from) ? AuditProfile.Load(from).FrequentDimensions : null, cancellationToken).ConfigureAwait(false);
                    await output.WriteLineAsync($"The audit database has schema version {AuditDatabase.CurrentVersion}. Migrations applied: {applied}.").ConfigureAwait(false);
                    return 0;
                case ["archive", "migrate", .. var options] when Options(options, "--archiver", "--reader", "--profile") is { Count: 3 } given:
                    var made = await AuditDatabase.MigrateArchiveAsync(Required(Database), AuditProfile.Load(given["--profile"]).RetentionPeriods, given["--archiver"], given["--reader"], cancellationToken).ConfigureAwait(false);
                    await output.WriteLineAsync($"The archive has schema version {AuditDatabase.CurrentVersion}. Migrations applied: {made}.").ConfigureAwait(false);
                    return 0;
                case ["ledger", "migrate", .. var options] when Options(options, "--writer", "--reader") is { } roles && roles.TryGetValue("--writer", out var writer):
                    await PostgreSqlAuditLedger.MigrateAsync(Required(Ledger), writer, roles.GetValueOrDefault("--reader"), cancellationToken).ConfigureAwait(false);
                    await output.WriteLineAsync("The ledger is ready.").ConfigureAwait(false);
                    return 0;
                case ["verify", .. var files, "--expect", var checkpoint] when IsFiles(files):
                    return await VerifyAsync(files, checkpoint).ConfigureAwait(false);
                case ["verify", .. var files] when IsFiles(files):
                    return await VerifyAsync(files, null).ConfigureAwait(false);
                case ["hold", "list", .. var options] when Options([.. options.Where(option => option != "--review-due")], "--state") is { } filter:
                    string[] query = [.. filter.Values.Select(state => "state=" + Uri.EscapeDataString(state)), .. options.Contains("--review-due") ? ["reviewDue=true"] : Array.Empty<string>()];
                    return await SendAsync(HttpMethod.Get, query.Length == 0 ? "" : "?" + string.Join("&", query)).ConfigureAwait(false);
                case ["hold", "show", var id]:
                    return await SendAsync(HttpMethod.Get, Path(id)).ConfigureAwait(false);
                case ["hold", "request", var file]:
                    return await SendAsync(HttpMethod.Post, "", await File.ReadAllTextAsync(file, cancellationToken).ConfigureAwait(false)).ConfigureAwait(false);
                case ["hold", "change" or "release", var id, var file]:
                    return await SendAsync(HttpMethod.Post, $"{Path(id)}/{args[1]}", await File.ReadAllTextAsync(file, cancellationToken).ConfigureAwait(false)).ConfigureAwait(false);
                case ["hold", "approve", var id, var request]:
                    return await SendAsync(HttpMethod.Post, $"{Path(id)}/approve", new JsonObject { ["request"] = request }.ToJsonString()).ConfigureAwait(false);
                case ["hold", "approve" or "reject", var id, var request, var note]:
                    return await SendAsync(HttpMethod.Post, $"{Path(id)}/{args[1]}", new JsonObject { ["request"] = request, ["note"] = note }.ToJsonString()).ConfigureAwait(false);
                case ["--help" or "-h"]:
                    await output.WriteLineAsync(Usage).ConfigureAwait(false);
                    return 0;
                default:
                    await error.WriteLineAsync(Usage).ConfigureAwait(false);
                    return 2;
            }
        }
        catch (Exception exception) when (exception is AuditProfileException or ArgumentException or IOException or UnauthorizedAccessException or NpgsqlException or HttpRequestException or InvalidOperationException)
        {
            await error.WriteLineAsync(exception.Message).ConfigureAwait(false);
            return 1;
        }

        string Required(string name) => environment(name) is { Length: > 0 } value ? value : throw new ArgumentException($"Set the environment variable {name}.");

        static bool IsFiles(string[] files) => files.Length > 0 && !files.Any(file => file.StartsWith('-'));

        async Task<int> VerifyAsync(string[] files, string? checkpoint)
        {
            var (last, keys) = ((AuditLedgerEntry?)null, files.Select(AuditPublicKey.FromFile).ToArray());
            await using var ledger = environment(Ledger) is { Length: > 0 } address ? new PostgreSqlAuditLedger(address) : null;
            // Read first: the log has whatever the ledger had before.
            if (ledger is not null) last = await ledger.LastAsync(cancellationToken).ConfigureAwait(false);
            var result = await AuditVerifier.VerifyAsync(Required(Database), keys, checkpoint, cancellationToken).ConfigureAwait(false);
            if (last is not null) result = await AuditVerifier.CompareAsync(result, Required(Database), ledger!, last, cancellationToken).ConfigureAwait(false);
            await output.WriteLineAsync($"""
                Product:       {result.Product ?? "nothing is sealed yet"}
                Checkpoints:   {result.Checkpoints}, the last is {result.LastCheckpoint ?? "none"}
                Sealed events: {result.Events}, and {result.Removed} removed after their period
                Not sealed:    {result.Waiting}{(result.WaitingSince is { } since ? $", the oldest since {since:u}" : "")}
                """).ConfigureAwait(false);
            if (result.ProblemCount == 0)
            {
                await output.WriteLineAsync("The audit log is intact.").ConfigureAwait(false);
                return 0;
            }

            foreach (var problem in result.Problems) await error.WriteLineAsync(problem).ConfigureAwait(false);
            await error.WriteLineAsync($"The audit log is not what was sealed. Problems: {result.ProblemCount}.").ConfigureAwait(false);
            return 1;
        }

        async Task<int> SendAsync(HttpMethod method, string path, string? body = null)
        {
            var address = Required(Url).TrimEnd('/');
            if (!AuditProfile.IsSafe(address)) throw new ArgumentException($"{Url} must be an absolute HTTPS address: the access token goes there.");
            // Without redirects, which would carry a hold and its case to a place nobody named.
            using var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false });
            using var request = new HttpRequestMessage(method, $"{address}/legal-holds{path}");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Required(Token));
            if (body is not null) request.Content = new StringContent(body, Encoding.UTF8, "application/json");
            using var response = await client.SendAsync(request, cancellationToken).ConfigureAwait(false);
            var answer = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            if (response.IsSuccessStatusCode)
            {
                await output.WriteLineAsync(Indented(answer)).ConfigureAwait(false);
                return 0;
            }

            await error.WriteLineAsync($"The backend answered {(int)response.StatusCode} {response.ReasonPhrase}. {answer}".TrimEnd()).ConfigureAwait(false);
            return 1;
        }
    }

    private static string Path(string id) => "/" + Uri.EscapeDataString(id);

    /// <summary>Pairs of a known name and a value, or null when it is something else.</summary>
    private static Dictionary<string, string>? Options(string[] args, params string[] known)
    {
        Dictionary<string, string> found = [];
        for (var i = 0; i < args.Length; i += 2)
        {
            if (!known.Contains(args[i]) || i + 1 == args.Length || args[i + 1].StartsWith('-') || !found.TryAdd(args[i], args[i + 1])) return null;
        }

        return found;
    }

    private static string Indented(string json)
    {
        try
        {
            return JsonNode.Parse(json)!.ToJsonString(new JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        }
        catch (JsonException)
        {
            return json;
        }
    }
}
