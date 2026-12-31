using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using MPAudit.Collector;
using MPAudit.Contracts;
using MPAudit.Publishing;
using MPCore.Audit;
using MPCore.Audit.EntityFrameworkCore;

namespace MPAudit.Testing;

/// <summary>
/// What the tests of a service check about its audit. Each check throws <see cref="AuditCheckException"/> with every
/// problem it found, so it works in any test framework.
/// </summary>
public static class AuditChecks
{
    /// <summary>
    /// Every stored field is audited, masked, or declared not audited. The tables of MP Core, MP Audit and Wolverine in
    /// the same context need no decision.
    /// </summary>
    /// <param name="model">The model of the context whose changes are audited: <c>context.Model</c>.</param>
    /// <param name="policy">The audit list of the service, which <c>AddMPCoreAudit</c> registers.</param>
    /// <exception cref="AuditCheckException">Fields or entities without a decision.</exception>
    public static void EveryFieldHasADecision(IReadOnlyModel model, AuditPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(model);
        ArgumentNullException.ThrowIfNull(policy);
        // The check of MP Core answers with names. A name that an entity of the service shares with one of a package stays.
        var types = model.GetEntityTypes().Select(entity => entity.ClrType).ToLookup(IsOfAPackage, type => type.Name);
        var foreign = types[true].Except(types[false], StringComparer.Ordinal).ToHashSet(StringComparer.Ordinal);
        Throw("These stored fields have no decision. Audit them, mask them, or declare them NotAudited:",
            [.. AuditCoverage.FindUndecided(model, policy).Where(name => !foreign.Contains(name.Split('.')[0]))]);
    }

    /// <summary>
    /// None of the secrets is in an audit record that waits to be sent, or in the event made of it. Save them first, the
    /// way the service would, in a host without <c>AddMPAuditPublishing</c>. The case of letters makes no difference.
    /// </summary>
    /// <param name="context">The context whose changes are audited.</param>
    /// <param name="secrets">What was saved and must not be recorded: a phone number, a password, a card number. At least five characters each, since a mask may keep the last four.</param>
    /// <param name="cancellationToken">Cancels the check.</param>
    /// <exception cref="AuditCheckException">Records with a secret in them. The message names the secret by its place and never quotes it.</exception>
    public static async Task NoSecretIsRecordedAsync<TContext>(TContext context, IReadOnlyList<string> secrets, CancellationToken cancellationToken = default)
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(secrets);
        if (secrets.Count == 0) throw new ArgumentException("Name at least one secret.", nameof(secrets));
        if (secrets.Any(secret => secret is null || secret.Trim().Length < 5)) throw new ArgumentException("A secret needs at least five characters: a shorter one is found by chance.", nameof(secrets));

        List<string> problems = [];
        foreach (var entry in await WaitingAsync(context, cancellationToken).ConfigureAwait(false))
        {
            Look(JsonSerializer.SerializeToElement(entry), "the record");
            // The event leaves out the user name, and has names of its own for the rest.
            Look(JsonSerializer.SerializeToElement(Map(entry, "product", "producer")), "the event");

            void Look(JsonElement json, string where)
            {
                foreach (var (path, text) in Texts(json, ""))
                {
                    for (var i = 0; i < secrets.Count; i++)
                    {
                        if (text.Contains(secrets[i], StringComparison.OrdinalIgnoreCase)) problems.Add($"{NameOf(entry)}: {where} has secret {i + 1} in {path}");
                    }
                }
            }
        }

        Throw("Secrets were recorded. Mask these fields, or leave them out:", problems);
    }

    /// <summary>
    /// The audit log would accept every audit record that waits to be sent. It checks them as the collector does, with the
    /// audit profile of the product: the registered entity types and scopes, the retention classes, and the contract.
    /// Save a record of each kind first, in a host without <c>AddMPAuditPublishing</c>.
    /// </summary>
    /// <param name="context">The context whose changes are audited.</param>
    /// <param name="profile">The audit profile of the product.</param>
    /// <param name="producer">The name of this service in the profile.</param>
    /// <param name="cancellationToken">Cancels the check.</param>
    /// <exception cref="AuditCheckException">Records that would end in the quarantine.</exception>
    public static async Task TheAuditLogAcceptsAsync<TContext>(TContext context, AuditProfile profile, string producer, CancellationToken cancellationToken = default)
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(profile);
        if (!profile.Producers.Contains(producer)) throw new ArgumentException($"The profile has no producer '{producer}'. It has: {string.Join(", ", profile.Producers)}.", nameof(producer));
        var gate = new AuditGate(new AuditCollectorOptions().UseProfile(profile), TimeProvider.System);
        var destination = AuditContract.EventsDestination(profile.Product, producer);

        List<string> problems = [];
        foreach (var entry in await WaitingAsync(context, cancellationToken).ConfigureAwait(false))
        {
            var (accepted, reason, detail) = gate.Check(new(destination, JsonSerializer.SerializeToUtf8Bytes(Map(entry, profile.Product, producer))));
            if (accepted is null) problems.Add($"{NameOf(entry)}: {reason}{(detail is null ? "" : $" ({detail})")}");
        }

        Throw($"The audit log would refuse these records of '{producer}':", problems);
    }

    /// <summary>The records as MP Core hands them to the relay. Nothing is handed over: they still wait afterwards.</summary>
    private static async Task<IReadOnlyList<AuditEntry>> WaitingAsync<TContext>(TContext context, CancellationToken cancellationToken)
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(context);
        if (await context.Set<AuditRecord>().AnyAsync(record => record.SentAtUtc != null, cancellationToken).ConfigureAwait(false))
        {
            // Those would go unchecked, and the test would pass or fail with the speed of the relay.
            throw new InvalidOperationException("Some audit records were handed over already. Check in a host without AddMPAuditPublishing.");
        }

        IReadOnlyList<AuditEntry> waiting = [];
        try
        {
            await new EntityFrameworkUnsentAuditRecords<TContext>(context, TimeProvider.System).HandOverAsync(int.MaxValue, (entries, _, _) =>
            {
                waiting = entries;
                throw new KeepWaitingException();
            }, cancellationToken).ConfigureAwait(false);
        }
        catch (KeepWaitingException)
        {
            // The transaction that would have marked them as sent is rolled back.
        }

        return waiting.Count > 0 ? waiting : throw new InvalidOperationException("There is no audit record to check. Save something first.");
    }

    private static AuditEvent Map(AuditEntry entry, string product, string producer) => AuditEventMapper.Map(entry, product, producer);

    private static bool IsOfAPackage(Type type) => type.Assembly.GetName().Name is { } name
        && (name is "Wolverine" || name.StartsWith("Wolverine.", StringComparison.Ordinal) || type.Assembly == typeof(AuditSentDigest).Assembly || name.StartsWith("MPCore.", StringComparison.Ordinal));

    /// <summary>Every text in it, names included: a metadata key can be a secret as well.</summary>
    private static IEnumerable<(string Path, string Text)> Texts(JsonElement json, string path) => json.ValueKind switch
    {
        JsonValueKind.Object => json.EnumerateObject().SelectMany(member => Texts(member.Value, path.Length == 0 ? member.Name : $"{path}.{member.Name}").Prepend(($"a name in {(path.Length == 0 ? "the root" : path)}", member.Name))),
        JsonValueKind.Array => json.EnumerateArray().SelectMany((item, i) => Texts(item, $"{path}[{i}]")),
        JsonValueKind.String => [(path, json.GetString()!)],
        JsonValueKind.Number => [(path, json.GetRawText())],
        _ => [],
    };

    private static string NameOf(AuditEntry entry) => $"{entry.Action} of {entry.EntityType ?? entry.Module}";

    private static void Throw(string title, IReadOnlyList<string> problems)
    {
        if (problems.Count > 0) throw new AuditCheckException(title, [.. problems.Distinct()]);
    }

    private sealed class KeepWaitingException : Exception;
}

/// <summary>A check of <see cref="AuditChecks"/> found something.</summary>
public sealed class AuditCheckException : Exception
{
    internal AuditCheckException(string title, IReadOnlyList<string> problems)
        : base(title + string.Concat(problems.Select(problem => Environment.NewLine + "- " + problem))) => Problems = problems;

    /// <summary>What was found, one entry each.</summary>
    public IReadOnlyList<string> Problems { get; }
}
