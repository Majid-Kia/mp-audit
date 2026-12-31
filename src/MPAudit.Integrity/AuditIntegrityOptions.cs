using System.Xml;
using MPAudit.Collector;

namespace MPAudit.Integrity;

/// <summary>How the audit log is sealed and verified.</summary>
public sealed class AuditIntegrityOptions
{
    /// <summary>The product key. Required.</summary>
    public string Product { get; set; } = "";

    /// <summary>The audit database, with the user that was the <c>sealerRole</c> of <see cref="AuditDatabase.MigrateAsync"/>. Required.</summary>
    public string ConnectionString { get; set; } = "";

    /// <summary>The audit database, with the user of the search: the verification reads every event. Required.</summary>
    public string ReaderConnectionString { get; set; } = "";

    /// <summary>The key that signs. Required. Whoever has it and may write to the audit database can seal something else.</summary>
    public IAuditSigner? Signer { get; set; }

    /// <summary>Every key that has signed a checkpoint, the present one included. At least one.</summary>
    public IList<AuditPublicKey> PublicKeys { get; } = [];

    /// <summary>How often new events are sealed. Until then a change of one is found only by its hash, and a stored event that is gone by the queue.</summary>
    public TimeSpan SealInterval { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>How often the whole log is verified, by one of the replicas.</summary>
    public TimeSpan VerifyInterval { get; set; } = TimeSpan.FromDays(1);

    /// <summary>Where the signed checkpoints go too, for level 3: see <see cref="PostgreSqlAuditLedger"/>. The verification then compares with it.</summary>
    public IAuditLedger? Ledger { get; set; }

    /// <summary>
    /// Where a copy of the sealed events goes, for level 3. From the first copy on, no month leaves the log that is not
    /// there: when you take the archive away again, old events stay.
    /// </summary>
    public AuditArchive? Archive { get; set; }

    /// <summary>How often new checkpoints are brought to the ledger and the archive.</summary>
    public TimeSpan CopyInterval { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>How long an event may wait for its seal before an alert is raised. Null for five minutes more than twice <see cref="SealInterval"/>.</summary>
    public TimeSpan? SealingDelay { get; set; }

    internal TimeSpan LongestWait => SealingDelay ?? (SealInterval * 2) + TimeSpan.FromMinutes(5);

    /// <summary>How long a checkpoint may wait for the ledger and the archive before an alert is raised.</summary>
    public TimeSpan ArchiveDelay { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>The most events in one batch.</summary>
    public int BatchSize { get; set; } = 10_000;

    /// <summary>Takes the product, the size and age of a batch and the time between verifications from the audit profile. The connection strings and the keys are not in it.</summary>
    public AuditIntegrityOptions UseProfile(AuditProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        Product = profile.Product;
        var integrity = profile.Content.Integrity;
        if (integrity?.Batch?.MaxEvents is { } most) BatchSize = most;
        if (integrity?.Batch?.MaxAge is { } age) SealInterval = XmlConvert.ToTimeSpan(age);
        _level = profile.Content.Level;
        if (_level == 1) throw new InvalidOperationException("The audit profile says level 1, which does not seal: set adoption.level to 2 or 3.");
        if (profile.Content.Targets?.SealingDelay is { } sealing) SealingDelay = XmlConvert.ToTimeSpan(sealing);
        if (profile.Content.Targets?.ArchiveDelay is { } archive) ArchiveDelay = XmlConvert.ToTimeSpan(archive);
        if (integrity?.VerifyEvery is { } every) VerifyInterval = XmlConvert.ToTimeSpan(every);
        return this;
    }

    private int _level = 1;

    internal void Validate()
    {
        if (_level == 3 && (Ledger is null || Archive is null)) throw new InvalidOperationException("The audit profile says level 3, which needs a Ledger and an Archive, on servers with other administrators than the audit database.");
        if (Archive is not null)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(Archive.ConnectionString);
            ArgumentException.ThrowIfNullOrWhiteSpace(Archive.ReaderConnectionString);
        }

        foreach (var time in new[] { CopyInterval, LongestWait, ArchiveDelay }) ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(time, TimeSpan.Zero);
        _ = Contracts.AuditContract.Key(Product);
        ArgumentException.ThrowIfNullOrWhiteSpace(ConnectionString);
        ArgumentException.ThrowIfNullOrWhiteSpace(ReaderConnectionString);
        if (Signer is null) throw new InvalidOperationException("The audit log cannot be sealed without a key: set Signer.");
        if (PublicKeys.All(key => key.Id != Signer.KeyId)) throw new InvalidOperationException("PublicKeys does not have the key of Signer, so nothing it signs could be verified.");
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(SealInterval, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(VerifyInterval, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThan(BatchSize, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(BatchSize, 100_000);
    }
}

/// <summary>The archive: a database that <see cref="AuditDatabase.MigrateArchiveAsync"/> has made, on a server with other administrators than the audit database.</summary>
/// <param name="ConnectionString">With the user that copies.</param>
/// <param name="ReaderConnectionString">With the user that verifies.</param>
public sealed record AuditArchive(string ConnectionString, string ReaderConnectionString);
