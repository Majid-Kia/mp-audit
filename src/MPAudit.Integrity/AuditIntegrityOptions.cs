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
        if (integrity?.VerifyEvery is { } every) VerifyInterval = XmlConvert.ToTimeSpan(every);
        return this;
    }

    internal void Validate()
    {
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
