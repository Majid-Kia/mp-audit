using System.Security.Cryptography;

namespace MPAudit.Integrity;

/// <summary>
/// Signs the checkpoints. The package has one with a key from a file. For a key that never leaves a hardware module or a
/// vault, write another: ECDSA with P-256 and SHA-256, and the signature in the DER form.
/// </summary>
public interface IAuditSigner
{
    /// <summary>Names the key: <see cref="AuditPublicKey.Id"/> of its public half.</summary>
    string KeyId { get; }

    /// <summary>The signature of the data.</summary>
    ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken);
}

/// <summary>Signs with a private key from a PEM file, such as <c>openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256</c> writes.</summary>
public sealed class FileAuditSigner : IAuditSigner, IDisposable
{
    private readonly ECDsa _key;

    /// <summary>Reads the key.</summary>
    /// <param name="path">The file. Only the user of the backend should be able to read it.</param>
    public FileAuditSigner(string path)
    {
        _key = AuditPublicKey.Read(path);
        try
        {
            // Fails now, and not in the first round, when the file has only the public half.
            _key.SignData([], HashAlgorithmName.SHA256);
        }
        catch (CryptographicException exception)
        {
            _key.Dispose();
            throw new ArgumentException($"{path} has no private key.", nameof(path), exception);
        }

        KeyId = AuditPublicKey.IdOf(_key);
    }

    /// <inheritdoc />
    public string KeyId { get; }

    /// <summary>The public half as PEM, for whoever verifies.</summary>
    public string PublicKey => _key.ExportSubjectPublicKeyInfoPem();

    /// <inheritdoc />
    public ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken) =>
        new(_key.SignData(data.Span, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));

    /// <inheritdoc />
    public void Dispose() => _key.Dispose();
}

/// <summary>A key that signatures are checked with. Keep the ones of the past: old checkpoints stay signed with them.</summary>
public sealed class AuditPublicKey
{
    private readonly byte[] _info;

    private AuditPublicKey(ECDsa key) => (_info, Id) = (key.ExportSubjectPublicKeyInfo(), IdOf(key));

    /// <summary>The name of the key: the SHA-256 of its public half.</summary>
    public string Id { get; }

    /// <summary>Reads a PEM file with a public key, or with a private one, of which only the public half is kept.</summary>
    public static AuditPublicKey FromFile(string path)
    {
        using var key = Read(path);
        return new(key);
    }

    /// <summary>Reads the text of such a file.</summary>
    public static AuditPublicKey FromPem(string pem)
    {
        using var key = ECDsa.Create();
        key.ImportFromPem(pem);
        return new(key);
    }

    internal bool Verifies(byte[] data, byte[] signature)
    {
        using var key = ECDsa.Create();
        key.ImportSubjectPublicKeyInfo(_info, out _);
        try
        {
            return key.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    internal static string IdOf(ECDsa key) => "sha256:" + Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo()));

    internal static ECDsa Read(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var key = ECDsa.Create();
        try
        {
            key.ImportFromPem(File.ReadAllText(path));
            return key.KeySize == 256 ? key : throw new ArgumentException($"{path} is not a key of the curve P-256.", nameof(path));
        }
        catch (Exception exception)
        {
            key.Dispose();
            // Without the text of the exception, which could quote the file.
            throw exception is IOException or UnauthorizedAccessException or ArgumentException { ParamName: "path" } ? exception : new ArgumentException($"{path} is not an EC key in the PEM form.", nameof(path));
        }
    }
}
