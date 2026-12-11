using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using PqcCrypto.QRUOV;
using PqcCrypto.SQISign;

namespace PqcCrypto;

/// <summary>
/// A post-quantum private key: a SQIsign or QR-UOV signing key, or an ML-KEM (FIPS 203) key-encapsulation key. Only
/// the signature keys can sign (<see cref="CanSign"/>); an ML-KEM key can be certified by a CA but cannot sign a
/// certificate, a CSR or a TLS handshake. Dispose it to zero the secret material.
/// </summary>
public sealed class PqcPrivateKey : IDisposable
{
    private PqcPrivateKey(SQISignPrivateKey key)
    {
        SQISign = key;
        PublicKey = PqcPublicKey.FromSQISign(key.PublicKey);
    }

    private PqcPrivateKey(QRUOVPrivateKey key)
    {
        QRUOV = key;
        PublicKey = PqcPublicKey.FromQRUOV(key.PublicKey);
    }

    private PqcPrivateKey(MLKem key)
    {
        MLKem = key;
        PublicKey = PqcPublicKey.ImportSubjectPublicKeyInfo(key.ExportSubjectPublicKeyInfo());
    }

    /// <summary>Default encryption for exported keys: PBES2 with AES-256-CBC and PBKDF2-HMAC-SHA384.</summary>
    public static PbeParameters DefaultPbeParameters => SQISignPrivateKey.DefaultPbeParameters;

    /// <summary>The SQIsign key, when the algorithm is SQIsign.</summary>
    public SQISignPrivateKey? SQISign { get; }

    /// <summary>The QR-UOV key, when the algorithm is QR-UOV.</summary>
    public QRUOVPrivateKey? QRUOV { get; }

    /// <summary>The ML-KEM key, when the algorithm is ML-KEM.</summary>
    public MLKem? MLKem { get; }

    /// <summary>The matching public key.</summary>
    public PqcPublicKey PublicKey { get; }

    /// <summary>The key algorithm OID.</summary>
    public Oid Oid => PublicKey.Oid;

    public string AlgorithmName => PublicKey.AlgorithmName;

    /// <summary>True for signature keys (SQIsign, QR-UOV); false for key-encapsulation keys (ML-KEM).</summary>
    public bool CanSign => SQISign is not null || QRUOV is not null;

    /// <summary>The signature algorithm this key produces (identical to <see cref="Oid"/>: SQIsign and QR-UOV OIDs name both).</summary>
    /// <exception cref="InvalidOperationException">The key cannot sign (ML-KEM).</exception>
    public Oid SignatureAlgorithm => CanSign ? PublicKey.Oid : throw CannotSign();

    /// <summary>Signs <paramref name="data"/>.</summary>
    /// <exception cref="InvalidOperationException">The key cannot sign (ML-KEM).</exception>
    public byte[] SignData(ReadOnlySpan<byte> data) =>
        SQISign is { } sqisign ? sqisign.Sign(data)
        : QRUOV is { } qruov ? qruov.Sign(data)
        : throw CannotSign();

    /// <summary>Recovers the shared secret from an ML-KEM <paramref name="ciphertext"/>.</summary>
    /// <exception cref="InvalidOperationException">The key is not an ML-KEM key.</exception>
    public byte[] Decapsulate(ReadOnlySpan<byte> ciphertext) =>
        MLKem is { } kem ? kem.Decapsulate(ciphertext.ToArray()) : throw new InvalidOperationException($"{AlgorithmName} is not a key-encapsulation key.");

    /// <summary>DER AlgorithmIdentifier for signatures made by this key.</summary>
    public byte[] GetSignatureAlgorithmIdentifier()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(SignatureAlgorithm.Value!);
        }

        return writer.Encode();
    }

    public byte[] ExportPkcs8PrivateKey() =>
        SQISign?.ExportPkcs8PrivateKey() ?? QRUOV?.ExportPkcs8PrivateKey() ?? MLKem!.ExportPkcs8PrivateKey();

    public byte[] ExportEncryptedPkcs8PrivateKey(ReadOnlySpan<char> password, PbeParameters? pbeParameters = null) =>
        SQISign?.ExportEncryptedPkcs8PrivateKey(password, pbeParameters)
        ?? QRUOV?.ExportEncryptedPkcs8PrivateKey(password, pbeParameters)
        ?? MLKem!.ExportEncryptedPkcs8PrivateKey(password, pbeParameters ?? DefaultPbeParameters);

    /// <summary>PEM "PRIVATE KEY" (unencrypted PKCS#8).</summary>
    public string ExportPkcs8PrivateKeyPem() => SQISign?.ToPKCS8() ?? QRUOV?.ToPKCS8() ?? MLKem!.ExportPkcs8PrivateKeyPem();

    /// <summary>PEM "ENCRYPTED PRIVATE KEY" (PKCS#8, PBES2 AES-256-CBC / PBKDF2-HMAC-SHA384 by default).</summary>
    public string ExportEncryptedPkcs8PrivateKeyPem(string password, PbeParameters? pbeParameters = null) =>
        SQISign?.ToEncryptedPKCS8(password, pbeParameters)
        ?? QRUOV?.ToEncryptedPKCS8(password, pbeParameters)
        ?? MLKem!.ExportEncryptedPkcs8PrivateKeyPem(password, pbeParameters ?? DefaultPbeParameters);

    public static PqcPrivateKey FromSQISign(SQISignPrivateKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new PqcPrivateKey(key);
    }

    /// <summary>Wraps a QR-UOV key, which the new instance owns (disposing it disposes <paramref name="key"/>).</summary>
    public static PqcPrivateKey FromQRUOV(QRUOVPrivateKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new PqcPrivateKey(key);
    }

    /// <summary>Wraps an ML-KEM key, which the new instance owns (disposing it disposes <paramref name="key"/>).</summary>
    public static PqcPrivateKey FromMLKem(MLKem key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new PqcPrivateKey(key);
    }

    public static implicit operator PqcPrivateKey(SQISignPrivateKey key) => FromSQISign(key);

    public static implicit operator PqcPrivateKey(QRUOVPrivateKey key) => FromQRUOV(key);

    /// <summary>Reads an unencrypted PKCS#8 PrivateKeyInfo (SQIsign, QR-UOV or ML-KEM).</summary>
    public static PqcPrivateKey ImportPkcs8PrivateKey(ReadOnlySpan<byte> source)
    {
        var info = Pkcs8PrivateKeyInfo.Decode(source.ToArray(), out _, skipCopy: true);
        string oid = info.AlgorithmId.Value!;
        if (SQISignOids.TryGetLevel(oid, out _))
        {
            return new PqcPrivateKey(SQISignPrivateKey.ImportPkcs8PrivateKey(source));
        }

        if (QRUOVOids.TryGetLevel(oid, out _))
        {
            return new PqcPrivateKey(QRUOVPrivateKey.ImportPkcs8PrivateKey(source));
        }

        if (PqcAlgorithms.TryGetMLKemAlgorithm(oid, out _))
        {
            return new PqcPrivateKey(PqcMLKem.ImportPkcs8PrivateKey(source));
        }

        throw new NotSupportedException($"Private keys of algorithm {oid} are not supported.");
    }

    /// <summary>Reads an encrypted PKCS#8 EncryptedPrivateKeyInfo (SQIsign, QR-UOV or ML-KEM).</summary>
    public static PqcPrivateKey ImportEncryptedPkcs8PrivateKey(ReadOnlySpan<char> password, ReadOnlySpan<byte> source)
    {
        var info = Pkcs8PrivateKeyInfo.DecryptAndDecode(password, source.ToArray(), out _);
        byte[] plain = info.Encode();
        try
        {
            return ImportPkcs8PrivateKey(plain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            CryptographicOperations.ZeroMemory(System.Runtime.InteropServices.MemoryMarshal.AsMemory(info.PrivateKeyBytes).Span);
        }
    }

    /// <summary>
    /// Reads the first private key in <paramref name="pem"/> ("PRIVATE KEY", or "ENCRYPTED PRIVATE KEY" with a password).
    /// </summary>
    public static PqcPrivateKey FromPem(string pem, string? password = null)
    {
        var block = PemHelper.ReadFirst(pem, PemHelper.PrivateKeyLabel, PemHelper.EncryptedPrivateKeyLabel);
        try
        {
            if (block.Label == PemHelper.EncryptedPrivateKeyLabel)
            {
                return ImportEncryptedPkcs8PrivateKey(
                    password ?? throw new CryptographicException("The private key is encrypted; a password is required."), block.Data);
            }

            return ImportPkcs8PrivateKey(block.Data);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(block.Data);
        }
    }

    /// <summary>An independent copy of this key (disposing one does not affect the other).</summary>
    public PqcPrivateKey Clone()
    {
        if (SQISign is { } sqisign)
        {
            byte[] raw = sqisign.ExportRaw();
            try
            {
                return new PqcPrivateKey(new SQISignPrivateKey(raw, sqisign.Level));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(raw);
            }
        }

        if (QRUOV is { } qruov)
        {
            return new PqcPrivateKey(qruov.Clone());
        }

        byte[] pkcs8 = MLKem!.ExportPkcs8PrivateKey();
        try
        {
            return new PqcPrivateKey(PqcMLKem.ImportPkcs8PrivateKey(pkcs8));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }

    public void Dispose()
    {
        SQISign?.Dispose();
        QRUOV?.Dispose();
        MLKem?.Dispose();
    }

    public override string ToString() => $"{AlgorithmName} private key";

    private InvalidOperationException CannotSign() =>
        new($"{AlgorithmName} is a key-encapsulation key and cannot sign; certificates and CSRs must be signed with a SQIsign or QR-UOV key.");
}
