using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using PqcCrypto.SQISign;

namespace PqcCrypto.QRUOV;

/// <summary>
/// A QR-UOV secret key: the 32-byte secret seed from which the whole key pair is derived. Encoded in PKCS#8 as
/// <c>PrivateKeyInfo { version 0, algorithm { QR-UOV OID (no parameters) }, privateKey OCTET STRING (the seed) }</c>.
/// </summary>
/// <remarks>
/// The seed does not contain the public key, so creating a key from it recomputes <see cref="PublicKey"/> (a
/// deterministic key generation, tens of milliseconds at level V). Dispose the key to zero the seed. Using a disposed
/// key throws <see cref="ObjectDisposedException"/>.
/// </remarks>
public sealed class QRUOVPrivateKey : IDisposable
{
    /// <summary>Default encryption for <see cref="ToEncryptedPKCS8"/>: PBES2 with AES-256-CBC and PBKDF2-HMAC-SHA384.</summary>
    public static PbeParameters DefaultPbeParameters => SQISignPrivateKey.DefaultPbeParameters;

    private readonly byte[] keyMaterial; // pinned, so the GC never leaves copies behind
    private bool disposed;

    /// <summary>Wraps a raw QR-UOV secret key (seed) and computes its public key. The bytes are copied.</summary>
    public QRUOVPrivateKey(ReadOnlySpan<byte> keyMaterial, QRUOVLevel level)
        : this(keyMaterial, level, publicKey: null)
    {
    }

    /// <summary>Wraps a seed whose public key is already known (from key generation).</summary>
    internal QRUOVPrivateKey(ReadOnlySpan<byte> keyMaterial, QRUOVLevel level, QRUOVPublicKey? publicKey)
    {
        var native = QRUOVNative.Get(level);
        if (keyMaterial.Length != native.SecretKeyBytes)
        {
            throw new CryptographicException($"A {QRUOVOids.GetAlgorithmName(level)} secret key is {native.SecretKeyBytes} bytes, not {keyMaterial.Length}.");
        }

        this.keyMaterial = GC.AllocateArray<byte>(keyMaterial.Length, pinned: true);
        keyMaterial.CopyTo(this.keyMaterial);
        Level = level;
        if (publicKey is null)
        {
            byte[] derived = new byte[native.PublicKeyBytes];
            native.DerivePublicKey(this.keyMaterial, derived);
            publicKey = new QRUOVPublicKey(derived, level);
        }
        else if (publicKey.Level != level)
        {
            throw new ArgumentException("The public key is of a different level.", nameof(publicKey));
        }

        PublicKey = publicKey;
    }

    public QRUOVLevel Level { get; }

    /// <summary>The matching public key.</summary>
    public QRUOVPublicKey PublicKey { get; }

    /// <summary>The algorithm OID for this key's level.</summary>
    public string Oid => QRUOVOids.GetOidValue(Level);

    public string AlgorithmName => QRUOVOids.GetAlgorithmName(Level);

    /// <summary>Size of the raw key (seed) in bytes.</summary>
    public int KeySize => keyMaterial.Length;

    /// <summary>Signature size in bytes for this key's level.</summary>
    public int SignatureSize => QRUOVParameters.SignatureSize(Level);

    /// <summary>Signs <paramref name="data"/>, using the OS CSPRNG for the randomness signing needs.</summary>
    public byte[] Sign(ReadOnlySpan<byte> data) => Sign(data, random: null);

    /// <summary>Signs <paramref name="data"/>, drawing signing randomness from <paramref name="random"/>.</summary>
    public byte[] Sign(ReadOnlySpan<byte> data, IRandom? random)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        var native = QRUOVNative.Get(Level);
        byte[] signature = new byte[native.SignatureBytes];
        native.Sign(data, keyMaterial, signature, random ?? SecureRandomWrapper.Shared);
        return signature;
    }

    /// <summary>Raw secret key bytes, the seed (a copy that the caller must protect and zero).</summary>
    public byte[] ExportRaw()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        return (byte[])keyMaterial.Clone();
    }

    /// <summary>An independent copy of this key, sharing the (immutable) public key.</summary>
    public QRUOVPrivateKey Clone()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        return new QRUOVPrivateKey(keyMaterial, Level, PublicKey);
    }

    /// <summary>DER PKCS#8 PrivateKeyInfo (unencrypted).</summary>
    public byte[] ExportPkcs8PrivateKey()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(0);
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(Oid);
            }

            writer.WriteOctetString(keyMaterial);
        }

        // AsnWriter's buffer cannot be zeroed, but Encode returns a fresh array that the caller owns.
        return writer.Encode();
    }

    /// <summary>DER PKCS#8 EncryptedPrivateKeyInfo (PBES2).</summary>
    public byte[] ExportEncryptedPkcs8PrivateKey(ReadOnlySpan<char> password, PbeParameters? pbeParameters = null)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        var info = new Pkcs8PrivateKeyInfo(QRUOVOids.GetOid(Level), algorithmParameters: null, privateKey: keyMaterial, skipCopies: true);
        return info.Encrypt(password, pbeParameters ?? DefaultPbeParameters);
    }

    /// <summary>PEM ("PRIVATE KEY") unencrypted PKCS#8.</summary>
    public string ToPKCS8()
    {
        byte[] der = ExportPkcs8PrivateKey();
        try
        {
            return PemHelper.Write(PemHelper.PrivateKeyLabel, der);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
        }
    }

    /// <inheritdoc cref="ToPKCS8"/>
    public string ExportPkcs8PrivateKeyPem() => ToPKCS8();

    /// <summary>PEM ("ENCRYPTED PRIVATE KEY") PKCS#8 encrypted with <paramref name="passphrase"/>.</summary>
    public string ToEncryptedPKCS8(string passphrase, PbeParameters? pbeParameters = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(passphrase);
        return PemHelper.Write(PemHelper.EncryptedPrivateKeyLabel, ExportEncryptedPkcs8PrivateKey(passphrase, pbeParameters));
    }

    /// <inheritdoc cref="ToEncryptedPKCS8"/>
    public string ExportEncryptedPkcs8PrivateKeyPem(string passphrase, PbeParameters? pbeParameters = null) =>
        ToEncryptedPKCS8(passphrase, pbeParameters);

    /// <summary>Reads a DER PKCS#8 PrivateKeyInfo.</summary>
    public static QRUOVPrivateKey ImportPkcs8PrivateKey(ReadOnlySpan<byte> source)
    {
        Pkcs8PrivateKeyInfo info;
        try
        {
            info = Pkcs8PrivateKeyInfo.Decode(source.ToArray(), out int read, skipCopy: true);
            if (read != source.Length)
            {
                throw new CryptographicException("Trailing data after PKCS#8 PrivateKeyInfo.");
            }
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("Malformed PKCS#8 PrivateKeyInfo.", ex);
        }

        return FromPkcs8Info(info);
    }

    /// <summary>Reads a DER PKCS#8 EncryptedPrivateKeyInfo.</summary>
    public static QRUOVPrivateKey ImportEncryptedPkcs8PrivateKey(ReadOnlySpan<char> password, ReadOnlySpan<byte> source)
    {
        var info = Pkcs8PrivateKeyInfo.DecryptAndDecode(password, source.ToArray(), out int read);
        if (read != source.Length)
        {
            throw new CryptographicException("Trailing data after PKCS#8 EncryptedPrivateKeyInfo.");
        }

        return FromPkcs8Info(info);
    }

    /// <summary>
    /// Reads the first private key in <paramref name="pem"/>: "PRIVATE KEY", or "ENCRYPTED PRIVATE KEY" when a
    /// <paramref name="password"/> is supplied.
    /// </summary>
    public static QRUOVPrivateKey FromPem(string pem, string? password = null)
    {
        var block = PemHelper.ReadFirst(pem, PemHelper.PrivateKeyLabel, PemHelper.EncryptedPrivateKeyLabel);
        try
        {
            if (block.Label == PemHelper.EncryptedPrivateKeyLabel)
            {
                if (password is null)
                {
                    throw new CryptographicException("The private key is encrypted; a password is required.");
                }

                return ImportEncryptedPkcs8PrivateKey(password, block.Data);
            }

            return ImportPkcs8PrivateKey(block.Data);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(block.Data);
        }
    }

    private static QRUOVPrivateKey FromPkcs8Info(Pkcs8PrivateKeyInfo info)
    {
        try
        {
            if (info.AlgorithmParameters is { } parameters && !parameters.IsEmpty)
            {
                throw new CryptographicException("QR-UOV AlgorithmIdentifier parameters must be absent.");
            }

            var level = QRUOVOids.GetLevel(info.AlgorithmId.Value);
            return new QRUOVPrivateKey(info.PrivateKeyBytes.Span, level);
        }
        finally
        {
            if (MemoryMarshal.TryGetArray(info.PrivateKeyBytes, out ArraySegment<byte> segment))
            {
                CryptographicOperations.ZeroMemory(segment);
            }
        }
    }

    public void Dispose()
    {
        if (!disposed)
        {
            CryptographicOperations.ZeroMemory(keyMaterial);
            disposed = true;
        }
    }

    public override string ToString() => $"{AlgorithmName} private key";
}
