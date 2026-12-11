using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PqcCrypto.QRUOV;
using PqcCrypto.SQISign;

namespace PqcCrypto;

/// <summary>
/// A certificate public key (SubjectPublicKeyInfo), in the spirit of <see cref="PublicKey"/>. Keys of supported
/// post-quantum algorithms can verify signatures; keys of any other algorithm can still be read and compared,
/// so certificates using them load, but <see cref="VerifyData"/> throws <see cref="NotSupportedException"/>.
/// </summary>
public sealed class PqcPublicKey : IEquatable<PqcPublicKey>
{
    private readonly byte[] subjectPublicKeyInfo;
    private readonly byte[] keyValue;
    private readonly byte[]? encodedParameters;

    private PqcPublicKey(byte[] spki, string oid, byte[]? parameters, byte[] key, SQISignPublicKey? sqisign, QRUOVPublicKey? qruov)
    {
        subjectPublicKeyInfo = spki;
        Oid = new Oid(oid, PqcAlgorithms.GetFriendlyName(oid));
        encodedParameters = parameters;
        keyValue = key;
        SQISign = sqisign;
        QRUOV = qruov;
    }

    /// <summary>The public key algorithm.</summary>
    public Oid Oid { get; }

    /// <summary>Algorithm name, e.g. "SQIsign-V" or "QR-UOV-I", or the OID for unrecognized algorithms.</summary>
    public string AlgorithmName => Oid.FriendlyName ?? Oid.Value!;

    /// <summary>The DER AlgorithmIdentifier parameters, or <see langword="null"/> when absent.</summary>
    public byte[]? EncodedParameters => encodedParameters?.ToArray();

    /// <summary>The subjectPublicKey BIT STRING contents.</summary>
    public byte[] EncodedKeyValue => keyValue.ToArray();

    /// <summary>True if this library can verify signatures made with this key.</summary>
    public bool IsSupported => SQISign is not null || QRUOV is not null;

    /// <summary>The SQIsign key, when the algorithm is SQIsign.</summary>
    public SQISignPublicKey? SQISign { get; }

    /// <summary>The QR-UOV key, when the algorithm is QR-UOV.</summary>
    public QRUOVPublicKey? QRUOV { get; }

    /// <summary>The NIST security level (1, 3 or 5) of a SQIsign or QR-UOV key; <see langword="null"/> otherwise.</summary>
    public int? SignatureSecurityLevel => SQISign is { } s ? (int)s.Level : QRUOV is { } q ? (int)q.Level : null;

    /// <summary>The ML-KEM parameter set, when the key is an ML-KEM (FIPS 203) encapsulation key.</summary>
    public MLKemAlgorithm? MLKemAlgorithm => PqcAlgorithms.TryGetMLKemAlgorithm(Oid.Value, out var algorithm) ? algorithm : null;

    /// <summary>True for key-encapsulation (ML-KEM) keys, which cannot verify signatures.</summary>
    public bool IsKeyEncapsulation => MLKemAlgorithm is not null;

    /// <summary>An ML-KEM public-key instance for encapsulation. The caller disposes it.</summary>
    /// <exception cref="InvalidOperationException">The key is not an ML-KEM key.</exception>
    public MLKem CreateMLKem() =>
        IsKeyEncapsulation ? PqcMLKem.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo) : throw new InvalidOperationException($"{AlgorithmName} is not an ML-KEM key.");

    /// <summary>Verifies <paramref name="signature"/> over <paramref name="data"/>.</summary>
    /// <exception cref="NotSupportedException">The key's algorithm is not supported.</exception>
    public bool VerifyData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (SQISign is { } sqisign)
        {
            return sqisign.Verify(data, signature);
        }

        if (QRUOV is { } qruov)
        {
            return qruov.Verify(data, signature);
        }

        throw new NotSupportedException($"Signature verification with algorithm {AlgorithmName} is not supported.");
    }

    /// <summary>DER SubjectPublicKeyInfo.</summary>
    public byte[] ExportSubjectPublicKeyInfo() => subjectPublicKeyInfo.ToArray();

    /// <summary>PEM ("PUBLIC KEY") SubjectPublicKeyInfo.</summary>
    public string ExportSubjectPublicKeyInfoPem() => PemHelper.Write(PemHelper.PublicKeyLabel, subjectPublicKeyInfo);

    /// <summary>The key as a .NET <see cref="PublicKey"/>.</summary>
    public PublicKey ToPublicKey() => PublicKey.CreateFromSubjectPublicKeyInfo(subjectPublicKeyInfo, out _);

    /// <summary>
    /// RFC 7093 key identifier (method 2): the leftmost 160 bits of the SHA-384 hash of the subjectPublicKey value.
    /// </summary>
    public byte[] ComputeKeyIdentifier() => SHA384.HashData(keyValue).AsSpan(0, 20).ToArray();

    internal ReadOnlySpan<byte> SubjectPublicKeyInfoSpan => subjectPublicKeyInfo;

    public static PqcPublicKey FromSQISign(SQISignPublicKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        return new PqcPublicKey(spki, key.Oid, null, key.ExportRaw(), key, null);
    }

    public static PqcPublicKey FromQRUOV(QRUOVPublicKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        return new PqcPublicKey(spki, key.Oid, null, key.ExportRaw(), null, key);
    }

    public static implicit operator PqcPublicKey(SQISignPublicKey key) => FromSQISign(key);

    public static implicit operator PqcPublicKey(QRUOVPublicKey key) => FromQRUOV(key);

    /// <summary>Reads a DER SubjectPublicKeyInfo that must span all of <paramref name="source"/>.</summary>
    public static PqcPublicKey ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> source)
    {
        byte[] spki = source.ToArray();
        string oid;
        byte[]? parameters;
        byte[] key;
        try
        {
            var reader = new AsnReader(spki, AsnEncodingRules.DER);
            var sequence = reader.ReadSequence();
            reader.ThrowIfNotEmpty();
            var algorithm = sequence.ReadSequence();
            oid = algorithm.ReadObjectIdentifier();
            parameters = algorithm.HasData ? algorithm.ReadEncodedValue().ToArray() : null;
            algorithm.ThrowIfNotEmpty();
            key = sequence.ReadBitString(out int unused);
            sequence.ThrowIfNotEmpty();
            if (unused != 0 && PqcAlgorithms.IsSignatureAlgorithm(oid))
            {
                throw new CryptographicException($"Malformed {PqcAlgorithms.GetFriendlyName(oid)} public key.");
            }
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("Malformed SubjectPublicKeyInfo.", ex);
        }

        SQISignPublicKey? sqisign = null;
        QRUOVPublicKey? qruov = null;
        if (SQISignOids.TryGetLevel(oid, out _))
        {
            sqisign = SQISignPublicKey.ImportSubjectPublicKeyInfo(spki);
        }
        else if (QRUOVOids.TryGetLevel(oid, out _))
        {
            qruov = QRUOVPublicKey.ImportSubjectPublicKeyInfo(spki);
        }
        else if (PqcAlgorithms.TryGetMLKemAlgorithm(oid, out _))
        {
            // Validates the encoding (FIPS 203 encapsulation-key length and modulus check, parameters absent).
            using var _ = PqcMLKem.ImportSubjectPublicKeyInfo(spki);
        }

        return new PqcPublicKey(spki, oid, parameters, key, sqisign, qruov);
    }

    /// <summary>Reads the first "PUBLIC KEY" block in <paramref name="pem"/>.</summary>
    public static PqcPublicKey FromPem(string pem) =>
        ImportSubjectPublicKeyInfo(PemHelper.ReadFirst(pem, PemHelper.PublicKeyLabel).Data);

    public bool Equals(PqcPublicKey? other) =>
        other is not null && subjectPublicKeyInfo.AsSpan().SequenceEqual(other.subjectPublicKeyInfo);

    public override bool Equals(object? obj) => obj is PqcPublicKey other && Equals(other);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(subjectPublicKeyInfo);
        return hash.ToHashCode();
    }

    public override string ToString() => $"{AlgorithmName} public key";
}
