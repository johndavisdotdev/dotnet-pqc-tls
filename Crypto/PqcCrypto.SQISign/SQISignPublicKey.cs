using System.Formats.Asn1;
using System.Security.Cryptography;

namespace PqcCrypto.SQISign;

/// <summary>
/// A SQIsign public key. Encoded in X.509 as
/// <c>SubjectPublicKeyInfo { algorithm { SQIsign OID (no parameters) }, subjectPublicKey BIT STRING (raw key) }</c>.
/// </summary>
public sealed class SQISignPublicKey : IEquatable<SQISignPublicKey>
{
    private readonly byte[] keyMaterial;

    /// <summary>Wraps a raw encoded SQIsign public key.</summary>
    public SQISignPublicKey(ReadOnlySpan<byte> keyMaterial, SQISignLevel level)
    {
        int expected = SQISignParameters.PublicKeySize(level);
        if (keyMaterial.Length != expected)
        {
            throw new CryptographicException($"A {SQISignOids.GetAlgorithmName(level)} public key is {expected} bytes, not {keyMaterial.Length}.");
        }

        this.keyMaterial = keyMaterial.ToArray();
        Level = level;
    }

    public SQISignLevel Level { get; }

    /// <summary>The algorithm OID for this key's level.</summary>
    public string Oid => SQISignOids.GetOidValue(Level);

    public string AlgorithmName => SQISignOids.GetAlgorithmName(Level);

    /// <summary>Size of the raw key in bytes.</summary>
    public int KeySize => keyMaterial.Length;

    /// <summary>Raw key bytes (a copy).</summary>
    public byte[] ExportRaw() => (byte[])keyMaterial.Clone();

    internal ReadOnlySpan<byte> RawSpan => keyMaterial;

    /// <summary>Verifies a signature over <paramref name="data"/>.</summary>
    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature) =>
        SQISignNative.Get(Level).Verify(data, signature, keyMaterial);

    /// <summary>DER SubjectPublicKeyInfo.</summary>
    public byte[] ExportSubjectPublicKeyInfo()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(Oid);
            }

            writer.WriteBitString(keyMaterial);
        }

        return writer.Encode();
    }

    /// <summary>PEM ("PUBLIC KEY") SubjectPublicKeyInfo.</summary>
    public string WriteToPem() => PemHelper.Write(PemHelper.PublicKeyLabel, ExportSubjectPublicKeyInfo());

    /// <inheritdoc cref="WriteToPem"/>
    public string ExportSubjectPublicKeyInfoPem() => WriteToPem();

    /// <summary>Reads a DER SubjectPublicKeyInfo.</summary>
    public static SQISignPublicKey ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> source, out int bytesRead)
    {
        try
        {
            AsnDecoder.ReadEncodedValue(source, AsnEncodingRules.DER, out _, out _, out bytesRead);
            var reader = new AsnReader(source[..bytesRead].ToArray(), AsnEncodingRules.DER);
            var spki = reader.ReadSequence();
            var algorithm = spki.ReadSequence();
            string oid = algorithm.ReadObjectIdentifier();
            if (algorithm.HasData)
            {
                // Parameters must be absent for SQIsign.
                throw new CryptographicException("SQIsign AlgorithmIdentifier parameters must be absent.");
            }

            var level = SQISignOids.GetLevel(oid);
            byte[] key = spki.ReadBitString(out int unusedBits);
            if (unusedBits != 0 || spki.HasData)
            {
                throw new CryptographicException("Malformed SQIsign SubjectPublicKeyInfo.");
            }

            return new SQISignPublicKey(key, level);
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("Malformed SubjectPublicKeyInfo.", ex);
        }
    }

    /// <summary>Reads a DER SubjectPublicKeyInfo that must span all of <paramref name="source"/>.</summary>
    public static SQISignPublicKey ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> source)
    {
        var key = ImportSubjectPublicKeyInfo(source, out int read);
        if (read != source.Length)
        {
            throw new CryptographicException("Trailing data after SubjectPublicKeyInfo.");
        }

        return key;
    }

    /// <summary>Reads the first "PUBLIC KEY" block from PEM text.</summary>
    public static SQISignPublicKey FromPem(string pem) =>
        ImportSubjectPublicKeyInfo(PemHelper.ReadFirst(pem, PemHelper.PublicKeyLabel).Data);

    public bool Equals(SQISignPublicKey? other) =>
        other is not null && other.Level == Level && keyMaterial.AsSpan().SequenceEqual(other.keyMaterial);

    public override bool Equals(object? obj) => obj is SQISignPublicKey other && Equals(other);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Level);
        hash.AddBytes(keyMaterial);
        return hash.ToHashCode();
    }

    public override string ToString() => $"{AlgorithmName} public key ({KeySize} bytes)";
}
