using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;

namespace PqcCrypto;

/// <summary>
/// An ML-KEM (FIPS 203) key backed by the native libpqcmlkem library (Rust), on every platform. The platform's own
/// <see cref="MLKem"/> is not available on Apple platforms and needs OpenSSL 3.5 on Linux; this one needs neither, and
/// otherwise behaves like it: it is an <see cref="MLKem"/>, and imports and exports the same encodings (seed, expanded
/// decapsulation key, encapsulation key, SubjectPublicKeyInfo and PKCS#8 per RFC 9935).
/// </summary>
/// <remarks>
/// A key created from a seed keeps the seed and exports it in PKCS#8; one imported from an expanded decapsulation key
/// has no seed (<see cref="MLKem.ExportPrivateSeed()"/> throws) and exports the expanded key. An encapsulation-key-only
/// instance can encapsulate but not decapsulate or export a private key.
/// </remarks>
public sealed unsafe class PqcMLKem : MLKem
{
    private const int SeedBytes = 64;
    private const int MessageBytes = 32;
    private static readonly Asn1Tag SeedTag = new(TagClass.ContextSpecific, 0);

    private readonly uint parameterSet;
    private readonly byte[] encapsulationKey;
    // Pinned so the GC never leaves copies behind; zeroed on dispose.
    private readonly byte[]? decapsulationKey;
    private readonly byte[]? seed;

    private PqcMLKem(MLKemAlgorithm algorithm, byte[] encapsulationKey, byte[]? decapsulationKey, byte[]? seed)
        : base(algorithm)
    {
        parameterSet = ParameterSet(algorithm);
        this.encapsulationKey = encapsulationKey;
        this.decapsulationKey = decapsulationKey;
        this.seed = seed;
    }

    /// <summary>True when this instance holds the decapsulation (private) key, not only the encapsulation key.</summary>
    public bool HasDecapsulationKey => decapsulationKey is not null;

    /// <summary>True when this instance holds the 64-byte private seed it was generated from.</summary>
    public bool HasPrivateSeed => seed is not null;

    /// <summary>Generates a new key pair from a fresh random seed.</summary>
    public static new PqcMLKem GenerateKey(MLKemAlgorithm algorithm)
    {
        Span<byte> fresh = stackalloc byte[SeedBytes];
        try
        {
            RandomNumberGenerator.Fill(fresh);
            return ImportPrivateSeed(algorithm, fresh);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fresh);
        }
    }

    /// <summary>Derives the key pair from its 64-byte private seed <c>d || z</c> (FIPS 203 ML-KEM.KeyGen_internal).</summary>
    public static new PqcMLKem ImportPrivateSeed(MLKemAlgorithm algorithm, ReadOnlySpan<byte> source)
    {
        uint ps = ParameterSet(algorithm);
        if (source.Length != SeedBytes)
        {
            throw new CryptographicException($"An ML-KEM private seed is {SeedBytes} bytes, not {source.Length}.");
        }

        byte[] seed = GC.AllocateArray<byte>(SeedBytes, pinned: true);
        byte[] dk = GC.AllocateArray<byte>(algorithm.DecapsulationKeySizeInBytes, pinned: true);
        byte[] ek = new byte[algorithm.EncapsulationKeySizeInBytes];
        source.CopyTo(seed);
        fixed (byte* s = seed, e = ek, d = dk)
        {
            Check(MLKemInterop.KeyPairFromSeed(ps, s, e, d));
        }

        return new PqcMLKem(algorithm, ek, dk, seed);
    }

    /// <summary>Imports an expanded decapsulation key, after the FIPS 203 §7.3 input check.</summary>
    public static new PqcMLKem ImportDecapsulationKey(MLKemAlgorithm algorithm, ReadOnlySpan<byte> source)
    {
        uint ps = ParameterSet(algorithm);
        if (source.Length != algorithm.DecapsulationKeySizeInBytes)
        {
            throw new CryptographicException(
                $"An {algorithm.Name} decapsulation key is {algorithm.DecapsulationKeySizeInBytes} bytes, not {source.Length}.");
        }

        byte[] dk = GC.AllocateArray<byte>(source.Length, pinned: true);
        byte[] ek = new byte[algorithm.EncapsulationKeySizeInBytes];
        source.CopyTo(dk);
        fixed (byte* d = dk, e = ek)
        {
            int status = MLKemInterop.CheckDecapsulationKey(ps, d, e);
            if (status != MLKemInterop.Ok)
            {
                CryptographicOperations.ZeroMemory(dk);
                Check(status);
            }
        }

        return new PqcMLKem(algorithm, ek, dk, seed: null);
    }

    /// <summary>Imports an encapsulation (public) key, after the FIPS 203 §7.2 input check.</summary>
    public static new PqcMLKem ImportEncapsulationKey(MLKemAlgorithm algorithm, ReadOnlySpan<byte> source)
    {
        uint ps = ParameterSet(algorithm);
        if (source.Length != algorithm.EncapsulationKeySizeInBytes)
        {
            throw new CryptographicException(
                $"An {algorithm.Name} encapsulation key is {algorithm.EncapsulationKeySizeInBytes} bytes, not {source.Length}.");
        }

        byte[] ek = source.ToArray();
        fixed (byte* e = ek)
        {
            Check(MLKemInterop.CheckEncapsulationKey(ps, e));
        }

        return new PqcMLKem(algorithm, ek, decapsulationKey: null, seed: null);
    }

    /// <summary>Imports an ML-KEM SubjectPublicKeyInfo (RFC 9935: id-alg-ml-kem-*, absent parameters).</summary>
    public static new PqcMLKem ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> source)
    {
        try
        {
            var reader = new AsnReader(source.ToArray(), AsnEncodingRules.DER);
            var spki = reader.ReadSequence();
            reader.ThrowIfNotEmpty();
            var algorithm = ReadAlgorithmIdentifier(spki);
            byte[] key = spki.ReadBitString(out int unusedBits);
            spki.ThrowIfNotEmpty();
            if (unusedBits != 0)
            {
                throw new CryptographicException("The ML-KEM public key BIT STRING has unused bits.");
            }

            return ImportEncapsulationKey(algorithm, key);
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("The ML-KEM SubjectPublicKeyInfo is malformed.", ex);
        }
    }

    /// <summary>
    /// Imports an ML-KEM PKCS#8 PrivateKeyInfo (RFC 9935). The private key may be the seed, the expanded key, or both,
    /// in which case the expanded key must be the one the seed derives.
    /// </summary>
    public static new PqcMLKem ImportPkcs8PrivateKey(ReadOnlySpan<byte> source)
    {
        Pkcs8PrivateKeyInfo info;
        try
        {
            info = Pkcs8PrivateKeyInfo.Decode(source.ToArray(), out int read, skipCopy: true);
            if (read != source.Length)
            {
                throw new CryptographicException("The ML-KEM PKCS#8 private key has trailing data.");
            }
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("The ML-KEM PKCS#8 private key is malformed.", ex);
        }

        if (!PqcAlgorithms.TryGetMLKemAlgorithm(info.AlgorithmId.Value, out var algorithm))
        {
            throw new CryptographicException($"{info.AlgorithmId.Value} is not an ML-KEM algorithm.");
        }

        if (info.AlgorithmParameters is { } parameters && !parameters.IsEmpty)
        {
            throw new CryptographicException("ML-KEM algorithm identifiers must not have parameters.");
        }

        try
        {
            var reader = new AsnReader(info.PrivateKeyBytes, AsnEncodingRules.DER);
            var tag = reader.PeekTag();
            PqcMLKem key;
            if (tag.HasSameClassAndValue(SeedTag))
            {
                key = ImportSeedOctets(algorithm, reader, SeedTag);
            }
            else if (tag.HasSameClassAndValue(Asn1Tag.PrimitiveOctetString))
            {
                key = ImportExpandedOctets(algorithm, reader);
            }
            else
            {
                // both SEQUENCE { seed OCTET STRING (SIZE (64)), expandedKey OCTET STRING }
                var both = reader.ReadSequence();
                key = ImportSeedOctets(algorithm, both, Asn1Tag.PrimitiveOctetString);
                using (var expanded = ImportExpandedOctets(algorithm, both))
                {
                    both.ThrowIfNotEmpty();
                    if (!CryptographicOperations.FixedTimeEquals(key.decapsulationKey, expanded.decapsulationKey))
                    {
                        key.Dispose();
                        throw new CryptographicException("The ML-KEM private key's seed and expanded key do not match.");
                    }
                }
            }

            reader.ThrowIfNotEmpty();
            return key;
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("The ML-KEM private key is malformed.", ex);
        }
    }

    protected override void EncapsulateCore(Span<byte> ciphertext, Span<byte> sharedSecret)
    {
        Span<byte> message = stackalloc byte[MessageBytes];
        try
        {
            RandomNumberGenerator.Fill(message);
            fixed (byte* e = encapsulationKey, m = message, c = ciphertext, s = sharedSecret)
            {
                Check(MLKemInterop.Encapsulate(parameterSet, e, m, c, s));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(message);
        }
    }

    protected override void DecapsulateCore(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
    {
        byte[] dk = decapsulationKey ?? throw NoPrivateKey();
        fixed (byte* d = dk, c = ciphertext, s = sharedSecret)
        {
            Check(MLKemInterop.Decapsulate(parameterSet, d, c, s));
        }
    }

    protected override void ExportEncapsulationKeyCore(Span<byte> destination) => encapsulationKey.CopyTo(destination);

    protected override void ExportDecapsulationKeyCore(Span<byte> destination) =>
        (decapsulationKey ?? throw NoPrivateKey()).CopyTo(destination);

    protected override void ExportPrivateSeedCore(Span<byte> destination) =>
        (seed ?? throw new CryptographicException("This ML-KEM key was imported without its private seed.")).CopyTo(destination);

    /// <summary>PKCS#8 with the seed when there is one (RFC 9935's recommended form), otherwise the expanded key.</summary>
    protected override bool TryExportPkcs8PrivateKeyCore(Span<byte> destination, out int bytesWritten)
    {
        byte[] dk = decapsulationKey ?? throw NoPrivateKey();
        var inner = new AsnWriter(AsnEncodingRules.DER);
        var outer = new AsnWriter(AsnEncodingRules.DER);
        try
        {
            if (seed is not null)
            {
                inner.WriteOctetString(seed, SeedTag);
            }
            else
            {
                inner.WriteOctetString(dk);
            }

            using (outer.PushSequence())
            {
                outer.WriteInteger(0);
                using (outer.PushSequence())
                {
                    outer.WriteObjectIdentifier(PqcAlgorithms.GetOid(Algorithm));
                }

                byte[] privateKey = inner.Encode();
                try
                {
                    outer.WriteOctetString(privateKey);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(privateKey);
                }
            }

            return outer.TryEncode(destination, out bytesWritten);
        }
        finally
        {
            // AsnWriter keeps its buffer until Reset, which clears it.
            inner.Reset();
            outer.Reset();
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            CryptographicOperations.ZeroMemory(decapsulationKey);
            CryptographicOperations.ZeroMemory(seed);
        }

        base.Dispose(disposing);
    }

    private static PqcMLKem ImportSeedOctets(MLKemAlgorithm algorithm, AsnReader reader, Asn1Tag tag)
    {
        byte[] octets = reader.ReadOctetString(tag);
        try
        {
            return ImportPrivateSeed(algorithm, octets);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(octets);
        }
    }

    private static PqcMLKem ImportExpandedOctets(MLKemAlgorithm algorithm, AsnReader reader)
    {
        byte[] octets = reader.ReadOctetString();
        try
        {
            return ImportDecapsulationKey(algorithm, octets);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(octets);
        }
    }

    private static MLKemAlgorithm ReadAlgorithmIdentifier(AsnReader reader)
    {
        var identifier = reader.ReadSequence();
        string oid = identifier.ReadObjectIdentifier();
        if (identifier.HasData)
        {
            throw new CryptographicException("ML-KEM algorithm identifiers must not have parameters.");
        }

        return PqcAlgorithms.TryGetMLKemAlgorithm(oid, out var algorithm)
            ? algorithm
            : throw new CryptographicException($"{oid} is not an ML-KEM algorithm.");
    }

    private static uint ParameterSet(MLKemAlgorithm algorithm)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        return algorithm == MLKemAlgorithm.MLKem512 ? 512u
            : algorithm == MLKemAlgorithm.MLKem768 ? 768u
            : algorithm == MLKemAlgorithm.MLKem1024 ? 1024u
            : throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm.Name, "Unknown ML-KEM parameter set.");
    }

    private static void Check(int status)
    {
        switch (status)
        {
            case MLKemInterop.Ok:
                return;
            case MLKemInterop.InvalidKey:
                throw new CryptographicException("The ML-KEM key failed the FIPS 203 input checks.");
            default:
                throw new CryptographicException($"The ML-KEM native library failed (status {status}).");
        }
    }

    private static CryptographicException NoPrivateKey() => new("This ML-KEM key has no decapsulation (private) key.");
}
