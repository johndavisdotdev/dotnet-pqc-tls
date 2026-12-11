using System.Security.Cryptography;

namespace PqcCrypto.SQISign;

/// <summary>NIST security category of a SQIsign parameter set.</summary>
public enum SQISignLevel
{
    /// <summary>NIST level I, parameter set p324_3.</summary>
    Level_I = 1,

    /// <summary>NIST level III, parameter set p500_27.</summary>
    Level_III = 3,

    /// <summary>NIST level V, parameter set p664_17.</summary>
    Level_V = 5,
}

/// <summary>
/// Object identifiers for SQIsign. Each OID identifies both the public key algorithm (in SubjectPublicKeyInfo and
/// PKCS#8) and the signature algorithm (in AlgorithmIdentifier), with parameters absent, as with ML-DSA and EdDSA.
/// </summary>
/// <remarks>
/// Signatures are "pure": SQIsign signs the message bytes directly and hashes them internally with SHAKE256
/// (SHA-3), so there is no separate pre-hash or hash algorithm parameter.
/// </remarks>
public static class SQISignOids
{
    public const string Level_I = "1.3.6.1.4.1.66221.11";
    public const string Level_III = "1.3.6.1.4.1.66221.12";
    public const string Level_V = "1.3.6.1.4.1.66221.13";

    /// <summary>Returns the OID string for <paramref name="level"/>.</summary>
    public static string GetOidValue(SQISignLevel level) => level switch
    {
        SQISignLevel.Level_I => Level_I,
        SQISignLevel.Level_III => Level_III,
        SQISignLevel.Level_V => Level_V,
        _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown SQIsign level."),
    };

    /// <summary>Returns an <see cref="Oid"/> (with a friendly name) for <paramref name="level"/>.</summary>
    public static Oid GetOid(SQISignLevel level) => new(GetOidValue(level), GetAlgorithmName(level));

    /// <summary>Maps an OID string back to a level, if it is a SQIsign OID.</summary>
    public static bool TryGetLevel(string? oid, out SQISignLevel level)
    {
        switch (oid)
        {
            case Level_I: level = SQISignLevel.Level_I; return true;
            case Level_III: level = SQISignLevel.Level_III; return true;
            case Level_V: level = SQISignLevel.Level_V; return true;
            default: level = default; return false;
        }
    }

    /// <summary>Maps an OID string back to a level, or throws.</summary>
    public static SQISignLevel GetLevel(string? oid) =>
        TryGetLevel(oid, out var level)
            ? level
            : throw new CryptographicException($"'{oid}' is not a SQIsign algorithm identifier.");

    /// <summary>Human-readable algorithm name, e.g. "SQIsign-V".</summary>
    public static string GetAlgorithmName(SQISignLevel level) => level switch
    {
        SQISignLevel.Level_I => "SQIsign-I",
        SQISignLevel.Level_III => "SQIsign-III",
        SQISignLevel.Level_V => "SQIsign-V",
        _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown SQIsign level."),
    };
}

/// <summary>Sizes and other fixed properties of a SQIsign parameter set.</summary>
public static class SQISignParameters
{
    /// <summary>Size in bytes of an encoded public key.</summary>
    public static int PublicKeySize(SQISignLevel level) => SQISignNative.Get(level).PublicKeyBytes;

    /// <summary>Size in bytes of an encoded secret key (which begins with the encoded public key).</summary>
    public static int SecretKeySize(SQISignLevel level) => SQISignNative.Get(level).SecretKeyBytes;

    /// <summary>Size in bytes of a signature.</summary>
    public static int SignatureSize(SQISignLevel level) => SQISignNative.Get(level).SignatureBytes;

    /// <summary>Name of the underlying parameter set, e.g. "p324_3".</summary>
    public static string ParameterSetName(SQISignLevel level) => level switch
    {
        SQISignLevel.Level_I => "p324_3",
        SQISignLevel.Level_III => "p500_27",
        SQISignLevel.Level_V => "p664_17",
        _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown SQIsign level."),
    };
}
