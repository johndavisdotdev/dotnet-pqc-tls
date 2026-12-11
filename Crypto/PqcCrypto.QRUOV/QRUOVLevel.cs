using System.Security.Cryptography;

namespace PqcCrypto.QRUOV;

/// <summary>NIST security category of a QR-UOV parameter set.</summary>
public enum QRUOVLevel
{
    /// <summary>NIST level I, parameter set 1q127L10 (q = 127, L = 10, v = 540, m = 60).</summary>
    Level_I = 1,

    /// <summary>NIST level III, parameter set 3q127L10 (q = 127, L = 10, v = 820, m = 90).</summary>
    Level_III = 3,

    /// <summary>NIST level V, parameter set 5q127L10 (q = 127, L = 10, v = 1040, m = 110).</summary>
    Level_V = 5,
}

/// <summary>
/// Object identifiers for QR-UOV (round 3, q = 127, L = 10, SHAKE public-seed expansion). Each OID identifies both
/// the public key algorithm (in SubjectPublicKeyInfo and PKCS#8) and the signature algorithm (in
/// AlgorithmIdentifier), with parameters absent, as for SQIsign, ML-DSA and EdDSA.
/// </summary>
/// <remarks>
/// QR-UOV has no standard OIDs; these are in the same private arc as <c>SQISignOids</c>. Signatures are "pure": the
/// message bytes are signed directly and hashed internally with SHAKE256.
/// </remarks>
public static class QRUOVOids
{
    public const string Level_I = "1.3.6.1.4.1.66221.21";
    public const string Level_III = "1.3.6.1.4.1.66221.22";
    public const string Level_V = "1.3.6.1.4.1.66221.23";

    /// <summary>Returns the OID string for <paramref name="level"/>.</summary>
    public static string GetOidValue(QRUOVLevel level) => level switch
    {
        QRUOVLevel.Level_I => Level_I,
        QRUOVLevel.Level_III => Level_III,
        QRUOVLevel.Level_V => Level_V,
        _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown QR-UOV level."),
    };

    /// <summary>Returns an <see cref="Oid"/> (with a friendly name) for <paramref name="level"/>.</summary>
    public static Oid GetOid(QRUOVLevel level) => new(GetOidValue(level), GetAlgorithmName(level));

    /// <summary>Maps an OID string back to a level, if it is a QR-UOV OID.</summary>
    public static bool TryGetLevel(string? oid, out QRUOVLevel level)
    {
        switch (oid)
        {
            case Level_I: level = QRUOVLevel.Level_I; return true;
            case Level_III: level = QRUOVLevel.Level_III; return true;
            case Level_V: level = QRUOVLevel.Level_V; return true;
            default: level = default; return false;
        }
    }

    /// <summary>Maps an OID string back to a level, or throws.</summary>
    public static QRUOVLevel GetLevel(string? oid) =>
        TryGetLevel(oid, out var level)
            ? level
            : throw new CryptographicException($"'{oid}' is not a QR-UOV algorithm identifier.");

    /// <summary>Human-readable algorithm name, e.g. "QR-UOV-V".</summary>
    public static string GetAlgorithmName(QRUOVLevel level) => level switch
    {
        QRUOVLevel.Level_I => "QR-UOV-I",
        QRUOVLevel.Level_III => "QR-UOV-III",
        QRUOVLevel.Level_V => "QR-UOV-V",
        _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown QR-UOV level."),
    };
}

/// <summary>Sizes and other fixed properties of a QR-UOV parameter set.</summary>
public static class QRUOVParameters
{
    /// <summary>Size in bytes of an encoded public key (seed_pk || P3).</summary>
    public static int PublicKeySize(QRUOVLevel level) => QRUOVNative.Get(level).PublicKeyBytes;

    /// <summary>Size in bytes of an encoded secret key: the 32-byte secret seed.</summary>
    public static int SecretKeySize(QRUOVLevel level) => QRUOVNative.Get(level).SecretKeyBytes;

    /// <summary>Size in bytes of a signature (salt || s).</summary>
    public static int SignatureSize(QRUOVLevel level) => QRUOVNative.Get(level).SignatureBytes;

    /// <summary>Name of the underlying parameter set, e.g. "1q127L10".</summary>
    public static string ParameterSetName(QRUOVLevel level) => level switch
    {
        QRUOVLevel.Level_I => "1q127L10",
        QRUOVLevel.Level_III => "3q127L10",
        QRUOVLevel.Level_V => "5q127L10",
        _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown QR-UOV level."),
    };
}
