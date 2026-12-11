using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using PqcCrypto.QRUOV;
using PqcCrypto.SQISign;

namespace PqcCrypto;

/// <summary>Well-known OIDs used by this library.</summary>
public static class PqcAlgorithms
{
    /// <inheritdoc cref="SQISignOids.Level_I"/>
    public const string SQISignLevelI = SQISignOids.Level_I;
    public const string SQISignLevelIII = SQISignOids.Level_III;
    public const string SQISignLevelV = SQISignOids.Level_V;

    /// <inheritdoc cref="QRUOVOids.Level_I"/>
    public const string QRUOVLevelI = QRUOVOids.Level_I;
    public const string QRUOVLevelIII = QRUOVOids.Level_III;
    public const string QRUOVLevelV = QRUOVOids.Level_V;

    /// <summary>True for the OID of a signature algorithm this library implements (SQIsign or QR-UOV).</summary>
    public static bool IsSignatureAlgorithm(string? oid) => SQISignOids.TryGetLevel(oid, out _) || QRUOVOids.TryGetLevel(oid, out _);

    /// <summary>ML-KEM-512 (FIPS 203), id-alg-ml-kem-512.</summary>
    public const string MLKem512 = "2.16.840.1.101.3.4.4.1";
    public const string MLKem768 = "2.16.840.1.101.3.4.4.2";
    public const string MLKem1024 = "2.16.840.1.101.3.4.4.3";

    /// <summary>Maps an OID to its ML-KEM parameter set, if it is one.</summary>
    public static bool TryGetMLKemAlgorithm(string? oid, [NotNullWhen(true)] out MLKemAlgorithm? algorithm)
    {
        algorithm = oid switch
        {
            MLKem512 => MLKemAlgorithm.MLKem512,
            MLKem768 => MLKemAlgorithm.MLKem768,
            MLKem1024 => MLKemAlgorithm.MLKem1024,
            _ => null,
        };
        return algorithm is not null;
    }

    /// <summary>The OID of an ML-KEM parameter set.</summary>
    public static string GetOid(MLKemAlgorithm algorithm) =>
        algorithm == MLKemAlgorithm.MLKem512 ? MLKem512
        : algorithm == MLKemAlgorithm.MLKem768 ? MLKem768
        : algorithm == MLKemAlgorithm.MLKem1024 ? MLKem1024
        : throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm.Name, "Unknown ML-KEM parameter set.");

    internal const string BasicConstraints = "2.5.29.19";
    internal const string KeyUsage = "2.5.29.15";
    internal const string ExtendedKeyUsage = "2.5.29.37";
    internal const string SubjectAltName = "2.5.29.17";
    internal const string SubjectKeyIdentifier = "2.5.29.14";
    internal const string AuthorityKeyIdentifier = "2.5.29.35";
    internal const string Pkcs9ExtensionRequest = "1.2.840.113549.1.9.14";
    internal const string Pkcs12X509CertType = "1.2.840.113549.1.9.22.1";

    internal static string? GetFriendlyName(string oid) =>
        SQISignOids.TryGetLevel(oid, out var level) ? SQISignOids.GetAlgorithmName(level)
        : QRUOVOids.TryGetLevel(oid, out var qruov) ? QRUOVOids.GetAlgorithmName(qruov)
        : TryGetMLKemAlgorithm(oid, out var kem) ? kem.Name
        : new Oid(oid).FriendlyName;
}
