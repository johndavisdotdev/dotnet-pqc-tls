using System.Security.Cryptography;
using System.Text;

namespace Escher.Net;

internal static class EscherCrypto
{
    public static string Name(EscherHashAlgorithm algorithm) => algorithm switch
    {
        EscherHashAlgorithm.Sha256 => "SHA256",
        EscherHashAlgorithm.Sha512 => "SHA512",
        _ => throw new EscherException("Only SHA256 and SHA512 hash algorithms are allowed"),
    };

    public static bool TryParseName(string name, out EscherHashAlgorithm algorithm)
    {
        // Exact, upper-case match only: the algorithm name is part of the signed string.
        switch (name)
        {
            case "SHA256": algorithm = EscherHashAlgorithm.Sha256; return true;
            case "SHA512": algorithm = EscherHashAlgorithm.Sha512; return true;
            default: algorithm = default; return false;
        }
    }

    /// <summary>Lower-case hex digest (spec §2.1.6 / §2.2.4).</summary>
    public static string HexHash(EscherHashAlgorithm algorithm, ReadOnlySpan<byte> data) => algorithm switch
    {
        EscherHashAlgorithm.Sha256 => Convert.ToHexStringLower(SHA256.HashData(data)),
        EscherHashAlgorithm.Sha512 => Convert.ToHexStringLower(SHA512.HashData(data)),
        _ => throw new EscherException("Only SHA256 and SHA512 hash algorithms are allowed"),
    };

    public static string HexHash(EscherHashAlgorithm algorithm, string data) => HexHash(algorithm, Encoding.UTF8.GetBytes(data));

    public static byte[] Hmac(EscherHashAlgorithm algorithm, ReadOnlySpan<byte> key, string data)
    {
        var bytes = Encoding.UTF8.GetBytes(data);
        return algorithm switch
        {
            EscherHashAlgorithm.Sha256 => HMACSHA256.HashData(key, bytes),
            EscherHashAlgorithm.Sha512 => HMACSHA512.HashData(key, bytes),
            _ => throw new EscherException("Only SHA256 and SHA512 hash algorithms are allowed"),
        };
    }

    /// <summary>
    /// Spec §2.2.6: key = algoPrefix + secret, HMAC the short date, then each credential scope part in turn.
    /// Every intermediate value is the binary digest, never a hex digest (audit checklist).
    /// </summary>
    public static byte[] SigningKey(EscherHashAlgorithm algorithm, string algoPrefix, string secret, string shortDate, string credentialScope)
    {
        byte[] key = Encoding.UTF8.GetBytes(algoPrefix + secret);
        key = Hmac(algorithm, key, shortDate);
        foreach (var part in credentialScope.Split('/'))
            key = Hmac(algorithm, key, part);
        return key;
    }

    /// <summary>Spec §2.2.7: lower-case hex HMAC of the string to sign.</summary>
    public static string Signature(EscherHashAlgorithm algorithm, byte[] signingKey, string stringToSign) =>
        Convert.ToHexStringLower(Hmac(algorithm, signingKey, stringToSign));

    /// <summary>Constant-time string comparison, used for signatures and credential scopes.</summary>
    public static bool FixedTimeEquals(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));
}
