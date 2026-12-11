using System.Security.Cryptography;
using PqcCrypto.QRUOV;
using PqcCrypto.SQISign;

namespace PqcCrypto;

/// <summary>A public/private key pair (SQIsign, QR-UOV or ML-KEM). Disposing it disposes (zeroes) the private key.</summary>
public sealed record PqcKeyPair(PqcPublicKey PublicKey, PqcPrivateKey PrivateKey) : IDisposable
{
    /// <summary>Wraps an existing private key; the public key is derived from it.</summary>
    public PqcKeyPair(PqcPrivateKey privateKey) : this(privateKey.PublicKey, privateKey)
    {
    }

    /// <summary>Generates a new SQIsign key pair.</summary>
    public static PqcKeyPair GenerateSQISign(SQISignLevel level, IRandom? random = null)
    {
        using var generator = new SQISignKeyPairGenerator(level, random);
        var pair = generator.GenerateKeyPair();
        return new PqcKeyPair(PqcPrivateKey.FromSQISign(pair.PrivateKey));
    }

    /// <summary>Generates a new QR-UOV key pair.</summary>
    public static PqcKeyPair GenerateQRUOV(QRUOVLevel level, IRandom? random = null)
    {
        using var generator = new QRUOVKeyPairGenerator(level, random);
        var pair = generator.GenerateKeyPair();
        return new PqcKeyPair(PqcPrivateKey.FromQRUOV(pair.PrivateKey));
    }

    /// <summary>Generates a new ML-KEM (FIPS 203) key pair. Such keys can be certified but cannot sign.</summary>
    public static PqcKeyPair GenerateMLKem(MLKemAlgorithm algorithm) => new(PqcPrivateKey.FromMLKem(PqcMLKem.GenerateKey(algorithm)));

    public static implicit operator PqcKeyPair(SQISignKeyPair pair) => new(PqcPrivateKey.FromSQISign(pair.PrivateKey));

    public static implicit operator PqcKeyPair(QRUOVKeyPair pair) => new(PqcPrivateKey.FromQRUOV(pair.PrivateKey));

    public void Dispose() => PrivateKey.Dispose();
}
