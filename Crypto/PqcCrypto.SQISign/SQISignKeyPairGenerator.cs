using System.Security.Cryptography;

namespace PqcCrypto.SQISign;

/// <summary>Generates SQIsign key pairs at a fixed security level.</summary>
public sealed class SQISignKeyPairGenerator : IDisposable
{
    private readonly IRandom random;
    private readonly bool ownsRandom;

    /// <param name="level">Security level of the keys to generate.</param>
    /// <param name="random">Entropy source; defaults to the OS CSPRNG. Disposed with the generator if it is <see cref="IDisposable"/>.</param>
    public SQISignKeyPairGenerator(SQISignLevel level, IRandom? random = null)
    {
        if (!Enum.IsDefined(level))
        {
            throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown SQIsign level.");
        }

        Level = level;
        this.random = random ?? SecureRandomWrapper.Shared;
        ownsRandom = random is not null;
    }

    public SQISignLevel Level { get; }

    public SQISignKeyPair GenerateKeyPair()
    {
        var native = SQISignNative.Get(Level);
        byte[] publicKey = new byte[native.PublicKeyBytes];
        byte[] secretKey = GC.AllocateArray<byte>(native.SecretKeyBytes, pinned: true);
        try
        {
            native.GenerateKeyPair(publicKey, secretKey, random);
            var priv = new SQISignPrivateKey(secretKey, Level);
            var pub = new SQISignPublicKey(publicKey, Level);
            if (!pub.Equals(priv.PublicKey))
            {
                priv.Dispose();
                throw new CryptographicException("SQIsign key generation produced an inconsistent key pair.");
            }

            return new SQISignKeyPair(pub, priv);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretKey);
        }
    }

    public void Dispose()
    {
        if (ownsRandom && random is IDisposable disposable)
        {
            disposable.Dispose();
        }
    }
}
