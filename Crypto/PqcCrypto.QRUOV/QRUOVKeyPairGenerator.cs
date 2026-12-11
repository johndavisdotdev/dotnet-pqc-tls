using System.Security.Cryptography;
using PqcCrypto.SQISign;

namespace PqcCrypto.QRUOV;

/// <summary>Generates QR-UOV key pairs at a fixed security level.</summary>
public sealed class QRUOVKeyPairGenerator : IDisposable
{
    private readonly IRandom random;
    private readonly bool ownsRandom;

    /// <param name="level">Security level of the keys to generate.</param>
    /// <param name="random">Entropy source; defaults to the OS CSPRNG. Disposed with the generator if it is <see cref="IDisposable"/>.</param>
    public QRUOVKeyPairGenerator(QRUOVLevel level, IRandom? random = null)
    {
        if (!Enum.IsDefined(level))
        {
            throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown QR-UOV level.");
        }

        Level = level;
        this.random = random ?? SecureRandomWrapper.Shared;
        ownsRandom = random is not null;
    }

    public QRUOVLevel Level { get; }

    public QRUOVKeyPair GenerateKeyPair()
    {
        var native = QRUOVNative.Get(Level);
        byte[] publicKey = new byte[native.PublicKeyBytes];
        byte[] secretKey = GC.AllocateArray<byte>(native.SecretKeyBytes, pinned: true);
        try
        {
            native.GenerateKeyPair(publicKey, secretKey, random);
            // The native key generation derived the public key from the seed; do not derive it a second time.
            var pub = new QRUOVPublicKey(publicKey, Level);
            return new QRUOVKeyPair(pub, new QRUOVPrivateKey(secretKey, Level, pub));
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
