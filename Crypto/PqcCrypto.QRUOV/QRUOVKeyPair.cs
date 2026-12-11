namespace PqcCrypto.QRUOV;

/// <summary>A QR-UOV key pair. Disposing it disposes (zeroes) the private key.</summary>
public sealed record QRUOVKeyPair(QRUOVPublicKey PublicKey, QRUOVPrivateKey PrivateKey) : IDisposable
{
    public QRUOVLevel Level => PublicKey.Level;

    public void Dispose() => PrivateKey.Dispose();
}
