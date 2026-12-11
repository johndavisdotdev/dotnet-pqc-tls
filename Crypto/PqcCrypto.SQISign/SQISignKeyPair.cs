namespace PqcCrypto.SQISign;

/// <summary>A SQIsign key pair. Disposing it disposes (zeroes) the private key.</summary>
public sealed record SQISignKeyPair(SQISignPublicKey PublicKey, SQISignPrivateKey PrivateKey) : IDisposable
{
    public SQISignLevel Level => PublicKey.Level;

    public void Dispose() => PrivateKey.Dispose();
}
