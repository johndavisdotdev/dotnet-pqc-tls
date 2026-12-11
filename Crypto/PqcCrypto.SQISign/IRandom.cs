namespace PqcCrypto.SQISign;

/// <summary>
/// Source of randomness for SQIsign key generation and signing. The native library draws every random byte it uses
/// through this interface. Implementations must be cryptographically secure; a deterministic implementation is only
/// suitable for known-answer tests.
/// </summary>
public interface IRandom
{
    /// <summary>Fills <paramref name="bytes"/> with random data. Throw to abort the cryptographic operation.</summary>
    void GenerateRandomBytes(Span<byte> bytes);
}
