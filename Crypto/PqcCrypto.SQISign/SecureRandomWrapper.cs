using System.Security.Cryptography;

namespace PqcCrypto.SQISign;

/// <summary><see cref="IRandom"/> backed by the operating system CSPRNG (<see cref="RandomNumberGenerator"/>).</summary>
public sealed class SecureRandomWrapper : IRandom
{
    /// <summary>A shared instance; it is stateless and thread-safe.</summary>
    public static SecureRandomWrapper Shared { get; } = new();

    public void GenerateRandomBytes(Span<byte> bytes)
    {
        RandomNumberGenerator.Fill(bytes);
    }
}
