using System.Diagnostics;
using System.Security.Cryptography;
using PqcCrypto.SQISign;

namespace PqcCrypto.Tests;

public class SQISignTests(ITestOutputHelper output)
{
    public static TheoryData<SQISignLevel> Levels => [SQISignLevel.Level_I, SQISignLevel.Level_III, SQISignLevel.Level_V];

    [Theory]
    [MemberData(nameof(Levels))]
    public void KeyGen_Sign_Verify_RoundTrips(SQISignLevel level)
    {
        using var generator = new SQISignKeyPairGenerator(level);
        var sw = Stopwatch.StartNew();
        using var pair = generator.GenerateKeyPair();
        var keygen = sw.Elapsed;

        byte[] message = "hello, isogenies"u8.ToArray();
        sw.Restart();
        byte[] signature = pair.PrivateKey.Sign(message);
        var sign = sw.Elapsed;
        sw.Restart();
        bool ok = pair.PublicKey.Verify(message, signature);
        var verify = sw.Elapsed;
        output.WriteLine($"{level}: pk={pair.PublicKey.KeySize}B sk={pair.PrivateKey.KeySize}B sig={signature.Length}B keygen={keygen.TotalMilliseconds:F1}ms sign={sign.TotalMilliseconds:F1}ms verify={verify.TotalMilliseconds:F1}ms");

        Assert.True(ok);
        Assert.Equal(SQISignParameters.SignatureSize(level), signature.Length);

        message[0] ^= 1;
        Assert.False(pair.PublicKey.Verify(message, signature));
        message[0] ^= 1;
        signature[^1] ^= 0x40;
        Assert.False(pair.PublicKey.Verify(message, signature));
        Assert.False(pair.PublicKey.Verify(message, signature.AsSpan(1)));
    }

    [Fact]
    public void Signature_From_Other_Key_Does_Not_Verify()
    {
        using var generator = new SQISignKeyPairGenerator(SQISignLevel.Level_I);
        using var a = generator.GenerateKeyPair();
        using var b = generator.GenerateKeyPair();
        Assert.False(a.PublicKey.Equals(b.PublicKey));
        var sig = a.PrivateKey.Sign("m"u8);
        Assert.False(b.PublicKey.Verify("m"u8, sig));
    }

    [Fact]
    public void Empty_Message_Can_Be_Signed()
    {
        using var pair = new SQISignKeyPairGenerator(SQISignLevel.Level_I).GenerateKeyPair();
        var sig = pair.PrivateKey.Sign(ReadOnlySpan<byte>.Empty);
        Assert.True(pair.PublicKey.Verify(ReadOnlySpan<byte>.Empty, sig));
    }

    [Theory]
    [MemberData(nameof(Levels))]
    public void Pem_RoundTrips(SQISignLevel level)
    {
        using var pair = new SQISignKeyPairGenerator(level).GenerateKeyPair();

        string pubPem = pair.PublicKey.WriteToPem();
        Assert.StartsWith("-----BEGIN PUBLIC KEY-----", pubPem);
        var pub = SQISignPublicKey.FromPem(pubPem);
        Assert.Equal(pair.PublicKey, pub);
        Assert.Equal(SQISignOids.GetOidValue(level), pub.Oid);

        string privPem = pair.PrivateKey.ToPKCS8();
        Assert.StartsWith("-----BEGIN PRIVATE KEY-----", privPem);
        using var priv = SQISignPrivateKey.FromPem(privPem);
        Assert.Equal(pair.PrivateKey.ExportRaw(), priv.ExportRaw());
        Assert.Equal(pair.PublicKey, priv.PublicKey);

        string encPem = pair.PrivateKey.ToEncryptedPKCS8("correct horse");
        Assert.StartsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----", encPem);
        using var dec = SQISignPrivateKey.FromPem(encPem, "correct horse");
        Assert.Equal(pair.PrivateKey.ExportRaw(), dec.ExportRaw());
        Assert.ThrowsAny<CryptographicException>(() => SQISignPrivateKey.FromPem(encPem, "wrong"));
        Assert.ThrowsAny<CryptographicException>(() => SQISignPrivateKey.FromPem(encPem));

        // A key decoded from PEM still signs correctly.
        Assert.True(pub.Verify("x"u8, dec.Sign("x"u8)));
    }

    [Fact]
    public void Spki_Uses_Expected_Oid_Without_Parameters()
    {
        using var pair = new SQISignKeyPairGenerator(SQISignLevel.Level_V).GenerateKeyPair();
        var spki = pair.PublicKey.ExportSubjectPublicKeyInfo();
        var reader = new System.Formats.Asn1.AsnReader(spki, System.Formats.Asn1.AsnEncodingRules.DER).ReadSequence();
        var alg = reader.ReadSequence();
        Assert.Equal("1.3.6.1.4.1.66221.13", alg.ReadObjectIdentifier());
        Assert.False(alg.HasData);
    }

    [Fact]
    public void KeyGen_Is_Deterministic_Given_The_Random_Source()
    {
        using var a = new SQISignKeyPairGenerator(SQISignLevel.Level_I, new CountingRandom()).GenerateKeyPair();
        using var b = new SQISignKeyPairGenerator(SQISignLevel.Level_I, new CountingRandom()).GenerateKeyPair();
        Assert.Equal(a.PrivateKey.ExportRaw(), b.PrivateKey.ExportRaw());
    }

    [Fact]
    public void Random_Source_Failure_Propagates_And_Fails_Closed()
    {
        using var generator = new SQISignKeyPairGenerator(SQISignLevel.Level_I, new FailingRandom());
        var ex = Assert.Throws<CryptographicException>(() => generator.GenerateKeyPair());
        Assert.IsType<InvalidOperationException>(ex.InnerException);

        using var pair = new SQISignKeyPairGenerator(SQISignLevel.Level_I).GenerateKeyPair();
        Assert.Throws<CryptographicException>(() => pair.PrivateKey.Sign("m"u8, new FailingRandom()));
    }

    [Fact]
    public void Disposed_Private_Key_Cannot_Be_Used()
    {
        var pair = new SQISignKeyPairGenerator(SQISignLevel.Level_I).GenerateKeyPair();
        pair.Dispose();
        Assert.Throws<ObjectDisposedException>(() => pair.PrivateKey.Sign("m"u8));
        Assert.Throws<ObjectDisposedException>(() => pair.PrivateKey.ToPKCS8());
    }

    [Fact]
    public void Concurrent_Signing_Is_Safe()
    {
        using var pair = new SQISignKeyPairGenerator(SQISignLevel.Level_I).GenerateKeyPair();
        Parallel.For(0, 16, i =>
        {
            byte[] m = BitConverter.GetBytes(i);
            Assert.True(pair.PublicKey.Verify(m, pair.PrivateKey.Sign(m)));
        });
    }

    private sealed class CountingRandom : IRandom
    {
        private byte counter;
        public void GenerateRandomBytes(Span<byte> bytes)
        {
            for (int i = 0; i < bytes.Length; i++) bytes[i] = counter++;
        }
    }

    private sealed class FailingRandom : IRandom
    {
        public void GenerateRandomBytes(Span<byte> bytes) => throw new InvalidOperationException("no entropy");
    }
}
