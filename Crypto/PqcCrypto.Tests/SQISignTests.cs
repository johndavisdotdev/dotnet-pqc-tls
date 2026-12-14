using System.Diagnostics;
using System.Security.Cryptography;
using PqcCrypto.SQISign;

namespace PqcCrypto.Tests;

public class SQISignTests
{
    public static IEnumerable<SQISignLevel> Levels() => [SQISignLevel.Level_I, SQISignLevel.Level_III, SQISignLevel.Level_V];

    [Test]
    [MethodDataSource(nameof(Levels))]
    public async Task KeyGen_Sign_Verify_RoundTrips(SQISignLevel level)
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
        TestContext.Current?.OutputWriter.WriteLine($"{level}: pk={pair.PublicKey.KeySize}B sk={pair.PrivateKey.KeySize}B sig={signature.Length}B keygen={keygen.TotalMilliseconds:F1}ms sign={sign.TotalMilliseconds:F1}ms verify={verify.TotalMilliseconds:F1}ms");

        await Assert.That(ok).IsTrue();
        await Assert.That(signature.Length).IsEqualTo(SQISignParameters.SignatureSize(level));

        message[0] ^= 1;
        await Assert.That(pair.PublicKey.Verify(message, signature)).IsFalse();
        message[0] ^= 1;
        signature[^1] ^= 0x40;
        await Assert.That(pair.PublicKey.Verify(message, signature)).IsFalse();
        await Assert.That(pair.PublicKey.Verify(message, signature.AsSpan(1))).IsFalse();
    }

    [Test]
    public async Task Signature_From_Other_Key_Does_Not_Verify()
    {
        using var generator = new SQISignKeyPairGenerator(SQISignLevel.Level_I);
        using var a = generator.GenerateKeyPair();
        using var b = generator.GenerateKeyPair();
        await Assert.That(a.PublicKey.Equals(b.PublicKey)).IsFalse();
        var sig = a.PrivateKey.Sign("m"u8);
        await Assert.That(b.PublicKey.Verify("m"u8, sig)).IsFalse();
    }

    [Test]
    public async Task Empty_Message_Can_Be_Signed()
    {
        using var pair = new SQISignKeyPairGenerator(SQISignLevel.Level_I).GenerateKeyPair();
        var sig = pair.PrivateKey.Sign(ReadOnlySpan<byte>.Empty);
        await Assert.That(pair.PublicKey.Verify(ReadOnlySpan<byte>.Empty, sig)).IsTrue();
    }

    [Test]
    [MethodDataSource(nameof(Levels))]
    public async Task Pem_RoundTrips(SQISignLevel level)
    {
        using var pair = new SQISignKeyPairGenerator(level).GenerateKeyPair();

        string pubPem = pair.PublicKey.WriteToPem();
        await Assert.That(pubPem).StartsWith("-----BEGIN PUBLIC KEY-----");
        var pub = SQISignPublicKey.FromPem(pubPem);
        await Assert.That(pub).IsEqualTo(pair.PublicKey);
        await Assert.That(pub.Oid).IsEqualTo(SQISignOids.GetOidValue(level));

        string privPem = pair.PrivateKey.ToPKCS8();
        await Assert.That(privPem).StartsWith("-----BEGIN PRIVATE KEY-----");
        using var priv = SQISignPrivateKey.FromPem(privPem);
        await Assert.That(priv.ExportRaw()).IsEquivalentTo(pair.PrivateKey.ExportRaw(), CollectionOrdering.Matching);
        await Assert.That(priv.PublicKey).IsEqualTo(pair.PublicKey);

        string encPem = pair.PrivateKey.ToEncryptedPKCS8("correct horse");
        await Assert.That(encPem).StartsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----");
        using var dec = SQISignPrivateKey.FromPem(encPem, "correct horse");
        await Assert.That(dec.ExportRaw()).IsEquivalentTo(pair.PrivateKey.ExportRaw(), CollectionOrdering.Matching);
        Assert.Throws<CryptographicException>(() => SQISignPrivateKey.FromPem(encPem, "wrong"));
        Assert.Throws<CryptographicException>(() => SQISignPrivateKey.FromPem(encPem));

        // A key decoded from PEM still signs correctly.
        await Assert.That(pub.Verify("x"u8, dec.Sign("x"u8))).IsTrue();
    }

    [Test]
    public async Task Spki_Uses_Expected_Oid_Without_Parameters()
    {
        using var pair = new SQISignKeyPairGenerator(SQISignLevel.Level_V).GenerateKeyPair();
        var spki = pair.PublicKey.ExportSubjectPublicKeyInfo();
        var reader = new System.Formats.Asn1.AsnReader(spki, System.Formats.Asn1.AsnEncodingRules.DER).ReadSequence();
        var alg = reader.ReadSequence();
        await Assert.That(alg.ReadObjectIdentifier()).IsEqualTo("1.3.6.1.4.1.66221.13");
        await Assert.That(alg.HasData).IsFalse();
    }

    [Test]
    public async Task KeyGen_Is_Deterministic_Given_The_Random_Source()
    {
        using var a = new SQISignKeyPairGenerator(SQISignLevel.Level_I, new CountingRandom()).GenerateKeyPair();
        using var b = new SQISignKeyPairGenerator(SQISignLevel.Level_I, new CountingRandom()).GenerateKeyPair();
        await Assert.That(b.PrivateKey.ExportRaw()).IsEquivalentTo(a.PrivateKey.ExportRaw(), CollectionOrdering.Matching);
    }

    [Test]
    public async Task Random_Source_Failure_Propagates_And_Fails_Closed()
    {
        using var generator = new SQISignKeyPairGenerator(SQISignLevel.Level_I, new FailingRandom());
        var ex = Assert.ThrowsExactly<CryptographicException>(() => generator.GenerateKeyPair());
        await Assert.That(ex.InnerException).IsTypeOf<InvalidOperationException>();

        using var pair = new SQISignKeyPairGenerator(SQISignLevel.Level_I).GenerateKeyPair();
        Assert.ThrowsExactly<CryptographicException>(() => pair.PrivateKey.Sign("m"u8, new FailingRandom()));
    }

    [Test]
    public void Disposed_Private_Key_Cannot_Be_Used()
    {
        var pair = new SQISignKeyPairGenerator(SQISignLevel.Level_I).GenerateKeyPair();
        pair.Dispose();
        Assert.ThrowsExactly<ObjectDisposedException>(() => pair.PrivateKey.Sign("m"u8));
        Assert.ThrowsExactly<ObjectDisposedException>(() => pair.PrivateKey.ToPKCS8());
    }

    [Test]
    public async Task Concurrent_Signing_Is_Safe()
    {
        using var pair = new SQISignKeyPairGenerator(SQISignLevel.Level_I).GenerateKeyPair();
        var verified = new bool[16];
        Parallel.For(0, 16, i =>
        {
            byte[] m = BitConverter.GetBytes(i);
            verified[i] = pair.PublicKey.Verify(m, pair.PrivateKey.Sign(m));
        });
        await Assert.That(verified).All(v => v);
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
