using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PqcCrypto.QRUOV;
using PqcCrypto.SQISign;

namespace PqcCrypto.Tests;

public class QRUOVTests(ITestOutputHelper output)
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    public static TheoryData<QRUOVLevel> Levels => [QRUOVLevel.Level_I, QRUOVLevel.Level_III, QRUOVLevel.Level_V];

    [Theory]
    [MemberData(nameof(Levels))]
    public void KeyGen_Sign_Verify_RoundTrips(QRUOVLevel level)
    {
        using var generator = new QRUOVKeyPairGenerator(level);
        var sw = Stopwatch.StartNew();
        using var pair = generator.GenerateKeyPair();
        var keygen = sw.Elapsed;

        byte[] message = "hello, oil and vinegar"u8.ToArray();
        sw.Restart();
        byte[] signature = pair.PrivateKey.Sign(message);
        var sign = sw.Elapsed;
        sw.Restart();
        bool ok = pair.PublicKey.Verify(message, signature);
        var verify = sw.Elapsed;
        output.WriteLine($"{level}: pk={pair.PublicKey.KeySize}B sk={pair.PrivateKey.KeySize}B sig={signature.Length}B keygen={keygen.TotalMilliseconds:F1}ms sign={sign.TotalMilliseconds:F1}ms verify={verify.TotalMilliseconds:F1}ms");

        Assert.True(ok);
        Assert.Equal(QRUOVParameters.SignatureSize(level), signature.Length);
        Assert.Equal(QRUOVParameters.PublicKeySize(level), pair.PublicKey.KeySize);
        Assert.Equal(32, pair.PrivateKey.KeySize);

        message[0] ^= 1;
        Assert.False(pair.PublicKey.Verify(message, signature));
        message[0] ^= 1;
        signature[^1] ^= 0x01;
        Assert.False(pair.PublicKey.Verify(message, signature));
        signature[^1] ^= 0x01;
        signature[0] ^= 0x01; // the salt
        Assert.False(pair.PublicKey.Verify(message, signature));
        Assert.False(pair.PublicKey.Verify(message, signature.AsSpan(1)));
    }

    [Fact]
    public void Signatures_Are_Randomized_And_Other_Keys_Reject_Them()
    {
        using var generator = new QRUOVKeyPairGenerator(QRUOVLevel.Level_I);
        using var a = generator.GenerateKeyPair();
        using var b = generator.GenerateKeyPair();
        Assert.False(a.PublicKey.Equals(b.PublicKey));
        var s1 = a.PrivateKey.Sign("m"u8);
        var s2 = a.PrivateKey.Sign("m"u8);
        Assert.NotEqual(s1, s2);
        Assert.True(a.PublicKey.Verify("m"u8, s2));
        Assert.False(b.PublicKey.Verify("m"u8, s1));
    }

    [Fact]
    public void Empty_Message_Can_Be_Signed()
    {
        using var pair = new QRUOVKeyPairGenerator(QRUOVLevel.Level_I).GenerateKeyPair();
        var sig = pair.PrivateKey.Sign(ReadOnlySpan<byte>.Empty);
        Assert.True(pair.PublicKey.Verify(ReadOnlySpan<byte>.Empty, sig));
    }

    [Theory]
    [MemberData(nameof(Levels))]
    public void Seed_Determines_Public_Key(QRUOVLevel level)
    {
        using var pair = new QRUOVKeyPairGenerator(level).GenerateKeyPair();
        using var again = new QRUOVPrivateKey(pair.PrivateKey.ExportRaw(), level);
        Assert.Equal(pair.PublicKey, again.PublicKey);
        Assert.True(pair.PublicKey.Verify("x"u8, again.Sign("x"u8)));
        Assert.Throws<CryptographicException>(() => new QRUOVPrivateKey(new byte[31], level));
    }

    [Theory]
    [MemberData(nameof(Levels))]
    public void Pem_RoundTrips(QRUOVLevel level)
    {
        using var pair = new QRUOVKeyPairGenerator(level).GenerateKeyPair();

        string pubPem = pair.PublicKey.WriteToPem();
        Assert.StartsWith("-----BEGIN PUBLIC KEY-----", pubPem);
        var pub = QRUOVPublicKey.FromPem(pubPem);
        Assert.Equal(pair.PublicKey, pub);
        Assert.Equal(QRUOVOids.GetOidValue(level), pub.Oid);

        string privPem = pair.PrivateKey.ToPKCS8();
        Assert.StartsWith("-----BEGIN PRIVATE KEY-----", privPem);
        using var priv = QRUOVPrivateKey.FromPem(privPem);
        Assert.Equal(pair.PrivateKey.ExportRaw(), priv.ExportRaw());
        Assert.Equal(pair.PublicKey, priv.PublicKey);

        string encPem = pair.PrivateKey.ToEncryptedPKCS8("correct horse");
        Assert.StartsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----", encPem);
        using var dec = QRUOVPrivateKey.FromPem(encPem, "correct horse");
        Assert.Equal(pair.PrivateKey.ExportRaw(), dec.ExportRaw());
        Assert.ThrowsAny<CryptographicException>(() => QRUOVPrivateKey.FromPem(encPem, "wrong"));

        // The generic wrappers recognise the QR-UOV OIDs.
        using var generic = PqcPrivateKey.FromPem(privPem);
        Assert.NotNull(generic.QRUOV);
        Assert.True(generic.CanSign);
        var genericPub = PqcPublicKey.FromPem(pubPem);
        Assert.Equal((int)level, genericPub.SignatureSecurityLevel);
        Assert.Equal(QRUOVOids.GetAlgorithmName(level), genericPub.AlgorithmName);
    }

    [Fact]
    public void Spki_Of_Other_Algorithm_Is_Rejected()
    {
        using var sqi = new SQISignKeyPairGenerator(SQISignLevel.Level_I).GenerateKeyPair();
        Assert.ThrowsAny<CryptographicException>(() => QRUOVPublicKey.ImportSubjectPublicKeyInfo(sqi.PublicKey.ExportSubjectPublicKeyInfo()));
    }

    [Theory]
    [MemberData(nameof(Levels))]
    public void Root_And_Leaf_Certificates_Validate(QRUOVLevel level)
    {
        using var rootKeys = PqcKeyPair.GenerateQRUOV(level);
        using var root = new PqcCertificateSigningRequest("CN=QR-UOV Root", rootKeys).AsCertificateAuthority().SelfSign(Now.AddMinutes(-5), Now.AddYears(1));
        Assert.Equal(QRUOVOids.GetOidValue(level), root.SignatureAlgorithm.Value);

        using var leafKeys = PqcKeyPair.GenerateQRUOV(QRUOVLevel.Level_I);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("leaf.example");
        var csrPem = new PqcCertificateSigningRequest("CN=leaf.example", leafKeys).AsEndEntity(serverAuth: true).WithExtension(san.Build()).CreateSigningRequestPem();
        var csr = PqcCertificateSigningRequest.LoadSigningRequestPem(csrPem, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        Assert.Equal(leafKeys.PublicKey, csr.PublicKey);
        using var leaf = csr.Sign(root, Now.AddMinutes(-1), Now.AddDays(30));

        var chain = new PqcX509CertificateChain();
        chain.ChainPolicy.CustomTrustStore.Add(root.WithoutPrivateKey());
        Assert.True(chain.Build(leaf), string.Join("\n", chain.ChainStatusMessages));

        // The certificate round-trips through DER and .NET can parse it.
        using var reparsed = new X509Certificate2(leaf.RawData);
        Assert.Equal("CN=leaf.example", reparsed.Subject);
    }

    [Fact]
    public void Chains_May_Mix_SQIsign_And_QRUOV()
    {
        using var sqiRootKeys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        using var sqiRoot = new PqcCertificateSigningRequest("CN=SQIsign Root", sqiRootKeys).AsCertificateAuthority().SelfSign(Now.AddMinutes(-5), Now.AddYears(1));

        // SQIsign root -> QR-UOV intermediate -> SQIsign leaf.
        using var midKeys = PqcKeyPair.GenerateQRUOV(QRUOVLevel.Level_III);
        using var mid = new PqcCertificateSigningRequest("CN=QR-UOV Issuing CA", midKeys).AsCertificateAuthority().Sign(sqiRoot, Now.AddMinutes(-1), Now.AddMonths(6));
        using var midWithKey = mid.CopyWithPrivateKey(midKeys.PrivateKey);
        using var leafKeys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        using var leaf = new PqcCertificateSigningRequest("CN=leaf", leafKeys).AsEndEntity().Sign(midWithKey, Now.AddMinutes(-1), Now.AddMonths(1));

        Assert.Equal(SQISignOids.GetOidValue(SQISignLevel.Level_I), mid.SignatureAlgorithm.Value);
        Assert.Equal(QRUOVOids.GetOidValue(QRUOVLevel.Level_III), leaf.SignatureAlgorithm.Value);

        var chain = new PqcX509CertificateChain();
        chain.ChainPolicy.CustomTrustStore.Add(sqiRoot.WithoutPrivateKey());
        chain.ChainPolicy.ExtraStore.Add(mid);
        Assert.True(chain.Build(leaf), string.Join("\n", chain.ChainStatusMessages));
        Assert.Equal(3, chain.ChainElements.Count);

        // Tampering with the QR-UOV signature breaks the chain.
        byte[] der = leaf.RawData;
        der[^5] ^= 0x01;
        using var tampered = PqcX509Certificate.LoadCertificate(der);
        var broken = new PqcX509CertificateChain();
        broken.ChainPolicy.CustomTrustStore.Add(sqiRoot.WithoutPrivateKey());
        broken.ChainPolicy.ExtraStore.Add(mid);
        Assert.False(broken.Build(tampered));
    }
}
