using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PqcCrypto.QRUOV;
using PqcCrypto.SQISign;

namespace PqcCrypto.Tests;

public class QRUOVTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    public static IEnumerable<QRUOVLevel> Levels() => [QRUOVLevel.Level_I, QRUOVLevel.Level_III, QRUOVLevel.Level_V];

    [Test]
    [MethodDataSource(nameof(Levels))]
    public async Task KeyGen_Sign_Verify_RoundTrips(QRUOVLevel level)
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
        TestContext.Current?.OutputWriter.WriteLine($"{level}: pk={pair.PublicKey.KeySize}B sk={pair.PrivateKey.KeySize}B sig={signature.Length}B keygen={keygen.TotalMilliseconds:F1}ms sign={sign.TotalMilliseconds:F1}ms verify={verify.TotalMilliseconds:F1}ms");

        await Assert.That(ok).IsTrue();
        await Assert.That(signature.Length).IsEqualTo(QRUOVParameters.SignatureSize(level));
        await Assert.That(pair.PublicKey.KeySize).IsEqualTo(QRUOVParameters.PublicKeySize(level));
        await Assert.That(pair.PrivateKey.KeySize).IsEqualTo(32);

        message[0] ^= 1;
        await Assert.That(pair.PublicKey.Verify(message, signature)).IsFalse();
        message[0] ^= 1;
        signature[^1] ^= 0x01;
        await Assert.That(pair.PublicKey.Verify(message, signature)).IsFalse();
        signature[^1] ^= 0x01;
        signature[0] ^= 0x01; // the salt
        await Assert.That(pair.PublicKey.Verify(message, signature)).IsFalse();
        await Assert.That(pair.PublicKey.Verify(message, signature.AsSpan(1))).IsFalse();
    }

    [Test]
    public async Task Signatures_Are_Randomized_And_Other_Keys_Reject_Them()
    {
        using var generator = new QRUOVKeyPairGenerator(QRUOVLevel.Level_I);
        using var a = generator.GenerateKeyPair();
        using var b = generator.GenerateKeyPair();
        await Assert.That(a.PublicKey.Equals(b.PublicKey)).IsFalse();
        var s1 = a.PrivateKey.Sign("m"u8);
        var s2 = a.PrivateKey.Sign("m"u8);
        await Assert.That(s2).IsNotEquivalentTo(s1, CollectionOrdering.Matching);
        await Assert.That(a.PublicKey.Verify("m"u8, s2)).IsTrue();
        await Assert.That(b.PublicKey.Verify("m"u8, s1)).IsFalse();
    }

    [Test]
    public async Task Empty_Message_Can_Be_Signed()
    {
        using var pair = new QRUOVKeyPairGenerator(QRUOVLevel.Level_I).GenerateKeyPair();
        var sig = pair.PrivateKey.Sign(ReadOnlySpan<byte>.Empty);
        await Assert.That(pair.PublicKey.Verify(ReadOnlySpan<byte>.Empty, sig)).IsTrue();
    }

    [Test]
    [MethodDataSource(nameof(Levels))]
    public async Task Seed_Determines_Public_Key(QRUOVLevel level)
    {
        using var pair = new QRUOVKeyPairGenerator(level).GenerateKeyPair();
        using var again = new QRUOVPrivateKey(pair.PrivateKey.ExportRaw(), level);
        await Assert.That(again.PublicKey).IsEqualTo(pair.PublicKey);
        await Assert.That(pair.PublicKey.Verify("x"u8, again.Sign("x"u8))).IsTrue();
        Assert.ThrowsExactly<CryptographicException>(() => new QRUOVPrivateKey(new byte[31], level));
    }

    [Test]
    [MethodDataSource(nameof(Levels))]
    public async Task Pem_RoundTrips(QRUOVLevel level)
    {
        using var pair = new QRUOVKeyPairGenerator(level).GenerateKeyPair();

        string pubPem = pair.PublicKey.WriteToPem();
        await Assert.That(pubPem).StartsWith("-----BEGIN PUBLIC KEY-----");
        var pub = QRUOVPublicKey.FromPem(pubPem);
        await Assert.That(pub).IsEqualTo(pair.PublicKey);
        await Assert.That(pub.Oid).IsEqualTo(QRUOVOids.GetOidValue(level));

        string privPem = pair.PrivateKey.ToPKCS8();
        await Assert.That(privPem).StartsWith("-----BEGIN PRIVATE KEY-----");
        using var priv = QRUOVPrivateKey.FromPem(privPem);
        await Assert.That(priv.ExportRaw()).IsEquivalentTo(pair.PrivateKey.ExportRaw(), CollectionOrdering.Matching);
        await Assert.That(priv.PublicKey).IsEqualTo(pair.PublicKey);

        string encPem = pair.PrivateKey.ToEncryptedPKCS8("correct horse");
        await Assert.That(encPem).StartsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----");
        using var dec = QRUOVPrivateKey.FromPem(encPem, "correct horse");
        await Assert.That(dec.ExportRaw()).IsEquivalentTo(pair.PrivateKey.ExportRaw(), CollectionOrdering.Matching);
        Assert.Throws<CryptographicException>(() => QRUOVPrivateKey.FromPem(encPem, "wrong"));

        // The generic wrappers recognise the QR-UOV OIDs.
        using var generic = PqcPrivateKey.FromPem(privPem);
        await Assert.That(generic.QRUOV).IsNotNull();
        await Assert.That(generic.CanSign).IsTrue();
        var genericPub = PqcPublicKey.FromPem(pubPem);
        await Assert.That(genericPub.SignatureSecurityLevel).IsEqualTo((int)level);
        await Assert.That(genericPub.AlgorithmName).IsEqualTo(QRUOVOids.GetAlgorithmName(level));
    }

    [Test]
    public void Spki_Of_Other_Algorithm_Is_Rejected()
    {
        using var sqi = new SQISignKeyPairGenerator(SQISignLevel.Level_I).GenerateKeyPair();
        Assert.Throws<CryptographicException>(() => QRUOVPublicKey.ImportSubjectPublicKeyInfo(sqi.PublicKey.ExportSubjectPublicKeyInfo()));
    }

    [Test]
    [MethodDataSource(nameof(Levels))]
    public async Task Root_And_Leaf_Certificates_Validate(QRUOVLevel level)
    {
        using var rootKeys = PqcKeyPair.GenerateQRUOV(level);
        using var root = new PqcCertificateSigningRequest("CN=QR-UOV Root", rootKeys).AsCertificateAuthority().SelfSign(Now.AddMinutes(-5), Now.AddYears(1));
        await Assert.That(root.SignatureAlgorithm.Value).IsEqualTo(QRUOVOids.GetOidValue(level));

        using var leafKeys = PqcKeyPair.GenerateQRUOV(QRUOVLevel.Level_I);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("leaf.example");
        var csrPem = new PqcCertificateSigningRequest("CN=leaf.example", leafKeys).AsEndEntity(serverAuth: true).WithExtension(san.Build()).CreateSigningRequestPem();
        var csr = PqcCertificateSigningRequest.LoadSigningRequestPem(csrPem, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        await Assert.That(csr.PublicKey).IsEqualTo(leafKeys.PublicKey);
        using var leaf = csr.Sign(root, Now.AddMinutes(-1), Now.AddDays(30));

        var chain = new PqcX509CertificateChain();
        chain.ChainPolicy.CustomTrustStore.Add(root.WithoutPrivateKey());
        await Assert.That(chain.Build(leaf)).IsTrue().Because(string.Join("\n", chain.ChainStatusMessages));

        // The certificate round-trips through DER and .NET can parse it.
        using var reparsed = new X509Certificate2(leaf.RawData);
        await Assert.That(reparsed.Subject).IsEqualTo("CN=leaf.example");
    }

    [Test]
    public async Task Chains_May_Mix_SQIsign_And_QRUOV()
    {
        using var sqiRootKeys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        using var sqiRoot = new PqcCertificateSigningRequest("CN=SQIsign Root", sqiRootKeys).AsCertificateAuthority().SelfSign(Now.AddMinutes(-5), Now.AddYears(1));

        // SQIsign root -> QR-UOV intermediate -> SQIsign leaf.
        using var midKeys = PqcKeyPair.GenerateQRUOV(QRUOVLevel.Level_III);
        using var mid = new PqcCertificateSigningRequest("CN=QR-UOV Issuing CA", midKeys).AsCertificateAuthority().Sign(sqiRoot, Now.AddMinutes(-1), Now.AddMonths(6));
        using var midWithKey = mid.CopyWithPrivateKey(midKeys.PrivateKey);
        using var leafKeys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        using var leaf = new PqcCertificateSigningRequest("CN=leaf", leafKeys).AsEndEntity().Sign(midWithKey, Now.AddMinutes(-1), Now.AddMonths(1));

        await Assert.That(mid.SignatureAlgorithm.Value).IsEqualTo(SQISignOids.GetOidValue(SQISignLevel.Level_I));
        await Assert.That(leaf.SignatureAlgorithm.Value).IsEqualTo(QRUOVOids.GetOidValue(QRUOVLevel.Level_III));

        var chain = new PqcX509CertificateChain();
        chain.ChainPolicy.CustomTrustStore.Add(sqiRoot.WithoutPrivateKey());
        chain.ChainPolicy.ExtraStore.Add(mid);
        await Assert.That(chain.Build(leaf)).IsTrue().Because(string.Join("\n", chain.ChainStatusMessages));
        await Assert.That(chain.ChainElements.Count).IsEqualTo(3);

        // Tampering with the QR-UOV signature breaks the chain.
        byte[] der = leaf.RawData;
        der[^5] ^= 0x01;
        using var tampered = PqcX509Certificate.LoadCertificate(der);
        var broken = new PqcX509CertificateChain();
        broken.ChainPolicy.CustomTrustStore.Add(sqiRoot.WithoutPrivateKey());
        broken.ChainPolicy.ExtraStore.Add(mid);
        await Assert.That(broken.Build(tampered)).IsFalse();
    }
}
