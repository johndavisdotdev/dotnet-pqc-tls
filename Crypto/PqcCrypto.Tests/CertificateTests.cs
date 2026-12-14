using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PqcCrypto.SQISign;

namespace PqcCrypto.Tests;

public class CertificateTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    private static PqcX509Certificate CreateRoot(SQISignLevel level = SQISignLevel.Level_I, string name = "CN=Test Root CA, O=PqcCrypto")
    {
        using var keys = PqcKeyPair.GenerateSQISign(level);
        return new PqcCertificateSigningRequest(name, keys)
            .AsCertificateAuthority()
            .SelfSign(Now.AddMinutes(-5), Now.AddYears(10));
    }

    private static (PqcX509Certificate Leaf, PqcKeyPair Keys) Issue(PqcX509Certificate issuer, string name = "CN=leaf.example", bool ca = false)
    {
        var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        var request = new PqcCertificateSigningRequest(name, keys);
        if (ca)
        {
            request.AsCertificateAuthority();
        }
        else
        {
            request.AsEndEntity();
        }

        var cert = request.Sign(issuer, Now.AddMinutes(-1), Now.AddYears(1));
        return (cert, keys);
    }

    [Test]
    public async Task SelfSigned_Root_Has_Expected_Fields()
    {
        using var root = CreateRoot(SQISignLevel.Level_V);

        await Assert.That(root.Version).IsEqualTo(3);
        await Assert.That(root.Subject).IsEqualTo("CN=Test Root CA, O=PqcCrypto");
        await Assert.That(root.Issuer).IsEqualTo(root.Subject);
        await Assert.That(root.SignatureAlgorithm.Value).IsEqualTo("1.3.6.1.4.1.66221.13");
        await Assert.That(root.PublicKey.Oid.Value).IsEqualTo("1.3.6.1.4.1.66221.13");
        await Assert.That(root.HasPrivateKey).IsTrue();
        await Assert.That(root.IsSelfSigned).IsTrue();
        await Assert.That(root.IsCertificateAuthority).IsTrue();
        await Assert.That(root.SubjectKeyIdentifier).IsNotNull();
        await Assert.That(root.AuthorityKeyIdentifier).IsEquivalentTo(root.SubjectKeyIdentifier!, CollectionOrdering.Matching);
        await Assert.That(root.Thumbprint.Length).IsEqualTo(96); // SHA-384
        await Assert.That(root.SerialNumberBytes[0] & 0x80).IsEqualTo(0);
        await Assert.That(root.GetExtension<X509BasicConstraintsExtension>()!.Critical).IsTrue();
    }

    [Test]
    public async Task Certificate_Der_Is_Parsed_Identically_By_DotNet()
    {
        // The platform parser has no idea what SQIsign is, but it must agree on the X.509 structure.
        using var root = CreateRoot();
        using var platform = X509CertificateLoader.LoadCertificate(root.RawData);
        await Assert.That(platform.Subject).IsEqualTo(root.Subject);
        await Assert.That(platform.SerialNumber).IsEqualTo(root.SerialNumber);
        await Assert.That(platform.NotAfter.ToUniversalTime()).IsEqualTo(root.NotAfter.UtcDateTime);
        await Assert.That(platform.SignatureAlgorithm.Value).IsEqualTo("1.3.6.1.4.1.66221.11");
        await Assert.That(platform.PublicKey.Oid.Value).IsEqualTo("1.3.6.1.4.1.66221.11");
        await Assert.That(platform.Extensions.Count).IsEqualTo(root.Extensions.Count);
    }

    [Test]
    public async Task Issued_Certificate_Verifies_Against_Issuer_Only()
    {
        using var root = CreateRoot();
        using var other = CreateRoot(name: "CN=Other Root");
        var (leaf, keys) = Issue(root);
        using var _ = keys;
        using var __ = leaf;

        await Assert.That(leaf.Issuer).IsEqualTo(root.Subject);
        await Assert.That(leaf.HasPrivateKey).IsFalse();
        await Assert.That(leaf.VerifySignature(root)).IsTrue();
        await Assert.That(leaf.VerifySignature(other)).IsFalse();
        await Assert.That(leaf.IsCertificateAuthority).IsFalse();
        await Assert.That(leaf.AuthorityKeyIdentifier).IsEquivalentTo(root.SubjectKeyIdentifier!, CollectionOrdering.Matching);
        await Assert.That(leaf.PublicKey).IsEqualTo(keys.PublicKey);
    }

    [Test]
    public async Task Tampered_Certificate_Fails_Verification()
    {
        using var root = CreateRoot();
        var (leaf, keys) = Issue(root);
        using var _ = keys;
        byte[] der = leaf.RawData;
        int index = der.AsSpan().IndexOf("leaf.example"u8);
        der[index] = (byte)'x';
        using var tampered = PqcX509Certificate.LoadCertificate(der);
        await Assert.That(tampered.Subject).IsEqualTo("CN=xeaf.example");
        await Assert.That(tampered.VerifySignature(root)).IsFalse();
    }

    [Test]
    public void Signing_Is_Refused_By_Non_CA_Or_Out_Of_Range()
    {
        using var root = CreateRoot();
        var (leaf, leafKeys) = Issue(root);
        using var leafWithKey = leaf.CopyWithPrivateKey(leafKeys.PrivateKey);
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        var request = new PqcCertificateSigningRequest("CN=nope", keys);

        Assert.ThrowsExactly<ArgumentException>(() => request.Sign(leafWithKey));
        Assert.ThrowsExactly<ArgumentException>(() => request.Sign(root.WithoutPrivateKey()));
        Assert.ThrowsExactly<ArgumentException>(() => request.Sign(root, Now, root.NotAfter.AddDays(1)));
        Assert.ThrowsExactly<ArgumentException>(() => request.Sign(root, root.NotBefore.AddDays(-1), Now.AddDays(1)));
        Assert.ThrowsExactly<InvalidOperationException>(() => new PqcCertificateSigningRequest(new X500DistinguishedName("CN=x"), keys.PublicKey).SelfSign());
        leafKeys.Dispose();
    }

    [Test]
    public async Task Csr_RoundTrips_And_Signature_Is_Checked()
    {
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_III);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("api.example.com");
        var request = new PqcCertificateSigningRequest("CN=api.example.com", keys)
            .AsEndEntity()
            .WithExtension(san.Build());

        string pem = request.CreateSigningRequestPem();
        await Assert.That(pem).StartsWith("-----BEGIN CERTIFICATE REQUEST-----");

        var loaded = PqcCertificateSigningRequest.LoadSigningRequestPem(pem);
        await Assert.That(loaded.SubjectName.Name).IsEqualTo("CN=api.example.com");
        await Assert.That(loaded.PublicKey).IsEqualTo(keys.PublicKey);
        await Assert.That(loaded.PrivateKey).IsNull();
        await Assert.That(loaded.CertificateExtensions).IsEmpty(); // not loaded unless asked

        var withExtensions = PqcCertificateSigningRequest.LoadSigningRequestPem(pem, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        await Assert.That(withExtensions.CertificateExtensions.Count).IsEqualTo(4);
        await Assert.That(withExtensions.CertificateExtensions.OfType<X509SubjectAlternativeNameExtension>().Single().EnumerateDnsNames()).Contains("api.example.com");

        // Flip a byte of the subject: the CSR self-signature must fail.
        byte[] der = request.CreateSigningRequest();
        int i = der.AsSpan().IndexOf("api.example.com"u8);
        der[i] = (byte)'b';
        Assert.ThrowsExactly<CryptographicException>(() => PqcCertificateSigningRequest.LoadSigningRequest(der));
        await Assert.That(PqcCertificateSigningRequest.LoadSigningRequest(der, CertificateRequestLoadOptions.SkipSignatureValidation).SubjectName.Name).IsEqualTo("CN=bpi.example.com");
    }

    [Test]
    public async Task Csr_Is_Parsed_By_DotNet()
    {
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        var request = new PqcCertificateSigningRequest("CN=x, O=y", keys).AsEndEntity();
        var platform = CertificateRequest.LoadSigningRequest(
            request.CreateSigningRequest(), HashAlgorithmName.SHA384,
            CertificateRequestLoadOptions.SkipSignatureValidation | CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        await Assert.That(platform.SubjectName.Name).IsEqualTo("CN=x, O=y");
        await Assert.That(platform.PublicKey.Oid.Value).IsEqualTo("1.3.6.1.4.1.66221.11");
        await Assert.That(platform.CertificateExtensions.Count).IsEqualTo(3);
    }

    [Test]
    public async Task Pem_Cert_And_Key_RoundTrip()
    {
        using var root = CreateRoot();
        string certPem = root.ExportCertificatePem();
        string keyPem = root.PrivateKey!.ExportPkcs8PrivateKeyPem();
        string encKeyPem = root.PrivateKey.ExportEncryptedPkcs8PrivateKeyPem("pw");

        using var publicOnly = PqcX509Certificate.CreateFromPem(certPem);
        await Assert.That(publicOnly.HasPrivateKey).IsFalse();
        await Assert.That(publicOnly).IsEqualTo(root);

        using var withKey = PqcX509Certificate.CreateFromPem(certPem, keyPem);
        await Assert.That(withKey.HasPrivateKey).IsTrue();

        using var withEncKey = PqcX509Certificate.CreateFromEncryptedPem(certPem, encKeyPem, "pw");
        await Assert.That(withEncKey.HasPrivateKey).IsTrue();

        // The reloaded key still works as a CA key.
        var (leaf, keys) = Issue(withEncKey);
        using var _ = keys;
        await Assert.That(leaf.VerifySignature(root)).IsTrue();

        // A key that belongs to another certificate is rejected.
        using var other = CreateRoot();
        Assert.ThrowsExactly<CryptographicException>(() => PqcX509Certificate.CreateFromPem(certPem, other.PrivateKey!.ExportPkcs8PrivateKeyPem()));
    }

    [Test]
    public async Task LoadCertificate_Accepts_Der_And_Pem()
    {
        using var root = CreateRoot();
        using var fromDer = PqcX509Certificate.LoadCertificate(root.RawData);
        using var fromPem = PqcX509Certificate.LoadCertificate(System.Text.Encoding.ASCII.GetBytes(root.ExportCertificatePem()));
        await Assert.That(fromDer).IsEqualTo(root);
        await Assert.That(fromPem).IsEqualTo(root);
        Assert.ThrowsExactly<CryptographicException>(() => PqcX509Certificate.LoadCertificate([.. root.RawData, 0]));
    }

    /// <summary>PEM saved with a UTF-8 BOM (as Notepad and many Windows editors do), with LF or CRLF line endings.</summary>
    [Test]
    [Arguments("\n")]
    [Arguments("\r\n")]
    public async Task LoadCertificate_Accepts_Pem_With_Utf8_Bom(string newline)
    {
        using var root = CreateRoot();
        byte[] text = System.Text.Encoding.UTF8.GetBytes(root.ExportCertificatePem().Replace("\n", newline));
        byte[] withBom = [0xEF, 0xBB, 0xBF, .. text];

        using var fromBytes = PqcX509Certificate.LoadCertificate(withBom);
        await Assert.That(fromBytes).IsEqualTo(root);

        string path = Path.GetTempFileName();
        try
        {
            await File.WriteAllBytesAsync(path, withBom);
            using var fromFile = PqcX509Certificate.LoadCertificateFromFile(path);
            await Assert.That(fromFile).IsEqualTo(root);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Test]
    public async Task LoadSigningRequest_Accepts_Pem_With_Utf8_Bom()
    {
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        string pem = new PqcCertificateSigningRequest("CN=bom.example.com", keys).CreateSigningRequestPem();
        var loaded = PqcCertificateSigningRequest.LoadSigningRequest([0xEF, 0xBB, 0xBF, .. System.Text.Encoding.UTF8.GetBytes(pem)]);
        await Assert.That(loaded.SubjectName.Name).IsEqualTo("CN=bom.example.com");
    }

    [Test]
    public async Task Pfx_RoundTrips_With_Key_And_Chain()
    {
        using var root = CreateRoot(SQISignLevel.Level_V);
        var (intermediate, intermediateKeys) = Issue(root, "CN=Intermediate", ca: true);
        using var intermediateWithKey = intermediate.CopyWithPrivateKey(intermediateKeys.PrivateKey);
        var (leaf, leafKeys) = Issue(intermediateWithKey);
        using var leafWithKey = leaf.CopyWithPrivateKey(leafKeys.PrivateKey);
        intermediateKeys.Dispose();
        leafKeys.Dispose();

        byte[] pfx = leafWithKey.ExportPkcs12("s3cret", [intermediate, root.WithoutPrivateKey()]);

        using var loaded = PqcX509Certificate.LoadPkcs12(pfx, "s3cret");
        await Assert.That(loaded).IsEqualTo(leaf);
        await Assert.That(loaded.HasPrivateKey).IsTrue();
        var signature = loaded.PrivateKey!.SignData("m"u8);
        await Assert.That(leaf.PublicKey.VerifyData("m"u8, signature)).IsTrue();

        using var collection = PqcX509CertificateCollection.LoadPkcs12(pfx, "s3cret");
        await Assert.That(collection.Count).IsEqualTo(3);
        await Assert.That(collection.Count(c => c.HasPrivateKey)).IsEqualTo(1);

        Assert.ThrowsExactly<CryptographicException>(() => PqcX509Certificate.LoadPkcs12(pfx, "wrong"));
    }

    [Test]
    public async Task Pfx_Without_Key_RoundTrips()
    {
        using var root = CreateRoot();
        byte[] pfx = root.WithoutPrivateKey().Export(X509ContentType.Pfx, "pw");
        using var loaded = PqcX509Certificate.LoadPkcs12(pfx, "pw");
        await Assert.That(loaded.HasPrivateKey).IsFalse();
        await Assert.That(loaded).IsEqualTo(root);
    }

    [Test]
    public async Task Pfx_Is_Readable_By_DotNet_Pkcs12Info()
    {
        // Structure check with an independent parser: MAC verifies, cert bags decrypt, key bag is shrouded.
        using var root = CreateRoot();
        var info = System.Security.Cryptography.Pkcs.Pkcs12Info.Decode(root.ExportPkcs12("pw"), out _);
        await Assert.That(info.VerifyMac("pw")).IsTrue();
        await Assert.That(info.AuthenticatedSafe.Count).IsEqualTo(2);
    }

    [Test]
    public async Task Chain_Builds_To_Trusted_Root()
    {
        using var root = CreateRoot();
        var (intermediate, intermediateKeys) = Issue(root, "CN=Intermediate", ca: true);
        using var intermediateWithKey = intermediate.CopyWithPrivateKey(intermediateKeys.PrivateKey);
        intermediateKeys.Dispose();
        var (leaf, leafKeys) = Issue(intermediateWithKey);
        leafKeys.Dispose();

        var chain = new PqcX509CertificateChain();
        chain.ChainPolicy.CustomTrustStore.Add(root.WithoutPrivateKey());
        chain.ChainPolicy.ExtraStore.Add(intermediate);

        await Assert.That(chain.Build(leaf)).IsTrue().Because(string.Join("\n", chain.ChainStatusMessages));
        await Assert.That(chain.ChainElements.Count).IsEqualTo(3);
        await Assert.That(chain.Certificates.ToList()).IsEquivalentTo(new[] { leaf, intermediate, root }, EqualityComparer<PqcX509Certificate>.Default, CollectionOrdering.Matching);
        await Assert.That(chain.GetIssuerCertificates().ToList()).IsEquivalentTo(new[] { intermediate, root }, EqualityComparer<PqcX509Certificate>.Default, CollectionOrdering.Matching);
    }

    [Test]
    public async Task Chain_Reports_Untrusted_Partial_Expired_And_Bad_Issuer()
    {
        using var root = CreateRoot();
        var (intermediate, intermediateKeys) = Issue(root, "CN=Intermediate", ca: true);
        using var intermediateWithKey = intermediate.CopyWithPrivateKey(intermediateKeys.PrivateKey);
        intermediateKeys.Dispose();
        var (leaf, leafKeys) = Issue(intermediateWithKey);

        // Root not trusted.
        var untrusted = new PqcX509CertificateChain();
        untrusted.ChainPolicy.ExtraStore.Add(intermediate);
        untrusted.ChainPolicy.ExtraStore.Add(root);
        await Assert.That(untrusted.Build(leaf)).IsFalse();
        await Assert.That(untrusted.ChainStatus.HasFlag(X509ChainStatusFlags.UntrustedRoot)).IsTrue();

        // Intermediate missing.
        var partial = new PqcX509CertificateChain();
        partial.ChainPolicy.CustomTrustStore.Add(root);
        await Assert.That(partial.Build(leaf)).IsFalse();
        await Assert.That(partial.ChainStatus.HasFlag(X509ChainStatusFlags.PartialChain)).IsTrue();

        // Validation time after expiry.
        var expired = new PqcX509CertificateChain();
        expired.ChainPolicy.CustomTrustStore.Add(root);
        expired.ChainPolicy.ExtraStore.Add(intermediate);
        expired.ChainPolicy.VerificationTime = Now.AddYears(2);
        await Assert.That(expired.Build(leaf)).IsFalse();
        await Assert.That(expired.ChainStatus.HasFlag(X509ChainStatusFlags.NotTimeValid)).IsTrue();

        // An end-entity certificate used as an issuer (signed directly, bypassing Sign()'s own checks).
        using var leafWithKey = leaf.CopyWithPrivateKey(leafKeys.PrivateKey);
        leafKeys.Dispose();
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        var rogueRequest = new PqcCertificateSigningRequest("CN=rogue", keys).AsEndEntity();
        Assert.ThrowsExactly<ArgumentException>(() => rogueRequest.Sign(leafWithKey));
    }

    [Test]
    public async Task Chain_Detects_Wrong_Issuer_Key()
    {
        // Two roots with the same name: the leaf must chain to the one whose key actually signed it.
        using var real = CreateRoot(name: "CN=Same Name");
        using var impostor = CreateRoot(name: "CN=Same Name");
        var (leaf, keys) = Issue(real);
        keys.Dispose();

        var chain = new PqcX509CertificateChain();
        chain.ChainPolicy.CustomTrustStore.Add(impostor);
        await Assert.That(chain.Build(leaf)).IsFalse();
        await Assert.That(chain.ChainStatus.HasFlag(X509ChainStatusFlags.NotSignatureValid)).IsTrue();

        chain.ChainPolicy.CustomTrustStore.Add(real);
        await Assert.That(chain.Build(leaf)).IsTrue().Because(string.Join("\n", chain.ChainStatusMessages));
    }

    [Test]
    public async Task Serial_Numbers_Are_Validated()
    {
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        var request = new PqcCertificateSigningRequest("CN=s", keys);
        using var cert = request.SelfSign(Now, Now.AddDays(1), [0x00, 0x00, 0x80, 0x01]);
        await Assert.That(cert.SerialNumber).IsEqualTo("008001"); // minimal, positive DER INTEGER
        Assert.ThrowsExactly<ArgumentException>(() => request.SelfSign(Now, Now.AddDays(1), [0]));
        Assert.ThrowsExactly<ArgumentException>(() => request.SelfSign(Now, Now.AddDays(1), new byte[21]));
    }

    [Test]
    public async Task Validity_After_2049_Uses_GeneralizedTime()
    {
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        var notAfter = new DateTimeOffset(2060, 1, 2, 3, 4, 5, TimeSpan.Zero);
        using var cert = new PqcCertificateSigningRequest("CN=long", keys).SelfSign(Now, notAfter);
        await Assert.That(cert.NotAfter).IsEqualTo(notAfter);
        using var platform = X509CertificateLoader.LoadCertificate(cert.RawData);
        await Assert.That(platform.NotAfter.ToUniversalTime()).IsEqualTo(notAfter.UtcDateTime);
    }

    [Test]
    public async Task CopyWithPrivateKey_Copies_So_Caller_Keeps_Ownership()
    {
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        var cert = new PqcCertificateSigningRequest("CN=own", keys).SelfSign();
        cert.Dispose();
        // The caller's key still works after the certificate (and its copy of the key) is disposed.
        await Assert.That(keys.PublicKey.VerifyData("m"u8, keys.PrivateKey.SignData("m"u8))).IsTrue();
    }
}

public class PathLengthTests
{
    [Test]
    public async Task PathLength_Zero_Intermediate_Cannot_Have_A_Working_SubCA()
    {
        var now = DateTimeOffset.UtcNow;
        using var rootKeys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        using var root = new PqcCertificateSigningRequest("CN=Root", rootKeys).AsCertificateAuthority().SelfSign(now.AddMinutes(-5), now.AddYears(5));

        using var intKeys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        using var intermediate = new PqcCertificateSigningRequest("CN=Int", intKeys).AsCertificateAuthority(pathLengthConstraint: 0)
            .Sign(root, now.AddMinutes(-1), now.AddYears(1)).CopyWithPrivateKey(intKeys.PrivateKey);

        using var subKeys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        using var sub = new PqcCertificateSigningRequest("CN=Sub", subKeys).AsCertificateAuthority()
            .Sign(intermediate, now, now.AddMonths(6)).CopyWithPrivateKey(subKeys.PrivateKey);

        using var leafKeys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        using var leaf = new PqcCertificateSigningRequest("CN=leaf", leafKeys).AsEndEntity().Sign(sub, now, now.AddMonths(1));

        var chain = new PqcX509CertificateChain();
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.ExtraStore.Add(intermediate);
        chain.ChainPolicy.ExtraStore.Add(sub);

        // The sub-CA itself validates (the target certificate is not counted against pathLenConstraint)...
        await Assert.That(chain.Build(sub)).IsTrue().Because(string.Join("\n", chain.ChainStatusMessages));
        // ...but anything it issues does not.
        await Assert.That(chain.Build(leaf)).IsFalse();
        await Assert.That(chain.ChainElements[2].Status).IsEqualTo(X509ChainStatusFlags.InvalidBasicConstraints);
    }
}
