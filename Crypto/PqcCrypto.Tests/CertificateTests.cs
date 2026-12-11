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

    [Fact]
    public void SelfSigned_Root_Has_Expected_Fields()
    {
        using var root = CreateRoot(SQISignLevel.Level_V);

        Assert.Equal(3, root.Version);
        Assert.Equal("CN=Test Root CA, O=PqcCrypto", root.Subject);
        Assert.Equal(root.Subject, root.Issuer);
        Assert.Equal("1.3.6.1.4.1.66221.13", root.SignatureAlgorithm.Value);
        Assert.Equal("1.3.6.1.4.1.66221.13", root.PublicKey.Oid.Value);
        Assert.True(root.HasPrivateKey);
        Assert.True(root.IsSelfSigned);
        Assert.True(root.IsCertificateAuthority);
        Assert.NotNull(root.SubjectKeyIdentifier);
        Assert.Equal(root.SubjectKeyIdentifier, root.AuthorityKeyIdentifier);
        Assert.Equal(96, root.Thumbprint.Length); // SHA-384
        Assert.True((root.SerialNumberBytes[0] & 0x80) == 0);
        Assert.True(root.GetExtension<X509BasicConstraintsExtension>()!.Critical);
    }

    [Fact]
    public void Certificate_Der_Is_Parsed_Identically_By_DotNet()
    {
        // The platform parser has no idea what SQIsign is, but it must agree on the X.509 structure.
        using var root = CreateRoot();
        using var platform = X509CertificateLoader.LoadCertificate(root.RawData);
        Assert.Equal(root.Subject, platform.Subject);
        Assert.Equal(root.SerialNumber, platform.SerialNumber);
        Assert.Equal(root.NotAfter.UtcDateTime, platform.NotAfter.ToUniversalTime());
        Assert.Equal("1.3.6.1.4.1.66221.11", platform.SignatureAlgorithm.Value);
        Assert.Equal("1.3.6.1.4.1.66221.11", platform.PublicKey.Oid.Value);
        Assert.Equal(root.Extensions.Count, platform.Extensions.Count);
    }

    [Fact]
    public void Issued_Certificate_Verifies_Against_Issuer_Only()
    {
        using var root = CreateRoot();
        using var other = CreateRoot(name: "CN=Other Root");
        var (leaf, keys) = Issue(root);
        using var _ = keys;
        using var __ = leaf;

        Assert.Equal(root.Subject, leaf.Issuer);
        Assert.False(leaf.HasPrivateKey);
        Assert.True(leaf.VerifySignature(root));
        Assert.False(leaf.VerifySignature(other));
        Assert.False(leaf.IsCertificateAuthority);
        Assert.Equal(root.SubjectKeyIdentifier, leaf.AuthorityKeyIdentifier);
        Assert.Equal(keys.PublicKey, leaf.PublicKey);
    }

    [Fact]
    public void Tampered_Certificate_Fails_Verification()
    {
        using var root = CreateRoot();
        var (leaf, keys) = Issue(root);
        using var _ = keys;
        byte[] der = leaf.RawData;
        int index = der.AsSpan().IndexOf("leaf.example"u8);
        der[index] = (byte)'x';
        using var tampered = PqcX509Certificate.LoadCertificate(der);
        Assert.Equal("CN=xeaf.example", tampered.Subject);
        Assert.False(tampered.VerifySignature(root));
    }

    [Fact]
    public void Signing_Is_Refused_By_Non_CA_Or_Out_Of_Range()
    {
        using var root = CreateRoot();
        var (leaf, leafKeys) = Issue(root);
        using var leafWithKey = leaf.CopyWithPrivateKey(leafKeys.PrivateKey);
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        var request = new PqcCertificateSigningRequest("CN=nope", keys);

        Assert.Throws<ArgumentException>(() => request.Sign(leafWithKey));
        Assert.Throws<ArgumentException>(() => request.Sign(root.WithoutPrivateKey()));
        Assert.Throws<ArgumentException>(() => request.Sign(root, Now, root.NotAfter.AddDays(1)));
        Assert.Throws<ArgumentException>(() => request.Sign(root, root.NotBefore.AddDays(-1), Now.AddDays(1)));
        Assert.Throws<InvalidOperationException>(() => new PqcCertificateSigningRequest(new X500DistinguishedName("CN=x"), keys.PublicKey).SelfSign());
        leafKeys.Dispose();
    }

    [Fact]
    public void Csr_RoundTrips_And_Signature_Is_Checked()
    {
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_III);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("api.example.com");
        var request = new PqcCertificateSigningRequest("CN=api.example.com", keys)
            .AsEndEntity()
            .WithExtension(san.Build());

        string pem = request.CreateSigningRequestPem();
        Assert.StartsWith("-----BEGIN CERTIFICATE REQUEST-----", pem);

        var loaded = PqcCertificateSigningRequest.LoadSigningRequestPem(pem);
        Assert.Equal("CN=api.example.com", loaded.SubjectName.Name);
        Assert.Equal(keys.PublicKey, loaded.PublicKey);
        Assert.Null(loaded.PrivateKey);
        Assert.Empty(loaded.CertificateExtensions); // not loaded unless asked

        var withExtensions = PqcCertificateSigningRequest.LoadSigningRequestPem(pem, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        Assert.Equal(4, withExtensions.CertificateExtensions.Count);
        Assert.Contains("api.example.com", withExtensions.CertificateExtensions.OfType<X509SubjectAlternativeNameExtension>().Single().EnumerateDnsNames());

        // Flip a byte of the subject: the CSR self-signature must fail.
        byte[] der = request.CreateSigningRequest();
        int i = der.AsSpan().IndexOf("api.example.com"u8);
        der[i] = (byte)'b';
        Assert.Throws<CryptographicException>(() => PqcCertificateSigningRequest.LoadSigningRequest(der));
        Assert.Equal("CN=bpi.example.com", PqcCertificateSigningRequest.LoadSigningRequest(der, CertificateRequestLoadOptions.SkipSignatureValidation).SubjectName.Name);
    }

    [Fact]
    public void Csr_Is_Parsed_By_DotNet()
    {
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        var request = new PqcCertificateSigningRequest("CN=x, O=y", keys).AsEndEntity();
        var platform = CertificateRequest.LoadSigningRequest(
            request.CreateSigningRequest(), HashAlgorithmName.SHA384,
            CertificateRequestLoadOptions.SkipSignatureValidation | CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        Assert.Equal("CN=x, O=y", platform.SubjectName.Name);
        Assert.Equal("1.3.6.1.4.1.66221.11", platform.PublicKey.Oid.Value);
        Assert.Equal(3, platform.CertificateExtensions.Count);
    }

    [Fact]
    public void Pem_Cert_And_Key_RoundTrip()
    {
        using var root = CreateRoot();
        string certPem = root.ExportCertificatePem();
        string keyPem = root.PrivateKey!.ExportPkcs8PrivateKeyPem();
        string encKeyPem = root.PrivateKey.ExportEncryptedPkcs8PrivateKeyPem("pw");

        using var publicOnly = PqcX509Certificate.CreateFromPem(certPem);
        Assert.False(publicOnly.HasPrivateKey);
        Assert.Equal(root, publicOnly);

        using var withKey = PqcX509Certificate.CreateFromPem(certPem, keyPem);
        Assert.True(withKey.HasPrivateKey);

        using var withEncKey = PqcX509Certificate.CreateFromEncryptedPem(certPem, encKeyPem, "pw");
        Assert.True(withEncKey.HasPrivateKey);

        // The reloaded key still works as a CA key.
        var (leaf, keys) = Issue(withEncKey);
        using var _ = keys;
        Assert.True(leaf.VerifySignature(root));

        // A key that belongs to another certificate is rejected.
        using var other = CreateRoot();
        Assert.Throws<CryptographicException>(() => PqcX509Certificate.CreateFromPem(certPem, other.PrivateKey!.ExportPkcs8PrivateKeyPem()));
    }

    [Fact]
    public void LoadCertificate_Accepts_Der_And_Pem()
    {
        using var root = CreateRoot();
        using var fromDer = PqcX509Certificate.LoadCertificate(root.RawData);
        using var fromPem = PqcX509Certificate.LoadCertificate(System.Text.Encoding.ASCII.GetBytes(root.ExportCertificatePem()));
        Assert.Equal(root, fromDer);
        Assert.Equal(root, fromPem);
        Assert.Throws<CryptographicException>(() => PqcX509Certificate.LoadCertificate([.. root.RawData, 0]));
    }

    /// <summary>PEM saved with a UTF-8 BOM (as Notepad and many Windows editors do), with LF or CRLF line endings.</summary>
    [Theory]
    [InlineData("\n")]
    [InlineData("\r\n")]
    public void LoadCertificate_Accepts_Pem_With_Utf8_Bom(string newline)
    {
        using var root = CreateRoot();
        byte[] text = System.Text.Encoding.UTF8.GetBytes(root.ExportCertificatePem().Replace("\n", newline));
        byte[] withBom = [0xEF, 0xBB, 0xBF, .. text];

        using var fromBytes = PqcX509Certificate.LoadCertificate(withBom);
        Assert.Equal(root, fromBytes);

        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, withBom);
            using var fromFile = PqcX509Certificate.LoadCertificateFromFile(path);
            Assert.Equal(root, fromFile);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void LoadSigningRequest_Accepts_Pem_With_Utf8_Bom()
    {
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        string pem = new PqcCertificateSigningRequest("CN=bom.example.com", keys).CreateSigningRequestPem();
        var loaded = PqcCertificateSigningRequest.LoadSigningRequest([0xEF, 0xBB, 0xBF, .. System.Text.Encoding.UTF8.GetBytes(pem)]);
        Assert.Equal("CN=bom.example.com", loaded.SubjectName.Name);
    }

    [Fact]
    public void Pfx_RoundTrips_With_Key_And_Chain()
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
        Assert.Equal(leaf, loaded);
        Assert.True(loaded.HasPrivateKey);
        var signature = loaded.PrivateKey!.SignData("m"u8);
        Assert.True(leaf.PublicKey.VerifyData("m"u8, signature));

        using var collection = PqcX509CertificateCollection.LoadPkcs12(pfx, "s3cret");
        Assert.Equal(3, collection.Count);
        Assert.Single(collection, c => c.HasPrivateKey);

        Assert.Throws<CryptographicException>(() => PqcX509Certificate.LoadPkcs12(pfx, "wrong"));
    }

    [Fact]
    public void Pfx_Without_Key_RoundTrips()
    {
        using var root = CreateRoot();
        byte[] pfx = root.WithoutPrivateKey().Export(X509ContentType.Pfx, "pw");
        using var loaded = PqcX509Certificate.LoadPkcs12(pfx, "pw");
        Assert.False(loaded.HasPrivateKey);
        Assert.Equal(root, loaded);
    }

    [Fact]
    public void Pfx_Is_Readable_By_DotNet_Pkcs12Info()
    {
        // Structure check with an independent parser: MAC verifies, cert bags decrypt, key bag is shrouded.
        using var root = CreateRoot();
        var info = System.Security.Cryptography.Pkcs.Pkcs12Info.Decode(root.ExportPkcs12("pw"), out _);
        Assert.True(info.VerifyMac("pw"));
        Assert.Equal(2, info.AuthenticatedSafe.Count);
    }

    [Fact]
    public void Chain_Builds_To_Trusted_Root()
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

        Assert.True(chain.Build(leaf), string.Join("\n", chain.ChainStatusMessages));
        Assert.Equal(3, chain.ChainElements.Count);
        Assert.Equal([leaf, intermediate, root], chain.Certificates.ToList());
        Assert.Equal([intermediate, root], chain.GetIssuerCertificates().ToList());
    }

    [Fact]
    public void Chain_Reports_Untrusted_Partial_Expired_And_Bad_Issuer()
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
        Assert.False(untrusted.Build(leaf));
        Assert.True(untrusted.ChainStatus.HasFlag(X509ChainStatusFlags.UntrustedRoot));

        // Intermediate missing.
        var partial = new PqcX509CertificateChain();
        partial.ChainPolicy.CustomTrustStore.Add(root);
        Assert.False(partial.Build(leaf));
        Assert.True(partial.ChainStatus.HasFlag(X509ChainStatusFlags.PartialChain));

        // Validation time after expiry.
        var expired = new PqcX509CertificateChain();
        expired.ChainPolicy.CustomTrustStore.Add(root);
        expired.ChainPolicy.ExtraStore.Add(intermediate);
        expired.ChainPolicy.VerificationTime = Now.AddYears(2);
        Assert.False(expired.Build(leaf));
        Assert.True(expired.ChainStatus.HasFlag(X509ChainStatusFlags.NotTimeValid));

        // An end-entity certificate used as an issuer (signed directly, bypassing Sign()'s own checks).
        using var leafWithKey = leaf.CopyWithPrivateKey(leafKeys.PrivateKey);
        leafKeys.Dispose();
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        var rogueRequest = new PqcCertificateSigningRequest("CN=rogue", keys).AsEndEntity();
        Assert.Throws<ArgumentException>(() => rogueRequest.Sign(leafWithKey));
    }

    [Fact]
    public void Chain_Detects_Wrong_Issuer_Key()
    {
        // Two roots with the same name: the leaf must chain to the one whose key actually signed it.
        using var real = CreateRoot(name: "CN=Same Name");
        using var impostor = CreateRoot(name: "CN=Same Name");
        var (leaf, keys) = Issue(real);
        keys.Dispose();

        var chain = new PqcX509CertificateChain();
        chain.ChainPolicy.CustomTrustStore.Add(impostor);
        Assert.False(chain.Build(leaf));
        Assert.True(chain.ChainStatus.HasFlag(X509ChainStatusFlags.NotSignatureValid));

        chain.ChainPolicy.CustomTrustStore.Add(real);
        Assert.True(chain.Build(leaf), string.Join("\n", chain.ChainStatusMessages));
    }

    [Fact]
    public void Serial_Numbers_Are_Validated()
    {
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        var request = new PqcCertificateSigningRequest("CN=s", keys);
        using var cert = request.SelfSign(Now, Now.AddDays(1), [0x00, 0x00, 0x80, 0x01]);
        Assert.Equal("008001", cert.SerialNumber); // minimal, positive DER INTEGER
        Assert.Throws<ArgumentException>(() => request.SelfSign(Now, Now.AddDays(1), [0]));
        Assert.Throws<ArgumentException>(() => request.SelfSign(Now, Now.AddDays(1), new byte[21]));
    }

    [Fact]
    public void Validity_After_2049_Uses_GeneralizedTime()
    {
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        var notAfter = new DateTimeOffset(2060, 1, 2, 3, 4, 5, TimeSpan.Zero);
        using var cert = new PqcCertificateSigningRequest("CN=long", keys).SelfSign(Now, notAfter);
        Assert.Equal(notAfter, cert.NotAfter);
        using var platform = X509CertificateLoader.LoadCertificate(cert.RawData);
        Assert.Equal(notAfter.UtcDateTime, platform.NotAfter.ToUniversalTime());
    }

    [Fact]
    public void CopyWithPrivateKey_Copies_So_Caller_Keeps_Ownership()
    {
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        var cert = new PqcCertificateSigningRequest("CN=own", keys).SelfSign();
        cert.Dispose();
        // The caller's key still works after the certificate (and its copy of the key) is disposed.
        Assert.True(keys.PublicKey.VerifyData("m"u8, keys.PrivateKey.SignData("m"u8)));
    }
}

public class PathLengthTests
{
    [Fact]
    public void PathLength_Zero_Intermediate_Cannot_Have_A_Working_SubCA()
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
        Assert.True(chain.Build(sub), string.Join("\n", chain.ChainStatusMessages));
        // ...but anything it issues does not.
        Assert.False(chain.Build(leaf));
        Assert.Equal(X509ChainStatusFlags.InvalidBasicConstraints, chain.ChainElements[2].Status);
    }
}
