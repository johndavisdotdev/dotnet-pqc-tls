using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PqcCrypto.SQISign;

namespace PqcCrypto.Tests;

/// <summary>The extension builders, general names, unique identifiers and ML-KEM key certification.</summary>
public class ExtensionAndKemTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    private static readonly Lazy<PqcX509Certificate> Root = new(() =>
    {
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        return new PqcCertificateSigningRequest("CN=Extension Test Root", keys)
            .AsCertificateAuthority()
            .SelfSign(Now.AddMinutes(-10), Now.AddYears(1));
    });

    // ---------------------------------------------------------------- general names

    [Theory]
    [InlineData("DNS:www.example.com", PqcGeneralNameType.DnsName, "DNS:www.example.com")]
    [InlineData("email:alice@example.com", PqcGeneralNameType.Rfc822Name, "email:alice@example.com")]
    [InlineData("URI:https://example.com/x", PqcGeneralNameType.Uri, "URI:https://example.com/x")]
    [InlineData("IP:192.0.2.1", PqcGeneralNameType.IPAddress, "IP:192.0.2.1")]
    [InlineData("IP:2001:db8::1", PqcGeneralNameType.IPAddress, "IP:2001:db8::1")]
    [InlineData("RID:1.2.3.4", PqcGeneralNameType.RegisteredId, "RID:1.2.3.4")]
    [InlineData("dirName:CN=Bob, O=Example", PqcGeneralNameType.DirectoryName, "dirName:CN=Bob, O=Example")]
    [InlineData("UPN:alice@corp.example.com", PqcGeneralNameType.OtherName, "UPN:alice@corp.example.com")]
    public void GeneralName_Parse_RoundTrips(string text, PqcGeneralNameType type, string expected)
    {
        var name = PqcGeneralName.Parse(text);
        Assert.Equal(type, name.Type);
        Assert.Equal(expected, name.ToString());

        var reread = PqcGeneralName.Read(new AsnReader(name.Encoded.ToArray(), AsnEncodingRules.DER));
        Assert.Equal(name, reread);
    }

    [Theory]
    [InlineData("IP:10.0.0.0/8", "0A000000FF000000")]
    [InlineData("IP:2001:db8::/32", "20010DB8000000000000000000000000FFFFFFFF000000000000000000000000")]
    public void GeneralName_Subnet_Only_In_Constraints(string text, string octets)
    {
        var name = PqcGeneralName.Parse(text, allowSubnet: true);
        var reader = new AsnReader(name.Encoded.ToArray(), AsnEncodingRules.DER);
        Assert.Equal(octets, Convert.ToHexString(reader.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 7))));
        Assert.ThrowsAny<Exception>(() => PqcGeneralName.Parse(text));
    }

    [Theory]
    [InlineData("www.example.com")]
    [InlineData("DNS:")]
    [InlineData("IP:not-an-ip")]
    [InlineData("RID:x.y")]
    [InlineData("bogus:value")]
    public void GeneralName_Parse_Rejects(string text) => Assert.ThrowsAny<Exception>(() => PqcGeneralName.Parse(text));

    // ---------------------------------------------------------------- extension encodings

    [Fact]
    public void NameConstraints_Encoding_Is_RFC5280()
    {
        var ext = PqcExtensions.NameConstraints([PqcGeneralName.Dns("example.com")], [PqcGeneralName.IP(IPAddress.Parse("10.66.0.0"), 16)]);
        Assert.True(ext.Critical);
        Assert.Equal(PqcExtensions.NameConstraintsOid, ext.Oid!.Value);

        // NameConstraints ::= SEQUENCE { permittedSubtrees [0] GeneralSubtrees OPTIONAL, excludedSubtrees [1] ... }
        var seq = new AsnReader(ext.RawData, AsnEncodingRules.DER).ReadSequence();
        var permitted = seq.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0)).ReadSequence();
        Assert.Equal("example.com", permitted.ReadCharacterString(UniversalTagNumber.IA5String, new Asn1Tag(TagClass.ContextSpecific, 2)));
        Assert.False(permitted.HasData); // minimum DEFAULT 0 is omitted, maximum absent
        var excluded = seq.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 1)).ReadSequence();
        Assert.Equal("0A420000FFFF0000", Convert.ToHexString(excluded.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 7))));
        Assert.False(seq.HasData);
    }

    [Fact]
    public void PolicyExtensions_Encode_And_Describe()
    {
        var policies = PqcExtensions.CertificatePolicies(
        [
            new PqcCertificatePolicy("1.3.6.1.4.1.99999.1", ["https://example.com/cps"], [new PqcUserNotice("Hello", "Example", [1, 2])]),
            new PqcCertificatePolicy("1.3.6.1.4.1.99999.2"),
        ]);
        var described = string.Join("\n", PqcExtensions.Describe(policies));
        Assert.Contains("1.3.6.1.4.1.99999.1", described);
        Assert.Contains("https://example.com/cps", described);
        Assert.Contains("Hello", described);

        Assert.Throws<ArgumentException>(() => PqcExtensions.PolicyMappings([("2.5.29.32.0", "1.2.3")]));
        Assert.Throws<ArgumentException>(() => PqcExtensions.CertificatePolicies(
            [new PqcCertificatePolicy("1.2.3.4"), new PqcCertificatePolicy("1.2.3.4")]));

        // PolicyConstraints ::= SEQUENCE { requireExplicitPolicy [0] SkipCerts OPTIONAL, inhibitPolicyMapping [1] ... }
        var pc = PqcExtensions.PolicyConstraints(0, 2);
        Assert.Equal("3006800100810102", Convert.ToHexString(pc.RawData));
        Assert.Throws<ArgumentException>(() => PqcExtensions.PolicyConstraints(null, null));

        Assert.Equal("020101", Convert.ToHexString(PqcExtensions.InhibitAnyPolicy(1).RawData));
    }

    [Fact]
    public void Revocation_And_Access_Extensions()
    {
        var aia = PqcExtensions.AuthorityInformationAccess(["http://ocsp.example.com"], ["http://pki.example.com/ca.cer"]);
        Assert.False(aia.Critical);
        var aiaText = string.Join("\n", PqcExtensions.Describe(aia));
        Assert.Contains("OCSP", aiaText);
        Assert.Contains("http://pki.example.com/ca.cer", aiaText);

        var cdp = PqcExtensions.CrlDistributionPoints(
        [
            new PqcCrlDistributionPoint([PqcGeneralName.FromUri("http://pki.example.com/ca.crl")], PqcCrlReasons.KeyCompromise | PqcCrlReasons.CACompromise, null),
        ]);
        var cdpText = string.Join("\n", PqcExtensions.Describe(cdp));
        Assert.Contains("http://pki.example.com/ca.crl", cdpText);
        Assert.Contains("KeyCompromise", cdpText);

        Assert.Equal("0500", Convert.ToHexString(PqcExtensions.OcspNoCheck().RawData));
    }

    [Fact]
    public void PrivateKeyUsagePeriod_And_SubjectDirectoryAttributes()
    {
        var start = new DateTimeOffset(2030, 1, 2, 3, 4, 5, TimeSpan.Zero);
        var pkup = PqcExtensions.PrivateKeyUsagePeriod(start, start.AddDays(30));
        var seq = new AsnReader(pkup.RawData, AsnEncodingRules.DER).ReadSequence();
        Assert.Equal(start, seq.ReadGeneralizedTime(new Asn1Tag(TagClass.ContextSpecific, 0)));
        Assert.Equal(start.AddDays(30), seq.ReadGeneralizedTime(new Asn1Tag(TagClass.ContextSpecific, 1)));
        Assert.Throws<ArgumentException>(() => PqcExtensions.PrivateKeyUsagePeriod(null, null));

        var sda = PqcExtensions.SubjectDirectoryAttributes(
        [
            PqcExtensions.DateOfBirth(new DateOnly(1970, 1, 1)),
            PqcExtensions.CountryOfCitizenship(["US", "CA"]),
        ]);
        Assert.False(sda.Critical);
        var text = string.Join("\n", PqcExtensions.Describe(sda));
        Assert.Contains("1970-01-01", text);
        Assert.Contains("US", text);
        Assert.Contains("CA", text);
    }

    [Theory]
    [InlineData(PqcKeyIdentifierMethod.Sha384Truncated, 20)]
    [InlineData(PqcKeyIdentifierMethod.Sha256Truncated, 20)]
    [InlineData(PqcKeyIdentifierMethod.Sha512Truncated, 20)]
    [InlineData(PqcKeyIdentifierMethod.Sha1, 20)]
    [InlineData(PqcKeyIdentifierMethod.Sha1Short, 8)]
    public void KeyIdentifier_Methods(PqcKeyIdentifierMethod method, int length)
    {
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        byte[] id = PqcExtensions.ComputeKeyIdentifier(keys.PublicKey, method);
        Assert.Equal(length, id.Length);
        if (method == PqcKeyIdentifierMethod.Sha1Short)
        {
            Assert.Equal(0x40, id[0] & 0xF0); // RFC 5280 4.2.1.2 method 2: 0100 followed by the low 60 bits
        }
    }

    // ---------------------------------------------------------------- issued certificates

    [Fact]
    public void Issued_Certificate_Carries_All_Extensions_And_Unique_Ids()
    {
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        var request = new PqcCertificateSigningRequest("CN=Everything", keys)
        {
            SubjectKeyIdentifierMethod = PqcKeyIdentifierMethod.Sha256Truncated,
            AuthorityKeyIdentifierParts = PqcAuthorityKeyIdentifierParts.KeyIdentifier | PqcAuthorityKeyIdentifierParts.IssuerAndSerialNumber,
            SubjectUniqueId = [0xA1, 0xB2],
            IssuerUniqueId = [0x01],
        };
        request.CertificateExtensions.Add(PqcExtensions.SubjectAlternativeName([PqcGeneralName.Dns("everything.example.com")]));
        request.CertificateExtensions.Add(PqcExtensions.IssuerAlternativeName([PqcGeneralName.Email("ca@example.com")]));
        request.CertificateExtensions.Add(PqcExtensions.OcspNoCheck());
        request.CertificateExtensions.Add(PqcExtensions.PrivateKeyUsagePeriod(Now, Now.AddDays(1)));

        using var cert = request.Sign(Root.Value, Now.AddMinutes(-1), Now.AddDays(10));
        using var reloaded = PqcX509Certificate.LoadCertificate(cert.RawData);

        Assert.Equal([0xA1, 0xB2], reloaded.SubjectUniqueId);
        Assert.Equal([0x01], reloaded.IssuerUniqueId);
        Assert.NotNull(reloaded.GetExtension(PqcExtensions.IssuerAltNameOid));
        Assert.NotNull(reloaded.GetExtension(PqcExtensions.OcspNoCheckOid));
        Assert.NotNull(reloaded.GetExtension(PqcExtensions.PrivateKeyUsagePeriodOid));

        var ski = reloaded.GetExtension<X509SubjectKeyIdentifierExtension>()!;
        Assert.Equal(Convert.ToHexString(PqcExtensions.ComputeKeyIdentifier(keys.PublicKey, PqcKeyIdentifierMethod.Sha256Truncated)), ski.SubjectKeyIdentifier);

        var aki = reloaded.GetExtension<X509AuthorityKeyIdentifierExtension>()!;
        Assert.NotNull(aki.KeyIdentifier);
        Assert.Equal(Root.Value.SerialNumberBytes, aki.SerialNumber!.Value.ToArray());
        Assert.Contains("Unique", reloaded.ToString(verbose: true), StringComparison.OrdinalIgnoreCase);
    }

    // ---------------------------------------------------------------- ML-KEM

    public static TheoryData<string> KemAlgorithms => ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];

    private static MLKemAlgorithm Kem(string name) => name switch
    {
        "ML-KEM-512" => MLKemAlgorithm.MLKem512,
        "ML-KEM-768" => MLKemAlgorithm.MLKem768,
        _ => MLKemAlgorithm.MLKem1024,
    };

    [Theory]
    [MemberData(nameof(KemAlgorithms))]
    public void MLKem_Key_Is_Certified_And_Usable(string algorithm)
    {
        using var keys = PqcKeyPair.GenerateMLKem(Kem(algorithm));
        Assert.False(keys.PrivateKey.CanSign);
        Assert.True(keys.PublicKey.IsKeyEncapsulation);
        Assert.Equal(algorithm, keys.PublicKey.AlgorithmName);

        // Cannot sign anything.
        Assert.Throws<InvalidOperationException>(() => keys.PrivateKey.SignData([1, 2, 3]));
        Assert.Throws<InvalidOperationException>(() => new PqcCertificateSigningRequest("CN=x", keys).CreateSigningRequest());
        Assert.Throws<InvalidOperationException>(() => new PqcCertificateSigningRequest("CN=x", keys).SelfSign());

        // The CA certifies the bare public key.
        var request = new PqcCertificateSigningRequest(new X500DistinguishedName("CN=KEM subject"), keys.PublicKey);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyEncipherment, critical: true));
        using var cert = request.Sign(Root.Value, Now.AddMinutes(-1), Now.AddDays(1));
        Assert.Equal(PqcAlgorithms.GetOid(Kem(algorithm)), cert.PublicKey.Oid.Value);

        var chain = new PqcX509CertificateChain();
        chain.ChainPolicy.CustomTrustStore.Add(Root.Value);
        Assert.True(chain.Build(cert), string.Join("\n", chain.ChainStatusMessages));

        // Encapsulate to the certificate, decapsulate with the private key.
        using var encapsulator = cert.PublicKey.CreateMLKem();
        encapsulator.Encapsulate(out byte[] ciphertext, out byte[] secret);
        Assert.Equal(secret, keys.PrivateKey.Decapsulate(ciphertext));

        // PKCS#8, plain and encrypted, and the certificate + key pairing.
        using var plain = PqcPrivateKey.ImportPkcs8PrivateKey(keys.PrivateKey.ExportPkcs8PrivateKey());
        Assert.Equal(secret, plain.Decapsulate(ciphertext));
        using var encrypted = PqcPrivateKey.FromPem(keys.PrivateKey.ExportEncryptedPkcs8PrivateKeyPem("pw"), "pw");
        Assert.Equal(secret, encrypted.Decapsulate(ciphertext));
        Assert.ThrowsAny<CryptographicException>(() => PqcPrivateKey.FromPem(keys.PrivateKey.ExportEncryptedPkcs8PrivateKeyPem("pw"), "wrong"));
        using var withKey = cert.CopyWithPrivateKey(plain);
        Assert.True(withKey.HasPrivateKey);

        var reimported = PqcPublicKey.ImportSubjectPublicKeyInfo(keys.PublicKey.ExportSubjectPublicKeyInfo());
        Assert.Equal(keys.PublicKey, reimported);
    }
}
