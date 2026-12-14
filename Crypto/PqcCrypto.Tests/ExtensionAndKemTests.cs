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

    [Test]
    [Arguments("DNS:www.example.com", PqcGeneralNameType.DnsName, "DNS:www.example.com")]
    [Arguments("email:alice@example.com", PqcGeneralNameType.Rfc822Name, "email:alice@example.com")]
    [Arguments("URI:https://example.com/x", PqcGeneralNameType.Uri, "URI:https://example.com/x")]
    [Arguments("IP:192.0.2.1", PqcGeneralNameType.IPAddress, "IP:192.0.2.1")]
    [Arguments("IP:2001:db8::1", PqcGeneralNameType.IPAddress, "IP:2001:db8::1")]
    [Arguments("RID:1.2.3.4", PqcGeneralNameType.RegisteredId, "RID:1.2.3.4")]
    [Arguments("dirName:CN=Bob, O=Example", PqcGeneralNameType.DirectoryName, "dirName:CN=Bob, O=Example")]
    [Arguments("UPN:alice@corp.example.com", PqcGeneralNameType.OtherName, "UPN:alice@corp.example.com")]
    public async Task GeneralName_Parse_RoundTrips(string text, PqcGeneralNameType type, string expected)
    {
        var name = PqcGeneralName.Parse(text);
        await Assert.That(name.Type).IsEqualTo(type);
        await Assert.That(name.ToString()).IsEqualTo(expected);

        var reread = PqcGeneralName.Read(new AsnReader(name.Encoded.ToArray(), AsnEncodingRules.DER));
        await Assert.That(reread).IsEqualTo(name);
    }

    [Test]
    [Arguments("IP:10.0.0.0/8", "0A000000FF000000")]
    [Arguments("IP:2001:db8::/32", "20010DB8000000000000000000000000FFFFFFFF000000000000000000000000")]
    public async Task GeneralName_Subnet_Only_In_Constraints(string text, string octets)
    {
        var name = PqcGeneralName.Parse(text, allowSubnet: true);
        var reader = new AsnReader(name.Encoded.ToArray(), AsnEncodingRules.DER);
        await Assert.That(Convert.ToHexString(reader.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 7)))).IsEqualTo(octets);
        Assert.Throws<Exception>(() => PqcGeneralName.Parse(text));
    }

    [Test]
    [Arguments("www.example.com")]
    [Arguments("DNS:")]
    [Arguments("IP:not-an-ip")]
    [Arguments("RID:x.y")]
    [Arguments("bogus:value")]
    public void GeneralName_Parse_Rejects(string text) => Assert.Throws<Exception>(() => PqcGeneralName.Parse(text));

    // ---------------------------------------------------------------- extension encodings

    [Test]
    public async Task NameConstraints_Encoding_Is_RFC5280()
    {
        var ext = PqcExtensions.NameConstraints([PqcGeneralName.Dns("example.com")], [PqcGeneralName.IP(IPAddress.Parse("10.66.0.0"), 16)]);
        await Assert.That(ext.Critical).IsTrue();
        await Assert.That(ext.Oid!.Value).IsEqualTo(PqcExtensions.NameConstraintsOid);

        // NameConstraints ::= SEQUENCE { permittedSubtrees [0] GeneralSubtrees OPTIONAL, excludedSubtrees [1] ... }
        var seq = new AsnReader(ext.RawData, AsnEncodingRules.DER).ReadSequence();
        var permitted = seq.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0)).ReadSequence();
        await Assert.That(permitted.ReadCharacterString(UniversalTagNumber.IA5String, new Asn1Tag(TagClass.ContextSpecific, 2))).IsEqualTo("example.com");
        await Assert.That(permitted.HasData).IsFalse(); // minimum DEFAULT 0 is omitted, maximum absent
        var excluded = seq.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 1)).ReadSequence();
        await Assert.That(Convert.ToHexString(excluded.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 7)))).IsEqualTo("0A420000FFFF0000");
        await Assert.That(seq.HasData).IsFalse();
    }

    [Test]
    public async Task PolicyExtensions_Encode_And_Describe()
    {
        var policies = PqcExtensions.CertificatePolicies(
        [
            new PqcCertificatePolicy("1.3.6.1.4.1.99999.1", ["https://example.com/cps"], [new PqcUserNotice("Hello", "Example", [1, 2])]),
            new PqcCertificatePolicy("1.3.6.1.4.1.99999.2"),
        ]);
        var described = string.Join("\n", PqcExtensions.Describe(policies));
        await Assert.That(described).Contains("1.3.6.1.4.1.99999.1");
        await Assert.That(described).Contains("https://example.com/cps");
        await Assert.That(described).Contains("Hello");

        Assert.ThrowsExactly<ArgumentException>(() => PqcExtensions.PolicyMappings([("2.5.29.32.0", "1.2.3")]));
        Assert.ThrowsExactly<ArgumentException>(() => PqcExtensions.CertificatePolicies(
            [new PqcCertificatePolicy("1.2.3.4"), new PqcCertificatePolicy("1.2.3.4")]));

        // PolicyConstraints ::= SEQUENCE { requireExplicitPolicy [0] SkipCerts OPTIONAL, inhibitPolicyMapping [1] ... }
        var pc = PqcExtensions.PolicyConstraints(0, 2);
        await Assert.That(Convert.ToHexString(pc.RawData)).IsEqualTo("3006800100810102");
        Assert.ThrowsExactly<ArgumentException>(() => PqcExtensions.PolicyConstraints(null, null));

        await Assert.That(Convert.ToHexString(PqcExtensions.InhibitAnyPolicy(1).RawData)).IsEqualTo("020101");
    }

    [Test]
    public async Task Revocation_And_Access_Extensions()
    {
        var aia = PqcExtensions.AuthorityInformationAccess(["http://ocsp.example.com"], ["http://pki.example.com/ca.cer"]);
        await Assert.That(aia.Critical).IsFalse();
        var aiaText = string.Join("\n", PqcExtensions.Describe(aia));
        await Assert.That(aiaText).Contains("OCSP");
        await Assert.That(aiaText).Contains("http://pki.example.com/ca.cer");

        var cdp = PqcExtensions.CrlDistributionPoints(
        [
            new PqcCrlDistributionPoint([PqcGeneralName.FromUri("http://pki.example.com/ca.crl")], PqcCrlReasons.KeyCompromise | PqcCrlReasons.CACompromise, null),
        ]);
        var cdpText = string.Join("\n", PqcExtensions.Describe(cdp));
        await Assert.That(cdpText).Contains("http://pki.example.com/ca.crl");
        await Assert.That(cdpText).Contains("KeyCompromise");

        await Assert.That(Convert.ToHexString(PqcExtensions.OcspNoCheck().RawData)).IsEqualTo("0500");
    }

    [Test]
    public async Task PrivateKeyUsagePeriod_And_SubjectDirectoryAttributes()
    {
        var start = new DateTimeOffset(2030, 1, 2, 3, 4, 5, TimeSpan.Zero);
        var pkup = PqcExtensions.PrivateKeyUsagePeriod(start, start.AddDays(30));
        var seq = new AsnReader(pkup.RawData, AsnEncodingRules.DER).ReadSequence();
        await Assert.That(seq.ReadGeneralizedTime(new Asn1Tag(TagClass.ContextSpecific, 0))).IsEqualTo(start);
        await Assert.That(seq.ReadGeneralizedTime(new Asn1Tag(TagClass.ContextSpecific, 1))).IsEqualTo(start.AddDays(30));
        Assert.ThrowsExactly<ArgumentException>(() => PqcExtensions.PrivateKeyUsagePeriod(null, null));

        var sda = PqcExtensions.SubjectDirectoryAttributes(
        [
            PqcExtensions.DateOfBirth(new DateOnly(1970, 1, 1)),
            PqcExtensions.CountryOfCitizenship(["US", "CA"]),
        ]);
        await Assert.That(sda.Critical).IsFalse();
        var text = string.Join("\n", PqcExtensions.Describe(sda));
        await Assert.That(text).Contains("1970-01-01");
        await Assert.That(text).Contains("US");
        await Assert.That(text).Contains("CA");
    }

    [Test]
    [Arguments(PqcKeyIdentifierMethod.Sha384Truncated, 20)]
    [Arguments(PqcKeyIdentifierMethod.Sha256Truncated, 20)]
    [Arguments(PqcKeyIdentifierMethod.Sha512Truncated, 20)]
    [Arguments(PqcKeyIdentifierMethod.Sha1, 20)]
    [Arguments(PqcKeyIdentifierMethod.Sha1Short, 8)]
    public async Task KeyIdentifier_Methods(PqcKeyIdentifierMethod method, int length)
    {
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        byte[] id = PqcExtensions.ComputeKeyIdentifier(keys.PublicKey, method);
        await Assert.That(id.Length).IsEqualTo(length);
        if (method == PqcKeyIdentifierMethod.Sha1Short)
        {
            await Assert.That(id[0] & 0xF0).IsEqualTo(0x40); // RFC 5280 4.2.1.2 method 2: 0100 followed by the low 60 bits
        }
    }

    // ---------------------------------------------------------------- issued certificates

    [Test]
    public async Task Issued_Certificate_Carries_All_Extensions_And_Unique_Ids()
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

        await Assert.That(reloaded.SubjectUniqueId).IsEquivalentTo(new byte[] { 0xA1, 0xB2 }, CollectionOrdering.Matching);
        await Assert.That(reloaded.IssuerUniqueId).IsEquivalentTo(new byte[] { 0x01 }, CollectionOrdering.Matching);
        await Assert.That(reloaded.GetExtension(PqcExtensions.IssuerAltNameOid)).IsNotNull();
        await Assert.That(reloaded.GetExtension(PqcExtensions.OcspNoCheckOid)).IsNotNull();
        await Assert.That(reloaded.GetExtension(PqcExtensions.PrivateKeyUsagePeriodOid)).IsNotNull();

        var ski = reloaded.GetExtension<X509SubjectKeyIdentifierExtension>()!;
        await Assert.That(ski.SubjectKeyIdentifier).IsEqualTo(Convert.ToHexString(PqcExtensions.ComputeKeyIdentifier(keys.PublicKey, PqcKeyIdentifierMethod.Sha256Truncated)));

        var aki = reloaded.GetExtension<X509AuthorityKeyIdentifierExtension>()!;
        await Assert.That(aki.KeyIdentifier).IsNotNull();
        await Assert.That(aki.SerialNumber!.Value.ToArray()).IsEquivalentTo(Root.Value.SerialNumberBytes, CollectionOrdering.Matching);
        await Assert.That(reloaded.ToString(verbose: true)).Contains("Unique", StringComparison.OrdinalIgnoreCase);
    }

    // ---------------------------------------------------------------- ML-KEM

    public static IEnumerable<string> KemAlgorithms() => ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];

    private static MLKemAlgorithm Kem(string name) => name switch
    {
        "ML-KEM-512" => MLKemAlgorithm.MLKem512,
        "ML-KEM-768" => MLKemAlgorithm.MLKem768,
        _ => MLKemAlgorithm.MLKem1024,
    };

    [Test]
    [MethodDataSource(nameof(KemAlgorithms))]
    public async Task MLKem_Key_Is_Certified_And_Usable(string algorithm)
    {
        using var keys = PqcKeyPair.GenerateMLKem(Kem(algorithm));
        await Assert.That(keys.PrivateKey.CanSign).IsFalse();
        await Assert.That(keys.PublicKey.IsKeyEncapsulation).IsTrue();
        await Assert.That(keys.PublicKey.AlgorithmName).IsEqualTo(algorithm);

        // Cannot sign anything.
        Assert.ThrowsExactly<InvalidOperationException>(() => keys.PrivateKey.SignData([1, 2, 3]));
        Assert.ThrowsExactly<InvalidOperationException>(() => new PqcCertificateSigningRequest("CN=x", keys).CreateSigningRequest());
        Assert.ThrowsExactly<InvalidOperationException>(() => new PqcCertificateSigningRequest("CN=x", keys).SelfSign());

        // The CA certifies the bare public key.
        var request = new PqcCertificateSigningRequest(new X500DistinguishedName("CN=KEM subject"), keys.PublicKey);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyEncipherment, critical: true));
        using var cert = request.Sign(Root.Value, Now.AddMinutes(-1), Now.AddDays(1));
        await Assert.That(cert.PublicKey.Oid.Value).IsEqualTo(PqcAlgorithms.GetOid(Kem(algorithm)));

        var chain = new PqcX509CertificateChain();
        chain.ChainPolicy.CustomTrustStore.Add(Root.Value);
        await Assert.That(chain.Build(cert)).IsTrue().Because(string.Join("\n", chain.ChainStatusMessages));

        // Encapsulate to the certificate, decapsulate with the private key.
        using var encapsulator = cert.PublicKey.CreateMLKem();
        encapsulator.Encapsulate(out byte[] ciphertext, out byte[] secret);
        await Assert.That(keys.PrivateKey.Decapsulate(ciphertext)).IsEquivalentTo(secret, CollectionOrdering.Matching);

        // PKCS#8, plain and encrypted, and the certificate + key pairing.
        using var plain = PqcPrivateKey.ImportPkcs8PrivateKey(keys.PrivateKey.ExportPkcs8PrivateKey());
        await Assert.That(plain.Decapsulate(ciphertext)).IsEquivalentTo(secret, CollectionOrdering.Matching);
        using var encrypted = PqcPrivateKey.FromPem(keys.PrivateKey.ExportEncryptedPkcs8PrivateKeyPem("pw"), "pw");
        await Assert.That(encrypted.Decapsulate(ciphertext)).IsEquivalentTo(secret, CollectionOrdering.Matching);
        Assert.Throws<CryptographicException>(() => PqcPrivateKey.FromPem(keys.PrivateKey.ExportEncryptedPkcs8PrivateKeyPem("pw"), "wrong"));
        using var withKey = cert.CopyWithPrivateKey(plain);
        await Assert.That(withKey.HasPrivateKey).IsTrue();

        var reimported = PqcPublicKey.ImportSubjectPublicKeyInfo(keys.PublicKey.ExportSubjectPublicKeyInfo());
        await Assert.That(reimported).IsEqualTo(keys.PublicKey);
    }
}
