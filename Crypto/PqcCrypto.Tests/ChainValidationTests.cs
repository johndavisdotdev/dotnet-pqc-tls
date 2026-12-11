using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PqcCrypto.SQISign;

namespace PqcCrypto.Tests;

/// <summary>RFC 5280 6.1 name-constraints and certificate-policy processing in <see cref="PqcX509CertificateChain"/>.</summary>
public class ChainValidationTests
{
    private const string AnyPolicy = "2.5.29.32.0";
    private const string P1 = "1.3.6.1.4.1.55555.1.1";
    private const string P2 = "1.3.6.1.4.1.55555.1.2";
    private const string UpnOid = "1.3.6.1.4.1.311.20.2.3";

    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    /// <summary>
    /// The trust anchor shared by every test. It carries a critical certificatePolicies (anyPolicy) extension, which must
    /// be understood; as an anchor its policies and constraints are not processed.
    /// </summary>
    private static readonly Lazy<PqcX509Certificate> SharedRoot = new(() =>
    {
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        return new PqcCertificateSigningRequest("CN=Chain Test Root, O=PqcCrypto", keys)
            .AsCertificateAuthority()
            .WithExtension(CertificatePolicies(AnyPolicy))
            .SelfSign(Now.AddMinutes(-10), Now.AddYears(5));
    });

    /// <summary>One key pair for all end-entity certificates (only the CAs' keys need to differ).</summary>
    private static readonly Lazy<PqcKeyPair> LeafKeys = new(() => PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I));

    private static PqcX509Certificate Root => SharedRoot.Value;

    // ---------------------------------------------------------------- name constraints

    [Fact]
    public void Dns_Permitted_Subtree_Accepts_And_Rejects_Leaf_San()
    {
        var ca = CreateCa(Root, "CN=Example CA", NameConstraints([Dns("example.com")]));
        var good = CreateLeaf(ca, "CN=www", San(b => b.AddDnsName("www.Example.COM")));
        var apex = CreateLeaf(ca, "CN=apex", San(b => b.AddDnsName("example.com")));
        var bad = CreateLeaf(ca, "CN=evil", San(b => b.AddDnsName("www.example.com.evil.test")));

        var chain = CreateChain(ca);
        Assert.True(chain.Build(good), Messages(chain));
        Assert.Empty(chain.ValidPolicies); // no policies anywhere: valid, but for no policy
        Assert.True(chain.Build(apex), Messages(chain));

        Assert.False(chain.Build(bad));
        Assert.Equal(X509ChainStatusFlags.HasNotPermittedNameConstraint, chain.ChainElements[0].Status);
        Assert.Equal(X509ChainStatusFlags.NoError, chain.ChainElements[1].Status);
        Assert.Contains(chain.ChainStatusMessages, m => m.Contains("www.example.com.evil.test"));

        // The usual X509VerificationFlags switch tolerates it.
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.IgnoreInvalidName;
        Assert.True(chain.Build(bad));
    }

    [Fact]
    public void Excluded_Subtree_Beats_Permitted()
    {
        var ca = CreateCa(Root, "CN=Excluding CA", NameConstraints([Dns("example.com")], [Dns(".corp.example.com")]));
        var allowed = CreateLeaf(ca, "CN=a", San(b => b.AddDnsName("corp.example.com"))); // ".corp" excludes subdomains only
        var excluded = CreateLeaf(ca, "CN=b", San(b => b.AddDnsName("db.corp.example.com")));

        var chain = CreateChain(ca);
        Assert.True(chain.Build(allowed), Messages(chain));
        Assert.False(chain.Build(excluded));
        Assert.Equal(X509ChainStatusFlags.HasExcludedNameConstraint, chain.ChainElements[0].Status);
    }

    [Fact]
    public void IPv4_Constraint()
    {
        var ca = CreateCa(Root, "CN=IP CA", NameConstraints([Ip("192.168.0.0/16")], [Ip("192.168.66.0/24")]));
        var inside = CreateLeaf(ca, "CN=in", San(b => b.AddIpAddress(IPAddress.Parse("192.168.1.5"))));
        var outside = CreateLeaf(ca, "CN=out", San(b => b.AddIpAddress(IPAddress.Parse("10.0.0.1"))));
        var excluded = CreateLeaf(ca, "CN=ex", San(b => b.AddIpAddress(IPAddress.Parse("192.168.66.7"))));
        var v6 = CreateLeaf(ca, "CN=v6", San(b => b.AddIpAddress(IPAddress.Parse("fd00::1"))));

        var chain = CreateChain(ca);
        Assert.True(chain.Build(inside), Messages(chain));
        Assert.False(chain.Build(outside));
        Assert.Equal(X509ChainStatusFlags.HasNotPermittedNameConstraint, chain.ChainElements[0].Status);
        Assert.False(chain.Build(excluded));
        Assert.Equal(X509ChainStatusFlags.HasExcludedNameConstraint, chain.ChainElements[0].Status);

        // An IPv6 address never matches an IPv4 subtree, so it is outside the permitted set.
        Assert.False(chain.Build(v6));
        Assert.Equal(X509ChainStatusFlags.HasNotPermittedNameConstraint, chain.ChainElements[0].Status);
    }

    [Fact]
    public void DirectoryName_Constraint_On_Subject()
    {
        var ca = CreateCa(Root, "CN=DN CA", NameConstraints([Dn("O=Good Org, C=US")]));
        var good = CreateLeaf(ca, "CN=alice, OU=Eng, O=Good Org, C=US");
        var bad = CreateLeaf(ca, "CN=mallory, O=Evil Org, C=US");

        var chain = CreateChain(ca);
        Assert.True(chain.Build(good), Messages(chain));
        Assert.False(chain.Build(bad));
        Assert.Equal(X509ChainStatusFlags.HasNotPermittedNameConstraint, chain.ChainElements[0].Status);
        Assert.Contains(chain.ChainStatusMessages, m => m.Contains("directoryName"));
    }

    [Fact]
    public void Email_In_Subject_Dn_Is_Checked_When_San_Has_None()
    {
        var ca = CreateCa(Root, "CN=Mail CA", NameConstraints([Email("example.com")]));
        var good = CreateLeaf(ca, "E=alice@example.com, CN=Alice");
        var bad = CreateLeaf(ca, "E=mallory@evil.test, CN=Mallory");

        // With an rfc822Name in the SAN, the subject's emailAddress is not used (RFC 5280 4.2.1.10).
        var sanWins = CreateLeaf(ca, "E=legacy@evil.test, CN=Bob", San(b => b.AddEmailAddress("bob@example.com")));
        var sanBad = CreateLeaf(ca, "CN=Eve", San(b => b.AddEmailAddress("eve@sub.example.com")));

        var chain = CreateChain(ca);
        Assert.True(chain.Build(good), Messages(chain));
        Assert.True(chain.Build(sanWins), Messages(chain));

        Assert.False(chain.Build(bad));
        Assert.Equal(X509ChainStatusFlags.HasNotPermittedNameConstraint, chain.ChainElements[0].Status);
        Assert.Contains(chain.ChainStatusMessages, m => m.Contains("mallory@evil.test"));

        // A host constraint does not cover subdomains for rfc822Name.
        Assert.False(chain.Build(sanBad));
    }

    [Fact]
    public void Permitted_Subtrees_Intersect_Across_Two_CAs()
    {
        var upper = CreateCa(Root, "CN=Upper CA", NameConstraints([Dns("example.com"), Dns("other.test")]));
        var lower = CreateCa(upper, "CN=Lower CA", NameConstraints([Dns("a.example.com"), Dns("unrelated.test")], [Dns("x.a.example.com")]));
        var good = CreateLeaf(lower, "CN=1", San(b => b.AddDnsName("host.a.example.com")));
        var notInLower = CreateLeaf(lower, "CN=2", San(b => b.AddDnsName("b.example.com")));
        var notInUpper = CreateLeaf(lower, "CN=3", San(b => b.AddDnsName("www.unrelated.test")));
        var excludedByLower = CreateLeaf(lower, "CN=4", San(b => b.AddDnsName("x.a.example.com")));

        var chain = CreateChain(upper, lower);
        Assert.True(chain.Build(good), Messages(chain));
        Assert.Equal(4, chain.ChainElements.Count);

        foreach (var leaf in new[] { notInLower, notInUpper })
        {
            Assert.False(chain.Build(leaf));
            Assert.Equal(X509ChainStatusFlags.HasNotPermittedNameConstraint, chain.ChainElements[0].Status);
        }

        Assert.False(chain.Build(excludedByLower));
        Assert.Equal(X509ChainStatusFlags.HasExcludedNameConstraint, chain.ChainElements[0].Status);
    }

    [Fact]
    public void Self_Issued_Intermediate_Is_Exempt_But_Others_Are_Not()
    {
        var ca = CreateCa(Root, "CN=Rollover CA", NameConstraints([Dns("example.com")]));

        // A key-rollover certificate: same subject and issuer name, signed by the old key. Its own name is outside the
        // permitted subtree, but self-issued intermediates are not checked (6.1.3 (b)).
        var rollover = CreateCa(ca, "CN=Rollover CA", San(b => b.AddDnsName("ca.elsewhere.test")));
        Assert.True(rollover.IsSelfIssued);
        Assert.False(rollover.IsSelfSigned);
        var leaf = CreateLeaf(rollover, "CN=www", San(b => b.AddDnsName("www.example.com")));

        var chain = CreateChain(ca, rollover);
        Assert.True(chain.Build(leaf), Messages(chain));
        Assert.Equal([leaf, rollover, ca, Root], chain.Certificates.ToList());

        // The constraints still bind the leaf below the self-issued certificate.
        var badLeaf = CreateLeaf(rollover, "CN=bad", San(b => b.AddDnsName("www.elsewhere.test")));
        Assert.False(chain.Build(badLeaf));
        Assert.Equal(X509ChainStatusFlags.HasNotPermittedNameConstraint, chain.ChainElements[0].Status);

        // The same SAN on an ordinary (not self-issued) sub-CA is checked.
        var sub = CreateCa(ca, "CN=Sub CA", San(b => b.AddDnsName("ca.elsewhere.test")));
        var subLeaf = CreateLeaf(sub, "CN=www", San(b => b.AddDnsName("www.example.com")));
        var subChain = CreateChain(ca, sub);
        Assert.False(subChain.Build(subLeaf));
        Assert.Equal(X509ChainStatusFlags.NoError, subChain.ChainElements[0].Status);
        Assert.Equal(X509ChainStatusFlags.HasNotPermittedNameConstraint, subChain.ChainElements[1].Status);
    }

    [Fact]
    public void Unsupported_Name_Type_In_Constraint_Rejects_Certificates_With_That_Type()
    {
        var ca = CreateCa(Root, "CN=UPN CA", NameConstraints(null, [Upn("admin@example.com")]));
        var withUpn = CreateLeaf(ca, "CN=bob", San(b => b.AddUserPrincipalName("bob@example.com")));
        var withoutUpn = CreateLeaf(ca, "CN=web", San(b => b.AddDnsName("web.example.com")));

        var chain = CreateChain(ca);
        Assert.True(chain.Build(withoutUpn), Messages(chain));
        Assert.False(chain.Build(withUpn));
        Assert.Equal(X509ChainStatusFlags.HasNotSupportedNameConstraint, chain.ChainElements[0].Status);
        Assert.Contains(chain.ChainStatusMessages, m => m.Contains("otherName"));
    }

    [Fact]
    public void Malformed_Name_Constraints_Are_Rejected()
    {
        // GeneralSubtree with maximum [1] present: forbidden by RFC 5280 4.2.1.10.
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
        using (writer.PushSequence())
        {
            WriteGeneralName(writer, Dns("example.com"));
            writer.WriteInteger(3, new Asn1Tag(TagClass.ContextSpecific, 1));
        }

        byte[] withMaximum = writer.Encode();
        Assert.False(ChainNameConstraints.TryParse(withMaximum, out _, out string? error));
        Assert.Contains("maximum", error);

        // An empty NameConstraints sequence and a bad iPAddress length are invalid too.
        Assert.False(ChainNameConstraints.TryParse([0x30, 0x00], out _, out _));
        Assert.False(ChainNameConstraints.TryParse(NameConstraints([new GeneralNameSpec(7, new byte[] { 10, 0, 0, 0 })]).RawData, out _, out _));
        Assert.True(ChainNameConstraints.TryParse(NameConstraints([Dns("example.com")], [Ip("10.0.0.0/8")]).RawData, out var parsed, out _));
        Assert.Single(parsed.Permitted!);
        Assert.Single(parsed.Excluded);

        // In a certificate, the CA element is flagged and the chain fails.
        var ca = CreateCa(Root, "CN=Bad NC CA", new X509Extension(ChainNameConstraints.NameConstraintsOid, withMaximum, critical: true));
        var leaf = CreateLeaf(ca, "CN=x");
        var chain = CreateChain(ca);
        Assert.False(chain.Build(leaf));
        Assert.Equal(X509ChainStatusFlags.InvalidNameConstraints, chain.ChainElements[1].Status);
    }

    [Fact]
    public void Name_Matching_Rules()
    {
        // dNSName: case-insensitive; no leading dot = domain and subdomains; leading dot = subdomains only.
        Assert.True(ChainNameConstraints.DnsMatches("example.com", "EXAMPLE.com"));
        Assert.True(ChainNameConstraints.DnsMatches("example.com", "a.b.example.com"));
        Assert.False(ChainNameConstraints.DnsMatches("example.com", "badexample.com"));
        Assert.False(ChainNameConstraints.DnsMatches(".example.com", "example.com"));
        Assert.True(ChainNameConstraints.DnsMatches(".example.com", "www.example.com"));
        Assert.True(ChainNameConstraints.DnsMatches("", "anything.test"));

        // rfc822Name: mailbox, host, or ".domain".
        Assert.True(ChainNameConstraints.Rfc822Matches("alice@example.com", "alice@EXAMPLE.com"));
        Assert.False(ChainNameConstraints.Rfc822Matches("alice@example.com", "bob@example.com"));
        Assert.True(ChainNameConstraints.Rfc822Matches("example.com", "bob@example.com"));
        Assert.False(ChainNameConstraints.Rfc822Matches("example.com", "bob@mail.example.com"));
        Assert.True(ChainNameConstraints.Rfc822Matches(".example.com", "bob@mail.example.com"));
        Assert.False(ChainNameConstraints.Rfc822Matches(".example.com", "bob@example.com"));
        Assert.False(ChainNameConstraints.Rfc822Matches("example.com", "not-a-mailbox"));

        // uniformResourceIdentifier: by host; a host-only constraint does not cover subdomains (4.2.1.10).
        Assert.True(ChainNameConstraints.TryGetUriHost("https://user@Host.Example.com:8443/path?q", out string host));
        Assert.Equal("host.example.com", host);
        Assert.True(ChainNameConstraints.UriHostMatches(".example.com", host));
        Assert.False(ChainNameConstraints.UriHostMatches("example.com", host));
        Assert.True(ChainNameConstraints.UriHostMatches("host.example.com", host));
        Assert.False(ChainNameConstraints.TryGetUriHost("https://192.0.2.1/", out _));
        Assert.False(ChainNameConstraints.TryGetUriHost("urn:isbn:123", out _));

        // iPAddress: address and mask, same family only.
        byte[] v6 = Ip("2001:db8::/32").Value as byte[] ?? throw new InvalidOperationException();
        Assert.True(ChainNameConstraints.IPAddressMatches(v6, IPAddress.Parse("2001:db8:1::5").GetAddressBytes()));
        Assert.False(ChainNameConstraints.IPAddressMatches(v6, IPAddress.Parse("2001:db9::5").GetAddressBytes()));
        Assert.False(ChainNameConstraints.IPAddressMatches(v6, IPAddress.Parse("32.1.13.184").GetAddressBytes()));

        // directoryName: RDN prefix.
        byte[] org = new X500DistinguishedName("O=Org, C=US").RawData;
        Assert.True(ChainNameConstraints.DirectoryNameMatches(org, new X500DistinguishedName("CN=x, O=Org, C=US").RawData));
        Assert.False(ChainNameConstraints.DirectoryNameMatches(org, new X500DistinguishedName("CN=x, O=Org2, C=US").RawData));
        Assert.False(ChainNameConstraints.DirectoryNameMatches(org, new X500DistinguishedName("C=US").RawData));
        Assert.True(ChainNameConstraints.DirectoryNameMatches(new X500DistinguishedName("").RawData, org));
    }

    // ---------------------------------------------------------------- certificate policies

    [Fact]
    public void Critical_Certificate_Policies_On_Every_Cert_Yield_Valid_Policies()
    {
        var ca = CreateCa(Root, "CN=Policy CA", CertificatePolicies(P1, P2));
        var leaf = CreateLeaf(ca, "CN=leaf", CertificatePolicies(P1));
        Assert.All(new[] { Root, ca, leaf }, c => Assert.True(c.GetExtension(ChainPolicyProcessing.CertificatePoliciesOid)!.Critical));

        var chain = CreateChain(ca);
        Assert.True(chain.Build(leaf), Messages(chain));
        Assert.Equal([P1], chain.ValidPolicies);

        // The user's acceptable set intersects the result.
        var explicitP1 = CreateChain(policy => { policy.CertificatePolicy.Add(new Oid(P1)); policy.RequireExplicitPolicy = true; }, ca);
        Assert.True(explicitP1.Build(leaf), Messages(explicitP1));
        Assert.Equal([P1], explicitP1.ValidPolicies);

        var explicitP2 = CreateChain(policy => { policy.CertificatePolicy.Add(new Oid(P2)); policy.RequireExplicitPolicy = true; }, ca);
        Assert.False(explicitP2.Build(leaf));
        Assert.Empty(explicitP2.ValidPolicies);
        Assert.Equal(X509ChainStatusFlags.NoIssuanceChainPolicy, explicitP2.ChainElements[0].Status);

        // Without RequireExplicitPolicy a mismatch is not an error, just an empty result.
        var lenientP2 = CreateChain(policy => policy.CertificatePolicy.Add(new Oid(P2)), ca);
        Assert.True(lenientP2.Build(leaf), Messages(lenientP2));
        Assert.Empty(lenientP2.ValidPolicies);
    }

    [Fact]
    public void RequireExplicitPolicy_Zero_On_Intermediate_Rejects_Leaf_Without_Policies()
    {
        var ca = CreateCa(Root, "CN=Explicit CA", CertificatePolicies(P1), PolicyConstraints(requireExplicitPolicy: 0, inhibitPolicyMapping: null));
        var noPolicies = CreateLeaf(ca, "CN=none");
        var withPolicy = CreateLeaf(ca, "CN=p1", CertificatePolicies(P1));

        var chain = CreateChain(ca);
        Assert.False(chain.Build(noPolicies));
        Assert.Equal(X509ChainStatusFlags.NoIssuanceChainPolicy, chain.ChainElements[0].Status);
        Assert.Equal(X509ChainStatusFlags.NoError, chain.ChainElements[1].Status);

        Assert.True(chain.Build(withPolicy), Messages(chain));
        Assert.Equal([P1], chain.ValidPolicies);

        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.IgnoreInvalidPolicy;
        Assert.True(chain.Build(noPolicies));
    }

    [Fact]
    public void Policy_Mapping_And_Its_Inhibition()
    {
        // The CA asserts P1 (its issuer's domain) and maps it to P2 (its subjects' domain).
        var mappingCa = CreateCa(Root, "CN=Mapping CA", CertificatePolicies(P1), PolicyMappings((P1, P2)));
        var leaf = CreateLeaf(mappingCa, "CN=mapped", CertificatePolicies(P2));

        static void RequireP1(PqcX509ChainPolicy policy)
        {
            policy.CertificatePolicy.Add(new Oid(P1));
            policy.RequireExplicitPolicy = true;
        }

        var chain = CreateChain(RequireP1, mappingCa);
        Assert.True(chain.Build(leaf), Messages(chain));
        Assert.Equal([P1], chain.ValidPolicies); // reported in the anchor's domain

        // initial-policy-mapping-inhibit: the mapped node is deleted, so nothing is valid for P1.
        var inhibited = CreateChain(policy => { RequireP1(policy); policy.InhibitPolicyMapping = true; }, mappingCa);
        Assert.False(inhibited.Build(leaf));
        Assert.Equal(X509ChainStatusFlags.NoIssuanceChainPolicy, inhibited.ChainElements[0].Status);

        // policyConstraints inhibitPolicyMapping = 0 on a CA above the mapping CA has the same effect.
        var upper = CreateCa(Root, "CN=No Mapping CA", CertificatePolicies(P1), PolicyConstraints(requireExplicitPolicy: null, inhibitPolicyMapping: 0));
        var lowerMapping = CreateCa(upper, "CN=Lower Mapping CA", CertificatePolicies(P1), PolicyMappings((P1, P2)));
        var lowerLeaf = CreateLeaf(lowerMapping, "CN=mapped2", CertificatePolicies(P2));
        var byExtension = CreateChain(RequireP1, upper, lowerMapping);
        Assert.False(byExtension.Build(lowerLeaf));
        Assert.Equal(X509ChainStatusFlags.NoIssuanceChainPolicy, byExtension.ChainElements[0].Status);
    }

    [Fact]
    public void InhibitAnyPolicy_Blocks_AnyPolicy_In_Leaf()
    {
        var inhibiting = CreateCa(Root, "CN=Inhibit CA", CertificatePolicies(AnyPolicy), InhibitAnyPolicy(0));
        var permissive = CreateCa(Root, "CN=AnyPolicy CA", CertificatePolicies(AnyPolicy));
        var leafUnderInhibiting = CreateLeaf(inhibiting, "CN=any1", CertificatePolicies(AnyPolicy));
        var leafUnderPermissive = CreateLeaf(permissive, "CN=any2", CertificatePolicies(AnyPolicy));

        // Control: anyPolicy throughout is valid for anyPolicy, and satisfies a specific initial policy.
        var control = CreateChain(permissive);
        Assert.True(control.Build(leafUnderPermissive), Messages(control));
        Assert.Equal([AnyPolicy], control.ValidPolicies);
        var controlP1 = CreateChain(policy => { policy.CertificatePolicy.Add(new Oid(P1)); policy.RequireExplicitPolicy = true; }, permissive);
        Assert.True(controlP1.Build(leafUnderPermissive), Messages(controlP1));
        Assert.Equal([P1], controlP1.ValidPolicies);

        // inhibitAnyPolicy SkipCerts 0: the leaf's anyPolicy no longer matches anything.
        var chain = CreateChain(inhibiting);
        Assert.True(chain.Build(leafUnderInhibiting), Messages(chain));
        Assert.Empty(chain.ValidPolicies);

        var strict = CreateChain(policy => policy.RequireExplicitPolicy = true, inhibiting);
        Assert.False(strict.Build(leafUnderInhibiting));
        Assert.Equal(X509ChainStatusFlags.NoIssuanceChainPolicy, strict.ChainElements[0].Status);

        // The initial input inhibits anyPolicy from the start, even in the permissive CA.
        var inhibitedByInput = CreateChain(policy => { policy.InhibitAnyPolicy = true; policy.RequireExplicitPolicy = true; }, permissive);
        Assert.False(inhibitedByInput.Build(leafUnderPermissive));
        Assert.Equal(X509ChainStatusFlags.NoIssuanceChainPolicy, inhibitedByInput.ChainElements[1].Status);
    }

    [Fact]
    public void Mapping_AnyPolicy_Is_Rejected()
    {
        var ca = CreateCa(Root, "CN=Bad Mapping CA", CertificatePolicies(P1), PolicyMappings((AnyPolicy, P2)));
        var leaf = CreateLeaf(ca, "CN=x", CertificatePolicies(P2));

        var chain = CreateChain(ca);
        Assert.False(chain.Build(leaf));
        Assert.Equal(X509ChainStatusFlags.InvalidPolicyConstraints, chain.ChainElements[1].Status);
        Assert.Contains(chain.ChainStatusMessages, m => m.Contains("anyPolicy"));
    }

    [Fact]
    public void Certificate_Policies_Parser_Skips_Qualifiers_And_Rejects_Duplicates()
    {
        byte[] value = CertificatePolicies(P1, AnyPolicy).RawData;
        Assert.Equal([P1, AnyPolicy], ChainPolicyProcessing.ParseCertificatePolicies(value));

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            foreach (string policy in new[] { P1, P1 })
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(policy);
                }
            }
        }

        Assert.Throws<AsnContentException>(() => ChainPolicyProcessing.ParseCertificatePolicies(writer.Encode()));
    }

    // ---------------------------------------------------------------- helpers: certificates and chains

    private static PqcX509Certificate CreateCa(PqcX509Certificate issuer, string name, params X509Extension[] extensions)
    {
        using var keys = PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        var request = new PqcCertificateSigningRequest(name, keys).AsCertificateAuthority();
        foreach (var extension in extensions)
        {
            request.WithExtension(extension);
        }

        return request.Sign(issuer).CopyWithPrivateKey(keys.PrivateKey);
    }

    private static PqcX509Certificate CreateLeaf(PqcX509Certificate issuer, string name, params X509Extension[] extensions)
    {
        var request = new PqcCertificateSigningRequest(name, LeafKeys.Value).AsEndEntity();
        foreach (var extension in extensions)
        {
            request.WithExtension(extension);
        }

        return request.Sign(issuer);
    }

    private static PqcX509CertificateChain CreateChain(params PqcX509Certificate[] intermediates) => CreateChain(null, intermediates);

    private static PqcX509CertificateChain CreateChain(Action<PqcX509ChainPolicy>? configure, params PqcX509Certificate[] intermediates)
    {
        var chain = new PqcX509CertificateChain();
        chain.ChainPolicy.CustomTrustStore.Add(Root);
        foreach (var intermediate in intermediates)
        {
            chain.ChainPolicy.ExtraStore.Add(intermediate);
        }

        configure?.Invoke(chain.ChainPolicy);
        return chain;
    }

    private static string Messages(PqcX509CertificateChain chain) => string.Join("\n", chain.ChainStatusMessages);

    private static X509Extension San(Action<SubjectAlternativeNameBuilder> build)
    {
        var builder = new SubjectAlternativeNameBuilder();
        build(builder);
        return builder.Build();
    }

    // ---------------------------------------------------------------- helpers: DER encoders for the extensions

    /// <summary>A GeneralName to encode: <paramref name="Tag"/> is the context-specific CHOICE tag (RFC 5280 4.2.1.6).</summary>
    private sealed record GeneralNameSpec(int Tag, object Value);

    private static GeneralNameSpec Dns(string name) => new(2, name);

    private static GeneralNameSpec Email(string name) => new(1, name);

    private static GeneralNameSpec Dn(string name) => new(4, new X500DistinguishedName(name).RawData);

    private static GeneralNameSpec Upn(string name) => new(0, name);

    /// <summary>An iPAddress constraint from CIDR notation: the address followed by the mask.</summary>
    private static GeneralNameSpec Ip(string cidr)
    {
        string[] parts = cidr.Split('/');
        byte[] address = IPAddress.Parse(parts[0]).GetAddressBytes();
        int prefix = int.Parse(parts[1]);
        byte[] mask = new byte[address.Length];
        for (int i = 0; i < prefix; i++)
        {
            mask[i / 8] |= (byte)(0x80 >> (i % 8));
        }

        return new GeneralNameSpec(7, (byte[])[.. address, .. mask]);
    }

    private static void WriteGeneralName(AsnWriter writer, GeneralNameSpec name)
    {
        switch (name.Tag)
        {
            case 0:
                // otherName { type-id, [0] EXPLICIT value }: a UPN as UTF8String.
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                {
                    writer.WriteObjectIdentifier(UpnOid);
                    using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                    {
                        writer.WriteCharacterString(UniversalTagNumber.UTF8String, (string)name.Value);
                    }
                }

                break;
            case 1 or 2 or 6:
                writer.WriteCharacterString(UniversalTagNumber.IA5String, (string)name.Value, new Asn1Tag(TagClass.ContextSpecific, name.Tag));
                break;
            case 4:
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 4, isConstructed: true)))
                {
                    writer.WriteEncodedValue((byte[])name.Value);
                }

                break;
            case 7:
                writer.WriteOctetString((byte[])name.Value, new Asn1Tag(TagClass.ContextSpecific, 7));
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(name));
        }
    }

    /// <summary>nameConstraints (critical, as RFC 5280 requires).</summary>
    private static X509Extension NameConstraints(GeneralNameSpec[]? permitted, GeneralNameSpec[]? excluded = null)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            foreach (var (tag, names) in new[] { (0, permitted), (1, excluded) })
            {
                if (names is null)
                {
                    continue;
                }

                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, tag, isConstructed: true)))
                {
                    foreach (var name in names)
                    {
                        using (writer.PushSequence())
                        {
                            WriteGeneralName(writer, name);
                        }
                    }
                }
            }
        }

        return new X509Extension(ChainNameConstraints.NameConstraintsOid, writer.Encode(), critical: true);
    }

    /// <summary>certificatePolicies (critical). The first policy gets a CPS qualifier, which must be parsed past.</summary>
    private static X509Extension CertificatePolicies(params string[] policies)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            for (int i = 0; i < policies.Length; i++)
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(policies[i]);
                    if (i == 0)
                    {
                        using (writer.PushSequence())
                        using (writer.PushSequence())
                        {
                            writer.WriteObjectIdentifier("1.3.6.1.5.5.7.2.1"); // id-qt-cps
                            writer.WriteCharacterString(UniversalTagNumber.IA5String, "https://cps.example.com/");
                        }
                    }
                }
            }
        }

        return new X509Extension(ChainPolicyProcessing.CertificatePoliciesOid, writer.Encode(), critical: true);
    }

    /// <summary>policyMappings (critical).</summary>
    private static X509Extension PolicyMappings(params (string IssuerDomain, string SubjectDomain)[] mappings)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            foreach (var (issuerDomain, subjectDomain) in mappings)
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(issuerDomain);
                    writer.WriteObjectIdentifier(subjectDomain);
                }
            }
        }

        return new X509Extension(ChainPolicyProcessing.PolicyMappingsOid, writer.Encode(), critical: true);
    }

    /// <summary>policyConstraints (critical, as RFC 5280 requires).</summary>
    private static X509Extension PolicyConstraints(int? requireExplicitPolicy, int? inhibitPolicyMapping)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            if (requireExplicitPolicy is { } require)
            {
                writer.WriteInteger(require, new Asn1Tag(TagClass.ContextSpecific, 0));
            }

            if (inhibitPolicyMapping is { } inhibit)
            {
                writer.WriteInteger(inhibit, new Asn1Tag(TagClass.ContextSpecific, 1));
            }
        }

        return new X509Extension(ChainPolicyProcessing.PolicyConstraintsOid, writer.Encode(), critical: true);
    }

    /// <summary>inhibitAnyPolicy (critical, as RFC 5280 requires).</summary>
    private static X509Extension InhibitAnyPolicy(int skipCerts)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteInteger(skipCerts);
        return new X509Extension(ChainPolicyProcessing.InhibitAnyPolicyOid, writer.Encode(), critical: true);
    }
}
