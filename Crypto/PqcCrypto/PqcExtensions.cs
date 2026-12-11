using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace PqcCrypto;

/// <summary>CRL reason flags (RFC 5280 4.2.1.13 ReasonFlags); bit n of the BIT STRING is <c>1 &lt;&lt; n</c>.</summary>
[Flags]
public enum PqcCrlReasons
{
    None = 0,
    Unused = 1 << 0,
    KeyCompromise = 1 << 1,
    CACompromise = 1 << 2,
    AffiliationChanged = 1 << 3,
    Superseded = 1 << 4,
    CessationOfOperation = 1 << 5,
    CertificateHold = 1 << 6,
    PrivilegeWithdrawn = 1 << 7,
    AACompromise = 1 << 8,
}

/// <summary>One CRL distribution point (RFC 5280 4.2.1.13): where the CRL is, which reasons it covers, who issues it.</summary>
public sealed record PqcCrlDistributionPoint(
    IReadOnlyList<PqcGeneralName> FullName,
    PqcCrlReasons Reasons = PqcCrlReasons.None,
    IReadOnlyList<PqcGeneralName>? CrlIssuer = null);

/// <summary>A user notice policy qualifier (RFC 5280 4.2.1.4).</summary>
public sealed record PqcUserNotice(string? ExplicitText, string? Organization = null, IReadOnlyList<int>? NoticeNumbers = null);

/// <summary>One certificatePolicies entry: a policy OID and its optional qualifiers.</summary>
public sealed record PqcCertificatePolicy(string PolicyOid, IReadOnlyList<string>? CpsUris = null, IReadOnlyList<PqcUserNotice>? UserNotices = null);

/// <summary>An attribute for the subjectDirectoryAttributes extension: a type and its DER-encoded values.</summary>
public sealed record PqcAttribute(string Oid, IReadOnlyList<byte[]> Values);

/// <summary>Ways to derive a key identifier from a public key.</summary>
public enum PqcKeyIdentifierMethod
{
    /// <summary>RFC 7093 method 2: leftmost 160 bits of SHA-384 of the subjectPublicKey bits (the library default).</summary>
    Sha384Truncated,
    /// <summary>RFC 7093 method 1: leftmost 160 bits of SHA-256 of the subjectPublicKey bits.</summary>
    Sha256Truncated,
    /// <summary>RFC 7093 method 3: leftmost 160 bits of SHA-512 of the subjectPublicKey bits.</summary>
    Sha512Truncated,
    /// <summary>RFC 5280 4.2.1.2 method 1: SHA-1 of the subjectPublicKey bits (160 bits).</summary>
    Sha1,
    /// <summary>RFC 5280 4.2.1.2 method 2: 0100 followed by the low 60 bits of the SHA-1 hash (64 bits).</summary>
    Sha1Short,
}

/// <summary>Which parts of the authority key identifier (RFC 5280 4.2.1.1) to include.</summary>
[Flags]
public enum PqcAuthorityKeyIdentifierParts
{
    /// <summary>Do not add the extension.</summary>
    None = 0,
    /// <summary>keyIdentifier: the issuer's subject key identifier.</summary>
    KeyIdentifier = 1,
    /// <summary>authorityCertIssuer and authorityCertSerialNumber: the issuer's issuer name and serial number.</summary>
    IssuerAndSerialNumber = 2,
}

/// <summary>
/// Builders for the X.509 v3 certificate extensions of RFC 5280 (and the X.509 ones RFC 5280 left out), returning
/// <see cref="X509Extension"/> instances (the .NET subclasses where .NET has one). <see cref="Describe"/> renders any
/// of them back to text.
/// </summary>
public static class PqcExtensions
{
    public const string SubjectDirectoryAttributesOid = "2.5.29.9";
    public const string SubjectKeyIdentifierOid = "2.5.29.14";
    public const string KeyUsageOid = "2.5.29.15";
    public const string PrivateKeyUsagePeriodOid = "2.5.29.16";
    public const string SubjectAltNameOid = "2.5.29.17";
    public const string IssuerAltNameOid = "2.5.29.18";
    public const string BasicConstraintsOid = "2.5.29.19";
    public const string NameConstraintsOid = "2.5.29.30";
    public const string CrlDistributionPointsOid = "2.5.29.31";
    public const string CertificatePoliciesOid = "2.5.29.32";
    public const string PolicyMappingsOid = "2.5.29.33";
    public const string AuthorityKeyIdentifierOid = "2.5.29.35";
    public const string PolicyConstraintsOid = "2.5.29.36";
    public const string ExtendedKeyUsageOid = "2.5.29.37";
    public const string InhibitAnyPolicyOid = "2.5.29.54";
    public const string AuthorityInfoAccessOid = "1.3.6.1.5.5.7.1.1";
    public const string OcspNoCheckOid = "1.3.6.1.5.5.7.48.1.5";

    public const string AnyPolicyOid = "2.5.29.32.0";
    public const string CpsQualifierOid = "1.3.6.1.5.5.7.2.1";
    public const string UserNoticeQualifierOid = "1.3.6.1.5.5.7.2.2";
    public const string OcspAccessMethodOid = "1.3.6.1.5.5.7.48.1";
    public const string CAIssuersAccessMethodOid = "1.3.6.1.5.5.7.48.2";

    /// <summary>RFC 3739 personal-data attributes for <see cref="SubjectDirectoryAttributes"/>.</summary>
    public const string DateOfBirthOid = "1.3.6.1.5.5.7.9.1";
    public const string PlaceOfBirthOid = "1.3.6.1.5.5.7.9.2";
    public const string GenderOid = "1.3.6.1.5.5.7.9.3";
    public const string CountryOfCitizenshipOid = "1.3.6.1.5.5.7.9.4";
    public const string CountryOfResidenceOid = "1.3.6.1.5.5.7.9.5";

    /// <summary>Well-known extended key usages by short name (OpenSSL's names where it has one).</summary>
    public static IReadOnlyDictionary<string, string> ExtendedKeyUsages { get; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["serverAuth"] = "1.3.6.1.5.5.7.3.1",
        ["clientAuth"] = "1.3.6.1.5.5.7.3.2",
        ["codeSigning"] = "1.3.6.1.5.5.7.3.3",
        ["emailProtection"] = "1.3.6.1.5.5.7.3.4",
        ["timeStamping"] = "1.3.6.1.5.5.7.3.8",
        ["OCSPSigning"] = "1.3.6.1.5.5.7.3.9",
        ["ipsecIKE"] = "1.3.6.1.5.5.7.3.17",
        ["msSmartcardLogin"] = "1.3.6.1.4.1.311.20.2.2",
        ["anyExtendedKeyUsage"] = "2.5.29.37.0",
    };

    /// <summary>Key usage names as RFC 5280 spells them, mapped to the .NET flags.</summary>
    public static IReadOnlyDictionary<string, X509KeyUsageFlags> KeyUsages { get; } = new Dictionary<string, X509KeyUsageFlags>(StringComparer.OrdinalIgnoreCase)
    {
        ["digitalSignature"] = X509KeyUsageFlags.DigitalSignature,
        ["nonRepudiation"] = X509KeyUsageFlags.NonRepudiation,
        ["contentCommitment"] = X509KeyUsageFlags.NonRepudiation,
        ["keyEncipherment"] = X509KeyUsageFlags.KeyEncipherment,
        ["dataEncipherment"] = X509KeyUsageFlags.DataEncipherment,
        ["keyAgreement"] = X509KeyUsageFlags.KeyAgreement,
        ["keyCertSign"] = X509KeyUsageFlags.KeyCertSign,
        ["cRLSign"] = X509KeyUsageFlags.CrlSign,
        ["encipherOnly"] = X509KeyUsageFlags.EncipherOnly,
        ["decipherOnly"] = X509KeyUsageFlags.DecipherOnly,
    };

    // ------------------------------------------------------------------ names

    public static X509Extension SubjectAlternativeName(IEnumerable<PqcGeneralName> names, bool critical = false) =>
        new X509SubjectAlternativeNameExtension(EncodeGeneralNames(names, "subjectAltName"), critical);

    public static X509Extension IssuerAlternativeName(IEnumerable<PqcGeneralName> names, bool critical = false) =>
        new(IssuerAltNameOid, EncodeGeneralNames(names, "issuerAltName"), critical);

    /// <summary>nameConstraints. RFC 5280 4.2.1.10: CA certificates only, and conforming CAs mark it critical.</summary>
    public static X509Extension NameConstraints(IEnumerable<PqcGeneralName>? permitted, IEnumerable<PqcGeneralName>? excluded, bool critical = true)
    {
        var p = permitted?.ToList() ?? [];
        var e = excluded?.ToList() ?? [];
        if (p.Count + e.Count == 0)
        {
            throw new ArgumentException("nameConstraints needs at least one permitted or excluded subtree.");
        }

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            WriteSubtrees(writer, p, 0);
            WriteSubtrees(writer, e, 1);
        }

        return new X509Extension(NameConstraintsOid, writer.Encode(), critical);

        static void WriteSubtrees(AsnWriter writer, List<PqcGeneralName> names, int tag)
        {
            if (names.Count == 0)
            {
                return;
            }

            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, tag, isConstructed: true)))
            {
                foreach (var name in names)
                {
                    // GeneralSubtree: base only; RFC 5280 requires minimum 0 (the DEFAULT, so absent) and no maximum.
                    using (writer.PushSequence())
                    {
                        name.WriteTo(writer);
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------ key identifiers

    /// <summary>Computes a key identifier for <paramref name="publicKey"/>.</summary>
    public static byte[] ComputeKeyIdentifier(PqcPublicKey publicKey, PqcKeyIdentifierMethod method)
    {
        byte[] key = publicKey.EncodedKeyValue;
        switch (method)
        {
            case PqcKeyIdentifierMethod.Sha384Truncated:
                return SHA384.HashData(key).AsSpan(0, 20).ToArray();
            case PqcKeyIdentifierMethod.Sha256Truncated:
                return SHA256.HashData(key).AsSpan(0, 20).ToArray();
            case PqcKeyIdentifierMethod.Sha512Truncated:
                return SHA512.HashData(key).AsSpan(0, 20).ToArray();
#pragma warning disable CA5350 // SHA-1 is what RFC 5280 4.2.1.2 specifies; an identifier is not a security function.
            case PqcKeyIdentifierMethod.Sha1:
                return SHA1.HashData(key);
            case PqcKeyIdentifierMethod.Sha1Short:
                {
                    byte[] id = SHA1.HashData(key).AsSpan(12, 8).ToArray();
                    id[0] = (byte)(0x40 | (id[0] & 0x0F));
                    return id;
                }
#pragma warning restore CA5350
            default:
                throw new ArgumentOutOfRangeException(nameof(method), method, null);
        }
    }

    public static X509Extension SubjectKeyIdentifier(ReadOnlySpan<byte> keyIdentifier) =>
        new X509SubjectKeyIdentifierExtension(keyIdentifier, critical: false);

    // ------------------------------------------------------------------ access and revocation

    /// <summary>authorityInfoAccess with OCSP responder and CA issuers URIs (RFC 5280 4.2.2.1; must be non-critical).</summary>
    public static X509Extension AuthorityInformationAccess(IEnumerable<string>? ocspUris, IEnumerable<string>? caIssuersUris)
    {
        var ocsp = ocspUris?.ToList() ?? [];
        var issuers = caIssuersUris?.ToList() ?? [];
        if (ocsp.Count + issuers.Count == 0)
        {
            throw new ArgumentException("authorityInfoAccess needs at least one OCSP or CA issuers URI.");
        }

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            foreach (var (method, uri) in ocsp.Select(u => (OcspAccessMethodOid, u)).Concat(issuers.Select(u => (CAIssuersAccessMethodOid, u))))
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(method);
                    PqcGeneralName.FromUri(uri).WriteTo(writer);
                }
            }
        }

        return new X509AuthorityInformationAccessExtension(writer.Encode(), critical: false);
    }

    /// <summary>cRLDistributionPoints (RFC 5280 4.2.1.13; SHOULD be non-critical).</summary>
    public static X509Extension CrlDistributionPoints(IEnumerable<PqcCrlDistributionPoint> points, bool critical = false)
    {
        var list = points.ToList();
        if (list.Count == 0)
        {
            throw new ArgumentException("cRLDistributionPoints needs at least one distribution point.");
        }

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            foreach (var point in list)
            {
                if (point.FullName.Count == 0 && (point.CrlIssuer?.Count ?? 0) == 0)
                {
                    throw new ArgumentException("A distribution point needs a name or a cRLIssuer (RFC 5280 4.2.1.13).");
                }

                using (writer.PushSequence())
                {
                    if (point.FullName.Count > 0)
                    {
                        using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                        {
                            PqcGeneralName.WriteGeneralNames(writer, point.FullName, new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
                        }
                    }

                    if (point.Reasons != PqcCrlReasons.None)
                    {
                        writer.WriteNamedBitList(point.Reasons, new Asn1Tag(TagClass.ContextSpecific, 1));
                    }

                    if (point.CrlIssuer is { Count: > 0 } issuer)
                    {
                        PqcGeneralName.WriteGeneralNames(writer, issuer, new Asn1Tag(TagClass.ContextSpecific, 2, isConstructed: true));
                    }
                }
            }
        }

        return new X509Extension(CrlDistributionPointsOid, writer.Encode(), critical);
    }

    /// <summary>The OCSP no-check extension (RFC 6960 4.2.2.2.1), for OCSP responder certificates.</summary>
    public static X509Extension OcspNoCheck() => new(OcspNoCheckOid, [0x05, 0x00], critical: false);

    // ------------------------------------------------------------------ policies

    /// <summary>certificatePolicies (RFC 5280 4.2.1.4).</summary>
    public static X509Extension CertificatePolicies(IEnumerable<PqcCertificatePolicy> policies, bool critical = false)
    {
        var list = policies.ToList();
        if (list.Count == 0)
        {
            throw new ArgumentException("certificatePolicies needs at least one policy.");
        }

        if (list.GroupBy(p => p.PolicyOid).FirstOrDefault(g => g.Count() > 1) is { } duplicate)
        {
            throw new ArgumentException($"Policy {duplicate.Key} appears more than once (RFC 5280 4.2.1.4).");
        }

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            foreach (var policy in list)
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(policy.PolicyOid);
                    var cps = policy.CpsUris ?? [];
                    var notices = policy.UserNotices ?? [];
                    if (cps.Count + notices.Count == 0)
                    {
                        continue;
                    }

                    using (writer.PushSequence())
                    {
                        foreach (var uri in cps)
                        {
                            using (writer.PushSequence())
                            {
                                writer.WriteObjectIdentifier(CpsQualifierOid);
                                writer.WriteCharacterString(UniversalTagNumber.IA5String, uri);
                            }
                        }

                        foreach (var notice in notices)
                        {
                            using (writer.PushSequence())
                            {
                                writer.WriteObjectIdentifier(UserNoticeQualifierOid);
                                WriteUserNotice(writer, notice);
                            }
                        }
                    }
                }
            }
        }

        return new X509Extension(CertificatePoliciesOid, writer.Encode(), critical);
    }

    /// <summary>policyMappings (RFC 5280 4.2.1.5): CA certificates only; conforming CAs SHOULD mark it critical.</summary>
    public static X509Extension PolicyMappings(IEnumerable<(string IssuerDomainPolicy, string SubjectDomainPolicy)> mappings, bool critical = true)
    {
        var list = mappings.ToList();
        if (list.Count == 0)
        {
            throw new ArgumentException("policyMappings needs at least one mapping.");
        }

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            foreach (var (issuerDomain, subjectDomain) in list)
            {
                if (issuerDomain == AnyPolicyOid || subjectDomain == AnyPolicyOid)
                {
                    throw new ArgumentException("anyPolicy must not be mapped to or from (RFC 5280 4.2.1.5).");
                }

                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(issuerDomain);
                    writer.WriteObjectIdentifier(subjectDomain);
                }
            }
        }

        return new X509Extension(PolicyMappingsOid, writer.Encode(), critical);
    }

    /// <summary>policyConstraints (RFC 5280 4.2.1.11): conforming CAs MUST mark it critical.</summary>
    public static X509Extension PolicyConstraints(int? requireExplicitPolicy, int? inhibitPolicyMapping, bool critical = true)
    {
        if (requireExplicitPolicy is null && inhibitPolicyMapping is null)
        {
            throw new ArgumentException("policyConstraints needs requireExplicitPolicy, inhibitPolicyMapping, or both (RFC 5280 4.2.1.11).");
        }

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            if (requireExplicitPolicy is { } require)
            {
                writer.WriteInteger(NonNegative(require, nameof(requireExplicitPolicy)), new Asn1Tag(TagClass.ContextSpecific, 0));
            }

            if (inhibitPolicyMapping is { } inhibit)
            {
                writer.WriteInteger(NonNegative(inhibit, nameof(inhibitPolicyMapping)), new Asn1Tag(TagClass.ContextSpecific, 1));
            }
        }

        return new X509Extension(PolicyConstraintsOid, writer.Encode(), critical);
    }

    /// <summary>inhibitAnyPolicy (RFC 5280 4.2.1.14): conforming CAs MUST mark it critical.</summary>
    public static X509Extension InhibitAnyPolicy(int skipCerts, bool critical = true)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteInteger(NonNegative(skipCerts, nameof(skipCerts)));
        return new X509Extension(InhibitAnyPolicyOid, writer.Encode(), critical);
    }

    // ------------------------------------------------------------------ X.509-only extensions

    /// <summary>
    /// privateKeyUsagePeriod (X.509; RFC 3280 dropped it from the profile and RFC 5280 does not define it, so
    /// relying parties generally ignore it). At least one bound is required; it must be non-critical.
    /// </summary>
    public static X509Extension PrivateKeyUsagePeriod(DateTimeOffset? notBefore, DateTimeOffset? notAfter)
    {
        if (notBefore is null && notAfter is null)
        {
            throw new ArgumentException("privateKeyUsagePeriod needs notBefore, notAfter, or both.");
        }

        if (notBefore > notAfter)
        {
            throw new ArgumentException("privateKeyUsagePeriod: notBefore is after notAfter.");
        }

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            if (notBefore is { } nb)
            {
                writer.WriteGeneralizedTime(X509Encoding.TruncateToSeconds(nb), omitFractionalSeconds: true, new Asn1Tag(TagClass.ContextSpecific, 0));
            }

            if (notAfter is { } na)
            {
                writer.WriteGeneralizedTime(X509Encoding.TruncateToSeconds(na), omitFractionalSeconds: true, new Asn1Tag(TagClass.ContextSpecific, 1));
            }
        }

        return new X509Extension(PrivateKeyUsagePeriodOid, writer.Encode(), critical: false);
    }

    /// <summary>subjectDirectoryAttributes (RFC 5280 4.2.1.8; MUST be non-critical).</summary>
    public static X509Extension SubjectDirectoryAttributes(IEnumerable<PqcAttribute> attributes)
    {
        var list = attributes.ToList();
        if (list.Count == 0 || list.Any(a => a.Values.Count == 0))
        {
            throw new ArgumentException("subjectDirectoryAttributes needs at least one attribute, each with at least one value.");
        }

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            foreach (var attribute in list)
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(attribute.Oid);
                    using (writer.PushSetOf())
                    {
                        foreach (var value in attribute.Values)
                        {
                            writer.WriteEncodedValue(value);
                        }
                    }
                }
            }
        }

        return new X509Extension(SubjectDirectoryAttributesOid, writer.Encode(), critical: false);
    }

    /// <summary>RFC 3739 dateOfBirth: a GeneralizedTime at noon UTC, so the date reads the same in every time zone.</summary>
    public static PqcAttribute DateOfBirth(DateOnly date)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteGeneralizedTime(new DateTimeOffset(date.ToDateTime(new TimeOnly(12, 0)), TimeSpan.Zero), omitFractionalSeconds: true);
        return new PqcAttribute(DateOfBirthOid, [writer.Encode()]);
    }

    public static PqcAttribute PlaceOfBirth(string place) => new(PlaceOfBirthOid, [Utf8(place)]);

    /// <summary>RFC 3739 gender: "M", "F", "m" or "f".</summary>
    public static PqcAttribute Gender(string gender) =>
        gender is "M" or "F" or "m" or "f"
            ? new PqcAttribute(GenderOid, [Printable(gender)])
            : throw new ArgumentException("gender must be M, F, m or f (RFC 3739 3.2.2).", nameof(gender));

    public static PqcAttribute CountryOfCitizenship(IEnumerable<string> countries) => new(CountryOfCitizenshipOid, [.. countries.Select(Country)]);

    public static PqcAttribute CountryOfResidence(IEnumerable<string> countries) => new(CountryOfResidenceOid, [.. countries.Select(Country)]);

    // ------------------------------------------------------------------ describe

    /// <summary>
    /// Renders an extension as human-readable lines (each extension this class builds, plus the .NET-typed ones). Falls
    /// back to hex for unknown or malformed extensions.
    /// </summary>
    public static IReadOnlyList<string> Describe(X509Extension extension)
    {
        try
        {
            return DescribeCore(extension);
        }
        catch (Exception ex) when (ex is AsnContentException or CryptographicException or FormatException or ArgumentException)
        {
            return [$"(malformed: {ex.Message}) {Convert.ToHexString(extension.RawData)}"];
        }
    }

    /// <summary>A display name for an extension OID.</summary>
    public static string GetName(string? oid) => oid switch
    {
        SubjectDirectoryAttributesOid => "Subject Directory Attributes",
        SubjectKeyIdentifierOid => "Subject Key Identifier",
        KeyUsageOid => "Key Usage",
        PrivateKeyUsagePeriodOid => "Private Key Usage Period",
        SubjectAltNameOid => "Subject Alternative Name",
        IssuerAltNameOid => "Issuer Alternative Name",
        BasicConstraintsOid => "Basic Constraints",
        NameConstraintsOid => "Name Constraints",
        CrlDistributionPointsOid => "CRL Distribution Points",
        CertificatePoliciesOid => "Certificate Policies",
        PolicyMappingsOid => "Policy Mappings",
        AuthorityKeyIdentifierOid => "Authority Key Identifier",
        PolicyConstraintsOid => "Policy Constraints",
        ExtendedKeyUsageOid => "Extended Key Usage",
        InhibitAnyPolicyOid => "Inhibit anyPolicy",
        AuthorityInfoAccessOid => "Authority Information Access",
        OcspNoCheckOid => "OCSP No Check",
        null => "(no OID)",
        _ => new Oid(oid).FriendlyName ?? oid,
    };

    private static IReadOnlyList<string> DescribeCore(X509Extension extension)
    {
        byte[] raw = extension.RawData;
        var reader = new AsnReader(raw, AsnEncodingRules.DER);
        switch (extension.Oid?.Value)
        {
            case BasicConstraintsOid:
                {
                    var bc = new X509BasicConstraintsExtension(new AsnEncodedData(raw), extension.Critical);
                    return [$"CA: {(bc.CertificateAuthority ? "true" : "false")}" + (bc.HasPathLengthConstraint ? $", pathLenConstraint: {bc.PathLengthConstraint}" : "")];
                }

            case KeyUsageOid:
                {
                    var flags = new X509KeyUsageExtension(new AsnEncodedData(raw), extension.Critical).KeyUsages;
                    var names = KeyUsages.Where(kv => kv.Key != "contentCommitment" && (flags & kv.Value) != 0).Select(kv => kv.Key);
                    return [string.Join(", ", names)];
                }

            case ExtendedKeyUsageOid:
                {
                    var eku = new X509EnhancedKeyUsageExtension(new AsnEncodedData(raw), extension.Critical);
                    return [string.Join(", ", eku.EnhancedKeyUsages.Cast<Oid>().Select(o => EkuName(o.Value!)))];
                }

            case SubjectKeyIdentifierOid:
                return [FormatHex(reader.ReadOctetString())];

            case AuthorityKeyIdentifierOid:
                {
                    var lines = new List<string>();
                    var sequence = reader.ReadSequence();
                    while (sequence.HasData)
                    {
                        var tag = sequence.PeekTag();
                        switch (tag.TagValue)
                        {
                            case 0:
                                lines.Add("keyIdentifier: " + FormatHex(sequence.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 0))));
                                break;
                            case 1:
                                lines.Add("authorityCertIssuer: " + string.Join(", ", PqcGeneralName.ReadGeneralNames(sequence, new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true))));
                                break;
                            case 2:
                                lines.Add("authorityCertSerialNumber: " + Convert.ToHexString(sequence.ReadIntegerBytes(new Asn1Tag(TagClass.ContextSpecific, 2)).Span));
                                break;
                            default:
                                sequence.ReadEncodedValue();
                                break;
                        }
                    }

                    return lines;
                }

            case SubjectAltNameOid or IssuerAltNameOid:
                return [.. PqcGeneralName.ReadGeneralNames(reader).Select(n => n.ToString())];

            case NameConstraintsOid:
                {
                    var lines = new List<string>();
                    var sequence = reader.ReadSequence();
                    while (sequence.HasData)
                    {
                        var tag = sequence.PeekTag();
                        string kind = tag.TagValue == 0 ? "permitted" : "excluded";
                        var subtrees = sequence.ReadSequence(tag);
                        while (subtrees.HasData)
                        {
                            var subtree = subtrees.ReadSequence();
                            var name = PqcGeneralName.Read(subtree);
                            string extra = subtree.HasData ? " (with minimum/maximum)" : "";
                            lines.Add($"{kind}: {name}{extra}");
                            while (subtree.HasData)
                            {
                                subtree.ReadEncodedValue();
                            }
                        }
                    }

                    return lines;
                }

            case AuthorityInfoAccessOid:
                {
                    var lines = new List<string>();
                    var sequence = reader.ReadSequence();
                    while (sequence.HasData)
                    {
                        var description = sequence.ReadSequence();
                        string method = description.ReadObjectIdentifier();
                        var location = PqcGeneralName.Read(description);
                        lines.Add((method switch { OcspAccessMethodOid => "OCSP", CAIssuersAccessMethodOid => "CA Issuers", _ => method }) + " - " + location);
                    }

                    return lines;
                }

            case CrlDistributionPointsOid:
                {
                    var lines = new List<string>();
                    var sequence = reader.ReadSequence();
                    while (sequence.HasData)
                    {
                        var point = sequence.ReadSequence();
                        var parts = new List<string>();
                        while (point.HasData)
                        {
                            var tag = point.PeekTag();
                            switch (tag.TagValue)
                            {
                                case 0:
                                    {
                                        var dpName = point.ReadSequence(tag);
                                        var nameTag = dpName.PeekTag();
                                        parts.Add(nameTag.TagValue == 0
                                            ? string.Join(", ", PqcGeneralName.ReadGeneralNames(dpName, new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                                            : "relative name " + Convert.ToHexString(dpName.ReadEncodedValue().Span));
                                        break;
                                    }

                                case 1:
                                    parts.Add("reasons: " + point.ReadNamedBitListValue<PqcCrlReasons>(new Asn1Tag(TagClass.ContextSpecific, 1)));
                                    break;
                                case 2:
                                    parts.Add("cRLIssuer: " + string.Join(", ", PqcGeneralName.ReadGeneralNames(point, new Asn1Tag(TagClass.ContextSpecific, 2, isConstructed: true))));
                                    break;
                                default:
                                    point.ReadEncodedValue();
                                    break;
                            }
                        }

                        lines.Add(string.Join("; ", parts));
                    }

                    return lines;
                }

            case CertificatePoliciesOid:
                {
                    var lines = new List<string>();
                    var sequence = reader.ReadSequence();
                    while (sequence.HasData)
                    {
                        var info = sequence.ReadSequence();
                        string oid = info.ReadObjectIdentifier();
                        lines.Add("Policy: " + (oid == AnyPolicyOid ? "anyPolicy" : oid));
                        if (info.HasData)
                        {
                            var qualifiers = info.ReadSequence();
                            while (qualifiers.HasData)
                            {
                                var qualifier = qualifiers.ReadSequence();
                                string qualifierId = qualifier.ReadObjectIdentifier();
                                if (qualifierId == CpsQualifierOid)
                                {
                                    lines.Add("  CPS: " + qualifier.ReadCharacterString(UniversalTagNumber.IA5String));
                                }
                                else if (qualifierId == UserNoticeQualifierOid)
                                {
                                    lines.Add("  User notice: " + DescribeUserNotice(qualifier.ReadSequence()));
                                }
                                else
                                {
                                    lines.Add($"  Qualifier {qualifierId}: {Convert.ToHexString(qualifier.ReadEncodedValue().Span)}");
                                }
                            }
                        }
                    }

                    return lines;
                }

            case PolicyMappingsOid:
                {
                    var lines = new List<string>();
                    var sequence = reader.ReadSequence();
                    while (sequence.HasData)
                    {
                        var mapping = sequence.ReadSequence();
                        lines.Add($"{mapping.ReadObjectIdentifier()} -> {mapping.ReadObjectIdentifier()}");
                    }

                    return lines;
                }

            case PolicyConstraintsOid:
                {
                    var parts = new List<string>();
                    var sequence = reader.ReadSequence();
                    while (sequence.HasData)
                    {
                        var tag = sequence.PeekTag();
                        var value = sequence.ReadInteger(tag);
                        parts.Add((tag.TagValue == 0 ? "requireExplicitPolicy: " : "inhibitPolicyMapping: ") + value);
                    }

                    return [string.Join(", ", parts)];
                }

            case InhibitAnyPolicyOid:
                return ["skipCerts: " + reader.ReadInteger()];

            case OcspNoCheckOid:
                return ["(present)"];

            case PrivateKeyUsagePeriodOid:
                {
                    var parts = new List<string>();
                    var sequence = reader.ReadSequence();
                    while (sequence.HasData)
                    {
                        var tag = sequence.PeekTag();
                        var time = sequence.ReadGeneralizedTime(tag);
                        parts.Add((tag.TagValue == 0 ? "notBefore: " : "notAfter: ") + time.ToString("u"));
                    }

                    return [string.Join(", ", parts)];
                }

            case SubjectDirectoryAttributesOid:
                {
                    var lines = new List<string>();
                    var sequence = reader.ReadSequence();
                    while (sequence.HasData)
                    {
                        var attribute = sequence.ReadSequence();
                        string oid = attribute.ReadObjectIdentifier();
                        var values = attribute.ReadSetOf();
                        var rendered = new List<string>();
                        while (values.HasData)
                        {
                            rendered.Add(DescribeValue(values.ReadEncodedValue()));
                        }

                        string name = oid switch
                        {
                            DateOfBirthOid => "dateOfBirth",
                            PlaceOfBirthOid => "placeOfBirth",
                            GenderOid => "gender",
                            CountryOfCitizenshipOid => "countryOfCitizenship",
                            CountryOfResidenceOid => "countryOfResidence",
                            _ => new Oid(oid).FriendlyName ?? oid,
                        };
                        lines.Add($"{name}: {string.Join(", ", rendered)}");
                    }

                    return lines;
                }

            default:
                return [extension.Format(multiLine: false) is { Length: > 0 } formatted && formatted != Convert.ToHexString(raw) ? formatted : FormatHex(raw)];
        }
    }

    // ------------------------------------------------------------------ helpers

    private static byte[] EncodeGeneralNames(IEnumerable<PqcGeneralName> names, string what)
    {
        var list = names.ToList();
        if (list.Count == 0)
        {
            throw new ArgumentException($"{what} needs at least one name.");
        }

        var writer = new AsnWriter(AsnEncodingRules.DER);
        PqcGeneralName.WriteGeneralNames(writer, list.Distinct());
        return writer.Encode();
    }

    private static void WriteUserNotice(AsnWriter writer, PqcUserNotice notice)
    {
        if (notice.ExplicitText is null && notice.Organization is null)
        {
            throw new ArgumentException("A user notice needs explicit text, a notice reference, or both.");
        }

        if (notice.ExplicitText is { Length: > 200 })
        {
            throw new ArgumentException("User notice explicitText is limited to 200 characters (RFC 5280 4.2.1.4).");
        }

        using (writer.PushSequence())
        {
            if (notice.Organization is { } organization)
            {
                using (writer.PushSequence())
                {
                    writer.WriteCharacterString(UniversalTagNumber.UTF8String, organization);
                    using (writer.PushSequence())
                    {
                        foreach (int number in notice.NoticeNumbers ?? [])
                        {
                            writer.WriteInteger(number);
                        }
                    }
                }
            }

            if (notice.ExplicitText is { } text)
            {
                // RFC 5280 4.2.1.4: conforming CAs SHOULD use UTF8String for explicitText.
                writer.WriteCharacterString(UniversalTagNumber.UTF8String, text);
            }
        }
    }

    private static string DescribeUserNotice(AsnReader notice)
    {
        var parts = new List<string>();
        while (notice.HasData)
        {
            if (notice.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
            {
                var reference = notice.ReadSequence();
                string organization = ReadDisplayText(reference);
                var numbers = reference.ReadSequence();
                var list = new List<BigInteger>();
                while (numbers.HasData)
                {
                    list.Add(numbers.ReadInteger());
                }

                parts.Add($"{organization} notice {string.Join(", ", list)}");
            }
            else
            {
                parts.Add($"\"{ReadDisplayText(notice)}\"");
            }
        }

        return string.Join("; ", parts);
    }

    private static string ReadDisplayText(AsnReader reader)
    {
        var tag = reader.PeekTag();
        return (UniversalTagNumber)tag.TagValue switch
        {
            UniversalTagNumber.UTF8String => reader.ReadCharacterString(UniversalTagNumber.UTF8String),
            UniversalTagNumber.IA5String => reader.ReadCharacterString(UniversalTagNumber.IA5String),
            UniversalTagNumber.VisibleString => reader.ReadCharacterString(UniversalTagNumber.VisibleString),
            UniversalTagNumber.BMPString => reader.ReadCharacterString(UniversalTagNumber.BMPString),
            _ => Convert.ToHexString(reader.ReadEncodedValue().Span),
        };
    }

    private static string DescribeValue(ReadOnlyMemory<byte> value)
    {
        var reader = new AsnReader(value, AsnEncodingRules.DER);
        var tag = reader.PeekTag();
        if (tag.TagClass == TagClass.Universal)
        {
            switch ((UniversalTagNumber)tag.TagValue)
            {
                case UniversalTagNumber.GeneralizedTime:
                    return reader.ReadGeneralizedTime().ToString("yyyy-MM-dd");
                case UniversalTagNumber.UTF8String or UniversalTagNumber.PrintableString or UniversalTagNumber.IA5String:
                    return reader.ReadCharacterString((UniversalTagNumber)tag.TagValue);
            }
        }

        return Convert.ToHexString(value.Span);
    }

    private static string EkuName(string oid) =>
        ExtendedKeyUsages.FirstOrDefault(kv => kv.Value == oid).Key is { } name ? $"{name} ({oid})" : oid;

    private static string FormatHex(ReadOnlySpan<byte> bytes) => Convert.ToHexString(bytes);

    private static byte[] Utf8(string value)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteCharacterString(UniversalTagNumber.UTF8String, value);
        return writer.Encode();
    }

    private static byte[] Printable(string value)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteCharacterString(UniversalTagNumber.PrintableString, value);
        return writer.Encode();
    }

    private static byte[] Country(string code) =>
        code.Length == 2 && code.All(char.IsAsciiLetterUpper)
            ? Printable(code)
            : throw new ArgumentException($"'{code}' is not an ISO 3166 alpha-2 country code (two upper-case letters).");

    private static int NonNegative(int value, string name) =>
        value >= 0 ? value : throw new ArgumentOutOfRangeException(name, value, "SkipCerts must be non-negative.");
}
