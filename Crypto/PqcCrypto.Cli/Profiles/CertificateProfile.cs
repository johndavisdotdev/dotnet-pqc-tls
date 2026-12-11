using System.Text.Json;
using System.Text.Json.Serialization;

namespace PqcCrypto.Cli.Profiles;

/// <summary>
/// A certificate profile: the subject, key algorithm, validity and every extension of a certificate, as a JSON file
/// (comments and trailing commas allowed). The same file drives <c>root</c>, <c>csr</c> and <c>issue</c>; command-line
/// options override it. Every member is optional. Each extension takes an optional <c>critical</c> that overrides the
/// RFC 5280 default.
/// </summary>
public sealed class CertificateProfile
{
    /// <summary>Free-text description, shown by <c>profile show</c>.</summary>
    public string? Description { get; set; }

    /// <summary>Distinguished name, e.g. "CN=Example Root CA, O=Example, C=US". May be empty if subjectAltName is set.</summary>
    public string? Subject { get; set; }

    /// <summary>Key to generate: SQIsign-I/-III/-V, QR-UOV-I/-III/-V, ML-KEM-512, ML-KEM-768 or ML-KEM-1024.</summary>
    public string? Algorithm { get; set; }

    public ValidityProfile? Validity { get; set; }

    /// <summary>Serial number in hex; random 128-bit when absent.</summary>
    public string? SerialNumber { get; set; }

    /// <summary>issuerUniqueID: hex, or "issuer" to copy the issuer certificate's subjectUniqueID. Not RFC 5280 conformant.</summary>
    public string? IssuerUniqueId { get; set; }

    /// <summary>subjectUniqueID in hex. Not RFC 5280 conformant.</summary>
    public string? SubjectUniqueId { get; set; }

    public ExtensionsProfile Extensions { get; set; } = new();

    /// <summary>For <c>issue</c>: which extensions requested in the CSR to honour.</summary>
    public CsrPolicyProfile? Csr { get; set; }
}

public sealed class ValidityProfile
{
    /// <summary>Lifetime in days from now (minus a five-minute backdate).</summary>
    public int? Days { get; set; }

    /// <summary>Explicit start, ISO 8601. Overrides <see cref="Days"/> for the start.</summary>
    public DateTimeOffset? NotBefore { get; set; }

    /// <summary>Explicit end, ISO 8601. Overrides <see cref="Days"/>.</summary>
    public DateTimeOffset? NotAfter { get; set; }
}

public sealed class CsrPolicyProfile
{
    /// <summary>
    /// "none", "san" (default: the requested subjectAltName), "san-eku" (also the requested extendedKeyUsage when the
    /// profile has none), or "all" (every requested extension the profile does not set itself).
    /// </summary>
    public string? CopyExtensions { get; set; }
}

public sealed class ExtensionsProfile
{
    public BasicConstraintsProfile? BasicConstraints { get; set; }
    public UsageListProfile? KeyUsage { get; set; }
    public UsageListProfile? ExtendedKeyUsage { get; set; }
    public NameListProfile? SubjectAltName { get; set; }
    public NameListProfile? IssuerAltName { get; set; }
    public SubjectKeyIdentifierProfile? SubjectKeyIdentifier { get; set; }
    public AuthorityKeyIdentifierProfile? AuthorityKeyIdentifier { get; set; }
    public AuthorityInfoAccessProfile? AuthorityInfoAccess { get; set; }
    public CrlDistributionPointsProfile? CrlDistributionPoints { get; set; }
    public CertificatePoliciesProfile? CertificatePolicies { get; set; }
    public PolicyMappingsProfile? PolicyMappings { get; set; }
    public PolicyConstraintsProfile? PolicyConstraints { get; set; }
    public InhibitAnyPolicyProfile? InhibitAnyPolicy { get; set; }
    public NameConstraintsProfile? NameConstraints { get; set; }
    public FlagExtensionProfile? OcspNoCheck { get; set; }
    public PrivateKeyUsagePeriodProfile? PrivateKeyUsagePeriod { get; set; }
    public SubjectDirectoryAttributesProfile? SubjectDirectoryAttributes { get; set; }

    /// <summary>Any other extension, as raw DER.</summary>
    public List<CustomExtensionProfile>? Custom { get; set; }
}

/// <summary>Common to every extension: overrides the RFC 5280 default criticality.</summary>
public abstract class ExtensionProfile
{
    public bool? Critical { get; set; }
}

public sealed class BasicConstraintsProfile : ExtensionProfile
{
    public bool Ca { get; set; }

    /// <summary>pathLenConstraint: how many intermediate CAs may follow this one. CA only.</summary>
    public int? PathLength { get; set; }
}

/// <summary>keyUsage names (digitalSignature, keyCertSign, ...) or extendedKeyUsage names/OIDs (serverAuth, 1.2.3, ...).</summary>
public sealed class UsageListProfile : ExtensionProfile
{
    public List<string> Value { get; set; } = [];
}

/// <summary>General names in OpenSSL syntax: DNS:, IP:, email:, URI:, dirName:, RID:, UPN:, otherName:.</summary>
public sealed class NameListProfile : ExtensionProfile
{
    public List<string> Value { get; set; } = [];
}

public sealed class SubjectKeyIdentifierProfile : ExtensionProfile
{
    /// <summary>sha384 (default; RFC 7093), sha256, sha512, sha1 (RFC 5280 method 1), sha1-short (method 2), or none.</summary>
    public string? Method { get; set; }

    /// <summary>An explicit identifier in hex; overrides <see cref="Method"/>.</summary>
    public string? Value { get; set; }
}

public sealed class AuthorityKeyIdentifierProfile : ExtensionProfile
{
    /// <summary>Include the issuer's subject key identifier (default true).</summary>
    public bool KeyIdentifier { get; set; } = true;

    /// <summary>Include the issuer's issuer name and serial number (default false).</summary>
    public bool IssuerAndSerial { get; set; }
}

public sealed class AuthorityInfoAccessProfile : ExtensionProfile
{
    /// <summary>OCSP responder URIs.</summary>
    public List<string>? Ocsp { get; set; }

    /// <summary>URIs where the issuer's certificate can be downloaded.</summary>
    public List<string>? CaIssuers { get; set; }
}

public sealed class CrlDistributionPointsProfile : ExtensionProfile
{
    public List<DistributionPointProfile> Value { get; set; } = [];
}

public sealed class DistributionPointProfile
{
    /// <summary>Where to fetch the CRL, usually URI:http://... (a bare http(s) URL is taken as a URI).</summary>
    public List<string>? Names { get; set; }

    /// <summary>Reasons this CRL covers (all when absent): keyCompromise, cACompromise, affiliationChanged, superseded, cessationOfOperation, certificateHold, privilegeWithdrawn, aACompromise.</summary>
    public List<string>? Reasons { get; set; }

    /// <summary>The CRL issuer, when it is not the certificate issuer (indirect CRL).</summary>
    public List<string>? CrlIssuer { get; set; }
}

public sealed class CertificatePoliciesProfile : ExtensionProfile
{
    public List<PolicyProfile> Value { get; set; } = [];
}

public sealed class PolicyProfile
{
    /// <summary>Policy OID, or "anyPolicy".</summary>
    public string Oid { get; set; } = "";

    /// <summary>Certification practice statement URIs.</summary>
    public List<string>? Cps { get; set; }

    public List<UserNoticeProfile>? UserNotice { get; set; }
}

public sealed class UserNoticeProfile
{
    /// <summary>Explicit text, up to 200 characters.</summary>
    public string? Text { get; set; }

    /// <summary>Notice reference: organization...</summary>
    public string? Organization { get; set; }

    /// <summary>...and notice numbers.</summary>
    public List<int>? Numbers { get; set; }
}

public sealed class PolicyMappingsProfile : ExtensionProfile
{
    public List<PolicyMappingProfile> Value { get; set; } = [];
}

public sealed class PolicyMappingProfile
{
    public string IssuerDomainPolicy { get; set; } = "";
    public string SubjectDomainPolicy { get; set; } = "";
}

public sealed class PolicyConstraintsProfile : ExtensionProfile
{
    public int? RequireExplicitPolicy { get; set; }
    public int? InhibitPolicyMapping { get; set; }
}

public sealed class InhibitAnyPolicyProfile : ExtensionProfile
{
    public int SkipCerts { get; set; }
}

public sealed class NameConstraintsProfile : ExtensionProfile
{
    /// <summary>Permitted subtrees, e.g. DNS:example.com, IP:10.0.0.0/8, email:example.com, dirName:O=Example.</summary>
    public List<string>? Permitted { get; set; }

    public List<string>? Excluded { get; set; }
}

/// <summary>An extension with no value (ocspNoCheck): present when the object is present.</summary>
public sealed class FlagExtensionProfile : ExtensionProfile
{
}

public sealed class PrivateKeyUsagePeriodProfile : ExtensionProfile
{
    public DateTimeOffset? NotBefore { get; set; }
    public DateTimeOffset? NotAfter { get; set; }

    /// <summary>Alternatively, a period of this many days from the certificate's notBefore.</summary>
    public int? Days { get; set; }
}

public sealed class SubjectDirectoryAttributesProfile : ExtensionProfile
{
    /// <summary>yyyy-MM-dd.</summary>
    public string? DateOfBirth { get; set; }
    public string? PlaceOfBirth { get; set; }

    /// <summary>M, F, m or f (RFC 3739).</summary>
    public string? Gender { get; set; }

    /// <summary>ISO 3166 alpha-2 codes.</summary>
    public List<string>? CountryOfCitizenship { get; set; }
    public List<string>? CountryOfResidence { get; set; }

    public List<AttributeProfile>? Other { get; set; }
}

public sealed class AttributeProfile
{
    public string Oid { get; set; } = "";

    /// <summary>A UTF8String value...</summary>
    public string? Utf8 { get; set; }

    /// <summary>...or a DER-encoded value in hex.</summary>
    public string? Der { get; set; }
}

public sealed class CustomExtensionProfile : ExtensionProfile
{
    public string Oid { get; set; } = "";

    /// <summary>The extnValue contents (DER, hex).</summary>
    public string Der { get; set; } = "";
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = true,
    ReadCommentHandling = JsonCommentHandling.Skip,
    AllowTrailingCommas = true,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(CertificateProfile))]
internal sealed partial class ProfileJsonContext : JsonSerializerContext;

internal static class ProfileFile
{
    public static CertificateProfile Load(string path)
    {
        try
        {
            return Parse(File.ReadAllText(path));
        }
        catch (JsonException ex)
        {
            throw new UsageException($"{path}: {ex.Message}");
        }
    }

    public static CertificateProfile Parse(string json) =>
        JsonSerializer.Deserialize(json, ProfileJsonContext.Default.CertificateProfile) ?? new CertificateProfile();

    public static string Serialize(CertificateProfile profile) => JsonSerializer.Serialize(profile, ProfileJsonContext.Default.CertificateProfile);

    /// <summary>A deep copy (via JSON), so templates and loaded profiles can be modified freely.</summary>
    public static CertificateProfile Clone(CertificateProfile profile) => Parse(Serialize(profile));
}
