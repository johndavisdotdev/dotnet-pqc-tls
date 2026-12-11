using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace PqcCrypto.Cli.Profiles;

/// <summary>Everything a profile decides about one certificate, resolved to library types.</summary>
internal sealed class CertificatePlan
{
    public required X500DistinguishedName Subject { get; init; }
    public List<X509Extension> Extensions { get; } = [];
    public PqcKeyIdentifierMethod? SubjectKeyIdentifierMethod { get; set; } = PqcKeyIdentifierMethod.Sha384Truncated;
    public PqcAuthorityKeyIdentifierParts AuthorityKeyIdentifierParts { get; set; } = PqcAuthorityKeyIdentifierParts.KeyIdentifier;
    public bool AuthorityKeyIdentifierCritical { get; set; }
    public byte[]? SerialNumber { get; set; }
    public byte[]? IssuerUniqueId { get; set; }
    public bool IssuerUniqueIdFromIssuer { get; set; }
    public byte[]? SubjectUniqueId { get; set; }

    public X509Extension? Find(string oid) => Extensions.FirstOrDefault(e => e.Oid?.Value == oid);

    public void Set(X509Extension extension)
    {
        Extensions.RemoveAll(e => e.Oid?.Value == extension.Oid?.Value);
        Extensions.Add(extension);
    }

    /// <summary>Applies the plan to a request (extensions, key identifiers, unique identifiers).</summary>
    public PqcCertificateSigningRequest ToRequest(PqcCertificateSigningRequest request, PqcX509Certificate? issuer)
    {
        foreach (var extension in Extensions)
        {
            request.CertificateExtensions.Add(extension);
        }

        request.SubjectKeyIdentifierMethod = SubjectKeyIdentifierMethod;
        request.AuthorityKeyIdentifierParts = AuthorityKeyIdentifierParts;
        request.SubjectUniqueId = SubjectUniqueId;
        request.IssuerUniqueId = IssuerUniqueId;
        if (IssuerUniqueIdFromIssuer)
        {
            // For a self-signed certificate the issuer is the subject.
            request.IssuerUniqueId = issuer is null
                ? SubjectUniqueId ?? throw new UsageException("issuerUniqueId \"issuer\" on a self-signed certificate needs a subjectUniqueId.")
                : issuer.SubjectUniqueId ?? throw new UsageException($"issuerUniqueId \"issuer\": '{issuer.Subject}' has no subjectUniqueID.");
        }

        return request;
    }
}

/// <summary>Translates a <see cref="CertificateProfile"/> into extensions, applying RFC 5280 criticality defaults.</summary>
internal static class ProfileBuilder
{
    public static CertificatePlan Build(CertificateProfile profile, X500DistinguishedName subject, DateTimeOffset notBefore)
    {
        var plan = new CertificatePlan { Subject = subject };
        var e = profile.Extensions;
        try
        {
            if (e.BasicConstraints is { } bc)
            {
                if (bc.PathLength is not null && !bc.Ca)
                {
                    throw new UsageException("basicConstraints.pathLength is only allowed with ca: true.");
                }

                plan.Set(new X509BasicConstraintsExtension(bc.Ca, bc.PathLength is not null, bc.PathLength ?? 0, bc.Critical ?? true));
            }

            if (e.KeyUsage is { Value.Count: > 0 } ku)
            {
                plan.Set(new X509KeyUsageExtension(ParseKeyUsage(ku.Value), ku.Critical ?? true));
            }

            if (e.ExtendedKeyUsage is { Value.Count: > 0 } eku)
            {
                plan.Set(ExtendedKeyUsage(eku.Value, eku.Critical ?? false));
            }

            if (e.SubjectAltName is { Value.Count: > 0 } san)
            {
                // RFC 5280 4.2.1.6: with an empty subject, the SAN MUST be critical.
                plan.Set(PqcExtensions.SubjectAlternativeName(ParseNames(san.Value, "subjectAltName"), san.Critical ?? subject.RawData.Length <= 2));
            }

            if (e.IssuerAltName is { Value.Count: > 0 } ian)
            {
                plan.Set(PqcExtensions.IssuerAlternativeName(ParseNames(ian.Value, "issuerAltName"), ian.Critical ?? false));
            }

            if (e.SubjectKeyIdentifier is { } ski)
            {
                if (ski.Value is { } hex)
                {
                    plan.Set(new X509SubjectKeyIdentifierExtension(Hex(hex, "subjectKeyIdentifier.value"), ski.Critical ?? false));
                }
                else
                {
                    plan.SubjectKeyIdentifierMethod = ParseKeyIdMethod(ski.Method);
                }
            }

            if (e.AuthorityKeyIdentifier is { } aki)
            {
                plan.AuthorityKeyIdentifierParts =
                    (aki.KeyIdentifier ? PqcAuthorityKeyIdentifierParts.KeyIdentifier : 0) |
                    (aki.IssuerAndSerial ? PqcAuthorityKeyIdentifierParts.IssuerAndSerialNumber : 0);
                plan.AuthorityKeyIdentifierCritical = aki.Critical ?? false;
            }

            if (e.AuthorityInfoAccess is { } aia && (aia.Ocsp?.Count ?? 0) + (aia.CaIssuers?.Count ?? 0) > 0)
            {
                var ext = PqcExtensions.AuthorityInformationAccess(aia.Ocsp, aia.CaIssuers);
                plan.Set(aia.Critical == true ? new X509Extension(ext.Oid!, ext.RawData, true) : ext);
            }

            if (e.CrlDistributionPoints is { Value.Count: > 0 } cdp)
            {
                var points = cdp.Value.Select(p => new PqcCrlDistributionPoint(
                    ParseNames(p.Names ?? [], "crlDistributionPoints.names", bareUriAllowed: true),
                    ParseReasons(p.Reasons),
                    p.CrlIssuer is { Count: > 0 } issuer ? ParseNames(issuer, "crlDistributionPoints.crlIssuer") : null));
                plan.Set(PqcExtensions.CrlDistributionPoints(points, cdp.Critical ?? false));
            }

            if (e.CertificatePolicies is { Value.Count: > 0 } cp)
            {
                var policies = cp.Value.Select(p => new PqcCertificatePolicy(
                    PolicyOid(p.Oid),
                    p.Cps,
                    p.UserNotice?.Select(n => new PqcUserNotice(n.Text, n.Organization, n.Numbers)).ToList()));
                plan.Set(PqcExtensions.CertificatePolicies(policies, cp.Critical ?? false));
            }

            if (e.PolicyMappings is { Value.Count: > 0 } pm)
            {
                plan.Set(PqcExtensions.PolicyMappings(pm.Value.Select(m => (PolicyOid(m.IssuerDomainPolicy), PolicyOid(m.SubjectDomainPolicy))), pm.Critical ?? true));
            }

            if (e.PolicyConstraints is { } pc)
            {
                plan.Set(PqcExtensions.PolicyConstraints(pc.RequireExplicitPolicy, pc.InhibitPolicyMapping, pc.Critical ?? true));
            }

            if (e.InhibitAnyPolicy is { } iap)
            {
                plan.Set(PqcExtensions.InhibitAnyPolicy(iap.SkipCerts, iap.Critical ?? true));
            }

            if (e.NameConstraints is { } nc)
            {
                plan.Set(PqcExtensions.NameConstraints(
                    ParseNames(nc.Permitted ?? [], "nameConstraints.permitted", subtree: true),
                    ParseNames(nc.Excluded ?? [], "nameConstraints.excluded", subtree: true),
                    nc.Critical ?? true));
            }

            if (e.OcspNoCheck is { } onc)
            {
                plan.Set(onc.Critical == true ? new X509Extension(PqcExtensions.OcspNoCheckOid, [0x05, 0x00], true) : PqcExtensions.OcspNoCheck());
            }

            if (e.PrivateKeyUsagePeriod is { } pkup)
            {
                var start = pkup.NotBefore ?? (pkup.Days is not null ? notBefore : null);
                var end = pkup.NotAfter ?? (pkup.Days is { } days ? notBefore.AddDays(days) : null);
                var ext = PqcExtensions.PrivateKeyUsagePeriod(start, end);
                plan.Set(pkup.Critical == true ? new X509Extension(ext.Oid!, ext.RawData, true) : ext);
            }

            if (e.SubjectDirectoryAttributes is { } sda)
            {
                var attributes = new List<PqcAttribute>();
                if (sda.DateOfBirth is { } dob)
                {
                    attributes.Add(PqcExtensions.DateOfBirth(DateOnly.TryParseExact(dob, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date)
                        ? date : throw new UsageException($"subjectDirectoryAttributes.dateOfBirth '{dob}' is not yyyy-MM-dd.")));
                }

                if (sda.PlaceOfBirth is { } place)
                {
                    attributes.Add(PqcExtensions.PlaceOfBirth(place));
                }

                if (sda.Gender is { } gender)
                {
                    attributes.Add(PqcExtensions.Gender(gender));
                }

                if (sda.CountryOfCitizenship is { Count: > 0 } citizenship)
                {
                    attributes.Add(PqcExtensions.CountryOfCitizenship(citizenship));
                }

                if (sda.CountryOfResidence is { Count: > 0 } residence)
                {
                    attributes.Add(PqcExtensions.CountryOfResidence(residence));
                }

                foreach (var other in sda.Other ?? [])
                {
                    attributes.Add(new PqcAttribute(Oid(other.Oid, "subjectDirectoryAttributes.other.oid"), [AttributeValue(other)]));
                }

                if (attributes.Count > 0)
                {
                    var ext = PqcExtensions.SubjectDirectoryAttributes(attributes);
                    plan.Set(sda.Critical == true ? new X509Extension(ext.Oid!, ext.RawData, true) : ext);
                }
            }

            foreach (var custom in e.Custom ?? [])
            {
                byte[] der = Hex(custom.Der, $"custom {custom.Oid} der");
                try
                {
                    new AsnReader(der, AsnEncodingRules.DER).ReadEncodedValue();
                }
                catch (AsnContentException)
                {
                    throw new UsageException($"custom extension {custom.Oid}: der is not a DER value.");
                }

                plan.Set(new X509Extension(Oid(custom.Oid, "custom.oid"), der, custom.Critical ?? false));
            }

            if (profile.SerialNumber is { } serial)
            {
                plan.SerialNumber = Hex(serial, "serialNumber");
            }

            if (profile.SubjectUniqueId is { } subjectUid)
            {
                plan.SubjectUniqueId = Hex(subjectUid, "subjectUniqueId");
            }

            if (profile.IssuerUniqueId is { } issuerUid)
            {
                if (issuerUid.Equals("issuer", StringComparison.OrdinalIgnoreCase))
                {
                    plan.IssuerUniqueIdFromIssuer = true;
                }
                else
                {
                    plan.IssuerUniqueId = Hex(issuerUid, "issuerUniqueId");
                }
            }
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or CryptographicException)
        {
            throw new UsageException(ex.Message);
        }

        return plan;
    }

    public static X509KeyUsageFlags ParseKeyUsage(IEnumerable<string> names)
    {
        var flags = X509KeyUsageFlags.None;
        foreach (var name in names)
        {
            flags |= PqcExtensions.KeyUsages.TryGetValue(name.Trim(), out var flag)
                ? flag
                : throw new UsageException($"Unknown key usage '{name}'; use {string.Join(", ", PqcExtensions.KeyUsages.Keys)}.");
        }

        return flags;
    }

    public static X509EnhancedKeyUsageExtension ExtendedKeyUsage(IEnumerable<string> names, bool critical)
    {
        var oids = new OidCollection();
        foreach (var name in names.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            oids.Add(new System.Security.Cryptography.Oid(PqcExtensions.ExtendedKeyUsages.TryGetValue(name.Trim(), out var oid) ? oid : Oid(name, "extendedKeyUsage")));
        }

        return new X509EnhancedKeyUsageExtension(oids, critical);
    }

    public static List<PqcGeneralName> ParseNames(IEnumerable<string> values, string what, bool subtree = false, bool bareUriAllowed = false)
    {
        var names = new List<PqcGeneralName>();
        foreach (var value in values)
        {
            try
            {
                names.Add(bareUriAllowed && (value.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || value.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || value.StartsWith("ldap://", StringComparison.OrdinalIgnoreCase))
                    ? PqcGeneralName.FromUri(value)
                    : PqcGeneralName.Parse(value, allowSubnet: subtree));
            }
            catch (Exception ex) when (ex is FormatException or ArgumentException or CryptographicException)
            {
                throw new UsageException($"{what}: {ex.Message}");
            }
        }

        return names;
    }

    public static PqcKeyIdentifierMethod? ParseKeyIdMethod(string? method) => (method ?? "sha384").ToLowerInvariant() switch
    {
        "sha384" => PqcKeyIdentifierMethod.Sha384Truncated,
        "sha256" => PqcKeyIdentifierMethod.Sha256Truncated,
        "sha512" => PqcKeyIdentifierMethod.Sha512Truncated,
        "sha1" => PqcKeyIdentifierMethod.Sha1,
        "sha1-short" => PqcKeyIdentifierMethod.Sha1Short,
        "none" => null,
        _ => throw new UsageException($"subjectKeyIdentifier.method '{method}': use sha384, sha256, sha512, sha1, sha1-short or none."),
    };

    public static PqcCrlReasons ParseReasons(IEnumerable<string>? reasons)
    {
        var flags = PqcCrlReasons.None;
        foreach (var reason in reasons ?? [])
        {
            flags |= Enum.TryParse<PqcCrlReasons>(reason, ignoreCase: true, out var flag) && flag is not PqcCrlReasons.None and not PqcCrlReasons.Unused
                ? flag
                : throw new UsageException($"Unknown CRL reason '{reason}'; use keyCompromise, cACompromise, affiliationChanged, superseded, cessationOfOperation, certificateHold, privilegeWithdrawn or aACompromise.");
        }

        return flags;
    }

    public static string PolicyOid(string value) =>
        value.Equals("anyPolicy", StringComparison.OrdinalIgnoreCase) ? PqcExtensions.AnyPolicyOid : Oid(value, "policy");

    public static string Oid(string value, string what)
    {
        value = value.Trim();
        var writer = new AsnWriter(AsnEncodingRules.DER);
        try
        {
            writer.WriteObjectIdentifier(value);
        }
        catch (ArgumentException)
        {
            throw new UsageException($"{what}: '{value}' is not an object identifier (dotted decimal, e.g. 1.3.6.1.4.1.99999.1).");
        }

        return value;
    }

    public static byte[] Hex(string value, string what)
    {
        try
        {
            byte[] bytes = Convert.FromHexString(value.Replace(":", "", StringComparison.Ordinal).Replace(" ", "", StringComparison.Ordinal));
            return bytes.Length > 0 ? bytes : throw new FormatException();
        }
        catch (FormatException)
        {
            throw new UsageException($"{what}: '{value}' is not hexadecimal.");
        }
    }

    private static byte[] AttributeValue(AttributeProfile attribute)
    {
        if (attribute.Der is { } der)
        {
            return Hex(der, $"attribute {attribute.Oid}");
        }

        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteCharacterString(UniversalTagNumber.UTF8String, attribute.Utf8 ?? throw new UsageException($"attribute {attribute.Oid} needs utf8 or der."));
        return writer.Encode();
    }
}
