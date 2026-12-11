using System.Security.Cryptography.X509Certificates;

namespace PqcCrypto.Cli.Profiles;

internal enum Severity
{
    Warning,
    Error,
}

internal sealed record Finding(Severity Severity, string Message)
{
    public override string ToString() => $"{(Severity == Severity.Error ? "error" : "warning")}: {Message}";
}

/// <summary>
/// Checks a planned certificate against RFC 5280 and the key type before it is signed. Errors describe certificates
/// that relying parties will reject or that misuse the key; warnings describe non-conformant but usable choices.
/// </summary>
internal static class ProfileLinter
{
    private const X509KeyUsageFlags EncryptionUsages =
        X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment | X509KeyUsageFlags.KeyAgreement |
        X509KeyUsageFlags.EncipherOnly | X509KeyUsageFlags.DecipherOnly;

    public static List<Finding> Lint(CertificatePlan plan, PqcPublicKey subjectKey, bool selfSigned)
    {
        var findings = new List<Finding>();
        void Error(string message) => findings.Add(new Finding(Severity.Error, message));
        void Warn(string message) => findings.Add(new Finding(Severity.Warning, message));

        var bc = plan.Find(PqcExtensions.BasicConstraintsOid) as X509BasicConstraintsExtension;
        var ku = plan.Find(PqcExtensions.KeyUsageOid) as X509KeyUsageExtension;
        var eku = plan.Find(PqcExtensions.ExtendedKeyUsageOid) as X509EnhancedKeyUsageExtension;
        bool isCa = bc?.CertificateAuthority == true;
        var usages = ku?.KeyUsages ?? X509KeyUsageFlags.None;
        bool kem = subjectKey.IsKeyEncapsulation;

        // ---- key type
        if (kem)
        {
            if (isCa)
            {
                Error($"a {subjectKey.AlgorithmName} key cannot sign, so it cannot be a CA (basicConstraints ca: true).");
            }

            if (selfSigned)
            {
                Error($"a {subjectKey.AlgorithmName} key cannot sign, so it cannot be self-signed.");
            }

            if (ku is null)
            {
                Warn("ML-KEM certificates should carry keyUsage keyEncipherment (and nothing else).");
            }
            else if (usages != X509KeyUsageFlags.KeyEncipherment)
            {
                Error($"an ML-KEM key may only have keyUsage keyEncipherment (got {Names(usages)}).");
            }
        }
        else if ((usages & EncryptionUsages) != 0)
        {
            Error($"a {subjectKey.AlgorithmName} signature key cannot be used for {Names(usages & EncryptionUsages)}.");
        }

        // ---- basicConstraints and keyUsage (RFC 5280 4.2.1.3, 4.2.1.9)
        if (isCa)
        {
            if (!bc!.Critical)
            {
                Warn("basicConstraints MUST be critical in a CA certificate (RFC 5280 4.2.1.9).");
            }

            if (ku is null)
            {
                Warn("a CA certificate should have keyUsage keyCertSign (RFC 5280 4.2.1.3).");
            }
            else if ((usages & X509KeyUsageFlags.KeyCertSign) == 0)
            {
                Error("a CA certificate needs keyUsage keyCertSign to issue certificates.");
            }
        }
        else if ((usages & X509KeyUsageFlags.KeyCertSign) != 0)
        {
            Error("keyUsage keyCertSign requires basicConstraints ca: true (RFC 5280 4.2.1.9).");
        }

        if (bc is { HasPathLengthConstraint: true } && (usages & X509KeyUsageFlags.KeyCertSign) == 0 && ku is not null)
        {
            Error("pathLength requires keyUsage keyCertSign (RFC 5280 4.2.1.9).");
        }

        if (ku is not null && usages == X509KeyUsageFlags.None)
        {
            Error("keyUsage must assert at least one usage.");
        }

        if ((usages & (X509KeyUsageFlags.EncipherOnly | X509KeyUsageFlags.DecipherOnly)) != 0 && (usages & X509KeyUsageFlags.KeyAgreement) == 0)
        {
            Error("encipherOnly / decipherOnly are only meaningful with keyAgreement.");
        }

        // ---- subject and subjectAltName (4.1.2.6, 4.2.1.6)
        var san = plan.Find(PqcExtensions.SubjectAltNameOid);
        bool emptySubject = plan.Subject.RawData.Length <= 2;
        if (emptySubject)
        {
            if (isCa)
            {
                Error("a CA certificate needs a non-empty subject (RFC 5280 4.1.2.6).");
            }

            if (san is null)
            {
                Error("an empty subject requires a subjectAltName (RFC 5280 4.2.1.6).");
            }
            else if (!san.Critical)
            {
                Warn("with an empty subject, subjectAltName MUST be critical (RFC 5280 4.2.1.6).");
            }
        }

        // ---- extensions that belong in CA certificates only
        foreach (var (oid, name) in new[]
        {
            (PqcExtensions.NameConstraintsOid, "nameConstraints"),
            (PqcExtensions.PolicyMappingsOid, "policyMappings"),
            (PqcExtensions.PolicyConstraintsOid, "policyConstraints"),
            (PqcExtensions.InhibitAnyPolicyOid, "inhibitAnyPolicy"),
        })
        {
            if (plan.Find(oid) is not null && !isCa)
            {
                Error($"{name} is only meaningful in a CA certificate (RFC 5280 4.2.1).");
            }
        }

        // ---- criticality rules
        foreach (var (oid, name) in new[]
        {
            (PqcExtensions.NameConstraintsOid, "nameConstraints"),
            (PqcExtensions.PolicyConstraintsOid, "policyConstraints"),
            (PqcExtensions.InhibitAnyPolicyOid, "inhibitAnyPolicy"),
        })
        {
            if (plan.Find(oid) is { Critical: false })
            {
                Warn($"{name} MUST be critical (RFC 5280 4.2.1).");
            }
        }

        if (plan.Find(PqcExtensions.PolicyMappingsOid) is { Critical: false })
        {
            Warn("policyMappings SHOULD be critical (RFC 5280 4.2.1.5).");
        }

        foreach (var (oid, name) in new[]
        {
            (PqcExtensions.SubjectKeyIdentifierOid, "subjectKeyIdentifier"),
            (PqcExtensions.AuthorityInfoAccessOid, "authorityInfoAccess"),
            (PqcExtensions.SubjectDirectoryAttributesOid, "subjectDirectoryAttributes"),
        })
        {
            if (plan.Find(oid) is { Critical: true })
            {
                Error($"{name} MUST NOT be critical (RFC 5280 4.2).");
            }
        }

        if (plan.AuthorityKeyIdentifierCritical)
        {
            Error("authorityKeyIdentifier MUST NOT be critical (RFC 5280 4.2.1.1).");
        }

        if (plan.Find(PqcExtensions.IssuerAltNameOid) is { Critical: true })
        {
            Warn("issuerAltName SHOULD NOT be critical (RFC 5280 4.2.1.7).");
        }

        if (plan.Find(PqcExtensions.CrlDistributionPointsOid) is { Critical: true })
        {
            Warn("cRLDistributionPoints SHOULD be non-critical (RFC 5280 4.2.1.13).");
        }

        if (eku is not null && eku.Critical && eku.EnhancedKeyUsages.Cast<System.Security.Cryptography.Oid>().Any(o => o.Value == "2.5.29.37.0"))
        {
            Warn("anyExtendedKeyUsage SHOULD NOT be used in a critical extendedKeyUsage (RFC 5280 4.2.1.12).");
        }

        // ---- key identifiers (4.2.1.1, 4.2.1.2)
        bool hasSki = plan.Find(PqcExtensions.SubjectKeyIdentifierOid) is not null || plan.SubjectKeyIdentifierMethod is not null;
        if (isCa && !hasSki)
        {
            Warn("CA certificates MUST include a subjectKeyIdentifier (RFC 5280 4.2.1.2).");
        }

        if (!selfSigned && plan.AuthorityKeyIdentifierParts == PqcAuthorityKeyIdentifierParts.None)
        {
            Warn("certificates not self-signed MUST include an authorityKeyIdentifier (RFC 5280 4.2.1.1).");
        }

        // ---- the rest
        if (plan.Find(PqcExtensions.OcspNoCheckOid) is not null &&
            eku?.EnhancedKeyUsages.Cast<System.Security.Cryptography.Oid>().Any(o => o.Value == "1.3.6.1.5.5.7.3.9") != true)
        {
            Warn("ocspNoCheck belongs in OCSP responder certificates, which have extendedKeyUsage OCSPSigning (RFC 6960 4.2.2.2).");
        }

        if (plan.Find(PqcExtensions.PrivateKeyUsagePeriodOid) is not null)
        {
            Warn("privateKeyUsagePeriod is not part of the RFC 5280 profile; most relying parties ignore it.");
        }

        if (plan.IssuerUniqueId is not null || plan.IssuerUniqueIdFromIssuer || plan.SubjectUniqueId is not null)
        {
            Warn("unique identifiers: conforming CAs MUST NOT generate certificates with them (RFC 5280 4.1.2.8).");
        }

        if (plan.Find(PqcExtensions.InhibitAnyPolicyOid) is not null || plan.Find(PqcExtensions.PolicyConstraintsOid) is not null)
        {
            if (plan.Find(PqcExtensions.CertificatePoliciesOid) is null)
            {
                Warn("policy constraints without certificatePolicies: certificates below this CA will fail policy validation unless it asserts policies.");
            }
        }

        if (bc is null && (isCa || !kem) && plan.Find(PqcExtensions.KeyUsageOid) is null && plan.Find(PqcExtensions.ExtendedKeyUsageOid) is null)
        {
            Warn("no basicConstraints, keyUsage or extendedKeyUsage: the certificate's purpose is unrestricted.");
        }

        return findings;
    }

    /// <summary>Prints the findings; throws if there are errors (unless <paramref name="lenient"/>).</summary>
    public static void Report(IReadOnlyList<Finding> findings, bool lenient)
    {
        foreach (var finding in findings)
        {
            if (finding.Severity == Severity.Error && !lenient)
            {
                Log.Fail(finding.Message);
            }
            else
            {
                Log.Warn(finding.Message);
            }
        }

        if (!lenient && findings.Any(f => f.Severity == Severity.Error))
        {
            throw new UsageException("the certificate would not conform (see above); fix the profile, or pass --lenient to issue it anyway.");
        }
    }

    private static string Names(X509KeyUsageFlags flags) =>
        string.Join(", ", PqcExtensions.KeyUsages.Where(kv => kv.Key != "contentCommitment" && (flags & kv.Value) != 0).Select(kv => kv.Key));
}
