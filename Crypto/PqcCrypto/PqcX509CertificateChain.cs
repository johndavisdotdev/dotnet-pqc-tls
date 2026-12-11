using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace PqcCrypto;

/// <summary>Chain-building settings, the counterpart of <see cref="X509ChainPolicy"/> with a custom root trust store.</summary>
public sealed class PqcX509ChainPolicy
{
    /// <summary>Trust anchors. A chain is trusted only if it ends at one of these (compared by exact DER).</summary>
    public PqcX509CertificateCollection CustomTrustStore { get; } = [];

    /// <summary>Additional certificates (typically intermediates) to consider when building the chain.</summary>
    public PqcX509CertificateCollection ExtraStore { get; } = [];

    /// <summary>The time to validate at. Defaults to the current time when <see langword="null"/>.</summary>
    public DateTimeOffset? VerificationTime { get; set; }

    /// <summary>Errors to tolerate, as <see cref="X509ChainPolicy.VerificationFlags"/>.</summary>
    public X509VerificationFlags VerificationFlags { get; set; } = X509VerificationFlags.NoFlag;

    /// <summary>
    /// The user-initial-policy-set of RFC 5280 6.1.1 (c): certificate policies acceptable to the relying party. Empty
    /// (the default) means any policy (anyPolicy, 2.5.29.32.0).
    /// </summary>
    public OidCollection CertificatePolicy { get; } = [];

    /// <summary>initial-explicit-policy (RFC 5280 6.1.1 (f)): the path must be valid for at least one acceptable policy.</summary>
    public bool RequireExplicitPolicy { get; set; }

    /// <summary>initial-policy-mapping-inhibit (RFC 5280 6.1.1 (e)): policy mappings in the path are not honoured.</summary>
    public bool InhibitPolicyMapping { get; set; }

    /// <summary>initial-any-policy-inhibit (RFC 5280 6.1.1 (g)): anyPolicy in a certificate does not match other policies.</summary>
    public bool InhibitAnyPolicy { get; set; }
}

/// <summary>One certificate in a built chain and the problems found with it.</summary>
public sealed class PqcX509ChainElement
{
    internal PqcX509ChainElement(PqcX509Certificate certificate) => Certificate = certificate;

    public PqcX509Certificate Certificate { get; }

    public X509ChainStatusFlags Status { get; internal set; }

    public List<string> StatusMessages { get; } = [];

    internal void Add(X509ChainStatusFlags flag, string message)
    {
        Status |= flag;
        StatusMessages.Add(message);
    }
}

/// <summary>
/// Builds and validates a certificate path, the counterpart of <see cref="X509Chain"/>: it builds a path from the
/// leaf through <see cref="PqcX509ChainPolicy.ExtraStore"/> to a trust anchor in
/// <see cref="PqcX509ChainPolicy.CustomTrustStore"/> and checks it against RFC 5280 section 6.
/// </summary>
/// <remarks>
/// <para>
/// Checks: signatures, validity periods, basicConstraints (CA flag and pathLenConstraint), keyUsage keyCertSign on
/// issuers, unrecognized critical extensions, name constraints (6.1.3 (b), (c) and 6.1.4 (g): dNSName, rfc822Name,
/// iPAddress, uniformResourceIdentifier and directoryName, with the subject DN and its emailAddress attributes; a
/// constraint on any other name form rejects certificates carrying a name of that form), and certificate policies
/// (certificatePolicies, policyMappings, policyConstraints and inhibitAnyPolicy, with the
/// <see cref="PqcX509ChainPolicy.CertificatePolicy"/>, <see cref="PqcX509ChainPolicy.RequireExplicitPolicy"/>,
/// <see cref="PqcX509ChainPolicy.InhibitPolicyMapping"/> and <see cref="PqcX509ChainPolicy.InhibitAnyPolicy"/>
/// inputs; the result is <see cref="ValidPolicies"/>). Revocation is not checked.
/// </para>
/// <para>
/// The trust anchor is an input to path validation (RFC 5280 6.1), not a path certificate: its signature and validity
/// are checked as before, but its own nameConstraints and policy extensions are ignored, as most implementations do
/// (RFC 5937 describes optionally honouring them). Constrain an anchor by issuing a constrained intermediate instead.
/// When the chain does not reach a trust anchor, a self-signed certificate at its end is treated the same way.
/// </para>
/// </remarks>
public sealed class PqcX509CertificateChain
{
    private const int MaxDepth = 16;

    private static readonly HashSet<string> UnderstoodExtensions =
    [
        PqcAlgorithms.BasicConstraints,
        PqcAlgorithms.KeyUsage,
        PqcAlgorithms.ExtendedKeyUsage,
        PqcAlgorithms.SubjectAltName,
        PqcAlgorithms.SubjectKeyIdentifier,
        PqcAlgorithms.AuthorityKeyIdentifier,
        ChainNameConstraints.NameConstraintsOid,
        ChainPolicyProcessing.CertificatePoliciesOid,
        ChainPolicyProcessing.PolicyMappingsOid,
        ChainPolicyProcessing.PolicyConstraintsOid,
        ChainPolicyProcessing.InhibitAnyPolicyOid,
    ];

    private readonly List<PqcX509ChainElement> elements = [];
    private IReadOnlyList<string> validPolicies = [];

    public PqcX509ChainPolicy ChainPolicy { get; set; } = new();

    /// <summary>The chain from the leaf (index 0) toward the root, after <see cref="Build"/>.</summary>
    public IReadOnlyList<PqcX509ChainElement> ChainElements => elements;

    /// <summary>The combined status of all elements.</summary>
    public X509ChainStatusFlags ChainStatus => elements.Aggregate(X509ChainStatusFlags.NoError, (s, e) => s | e.Status);

    /// <summary>All problems found, one message per problem.</summary>
    public IEnumerable<string> ChainStatusMessages =>
        elements.SelectMany((e, i) => e.StatusMessages.Select(m => $"[{i}] {e.Certificate.Subject}: {m}"));

    /// <summary>The certificates of the chain, leaf first.</summary>
    public IEnumerable<PqcX509Certificate> Certificates => elements.Select(e => e.Certificate);

    /// <summary>
    /// After <see cref="Build"/>, the certificate policies the path is valid for, intersected with
    /// <see cref="PqcX509ChainPolicy.CertificatePolicy"/> (the user-constrained-policy-set of RFC 5280 6.1.6, as dotted
    /// OIDs, sorted). Policies are named as in the trust anchor's domain, i.e. before any policy mapping. Contains
    /// anyPolicy (2.5.29.32.0) when the path asserts it throughout and no initial policy set was given. Empty when the
    /// path is valid for no policy (including when it carries no certificatePolicies).
    /// </summary>
    public IReadOnlyList<string> ValidPolicies => validPolicies;

    /// <summary>
    /// Builds a chain for <paramref name="certificate"/> and validates it. Returns <see langword="true"/> when the chain
    /// reaches a trust anchor with no errors (other than those allowed by <see cref="PqcX509ChainPolicy.VerificationFlags"/>).
    /// </summary>
    public bool Build(PqcX509Certificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        elements.Clear();
        validPolicies = [];
        var time = ChainPolicy.VerificationTime ?? DateTimeOffset.UtcNow;

        // Path building: follow issuer links, preferring a trust anchor, then candidates whose SKI matches the AKI.
        var path = new List<PqcX509Certificate> { certificate };
        bool anchored = IsTrustAnchor(certificate);
        while (!anchored && path.Count < MaxDepth)
        {
            var current = path[^1];
            var issuer = FindIssuer(current, path);
            if (issuer is null)
            {
                break;
            }

            path.Add(issuer);
            anchored = IsTrustAnchor(issuer);
        }

        foreach (var c in path)
        {
            elements.Add(new PqcX509ChainElement(c));
        }

        var last = elements[^1];
        bool endsAtRoot = anchored;
        if (!anchored)
        {
            if (last.Certificate.IsSelfIssued && last.Certificate.PublicKey.IsSupported && last.Certificate.VerifySignature(last.Certificate))
            {
                last.Add(X509ChainStatusFlags.UntrustedRoot, "The chain ends at a self-signed certificate that is not a trust anchor.");
                endsAtRoot = true;
            }
            else
            {
                last.Add(X509ChainStatusFlags.PartialChain, "No issuer certificate was found; the chain does not reach a trust anchor.");
            }
        }

        // Path validation, from the leaf up.
        for (int i = 0; i < elements.Count; i++)
        {
            var element = elements[i];
            var cert = element.Certificate;

            if (time < cert.NotBefore || time > cert.NotAfter)
            {
                element.Add(X509ChainStatusFlags.NotTimeValid, $"Not valid at {time:u} (valid {cert.NotBefore:u} to {cert.NotAfter:u}).");
            }

            foreach (var extension in cert.Extensions)
            {
                if (extension.Critical && !UnderstoodExtensions.Contains(extension.Oid?.Value ?? ""))
                {
                    element.Add(X509ChainStatusFlags.HasNotSupportedCriticalExtension, $"Unsupported critical extension {extension.Oid?.Value}.");
                }
            }

            // Signature: by the next certificate up, or by itself for the anchor at the end.
            var issuer = i + 1 < elements.Count ? elements[i + 1].Certificate : cert.IsSelfIssued ? cert : null;
            if (issuer is not null)
            {
                if (!issuer.PublicKey.IsSupported)
                {
                    element.Add(X509ChainStatusFlags.NotSignatureValid, $"The issuer's key algorithm {issuer.PublicKey.AlgorithmName} is not supported.");
                }
                else if (!cert.VerifySignature(issuer))
                {
                    element.Add(X509ChainStatusFlags.NotSignatureValid, "The signature is not valid.");
                }
            }

            if (i > 0)
            {
                // Every certificate above the leaf issues certificates.
                var bc = cert.GetExtension<X509BasicConstraintsExtension>();
                if (bc is null || !bc.CertificateAuthority)
                {
                    element.Add(X509ChainStatusFlags.InvalidBasicConstraints, "Issuer is not a certificate authority (basicConstraints).");
                }
                else if (bc.HasPathLengthConstraint && CountNonSelfIssuedIntermediatesBelow(i) > bc.PathLengthConstraint)
                {
                    element.Add(X509ChainStatusFlags.InvalidBasicConstraints, $"The path length constraint {bc.PathLengthConstraint} is exceeded.");
                }

                var ku = cert.GetExtension<X509KeyUsageExtension>();
                if (ku is not null && (ku.KeyUsages & X509KeyUsageFlags.KeyCertSign) == 0)
                {
                    element.Add(X509ChainStatusFlags.NotValidForUsage, "Issuer key usage does not include keyCertSign.");
                }

                var child = elements[i - 1].Certificate;
                if (!child.IssuerName.RawData.AsSpan().SequenceEqual(cert.SubjectName.RawData))
                {
                    elements[i - 1].Add(X509ChainStatusFlags.PartialChain, "The issuer name does not match the next certificate's subject.");
                }
            }
        }

        // RFC 5280 6.1 processing of name constraints and certificate policies runs from the certificate issued by the
        // trust anchor down to the leaf. The anchor (or the untrusted root that stands in for it) is not processed.
        var processingPath = elements.Take(endsAtRoot ? elements.Count - 1 : elements.Count).Reverse().ToList();
        ChainNameConstraints.Process(processingPath);
        validPolicies = ChainPolicyProcessing.Process(processingPath, ChainPolicy);

        return IsAcceptable(ChainStatus);
    }

    /// <summary>The CA certificates above the leaf (intermediates and root), leaf excluded.</summary>
    public PqcX509CertificateCollection GetIssuerCertificates() => new(Certificates.Skip(1));

    private bool IsAcceptable(X509ChainStatusFlags status)
    {
        var flags = ChainPolicy.VerificationFlags;
        if ((flags & X509VerificationFlags.IgnoreNotTimeValid) != 0)
        {
            status &= ~X509ChainStatusFlags.NotTimeValid;
        }

        if ((flags & X509VerificationFlags.AllowUnknownCertificateAuthority) != 0)
        {
            status &= ~(X509ChainStatusFlags.UntrustedRoot | X509ChainStatusFlags.PartialChain);
        }

        if ((flags & X509VerificationFlags.IgnoreInvalidBasicConstraints) != 0)
        {
            status &= ~X509ChainStatusFlags.InvalidBasicConstraints;
        }

        if ((flags & X509VerificationFlags.IgnoreWrongUsage) != 0)
        {
            status &= ~X509ChainStatusFlags.NotValidForUsage;
        }

        if ((flags & X509VerificationFlags.IgnoreInvalidName) != 0)
        {
            status &= ~(X509ChainStatusFlags.InvalidNameConstraints | X509ChainStatusFlags.HasNotSupportedNameConstraint
                | X509ChainStatusFlags.HasNotPermittedNameConstraint | X509ChainStatusFlags.HasExcludedNameConstraint);
        }

        if ((flags & X509VerificationFlags.IgnoreInvalidPolicy) != 0)
        {
            status &= ~(X509ChainStatusFlags.InvalidPolicyConstraints | X509ChainStatusFlags.NoIssuanceChainPolicy);
        }

        return status == X509ChainStatusFlags.NoError;
    }

    private int CountNonSelfIssuedIntermediatesBelow(int index)
    {
        // RFC 5280 6.1.4 (l)/(m): pathLenConstraint bounds the non-self-issued intermediates that follow (leaf excluded).
        int count = 0;
        for (int j = 1; j < index; j++)
        {
            if (!elements[j].Certificate.IsSelfIssued)
            {
                count++;
            }
        }

        return count;
    }

    private bool IsTrustAnchor(PqcX509Certificate certificate) => ChainPolicy.CustomTrustStore.Contains(certificate);

    private PqcX509Certificate? FindIssuer(PqcX509Certificate certificate, List<PqcX509Certificate> path)
    {
        // A self-signed certificate ends the path. A self-issued one that is not self-signed (e.g. a CA key rollover
        // certificate, RFC 5280 6.1) is an intermediate, issued by another certificate with the same name.
        if (certificate.IsSelfSigned)
        {
            return null;
        }

        byte[]? aki = certificate.AuthorityKeyIdentifier;
        var candidates = ChainPolicy.CustomTrustStore.Concat(ChainPolicy.ExtraStore)
            .Where(c => c.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData))
            .Where(c => !path.Contains(c))
            .Distinct()
            .OrderByDescending(c => aki is not null && c.SubjectKeyIdentifier is { } ski && ski.AsSpan().SequenceEqual(aki))
            .ThenByDescending(IsTrustAnchor)
            .ToList();

        // Of the name matches, prefer one whose key actually verifies the signature.
        return candidates.FirstOrDefault(c => c.PublicKey.IsSupported && certificate.VerifySignature(c)) ?? candidates.FirstOrDefault();
    }
}
