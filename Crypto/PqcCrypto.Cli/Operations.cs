using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PqcCrypto.Cli.Profiles;

namespace PqcCrypto.Cli;

/// <summary>Where to write a certificate and its key. Every path is optional; at least one must be set.</summary>
internal sealed class OutputSpec
{
    public string? PfxPath { get; set; }
    public string? PfxPassword { get; set; }
    public string? CertPath { get; set; }
    public string? KeyPath { get; set; }
    public string? KeyPassword { get; set; }
    public string? ChainPath { get; set; }
    public string? FullChainPath { get; set; }
    public bool Force { get; set; }

    public bool Any => PfxPath is not null || CertPath is not null || KeyPath is not null || ChainPath is not null || FullChainPath is not null;

    public void Preflight()
    {
        if (PfxPath is not null && PfxPassword is null)
        {
            throw new UsageException("--pfx requires --password (use pass: for an empty password).");
        }

        FileOutput.Preflight(Force, PfxPath, CertPath, KeyPath, ChainPath, FullChainPath);
    }

    public void Write(PqcX509Certificate certificate, IReadOnlyList<PqcX509Certificate> issuers)
    {
        if (PfxPath is not null)
        {
            FileOutput.WriteBytes(PfxPath, certificate.ExportPkcs12(PfxPassword!, issuers), secret: certificate.HasPrivateKey, Force);
        }

        if (CertPath is not null)
        {
            FileOutput.WriteText(CertPath, certificate.ExportCertificatePem(), secret: false, Force);
        }

        if (KeyPath is not null)
        {
            FileOutput.WritePrivateKey(KeyPath, certificate.PrivateKey ?? throw new InvalidOperationException("No private key to write."), KeyPassword, Force);
        }

        if (ChainPath is not null)
        {
            FileOutput.WriteText(ChainPath, new PqcX509CertificateCollection(issuers).ExportCertificatePems(), secret: false, Force);
        }

        if (FullChainPath is not null)
        {
            using var leaf = certificate.WithoutPrivateKey();
            FileOutput.WriteText(FullChainPath, new PqcX509CertificateCollection([leaf, .. issuers]).ExportCertificatePems(), secret: false, Force);
        }
    }
}

/// <summary>The issuing CA: its certificate (with key) and the rest of its chain.</summary>
internal sealed class IssuerMaterial(PqcX509Certificate certificate, PqcX509CertificateCollection all) : IDisposable
{
    public PqcX509Certificate Certificate { get; } = certificate;
    public PqcX509CertificateCollection AllCertificates { get; } = all;

    public void Dispose() => AllCertificates.Dispose();

    public static IssuerMaterial Load(string? pfx, string? pfxPassword, string? certPath, string? keyPath, string? keyPassword, IEnumerable<string> chainPaths)
    {
        PqcX509CertificateCollection all;
        if (pfx is not null)
        {
            if (certPath is not null || keyPath is not null)
            {
                throw new UsageException("Use either --ca-pfx or --ca-cert/--ca-key, not both.");
            }

            all = PqcX509CertificateCollection.LoadPkcs12FromFile(pfx, pfxPassword ?? throw new UsageException("--ca-pfx requires --ca-password."));
        }
        else if (certPath is not null && keyPath is not null)
        {
            string keyPem = File.ReadAllText(keyPath);
            all = [keyPassword is null
                ? PqcX509Certificate.CreateFromPem(File.ReadAllText(certPath), keyPem)
                : PqcX509Certificate.CreateFromEncryptedPem(File.ReadAllText(certPath), keyPem, keyPassword)];
        }
        else
        {
            throw new UsageException("Specify the CA with --ca-pfx <file> --ca-password <secret>, or --ca-cert <pem> --ca-key <pem>.");
        }

        foreach (var path in chainPaths)
        {
            all.ImportFromPemFile(path);
        }

        var signer = all.FirstOrDefault(c => c.HasPrivateKey);
        if (signer is null)
        {
            all.Dispose();
            throw new UsageException("The CA input contains no certificate with a private key.");
        }

        if (!signer.IsCertificateAuthority)
        {
            all.Dispose();
            throw new UsageException($"'{signer.Subject}' is not a CA certificate.");
        }

        if (!signer.PrivateKey!.CanSign)
        {
            all.Dispose();
            throw new UsageException($"'{signer.Subject}' has a {signer.PrivateKey.AlgorithmName} key, which cannot sign.");
        }

        return new IssuerMaterial(signer, all);
    }
}

/// <summary>The subject key for <see cref="Operations.Issue"/>: from a CSR, or a bare public key (ML-KEM).</summary>
internal sealed record SubjectKeySource(string? CsrPath, string? PublicKeyPath);

/// <summary>What a command or the wizard asks for; shared so both run exactly the same code.</summary>
internal static class Operations
{
    private static readonly TimeSpan Backdate = TimeSpan.FromMinutes(5);

    // ------------------------------------------------------------------ root

    public static PqcX509Certificate CreateRoot(CertificateProfile profile, OutputSpec outputs, bool lenient)
    {
        string algorithm = KeyAlgorithms.Normalize(profile.Algorithm ?? "SQIsign-V");
        if (KeyAlgorithms.IsKem(algorithm))
        {
            throw new UsageException($"{algorithm} keys cannot sign, so a root CA needs a signature key (SQIsign-I/-III/-V or QR-UOV-I/-III/-V).");
        }

        var subject = RequireSubject(profile, "root");
        if (!outputs.Any)
        {
            throw new UsageException("No output: give --pfx <file> --password <secret>, and/or --cert <file> --key-out <file>.");
        }

        if (outputs.CertPath is not null && outputs.KeyPath is null && outputs.PfxPath is null)
        {
            throw new UsageException("--cert without --pfx needs --key-out, or the new private key would be lost.");
        }

        outputs.Preflight();
        var (notBefore, notAfter) = Validity(profile, 3650, issuer: null);
        var plan = ProfileBuilder.Build(profile, subject, notBefore);
        using var keys = KeyAlgorithms.Generate(algorithm);
        ProfileLinter.Report(ProfileLinter.Lint(plan, keys.PublicKey, selfSigned: true), lenient);

        var request = plan.ToRequest(new PqcCertificateSigningRequest(subject, keys), issuer: null);
        var root = Log.Timed("self-sign", () => request.SelfSign(notBefore, notAfter, plan.SerialNumber));
        try
        {
            var chain = Validate(root, [root]);
            if (!chain.Build(root))
            {
                throw new CryptographicException("The new root does not validate:" + Environment.NewLine + string.Join(Environment.NewLine, chain.ChainStatusMessages));
            }

            outputs.Write(root, []);
            return root;
        }
        catch
        {
            root.Dispose();
            throw;
        }
    }

    // ------------------------------------------------------------------ csr

    public static void CreateCsr(CertificateProfile profile, string csrPath, string? keyOutPath, string? keyPassword, string? existingKeyPath, string? existingKeyPassword, bool lenient, bool force)
    {
        var subject = RequireSubject(profile, "csr", allowEmpty: true);
        FileOutput.Preflight(force, csrPath, keyOutPath);
        if (existingKeyPath is null && keyOutPath is null)
        {
            throw new UsageException("csr needs --key-out <file> for the new private key (or --key <file> to reuse a key).");
        }

        PqcKeyPair keys;
        if (existingKeyPath is not null)
        {
            keys = new PqcKeyPair(PqcPrivateKey.FromPem(File.ReadAllText(existingKeyPath), existingKeyPassword));
            if (profile.Algorithm is { } wanted && KeyAlgorithms.Normalize(wanted) != keys.PublicKey.AlgorithmName)
            {
                Log.Warn($"the profile asks for {wanted} but --key is {keys.PublicKey.AlgorithmName}; using the key.");
            }
        }
        else
        {
            keys = KeyAlgorithms.Generate(profile.Algorithm ?? "SQIsign-V");
        }

        using (keys)
        {
            if (!keys.PrivateKey.CanSign)
            {
                throw new UsageException($"{keys.PublicKey.AlgorithmName} keys cannot sign a PKCS#10 request. Generate the key with 'pqc keygen' and have the CA certify it with 'pqc issue --public-key'.");
            }

            var plan = ProfileBuilder.Build(profile, subject, DateTimeOffset.UtcNow);
            var findings = ProfileLinter.Lint(plan, keys.PublicKey, selfSigned: false)
                .Where(f => !f.Message.Contains("authorityKeyIdentifier", StringComparison.Ordinal)).ToList();
            ProfileLinter.Report(findings, lenient);
            if (plan.SerialNumber is not null || plan.IssuerUniqueId is not null || plan.IssuerUniqueIdFromIssuer || plan.SubjectUniqueId is not null)
            {
                Log.Warn("serialNumber and unique identifiers cannot be requested in a CSR; the CA decides them. Ignored.");
            }

            var request = new PqcCertificateSigningRequest(subject, keys);
            foreach (var extension in plan.Extensions)
            {
                request.CertificateExtensions.Add(extension);
            }

            string pem = Log.Timed("sign CSR", request.CreateSigningRequestPem);
            if (keyOutPath is not null)
            {
                FileOutput.WritePrivateKey(keyOutPath, keys.PrivateKey, keyPassword, force);
            }

            FileOutput.WriteText(csrPath, pem, secret: false, force);
            Console.WriteLine($"Subject:    {subject.Name}");
            Console.WriteLine($"Algorithm:  {keys.PublicKey.AlgorithmName} ({keys.PublicKey.Oid.Value})");
            foreach (var extension in request.CertificateExtensions)
            {
                Console.WriteLine($"Requested:  {PqcExtensions.GetName(extension.Oid?.Value)}: {string.Join("; ", PqcExtensions.Describe(extension))}");
            }
        }
    }

    // ------------------------------------------------------------------ issue

    public static PqcX509Certificate Issue(
        IssuerMaterial ca,
        SubjectKeySource source,
        CertificateProfile profile,
        string? subjectOverride,
        OutputSpec outputs,
        string? subjectKeyPath,
        string? subjectKeyPassword,
        bool lenient)
    {
        if (!outputs.Any)
        {
            throw new UsageException("No output: give --cert/--chain/--fullchain <file>, and/or --pfx <file> --password <secret> --key <subject key.pem>.");
        }

        if (outputs.PfxPath is not null && subjectKeyPath is null)
        {
            throw new UsageException("--pfx output needs the subject's private key: pass --key (the key file from 'csr' or 'keygen').");
        }

        outputs.Preflight();

        // ---- the subject's public key, name and requested extensions
        PqcPublicKey publicKey;
        X500DistinguishedName subject;
        List<X509Extension> requested = [];
        if (source.CsrPath is not null)
        {
            if (source.PublicKeyPath is not null)
            {
                throw new UsageException("Give either --csr or --public-key, not both.");
            }

            // The signature (proof of possession) is verified on load.
            var csr = PqcCertificateSigningRequest.LoadSigningRequestFromFile(source.CsrPath, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
            publicKey = csr.PublicKey;
            requested = [.. csr.CertificateExtensions];
            subject = subjectOverride is not null ? ParseName(subjectOverride) : csr.SubjectName;
        }
        else if (source.PublicKeyPath is not null)
        {
            byte[] data = File.ReadAllBytes(source.PublicKeyPath);
            publicKey = PemHelper.LooksLikePem(data)
                ? PqcPublicKey.FromPem(PemHelper.GetText(data))
                : PqcPublicKey.ImportSubjectPublicKeyInfo(data);
            subject = subjectOverride is not null ? ParseName(subjectOverride) : RequireSubject(profile, "issue --public-key", allowEmpty: true);
            if (!publicKey.IsKeyEncapsulation)
            {
                Log.Warn($"certifying a {publicKey.AlgorithmName} public key without a CSR: nothing proves the subject holds the private key. Prefer --csr for signature keys.");
            }
            else
            {
                Log.Info($"{publicKey.AlgorithmName} keys cannot sign a CSR: make sure possession of the private key was established out of band.");
            }
        }
        else
        {
            throw new UsageException("Give the subject's key: --csr <csr.pem>, or --public-key <key.pem> (ML-KEM keys, which cannot sign a CSR).");
        }

        var (notBefore, notAfter) = Validity(profile, 365, ca.Certificate);
        var plan = ProfileBuilder.Build(profile, subject, notBefore);
        // Default: a CA certificate takes only the requested names, an end-entity certificate names and EKU.
        bool issuingCa = plan.Find(PqcExtensions.BasicConstraintsOid) is X509BasicConstraintsExtension { CertificateAuthority: true };
        MergeRequested(plan, requested, profile.Csr?.CopyExtensions ?? (issuingCa ? "san" : "san-eku"));
        ConstrainPathLength(plan, ca.Certificate);
        ProfileLinter.Report(ProfileLinter.Lint(plan, publicKey, selfSigned: false), lenient);

        var request = plan.ToRequest(new PqcCertificateSigningRequest(subject, publicKey), ca.Certificate);
        var issued = Log.Timed("sign certificate", () => request.Sign(ca.Certificate, notBefore, notAfter, plan.SerialNumber));
        PqcX509Certificate? withKey = null;
        try
        {
            // Check the new certificate the way a relying party will, before writing anything.
            var chain = Validate(issued, ca.AllCertificates);
            if (!chain.Build(issued))
            {
                throw new CryptographicException("The issued certificate does not validate:" + Environment.NewLine + string.Join(Environment.NewLine, chain.ChainStatusMessages));
            }

            var issuers = chain.GetIssuerCertificates().Select(c => c.WithoutPrivateKey()).ToList();
            if (subjectKeyPath is not null)
            {
                using var key = PqcPrivateKey.FromPem(File.ReadAllText(subjectKeyPath), subjectKeyPassword);
                if (!key.PublicKey.Equals(issued.PublicKey))
                {
                    throw new UsageException("--key does not match the certified public key.");
                }

                withKey = issued.CopyWithPrivateKey(key);
            }

            outputs.Write(withKey ?? issued, issuers);
            if (chain.ValidPolicies.Count > 0)
            {
                Log.Info($"valid for policies: {string.Join(", ", chain.ValidPolicies)}");
            }

            return issued;
        }
        catch
        {
            issued.Dispose();
            throw;
        }
        finally
        {
            withKey?.Dispose();
        }
    }

    // ------------------------------------------------------------------ keygen

    public static void Keygen(string algorithm, string keyPath, string? keyPassword, string? publicKeyPath, bool force)
    {
        FileOutput.Preflight(force, keyPath, publicKeyPath);
        using var keys = KeyAlgorithms.Generate(algorithm);
        FileOutput.WritePrivateKey(keyPath, keys.PrivateKey, keyPassword, force);
        if (publicKeyPath is not null)
        {
            FileOutput.WriteText(publicKeyPath, keys.PublicKey.ExportSubjectPublicKeyInfoPem(), secret: false, force);
        }

        Console.WriteLine($"Algorithm:  {keys.PublicKey.AlgorithmName} ({keys.PublicKey.Oid.Value})");
        Console.WriteLine($"Public key: {keys.PublicKey.EncodedKeyValue.Length} bytes, SHA-384 {Convert.ToHexString(SHA384.HashData(keys.PublicKey.ExportSubjectPublicKeyInfo()))}");
    }

    // ------------------------------------------------------------------ helpers

    public static X500DistinguishedName ParseName(string name)
    {
        try
        {
            return new X500DistinguishedName(name);
        }
        catch (CryptographicException ex)
        {
            throw new UsageException($"'{name}' is not a valid distinguished name ({ex.Message}).");
        }
    }

    private static X500DistinguishedName RequireSubject(CertificateProfile profile, string command, bool allowEmpty = false)
    {
        if (profile.Subject is null)
        {
            if (allowEmpty && profile.Extensions.SubjectAltName is { Value.Count: > 0 })
            {
                return new X500DistinguishedName([0x30, 0x00]);
            }

            throw new UsageException($"{command} needs a subject: --subject \"CN=..., O=...\" or \"subject\" in the profile.");
        }

        return ParseName(profile.Subject);
    }

    /// <summary>notBefore/notAfter from the profile, backdated five minutes and kept within the issuer's validity.</summary>
    private static (DateTimeOffset NotBefore, DateTimeOffset NotAfter) Validity(CertificateProfile profile, int defaultDays, PqcX509Certificate? issuer)
    {
        var now = DateTimeOffset.UtcNow;
        var validity = profile.Validity;
        var notBefore = validity?.NotBefore ?? now - Backdate;
        var notAfter = validity?.NotAfter ?? (validity?.NotBefore ?? now).AddDays(validity?.Days ?? defaultDays);
        if (notAfter <= notBefore)
        {
            throw new UsageException("validity: notAfter must be after notBefore.");
        }

        if (issuer is not null)
        {
            if (notBefore < issuer.NotBefore)
            {
                notBefore = issuer.NotBefore;
            }

            if (notAfter > issuer.NotAfter)
            {
                Log.Warn($"the requested validity exceeds the CA's; capping notAfter at {issuer.NotAfter:u}.");
                notAfter = issuer.NotAfter;
            }
        }

        return (notBefore, notAfter);
    }

    /// <summary>Adds what the CSR asked for, as far as the CSR policy allows and the profile has not decided itself.</summary>
    private static void MergeRequested(CertificatePlan plan, List<X509Extension> requested, string policy)
    {
        policy = policy.ToLowerInvariant();
        if (policy is not ("none" or "san" or "san-eku" or "all"))
        {
            throw new UsageException($"csr.copyExtensions '{policy}': use none, san, san-eku or all.");
        }

        foreach (var extension in requested)
        {
            string oid = extension.Oid?.Value ?? "";
            bool profileHasIt = plan.Find(oid) is not null;
            if (oid == PqcExtensions.SubjectAltNameOid && policy != "none")
            {
                // Names: the union of the profile's and the CSR's.
                var names = ReadNames(extension);
                bool critical = extension.Critical || plan.Subject.RawData.Length <= 2;
                if (plan.Find(oid) is { } existing)
                {
                    names = [.. ReadNames(existing), .. names];
                    critical = existing.Critical;
                }

                plan.Set(PqcExtensions.SubjectAlternativeName(names.Distinct(), critical));
            }
            else if (!profileHasIt && oid != PqcExtensions.AuthorityKeyIdentifierOid &&
                (policy == "all" || (policy == "san-eku" && oid == PqcExtensions.ExtendedKeyUsageOid)))
            {
                plan.Set(extension);
            }
            else if (!profileHasIt)
            {
                Log.Warn($"the CSR requests {PqcExtensions.GetName(oid)} ({string.Join("; ", PqcExtensions.Describe(extension))}); not granted (csr.copyExtensions: {policy}).");
            }

            // Otherwise the profile sets the extension itself, and its value wins.
        }

        static List<PqcGeneralName> ReadNames(X509Extension extension) =>
            PqcGeneralName.ReadGeneralNames(new System.Formats.Asn1.AsnReader(extension.RawData, System.Formats.Asn1.AsnEncodingRules.DER));
    }

    /// <summary>
    /// RFC 5280 6.1.4 (m): a sub-CA's pathLenConstraint must be below its issuer's, and a pathLen 0 CA may only issue
    /// end-entity certificates.
    /// </summary>
    private static void ConstrainPathLength(CertificatePlan plan, PqcX509Certificate issuer)
    {
        if (plan.Find(PqcExtensions.BasicConstraintsOid) is not X509BasicConstraintsExtension { CertificateAuthority: true } bc ||
            issuer.GetExtension<X509BasicConstraintsExtension>() is not { HasPathLengthConstraint: true } issuerConstraints)
        {
            return;
        }

        int limit = issuerConstraints.PathLengthConstraint;
        if (limit == 0)
        {
            throw new UsageException($"'{issuer.Subject}' has pathLenConstraint 0 and cannot issue CA certificates.");
        }

        if (!bc.HasPathLengthConstraint || bc.PathLengthConstraint >= limit)
        {
            Log.Info($"pathLenConstraint set to {limit - 1} (the issuer's is {limit}).");
            plan.Set(new X509BasicConstraintsExtension(true, true, limit - 1, bc.Critical));
        }
    }

    private static PqcX509CertificateChain Validate(PqcX509Certificate certificate, IEnumerable<PqcX509Certificate> issuers)
    {
        var chain = new PqcX509CertificateChain();
        foreach (var c in issuers)
        {
            (c.IsSelfSigned ? chain.ChainPolicy.CustomTrustStore : chain.ChainPolicy.ExtraStore).Add(c);
        }

        return chain;
    }
}
