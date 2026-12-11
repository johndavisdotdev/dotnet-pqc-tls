using System.ComponentModel;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using PqcCrypto.Cli.Profiles;
using Spectre.Console;
using Spectre.Console.Cli;

namespace PqcCrypto.Cli.Commands;

internal sealed class WizardSettings : CommandSettings
{
    [CommandOption("-p|--profile <FILE>")]
    [Description("Start from an existing profile instead of a template.")]
    public string? Profile { get; init; }
}

/// <summary>
/// Interactive mode: walks through the certificate's subject, key and every supported extension, shows the result with
/// its RFC 5280 findings, saves it as a profile, and optionally runs root / csr / issue with it.
/// </summary>

internal sealed class WizardCommand : Command<WizardSettings>
{
    private const string ActionRoot = "Create a self-signed root CA";
    private const string ActionCsr = "Create a key and certificate signing request (SQIsign or QR-UOV)";
    private const string ActionIssueCsr = "Sign a CSR with a CA";
    private const string ActionIssueKey = "Certify a bare public key with a CA (ML-KEM)";
    private const string ActionProfile = "Only design a profile (save it for later)";

    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(WizardSettings))]
    public WizardCommand()
    {
        
    }
    
    private static readonly string[] AllExtensions =
    [
        "basicConstraints", "keyUsage", "extendedKeyUsage", "subjectAltName", "issuerAltName", "subjectKeyIdentifier",
        "authorityKeyIdentifier", "authorityInfoAccess", "crlDistributionPoints", "certificatePolicies", "policyMappings",
        "policyConstraints", "inhibitAnyPolicy", "nameConstraints", "ocspNoCheck", "privateKeyUsagePeriod",
        "subjectDirectoryAttributes", "uniqueIdentifiers",
    ];

    private readonly IAnsiConsole console = AnsiConsole.Console;

    public override int Execute(CommandContext context, WizardSettings settings, CancellationToken cancellationToken)
    {
        if (!console.Profile.Capabilities.Interactive)
        {
            throw new UsageException("The wizard needs an interactive terminal. Use 'pqc profile new' and the root / csr / issue commands in scripts.");
        }

        console.Write(new Rule("[bold]PQC certificate wizard[/]").LeftJustified());
        string action = Select("What do you want to do?", [ActionRoot, ActionCsr, ActionIssueCsr, ActionIssueKey, ActionProfile]);

        var profile = settings.Profile is not null ? ProfileFile.Load(settings.Profile) : ChooseTemplate(action);
        AskBasics(profile, action);
        AskExtensions(profile, action);

        // ---- review loop
        while (true)
        {
            var (plan, findings, algorithm) = Evaluate(profile, action);
            console.Write(new Rule("Summary").LeftJustified());
            ProfileView.Render(console, profile.Description ?? "Certificate profile", plan, algorithm, findings);
            string next = Select("Next?", ["Continue", "Edit extensions", "Edit subject / key / validity"]);
            if (next == "Continue")
            {
                break;
            }

            if (next == "Edit extensions")
            {
                AskExtensions(profile, action);
            }
            else
            {
                AskBasics(profile, action);
            }
        }

        if (action == ActionProfile || console.Confirm("Save these settings as a profile file?", defaultValue: true))
        {
            string path = Ask("Profile file:", "profile.json");
            bool force = false;
            while (File.Exists(path) && !(force = console.Confirm($"{path} exists. Overwrite?", defaultValue: false)))
            {
                path = Ask("Profile file:", "");
            }

            FileOutput.Preflight(force, path);
            FileOutput.WriteText(path, ProfileFile.Serialize(profile) + Environment.NewLine, secret: false, force);
            console.MarkupLine($"Saved. Reuse it with [bold]--profile {Markup.Escape(path)}[/].");
        }

        if (action == ActionProfile || !console.Confirm("Run it now?", defaultValue: true))
        {
            return 0;
        }

        return action switch
        {
            ActionRoot => RunRoot(profile),
            ActionCsr => RunCsr(profile),
            _ => RunIssue(profile, action == ActionIssueKey),
        };
    }

    // ================================================================== steps

    private CertificateProfile ChooseTemplate(string action)
    {
        string suggested = action switch
        {
            ActionRoot => "root-ca",
            ActionIssueKey => "kem",
            ActionCsr => "tls-server",
            _ => "tls-server",
        };
        var names = ProfileTemplates.All.Where(t => t.Name != "everything").Select(t => $"{t.Name} - {t.Summary}").ToList();
        names.Insert(0, names.Single(n => n.StartsWith(suggested + " ", StringComparison.Ordinal)));
        names = [.. names.Distinct()];
        string choice = Select("Start from template:", names);
        return ProfileTemplates.Get(choice[..choice.IndexOf(' ', StringComparison.Ordinal)]).Parse();
    }

    private void AskBasics(CertificateProfile profile, string action)
    {
        console.Write(new Rule("Subject, key and validity").LeftJustified());
        profile.Description = Ask("Description:", profile.Description ?? "");

        if (action == ActionIssueCsr)
        {
            console.MarkupLine("[grey]The subject comes from the CSR; enter one only to override it.[/]");
        }

        profile.Subject = AskOptional(
            "Subject DN (e.g. CN=Example, O=Org, C=US):",
            profile.Subject,
            value => Try(() => Operations.ParseName(value)));

        if (action is ActionRoot or ActionCsr or ActionProfile or ActionIssueKey)
        {
            string[] choices = action switch
            {
                ActionRoot or ActionCsr => KeyAlgorithms.SignatureNames,
                ActionIssueKey => ["ML-KEM-1024", "ML-KEM-768", "ML-KEM-512"],
                _ => KeyAlgorithms.Names,
            };
            string current = profile.Algorithm is { } a ? KeyAlgorithms.Normalize(a) : choices[0];
            profile.Algorithm = Select(
                action == ActionIssueKey ? "Algorithm of the key being certified (informational):" : "Key algorithm:",
                [.. choices.OrderBy(c => c == current ? 0 : 1)]);
        }

        profile.Validity ??= new ValidityProfile();
        int defaultDays = profile.Validity.Days ?? (action == ActionRoot ? 3650 : 365);
        profile.Validity.Days = console.Prompt(new TextPrompt<int>("Validity (days):").DefaultValue(defaultDays)
            .Validate(d => d > 0 ? ValidationResult.Success() : ValidationResult.Error("Must be at least 1 day.")));
        profile.Validity.NotBefore = null;
        profile.Validity.NotAfter = null;
    }

    private void AskExtensions(CertificateProfile profile, string action)
    {
        console.Write(new Rule("Extensions").LeftJustified());
        var e = profile.Extensions;
        var present = Present(profile).ToHashSet();
        var prompt = new MultiSelectionPrompt<string>()
            .Title("Which extensions should the certificate have? [grey](space toggles, enter accepts; pre-selected = in the template)[/]")
            .PageSize(20)
            .NotRequired()
            .AddChoices(AllExtensions);
        foreach (var name in present)
        {
            prompt.Select(name);
        }

        var chosen = console.Prompt(prompt).ToHashSet();
        bool ca = action == ActionRoot;

        // Clear what was deselected.
        foreach (var name in AllExtensions.Where(n => !chosen.Contains(n)))
        {
            Clear(profile, name);
        }

        foreach (var name in AllExtensions.Where(chosen.Contains))
        {
            if (present.Contains(name) && !console.Confirm($"Edit [bold]{name}[/]? (currently: {Markup.Escape(Summary(profile, name))})", defaultValue: false))
            {
                continue;
            }

            console.MarkupLine($"[bold underline]{name}[/]");
            switch (name)
            {
                case "basicConstraints":
                    e.BasicConstraints = new BasicConstraintsProfile { Ca = ca || console.Confirm("Is this a CA certificate?", e.BasicConstraints?.Ca ?? false) };
                    if (e.BasicConstraints.Ca)
                    {
                        e.BasicConstraints.PathLength = AskInt("Path length constraint (empty = unlimited):", e.BasicConstraints.PathLength);
                    }

                    break;

                case "keyUsage":
                    e.KeyUsage = new UsageListProfile
                    {
                        Value = MultiSelect(
                            "Key usages:",
                            [.. PqcExtensions.KeyUsages.Keys.Where(k => k != "contentCommitment")],
                            e.KeyUsage?.Value ?? DefaultKeyUsage(profile)),
                    };
                    break;

                case "extendedKeyUsage":
                {
                    var known = PqcExtensions.ExtendedKeyUsages.Keys.ToList();
                    var selected = MultiSelect("Extended key usages:", known, e.ExtendedKeyUsage?.Value.Where(known.Contains) ?? []);
                    selected.AddRange(AskList("Additional EKU OIDs", e.ExtendedKeyUsage?.Value.Where(v => !known.Contains(v)), v => Try(() => ProfileBuilder.Oid(v, "OID"))));
                    e.ExtendedKeyUsage = new UsageListProfile { Value = selected };
                    break;
                }

                case "subjectAltName":
                    e.SubjectAltName = new NameListProfile { Value = AskNames("Subject alternative names", e.SubjectAltName?.Value, subtree: false) };
                    break;

                case "issuerAltName":
                    e.IssuerAltName = new NameListProfile { Value = AskNames("Issuer alternative names", e.IssuerAltName?.Value, subtree: false) };
                    break;

                case "subjectKeyIdentifier":
                {
                    string method = Select("How to derive the key identifier:", ["sha384", "sha256", "sha512", "sha1", "sha1-short", "explicit value"]);
                    e.SubjectKeyIdentifier = method == "explicit value"
                        ? new SubjectKeyIdentifierProfile { Value = Ask("Key identifier (hex):", "", v => Try(() => ProfileBuilder.Hex(v, "value"))) }
                        : new SubjectKeyIdentifierProfile { Method = method };
                    break;
                }

                case "authorityKeyIdentifier":
                {
                    string parts = Select("Authority key identifier contents:", ["keyIdentifier", "keyIdentifier + issuer name and serial", "issuer name and serial"]);
                    e.AuthorityKeyIdentifier = new AuthorityKeyIdentifierProfile
                    {
                        KeyIdentifier = parts.StartsWith("keyIdentifier", StringComparison.Ordinal),
                        IssuerAndSerial = parts.Contains("serial", StringComparison.Ordinal),
                    };
                    break;
                }

                case "authorityInfoAccess":
                    e.AuthorityInfoAccess = new AuthorityInfoAccessProfile
                    {
                        Ocsp = NullIfEmpty(AskList("OCSP responder URLs", e.AuthorityInfoAccess?.Ocsp, ValidUri)),
                        CaIssuers = NullIfEmpty(AskList("CA issuers URLs (where to download the issuer certificate)", e.AuthorityInfoAccess?.CaIssuers, ValidUri)),
                    };
                    break;

                case "crlDistributionPoints":
                {
                    var points = new List<DistributionPointProfile>();
                    do
                    {
                        var point = new DistributionPointProfile
                        {
                            Names = AskNames("CRL locations (e.g. URI:http://pki.example.com/ca.crl)", null, subtree: false),
                        };
                        var reasons = MultiSelect(
                            "Only for these revocation reasons? (none = all reasons)",
                            ["keyCompromise", "cACompromise", "affiliationChanged", "superseded", "cessationOfOperation", "certificateHold", "privilegeWithdrawn", "aACompromise"],
                            []);
                        point.Reasons = NullIfEmpty(reasons);
                        point.CrlIssuer = NullIfEmpty(AskNames("CRL issuer, if not the CA (indirect CRL)", null, subtree: false));
                        points.Add(point);
                    }
                    while (console.Confirm("Add another distribution point?", defaultValue: false));

                    e.CrlDistributionPoints = new CrlDistributionPointsProfile { Value = points };
                    break;
                }

                case "certificatePolicies":
                {
                    var policies = new List<PolicyProfile>();
                    do
                    {
                        var policy = new PolicyProfile { Oid = Ask("Policy OID (or anyPolicy):", "", v => Try(() => ProfileBuilder.PolicyOid(v))) };
                        policy.Cps = NullIfEmpty(AskList("CPS URIs", null, ValidUri));
                        if (console.Confirm("Add a user notice?", defaultValue: false))
                        {
                            var notice = new UserNoticeProfile { Text = AskOptional("Explicit text (max 200 chars):", null, v => v.Length <= 200 ? null : "At most 200 characters.") };
                            notice.Organization = AskOptional("Notice reference organization (optional):", null);
                            if (notice.Organization is not null)
                            {
                                notice.Numbers = [.. AskList("Notice numbers", null, v => int.TryParse(v, CultureInfo.InvariantCulture, out _) ? null : "Not an integer.").Select(v => int.Parse(v, CultureInfo.InvariantCulture))];
                            }

                            policy.UserNotice = [notice];
                        }

                        policies.Add(policy);
                    }
                    while (console.Confirm("Add another policy?", defaultValue: false));

                    e.CertificatePolicies = new CertificatePoliciesProfile { Value = policies };
                    break;
                }

                case "policyMappings":
                {
                    var mappings = new List<PolicyMappingProfile>();
                    do
                    {
                        mappings.Add(new PolicyMappingProfile
                        {
                            IssuerDomainPolicy = Ask("Issuer domain policy OID:", "", ValidPolicyNotAny),
                            SubjectDomainPolicy = Ask("Equivalent subject domain policy OID:", "", ValidPolicyNotAny),
                        });
                    }
                    while (console.Confirm("Add another mapping?", defaultValue: false));

                    e.PolicyMappings = new PolicyMappingsProfile { Value = mappings };
                    break;
                }

                case "policyConstraints":
                    e.PolicyConstraints = new PolicyConstraintsProfile
                    {
                        RequireExplicitPolicy = AskInt("requireExplicitPolicy: certificates to skip before a policy is required (empty = absent):", e.PolicyConstraints?.RequireExplicitPolicy),
                        InhibitPolicyMapping = AskInt("inhibitPolicyMapping: certificates to skip before mapping is inhibited (empty = absent):", e.PolicyConstraints?.InhibitPolicyMapping),
                    };
                    if (e.PolicyConstraints.RequireExplicitPolicy is null && e.PolicyConstraints.InhibitPolicyMapping is null)
                    {
                        console.MarkupLine("[yellow]policyConstraints needs at least one field; removed.[/]");
                        e.PolicyConstraints = null;
                    }

                    break;

                case "inhibitAnyPolicy":
                    e.InhibitAnyPolicy = new InhibitAnyPolicyProfile { SkipCerts = AskInt("Certificates that may still use anyPolicy:", e.InhibitAnyPolicy?.SkipCerts ?? 0) ?? 0 };
                    break;

                case "nameConstraints":
                    e.NameConstraints = new NameConstraintsProfile
                    {
                        Permitted = NullIfEmpty(AskNames("Permitted subtrees (DNS:example.com, IP:10.0.0.0/8, email:example.com, dirName:O=Org)", e.NameConstraints?.Permitted, subtree: true)),
                        Excluded = NullIfEmpty(AskNames("Excluded subtrees", e.NameConstraints?.Excluded, subtree: true)),
                    };
                    if (e.NameConstraints.Permitted is null && e.NameConstraints.Excluded is null)
                    {
                        console.MarkupLine("[yellow]nameConstraints needs at least one subtree; removed.[/]");
                        e.NameConstraints = null;
                    }

                    break;

                case "ocspNoCheck":
                    e.OcspNoCheck = new FlagExtensionProfile();
                    break;

                case "privateKeyUsagePeriod":
                    e.PrivateKeyUsagePeriod = new PrivateKeyUsagePeriodProfile
                    {
                        Days = AskInt("Private key may be used for how many days from notBefore?", e.PrivateKeyUsagePeriod?.Days ?? 365),
                    };
                    break;

                case "subjectDirectoryAttributes":
                {
                    var sda = new SubjectDirectoryAttributesProfile
                    {
                        DateOfBirth = AskOptional("Date of birth (yyyy-MM-dd, optional):", e.SubjectDirectoryAttributes?.DateOfBirth,
                            v => DateOnly.TryParseExact(v, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _) ? null : "Use yyyy-MM-dd."),
                        PlaceOfBirth = AskOptional("Place of birth (optional):", e.SubjectDirectoryAttributes?.PlaceOfBirth),
                        Gender = AskOptional("Gender (M, F, optional):", e.SubjectDirectoryAttributes?.Gender,
                            v => v.Length == 1 && "MFmf".Contains(v[0], StringComparison.Ordinal) ? null : "M or F."),
                        CountryOfCitizenship = NullIfEmpty(AskList("Countries of citizenship (ISO 3166 two-letter)", e.SubjectDirectoryAttributes?.CountryOfCitizenship, ValidCountry)),
                        CountryOfResidence = NullIfEmpty(AskList("Countries of residence (ISO 3166 two-letter)", e.SubjectDirectoryAttributes?.CountryOfResidence, ValidCountry)),
                    };
                    e.SubjectDirectoryAttributes = sda;
                    break;
                }

                case "uniqueIdentifiers":
                    console.MarkupLine("[yellow]RFC 5280 4.1.2.8: conforming CAs MUST NOT generate certificates with unique identifiers. Only for legacy relying parties.[/]");
                    profile.SubjectUniqueId = AskOptional("subjectUniqueID (hex, optional):", profile.SubjectUniqueId, v => Try(() => ProfileBuilder.Hex(v, "value")));
                    profile.IssuerUniqueId = AskOptional("issuerUniqueID (hex, or 'issuer' to copy the issuer's subjectUniqueID; optional):", profile.IssuerUniqueId,
                        v => v.Equals("issuer", StringComparison.OrdinalIgnoreCase) ? null : Try(() => ProfileBuilder.Hex(v, "value")));
                    break;
            }

            if (name is not ("uniqueIdentifiers" or "authorityKeyIdentifier") && Get(profile, name) is { } ext &&
                console.Confirm($"Override the default criticality of {name}? (default: {(DefaultCritical(name, profile) ? "critical" : "non-critical")})", defaultValue: false))
            {
                ext.Critical = console.Confirm("Critical?", !DefaultCritical(name, profile));
            }
        }

        if (action != ActionCsr && action != ActionProfile)
        {
            var copy = profile.Csr?.CopyExtensions ?? "san-eku";
            if (action == ActionIssueCsr)
            {
                profile.Csr = new CsrPolicyProfile
                {
                    CopyExtensions = Select("Which extensions requested in the CSR to honour?", [.. new[] { "san-eku", "san", "none", "all" }.OrderBy(c => c == copy ? 0 : 1)]),
                };
            }
        }
    }

    private (CertificatePlan Plan, List<Finding> Findings, string Algorithm) Evaluate(CertificateProfile profile, string action)
    {
        string algorithm = KeyAlgorithms.Normalize(profile.Algorithm ?? "SQIsign-V");
        var subject = profile.Subject is not null ? Operations.ParseName(profile.Subject) : new System.Security.Cryptography.X509Certificates.X500DistinguishedName([0x30, 0x00]);
        using var keys = KeyAlgorithms.IsKem(algorithm) ? PqcKeyPair.GenerateMLKem(MLKemAlgorithm.MLKem512) : PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        try
        {
            var plan = ProfileBuilder.Build(profile, subject, DateTimeOffset.UtcNow);
            var findings = ProfileLinter.Lint(plan, keys.PublicKey, selfSigned: action == ActionRoot);
            if (action == ActionCsr)
            {
                findings.RemoveAll(f => f.Message.Contains("authorityKeyIdentifier", StringComparison.Ordinal));
            }

            if (action == ActionIssueCsr && profile.Subject is null)
            {
                findings.RemoveAll(f => f.Message.Contains("empty subject", StringComparison.Ordinal));
            }

            return (plan, findings, algorithm);
        }
        catch (UsageException ex)
        {
            var plan = new CertificatePlan { Subject = subject };
            return (plan, [new Finding(Severity.Error, ex.Message)], algorithm);
        }
    }

    // ================================================================== run

    private int RunRoot(CertificateProfile profile)
    {
        var outputs = new OutputSpec();
        if (console.Confirm("Write a PKCS#12 (.pfx) file?", defaultValue: true))
        {
            outputs.PfxPath = Ask("PKCS#12 file:", "root.pfx");
            outputs.PfxPassword = AskSecret("PKCS#12 password:");
        }

        outputs.CertPath = AskOptional("Certificate PEM file (optional):", outputs.PfxPath is null ? "root.pem" : null);
        if (outputs.CertPath is not null && outputs.PfxPath is null)
        {
            outputs.KeyPath = Ask("Private key PEM file:", "root.key");
            outputs.KeyPassword = AskOptionalSecret("Encrypt the key file with a password? (empty = unencrypted)");
        }

        outputs.Force = AskForce(outputs.PfxPath, outputs.CertPath, outputs.KeyPath);
        using var root = Operations.CreateRoot(profile, outputs, lenient: AskLenient(profile, ActionRoot));
        console.WriteLine(root.ToString(verbose: true));
        return 0;
    }

    private int RunCsr(CertificateProfile profile)
    {
        string csr = Ask("CSR file:", "request.csr");
        string key = Ask("Private key file:", "request.key");
        string? password = AskOptionalSecret("Encrypt the key file with a password? (empty = unencrypted)");
        bool force = AskForce(csr, key);
        Operations.CreateCsr(profile, csr, key, password, null, null, AskLenient(profile, ActionCsr), force);
        return 0;
    }

    private int RunIssue(CertificateProfile profile, bool publicKey)
    {
        IssuerMaterial ca;
        if (Select("CA credentials:", ["PKCS#12 file", "PEM certificate + key"]) == "PKCS#12 file")
        {
            ca = IssuerMaterial.Load(AskFile("CA PKCS#12 file:"), AskSecret("CA PKCS#12 password:"), null, null, null, AskChain());
        }
        else
        {
            ca = IssuerMaterial.Load(null, null, AskFile("CA certificate PEM:"), AskFile("CA private key PEM:"), AskOptionalSecret("CA key password (empty = unencrypted):"), AskChain());
        }

        using (ca)
        {
            console.MarkupLine($"Issuing CA: [bold]{Markup.Escape(ca.Certificate.Subject)}[/]");
            var source = publicKey ? new SubjectKeySource(null, AskFile("Public key file (from 'pqc keygen --public-out'):")) : new SubjectKeySource(AskFile("CSR file:"), null);
            var outputs = new OutputSpec
            {
                CertPath = Ask("Certificate PEM file:", "issued.pem"),
                FullChainPath = AskOptional("Full chain PEM file (optional):", null),
            };
            string? subjectKey = null;
            string? subjectKeyPassword = null;
            if (console.Confirm("Also write a PKCS#12 with the subject's private key?", defaultValue: false))
            {
                subjectKey = AskFile("Subject private key file:");
                subjectKeyPassword = AskOptionalSecret("Subject key password (empty = unencrypted):");
                outputs.PfxPath = Ask("PKCS#12 file:", "issued.pfx");
                outputs.PfxPassword = AskSecret("PKCS#12 password:");
            }

            outputs.Force = AskForce(outputs.CertPath, outputs.FullChainPath, outputs.PfxPath);
            using var issued = Operations.Issue(ca, source, profile, null, outputs, subjectKey, subjectKeyPassword, AskLenient(profile, publicKey ? ActionIssueKey : ActionIssueCsr));
            console.WriteLine(issued.ToString(verbose: true));
        }

        return 0;
    }

    private bool AskLenient(CertificateProfile profile, string action) =>
        Evaluate(profile, action).Findings.Any(f => f.Severity == Severity.Error) &&
        console.Confirm("[red]The profile has errors.[/] Issue it anyway (--lenient)?", defaultValue: false);

    private bool AskForce(params string?[] paths)
    {
        var existing = paths.Where(p => p is not null && File.Exists(p)).ToList();
        return existing.Count > 0 && console.Confirm($"Overwrite {string.Join(", ", existing)}?", defaultValue: false);
    }

    private List<string> AskChain() => AskList("Further CA certificate files (PEM) up to the root, if not in the CA file", null, ValidFile);

    // ================================================================== profile inspection

    private static IEnumerable<string> Present(CertificateProfile p)
    {
        foreach (var name in AllExtensions)
        {
            bool present = name switch
            {
                "uniqueIdentifiers" => p.IssuerUniqueId is not null || p.SubjectUniqueId is not null,

                // On by default: present unless the profile turns them off.
                "subjectKeyIdentifier" => p.Extensions.SubjectKeyIdentifier is not { Method: "none", Value: null },
                "authorityKeyIdentifier" => p.Extensions.AuthorityKeyIdentifier is not { KeyIdentifier: false, IssuerAndSerial: false },
                _ => Get(p, name) is not null,
            };
            if (present)
            {
                yield return name;
            }
        }
    }

    private static ExtensionProfile? Get(CertificateProfile p, string name)
    {
        var e = p.Extensions;
        return name switch
        {
            "basicConstraints" => e.BasicConstraints,
            "keyUsage" => e.KeyUsage,
            "extendedKeyUsage" => e.ExtendedKeyUsage,
            "subjectAltName" => e.SubjectAltName,
            "issuerAltName" => e.IssuerAltName,
            "subjectKeyIdentifier" => e.SubjectKeyIdentifier,
            "authorityKeyIdentifier" => e.AuthorityKeyIdentifier,
            "authorityInfoAccess" => e.AuthorityInfoAccess,
            "crlDistributionPoints" => e.CrlDistributionPoints,
            "certificatePolicies" => e.CertificatePolicies,
            "policyMappings" => e.PolicyMappings,
            "policyConstraints" => e.PolicyConstraints,
            "inhibitAnyPolicy" => e.InhibitAnyPolicy,
            "nameConstraints" => e.NameConstraints,
            "ocspNoCheck" => e.OcspNoCheck,
            "privateKeyUsagePeriod" => e.PrivateKeyUsagePeriod,
            "subjectDirectoryAttributes" => e.SubjectDirectoryAttributes,
            _ => null,
        };
    }

    private static void Clear(CertificateProfile p, string name)
    {
        var e = p.Extensions;
        switch (name)
        {
            case "basicConstraints": e.BasicConstraints = null; break;
            case "keyUsage": e.KeyUsage = null; break;
            case "extendedKeyUsage": e.ExtendedKeyUsage = null; break;
            case "subjectAltName": e.SubjectAltName = null; break;
            case "issuerAltName": e.IssuerAltName = null; break;
            case "subjectKeyIdentifier": e.SubjectKeyIdentifier = new SubjectKeyIdentifierProfile { Method = "none" }; break;
            case "authorityKeyIdentifier": e.AuthorityKeyIdentifier = new AuthorityKeyIdentifierProfile { KeyIdentifier = false }; break;
            case "authorityInfoAccess": e.AuthorityInfoAccess = null; break;
            case "crlDistributionPoints": e.CrlDistributionPoints = null; break;
            case "certificatePolicies": e.CertificatePolicies = null; break;
            case "policyMappings": e.PolicyMappings = null; break;
            case "policyConstraints": e.PolicyConstraints = null; break;
            case "inhibitAnyPolicy": e.InhibitAnyPolicy = null; break;
            case "nameConstraints": e.NameConstraints = null; break;
            case "ocspNoCheck": e.OcspNoCheck = null; break;
            case "privateKeyUsagePeriod": e.PrivateKeyUsagePeriod = null; break;
            case "subjectDirectoryAttributes": e.SubjectDirectoryAttributes = null; break;
            case "uniqueIdentifiers": p.IssuerUniqueId = null; p.SubjectUniqueId = null; break;
        }
    }

    private static string Summary(CertificateProfile p, string name)
    {
        var e = p.Extensions;
        return name switch
        {
            "basicConstraints" => e.BasicConstraints!.Ca ? $"CA{(e.BasicConstraints.PathLength is { } l ? $", pathLength {l}" : "")}" : "end entity",
            "keyUsage" => string.Join(", ", e.KeyUsage!.Value),
            "extendedKeyUsage" => string.Join(", ", e.ExtendedKeyUsage!.Value),
            "subjectAltName" => e.SubjectAltName!.Value.Count == 0 ? "empty" : string.Join(", ", e.SubjectAltName.Value),
            "issuerAltName" => string.Join(", ", e.IssuerAltName!.Value),
            "subjectKeyIdentifier" => e.SubjectKeyIdentifier?.Value ?? e.SubjectKeyIdentifier?.Method ?? "sha384 (default)",
            "authorityKeyIdentifier" => e.AuthorityKeyIdentifier is null ? "keyIdentifier (default)"
                : string.Join(" + ", new[] { e.AuthorityKeyIdentifier.KeyIdentifier ? "keyIdentifier" : null, e.AuthorityKeyIdentifier.IssuerAndSerial ? "issuer and serial" : null }.OfType<string>()),
            "certificatePolicies" => string.Join(", ", e.CertificatePolicies!.Value.Select(v => v.Oid)),
            "nameConstraints" => $"{e.NameConstraints!.Permitted?.Count ?? 0} permitted, {e.NameConstraints.Excluded?.Count ?? 0} excluded",
            _ => "set",
        };
    }

    private static List<string> DefaultKeyUsage(CertificateProfile p) =>
        KeyAlgorithms.IsKem(KeyAlgorithms.Normalize(p.Algorithm ?? "SQIsign-V")) ? ["keyEncipherment"]
        : p.Extensions.BasicConstraints?.Ca == true ? ["keyCertSign", "cRLSign"]
        : ["digitalSignature"];

    private static bool DefaultCritical(string name, CertificateProfile p) => name switch
    {
        "basicConstraints" or "keyUsage" or "policyMappings" or "policyConstraints" or "inhibitAnyPolicy" or "nameConstraints" => true,
        "subjectAltName" => p.Subject is null,
        _ => false,
    };

    // ================================================================== prompt helpers

    private string Select(string title, IEnumerable<string> choices) =>
        console.Prompt(new SelectionPrompt<string>().Title(title).PageSize(12).AddChoices(choices));

    private List<string> MultiSelect(string title, IEnumerable<string> choices, IEnumerable<string> selected)
    {
        var prompt = new MultiSelectionPrompt<string>().Title(title).PageSize(15).NotRequired().AddChoices(choices);
        foreach (var item in selected)
        {
            prompt.Select(item);
        }

        return console.Prompt(prompt);
    }

    private string Ask(string title, string defaultValue, Func<string, string?>? validate = null)
    {
        var prompt = new TextPrompt<string>(title);
        if (defaultValue.Length > 0)
        {
            prompt.DefaultValue(defaultValue);
        }

        if (validate is not null)
        {
            prompt.Validate(v => validate(v) is { } error ? ValidationResult.Error(error) : ValidationResult.Success());
        }

        return console.Prompt(prompt).Trim();
    }

    private string? AskOptional(string title, string? current, Func<string, string?>? validate = null)
    {
        var prompt = new TextPrompt<string>(title).AllowEmpty();
        if (current is not null)
        {
            prompt.DefaultValue(current);
        }

        prompt.Validate(v => v.Length == 0 || validate is null || validate(v) is not { } error ? ValidationResult.Success() : ValidationResult.Error(error));
        string value = console.Prompt(prompt).Trim();
        return value.Length == 0 || value == "-" ? null : value;
    }

    private int? AskInt(string title, int? current)
    {
        string? text = AskOptional(title, current?.ToString(CultureInfo.InvariantCulture),
            v => int.TryParse(v, CultureInfo.InvariantCulture, out int n) && n >= 0 ? null : "A non-negative integer.");
        return text is null ? null : int.Parse(text, CultureInfo.InvariantCulture);
    }

    private List<string> AskList(string title, IEnumerable<string>? current, Func<string, string?>? validate = null)
    {
        var values = current?.ToList() ?? [];
        if (values.Count > 0 && !console.Confirm($"{title}: keep {Markup.Escape(string.Join(", ", values))}?", defaultValue: true))
        {
            values.Clear();
        }

        console.MarkupLine($"[grey]{Markup.Escape(title)}: one per line, empty line to finish.[/]");
        while (AskOptional("  >", null, validate) is { } value)
        {
            values.Add(value);
        }

        return values;
    }

    private List<string> AskNames(string title, IEnumerable<string>? current, bool subtree) =>
        AskList(title + " [DNS: IP: email: URI: dirName: RID: UPN: otherName:]", current, v => Try(() => ProfileBuilder.ParseNames([v], "name", subtree)));

    private string AskSecret(string title) =>
        console.Prompt(new TextPrompt<string>(title).Secret().AllowEmpty());

    private string? AskOptionalSecret(string title)
    {
        string value = console.Prompt(new TextPrompt<string>(title).Secret().AllowEmpty());
        return value.Length == 0 ? null : value;
    }

    private string AskFile(string title) => Ask(title, "", ValidFile);

    private static string? ValidFile(string path) => File.Exists(path) ? null : $"{path} does not exist.";

    private static string? ValidUri(string value) =>
        System.Uri.TryCreate(value, UriKind.Absolute, out _) ? null : "Not an absolute URI.";

    private static string? ValidCountry(string value) =>
        value.Length == 2 && value.All(char.IsAsciiLetter) ? null : "Two letters (ISO 3166).";

    private static string? ValidPolicyNotAny(string value) =>
        Try(() => ProfileBuilder.Oid(value, "policy")) ?? (value == PqcExtensions.AnyPolicyOid ? "anyPolicy cannot be mapped (RFC 5280 4.2.1.5)." : null);

    private static string? Try(Action action)
    {
        try
        {
            action();
            return null;
        }
        catch (UsageException ex)
        {
            return ex.Message;
        }
    }

    private static List<string>? NullIfEmpty(List<string> values) => values.Count == 0 ? null : values;
}
