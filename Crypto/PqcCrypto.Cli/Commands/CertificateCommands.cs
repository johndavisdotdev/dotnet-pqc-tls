using System.ComponentModel;
using PqcCrypto.Cli.Profiles;
using Spectre.Console.Cli;

namespace PqcCrypto.Cli.Commands;

// ====================================================================== root

internal sealed class RootSettings : ProfileOptions
{
    [CommandOption("-a|--algorithm <ALG>")]
    [Description("SQIsign-I, SQIsign-III, SQIsign-V, QR-UOV-I, QR-UOV-III or QR-UOV-V (default: the profile's, else SQIsign-V).")]
    public string? Algorithm { get; init; }

    [CommandOption("--level <1|3|5>")]
    [Description("Shorthand for --algorithm SQIsign-<level> (SQIsign only; for QR-UOV use --algorithm).")]
    public string? Level { get; init; }

    [CommandOption("--pfx <FILE>")]
    [Description("Write certificate and key as PKCS#12 (needs --password). This is what 'issue --ca-pfx' reads.")]
    public string? Pfx { get; init; }

    [CommandOption("--password <SECRET>")]
    [Description("PKCS#12 password: env:NAME, file:PATH, pass:TEXT.")]
    public string? Password { get; init; }

    [CommandOption("--cert <FILE>")]
    [Description("Write the certificate (PEM).")]
    public string? Cert { get; init; }

    [CommandOption("--key-out <FILE>")]
    [Description("Write the private key (PKCS#8 PEM).")]
    public string? KeyOut { get; init; }

    [CommandOption("--key-password <SECRET>")]
    [Description("Encrypt the private key file with this password: env:NAME, file:PATH or pass:TEXT. Without it the key is written unencrypted (mode 0600).")]
    public string? KeyPassword { get; init; }
}

internal sealed class RootCommand : Command<RootSettings>
{
    public override int Execute(CommandContext context, RootSettings settings, CancellationToken cancellationToken)
    {
        var profile = settings.BuildProfile("root-ca");
        if (settings.Algorithm is not null && settings.Level is not null)
        {
            throw new UsageException("Give --algorithm or --level, not both.");
        }

        if ((settings.Algorithm ?? settings.Level) is { } algorithm)
        {
            profile.Algorithm = algorithm;
        }

        var outputs = new OutputSpec
        {
            PfxPath = settings.Pfx,
            PfxPassword = Secrets.Resolve(settings.Password, "--password"),
            CertPath = settings.Cert,
            KeyPath = settings.KeyOut,
            KeyPassword = Secrets.Resolve(settings.KeyPassword, "--key-password"),
            Force = settings.Force,
        };
        using var root = Operations.CreateRoot(profile, outputs, settings.Lenient);
        Console.WriteLine(root.ToString(verbose: true));
        return 0;
    }
}

// ====================================================================== csr

internal sealed class CsrSettings : ProfileOptions
{
    [CommandOption("-a|--algorithm <ALG>")]
    [Description("Key to generate: SQIsign-I/-III/-V or QR-UOV-I/-III/-V (ML-KEM keys cannot sign a CSR; use keygen + issue --public-key).")]
    public string? Algorithm { get; init; }

    [CommandOption("--level <1|3|5>")]
    [Description("Shorthand for --algorithm SQIsign-<level> (SQIsign only; for QR-UOV use --algorithm).")]
    public string? Level { get; init; }

    [CommandOption("-o|--out <FILE>")]
    [Description("Where to write the CSR (PEM).")]
    public string Out { get; init; } = "";

    [CommandOption("--key-out <FILE>")]
    [Description("Where to write the new private key.")]
    public string? KeyOut { get; init; }

    [CommandOption("--key-password <SECRET>")]
    [Description("Encrypt the new private key file with this password: env:NAME, file:PATH or pass:TEXT. Without it the key is written unencrypted (mode 0600).")]
    public string? KeyPassword { get; init; }

    [CommandOption("--key <FILE>")]
    [Description("Use an existing private key instead of generating one.")]
    public string? Key { get; init; }

    [CommandOption("--key-in-password <SECRET>")]
    [Description("Password of the --key file.")]
    public string? KeyInPassword { get; init; }

    public override Spectre.Console.ValidationResult Validate() =>
        Out.Length == 0 ? Spectre.Console.ValidationResult.Error("--out <csr.pem> is required.") : base.Validate();
}

internal sealed class CsrCommand : Command<CsrSettings>
{
    public override int Execute(CommandContext context, CsrSettings settings, CancellationToken cancellationToken)
    {
        var profile = settings.BuildProfile("tls");
        if ((settings.Algorithm ?? settings.Level) is { } algorithm)
        {
            profile.Algorithm = algorithm;
        }

        Operations.CreateCsr(
            profile,
            settings.Out,
            settings.KeyOut,
            Secrets.Resolve(settings.KeyPassword, "--key-password"),
            settings.Key,
            Secrets.Resolve(settings.KeyInPassword, "--key-in-password"),
            settings.Lenient,
            settings.Force);
        return 0;
    }
}

// ====================================================================== issue

internal sealed class IssueSettings : ProfileOptions
{
    [CommandOption("--ca-pfx <FILE>")]
    [Description("The issuing CA as PKCS#12 (certificate, key, chain).")]
    public string? CaPfx { get; init; }

    [CommandOption("--ca-password <SECRET>")]
    [Description("Password of --ca-pfx: env:NAME, file:PATH or pass:TEXT.")]
    public string? CaPassword { get; init; }

    [CommandOption("--ca-cert <FILE>")]
    [Description("The issuing CA certificate (PEM), with --ca-key.")]
    public string? CaCert { get; init; }

    [CommandOption("--ca-key <FILE>")]
    [Description("The issuing CA private key (PKCS#8 PEM), with --ca-cert.")]
    public string? CaKey { get; init; }

    [CommandOption("--ca-key-password <SECRET>")]
    [Description("Password of an encrypted --ca-key.")]
    public string? CaKeyPassword { get; init; }

    [CommandOption("--ca-chain <FILE>")]
    [Description("Further CA certificates (PEM) up to the root. Repeatable.")]
    public string[] CaChain { get; init; } = [];

    [CommandOption("--csr <FILE>")]
    [Description("The certificate signing request to sign.")]
    public string? Csr { get; init; }

    [CommandOption("--public-key <FILE>")]
    [Description("Certify a bare public key instead (ML-KEM keys, which cannot sign a CSR). Needs a subject.")]
    public string? PublicKey { get; init; }

    [CommandOption("--ca")]
    [Description("Issue a CA certificate (default template: intermediate-ca).")]
    public bool Ca { get; init; }

    [CommandOption("--copy-extensions <POLICY>")]
    [Description("Which CSR-requested extensions to honour: none, san, san-eku or all (default: san for CA certificates, san-eku otherwise).")]
    public string? CopyExtensions { get; init; }

    [CommandOption("--cert <FILE>")]
    [Description("Write the issued certificate (PEM).")]
    public string? Cert { get; init; }

    [CommandOption("--chain <FILE>")]
    [Description("Write the issuer certificates (PEM).")]
    public string? Chain { get; init; }

    [CommandOption("--fullchain <FILE>")]
    [Description("Write the certificate followed by its issuers (PEM).")]
    public string? FullChain { get; init; }

    [CommandOption("--pfx <FILE>")]
    [Description("Write certificate, key and chain as PKCS#12 (needs --password and --key).")]
    public string? Pfx { get; init; }

    [CommandOption("--password <SECRET>")]
    [Description("Password for the --pfx output: env:NAME, file:PATH or pass:TEXT.")]
    public string? Password { get; init; }

    [CommandOption("--key <FILE>")]
    [Description("The subject's private key, for --pfx.")]
    public string? Key { get; init; }

    [CommandOption("--key-password <SECRET>")]
    [Description("Password of an encrypted --key.")]
    public string? KeyPassword { get; init; }

    protected override void ApplyOverrides(CertificateProfile profile)
    {
        if (Ca)
        {
            var e = profile.Extensions;
            e.BasicConstraints = new BasicConstraintsProfile { Ca = true, PathLength = e.BasicConstraints?.Ca == true ? e.BasicConstraints.PathLength : null };
            if (e.KeyUsage is null || !e.KeyUsage.Value.Contains("keyCertSign", StringComparer.OrdinalIgnoreCase))
            {
                e.KeyUsage = new UsageListProfile { Value = ["keyCertSign", "cRLSign"] };
            }
        }

        if (CopyExtensions is not null)
        {
            profile.Csr = new CsrPolicyProfile { CopyExtensions = CopyExtensions };
        }

        // The subject comes from the CSR unless --subject is given (applied by the operation, not the profile).
        var subject = profile.Subject;
        base.ApplyOverrides(profile);
        profile.Subject = subject;
    }
}

internal sealed class IssueCommand : Command<IssueSettings>
{
    public override int Execute(CommandContext context, IssueSettings settings, CancellationToken cancellationToken)
    {
        string defaultTemplate = settings.Ca ? "intermediate-ca" : settings.PublicKey is not null ? "kem" : "tls";
        var profile = settings.BuildProfile(defaultTemplate);
        using var ca = IssuerMaterial.Load(
            settings.CaPfx,
            Secrets.Resolve(settings.CaPassword, "--ca-password"),
            settings.CaCert,
            settings.CaKey,
            Secrets.Resolve(settings.CaKeyPassword, "--ca-key-password"),
            settings.CaChain);
        var outputs = new OutputSpec
        {
            PfxPath = settings.Pfx,
            PfxPassword = Secrets.Resolve(settings.Password, "--password"),
            CertPath = settings.Cert,
            ChainPath = settings.Chain,
            FullChainPath = settings.FullChain,
            Force = settings.Force,
        };

        // With --public-key the profile's subject applies (there is no CSR); --subject overrides either.
        using var issued = Operations.Issue(
            ca,
            new SubjectKeySource(settings.Csr, settings.PublicKey),
            profile,
            settings.Subject,
            outputs,
            settings.Key,
            Secrets.Resolve(settings.KeyPassword, "--key-password"),
            settings.Lenient);
        Console.WriteLine(issued.ToString(verbose: true));
        return 0;
    }
}

// ====================================================================== keygen

internal sealed class KeygenSettings : CommandSettings
{
    [CommandOption("-a|--algorithm <ALG>")]
    [Description("SQIsign-I, SQIsign-III, SQIsign-V, QR-UOV-I, QR-UOV-III, QR-UOV-V, ML-KEM-512, ML-KEM-768 or ML-KEM-1024.")]
    public string Algorithm { get; init; } = "";

    [CommandOption("-o|--out <FILE>")]
    [Description("Where to write the private key (PKCS#8 PEM).")]
    public string Out { get; init; } = "";

    [CommandOption("--public-out <FILE>")]
    [Description("Also write the public key (SubjectPublicKeyInfo PEM), e.g. for 'issue --public-key'.")]
    public string? PublicOut { get; init; }

    [CommandOption("--key-password <SECRET>")]
    [Description("Encrypt the private key file with this password: env:NAME, file:PATH or pass:TEXT. Without it the key is written unencrypted (mode 0600).")]
    public string? KeyPassword { get; init; }

    [CommandOption("--force")]
    [Description("Overwrite existing output files.")]
    public bool Force { get; init; }

    public override Spectre.Console.ValidationResult Validate() =>
        Algorithm.Length == 0 ? Spectre.Console.ValidationResult.Error("--algorithm is required.")
        : Out.Length == 0 ? Spectre.Console.ValidationResult.Error("--out <key.pem> is required.")
        : Spectre.Console.ValidationResult.Success();
}

internal sealed class KeygenCommand : Command<KeygenSettings>
{
    public override int Execute(CommandContext context, KeygenSettings settings, CancellationToken cancellationToken)
    {
        Operations.Keygen(settings.Algorithm, settings.Out, Secrets.Resolve(settings.KeyPassword, "--key-password"), settings.PublicOut, settings.Force);
        return 0;
    }
}
