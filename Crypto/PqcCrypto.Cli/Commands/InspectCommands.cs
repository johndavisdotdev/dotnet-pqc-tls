using System.ComponentModel;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PqcCrypto.Cli.Profiles;
using Spectre.Console;
using Spectre.Console.Cli;

namespace PqcCrypto.Cli.Commands;

// ====================================================================== show

internal sealed class ShowSettings : CommandSettings
{
    [CommandArgument(0, "<FILE>")]
    [Description("A certificate, CSR, key (PEM or DER) or PKCS#12 file.")]
    public string File { get; init; } = "";

    [CommandOption("--password <SECRET>")]
    [Description("Password for an encrypted key or PKCS#12 file.")]
    public string? Password { get; init; }
}

internal sealed class ShowCommand : Command<ShowSettings>
{
    public override int Execute(CommandContext context, ShowSettings settings, CancellationToken cancellationToken)
    {
        string? password = Secrets.Resolve(settings.Password, "--password");
        byte[] data = File.ReadAllBytes(settings.File);
        if (PemHelper.LooksLikePem(data))
        {
            foreach (var block in PemHelper.ReadAll(PemHelper.GetText(data)))
            {
                Console.WriteLine($"=== {block.Label} ===");
                switch (block.Label)
                {
                    case PemHelper.CertificateLabel:
                        using (var cert = PqcX509Certificate.LoadCertificate(block.Data))
                        {
                            Console.WriteLine(cert.ToString(verbose: true));
                        }

                        break;
                    case PemHelper.CertificateRequestLabel or PemHelper.LegacyCertificateRequestLabel:
                        PrintCsr(block.Data);
                        break;
                    case PemHelper.PublicKeyLabel:
                        PrintPublicKey(PqcPublicKey.ImportSubjectPublicKeyInfo(block.Data));
                        break;
                    case PemHelper.PrivateKeyLabel:
                        using (var key = PqcPrivateKey.ImportPkcs8PrivateKey(block.Data))
                        {
                            PrintPrivateKey(key, encrypted: false);
                        }

                        break;
                    case PemHelper.EncryptedPrivateKeyLabel when password is null:
                        Console.WriteLine("(encrypted; pass --password to inspect)");
                        break;
                    case PemHelper.EncryptedPrivateKeyLabel:
                        using (var key = PqcPrivateKey.ImportEncryptedPkcs8PrivateKey(password, block.Data))
                        {
                            PrintPrivateKey(key, encrypted: true);
                        }

                        break;
                    default:
                        Console.WriteLine("(unrecognized block)");
                        break;
                }
            }

            return 0;
        }

        // DER: certificate, CSR, public key, then PKCS#12.
        try
        {
            using var cert = PqcX509Certificate.LoadCertificate(data);
            Console.WriteLine(cert.ToString(verbose: true));
            return 0;
        }
        catch (CryptographicException)
        {
        }

        try
        {
            PrintCsr(data);
            return 0;
        }
        catch (CryptographicException)
        {
        }

        try
        {
            PrintPublicKey(PqcPublicKey.ImportSubjectPublicKeyInfo(data));
            return 0;
        }
        catch (CryptographicException)
        {
        }

        using var collection = PqcX509CertificateCollection.LoadPkcs12(data, password);
        Console.WriteLine($"PFX with {collection.Count} certificate(s):");
        foreach (var cert in collection)
        {
            Console.WriteLine($"=== CERTIFICATE{(cert.HasPrivateKey ? $" (with {cert.PrivateKey!.AlgorithmName} private key)" : "")} ===");
            Console.WriteLine(cert.ToString(verbose: true));
        }

        return 0;
    }

    private static void PrintCsr(byte[] data)
    {
        var csr = PqcCertificateSigningRequest.LoadSigningRequest(data, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        Console.WriteLine($"[Subject]{Environment.NewLine}  {csr.SubjectName.Name}");
        Console.WriteLine($"[Public Key]{Environment.NewLine}  {csr.PublicKey.AlgorithmName} ({csr.PublicKey.Oid.Value})");
        Console.WriteLine($"[Signature]{Environment.NewLine}  valid");
        foreach (var extension in csr.CertificateExtensions)
        {
            Console.WriteLine($"[Requested: {PqcExtensions.GetName(extension.Oid?.Value)}{(extension.Critical ? ", critical" : "")}]");
            foreach (var line in PqcExtensions.Describe(extension))
            {
                Console.WriteLine($"  {line}");
            }
        }
    }

    private static void PrintPublicKey(PqcPublicKey key) =>
        Console.WriteLine($"{key.AlgorithmName} ({key.Oid.Value}) public key, {key.EncodedKeyValue.Length} bytes, " +
            $"{(key.IsKeyEncapsulation ? "key encapsulation" : "signature")}; SHA-384 {Convert.ToHexString(SHA384.HashData(key.ExportSubjectPublicKeyInfo()))}");

    private static void PrintPrivateKey(PqcPrivateKey key, bool encrypted)
    {
        Console.WriteLine($"{key.AlgorithmName} ({key.Oid.Value}) private key{(encrypted ? " (encrypted)" : "")}, {(key.CanSign ? "signature" : "key encapsulation")}");
        Console.WriteLine($"Public key SHA-384: {Convert.ToHexString(SHA384.HashData(key.PublicKey.ExportSubjectPublicKeyInfo()))}");
    }
}

// ====================================================================== verify

internal sealed class VerifySettings : CommandSettings
{
    [CommandOption("--cert <FILE>")]
    [Description("Certificate to verify (PEM, DER or PKCS#12). Further certificates in the file are used as intermediates.")]
    public string Cert { get; init; } = "";

    [CommandOption("--password <SECRET>")]
    [Description("Password when --cert is a PKCS#12 file: env:NAME, file:PATH or pass:TEXT.")]
    public string? Password { get; init; }

    [CommandOption("--trust <FILE>")]
    [Description("Trusted root certificate(s) (PEM). Repeatable; at least one.")]
    public string[] Trust { get; init; } = [];

    [CommandOption("--chain <FILE>")]
    [Description("Intermediate certificates (PEM). Repeatable.")]
    public string[] Chain { get; init; } = [];

    [CommandOption("--at <TIME>")]
    [Description("Validate at this time (ISO 8601) instead of now.")]
    public DateTimeOffset? At { get; init; }

    [CommandOption("--policy <OID>")]
    [Description("Acceptable certificate policy (user-initial-policy-set). Repeatable; default anyPolicy.")]
    public string[] Policy { get; init; } = [];

    [CommandOption("--require-explicit-policy")]
    [Description("Require the path to be valid for at least one acceptable policy.")]
    public bool RequireExplicitPolicy { get; init; }

    [CommandOption("--inhibit-policy-mapping")]
    [Description("Do not let policyMappings in CA certificates map one policy to another.")]
    public bool InhibitPolicyMapping { get; init; }

    [CommandOption("--inhibit-any-policy")]
    [Description("Do not treat anyPolicy in a certificate as matching every policy.")]
    public bool InhibitAnyPolicy { get; init; }

    public override ValidationResult Validate() =>
        Cert.Length == 0 ? ValidationResult.Error("--cert is required.")
        : Trust.Length == 0 ? ValidationResult.Error("At least one --trust <root.pem> is required.")
        : ValidationResult.Success();
}

internal sealed class VerifyCommand : Command<VerifySettings>
{
    public override int Execute(CommandContext context, VerifySettings settings, CancellationToken cancellationToken)
    {
        var chain = new PqcX509CertificateChain();
        var policy = chain.ChainPolicy;
        policy.VerificationTime = settings.At;
        policy.RequireExplicitPolicy = settings.RequireExplicitPolicy;
        policy.InhibitPolicyMapping = settings.InhibitPolicyMapping;
        policy.InhibitAnyPolicy = settings.InhibitAnyPolicy;
        foreach (var oid in settings.Policy)
        {
            policy.CertificatePolicy.Add(new Oid(ProfileBuilder.PolicyOid(oid)));
        }

        foreach (var path in settings.Trust)
        {
            policy.CustomTrustStore.ImportFromPemFile(path);
        }

        foreach (var path in settings.Chain)
        {
            policy.ExtraStore.ImportFromPemFile(path);
        }

        PqcX509Certificate leaf;
        byte[] data = File.ReadAllBytes(settings.Cert);
        if (PemHelper.LooksLikePem(data))
        {
            var all = PqcX509CertificateCollection.LoadPemFile(settings.Cert);
            leaf = all.FirstOrDefault() ?? throw new UsageException($"{settings.Cert} contains no certificate.");
            foreach (var extra in all.Skip(1))
            {
                policy.ExtraStore.Add(extra);
            }
        }
        else
        {
            try
            {
                leaf = PqcX509Certificate.LoadCertificate(data);
            }
            catch (CryptographicException)
            {
                var all = PqcX509CertificateCollection.LoadPkcs12(data, Secrets.Resolve(settings.Password, "--password"));
                leaf = all.FirstOrDefault(c => c.HasPrivateKey) ?? all.First();
                foreach (var extra in all.Where(c => !ReferenceEquals(c, leaf)))
                {
                    policy.ExtraStore.Add(extra);
                }
            }
        }

        bool ok = chain.Build(leaf);
        var table = new Table().Border(TableBorder.Rounded).AddColumns("#", "Subject", "Key", "Status");
        for (int i = 0; i < chain.ChainElements.Count; i++)
        {
            var element = chain.ChainElements[i];
            string status = element.Status == X509ChainStatusFlags.NoError
                ? "[green]OK[/]"
                : $"[red]{Markup.Escape(element.Status.ToString())}[/]" + string.Concat(element.StatusMessages.Select(m => "\n" + Markup.Escape(m)));
            table.AddRow(i.ToString(System.Globalization.CultureInfo.InvariantCulture), Markup.Escape(element.Certificate.Subject), element.Certificate.PublicKey.AlgorithmName, status);
        }

        AnsiConsole.Write(table);
        if (chain.ValidPolicies.Count > 0)
        {
            AnsiConsole.MarkupLine($"Valid for policies: {Markup.Escape(string.Join(", ", chain.ValidPolicies))}");
        }

        AnsiConsole.MarkupLine(ok ? "[green]Chain is valid.[/]" : "[red]Chain is NOT valid.[/]");
        return ok ? 0 : 2;
    }
}

// ====================================================================== profile

internal sealed class ProfileListCommand : Command
{
    public override int Execute(CommandContext context, CancellationToken cancellationToken)
    {
        var table = new Table().Border(TableBorder.Rounded).AddColumns("Template", "Description");
        foreach (var template in ProfileTemplates.All)
        {
            table.AddRow(template.Name, Markup.Escape(template.Summary));
        }

        AnsiConsole.Write(table);
        AnsiConsole.MarkupLine("Write one to a file with [bold]pqc profile new <template> -o <file.json>[/], edit it, then pass [bold]--profile <file.json>[/].");
        return 0;
    }
}

internal sealed class ProfileNewSettings : CommandSettings
{
    [CommandArgument(0, "<TEMPLATE>")]
    [Description("Template name (see 'pqc profile list').")]
    public string Template { get; init; } = "";

    [CommandOption("-o|--out <FILE>")]
    [Description("Write to this file instead of standard output.")]
    public string? Out { get; init; }

    [CommandOption("--force")]
    [Description("Overwrite an existing --out file.")]
    public bool Force { get; init; }
}

internal sealed class ProfileNewCommand : Command<ProfileNewSettings>
{
    public override int Execute(CommandContext context, ProfileNewSettings settings, CancellationToken cancellationToken)
    {
        var template = ProfileTemplates.Get(settings.Template);
        string json = template.Json.Trim() + Environment.NewLine;
        if (settings.Out is null)
        {
            Console.Write(json);
        }
        else
        {
            FileOutput.Preflight(settings.Force, settings.Out);
            FileOutput.WriteText(settings.Out, json, secret: false, settings.Force);
        }

        return 0;
    }
}

internal sealed class ProfileCheckSettings : CommandSettings
{
    [CommandArgument(0, "<FILE>")]
    [Description("Profile to check (or a template name with --template).")]
    public string File { get; init; } = "";

    [CommandOption("--template")]
    [Description("Treat <FILE> as a built-in template name.")]
    public bool IsTemplate { get; init; }

    [CommandOption("--self-signed")]
    [Description("Check it as a self-signed (root) certificate.")]
    public bool SelfSigned { get; init; }

    [CommandOption("-s|--subject <DN>")]
    [Description("Subject to assume when the profile has none.")]
    public string? Subject { get; init; }
}

internal sealed class ProfileCheckCommand : Command<ProfileCheckSettings>
{
    public override int Execute(CommandContext context, ProfileCheckSettings settings, CancellationToken cancellationToken)
    {
        var profile = settings.IsTemplate ? ProfileTemplates.Get(settings.File).Parse() : ProfileFile.Load(settings.File);
        var subject = Operations.ParseName(settings.Subject ?? profile.Subject ?? "CN=(subject from the CSR)");
        string algorithm = KeyAlgorithms.Normalize(profile.Algorithm ?? "SQIsign-V");

        // A throwaway key of the right type, so the key-dependent rules apply (ML-KEM is fast; SQIsign-I is enough).
        using var keys = KeyAlgorithms.IsKem(algorithm) ? PqcKeyPair.GenerateMLKem(MLKemAlgorithm.MLKem512) : PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I);
        var plan = ProfileBuilder.Build(profile, subject, DateTimeOffset.UtcNow);
        var findings = ProfileLinter.Lint(plan, keys.PublicKey, settings.SelfSigned);

        ProfileView.Render(AnsiConsole.Console, profile.Description ?? settings.File, plan, algorithm, findings);
        return findings.Any(f => f.Severity == Severity.Error) ? 2 : 0;
    }
}
