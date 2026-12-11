using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using PqcCrypto.Cli;
using PqcCrypto.Cli.Commands;
using Spectre.Console.Cli;

namespace PqcCrypto.Cli;


public static class Program
{
    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(WizardCommand))]
    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(WizardSettings))]
    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(ProfileCheckCommand))]
    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(ProfileCheckSettings))]
    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(ProfileNewCommand))]
    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(ProfileNewSettings))]
    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(ProfileListCommand))]
    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(KeygenCommand))]
    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(KeygenSettings))]
    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(RootCommand))]
    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(RootSettings))]
    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(CsrCommand))]
    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(CsrSettings))]
    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(IssueCommand))]
    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(IssueSettings))]
    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(ShowCommand))]
    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(ShowSettings))]
    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(VerifyCommand))]
    [DynamicDependency(DynamicallyAccessedMemberTypes.All, typeof(VerifySettings))]
    
    public static async Task<int> Main(string[] args)
    {
        var app = new CommandApp();
        app.Configure(config =>
        {
            config.SetApplicationName("pqc");
            config.UseStrictParsing();

            SettingsTypeRegistry.Register<WizardCommand, WizardSettings>();
            config.AddCommand<WizardCommand>("wizard")
                .WithDescription("Interactive mode: choose the key, subject and every extension, review the RFC 5280 findings, save the profile, then run root, csr or issue.")
                .WithExample("wizard")
                .WithExample("wizard", "--profile", "sub.json");

            SettingsTypeRegistry.Register<KeygenCommand, KeygenSettings>();
            config.AddCommand<KeygenCommand>("keygen")
                .WithDescription("Generate a key pair: SQIsign-I/III/V or QR-UOV-I/III/V (signature), ML-KEM-512/768/1024 (encryption).")
                .WithExample("keygen", "-a", "QR-UOV-III", "-o", "server.key", "--key-password", "env:KEY_PASSWORD")
                .WithExample("keygen", "-a", "ML-KEM-768", "-o", "kem.key", "--public-out", "kem.pub");

            SettingsTypeRegistry.Register<RootCommand, RootSettings>();
            config.AddCommand<RootCommand>("root")
                .WithDescription("Create a self-signed root CA with a SQIsign or QR-UOV key (default template: root-ca, SQIsign-V).")
                .WithExample("root", "-s", "\"CN=Example Root CA, O=Example\"", "--pfx", "root.pfx", "--password", "env:ROOT_PASSWORD")
                .WithExample("root", "-a", "QR-UOV-V", "-s", "\"CN=Example Root CA\"", "--cert", "root.pem", "--key-out", "root.key", "--key-password", "file:root.pass")
                .WithExample("root", "--profile", "root.json", "--pfx", "root.pfx", "--password", "env:ROOT_PASSWORD");

            SettingsTypeRegistry.Register<CsrCommand, CsrSettings>();
            config.AddCommand<CsrCommand>("csr")
                .WithDescription("Create a SQIsign or QR-UOV key (or reuse one) and a PKCS#10 certificate signing request (default template: tls).")
                .WithExample("csr", "-s", "CN=www.example.com", "--dns", "www.example.com", "--server-auth", "-o", "www.csr", "--key-out", "www.key")
                .WithExample("csr", "-a", "QR-UOV-I", "-t", "tls-client", "-s", "\"CN=Alice\"", "--email", "alice@example.com", "-o", "alice.csr", "--key-out", "alice.key")
                .WithExample("csr", "--key", "www.key", "-s", "CN=www.example.com", "--dns", "www.example.com", "-o", "renew.csr");

            SettingsTypeRegistry.Register<IssueCommand, IssueSettings>();
            config.AddCommand<IssueCommand>("issue")
                .WithDescription("Sign a CSR, or certify an ML-KEM public key, with a CA (default template: tls; intermediate-ca with --ca; kem with --public-key).")
                .WithExample("issue", "--ca-pfx", "root.pfx", "--ca-password", "env:ROOT_PASSWORD", "--csr", "www.csr", "-t", "tls-server", "--fullchain", "www.pem")
                .WithExample("issue", "--ca-pfx", "root.pfx", "--ca-password", "env:ROOT_PASSWORD", "--csr", "sub.csr", "--ca", "--path-length", "0", "--cert", "sub.pem")
                .WithExample("issue", "--ca-cert", "sub.pem", "--ca-key", "sub.key", "--ca-chain", "root.pem", "--public-key", "kem.pub", "-s", "\"CN=Alice (encryption)\"", "--cert", "kem.pem")
                .WithExample("issue", "--ca-pfx", "sub.pfx", "--ca-password", "env:SUB_PASSWORD", "--csr", "www.csr", "--key", "www.key", "--pfx", "www.pfx", "--password", "env:WWW_PASSWORD");

            SettingsTypeRegistry.Register<ShowCommand, ShowSettings>();
            config.AddCommand<ShowCommand>("show")
                .WithDescription("Print a certificate, CSR, public key, private key or PKCS#12 file (PEM or DER).")
                .WithExample("show", "www.pem")
                .WithExample("show", "root.pfx", "--password", "env:ROOT_PASSWORD");

            SettingsTypeRegistry.Register<VerifyCommand, VerifySettings>();
            config.AddCommand<VerifyCommand>("verify")
                .WithDescription("Validate a certificate chain (RFC 5280, including name constraints and policies). Exit code 2 if it is not valid.")
                .WithExample("verify", "--cert", "www.pem", "--trust", "root.pem", "--chain", "sub.pem")
                .WithExample("verify", "--cert", "www.pem", "--trust", "root.pem", "--policy", "1.3.6.1.4.1.99999.1.1", "--require-explicit-policy");

            config.AddBranch("profile", profile =>
            {
                profile.SetDescription("Certificate profiles: JSON files (comments allowed) that describe the subject, key, validity and extensions.");
                profile.AddCommand<ProfileListCommand>("list").WithDescription("List the built-in templates.")
                    .WithExample("profile", "list");
                SettingsTypeRegistry.Register<ProfileNewCommand, ProfileNewSettings>();
                profile.AddCommand<ProfileNewCommand>("new").WithDescription("Write a template to a file (or standard output) to edit.")
                    .WithExample("profile", "new", "intermediate-ca", "-o", "sub.json")
                    .WithExample("profile", "new", "everything");
                SettingsTypeRegistry.Register<ProfileCheckCommand, ProfileCheckSettings>();
                profile.AddCommand<ProfileCheckCommand>("check").WithDescription("Show what a profile produces and lint it against RFC 5280. Exit code 2 if it has errors.")
                    .WithExample("profile", "check", "sub.json")
                    .WithExample("profile", "check", "--template", "root-ca", "--self-signed", "-s", "\"CN=Test Root\"");
            });

            config.SetExceptionHandler((ex, _) =>
            {
                switch (ex)
                {
                    case CommandAppException cae:
                        Log.Fail(cae.Message);
                        return 64;
                    case UsageException:
                        Log.Fail(ex.Message);
                        return 64;
                    case CryptographicException or IOException or UnauthorizedAccessException or InvalidOperationException:
                        Log.Fail(ex.Message);
                        return 1;
                    default:
                        Log.Fail(ex.ToString());
                        return 1;
                }
            });
        });

        using var cts = new CtrlCCancellationTokenSource();
        return await app.RunAsync(args, cts.Token);
    }
}

