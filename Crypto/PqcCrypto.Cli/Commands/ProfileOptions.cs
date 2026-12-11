using System.ComponentModel;
using PqcCrypto.Cli.Profiles;
using Spectre.Console.Cli;

namespace PqcCrypto.Cli.Commands;

/// <summary>Options shared by the commands that build a certificate or CSR from a profile.</summary>
internal abstract class ProfileOptions : CommandSettings
{
    [CommandOption("-p|--profile <FILE>")]
    [Description("Profile (JSON) with the subject, validity and extensions. See 'pqc profile new'.")]
    public string? Profile { get; init; }

    [CommandOption("-t|--template <NAME>")]
    [Description("Start from a built-in template instead of a file (see 'pqc profile list').")]
    public string? Template { get; init; }

    [CommandOption("-s|--subject <DN>")]
    [Description("Subject distinguished name, e.g. \"CN=Example, O=Org, C=US\". Overrides the profile.")]
    public string? Subject { get; init; }

    [CommandOption("--days <N>")]
    [Description("Validity in days. Overrides the profile.")]
    public int? Days { get; init; }

    [CommandOption("--not-before <TIME>")]
    [Description("Explicit start of validity (ISO 8601).")]
    public DateTimeOffset? NotBefore { get; init; }

    [CommandOption("--not-after <TIME>")]
    [Description("Explicit end of validity (ISO 8601).")]
    public DateTimeOffset? NotAfter { get; init; }

    [CommandOption("--san <NAME>")]
    [Description("Add a subjectAltName: DNS:, IP:, email:, URI:, dirName:, RID:, UPN:, otherName:. Repeatable.")]
    public string[] San { get; init; } = [];

    [CommandOption("--dns <NAME>")]
    [Description("Shorthand for --san DNS:<NAME>. Repeatable.")]
    public string[] Dns { get; init; } = [];

    [CommandOption("--ip <ADDRESS>")]
    [Description("Shorthand for --san IP:<ADDRESS>. Repeatable.")]
    public string[] Ip { get; init; } = [];

    [CommandOption("--email <ADDRESS>")]
    [Description("Shorthand for --san email:<ADDRESS>. Repeatable.")]
    public string[] Email { get; init; } = [];

    [CommandOption("--uri <URI>")]
    [Description("Shorthand for --san URI:<URI>. Repeatable.")]
    public string[] Uri { get; init; } = [];

    [CommandOption("--key-usage <USAGES>")]
    [Description("Replace keyUsage, comma-separated (digitalSignature, keyEncipherment, keyCertSign, cRLSign, ...).")]
    public string? KeyUsage { get; init; }

    [CommandOption("--eku <USAGES>")]
    [Description("Replace extendedKeyUsage, comma-separated names or OIDs (serverAuth, clientAuth, codeSigning, ...).")]
    public string? Eku { get; init; }

    [CommandOption("--server-auth")]
    [Description("Set extendedKeyUsage to serverAuth (plus clientAuth with --client-auth), replacing the profile's.")]
    public bool ServerAuth { get; init; }

    [CommandOption("--client-auth")]
    [Description("Set extendedKeyUsage to clientAuth (plus serverAuth with --server-auth), replacing the profile's.")]
    public bool ClientAuth { get; init; }

    [CommandOption("--path-length <N>")]
    [Description("basicConstraints pathLenConstraint (CA certificates).")]
    public int? PathLength { get; init; }

    [CommandOption("--lenient")]
    [Description("Issue even if the result breaks RFC 5280 rules (reported as errors otherwise).")]
    public bool Lenient { get; init; }

    [CommandOption("--force")]
    [Description("Overwrite existing output files.")]
    public bool Force { get; init; }

    /// <summary>Loads the profile (file, template, or <paramref name="defaultTemplate"/>) and applies the options.</summary>
    public CertificateProfile BuildProfile(string defaultTemplate)
    {
        if (Profile is not null && Template is not null)
        {
            throw new UsageException("Give --profile or --template, not both.");
        }

        CertificateProfile profile;
        if (Profile is not null)
        {
            profile = ProfileFile.Load(Profile);
        }
        else
        {
            var template = ProfileTemplates.Get(Template ?? defaultTemplate);
            if (template.Name == "everything")
            {
                Log.Warn("the 'everything' template is a reference full of sample values; copy what you need into your own profile.");
            }

            profile = template.Parse();
        }

        ApplyOverrides(profile);
        return profile;
    }

    protected virtual void ApplyOverrides(CertificateProfile profile)
    {
        var e = profile.Extensions;
        if (Subject is not null)
        {
            profile.Subject = Subject;
        }

        if (Days is not null || NotBefore is not null || NotAfter is not null)
        {
            profile.Validity ??= new ValidityProfile();
            if (Days is { } days)
            {
                if (days < 1)
                {
                    throw new UsageException("--days must be at least 1.");
                }

                profile.Validity.Days = days;
                profile.Validity.NotAfter = null;
            }

            profile.Validity.NotBefore = NotBefore ?? profile.Validity.NotBefore;
            profile.Validity.NotAfter = NotAfter ?? profile.Validity.NotAfter;
        }

        var names = San
            .Concat(Dns.Select(n => "DNS:" + n))
            .Concat(Ip.Select(n => "IP:" + n))
            .Concat(Email.Select(n => "email:" + n))
            .Concat(Uri.Select(n => "URI:" + n))
            .ToList();
        if (names.Count > 0)
        {
            e.SubjectAltName ??= new NameListProfile();
            e.SubjectAltName.Value.AddRange(names);
        }

        if (KeyUsage is not null)
        {
            e.KeyUsage = new UsageListProfile { Value = Split(KeyUsage), Critical = e.KeyUsage?.Critical };
        }

        if (Eku is not null)
        {
            e.ExtendedKeyUsage = new UsageListProfile { Value = Split(Eku), Critical = e.ExtendedKeyUsage?.Critical };
        }

        if (ServerAuth || ClientAuth)
        {
            // Like earlier versions of this tool: the flags decide the EKU (replacing the profile's).
            e.ExtendedKeyUsage = new UsageListProfile
            {
                Value = [.. (ServerAuth ? ["serverAuth"] : Array.Empty<string>()), .. (ClientAuth ? ["clientAuth"] : Array.Empty<string>())],
                Critical = e.ExtendedKeyUsage?.Critical,
            };
        }

        if (PathLength is { } pathLength)
        {
            if (pathLength < 0)
            {
                throw new UsageException("--path-length must not be negative.");
            }

            e.BasicConstraints ??= new BasicConstraintsProfile();
            if (!e.BasicConstraints.Ca)
            {
                throw new UsageException("--path-length only applies to CA certificates.");
            }

            e.BasicConstraints.PathLength = pathLength;
        }
    }

    protected static List<string> Split(string value) =>
        [.. value.Split([',', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)];
}
