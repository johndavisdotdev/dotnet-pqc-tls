using Spectre.Console;

namespace PqcCrypto.Cli.Profiles;

/// <summary>Renders a resolved certificate plan and its lint findings.</summary>
internal static class ProfileView
{
    public static void Render(IAnsiConsole console, string title, CertificatePlan plan, string algorithm, IReadOnlyList<Finding> findings)
    {
        var tree = new Tree($"[bold]{Markup.Escape(title)}[/]");
        tree.AddNode($"Subject: {Markup.Escape(plan.Subject.RawData.Length <= 2 ? "(empty)" : plan.Subject.Name)}");
        tree.AddNode($"Algorithm: {Markup.Escape(algorithm)}");
        if (plan.SerialNumber is { } serial)
        {
            tree.AddNode($"Serial: {Convert.ToHexString(serial)}");
        }

        if (plan.SubjectUniqueId is { } suid)
        {
            tree.AddNode($"subjectUniqueID: {Convert.ToHexString(suid)}");
        }

        if (plan.IssuerUniqueId is not null || plan.IssuerUniqueIdFromIssuer)
        {
            tree.AddNode($"issuerUniqueID: {(plan.IssuerUniqueIdFromIssuer ? "(copied from the issuer)" : Convert.ToHexString(plan.IssuerUniqueId!))}");
        }

        var extensions = tree.AddNode("Extensions");
        foreach (var extension in plan.Extensions)
        {
            var node = extensions.AddNode($"{Markup.Escape(PqcExtensions.GetName(extension.Oid?.Value))}{(extension.Critical ? " [yellow](critical)[/]" : "")}");
            foreach (var line in PqcExtensions.Describe(extension))
            {
                node.AddNode(Markup.Escape(line));
            }
        }

        if (plan.Find(PqcExtensions.SubjectKeyIdentifierOid) is null)
        {
            extensions.AddNode(plan.SubjectKeyIdentifierMethod is { } method
                ? $"Subject Key Identifier (computed at signing, {method})"
                : "[grey]no Subject Key Identifier[/]");
        }

        extensions.AddNode(plan.AuthorityKeyIdentifierParts == PqcAuthorityKeyIdentifierParts.None
            ? "[grey]no Authority Key Identifier[/]"
            : $"Authority Key Identifier (computed at signing: {plan.AuthorityKeyIdentifierParts})");
        console.Write(tree);

        foreach (var finding in findings)
        {
            console.MarkupLine(finding.Severity == Severity.Error
                ? $"[red]error:[/] {Markup.Escape(finding.Message)}"
                : $"[yellow]warning:[/] {Markup.Escape(finding.Message)}");
        }

        if (findings.Count == 0)
        {
            console.MarkupLine("[green]No findings: the profile conforms to RFC 5280.[/]");
        }
    }
}
