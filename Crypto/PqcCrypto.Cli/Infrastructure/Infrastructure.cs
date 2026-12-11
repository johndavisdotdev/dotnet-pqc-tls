using System.Diagnostics;
using System.Security.Cryptography;
using Spectre.Console;

namespace PqcCrypto.Cli;

/// <summary>Thrown for invalid usage or input; reported without a stack trace (exit code 64).</summary>
internal sealed class UsageException(string message) : Exception(message);

/// <summary>Diagnostics go to stderr, so stdout carries only the command's result.</summary>
internal static class Log
{
    private static readonly IAnsiConsole Error = AnsiConsole.Create(new AnsiConsoleSettings { Out = new AnsiConsoleOutput(System.Console.Error) });

    public static IAnsiConsole Console => Error;

    public static void Info(string message) => Error.MarkupLine($"[grey]{Markup.Escape(message)}[/]");

    public static void Warn(string message) => Error.MarkupLine($"[yellow]warning:[/] {Markup.Escape(message)}");

    public static void Fail(string message) => Error.MarkupLine($"[red]error:[/] {Markup.Escape(message)}");

    public static T Timed<T>(string what, Func<T> action)
    {
        var sw = Stopwatch.StartNew();
        var result = action();
        Info($"  {what}: {sw.Elapsed.TotalMilliseconds:F0} ms");
        return result;
    }
}

/// <summary>
/// Secrets on the command line: "env:NAME", "file:PATH", "pass:LITERAL", or a bare literal. Literals are visible to
/// other local users through the process list; prefer env: or file:.
/// </summary>
internal static class Secrets
{
    public static string? Resolve(string? spec, string option)
    {
        if (spec is null)
        {
            return null;
        }

        if (spec.StartsWith("env:", StringComparison.Ordinal))
        {
            return Environment.GetEnvironmentVariable(spec[4..])
                ?? throw new UsageException($"{option}: environment variable {spec[4..]} is not set.");
        }

        if (spec.StartsWith("file:", StringComparison.Ordinal))
        {
            return File.ReadAllText(spec[5..]).TrimEnd('\r', '\n');
        }

        return spec.StartsWith("pass:", StringComparison.Ordinal) ? spec[5..] : spec;
    }
}

/// <summary>Key algorithms the tool can generate.</summary>
internal static class KeyAlgorithms
{
    public static readonly string[] Names =
        ["SQIsign-I", "SQIsign-III", "SQIsign-V", "QR-UOV-I", "QR-UOV-III", "QR-UOV-V", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];

    /// <summary>The algorithms whose keys can sign (certificates, CSRs, TLS handshakes), strongest first per family.</summary>
    public static readonly string[] SignatureNames = ["SQIsign-V", "SQIsign-III", "SQIsign-I", "QR-UOV-V", "QR-UOV-III", "QR-UOV-I"];

    /// <summary>
    /// Accepts the names above (case-insensitive, with or without dashes; 1/3/5 for I/III/V), bare 1/3/5 (SQIsign levels),
    /// and 512/768/1024.
    /// </summary>
    public static string Normalize(string value)
    {
        string v = value.Trim().ToUpperInvariant().Replace("_", "-", StringComparison.Ordinal);
        return v switch
        {
            "1" or "I" or "L1" or "SQISIGN-I" or "SQISIGN-1" or "SQISIGNI" or "SQISIGN1" => "SQIsign-I",
            "3" or "III" or "L3" or "SQISIGN-III" or "SQISIGN-3" or "SQISIGNIII" or "SQISIGN3" => "SQIsign-III",
            "5" or "V" or "L5" or "SQISIGN-V" or "SQISIGN-5" or "SQISIGNV" or "SQISIGN5" or "SQISIGN" => "SQIsign-V",
            "QR-UOV-I" or "QR-UOV-1" or "QRUOV-I" or "QRUOV-1" or "QRUOVI" or "QRUOV1" => "QR-UOV-I",
            "QR-UOV-III" or "QR-UOV-3" or "QRUOV-III" or "QRUOV-3" or "QRUOVIII" or "QRUOV3" => "QR-UOV-III",
            "QR-UOV-V" or "QR-UOV-5" or "QRUOV-V" or "QRUOV-5" or "QRUOVV" or "QRUOV5" or "QR-UOV" or "QRUOV" => "QR-UOV-V",
            "512" or "ML-KEM-512" or "MLKEM512" or "MLKEM-512" => "ML-KEM-512",
            "768" or "ML-KEM-768" or "MLKEM768" or "MLKEM-768" => "ML-KEM-768",
            "1024" or "ML-KEM-1024" or "MLKEM1024" or "MLKEM-1024" or "ML-KEM" => "ML-KEM-1024",
            _ => throw new UsageException($"Unknown key algorithm '{value}'; use one of {string.Join(", ", Names)}."),
        };
    }

    public static bool IsKem(string normalized) => normalized.StartsWith("ML-KEM", StringComparison.Ordinal);

    public static PqcKeyPair Generate(string algorithm)
    {
        string name = Normalize(algorithm);
        Log.Info($"Generating {name} key pair...");
        return Log.Timed("keygen", () => name switch
        {
            "SQIsign-I" => PqcKeyPair.GenerateSQISign(SQISignLevel.Level_I),
            "SQIsign-III" => PqcKeyPair.GenerateSQISign(SQISignLevel.Level_III),
            "SQIsign-V" => PqcKeyPair.GenerateSQISign(SQISignLevel.Level_V),
            "QR-UOV-I" => PqcKeyPair.GenerateQRUOV(QRUOVLevel.Level_I),
            "QR-UOV-III" => PqcKeyPair.GenerateQRUOV(QRUOVLevel.Level_III),
            "QR-UOV-V" => PqcKeyPair.GenerateQRUOV(QRUOVLevel.Level_V),
            "ML-KEM-512" => PqcKeyPair.GenerateMLKem(MLKemAlgorithm.MLKem512),
            "ML-KEM-768" => PqcKeyPair.GenerateMLKem(MLKemAlgorithm.MLKem768),
            _ => PqcKeyPair.GenerateMLKem(MLKemAlgorithm.MLKem1024),
        });
    }
}

/// <summary>Writes output files safely: never overwrites without --force, and secrets are created 0600 on Unix.</summary>
internal static class FileOutput
{
    public static void Preflight(bool force, params string?[] paths)
    {
        foreach (var path in paths)
        {
            if (path is not null && !force && File.Exists(path))
            {
                throw new UsageException($"{path} already exists (use --force to overwrite).");
            }
        }

        var duplicate = paths.Where(p => p is not null).GroupBy(p => Path.GetFullPath(p!)).FirstOrDefault(g => g.Count() > 1);
        if (duplicate is not null)
        {
            throw new UsageException($"{duplicate.First()} is given for two different outputs.");
        }
    }

    public static void WritePrivateKey(string path, PqcPrivateKey key, string? password, bool force)
    {
        if (password is null)
        {
            Log.Warn($"writing an UNENCRYPTED private key to {path} (give a key password to encrypt it).");
            WriteText(path, key.ExportPkcs8PrivateKeyPem(), secret: true, force);
        }
        else
        {
            WriteText(path, key.ExportEncryptedPkcs8PrivateKeyPem(password), secret: true, force);
        }
    }

    public static void WriteText(string path, string text, bool secret, bool force) =>
        WriteBytes(path, System.Text.Encoding.UTF8.GetBytes(text), secret, force);

    public static void WriteBytes(string path, byte[] data, bool secret, bool force)
    {
        if (force && File.Exists(path))
        {
            // Delete first so the new file is created with the restrictive mode.
            File.Delete(path);
        }

        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = secret
                ? UnixFileMode.UserRead | UnixFileMode.UserWrite
                : UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
        }

        try
        {
            using var stream = new FileStream(path, options);
            stream.Write(data);
        }
        catch (IOException) when (File.Exists(path) && !force)
        {
            throw new UsageException($"{path} already exists (use --force to overwrite).");
        }

        Log.Info($"wrote {path}");
    }
}
