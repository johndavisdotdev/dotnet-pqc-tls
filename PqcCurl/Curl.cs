using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

using ConsoleAppFramework;

using PqcCrypto;

using PqcHttpClient;

using PqcTls.Native;

namespace PqcCurl;

internal static class Curl
{
    public static string Version { get; } = (typeof(Curl).Assembly
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0").Split('+')[0];

    public static string VersionText() =>
        $"""
        pqsqi-curl {Version} ({RuntimeInformation.RuntimeIdentifier}) libpqctls (rustls, hyper, quinn) .NET {Environment.Version}
        Protocols: https
        Features: HTTP2 HTTP3 TLS1.3 HQC ML-KEM X25519-HQC SQIsign QR-UOV AES-256-GCM

        """;

    /// <summary>
    /// Transfers a URL over post-quantum TLS 1.3 (HQC-256 key exchange by default, SQIsign or QR-UOV certificates), with curl's
    /// options. Trust comes from --cacert, or the PEM bundle named by PQSQI_CA_BUNDLE.
    /// </summary>
    /// <param name="url">The https URL (a missing scheme means https://).</param>
    /// <param name="request">-X, Request method to use (GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS, TRACE, QUERY).</param>
    /// <param name="header">-H, Pass a custom header "Name: value" to the server ("Name:" removes it, "Name;" sends it empty). Repeatable.</param>
    /// <param name="data">-d, HTTP POST data ("@file" reads a file, "@-" stdin; newlines in files are stripped). Repeatable, joined with &amp;.</param>
    /// <param name="dataRaw">HTTP POST data, "@" not special. Repeatable.</param>
    /// <param name="dataBinary">HTTP POST data exactly as given ("@file" is sent unmodified). Repeatable.</param>
    /// <param name="dataUrlencode">HTTP POST data, URL-encoded ("content", "=content", "name=content", "name@file", "@file"). Repeatable.</param>
    /// <param name="get">-G, Put the post data in the URL query and use GET.</param>
    /// <param name="include">-i, Include the response status line and headers in the output.</param>
    /// <param name="head">-I, Show the response headers only (HEAD request).</param>
    /// <param name="output">-o, Write the body to this file instead of stdout ("-" for stdout).</param>
    /// <param name="remoteName">-O, Write the body to a file named like the remote file.</param>
    /// <param name="location">-L, Follow redirects.</param>
    /// <param name="maxRedirs">Maximum number of redirects to follow with -L.</param>
    /// <param name="fail">-f, Fail fast with no output on HTTP errors (status 400 and up): exit code 22.</param>
    /// <param name="silent">-s, Silent mode: no error messages.</param>
    /// <param name="showError">-S, Show error messages even with -s.</param>
    /// <param name="verbose">-v, Make the operation more talkative (request and response headers on stderr).</param>
    /// <param name="showVersion">-V|--version, Show the version and quit.</param>
    /// <param name="user">-u, Server user and password "user:password" (HTTP Basic).</param>
    /// <param name="userAgent">-A, Send this User-Agent.</param>
    /// <param name="writeOut">-w, Output format after completion: %{http_code}, %{http_version}, %{url_effective}, %{size_download}, %{time_total}, %{num_redirects}, %{content_type}.</param>
    /// <param name="maxTime">-m, Maximum time in seconds for the whole transfer.</param>
    /// <param name="connectTimeout">Maximum time in seconds to connect.</param>
    /// <param name="cacert">PEM file of trust anchors (SQIsign or QR-UOV root certificates) to verify the server with.</param>
    /// <param name="insecure">-k, Allow insecure server connections: skip certificate chain, validity and host name checks (the handshake signature is still verified).</param>
    /// <param name="curves">Key exchange (KEM) group: hqc256 (the default), hqc192, hqc128, mlkem1024 or x25519hqc256 (hybrid). The server must use the same one.</param>
    /// <param name="cert">-E, Client certificate: PEM (the key may be in the same file) or PKCS#12 (.p12/.pfx).</param>
    /// <param name="key">Private key file (PEM) for --cert.</param>
    /// <param name="pass">Password for the private key or PKCS#12 file.</param>
    /// <param name="http11">--http1.1, Use HTTP/1.1.</param>
    /// <param name="http2">Use HTTP/2, falling back to HTTP/1.1 (the default).</param>
    /// <param name="http3">Use HTTP/3 over QUIC, falling back to HTTP/2 or HTTP/1.1 over TCP.</param>
    /// <param name="http3Only">Use HTTP/3 only.</param>
    public static async Task<int> RunAsync(
        ConsoleAppContext context,
        [Argument] string? url = null,
        string? request = null,
        string? header = null,
        string? data = null,
        string? dataRaw = null,
        string? dataBinary = null,
        string? dataUrlencode = null,
        bool get = false,
        bool include = false,
        bool head = false,
        string? output = null,
        bool remoteName = false,
        bool location = false,
        int maxRedirs = 50,
        bool fail = false,
        bool silent = false,
        bool showError = false,
        bool verbose = false,
        bool showVersion = false,
        string? user = null,
        string? userAgent = null,
        string? writeOut = null,
        double maxTime = 0,
        double connectTimeout = 0,
        string? cacert = null,
        bool insecure = false,
        string? curves = null,
        string? cert = null,
        string? key = null,
        string? pass = null,
        bool http11 = false,
        bool http2 = false,
        bool http3 = false,
        bool http3Only = false,
        CancellationToken cancellationToken = default)
    {
        var log = new Log(silent && !showError, verbose);
        var args = context.Arguments.ToArray();
        try
        {
            var settings = new Settings
            {
                Method = request,
                Head = head,
                Get = get,
                Include = include || head,
                Fail = fail,
                Location = location,
                MaxRedirects = maxRedirs,
                Output = remoteName && output is null ? RemoteName(url) : output,
                WriteOut = writeOut,
                User = user,
                UserAgent = userAgent ?? $"pqsqi-curl/{Version}",
                Headers = CurlArguments.All(args, "-H", "--header"),
                Data = ReadData(CurlArguments.Data(args)),
                Insecure = insecure,
            };
            (settings.Version, settings.Policy) = (http11, http2, http3, http3Only) switch
            {
                (_, _, _, true) => (PqcHttpVersion.Http3, PqcHttpVersionPolicy.Exact),
                (_, _, true, _) => (PqcHttpVersion.Http3, PqcHttpVersionPolicy.OrLower),
                (true, _, _, _) => (PqcHttpVersion.Http11, PqcHttpVersionPolicy.Exact),
                _ => (PqcHttpVersion.Http2, PqcHttpVersionPolicy.OrLower),
            };
            var target = ParseUrl(url);

            var options = new PqcHttpClientOptions
            {
                DangerousAcceptAnyServerCertificate = insecure,
                KeyExchange = ParseCurves(curves),
            };
            settings.CaFile = LoadTrust(options, cacert, insecure);
            settings.TrustAnchors = options.TrustAnchors;
            LoadClientCertificate(options, cert, key, pass);
            if (connectTimeout > 0)
            {
                options.ConnectTimeout = TimeSpan.FromSeconds(connectTimeout);
            }

            using var timeout = maxTime > 0 ? new CancellationTokenSource(TimeSpan.FromSeconds(maxTime)) : null;
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout?.Token ?? default);
            using var client = new PqcTlsHttpClient(options);
            try
            {
                return await new Transfer(client, settings, log).RunAsync(target, linked.Token);
            }
            catch (OperationCanceledException) when (timeout?.IsCancellationRequested == true)
            {
                throw new CurlException(28, $"Operation timed out after {maxTime * 1000:0} milliseconds");
            }
        }
        catch (CurlException e)
        {
            log.Error(e.ExitCode, e.Message);
            return e.ExitCode;
        }
        catch (OperationCanceledException)
        {
            return 130;
        }
    }

    private static Uri ParseUrl(string? url)
    {
        if (string.IsNullOrEmpty(url))
        {
            throw new CurlException(2, "no URL specified");
        }
        if (!url.Contains("://", StringComparison.Ordinal))
        {
            url = "https://" + url;
        }
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            throw new CurlException(3, $"URL rejected: Malformed input to a URL function");
        }
        if (uri.Scheme != Uri.UriSchemeHttps)
        {
            throw new CurlException(1, $"Protocol \"{uri.Scheme}\" not supported (only https: post-quantum TLS 1.3)");
        }
        return uri;
    }

    /// <summary>
    /// --curves names the key-exchange group, as with curl (which takes a colon-separated list of OpenSSL group names).
    /// This stack offers exactly one group, so the list must name one; an unknown group fails like curl's (exit 59).
    /// </summary>
    internal static PqcKeyExchange ParseCurves(string? curves)
    {
        if (curves is null)
        {
            return PqcKeyExchange.Hqc256;
        }
        var names = curves.Split(':', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (names.Length != 1)
        {
            throw new CurlException(59, $"failed setting curves list: '{curves}' (give exactly one of hqc256, hqc192, hqc128, mlkem1024, x25519hqc256)");
        }
        return names[0].Replace("-", "", StringComparison.Ordinal).Replace("_", "", StringComparison.Ordinal).ToUpperInvariant() switch
        {
            "HQC256" or "HQC" => PqcKeyExchange.Hqc256,
            "HQC192" => PqcKeyExchange.Hqc192,
            "HQC128" => PqcKeyExchange.Hqc128,
            "MLKEM1024" => PqcKeyExchange.MlKem1024,
            "X25519HQC256" => PqcKeyExchange.X25519Hqc256,
            _ => throw new CurlException(59, $"failed setting curves list: '{curves}' (supported: hqc256, hqc192, hqc128, mlkem1024, x25519hqc256)"),
        };
    }

    private static string RemoteName(string? url)
    {
        var path = url is null ? "" : url.Split('?', '#')[0];
        var name = path[(path.LastIndexOf('/') + 1)..];
        if (name.Length == 0 || path.EndsWith("://", StringComparison.Ordinal) || !path.Contains('/'))
        {
            throw new CurlException(23, "Remote file name has no length");
        }
        return Uri.UnescapeDataString(name);
    }

    /// <summary>Loads --cacert (or $PQSQI_CA_BUNDLE); returns the file used. With --insecure the anchors are optional
    /// and only used to report, in -v output, whether the chain would have verified.</summary>
    private static string? LoadTrust(PqcHttpClientOptions options, string? cacert, bool insecure)
    {
        var bundle = cacert ?? Environment.GetEnvironmentVariable("PQSQI_CA_BUNDLE");
        if (string.IsNullOrEmpty(bundle))
        {
            return insecure
                ? null
                : throw new CurlException(77, "no trust anchors: give --cacert <file> or set PQSQI_CA_BUNDLE (there is no system store for SQIsign or QR-UOV roots), or -k to skip verification");
        }
        try
        {
            options.TrustAnchors.ImportFromPemFile(bundle);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException or FormatException)
        {
            throw new CurlException(77, $"error setting certificate file: {bundle}: {e.Message}");
        }
        if (options.TrustAnchors.Count == 0)
        {
            throw new CurlException(77, $"error setting certificate file: {bundle}: no certificates");
        }
        return bundle;
    }

    private static void LoadClientCertificate(PqcHttpClientOptions options, string? cert, string? key, string? pass)
    {
        if (cert is null)
        {
            if (key is not null)
            {
                throw new CurlException(2, "--key needs --cert");
            }
            return;
        }
        try
        {
            if (cert.EndsWith(".p12", StringComparison.OrdinalIgnoreCase) || cert.EndsWith(".pfx", StringComparison.OrdinalIgnoreCase))
            {
                var all = PqcX509CertificateCollection.LoadPkcs12FromFile(cert, pass);
                options.ClientCertificate = all.FirstOrDefault(c => c.HasPrivateKey) ?? throw new CurlException(58, $"no private key in {cert}");
                foreach (var c in all.Where(c => !ReferenceEquals(c, options.ClientCertificate)))
                {
                    options.ClientCertificateChain.Add(c);
                }
                return;
            }
            var certPem = File.ReadAllText(cert);
            var keyPem = key is not null ? File.ReadAllText(key) : certPem;
            options.ClientCertificate = pass is null
                ? PqcX509Certificate.CreateFromPem(certPem, keyPem)
                : PqcX509Certificate.CreateFromEncryptedPem(certPem, keyPem, pass);
            // Any further certificates in the file are the chain, sent after the leaf.
            var chain = new PqcX509CertificateCollection();
            chain.ImportFromPem(certPem);
            foreach (var c in chain.Skip(1))
            {
                options.ClientCertificateChain.Add(c);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException
                                       or FormatException or ArgumentException)
        {
            throw new CurlException(58, $"unable to use client certificate: {e.Message}");
        }
    }

    /// <summary>Reads the -d family as curl does: --data strips newlines from files, all of them join with &amp;.</summary>
    private static byte[]? ReadData(List<(string Option, string Value)> items)
    {
        if (items.Count == 0)
        {
            return null;
        }
        var body = new MemoryStream();
        foreach (var (option, value) in items)
        {
            if (body.Length > 0)
            {
                body.WriteByte((byte)'&');
            }
            byte[] bytes = option switch
            {
                "--data-raw" => Encoding.UTF8.GetBytes(value),
                "--data-binary" => value.StartsWith('@') ? ReadFile(value[1..]) : Encoding.UTF8.GetBytes(value),
                "--data-urlencode" => UrlEncodeData(value),
                _ => value.StartsWith('@') ? [.. ReadFile(value[1..]).Where(b => b is not (byte)'\r' and not (byte)'\n')] : Encoding.UTF8.GetBytes(value),
            };
            body.Write(bytes);
        }
        return body.ToArray();
    }

    private static byte[] UrlEncodeData(string value)
    {
        // curl's forms: "content", "=content", "name=content", "@file", "name@file".
        int eq = value.IndexOf('='), at = value.IndexOf('@');
        string result;
        if (eq >= 0 && (at < 0 || eq < at))
        {
            var name = value[..eq];
            var content = Uri.EscapeDataString(value[(eq + 1)..]);
            result = name.Length == 0 ? content : $"{name}={content}";
        }
        else if (at >= 0)
        {
            var name = value[..at];
            var content = Uri.EscapeDataString(Encoding.UTF8.GetString(ReadFile(value[(at + 1)..])));
            result = name.Length == 0 ? content : $"{name}={content}";
        }
        else
        {
            result = Uri.EscapeDataString(value);
        }
        return Encoding.ASCII.GetBytes(result);
    }

    private static byte[] ReadFile(string path)
    {
        try
        {
            if (path == "-")
            {
                using var stdin = Console.OpenStandardInput();
                var buffer = new MemoryStream();
                stdin.CopyTo(buffer);
                return buffer.ToArray();
            }
            return File.ReadAllBytes(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new CurlException(26, $"Failed to open/read local data from file/application: {e.Message}");
        }
    }
}

/// <summary>An error with curl's exit code for it.</summary>
internal sealed class CurlException(int exitCode, string message) : Exception(message)
{
    public int ExitCode { get; } = exitCode;
}

internal sealed class Settings
{
    public string? Method { get; init; }
    public bool Head { get; init; }
    public bool Get { get; init; }
    public bool Include { get; init; }
    public bool Fail { get; init; }
    public bool Location { get; init; }
    public int MaxRedirects { get; init; }
    public string? Output { get; init; }
    public string? WriteOut { get; init; }
    public string? User { get; init; }
    public required string UserAgent { get; init; }
    public required List<string> Headers { get; init; }
    public byte[]? Data { get; init; }
    public PqcHttpVersion Version { get; set; }
    public PqcHttpVersionPolicy Policy { get; set; }
    public bool Insecure { get; init; }
    public string? CaFile { get; set; }
    public PqcCrypto.PqcX509CertificateCollection TrustAnchors { get; set; } = [];
}

/// <summary>curl's stderr: "* " for information, request and response headers with -v, "pqsqi-curl: (N) message" for errors.</summary>
internal sealed class Log(bool quiet, bool verbose)
{
    public bool Verbose => verbose;

    public void Info(string line)
    {
        if (verbose)
        {
            Console.Error.WriteLine("* " + line);
        }
    }

    public void Line(char prefix, string line)
    {
        if (verbose)
        {
            Console.Error.WriteLine($"{prefix} {line}");
        }
    }

    public void Error(int code, string message)
    {
        if (!quiet)
        {
            Console.Error.WriteLine($"pqsqi-curl: ({code}) {message}");
        }
    }

    public void Warn(string message)
    {
        if (!quiet)
        {
            Console.Error.WriteLine($"Warning: {message}");
        }
    }
}
