using System.Diagnostics;
using System.Globalization;
using System.Net.Http;
using System.Text;

using PqcHttpClient;

using PqcTls.Native;

namespace PqcCurl;

/// <summary>One curl invocation: the request, any redirects (-L), and the output.</summary>
internal sealed class Transfer(PqcTlsHttpClient client, Settings settings, Log log)
{
    private static readonly HashSet<string> TransportHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Host", "Connection", "Keep-Alive", "Proxy-Connection", "Transfer-Encoding", "Upgrade", "Content-Length",
    };

    private readonly Stopwatch clock = Stopwatch.StartNew();
    private Stream? stdout;
    private Stream? file;
    private long downloaded;
    private int redirects;
    private readonly TlsReport report = new(log, settings);

    public async Task<int> RunAsync(Uri url, CancellationToken token)
    {
        try
        {
            var method = InitialMethod();
            var body = settings.Get ? null : settings.Data;
            if (settings.Get && settings.Data is { } query)
            {
                url = AppendQuery(url, Encoding.UTF8.GetString(query));
            }
            var headers = BuildHeaders(body);

            while (true)
            {
                var (status, version, location, contentType) = await ExchangeAsync(method, url, headers, body, token);
                if (settings.Location && location is not null && status is 301 or 302 or 303 or 307 or 308)
                {
                    if (redirects >= settings.MaxRedirects)
                    {
                        throw new CurlException(47, $"Maximum ({settings.MaxRedirects}) redirects followed");
                    }
                    redirects++;
                    var next = new Uri(url, location);
                    if (next.Scheme != Uri.UriSchemeHttps)
                    {
                        throw new CurlException(1, $"Protocol \"{next.Scheme}\" not supported (redirect to {next})");
                    }
                    log.Info($"Issue another request to this URL: '{next}'");
                    // As curl: 301/302/303 turn a POST into a GET without a body (303: anything but HEAD); 307/308 resend it.
                    if (status == 303 && method != PqcHttpMethod.HEAD || status is 301 or 302 && method == PqcHttpMethod.POST)
                    {
                        method = PqcHttpMethod.GET;
                        body = null;
                        headers.Remove("Content-Type");
                    }
                    if (!string.Equals(next.IdnHost, url.IdnHost, StringComparison.OrdinalIgnoreCase) || next.Port != url.Port)
                    {
                        headers.Remove("Authorization");   // curl only sends credentials to the host they were given for
                    }
                    url = next;
                    continue;
                }
                WriteOut(status, version, url, contentType);
                return settings.Fail && status >= 400 ? 22 : 0;
            }
        }
        catch (HttpRequestException e)
        {
            throw Map(e);
        }
        catch (PqcTlsException e)
        {
            throw Map(new HttpRequestException(e.Message, e));
        }
        finally
        {
            if (file is not null)
            {
                await file.DisposeAsync();
            }
            if (stdout is not null)
            {
                await stdout.FlushAsync(CancellationToken.None);
            }
        }
    }

    private PqcHttpMethod InitialMethod()
    {
        if (settings.Method is { } name)
        {
            // curl sends -X verbatim; this client has a fixed set of methods.
            return Enum.TryParse<PqcHttpMethod>(name, ignoreCase: false, out var method) && !int.TryParse(name, out _)
                ? method
                : throw new CurlException(2, $"request method '{name}' is not supported (use one of {string.Join(", ", Enum.GetNames<PqcHttpMethod>())})");
        }
        return settings.Head ? PqcHttpMethod.HEAD : settings.Data is not null && !settings.Get ? PqcHttpMethod.POST : PqcHttpMethod.GET;
    }

    private static Uri AppendQuery(Uri url, string data)
    {
        var builder = new UriBuilder(url);
        builder.Query = builder.Query.Length > 1 ? builder.Query[1..] + "&" + data : data;
        return builder.Uri;
    }

    private Dictionary<string, string[]> BuildHeaders(byte[]? body)
    {
        var headers = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
        {
            ["User-Agent"] = [settings.UserAgent],
            ["Accept"] = ["*/*"],
        };
        if (settings.User is { } user)
        {
            if (!user.Contains(':'))
            {
                throw new CurlException(2, "--user needs \"user:password\" (there is no password prompt)");
            }
            headers["Authorization"] = ["Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(user))];
        }
        if (body is not null)
        {
            headers["Content-Type"] = ["application/x-www-form-urlencoded"];
        }
        var replaced = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in settings.Headers)
        {
            int colon = line.IndexOf(':');
            int semicolon = line.IndexOf(';');
            if (colon <= 0 && semicolon <= 0)
            {
                log.Warn($"header '{line}' has no colon: ignored");
                continue;
            }
            if (colon < 0 || (semicolon > 0 && semicolon < colon))
            {
                // "Name;" sends the header with an empty value.
                var emptyName = line[..semicolon].Trim();
                if (line[(semicolon + 1)..].Trim().Length == 0)
                {
                    headers[emptyName] = [""];
                    replaced.Add(emptyName);
                }
                continue;
            }
            var name = line[..colon].Trim();
            var value = line[(colon + 1)..].Trim();
            if (TransportHeaders.Contains(name))
            {
                log.Warn($"header '{name}' is set by the transport and cannot be replaced: ignored");
                continue;
            }
            if (value.Length == 0)
            {
                headers.Remove(name);   // "Name:" removes an internal header
                continue;
            }
            // The first -H for a name replaces a default; later ones add values.
            headers[name] = replaced.Add(name) || !headers.TryGetValue(name, out var existing) ? [value] : [.. existing, value];
        }
        return headers;
    }

    private async Task<(int Status, PqcHttpVersion Version, string? Location, string? ContentType)> ExchangeAsync(
        PqcHttpMethod method, Uri url, Dictionary<string, string[]> headers, byte[]? body, CancellationToken token)
    {
        var requestHeaders = new Dictionary<string, string[]>(headers, StringComparer.OrdinalIgnoreCase);
        if (body is not null)
        {
            requestHeaders["Content-Length"] = [body.Length.ToString(CultureInfo.InvariantCulture)];
        }
        var request = new PqcHttpRequest(method, url)
        {
            Headers = requestHeaders,
            Body = body is null ? null : new MemoryStream(body, writable: false),
            Version = settings.Version,
            VersionPolicy = settings.Policy,
        };

        await using var response = await client.SendAsync(request, token);

        // The connection's facts arrive with the response head, so the request is shown after them, in curl's order.
        var connection = response.Connection;
        if (log.Verbose)
        {
            if (connection is not null)
            {
                report.Connection(connection, url, response.Version);
            }
            log.Line('>', $"{method} {url.PathAndQuery} {Describe(response.Version)}");
            log.Line('>', $"Host: {url.Authority}");
            foreach (var (name, values) in requestHeaders)
            {
                foreach (var value in values)
                {
                    log.Line('>', $"{name}: {value}");
                }
            }
            log.Line('>', "");
        }
        if (body is not null)
        {
            log.Info($"upload completely sent off: {body.Length} bytes");
        }
        var statusLine = $"{Describe(response.Version)} {response.StatusCode}";
        log.Line('<', statusLine);
        foreach (var (name, values) in response.Headers)
        {
            foreach (var value in values)
            {
                log.Line('<', $"{name}: {value}");
            }
        }
        log.Line('<', "");

        var location = Header(response, "Location");
        var contentType = Header(response, "Content-Type");
        bool redirected = settings.Location && location is not null && response.StatusCode is 301 or 302 or 303 or 307 or 308;
        if (settings.Fail && response.StatusCode >= 400)
        {
            throw new CurlException(22, $"The requested URL returned error: {response.StatusCode}");
        }

        if (settings.Include)
        {
            var text = new StringBuilder().Append(statusLine).Append("\r\n");
            foreach (var (name, values) in response.Headers)
            {
                foreach (var value in values)
                {
                    text.Append(name).Append(": ").Append(value).Append("\r\n");
                }
            }
            text.Append("\r\n");
            await Sink().WriteAsync(Encoding.UTF8.GetBytes(text.ToString()), token);
        }

        // A redirect's body is skipped (as curl does with -L); HEAD has none.
        if (!redirected && method != PqcHttpMethod.HEAD)
        {
            var sink = Sink();
            var reader = response.Stream.Input;
            while (true)
            {
                var result = await reader.ReadAsync(token);
                foreach (var segment in result.Buffer)
                {
                    try
                    {
                        await sink.WriteAsync(segment, token);
                    }
                    catch (IOException e)
                    {
                        throw new CurlException(23, $"Failure writing output to destination: {e.Message}");
                    }
                    downloaded += segment.Length;
                }
                reader.AdvanceTo(result.Buffer.End);
                if (result.IsCompleted)
                {
                    break;
                }
            }
        }
        if (connection?.ConnectionId is { } id)
        {
            log.Info($"Connection #{id} to host {url.IdnHost} left intact");
        }
        return (response.StatusCode, response.Version, location, contentType);
    }

    private static string? Header(PqcHttpResponse response, string name) =>
        response.Headers.FirstOrDefault(h => string.Equals(h.Key, name, StringComparison.OrdinalIgnoreCase)).Value is [var first, ..] ? first : null;

    private static string Describe(PqcHttpVersion version) => TlsReport.Describe(version);

    /// <summary>Where the body (and -i headers) go: the -o file, or stdout.</summary>
    private Stream Sink()
    {
        if (settings.Output is { } path and not "-")
        {
            try
            {
                return file ??= new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                throw new CurlException(23, $"Failure writing output to destination: {e.Message}");
            }
        }
        return stdout ??= Console.OpenStandardOutput();
    }

    private void WriteOut(int status, PqcHttpVersion version, Uri url, string? contentType)
    {
        if (settings.WriteOut is not { } format)
        {
            return;
        }
        var text = new StringBuilder();
        for (int i = 0; i < format.Length; i++)
        {
            char c = format[i];
            if (c == '%' && i + 1 < format.Length && format[i + 1] == '{' && format.IndexOf('}', i) is var end and > 0)
            {
                var variable = format[(i + 2)..end];
                text.Append(variable switch
                {
                    "http_code" or "response_code" => status.ToString("000", CultureInfo.InvariantCulture),
                    "http_version" => version switch { PqcHttpVersion.Http3 => "3", PqcHttpVersion.Http2 => "2", _ => "1.1" },
                    "url_effective" => url.ToString(),
                    "size_download" => downloaded.ToString(CultureInfo.InvariantCulture),
                    "time_total" => clock.Elapsed.TotalSeconds.ToString("0.000000", CultureInfo.InvariantCulture),
                    "num_redirects" => redirects.ToString(CultureInfo.InvariantCulture),
                    "content_type" => contentType ?? "",
                    "scheme" => "https",
                    _ => "",
                });
                i = end;
            }
            else if (c == '%' && i + 1 < format.Length && format[i + 1] == '%')
            {
                text.Append('%');
                i++;
            }
            else if (c == '\\' && i + 1 < format.Length && format[i + 1] is 'n' or 'r' or 't' or '\\')
            {
                text.Append(format[++i] switch { 'n' => '\n', 'r' => '\r', 't' => '\t', _ => '\\' });
            }
            else
            {
                text.Append(c);
            }
        }
        var output = stdout ??= Console.OpenStandardOutput();
        output.Write(Encoding.UTF8.GetBytes(text.ToString()));
    }

    /// <summary>curl's exit codes for transport failures.</summary>
    private CurlException Map(HttpRequestException e)
    {
        var native = e.InnerException as PqcTlsException;
        var message = e.Message;
        return native?.Error switch
        {
            PqcTlsError.Timeout => new CurlException(28, $"Connection timed out: {message}"),
            PqcTlsError.Connect when message.Contains("resolve", StringComparison.OrdinalIgnoreCase) || message.Contains("lookup", StringComparison.OrdinalIgnoreCase)
                => new CurlException(6, $"Could not resolve host: {message}"),
            PqcTlsError.Connect => new CurlException(7, $"Failed to connect: {message}"),
            PqcTlsError.Tls when message.Contains("certificate", StringComparison.OrdinalIgnoreCase) || message.Contains("issuer", StringComparison.OrdinalIgnoreCase)
                => new CurlException(60, $"""
                    SSL certificate problem: {message}

                    pqsqi-curl failed to verify the legitimacy of the server and therefore could not establish a secure
                    connection to it. Give the server's SQIsign or QR-UOV root with --cacert (or PQSQI_CA_BUNDLE), or use
                    -k/--insecure to proceed without verification.
                    """),
            PqcTlsError.Tls => new CurlException(35, $"TLS connect error: {message}"),
            PqcTlsError.Protocol => new CurlException(settings.Version == PqcHttpVersion.Http3 ? 95 : 16, $"HTTP protocol error: {message}"),
            PqcTlsError.Closed or PqcTlsError.Reset => new CurlException(56, $"Failure when receiving data from the peer: {message}"),
            _ => e.HttpRequestError switch
            {
                HttpRequestError.ConnectionError => new CurlException(7, $"Failed to connect: {message}"),
                HttpRequestError.SecureConnectionError => new CurlException(35, $"TLS connect error: {message}"),
                _ => new CurlException(56, message),
            },
        };
    }
}
