using System.IO.Pipelines;

using PqcTls.Native;

namespace PqcHttpClient;

/// <summary>
/// HTTP client over post-quantum TLS 1.3 (HQC-256 key exchange by default, AES-256-GCM, SQIsign or QR-UOV certificates):
/// HTTP/1.1 and HTTP/2 over TCP, HTTP/3 over QUIC. Connections are pooled per origin; share one instance.
/// </summary>
public sealed class PqcTlsHttpClient : IPqcHttpClient, IDisposable
{
    /// <summary>H3_REQUEST_CANCELLED, used when an exchange is abandoned.</summary>
    private const long RequestCancelled = 0x10c;

    private readonly NativeHttpClient native;
    private readonly PqcHttpClientOptions options;

    public PqcTlsHttpClient(PqcHttpClientOptions options)
    {
        if (options.TrustAnchors.Count == 0 && !options.DangerousAcceptAnyServerCertificate)
        {
            throw new ArgumentException("At least one trust anchor is required.", nameof(options));
        }
        this.options = options;
        var tls = new PqcTlsOptions
        {
            Timeout = options.ConnectTimeout,
            AcceptAnyServerCertificate = options.DangerousAcceptAnyServerCertificate,
            KeyExchange = options.KeyExchange,
        };
        tls.TrustAnchors.AddRange(options.TrustAnchors.Select(c => c.RawData));
        if (options.ClientCertificate is { } certificate)
        {
            var key = certificate.PrivateKey ?? throw new ArgumentException("The client certificate has no private key.", nameof(options));
            tls.CertificateChain.Add(certificate.RawData);
            tls.CertificateChain.AddRange(options.ClientCertificateChain.Select(c => c.RawData));
            tls.PrivateKey = key.ExportPkcs8PrivateKey();
        }
        try
        {
            native = new NativeHttpClient(tls);
        }
        finally
        {
            if (tls.PrivateKey is not null)
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(tls.PrivateKey);
            }
        }
    }

    public async Task<PqcHttpResponse> SendAsync(PqcHttpRequest request, CancellationToken token = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!request.Endpoint.IsAbsoluteUri || request.Endpoint.Scheme != Uri.UriSchemeHttps)
        {
            throw new ArgumentException("The endpoint must be an absolute https URI.", nameof(request));
        }
        var version = request.Version ?? options.DefaultVersion;
        var policy = request.VersionPolicy ?? options.DefaultVersionPolicy;
        bool hasBody = request.Body is not null || request.Duplex;

        NativeHttpExchange exchange;
        try
        {
            exchange = native.Send(request.Method.ToString(), request.Endpoint, request.Headers, (int)version, (int)policy, hasBody);
        }
        catch (ArgumentException e)
        {
            throw new HttpRequestException(e.Message, e);
        }
        var pipe = new NativeStreamPipe(exchange.Stream, abortCode: RequestCancelled, mapError: MapError)
        {
            TrailersProvider = () => request.Trailers,
            DisposeGracePeriod = TimeSpan.Zero,
        };
        pipe.Start();

        if (request.Body is { } body)
        {
            _ = CopyBodyAsync(body, pipe.Output, complete: !request.Duplex, token);
        }
        else if (!request.Duplex)
        {
            await pipe.Output.CompleteAsync().ConfigureAwait(false);
        }

        NativeHttpResponseHead head;
        try
        {
            head = await exchange.Response.WaitAsync(token).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            pipe.Abort(RequestCancelled);
            await pipe.DisposeAsync().ConfigureAwait(false);
            if (e is OperationCanceledException)
            {
                throw;
            }
            throw MapError(e);
        }

        return new PqcHttpResponse
        {
            Pipe = pipe,
            StatusCode = head.StatusCode,
            Version = head.Version switch { 30 => PqcHttpVersion.Http3, 20 => PqcHttpVersion.Http2, _ => PqcHttpVersion.Http11 },
            Stream = pipe,
            Headers = head.Headers,
            Connection = head.Connection,
            Trailers = ReadTrailersAsync(exchange.Stream),
        };
    }

    /// <summary>
    /// Opens a WebTransport session (HTTP/3 extended CONNECT, draft-02) on a QUIC connection of its own. A refusal
    /// throws <see cref="HttpRequestException"/> with the response's status as <see cref="HttpRequestException.StatusCode"/>.
    /// </summary>
    public async Task<PqcWebTransportSession> ConnectWebTransportAsync(Uri endpoint, IReadOnlyDictionary<string, string[]>? headers = null,
        CancellationToken token = default)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (!endpoint.IsAbsoluteUri || endpoint.Scheme != Uri.UriSchemeHttps)
        {
            throw new ArgumentException("The endpoint must be an absolute https URI.", nameof(endpoint));
        }
        try
        {
            var session = await native.ConnectWebTransportAsync(endpoint, headers, token).ConfigureAwait(false);
            return new PqcWebTransportSession(session, MapError);
        }
        catch (PqcTlsException e) when (e.Error == PqcTlsError.Protocol && e.ApplicationErrorCode is >= 100 and < 600)
        {
            throw new HttpRequestException(HttpRequestError.HttpProtocolError, e.Message, e, (System.Net.HttpStatusCode)e.ApplicationErrorCode);
        }
        catch (PqcTlsException e)
        {
            throw MapError(e);
        }
    }

    private static async Task<IReadOnlyDictionary<string, string[]>?> ReadTrailersAsync(NativeStream stream) =>
        await stream.ReadTrailersAsync().ConfigureAwait(false);

    private static async Task CopyBodyAsync(Stream body, PipeWriter output, bool complete, CancellationToken token)
    {
        try
        {
            await body.CopyToAsync(output, token).ConfigureAwait(false);
            if (complete)
            {
                await output.CompleteAsync().ConfigureAwait(false);
            }
            else
            {
                await output.FlushAsync(token).ConfigureAwait(false);
            }
        }
        catch (Exception e)
        {
            // Aborts the request body.
            await output.CompleteAsync(e).ConfigureAwait(false);
        }
    }

    private static Exception MapError(Exception e) => e switch
    {
        PqcTlsException { Error: PqcTlsError.Connect or PqcTlsError.Timeout } p => new HttpRequestException(HttpRequestError.ConnectionError, p.Message, p),
        PqcTlsException { Error: PqcTlsError.Tls } p => new HttpRequestException(HttpRequestError.SecureConnectionError, p.Message, p),
        PqcTlsException { Error: PqcTlsError.Protocol } p => new HttpRequestException(HttpRequestError.HttpProtocolError, p.Message, p),
        PqcTlsException p => new HttpRequestException(HttpRequestError.Unknown, p.Message, p),
        _ => e,
    };

    public void Dispose() => native.Dispose();
}
