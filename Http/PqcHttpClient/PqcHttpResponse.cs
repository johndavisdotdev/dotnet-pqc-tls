using System.IO.Pipelines;

using PqcTls.Native;

namespace PqcHttpClient;

public sealed class PqcHttpResponse : IAsyncDisposable
{
    internal NativeStreamPipe? Pipe { get; init; }

    public required int StatusCode { get; init; }      // h2/h3 have no reason phrase
    public required PqcHttpVersion Version { get; init; }

    /// <summary>Input = response body; Output = more request body (<see cref="PqcHttpRequest.Duplex"/>).</summary>
    public required IDuplexPipe Stream { get; init; }

    /// <summary>
    /// The connection that carried the response: TLS version, ALPN, the server's certificate chain (end-entity first),
    /// addresses, and for TCP the cipher suite and key exchange group (QUIC does not report the suite).
    /// </summary>
    public TlsConnectionInfo? Connection { get; init; }

    /// <summary>Response headers (case-insensitive).</summary>
    public IReadOnlyDictionary<string, string[]> Headers { get; init; } = new Dictionary<string, string[]>();

    /// <summary>The response trailers, known once the body has been read to the end; null when there were none.</summary>
    public Task<IReadOnlyDictionary<string, string[]>?> Trailers { get; init; } = Task.FromResult<IReadOnlyDictionary<string, string[]>?>(null);

    /// <summary>Releases the exchange; a body not read to the end is abandoned (HTTP/3: H3_REQUEST_CANCELLED).</summary>
    public ValueTask DisposeAsync()
    {
        Trailers.ContinueWith(static t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
        return Pipe?.DisposeAsync() ?? default;
    }
}
