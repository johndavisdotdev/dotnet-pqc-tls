using System.Text;

namespace PqcTls.Native;

/// <summary>A response's status line and headers, and the facts of the connection that carried it.</summary>
public sealed record NativeHttpResponseHead(int StatusCode, int Version, Dictionary<string, string[]> Headers,
    TlsConnectionInfo? Connection = null);

/// <summary>One HTTP exchange: write the request body to <see cref="Stream"/>, then read the response body from it.</summary>
public sealed class NativeHttpExchange(NativeStream stream, Task<NativeHttpResponseHead> response)
{
    public NativeStream Stream { get; } = stream;

    /// <summary>Completes when the response headers arrive.</summary>
    public Task<NativeHttpResponseHead> Response { get; } = response;
}

/// <summary>
/// The libpqctls HTTP client: HTTP/1.1 and HTTP/2 over TLS/TCP, HTTP/3 over QUIC, with pooled connections.
/// Versions are 11, 20 and 30; policies 0 (exact), 1 (or lower) and 2 (or higher).
/// </summary>
public sealed class NativeHttpClient : IDisposable
{
    private readonly SafeClientHandle handle;

    public NativeHttpClient(PqcTlsOptions options)
    {
        PqcNative.EnsureInitialized();
        handle = options.Use(Create);
    }

    private static unsafe SafeClientHandle Create(nint options)
    {
        PqcNative.Check(Interop.ClientNew((Interop.TlsOptions*)options, out var client));
        return new SafeClientHandle(client);
    }

    /// <summary>
    /// Starts a request. With <paramref name="hasBody"/>, write the body to the exchange's stream and finish it;
    /// without, the request has no body.
    /// </summary>
    public NativeHttpExchange Send(string method, Uri uri, IEnumerable<KeyValuePair<string, string[]>>? headers,
        int version, int versionPolicy, bool hasBody)
    {
        var methodBytes = Encoding.ASCII.GetBytes(method);
        var uriBytes = Encoding.UTF8.GetBytes(uri.AbsoluteUri);
        var headerBytes = Blob.EncodeHeaders(headers);
        nint streamHandle = 0;
        var task = NativeOperation.Start(ctx => StartSend(methodBytes, uriBytes, headerBytes, version, versionPolicy, hasBody, ctx, out streamHandle));
        if (streamHandle == 0)
        {
            // Invalid request: the completion carries the error.
            var error = task.IsCompleted ? task.Result.ToException() : new PqcTlsException(PqcTlsError.InvalidArgument, 0, "invalid request");
            throw new ArgumentException(error.Message, error);
        }
        var stream = NativeStream.FromHandle(streamHandle);
        return new NativeHttpExchange(stream, ReadHeadAsync(task));
    }

    private unsafe void StartSend(byte[] methodBytes, byte[] uriBytes, byte[] headerBytes, int version, int versionPolicy,
        bool hasBody, nint ctx, out nint streamHandle)
    {
        fixed (byte* m = methodBytes, u = uriBytes, h = headerBytes)
        {
            var request = new Interop.Request
            {
                Method = m,
                MethodLength = (nuint)methodBytes.Length,
                Uri = u,
                UriLength = (nuint)uriBytes.Length,
                Headers = h,
                HeadersLength = (nuint)headerBytes.Length,
                Version = (uint)version,
                VersionPolicy = (uint)versionPolicy,
                HasBody = hasBody ? 1u : 0u,
            };
            streamHandle = Interop.ClientSend(handle, &request, NativeOperation.Callback, ctx);
        }
    }

    private static async Task<NativeHttpResponseHead> ReadHeadAsync(Task<NativeResult> task)
    {
        var result = (await task.ConfigureAwait(false)).ThrowIfFailed();
        // The header pairs are followed by the connection's facts as ":tls.*" pairs (never valid header names).
        const string Prefix = ":tls.";
        var headers = new List<(string, byte[])>();
        var facts = new List<(string, byte[])>();
        foreach (var (name, value) in result.Data is null ? [] : Blob.DecodePairs(result.Data))
        {
            if (name.StartsWith(Prefix, StringComparison.Ordinal))
            {
                facts.Add((name[Prefix.Length..], value));
            }
            else
            {
                headers.Add((name, value));
            }
        }
        return new NativeHttpResponseHead((int)result.Status, (int)result.Aux, Blob.GroupHeaders(headers),
            facts.Count == 0 ? null : TlsConnectionInfo.FromPairs(facts));
    }

    /// <summary>
    /// Opens a WebTransport session (draft-02 over HTTP/3, on a connection of its own). A refusal throws
    /// <see cref="PqcTlsException"/> with <see cref="PqcTlsError.Protocol"/> and the HTTP status as
    /// <see cref="PqcTlsException.ApplicationErrorCode"/>.
    /// </summary>
    public async Task<NativeWebTransportSession> ConnectWebTransportAsync(Uri uri, IEnumerable<KeyValuePair<string, string[]>>? headers = null,
        CancellationToken cancellationToken = default)
    {
        var uriBytes = System.Text.Encoding.UTF8.GetBytes(uri.AbsoluteUri);
        var headerBytes = Blob.EncodeHeaders(headers);
        var result = await NativeOperation.Start(ctx => AsyncCalls.WebTransportConnect(handle, uriBytes, headerBytes, ctx), cancellationToken,
            static h => Interop.WebTransportFree(h)).ConfigureAwait(false);
        result.ThrowIfFailed();
        return new NativeWebTransportSession(new SafeWebTransportSessionHandle(result.Handle), (int)result.Status, unchecked((long)result.Aux),
            Blob.DecodeHeaders(result.Data ?? []));
    }

    public void Dispose() => handle.Dispose();
}
