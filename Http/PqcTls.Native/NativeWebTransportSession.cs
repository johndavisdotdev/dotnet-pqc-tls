namespace PqcTls.Native;

/// <summary>A WebTransport session (draft-02 over HTTP/3) opened by <see cref="NativeHttpClient.ConnectWebTransportAsync"/>.</summary>
public sealed class NativeWebTransportSession : IDisposable
{
    private readonly SafeWebTransportSessionHandle handle;

    internal NativeWebTransportSession(SafeWebTransportSessionHandle handle, int statusCode, long sessionId,
        IReadOnlyDictionary<string, string[]> responseHeaders)
    {
        this.handle = handle;
        StatusCode = statusCode;
        SessionId = sessionId;
        ResponseHeaders = responseHeaders;
        Closed = WaitClosedAsync();
    }

    /// <summary>The status of the CONNECT response (2xx).</summary>
    public int StatusCode { get; }

    /// <summary>The session ID: the QUIC stream ID of the CONNECT request.</summary>
    public long SessionId { get; }

    public IReadOnlyDictionary<string, string[]> ResponseHeaders { get; }

    /// <summary>Completes when the session ends: null for a clean end (by either side), otherwise the failure.</summary>
    public Task<PqcTlsException?> Closed { get; }

    /// <summary>The largest datagram payload the path currently allows; 0 when the server takes no datagrams.</summary>
    public int MaxDatagramSize => handle.IsClosed ? 0 : (int)Interop.WebTransportMaxDatagramSize(handle);

    private async Task<PqcTlsException?> WaitClosedAsync()
    {
        var result = await NativeOperation.Start(ctx => AsyncCalls.WebTransportClosed(handle, ctx)).ConfigureAwait(false);
        return result.Status < 0 ? result.ToException() : null;
    }

    /// <summary>Opens a stream; the stream header naming the session is sent first.</summary>
    public async Task<NativeStream> OpenStreamAsync(bool bidirectional, CancellationToken cancellationToken = default)
    {
        var result = await NativeOperation.Start(ctx => AsyncCalls.WebTransportOpenStream(handle, bidirectional, ctx), cancellationToken,
            NativeStream.Release).ConfigureAwait(false);
        result.ThrowIfFailed();
        return NativeStream.FromHandle(result.Handle);
    }

    /// <summary>The next bidirectional stream the server opened for this session, or null once the session has ended.</summary>
    public async Task<NativeStream?> AcceptStreamAsync(CancellationToken cancellationToken = default)
    {
        var result = await NativeOperation.Start(ctx => AsyncCalls.WebTransportAcceptStream(handle, ctx), cancellationToken,
            NativeStream.Release).ConfigureAwait(false);
        if (result.Status == (long)PqcTlsError.Closed)
        {
            return null;
        }
        result.ThrowIfFailed();
        return NativeStream.FromHandle(result.Handle);
    }

    /// <summary>Sends a datagram (unreliable, unordered), waiting for congestion-control room.</summary>
    public async Task SendDatagramAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        var result = await StartSend(data, cancellationToken).ConfigureAwait(false);
        result.ThrowIfFailed();
    }

    private Task<NativeResult> StartSend(ReadOnlyMemory<byte> data, CancellationToken cancellationToken) =>
        NativeOperation.Start(ctx => AsyncCalls.WebTransportSendDatagram(handle, data.Span, ctx), cancellationToken);

    /// <summary>The next datagram of the session, or null once the session has ended.</summary>
    public async Task<byte[]?> ReceiveDatagramAsync(CancellationToken cancellationToken = default)
    {
        var result = await NativeOperation.Start(ctx => AsyncCalls.WebTransportReceiveDatagram(handle, ctx), cancellationToken)
            .ConfigureAwait(false);
        if (result.Status == (long)PqcTlsError.Closed)
        {
            return null;
        }
        result.ThrowIfFailed();
        return result.Data ?? [];
    }

    /// <summary>Ends the session: finishes the CONNECT stream and closes the connection with <paramref name="code"/> (0 = H3_NO_ERROR).</summary>
    public async Task CloseAsync(uint code = 0)
    {
        if (handle.IsClosed)
        {
            return;
        }
        await NativeOperation.Start(ctx => AsyncCalls.WebTransportClose(handle, code, ctx)).ConfigureAwait(false);
    }

    /// <summary>Releases the session; the connection closes once its streams are released too.</summary>
    public void Dispose() => handle.Dispose();
}
