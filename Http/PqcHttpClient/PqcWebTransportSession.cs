using System.Collections.Concurrent;
using System.IO.Pipelines;
using System.Runtime.CompilerServices;

using PqcTls.Native;

namespace PqcHttpClient;

/// <summary>
/// A WebTransport session over HTTP/3 (draft-02, as Kestrel implements it) with post-quantum TLS, on a QUIC connection
/// of its own. Streams are pipes: complete a stream's Output to finish it, read its Input to the end.
/// </summary>
public sealed class PqcWebTransportSession : IPqcWebTransportSession
{
    /// <summary>H3_REQUEST_CANCELLED, used when a stream is abandoned.</summary>
    private const long StreamCancelled = 0x10c;

    private readonly NativeWebTransportSession native;
    private readonly Func<Exception, Exception> mapError;
    private readonly ConcurrentDictionary<NativeStreamPipe, byte> streams = new();
    private int disposed;

    internal PqcWebTransportSession(NativeWebTransportSession native, Func<Exception, Exception> mapError)
    {
        this.native = native;
        this.mapError = mapError;
    }

    /// <summary>The session ID (the CONNECT request's stream ID).</summary>
    public long SessionId => native.SessionId;

    /// <summary>The headers of the server's CONNECT response.</summary>
    public IReadOnlyDictionary<string, string[]> ResponseHeaders => native.ResponseHeaders;

    /// <summary>The largest datagram payload the path currently allows; 0 when the server takes no datagrams.</summary>
    public int MaxDatagramSize => native.MaxDatagramSize;

    /// <summary>Completes when the session ends: null for a clean end (by either side), otherwise the failure.</summary>
    public Task<Exception?> Closed => native.Closed.ContinueWith<Exception?>(t => t.Result is { } e ? mapError(e) : null,
        CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

    public async ValueTask<IDuplexPipe> OpenBidirectionalStreamAsync(CancellationToken ct = default)
    {
        var stream = await Run(() => native.OpenStreamAsync(bidirectional: true, ct)).ConfigureAwait(false);
        return Track(new NativeStreamPipe(stream, abortCode: StreamCancelled, mapError: mapError));
    }

    public async ValueTask<PipeWriter> OpenUnidirectionalStreamAsync(CancellationToken ct = default)
    {
        var stream = await Run(() => native.OpenStreamAsync(bidirectional: false, ct)).ConfigureAwait(false);
        return Track(new NativeStreamPipe(stream, canRead: false, abortCode: StreamCancelled, mapError: mapError)).Output;
    }

    /// <summary>The bidirectional streams the server opens for this session, until the session ends.</summary>
    public async IAsyncEnumerable<IDuplexPipe> AcceptBidirectionalStreamsAsync([EnumeratorCancellation] CancellationToken ct = default)
    {
        while (await Run(() => native.AcceptStreamAsync(ct)).ConfigureAwait(false) is { } stream)
        {
            yield return Track(new NativeStreamPipe(stream, abortCode: StreamCancelled, mapError: mapError));
        }
    }

    public async ValueTask SendDatagramAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default) =>
        await Run(async () => { await native.SendDatagramAsync(data, ct).ConfigureAwait(false); return true; }).ConfigureAwait(false);

    /// <summary>The datagrams the server sends for this session, until the session ends.</summary>
    public async IAsyncEnumerable<ReadOnlyMemory<byte>> ReceiveDatagramsAsync([EnumeratorCancellation] CancellationToken ct = default)
    {
        while (await Run(() => native.ReceiveDatagramAsync(ct)).ConfigureAwait(false) is { } datagram)
        {
            yield return datagram;
        }
    }

    /// <summary>Ends the session (the server sees the CONNECT stream end) and closes its connection with <paramref name="code"/>.</summary>
    public Task CloseAsync(uint code = 0) => native.CloseAsync(code);

    private NativeStreamPipe Track(NativeStreamPipe pipe)
    {
        streams[pipe] = 0;
        pipe.Start();
        // Released once both directions are done; data already read stays in the pipe for the consumer.
        _ = Task.WhenAll(pipe.ReadCompleted, pipe.WriteCompleted).ContinueWith(async _ =>
        {
            if (streams.TryRemove(pipe, out var _))
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
            }
        }, TaskScheduler.Default);
        return pipe;
    }

    private async Task<T> Run<T>(Func<Task<T>> operation)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        try
        {
            return await operation().ConfigureAwait(false);
        }
        catch (PqcTlsException e)
        {
            throw mapError(e);
        }
    }

    /// <summary>Lets open streams finish sending (briefly), then ends the session and releases it.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
        {
            return;
        }
        foreach (var pipe in streams.Keys)
        {
            if (streams.TryRemove(pipe, out var _))
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
            }
        }
        await native.CloseAsync().ConfigureAwait(false);
        native.Dispose();
    }
}
