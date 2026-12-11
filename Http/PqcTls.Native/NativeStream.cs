namespace PqcTls.Native;

/// <summary>
/// A duplex byte stream owned by libpqctls: an HTTP exchange (write = request body, read = response body), a
/// TLS-over-TCP server connection, or a QUIC stream (possibly one-way). One read and one write may be outstanding at a
/// time.
/// </summary>
public sealed class NativeStream : IDisposable
{
    private readonly SafeStreamHandle handle;

    internal NativeStream(SafeStreamHandle handle)
    {
        this.handle = handle;
        StreamId = (long)Interop.StreamId(handle);
    }

    internal static NativeStream FromHandle(nint handle) => new(new SafeStreamHandle(handle));

    internal static void Release(nint handle) => Interop.StreamFree(handle);

    /// <summary>The QUIC stream ID; 0 for other streams.</summary>
    public long StreamId { get; }

    /// <summary>Reads into <paramref name="buffer"/>; 0 at the end of the stream. Cancelling aborts the read side.</summary>
    public async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        using var pin = buffer.Pin();
        using var abort = cancellationToken.UnsafeRegister(static s => ((NativeStream)s!).AbortRead(0), this);
        var length = (nuint)buffer.Length;
        nint pointer;
        unsafe { pointer = (nint)pin.Pointer; }
        var result = await NativeOperation.Start(ctx => StartRead(pointer, length, ctx))
            .ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        return (int)result.ThrowIfFailed().Status;
    }

    /// <summary>Writes all of <paramref name="buffer"/>. Cancelling aborts the write side.</summary>
    public async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty)
        {
            return;
        }
        using var pin = buffer.Pin();
        using var abort = cancellationToken.UnsafeRegister(static s => ((NativeStream)s!).AbortWrite(0), this);
        var length = (nuint)buffer.Length;
        nint pointer;
        unsafe { pointer = (nint)pin.Pointer; }
        var result = await NativeOperation.Start(ctx => StartWrite(pointer, length, ctx))
            .ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        result.ThrowIfFailed();
    }

    /// <summary>
    /// Ends the write side gracefully (FIN, TLS close_notify, or the end of an HTTP request body). Trailers apply to
    /// HTTP request bodies only.
    /// </summary>
    public async ValueTask FinishAsync(IEnumerable<KeyValuePair<string, string[]>>? trailers = null)
    {
        var blob = Blob.EncodeHeaders(trailers);
        var pinned = System.Runtime.InteropServices.GCHandle.Alloc(blob, System.Runtime.InteropServices.GCHandleType.Pinned);
        try
        {
            var pointer = pinned.AddrOfPinnedObject();
            var length = (nuint)blob.Length;
            await NativeOperation.Start(ctx => StartFinish(pointer, length, ctx)).Checked()
                .ConfigureAwait(false);
        }
        finally
        {
            pinned.Free();
        }
    }

    /// <summary>The trailers of an HTTP response body, once it has ended; null when there were none.</summary>
    public async Task<Dictionary<string, string[]>?> ReadTrailersAsync()
    {
        var result = await NativeOperation.Start(StartTrailers).Checked()
            .ConfigureAwait(false);
        return result.Status == 1 ? Blob.DecodeHeaders(result.Data) : null;
    }

    private unsafe void StartRead(nint buffer, nuint length, nint ctx) =>
        Interop.StreamRead(handle, (byte*)buffer, length, NativeOperation.Callback, ctx);

    private unsafe void StartWrite(nint buffer, nuint length, nint ctx) =>
        Interop.StreamWrite(handle, (byte*)buffer, length, NativeOperation.Callback, ctx);

    private unsafe void StartFinish(nint buffer, nuint length, nint ctx) =>
        Interop.StreamFinish(handle, (byte*)buffer, length, NativeOperation.Callback, ctx);

    private unsafe void StartTrailers(nint ctx) => Interop.StreamTrailers(handle, NativeOperation.Callback, ctx);

    /// <summary>Abandons the read side (QUIC: STOP_SENDING with <paramref name="code"/>).</summary>
    public void AbortRead(long code)
    {
        if (!handle.IsClosed)
        {
            try { Interop.StreamAbortRead(handle, unchecked((ulong)code)); } catch (ObjectDisposedException) { }
        }
    }

    /// <summary>Abandons the write side (QUIC: RESET_STREAM with <paramref name="code"/>).</summary>
    public void AbortWrite(long code)
    {
        if (!handle.IsClosed)
        {
            try { Interop.StreamAbortWrite(handle, unchecked((ulong)code)); } catch (ObjectDisposedException) { }
        }
    }

    /// <summary>Releases the handle. Pending operations keep the native stream alive until they complete.</summary>
    public void Dispose() => handle.Dispose();
}
