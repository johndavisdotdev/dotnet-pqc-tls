using System.Runtime.InteropServices;

namespace PqcTls.Native;

/// <summary>The libpqctls C ABI (tls_shim/include/pqctls.h).</summary>
internal static unsafe partial class Interop
{
    private const string Library = "pqctls";

    [StructLayout(LayoutKind.Sequential)]
    internal struct TlsOptions
    {
        public byte* TrustAnchors;
        public nuint TrustAnchorsLength;
        public byte* CertificateChain;
        public nuint CertificateChainLength;
        public byte* PrivateKey;
        public nuint PrivateKeyLength;
        public byte* Alpn;
        public nuint AlpnLength;
        public uint ClientAuth;
        public uint TimeoutMs;
        public uint Insecure;
        public uint KeyExchange;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Request
    {
        public byte* Method;
        public nuint MethodLength;
        public byte* Uri;
        public nuint UriLength;
        public byte* Headers;
        public nuint HeadersLength;
        public uint Version;
        public uint VersionPolicy;
        public uint HasBody;
    }

    [LibraryImport(Library, EntryPoint = "pqc_init")]
    internal static partial int Init(byte* directory, nuint length);

    [LibraryImport(Library, EntryPoint = "pqc_last_error")]
    internal static partial nuint LastError(byte* buffer, nuint length);

    // Streams
    [LibraryImport(Library, EntryPoint = "pqc_stream_read")]
    internal static partial void StreamRead(SafeStreamHandle stream, byte* buffer, nuint length, delegate* unmanaged<nint, long, ulong, nint, byte*, nuint, void> callback, nint context);

    [LibraryImport(Library, EntryPoint = "pqc_stream_write")]
    internal static partial void StreamWrite(SafeStreamHandle stream, byte* buffer, nuint length, delegate* unmanaged<nint, long, ulong, nint, byte*, nuint, void> callback, nint context);

    [LibraryImport(Library, EntryPoint = "pqc_stream_finish")]
    internal static partial void StreamFinish(SafeStreamHandle stream, byte* trailers, nuint length, delegate* unmanaged<nint, long, ulong, nint, byte*, nuint, void> callback, nint context);

    [LibraryImport(Library, EntryPoint = "pqc_stream_trailers")]
    internal static partial void StreamTrailers(SafeStreamHandle stream, delegate* unmanaged<nint, long, ulong, nint, byte*, nuint, void> callback, nint context);

    [LibraryImport(Library, EntryPoint = "pqc_stream_abort_read")]
    internal static partial void StreamAbortRead(SafeStreamHandle stream, ulong code);

    [LibraryImport(Library, EntryPoint = "pqc_stream_abort_write")]
    internal static partial void StreamAbortWrite(SafeStreamHandle stream, ulong code);

    [LibraryImport(Library, EntryPoint = "pqc_stream_id")]
    internal static partial ulong StreamId(SafeStreamHandle stream);

    [LibraryImport(Library, EntryPoint = "pqc_stream_free")]
    internal static partial void StreamFree(nint stream);

    // Client
    [LibraryImport(Library, EntryPoint = "pqc_client_new")]
    internal static partial int ClientNew(TlsOptions* options, out nint client);

    [LibraryImport(Library, EntryPoint = "pqc_client_send")]
    internal static partial nint ClientSend(SafeClientHandle client, Request* request, delegate* unmanaged<nint, long, ulong, nint, byte*, nuint, void> callback, nint context);

    [LibraryImport(Library, EntryPoint = "pqc_client_free")]
    internal static partial void ClientFree(nint client);

    // TLS over TCP server
    [LibraryImport(Library, EntryPoint = "pqc_tcp_listen")]
    internal static partial int TcpListen(TlsOptions* options, byte* address, nuint length, out nint listener);

    [LibraryImport(Library, EntryPoint = "pqc_tcp_accept")]
    internal static partial void TcpAccept(SafeTcpListenerHandle listener, delegate* unmanaged<nint, long, ulong, nint, byte*, nuint, void> callback, nint context);

    [LibraryImport(Library, EntryPoint = "pqc_tcp_listener_address")]
    internal static partial nuint TcpListenerAddress(SafeTcpListenerHandle listener, byte* buffer, nuint length);

    [LibraryImport(Library, EntryPoint = "pqc_tcp_listener_close")]
    internal static partial void TcpListenerClose(SafeTcpListenerHandle listener);

    [LibraryImport(Library, EntryPoint = "pqc_tcp_listener_free")]
    internal static partial void TcpListenerFree(nint listener);

    // QUIC server
    [LibraryImport(Library, EntryPoint = "pqc_quic_listen")]
    internal static partial int QuicListen(TlsOptions* options, byte* address, nuint length, out nint listener);

    [LibraryImport(Library, EntryPoint = "pqc_quic_accept")]
    internal static partial void QuicAccept(SafeQuicListenerHandle listener, delegate* unmanaged<nint, long, ulong, nint, byte*, nuint, void> callback, nint context);

    [LibraryImport(Library, EntryPoint = "pqc_quic_listener_address")]
    internal static partial nuint QuicListenerAddress(SafeQuicListenerHandle listener, byte* buffer, nuint length);

    [LibraryImport(Library, EntryPoint = "pqc_quic_listener_close")]
    internal static partial void QuicListenerClose(SafeQuicListenerHandle listener);

    [LibraryImport(Library, EntryPoint = "pqc_quic_listener_free")]
    internal static partial void QuicListenerFree(nint listener);

    [LibraryImport(Library, EntryPoint = "pqc_quic_connection_accept_stream")]
    internal static partial void QuicConnectionAcceptStream(SafeQuicConnectionHandle connection, delegate* unmanaged<nint, long, ulong, nint, byte*, nuint, void> callback, nint context);

    [LibraryImport(Library, EntryPoint = "pqc_quic_connection_open_stream")]
    internal static partial void QuicConnectionOpenStream(SafeQuicConnectionHandle connection, uint bidirectional, delegate* unmanaged<nint, long, ulong, nint, byte*, nuint, void> callback, nint context);

    [LibraryImport(Library, EntryPoint = "pqc_webtransport_connect")]
    internal static partial void WebTransportConnect(SafeClientHandle client, byte* uri, nuint uriLength, byte* headers, nuint headersLength, delegate* unmanaged<nint, long, ulong, nint, byte*, nuint, void> callback, nint context);

    [LibraryImport(Library, EntryPoint = "pqc_webtransport_open_stream")]
    internal static partial void WebTransportOpenStream(SafeWebTransportSessionHandle session, int bidirectional, delegate* unmanaged<nint, long, ulong, nint, byte*, nuint, void> callback, nint context);

    [LibraryImport(Library, EntryPoint = "pqc_webtransport_accept_stream")]
    internal static partial void WebTransportAcceptStream(SafeWebTransportSessionHandle session, delegate* unmanaged<nint, long, ulong, nint, byte*, nuint, void> callback, nint context);

    [LibraryImport(Library, EntryPoint = "pqc_webtransport_send_datagram")]
    internal static partial void WebTransportSendDatagram(SafeWebTransportSessionHandle session, byte* data, nuint length, delegate* unmanaged<nint, long, ulong, nint, byte*, nuint, void> callback, nint context);

    [LibraryImport(Library, EntryPoint = "pqc_webtransport_receive_datagram")]
    internal static partial void WebTransportReceiveDatagram(SafeWebTransportSessionHandle session, delegate* unmanaged<nint, long, ulong, nint, byte*, nuint, void> callback, nint context);

    [LibraryImport(Library, EntryPoint = "pqc_webtransport_max_datagram_size")]
    internal static partial nuint WebTransportMaxDatagramSize(SafeWebTransportSessionHandle session);

    [LibraryImport(Library, EntryPoint = "pqc_webtransport_closed")]
    internal static partial void WebTransportClosed(SafeWebTransportSessionHandle session, delegate* unmanaged<nint, long, ulong, nint, byte*, nuint, void> callback, nint context);

    [LibraryImport(Library, EntryPoint = "pqc_webtransport_close")]
    internal static partial void WebTransportClose(SafeWebTransportSessionHandle session, uint code, delegate* unmanaged<nint, long, ulong, nint, byte*, nuint, void> callback, nint context);

    [LibraryImport(Library, EntryPoint = "pqc_webtransport_free")]
    internal static partial void WebTransportFree(nint session);

    [LibraryImport(Library, EntryPoint = "pqc_quic_connection_close")]
    internal static partial void QuicConnectionClose(SafeQuicConnectionHandle connection, ulong code);

    [LibraryImport(Library, EntryPoint = "pqc_quic_connection_closed")]
    internal static partial void QuicConnectionClosed(SafeQuicConnectionHandle connection, delegate* unmanaged<nint, long, ulong, nint, byte*, nuint, void> callback, nint context);

    [LibraryImport(Library, EntryPoint = "pqc_quic_connection_free")]
    internal static partial void QuicConnectionFree(nint connection);
}

internal abstract class PqcSafeHandle : SafeHandle
{
    protected PqcSafeHandle() : base(0, ownsHandle: true) { }

    internal PqcSafeHandle(nint handle) : this() => SetHandle(handle);

    public override bool IsInvalid => handle == 0;
}

internal sealed class SafeStreamHandle : PqcSafeHandle
{
    public SafeStreamHandle() { }
    internal SafeStreamHandle(nint handle) : base(handle) { }

    protected override bool ReleaseHandle()
    {
        Interop.StreamFree(handle);
        return true;
    }
}

internal sealed class SafeClientHandle : PqcSafeHandle
{
    public SafeClientHandle() { }
    internal SafeClientHandle(nint handle) : base(handle) { }

    protected override bool ReleaseHandle()
    {
        Interop.ClientFree(handle);
        return true;
    }
}

internal sealed class SafeTcpListenerHandle : PqcSafeHandle
{
    public SafeTcpListenerHandle() { }
    internal SafeTcpListenerHandle(nint handle) : base(handle) { }

    protected override bool ReleaseHandle()
    {
        Interop.TcpListenerFree(handle);
        return true;
    }
}

internal sealed class SafeQuicListenerHandle : PqcSafeHandle
{
    public SafeQuicListenerHandle() { }
    internal SafeQuicListenerHandle(nint handle) : base(handle) { }

    protected override bool ReleaseHandle()
    {
        Interop.QuicListenerFree(handle);
        return true;
    }
}

internal sealed class SafeQuicConnectionHandle : PqcSafeHandle
{
    public SafeQuicConnectionHandle() { }
    internal SafeQuicConnectionHandle(nint handle) : base(handle) { }

    protected override bool ReleaseHandle()
    {
        Interop.QuicConnectionFree(handle);
        return true;
    }
}

/// <summary>Asynchronous entry points with the shared completion callback, callable from safe code.</summary>
internal sealed class SafeWebTransportSessionHandle : PqcSafeHandle
{
    public SafeWebTransportSessionHandle() { }
    internal SafeWebTransportSessionHandle(nint handle) : base(handle) { }

    protected override bool ReleaseHandle()
    {
        Interop.WebTransportFree(handle);
        return true;
    }
}

internal static unsafe class AsyncCalls
{
    public static void WebTransportOpenStream(SafeWebTransportSessionHandle s, bool bidirectional, nint ctx) =>
        Interop.WebTransportOpenStream(s, bidirectional ? 1 : 0, NativeOperation.Callback, ctx);
    public static void WebTransportAcceptStream(SafeWebTransportSessionHandle s, nint ctx) => Interop.WebTransportAcceptStream(s, NativeOperation.Callback, ctx);
    public static void WebTransportReceiveDatagram(SafeWebTransportSessionHandle s, nint ctx) => Interop.WebTransportReceiveDatagram(s, NativeOperation.Callback, ctx);
    public static void WebTransportClosed(SafeWebTransportSessionHandle s, nint ctx) => Interop.WebTransportClosed(s, NativeOperation.Callback, ctx);
    public static void WebTransportClose(SafeWebTransportSessionHandle s, uint code, nint ctx) => Interop.WebTransportClose(s, code, NativeOperation.Callback, ctx);

    public static void WebTransportSendDatagram(SafeWebTransportSessionHandle s, ReadOnlySpan<byte> data, nint ctx)
    {
        // The native side copies the payload before returning.
        fixed (byte* p = data)
        {
            Interop.WebTransportSendDatagram(s, p, (nuint)data.Length, NativeOperation.Callback, ctx);
        }
    }

    public static void WebTransportConnect(SafeClientHandle client, byte[] uri, byte[] headers, nint ctx)
    {
        fixed (byte* u = uri)
        fixed (byte* h = headers)
        {
            Interop.WebTransportConnect(client, u, (nuint)uri.Length, h, (nuint)headers.Length, NativeOperation.Callback, ctx);
        }
    }

    public static void TcpAccept(SafeTcpListenerHandle l, nint ctx) => Interop.TcpAccept(l, NativeOperation.Callback, ctx);
    public static void QuicAccept(SafeQuicListenerHandle l, nint ctx) => Interop.QuicAccept(l, NativeOperation.Callback, ctx);
    public static void QuicAcceptStream(SafeQuicConnectionHandle c, nint ctx) => Interop.QuicConnectionAcceptStream(c, NativeOperation.Callback, ctx);
    public static void QuicOpenStream(SafeQuicConnectionHandle c, bool bidirectional, nint ctx) =>
        Interop.QuicConnectionOpenStream(c, bidirectional ? 1u : 0u, NativeOperation.Callback, ctx);
    public static void QuicClosed(SafeQuicConnectionHandle c, nint ctx) => Interop.QuicConnectionClosed(c, NativeOperation.Callback, ctx);
}
