using System.Net;
using System.Text;

namespace PqcTls.Native;

/// <summary>Facts about an established TLS session.</summary>
public sealed class TlsConnectionInfo
{
    /// <summary>Client connections: numbers the client's connections from 0, in the order they were made.</summary>
    public long? ConnectionId { get; private init; }

    public IPEndPoint? LocalEndPoint { get; private init; }
    public IPEndPoint? RemoteEndPoint { get; private init; }
    public string Protocol { get; private init; } = "TLSv1.3";
    public string? ApplicationProtocol { get; private init; }
    public string? ServerName { get; private init; }
    public string? CipherSuite { get; private init; }
    public string? KeyExchangeGroup { get; private init; }

    /// <summary>The peer's DER certificate chain, end-entity first (empty if it sent none).</summary>
    public IReadOnlyList<byte[]> PeerCertificates { get; private init; } = [];

    internal static TlsConnectionInfo Parse(byte[]? data) => data is null ? new TlsConnectionInfo() : FromPairs(Blob.DecodePairs(data));

    internal static TlsConnectionInfo FromPairs(IEnumerable<(string Name, byte[] Value)> pairs)
    {
        long? id = null;
        IPEndPoint? local = null, remote = null;
        string? protocol = null, alpn = null, sni = null, suite = null, group = null;
        var certificates = new List<byte[]>();
        foreach (var (name, value) in pairs)
        {
            string text = Encoding.UTF8.GetString(value);
            switch (name)
            {
                case "id": id = long.TryParse(text, out var n) ? n : null; break;
                case "local": IPEndPoint.TryParse(text, out local); break;
                case "remote": IPEndPoint.TryParse(text, out remote); break;
                case "protocol": protocol = text; break;
                case "alpn": alpn = text; break;
                case "sni": sni = text; break;
                case "cipher_suite": suite = text; break;
                case "key_exchange_group": group = text; break;
                case "peer_certificate": certificates.Add(value); break;
            }
        }
        return new TlsConnectionInfo
        {
            ConnectionId = id,
            LocalEndPoint = local,
            RemoteEndPoint = remote,
            Protocol = protocol ?? "TLSv1.3",
            ApplicationProtocol = alpn,
            ServerName = sni,
            CipherSuite = suite,
            KeyExchangeGroup = group,
            PeerCertificates = certificates,
        };
    }
}

internal static unsafe class ListenerHelpers
{
    public static byte[] Address(IPEndPoint endpoint) => Encoding.ASCII.GetBytes(endpoint.ToString());

    public static IPEndPoint ReadAddress(Func<nint, nuint, nuint> read)
    {
        var buffer = new byte[64];
        fixed (byte* p = buffer)
        {
            int length = (int)read((nint)p, (nuint)buffer.Length);
            return IPEndPoint.Parse(Encoding.ASCII.GetString(buffer, 0, length));
        }
    }
}

/// <summary>A TLS-over-TCP listener: each accepted connection is a duplex stream of decrypted bytes.</summary>
public sealed class NativeTcpListener : IDisposable
{
    private readonly SafeTcpListenerHandle handle;

    private unsafe NativeTcpListener(SafeTcpListenerHandle handle)
    {
        this.handle = handle;
        LocalEndPoint = ListenerHelpers.ReadAddress((b, n) => Interop.TcpListenerAddress(handle, (byte*)b, n));
    }

    public IPEndPoint LocalEndPoint { get; }

    public static unsafe NativeTcpListener Listen(PqcTlsOptions options, IPEndPoint endpoint)
    {
        PqcNative.EnsureInitialized();
        var address = ListenerHelpers.Address(endpoint);
        return options.Use(o =>
        {
            fixed (byte* a = address)
            {
                PqcNative.Check(Interop.TcpListen((Interop.TlsOptions*)o, a, (nuint)address.Length, out var listener));
                return new NativeTcpListener(new SafeTcpListenerHandle(listener));
            }
        });
    }

    /// <summary>The next connection that completed its handshake, or null once the listener is closed.</summary>
    public async ValueTask<(NativeStream Stream, TlsConnectionInfo Info)?> AcceptAsync(CancellationToken cancellationToken = default)
    {
        var result = await NativeOperation.Start(
            ctx => AsyncCalls.TcpAccept(handle, ctx), cancellationToken, NativeStream.Release).ConfigureAwait(false);
        if (result.Status == (long)PqcTlsError.Closed)
        {
            return null;
        }
        result.ThrowIfFailed();
        return (NativeStream.FromHandle(result.Handle), TlsConnectionInfo.Parse(result.Data));
    }

    /// <summary>Stops accepting; established connections are unaffected.</summary>
    public void Close()
    {
        if (!handle.IsClosed)
        {
            Interop.TcpListenerClose(handle);
        }
    }

    public void Dispose() => handle.Dispose();
}

/// <summary>A QUIC stream: bidirectional, or unidirectional (read-only when accepted, write-only when opened).</summary>
public sealed record NativeQuicStream(NativeStream Stream, bool Bidirectional, bool Outbound)
{
    public long StreamId => Stream.StreamId;
    public bool CanRead => Bidirectional || !Outbound;
    public bool CanWrite => Bidirectional || Outbound;
}

/// <summary>A QUIC listener.</summary>
public sealed class NativeQuicListener : IDisposable
{
    private readonly SafeQuicListenerHandle handle;

    private unsafe NativeQuicListener(SafeQuicListenerHandle handle)
    {
        this.handle = handle;
        LocalEndPoint = ListenerHelpers.ReadAddress((b, n) => Interop.QuicListenerAddress(handle, (byte*)b, n));
    }

    public IPEndPoint LocalEndPoint { get; }

    /// <summary>Binds a QUIC endpoint. ALPN defaults to h3.</summary>
    public static unsafe NativeQuicListener Listen(PqcTlsOptions options, IPEndPoint endpoint)
    {
        PqcNative.EnsureInitialized();
        var address = ListenerHelpers.Address(endpoint);
        return options.Use(o =>
        {
            fixed (byte* a = address)
            {
                PqcNative.Check(Interop.QuicListen((Interop.TlsOptions*)o, a, (nuint)address.Length, out var listener));
                return new NativeQuicListener(new SafeQuicListenerHandle(listener));
            }
        });
    }

    /// <summary>The next connection that completed its handshake, or null once the listener is closed.</summary>
    public async ValueTask<NativeQuicConnection?> AcceptAsync(CancellationToken cancellationToken = default)
    {
        var result = await NativeOperation.Start(
            ctx => AsyncCalls.QuicAccept(handle, ctx), cancellationToken, Interop.QuicConnectionFree).ConfigureAwait(false);
        if (result.Status == (long)PqcTlsError.Closed)
        {
            return null;
        }
        result.ThrowIfFailed();
        return new NativeQuicConnection(new SafeQuicConnectionHandle(result.Handle), TlsConnectionInfo.Parse(result.Data));
    }

    /// <summary>Stops accepting new connections; established connections continue.</summary>
    public void Close()
    {
        if (!handle.IsClosed)
        {
            Interop.QuicListenerClose(handle);
        }
    }

    public void Dispose() => handle.Dispose();
}

/// <summary>An established QUIC connection.</summary>
public sealed class NativeQuicConnection : IDisposable
{
    private readonly SafeQuicConnectionHandle handle;

    internal NativeQuicConnection(SafeQuicConnectionHandle handle, TlsConnectionInfo info)
    {
        this.handle = handle;
        Info = info;
        Closed = WaitClosedAsync();
    }

    public TlsConnectionInfo Info { get; }

    /// <summary>Completes when the connection has ended, with the reason (<see cref="PqcTlsError.Closed"/> carries the peer's code).</summary>
    public Task<PqcTlsException> Closed { get; }

    private async Task<PqcTlsException> WaitClosedAsync()
    {
        var result = await NativeOperation.Start(ctx => AsyncCalls.QuicClosed(handle, ctx)).ConfigureAwait(false);
        return result.ToException();
    }

    /// <summary>The next stream opened by the peer, or null once the connection has ended.</summary>
    public async ValueTask<NativeQuicStream?> AcceptStreamAsync(CancellationToken cancellationToken = default)
    {
        var result = await NativeOperation.Start(
            ctx => AsyncCalls.QuicAcceptStream(handle, ctx), cancellationToken, NativeStream.Release)
            .ConfigureAwait(false);
        if (result.Status < 0)
        {
            return null;
        }
        return new NativeQuicStream(NativeStream.FromHandle(result.Handle), Bidirectional: result.Status == 0, Outbound: false);
    }

    /// <summary>Opens a stream.</summary>
    public async ValueTask<NativeQuicStream> OpenStreamAsync(bool bidirectional, CancellationToken cancellationToken = default)
    {
        var result = await NativeOperation.Start(
            ctx => AsyncCalls.QuicOpenStream(handle, bidirectional, ctx), cancellationToken,
            NativeStream.Release).ConfigureAwait(false);
        result.ThrowIfFailed();
        return new NativeQuicStream(NativeStream.FromHandle(result.Handle), bidirectional, Outbound: true);
    }

    /// <summary>Closes the connection with an application error code.</summary>
    public void Close(long code)
    {
        if (!handle.IsClosed)
        {
            try { Interop.QuicConnectionClose(handle, unchecked((ulong)code)); } catch (ObjectDisposedException) { }
        }
    }

    /// <summary>Releases the handle, closing the connection with code 0 if still open.</summary>
    public void Dispose() => handle.Dispose();
}
