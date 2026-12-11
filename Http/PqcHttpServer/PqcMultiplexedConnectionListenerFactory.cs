using System.Net;

using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Options;

using PqcTls.Native;

namespace PqcHttpServer;

/// <summary>
/// Kestrel transport for HTTP/3 over QUIC with post-quantum TLS. It binds only the ports marked with
/// <see cref="PqcKestrelExtensions.UsePqcTls"/>. TLS settings come from <see cref="PqcServerOptions"/>; Kestrel's
/// TLS callback options are ignored.
/// </summary>
public sealed class PqcMultiplexedConnectionListenerFactory(IOptions<PqcServerOptions> options, PqcEndpointRegistry registry)
    : IMultiplexedConnectionListenerFactory, IConnectionListenerFactorySelector
{
    public bool CanBind(EndPoint endpoint) => endpoint is IPEndPoint ip && registry.IsRegistered(ip.Port);

    public ValueTask<IMultiplexedConnectionListener> BindAsync(EndPoint endpoint, IFeatureCollection? features = null,
        CancellationToken cancellationToken = default)
    {
        if (endpoint is not IPEndPoint ip)
        {
            throw new NotSupportedException($"{endpoint} is not an IP endpoint.");
        }
        var tls = options.Value.ToTlsOptions(["h3"]);
        try
        {
            var listener = NativeQuicListener.Listen(tls, ip);
            return ValueTask.FromResult<IMultiplexedConnectionListener>(new PqcMultiplexedConnectionListener(listener));
        }
        catch (PqcTlsException e) when (e.Message.Contains("in use", StringComparison.OrdinalIgnoreCase))
        {
            throw new AddressInUseException(e.Message, e);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(tls.PrivateKey);
        }
    }
}

internal sealed class PqcMultiplexedConnectionListener(NativeQuicListener listener) : IMultiplexedConnectionListener
{
    public EndPoint EndPoint => listener.LocalEndPoint;

    public async ValueTask<MultiplexedConnectionContext?> AcceptAsync(IFeatureCollection? features = null, CancellationToken cancellationToken = default)
    {
        try
        {
            var connection = await listener.AcceptAsync(cancellationToken).ConfigureAwait(false);
            return connection is null ? null : new PqcQuicConnectionContext(connection);
        }
        catch (OperationCanceledException)
        {
            return null;
        }
    }

    public ValueTask UnbindAsync(CancellationToken cancellationToken = default)
    {
        listener.Close();
        return default;
    }

    public ValueTask DisposeAsync()
    {
        listener.Close();
        listener.Dispose();
        return default;
    }
}
