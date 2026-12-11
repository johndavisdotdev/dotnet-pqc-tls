using System.Net;

using Microsoft.AspNetCore.Connections;
using Microsoft.Extensions.Options;

using PqcTls.Native;

namespace PqcHttpServer;

/// <summary>
/// Kestrel transport for HTTP/1.1 and HTTP/2 over post-quantum TLS on TCP. It binds only the ports marked with
/// <see cref="PqcKestrelExtensions.UsePqcTls"/>; others fall through to Kestrel's socket transport.
/// </summary>
public sealed class PqcConnectionListenerFactory(IOptions<PqcServerOptions> options, PqcEndpointRegistry registry)
    : IConnectionListenerFactory, IConnectionListenerFactorySelector
{
    public bool CanBind(EndPoint endpoint) => endpoint is IPEndPoint ip && registry.IsRegistered(ip.Port);

    public ValueTask<IConnectionListener> BindAsync(EndPoint endpoint, CancellationToken cancellationToken = default)
    {
        if (endpoint is not IPEndPoint ip)
        {
            throw new NotSupportedException($"{endpoint} is not an IP endpoint.");
        }
        var tls = options.Value.ToTlsOptions(registry.TcpApplicationProtocols(ip.Port));
        try
        {
            var listener = NativeTcpListener.Listen(tls, ip);
            return ValueTask.FromResult<IConnectionListener>(new PqcConnectionListener(listener));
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

internal sealed class PqcConnectionListener(NativeTcpListener listener) : IConnectionListener
{
    public EndPoint EndPoint => listener.LocalEndPoint;

    public async ValueTask<ConnectionContext?> AcceptAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var accepted = await listener.AcceptAsync(cancellationToken).ConfigureAwait(false);
            return accepted is { } a ? new PqcConnectionContext(a.Stream, a.Info) : null;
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
