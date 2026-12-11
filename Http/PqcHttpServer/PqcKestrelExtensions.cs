using System.Collections.Concurrent;

using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection;

namespace PqcHttpServer;

/// <summary>The ports served with post-quantum TLS, and the HTTP protocols of each.</summary>
public sealed class PqcEndpointRegistry
{
    private readonly ConcurrentDictionary<int, Func<HttpProtocols>> ports = new();

    public void Register(int port, Func<HttpProtocols> protocols)
    {
        if (port == 0)
        {
            throw new NotSupportedException("Post-quantum TLS endpoints need a fixed port (Kestrel cannot bind port 0 on both TCP and QUIC).");
        }
        ports[port] = protocols;
    }

    public bool IsRegistered(int port) => ports.ContainsKey(port);

    internal IEnumerable<string> TcpApplicationProtocols(int port)
    {
        var protocols = ports.TryGetValue(port, out var p) ? p() : HttpProtocols.Http1AndHttp2;
        if (protocols.HasFlag(HttpProtocols.Http2))
        {
            yield return "h2";
        }
        if (protocols.HasFlag(HttpProtocols.Http1))
        {
            yield return "http/1.1";
        }
    }
}

public static class PqcKestrelExtensions
{
    /// <summary>
    /// Adds the post-quantum TLS transports (TCP and QUIC) to Kestrel. They serve the endpoints marked with
    /// <see cref="UsePqcTls"/>; call this after Kestrel is configured (e.g. on <c>WebApplicationBuilder.WebHost</c>).
    /// </summary>
    public static IWebHostBuilder UsePqcTransport(this IWebHostBuilder builder, Action<PqcServerOptions> configure) =>
        builder.ConfigureServices(services => services.AddPqcTransport(configure));

    public static IServiceCollection AddPqcTransport(this IServiceCollection services, Action<PqcServerOptions> configure)
    {
        services.Configure(configure);
        services.AddSingleton<PqcEndpointRegistry>();
        // Kestrel tries transport factories last-registered first; ours decline endpoints not marked with UsePqcTls.
        services.AddSingleton<IConnectionListenerFactory, PqcConnectionListenerFactory>();
        services.AddSingleton<IMultiplexedConnectionListenerFactory, PqcMultiplexedConnectionListenerFactory>();
        return services;
    }

    /// <summary>
    /// Serves this endpoint with post-quantum TLS 1.3 (the KEM, SQIsign or QR-UOV certificates and settings from
    /// <see cref="PqcServerOptions"/>; AES-256-GCM) for every protocol enabled on it, HTTP/3 included. The endpoint needs a fixed port.
    /// </summary>
    public static ListenOptions UsePqcTls(this ListenOptions listenOptions)
    {
        var registry = listenOptions.ApplicationServices.GetService<PqcEndpointRegistry>()
            ?? throw new InvalidOperationException("Call UsePqcTransport (or AddPqcTransport) before UsePqcTls.");
        int port = listenOptions.IPEndPoint?.Port ?? throw new NotSupportedException("UsePqcTls needs an IP endpoint.");
        registry.Register(port, () => listenOptions.Protocols);
        // Marks the endpoint as HTTPS for Kestrel (which then allows HTTP/2 over TLS and HTTP/3). The transport has
        // already terminated TLS and sets ITlsConnectionFeature, so Kestrel's HTTPS middleware passes connections
        // through and this callback is never invoked.
        return listenOptions.UseHttps(new TlsHandshakeCallbackOptions
        {
            OnConnection = _ => throw new InvalidOperationException(
                "This endpoint's TLS is terminated by the PqcHttpServer transport; was it bound by another transport?"),
        });
    }
}
