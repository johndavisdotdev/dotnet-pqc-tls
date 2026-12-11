using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

using PqcHttpServer;

using PqcTls.Native;

using TUnit.Core.Interfaces;

namespace PqcHttp.Tests;

/// <summary>
/// Kestrel on localhost (IPv4 and IPv6) with HTTP/1.1, HTTP/2 and HTTP/3, served by the PqcHttpServer transports
/// with the level-V SQIsign server certificate. Client certificates are optional.
/// </summary>
public class TestServer : IAsyncInitializer, IAsyncDisposable
{
    [ClassDataSource<TestPki>(Shared = SharedType.PerTestSession)]
    public TestPki Pki { get; init; } = null!;

    private WebApplication? app;

    public int Port { get; private set; }

    public Uri BaseAddress => new($"https://localhost:{Port}/");

    /// <summary>The one key-exchange KEM this server accepts.</summary>
    protected virtual PqcKeyExchange KeyExchange => PqcKeyExchange.Hqc256;

    /// <summary>The certificate (with its key) this server presents.</summary>
    protected virtual PqcCrypto.PqcX509Certificate ServerCertificate => Pki.Server;

    public async Task InitializeAsync()
    {
        // Kestrel's WebTransport (draft-02) is experimental and switched on process-wide. Sessions need the client to
        // advertise WebTransport and draft HTTP datagrams, which PqcTlsHttpClient does on every HTTP/3 connection.
        AppContext.SetSwitch("Microsoft.AspNetCore.Server.Kestrel.Experimental.WebTransportAndH3Datagrams", true);
        Port = Ports.GetFreePort();
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        if (Environment.GetEnvironmentVariable("PQCHTTP_TEST_LOG") is { Length: > 0 } level)
        {
            builder.Logging.AddSimpleConsole().SetMinimumLevel(Enum.Parse<LogLevel>(level));
        }
        builder.WebHost.UseKestrel(k => k.ListenLocalhost(Port, listen =>
        {
            listen.Protocols = HttpProtocols.Http1AndHttp2AndHttp3;
            listen.UsePqcTls();
        }));
        builder.WebHost.UsePqcTransport(o =>
        {
            o.ServerCertificate = ServerCertificate;
            o.KeyExchange = KeyExchange;
            o.ClientCertificateMode = PqcClientCertificateMode.AllowCertificate;
            o.ClientCertificateTrustAnchors.Add(Pki.Root);
        });

        builder.Services.AddGrpc();

        app = builder.Build();
        app.MapGrpcService<EchoService>();
        app.Map("/webtransport", WebTransportEndpoint.HandleAsync);
        app.MapGet("/hello", (HttpContext context) =>
        {
            var tls = context.Features.Get<IPqcTlsConnectionFeature>();
            context.Response.Headers["x-key-exchange"] = tls?.KeyExchangeGroup;
            context.Response.Headers["x-cipher-suite"] = tls?.CipherSuite;
            context.Response.Headers["x-alpn"] = tls?.Info.ApplicationProtocol;
            return $"hello over {context.Request.Protocol}";
        });
        app.MapGet("/client-certificate", (HttpContext context) =>
        {
            var chain = context.Features.Get<IPqcTlsConnectionFeature>()?.ClientCertificateChain;
            return chain is { Count: > 0 } ? chain[0].Subject : "none";
        });
        app.MapPost("/echo", async (HttpContext context) =>
        {
            if (context.Response.SupportsTrailers())
            {
                context.Response.DeclareTrailer("x-length");
            }
            var buffer = new MemoryStream();
            await context.Request.Body.CopyToAsync(buffer);
            var requestTrailer = context.Request.SupportsTrailers() && context.Request.CheckTrailersAvailable()
                ? context.Request.GetTrailer("x-request-trailer").ToString()
                : "";
            context.Response.Headers["x-request-trailer"] = requestTrailer;
            context.Response.ContentType = "application/octet-stream";
            await context.Response.Body.WriteAsync(buffer.ToArray());
            if (context.Response.SupportsTrailers())
            {
                context.Response.AppendTrailer("x-length", buffer.Length.ToString());
            }
        });
        app.MapPost("/duplex", async (HttpContext context) =>
        {
            // Respond at once, then echo each chunk as it arrives.
            // StartAsync commits the headers; the flush puts them on the wire before any body is read.
            await context.Response.StartAsync();
            await context.Response.Body.FlushAsync();
            var buffer = new byte[4096];
            int read;
            while ((read = await context.Request.Body.ReadAsync(buffer)) > 0)
            {
                await context.Response.Body.WriteAsync(buffer.AsMemory(0, read));
                await context.Response.Body.FlushAsync();
            }
        });
        await app.StartAsync();
    }

    public async ValueTask DisposeAsync()
    {
        if (app is not null)
        {
            await app.StopAsync();
            await app.DisposeAsync();
        }
    }
}

/// <summary>The same server, accepting only ML-KEM-1024 for the key exchange.</summary>
public sealed class MlKemTestServer : TestServer
{
    protected override PqcKeyExchange KeyExchange => PqcKeyExchange.MlKem1024;
}

/// <summary>The same server with the QR-UOV-III certificate under the QR-UOV root (client certificates still chain to the SQIsign root).</summary>
public sealed class QRUOVTestServer : TestServer
{
    protected override PqcCrypto.PqcX509Certificate ServerCertificate => Pki.QRUOVServer;
}

/// <summary>The same server, accepting only the X25519 + HQC-256 hybrid for the key exchange.</summary>
public sealed class HybridTestServer : TestServer
{
    protected override PqcKeyExchange KeyExchange => PqcKeyExchange.X25519Hqc256;
}
