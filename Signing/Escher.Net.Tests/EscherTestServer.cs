using System.Net;
using System.Security.Claims;
using Escher.Net.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Escher.Net.Tests;

/// <summary>A real Kestrel server on a loopback port, protected by Escher authentication.</summary>
public sealed class EscherTestServer : IAsyncDisposable
{
    private readonly WebApplication _app;

    private EscherTestServer(WebApplication app, Uri baseAddress)
    {
        _app = app;
        BaseAddress = baseAddress;
    }

    public Uri BaseAddress { get; }

    public static async Task<EscherTestServer> StartAsync(Action<EscherAuthenticationOptions>? configure = null, bool http2Only = false)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseKestrel(k => k.Listen(IPAddress.Loopback, 0, listen =>
        {
            // Cleartext HTTP/2 with prior knowledge: bodies may arrive without Content-Length or Transfer-Encoding.
            if (http2Only)
                listen.Protocols = Microsoft.AspNetCore.Server.Kestrel.Core.HttpProtocols.Http2;
        }));
        builder.Logging.ClearProviders();

        builder.Services.AddEscherKeyStore(TestKeys.Client, TestKeys.Admin);
        builder.Services
            .AddAuthentication(EscherAuthenticationDefaults.AuthenticationScheme)
            .AddEscher(options =>
            {
                options.CredentialScope = TestKeys.Scope;
                options.Events.OnValidated = context =>
                {
                    // Typical use of the event: map the client key to application roles.
                    if (context.EscherResult.AccessKeyId == TestKeys.Admin.AccessKeyId)
                        ((ClaimsIdentity)context.Principal!.Identity!).AddClaim(new Claim(ClaimTypes.Role, "admin"));
                    return Task.CompletedTask;
                };
                configure?.Invoke(options);
            });
        builder.Services.AddAuthorizationBuilder().AddPolicy("admin", p => p.RequireRole("admin"));

        var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();

        app.MapGet("/public", () => "anyone");

        app.MapGet("/api/whoami", (ClaimsPrincipal user) =>
            $"{user.Identity!.Name}|{user.FindFirst(EscherClaimTypes.HashAlgorithm)!.Value}|{user.FindFirst(EscherClaimTypes.PresignedUrl)!.Value}")
            .RequireAuthorization();

        // Echoes the body: proves the handler leaves it readable for the endpoint after hashing it.
        app.MapPost("/api/echo", async (HttpRequest request) =>
        {
            using var reader = new StreamReader(request.Body);
            return $"{request.ContentType}|{await reader.ReadToEndAsync()}";
        }).RequireAuthorization();

        app.MapMethods("/api/files/{**path}", ["GET", "PUT", "DELETE"], (string path, HttpRequest request) =>
            $"{request.Method} {path}|{request.QueryString}").RequireAuthorization();

        app.MapGet("/api/admin", () => "admin area").RequireAuthorization("admin");

        await app.StartAsync();
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
        return new EscherTestServer(app, new Uri(address));
    }

    /// <summary>An HttpClient whose requests are Escher-signed with <paramref name="credentials"/>.</summary>
    public HttpClient CreateClient(
        EscherCredentials credentials,
        Action<EscherConfig>? configure = null,
        IEnumerable<string>? headersToSign = null,
        HttpMessageHandler? afterSigning = null)
    {
        var config = new EscherConfig { CredentialScope = TestKeys.Scope };
        configure?.Invoke(config);
        var transport = afterSigning ?? new SocketsHttpHandler();
        var handler = new EscherSigningHandler(new EscherSigner(config, credentials), transport, headersToSign);
        return new HttpClient(handler) { BaseAddress = BaseAddress };
    }

    public HttpClient CreateAnonymousClient() => new() { BaseAddress = BaseAddress };

    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync();
        await _app.DisposeAsync();
    }
}

/// <summary>Runs after the signing handler and changes the request, like a man in the middle would.</summary>
public sealed class TamperingHandler(Action<HttpRequestMessage> tamper) : DelegatingHandler(new SocketsHttpHandler())
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        tamper(request);
        return base.SendAsync(request, cancellationToken);
    }
}
