using System.IO.Pipelines;

using PqcHttpClient;

using PqcTls.Native;

namespace PqcHttp.Tests;

/// <summary>
/// The key-exchange KEM is chosen per endpoint: HQC-256 by default (the shared <see cref="TestServer"/>), ML-KEM-1024
/// or the X25519 + HQC-256 hybrid on request (<see cref="MlKemTestServer"/>, <see cref="HybridTestServer"/>). Each end offers or accepts only its own, so a mismatch fails the handshake.
/// </summary>
[ClassDataSource<TestPki, TestServer, MlKemTestServer, HybridTestServer>(
    Shared = [SharedType.PerTestSession, SharedType.PerTestSession, SharedType.PerTestSession, SharedType.PerTestSession])]
public sealed class KeyExchangeTests(TestPki pki, TestServer hqcServer, MlKemTestServer mlKemServer, HybridTestServer hybridServer)
{
    private PqcTlsHttpClient NewClient(PqcKeyExchange? keyExchange = null)
    {
        var options = new PqcHttpClientOptions();
        if (keyExchange is { } kx)
        {
            options.KeyExchange = kx;
        }
        options.TrustAnchors.Add(pki.Root);
        return new PqcTlsHttpClient(options);
    }

    private static PqcHttpRequest Request(Uri baseAddress, PqcHttpVersion version) =>
        new(PqcHttpMethod.GET, new Uri(baseAddress, "hello")) { Version = version, VersionPolicy = PqcHttpVersionPolicy.Exact };

    private static async Task DrainAsync(PipeReader reader)
    {
        await reader.CopyToAsync(Stream.Null);
        await reader.CompleteAsync();
    }

    [Test]
    public async Task Hqc_256_is_the_default_on_both_ends()
    {
        await Assert.That(new PqcHttpClientOptions().KeyExchange).IsEqualTo(PqcKeyExchange.Hqc256);
        await Assert.That(new PqcHttpServer.PqcServerOptions().KeyExchange).IsEqualTo(PqcKeyExchange.Hqc256);
        await Assert.That(new PqcTlsOptions().KeyExchange).IsEqualTo(PqcKeyExchange.Hqc256);
    }

    [Test]
    [Arguments(PqcHttpVersion.Http3)]
    [Arguments(PqcHttpVersion.Http2)]
    [Arguments(PqcHttpVersion.Http11)]
    public async Task Ml_kem_1024_client_and_server_negotiate_it(PqcHttpVersion version)
    {
        using var client = NewClient(PqcKeyExchange.MlKem1024);
        await using var response = await client.SendAsync(Request(mlKemServer.BaseAddress, version));
        await DrainAsync(response.Stream.Input);

        await Assert.That(response.StatusCode).IsEqualTo(200);
        await Assert.That(response.Headers["x-key-exchange"][0]).IsEqualTo("MLKEM1024");
        await Assert.That(response.Connection!.KeyExchangeGroup).IsEqualTo("MLKEM1024");
    }

    [Test]
    [Arguments(PqcHttpVersion.Http3)]
    [Arguments(PqcHttpVersion.Http2)]
    public async Task Hqc_client_is_refused_by_an_ml_kem_server(PqcHttpVersion version)
    {
        using var client = NewClient();
        var error = await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(Request(mlKemServer.BaseAddress, version)));
        await Assert.That(error!.HttpRequestError).IsEqualTo(HttpRequestError.SecureConnectionError);
    }

    [Test]
    [Arguments(PqcHttpVersion.Http3)]
    [Arguments(PqcHttpVersion.Http2)]
    public async Task Ml_kem_client_is_refused_by_an_hqc_server(PqcHttpVersion version)
    {
        using var client = NewClient(PqcKeyExchange.MlKem1024);
        var error = await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(Request(hqcServer.BaseAddress, version)));
        await Assert.That(error!.HttpRequestError).IsEqualTo(HttpRequestError.SecureConnectionError);
    }

    [Test]
    [Arguments(PqcHttpVersion.Http3)]
    [Arguments(PqcHttpVersion.Http2)]
    [Arguments(PqcHttpVersion.Http11)]
    public async Task X25519_hqc_256_hybrid_client_and_server_negotiate_it(PqcHttpVersion version)
    {
        using var client = NewClient(PqcKeyExchange.X25519Hqc256);
        await using var response = await client.SendAsync(Request(hybridServer.BaseAddress, version));
        await DrainAsync(response.Stream.Input);

        await Assert.That(response.StatusCode).IsEqualTo(200);
        await Assert.That(response.Headers["x-key-exchange"][0]).IsEqualTo("X25519HQC256");
        await Assert.That(response.Connection!.KeyExchangeGroup).IsEqualTo("X25519HQC256");
    }

    [Test]
    [Arguments(PqcHttpVersion.Http3)]
    [Arguments(PqcHttpVersion.Http2)]
    public async Task Pure_hqc_client_is_refused_by_a_hybrid_server(PqcHttpVersion version)
    {
        using var client = NewClient();
        var error = await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(Request(hybridServer.BaseAddress, version)));
        await Assert.That(error!.HttpRequestError).IsEqualTo(HttpRequestError.SecureConnectionError);
    }
}
