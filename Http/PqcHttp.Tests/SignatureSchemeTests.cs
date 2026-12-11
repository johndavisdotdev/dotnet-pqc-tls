using System.IO.Pipelines;
using System.Text;

using PqcHttpClient;

namespace PqcHttp.Tests;

/// <summary>
/// QR-UOV certificates work end to end: a server with a QR-UOV chain over every HTTP version, a QR-UOV client
/// certificate under the SQIsign root (a mixed chain), and trust anchors that must match the chain's root.
/// </summary>
[ClassDataSource<TestPki, TestServer, QRUOVTestServer>(
    Shared = [SharedType.PerTestSession, SharedType.PerTestSession, SharedType.PerTestSession])]
public sealed class SignatureSchemeTests(TestPki pki, TestServer sqiSignServer, QRUOVTestServer qruovServer)
{
    private static PqcTlsHttpClient NewClient(PqcCrypto.PqcX509Certificate anchor, PqcCrypto.PqcX509Certificate? clientCertificate = null)
    {
        var options = new PqcHttpClientOptions { ConnectTimeout = TimeSpan.FromSeconds(10) };
        options.TrustAnchors.Add(anchor);
        options.ClientCertificate = clientCertificate;
        return new PqcTlsHttpClient(options);
    }

    private static PqcHttpRequest Request(Uri uri, PqcHttpVersion version) =>
        new(PqcHttpMethod.GET, uri) { Version = version, VersionPolicy = PqcHttpVersionPolicy.Exact };

    private static async Task<string> ReadBodyAsync(PipeReader reader)
    {
        var body = new MemoryStream();
        await reader.CopyToAsync(body);
        await reader.CompleteAsync();
        return Encoding.UTF8.GetString(body.ToArray());
    }

    [Test]
    [Arguments(PqcHttpVersion.Http3)]
    [Arguments(PqcHttpVersion.Http2)]
    [Arguments(PqcHttpVersion.Http11)]
    public async Task Qruov_server_certificate_is_verified(PqcHttpVersion version)
    {
        using var client = NewClient(pki.QRUOVRoot);
        await using var response = await client.SendAsync(Request(new Uri(qruovServer.BaseAddress, "hello"), version));
        await ReadBodyAsync(response.Stream.Input);

        await Assert.That(response.StatusCode).IsEqualTo(200);
        await Assert.That(response.Connection!.PeerCertificates[0].SequenceEqual(pki.QRUOVServer.RawData)).IsTrue();
    }

    [Test]
    public async Task Qruov_chain_is_refused_under_the_sqisign_root()
    {
        using var client = NewClient(pki.Root);
        await Assert.That(async () =>
        {
            await using var response = await client.SendAsync(Request(new Uri(qruovServer.BaseAddress, "hello"), PqcHttpVersion.Http2));
        }).Throws<Exception>();
    }

    [Test]
    [Arguments(PqcHttpVersion.Http3)]
    [Arguments(PqcHttpVersion.Http2)]
    public async Task Qruov_client_certificate_under_sqisign_root_reaches_the_application(PqcHttpVersion version)
    {
        using var client = NewClient(pki.Root, pki.QRUOVClient);
        await using var response = await client.SendAsync(Request(new Uri(sqiSignServer.BaseAddress, "client-certificate"), version));
        await Assert.That(await ReadBodyAsync(response.Stream.Input)).IsEqualTo("CN=pqchttp-qruov-client");
    }
}
