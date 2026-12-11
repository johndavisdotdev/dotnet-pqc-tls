using System.IO.Pipelines;
using System.Text;

using PqcHttpClient;

namespace PqcHttp.Tests;

[ClassDataSource<TestPki, TestServer>(Shared = [SharedType.PerTestSession, SharedType.PerTestSession])]
public sealed class HttpTests(TestPki pki, TestServer server)
{
    private PqcTlsHttpClient NewClient(bool withClientCertificate = false, PqcCrypto.PqcX509Certificate? anchor = null,
        TimeSpan? connectTimeout = null)
    {
        var options = new PqcHttpClientOptions { ConnectTimeout = connectTimeout ?? TimeSpan.FromSeconds(10) };
        options.TrustAnchors.Add(anchor ?? pki.Root);
        if (withClientCertificate)
        {
            options.ClientCertificate = pki.Client;
        }
        return new PqcTlsHttpClient(options);
    }

    private static async Task<byte[]> ReadBodyAsync(PipeReader reader)
    {
        var body = new MemoryStream();
        await reader.CopyToAsync(body);
        await reader.CompleteAsync();
        return body.ToArray();
    }

    private static PqcHttpRequest Request(PqcHttpMethod method, Uri uri, PqcHttpVersion version) =>
        new(method, uri) { Version = version, VersionPolicy = PqcHttpVersionPolicy.Exact };

    [Test]
    [Arguments(PqcHttpVersion.Http3, "HTTP/3", "h3")]
    [Arguments(PqcHttpVersion.Http2, "HTTP/2", "h2")]
    [Arguments(PqcHttpVersion.Http11, "HTTP/1.1", "http/1.1")]
    public async Task Get_negotiates_HQC_256_and_AES_256(PqcHttpVersion version, string protocol, string alpn)
    {
        using var client = NewClient();
        await using var response = await client.SendAsync(Request(PqcHttpMethod.GET, new Uri(server.BaseAddress, "hello"), version));

        await Assert.That(response.StatusCode).IsEqualTo(200);
        await Assert.That(response.Version).IsEqualTo(version);
        await Assert.That(Encoding.UTF8.GetString(await ReadBodyAsync(response.Stream.Input))).IsEqualTo($"hello over {protocol}");
        await Assert.That(response.Headers["x-key-exchange"][0]).IsEqualTo("HQC256");
        await Assert.That(response.Headers["x-cipher-suite"][0]).IsEqualTo("TLS13_AES_256_GCM_SHA384");
        await Assert.That(response.Headers["x-alpn"][0]).IsEqualTo(alpn);
    }

    [Test]
    [Arguments(PqcHttpVersion.Http3, "h3")]
    [Arguments(PqcHttpVersion.Http2, "h2")]
    [Arguments(PqcHttpVersion.Http11, "http/1.1")]
    public async Task Response_reports_the_connection_and_server_certificate(PqcHttpVersion version, string alpn)
    {
        using var client = NewClient();
        await using var response = await client.SendAsync(Request(PqcHttpMethod.GET, new Uri(server.BaseAddress, "hello"), version));
        await ReadBodyAsync(response.Stream.Input);

        var connection = response.Connection;
        await Assert.That(connection).IsNotNull();
        await Assert.That(connection!.Protocol).IsEqualTo("TLSv1.3");
        await Assert.That(connection.ApplicationProtocol).IsEqualTo(alpn);
        await Assert.That(connection.KeyExchangeGroup).IsEqualTo("HQC256");
        // quinn does not report the negotiated suite; TCP connections do.
        await Assert.That(connection.CipherSuite).IsEqualTo(version == PqcHttpVersion.Http3 ? null : "TLS13_AES_256_GCM_SHA384");
        await Assert.That(connection.PeerCertificates.Count).IsEqualTo(1);
        await Assert.That(connection.PeerCertificates[0].SequenceEqual(pki.Server.RawData)).IsTrue();
        await Assert.That(connection.RemoteEndPoint?.Port).IsEqualTo(server.Port);
        await Assert.That(connection.ConnectionId).IsNotNull();
    }

    [Test]
    public async Task Connection_id_is_stable_across_requests_on_a_pooled_connection()
    {
        using var client = NewClient();
        long? first, second;
        await using (var response = await client.SendAsync(Request(PqcHttpMethod.GET, new Uri(server.BaseAddress, "hello"), PqcHttpVersion.Http2)))
        {
            await ReadBodyAsync(response.Stream.Input);
            first = response.Connection?.ConnectionId;
        }
        await using (var response = await client.SendAsync(Request(PqcHttpMethod.GET, new Uri(server.BaseAddress, "hello"), PqcHttpVersion.Http2)))
        {
            await ReadBodyAsync(response.Stream.Input);
            second = response.Connection?.ConnectionId;
        }
        await Assert.That(first).IsNotNull();
        await Assert.That(second).IsEqualTo(first);
    }

    [Test]
    [Arguments(PqcHttpVersion.Http3)]
    [Arguments(PqcHttpVersion.Http2)]
    public async Task Dangerous_accept_any_server_certificate_connects_without_a_matching_anchor(PqcHttpVersion version)
    {
        var options = new PqcHttpClientOptions { DangerousAcceptAnyServerCertificate = true };
        options.TrustAnchors.Add(pki.UntrustedRoot);
        using var client = new PqcTlsHttpClient(options);
        await using var response = await client.SendAsync(Request(PqcHttpMethod.GET, new Uri(server.BaseAddress, "hello"), version));

        await Assert.That(response.StatusCode).IsEqualTo(200);
        await Assert.That(response.Connection!.PeerCertificates[0].SequenceEqual(pki.Server.RawData)).IsTrue();
    }

    [Test]
    public async Task Trust_anchors_are_required_unless_any_certificate_is_accepted()
    {
        await Assert.That(() => new PqcTlsHttpClient(new PqcHttpClientOptions())).Throws<ArgumentException>();
        using var insecure = new PqcTlsHttpClient(new PqcHttpClientOptions { DangerousAcceptAnyServerCertificate = true });
        await using var response = await insecure.SendAsync(Request(PqcHttpMethod.GET, new Uri(server.BaseAddress, "hello"), PqcHttpVersion.Http11));
        await Assert.That(response.StatusCode).IsEqualTo(200);
    }

    [Test]
    [Arguments(PqcHttpVersion.Http3)]
    [Arguments(PqcHttpVersion.Http2)]
    public async Task Post_echoes_body_with_request_and_response_trailers(PqcHttpVersion version)
    {
        using var client = NewClient();
        var payload = new byte[256 * 1024];
        Random.Shared.NextBytes(payload);
        var request = Request(PqcHttpMethod.POST, new Uri(server.BaseAddress, "echo"), version);
        request.Body = new MemoryStream(payload);
        request.Trailers = new() { ["x-request-trailer"] = ["sent"] };

        await using var response = await client.SendAsync(request);

        await Assert.That(response.StatusCode).IsEqualTo(200);
        await Assert.That(await ReadBodyAsync(response.Stream.Input)).IsEquivalentTo(payload);
        await Assert.That(response.Headers["x-request-trailer"][0]).IsEqualTo("sent");
        var trailers = await response.Trailers;
        await Assert.That(trailers).IsNotNull();
        await Assert.That(trailers!["x-length"][0]).IsEqualTo(payload.Length.ToString());
    }

    [Test]
    public async Task Post_over_http11_echoes_body()
    {
        using var client = NewClient();
        var request = Request(PqcHttpMethod.POST, new Uri(server.BaseAddress, "echo"), PqcHttpVersion.Http11);
        request.Body = new MemoryStream("plain old HTTP/1.1"u8.ToArray());
        await using var response = await client.SendAsync(request);
        await Assert.That(Encoding.UTF8.GetString(await ReadBodyAsync(response.Stream.Input))).IsEqualTo("plain old HTTP/1.1");
    }

    [Test]
    [Arguments(PqcHttpVersion.Http3)]
    [Arguments(PqcHttpVersion.Http2)]
    public async Task Duplex_request_streams_both_ways(PqcHttpVersion version)
    {
        using var client = NewClient();
        var request = Request(PqcHttpMethod.POST, new Uri(server.BaseAddress, "duplex"), version);
        request.Duplex = true;
        await using var response = await client.SendAsync(request);
        await Assert.That(response.StatusCode).IsEqualTo(200);

        foreach (var message in new[] { "one", "two", "three" })
        {
            await response.Stream.Output.WriteAsync(Encoding.UTF8.GetBytes(message));
            var received = new StringBuilder();
            while (received.Length < message.Length)
            {
                var result = await response.Stream.Input.ReadAsync();
                foreach (var segment in result.Buffer)
                {
                    received.Append(Encoding.UTF8.GetString(segment.Span));
                }
                response.Stream.Input.AdvanceTo(result.Buffer.End);
            }
            await Assert.That(received.ToString()).IsEqualTo(message);
        }
        await response.Stream.Output.CompleteAsync();
        await Assert.That(await ReadBodyAsync(response.Stream.Input)).IsEmpty();
    }

    [Test]
    [Arguments(PqcHttpVersion.Http3)]
    [Arguments(PqcHttpVersion.Http2)]
    public async Task Client_certificate_reaches_the_application(PqcHttpVersion version)
    {
        using var withCertificate = NewClient(withClientCertificate: true);
        await using (var response = await withCertificate.SendAsync(Request(PqcHttpMethod.GET, new Uri(server.BaseAddress, "client-certificate"), version)))
        {
            await Assert.That(Encoding.UTF8.GetString(await ReadBodyAsync(response.Stream.Input))).IsEqualTo("CN=pqchttp-test-client");
        }

        using var without = NewClient();
        await using (var response = await without.SendAsync(Request(PqcHttpMethod.GET, new Uri(server.BaseAddress, "client-certificate"), version)))
        {
            await Assert.That(Encoding.UTF8.GetString(await ReadBodyAsync(response.Stream.Input))).IsEqualTo("none");
        }
    }

    [Test]
    public async Task Concurrent_http3_requests_share_a_connection()
    {
        using var client = NewClient();
        var tasks = Enumerable.Range(0, 32).Select(async i =>
        {
            var request = Request(PqcHttpMethod.POST, new Uri(server.BaseAddress, "echo"), PqcHttpVersion.Http3);
            request.Body = new MemoryStream(Encoding.UTF8.GetBytes($"request {i}"));
            await using var response = await client.SendAsync(request);
            return Encoding.UTF8.GetString(await ReadBodyAsync(response.Stream.Input));
        });
        var bodies = await Task.WhenAll(tasks);
        await Assert.That(bodies).IsEquivalentTo(Enumerable.Range(0, 32).Select(i => $"request {i}"));
    }

    [Test]
    [Arguments(PqcHttpVersion.Http3)]
    [Arguments(PqcHttpVersion.Http2)]
    public async Task Untrusted_root_is_refused(PqcHttpVersion version)
    {
        using var client = NewClient(anchor: pki.UntrustedRoot);
        var error = await Assert.ThrowsAsync<HttpRequestException>(
            () => client.SendAsync(Request(PqcHttpMethod.GET, new Uri(server.BaseAddress, "hello"), version)));
        await Assert.That(error!.HttpRequestError).IsEqualTo(HttpRequestError.SecureConnectionError);
    }

    [Test]
    [Arguments(PqcHttpVersion.Http3)]
    [Arguments(PqcHttpVersion.Http2)]
    public async Task Name_mismatch_is_refused(PqcHttpVersion version)
    {
        using var client = NewClient();
        var error = await Assert.ThrowsAsync<HttpRequestException>(
            () => client.SendAsync(Request(PqcHttpMethod.GET, new Uri($"https://127.0.0.1:{server.Port}/hello"), version)));
        await Assert.That(error!.HttpRequestError).IsEqualTo(HttpRequestError.SecureConnectionError);
    }

    [Test]
    public async Task Http3_or_lower_falls_back_to_tcp_when_quic_is_unavailable()
    {
        // A plain TLS-over-TCP listener with no QUIC endpoint on the port.
        var options = new PqcTls.Native.PqcTlsOptions { PrivateKey = pki.Server.PrivateKey!.ExportPkcs8PrivateKey() };
        options.CertificateChain.Add(pki.Server.RawData);
        options.ApplicationProtocols.AddRange(["h2", "http/1.1"]);
        using var listener = PqcTls.Native.NativeTcpListener.Listen(options, new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, 0));
        var accept = listener.AcceptAsync().AsTask();

        using var client = NewClient(connectTimeout: TimeSpan.FromSeconds(4));
        var request = new PqcHttpRequest(PqcHttpMethod.GET, new Uri($"https://localhost:{listener.LocalEndPoint.Port}/"))
        {
            Version = PqcHttpVersion.Http3,
            VersionPolicy = PqcHttpVersionPolicy.OrLower,
        };
        var send = client.SendAsync(request);
        var first = await Task.WhenAny(accept, send, Task.Delay(TimeSpan.FromSeconds(20)));
        if (first == send)
        {
            await send; // surfaces the client's error
        }
        var accepted = await accept.WaitAsync(TimeSpan.FromSeconds(1));
        await Assert.That(accepted!.Value.Info.ApplicationProtocol).IsEqualTo("h2");
        accepted.Value.Stream.Dispose();
    }

    [Test]
    public async Task Http3_exact_fails_without_quic()
    {
        using var client = NewClient(connectTimeout: TimeSpan.FromSeconds(1));
        int port = Ports.GetFreePort();
        var error = await Assert.ThrowsAsync<HttpRequestException>(
            () => client.SendAsync(Request(PqcHttpMethod.GET, new Uri($"https://localhost:{port}/"), PqcHttpVersion.Http3)));
        await Assert.That(error!.HttpRequestError).IsEqualTo(HttpRequestError.ConnectionError);
    }

    [Test]
    public async Task Http2_exact_against_http11_only_server_fails()
    {
        var options = new PqcTls.Native.PqcTlsOptions { PrivateKey = pki.Server.PrivateKey!.ExportPkcs8PrivateKey() };
        options.CertificateChain.Add(pki.Server.RawData);
        options.ApplicationProtocols.Add("http/1.1");
        using var listener = PqcTls.Native.NativeTcpListener.Listen(options, new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, 0));
        using var client = NewClient();
        await Assert.ThrowsAsync<HttpRequestException>(
            () => client.SendAsync(Request(PqcHttpMethod.GET, new Uri($"https://localhost:{listener.LocalEndPoint.Port}/"), PqcHttpVersion.Http2)));
    }
}
