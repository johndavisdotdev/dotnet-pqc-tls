using System.Net;

using Google.Protobuf;

using Grpc.Core;
using Grpc.Net.Client;

using PqcHttp.Tests.Grpc;

using PqcHttpClient;

namespace PqcHttp.Tests;

/// <summary>gRPC over HTTP/3 through Grpc.Net.Client and <see cref="PqcHttpMessageHandler"/>: trailers carry the status.</summary>
[ClassDataSource<TestPki, TestServer>(Shared = [SharedType.PerTestSession, SharedType.PerTestSession])]
public sealed class GrpcTests(TestPki pki, TestServer server) : IDisposable
{
    private readonly GrpcChannel channel = CreateChannel(pki, server, HttpVersion.Version30);

    private static GrpcChannel CreateChannel(TestPki pki, TestServer server, Version version)
    {
        var options = new PqcHttpClientOptions();
        options.TrustAnchors.Add(pki.Root);
        return GrpcChannel.ForAddress(server.BaseAddress, new GrpcChannelOptions
        {
            // Grpc.Net.Client 2.64 always asks for HTTP/2; the handler pins the version under test.
            HttpHandler = new VersionHandler(version) { InnerHandler = new PqcHttpMessageHandler(new PqcTlsHttpClient(options), disposeClient: true) },
            DisposeHttpClient = true,
        });
    }

    private Echo.EchoClient Client => new(channel);

    [Test]
    public async Task Unary_call_delivers_headers_status_and_trailers()
    {
        var payload = ByteString.CopyFrom(new byte[64 * 1024]);
        using var call = Client.UnaryAsync(new EchoMessage { Text = "hello", Payload = payload });

        var headers = await call.ResponseHeadersAsync;
        var response = await call.ResponseAsync;
        var trailers = call.GetTrailers();

        await Assert.That(headers.GetValue("x-protocol")).IsEqualTo("HTTP/3");
        await Assert.That(response.Text).IsEqualTo("hello");
        await Assert.That(response.Payload.Length).IsEqualTo(payload.Length);
        await Assert.That(call.GetStatus().StatusCode).IsEqualTo(StatusCode.OK);
        await Assert.That(trailers.GetValue("x-key-exchange")).IsEqualTo("HQC256");
        await Assert.That(trailers.GetValue("x-payload-length")).IsEqualTo(payload.Length.ToString());
        await Assert.That(trailers.GetValueBytes("x-binary-bin")).IsEquivalentTo(new byte[] { 0, 1, 2, 0xfe, 0xff });
    }

    [Test]
    [Arguments(StatusCode.NotFound, "no such thing")]
    [Arguments(StatusCode.PermissionDenied, "not allowed: ü ∑ 😀")]
    public async Task Failed_call_reports_status_message_and_trailers(StatusCode code, string detail)
    {
        var error = await Assert.ThrowsAsync<RpcException>(
            async () => await Client.FailAsync(new FailRequest { StatusCode = (int)code, Detail = detail }));

        await Assert.That(error!.StatusCode).IsEqualTo(code);
        await Assert.That(error.Status.Detail).IsEqualTo(detail);
        await Assert.That(error.Trailers.GetValue("x-failure")).IsEqualTo("deliberate");
    }

    [Test]
    public async Task Server_streaming_call_ends_with_trailers()
    {
        using var call = Client.ServerStream(new StreamRequest { Text = "item", Count = 50 });
        var received = new List<string>();
        await foreach (var message in call.ResponseStream.ReadAllAsync())
        {
            received.Add(message.Text);
        }

        await Assert.That(received).IsEquivalentTo(Enumerable.Range(0, 50).Select(i => $"item {i}"));
        await Assert.That(call.GetStatus().StatusCode).IsEqualTo(StatusCode.OK);
        await Assert.That(call.GetTrailers().GetValue("x-count")).IsEqualTo("50");
    }

    [Test]
    public async Task Duplex_streaming_call_interleaves_and_ends_with_trailers()
    {
        using var call = Client.Duplex();
        for (int i = 0; i < 20; i++)
        {
            await call.RequestStream.WriteAsync(new EchoMessage { Text = $"ping {i}" });
            await Assert.That(await call.ResponseStream.MoveNext(CancellationToken.None)).IsTrue();
            await Assert.That(call.ResponseStream.Current.Text).IsEqualTo($"PING {i}");
        }
        await call.RequestStream.CompleteAsync();
        await Assert.That(await call.ResponseStream.MoveNext(CancellationToken.None)).IsFalse();

        await Assert.That(call.GetStatus().StatusCode).IsEqualTo(StatusCode.OK);
        await Assert.That(call.GetTrailers().GetValue("x-received")).IsEqualTo("20");
    }

    [Test]
    public async Task Concurrent_calls_share_the_http3_connection()
    {
        var calls = Enumerable.Range(0, 25).Select(async i =>
        {
            using var call = Client.UnaryAsync(new EchoMessage { Text = $"call {i}" });
            var response = await call.ResponseAsync;
            return (response.Text, call.GetTrailers().GetValue("x-payload-length"));
        });
        var results = await Task.WhenAll(calls);
        await Assert.That(results.Select(r => r.Text)).IsEquivalentTo(Enumerable.Range(0, 25).Select(i => $"call {i}"));
        await Assert.That(results.All(r => r.Item2 == "0")).IsTrue();
    }

    [Test]
    public async Task Unary_call_over_http2_also_delivers_trailers()
    {
        using var http2 = CreateChannel(pki, server, HttpVersion.Version20);
        using var call = new Echo.EchoClient(http2).UnaryAsync(new EchoMessage { Text = "h2" });
        await Assert.That((await call.ResponseHeadersAsync).GetValue("x-protocol")).IsEqualTo("HTTP/2");
        await call.ResponseAsync;
        await Assert.That(call.GetTrailers().GetValue("x-key-exchange")).IsEqualTo("HQC256");
    }

    public void Dispose() => channel.Dispose();

    private sealed class VersionHandler(Version version) : DelegatingHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            request.Version = version;
            request.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
            return base.SendAsync(request, cancellationToken);
        }
    }
}
