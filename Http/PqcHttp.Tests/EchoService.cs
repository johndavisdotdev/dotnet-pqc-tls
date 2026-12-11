using Grpc.Core;

using PqcHttp.Tests.Grpc;

using PqcHttpServer;

namespace PqcHttp.Tests;

public sealed class EchoService : Echo.EchoBase
{
    public override async Task<EchoMessage> Unary(EchoMessage request, ServerCallContext context)
    {
        // Response headers, then trailers on top of grpc-status.
        await context.WriteResponseHeadersAsync(new Metadata { { "x-protocol", context.GetHttpContext().Request.Protocol } });
        var tls = context.GetHttpContext().Features.Get<IPqcTlsConnectionFeature>();
        context.ResponseTrailers.Add("x-key-exchange", tls?.KeyExchangeGroup ?? "none");
        context.ResponseTrailers.Add("x-payload-length", request.Payload.Length.ToString());
        context.ResponseTrailers.Add("x-binary-bin", new byte[] { 0, 1, 2, 0xfe, 0xff });
        return new EchoMessage { Text = request.Text, Payload = request.Payload };
    }

    public override async Task ServerStream(StreamRequest request, IServerStreamWriter<EchoMessage> responseStream, ServerCallContext context)
    {
        for (int i = 0; i < request.Count; i++)
        {
            await responseStream.WriteAsync(new EchoMessage { Text = $"{request.Text} {i}" });
        }
        context.ResponseTrailers.Add("x-count", request.Count.ToString());
    }

    public override async Task Duplex(IAsyncStreamReader<EchoMessage> requestStream, IServerStreamWriter<EchoMessage> responseStream, ServerCallContext context)
    {
        int count = 0;
        await foreach (var message in requestStream.ReadAllAsync())
        {
            count++;
            await responseStream.WriteAsync(new EchoMessage { Text = message.Text.ToUpperInvariant(), Payload = message.Payload });
        }
        context.ResponseTrailers.Add("x-received", count.ToString());
    }

    public override Task<EchoMessage> Fail(FailRequest request, ServerCallContext context) =>
        throw new RpcException(new Status((StatusCode)request.StatusCode, request.Detail), new Metadata { { "x-failure", "deliberate" } });
}
