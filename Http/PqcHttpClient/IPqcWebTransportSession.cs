using System.IO.Pipelines;

namespace PqcHttpClient;

public interface IPqcWebTransportSession : IAsyncDisposable
{
    ValueTask<IDuplexPipe> OpenBidirectionalStreamAsync(CancellationToken ct = default);
    ValueTask<PipeWriter>  OpenUnidirectionalStreamAsync(CancellationToken ct = default);
    IAsyncEnumerable<IDuplexPipe> AcceptBidirectionalStreamsAsync(CancellationToken ct = default);
    ValueTask SendDatagramAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default);
    IAsyncEnumerable<ReadOnlyMemory<byte>> ReceiveDatagramsAsync(CancellationToken ct = default);
}
