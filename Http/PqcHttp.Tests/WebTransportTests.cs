using System.Buffers;
using System.Diagnostics;
using System.IO.Pipelines;
using System.Net;
using System.Security.Cryptography;
using System.Text;

using PqcHttpClient;

namespace PqcHttp.Tests;

/// <summary>
/// WebTransport sessions from <see cref="PqcTlsHttpClient"/> to Kestrel (draft-02 over HTTP/3, HQC-256, SQIsign
/// level V certificates). Kestrel has no WebTransport datagrams or server-opened bidirectional streams; the Rust
/// tests (tls_shim/tests/ffi.rs) cover those against an h3 server.
/// </summary>
[ClassDataSource<TestPki, TestServer>(Shared = [SharedType.PerTestSession, SharedType.PerTestSession])]
public sealed class WebTransportTests(TestPki pki, TestServer server) : IDisposable
{
    private readonly PqcTlsHttpClient client = CreateClient(pki);

    private static PqcTlsHttpClient CreateClient(TestPki pki)
    {
        var options = new PqcHttpClientOptions();
        options.TrustAnchors.Add(pki.Root);
        return new PqcTlsHttpClient(options);
    }

    private Uri Endpoint => new(server.BaseAddress, "webtransport");

    private Task<PqcWebTransportSession> ConnectAsync(string? testId = null, bool refuse = false)
    {
        var headers = new Dictionary<string, string[]>();
        if (testId is not null)
        {
            headers["x-test-id"] = [testId];
        }
        if (refuse)
        {
            headers["x-refuse"] = ["1"];
        }
        return client.ConnectWebTransportAsync(Endpoint, headers);
    }

    private static async Task<IDuplexPipe> OpenAsync(PqcWebTransportSession session, char mode)
    {
        var stream = await session.OpenBidirectionalStreamAsync();
        await stream.Output.WriteAsync(new[] { (byte)mode });
        return stream;
    }

    private static async Task<byte[]> ReadExactlyAsync(PipeReader reader, int count)
    {
        var result = await reader.ReadAtLeastAsync(count);
        if (result.Buffer.Length < count)
        {
            throw new EndOfStreamException($"Got {result.Buffer.Length} of {count} bytes.");
        }
        var bytes = result.Buffer.Slice(0, count).ToArray();
        reader.AdvanceTo(result.Buffer.GetPosition(count));
        return bytes;
    }

    private static async Task<byte[]> ReadToEndAsync(PipeReader reader)
    {
        var all = new MemoryStream();
        await reader.CopyToAsync(all);
        return all.ToArray();
    }

    [Test]
    public async Task Session_opens_with_draft02_over_its_own_connection()
    {
        await using var session = await ConnectAsync();

        // A client-initiated bidirectional stream (0 unless the CONNECT had to be retried).
        await Assert.That(session.SessionId % 4).IsEqualTo(0);
        await Assert.That(session.ResponseHeaders["sec-webtransport-http3-draft"][0]).IsEqualTo("draft02");

        var stream = await OpenAsync(session, 'E');
        await stream.Output.WriteAsync("hello, webtransport"u8.ToArray());
        await stream.Output.CompleteAsync();
        await Assert.That(Encoding.UTF8.GetString(await ReadToEndAsync(stream.Input))).IsEqualTo("hello, webtransport");
    }

    [Test]
    public async Task Refused_session_reports_the_status()
    {
        var error = await Assert.ThrowsAsync<HttpRequestException>(() => ConnectAsync(refuse: true));
        await Assert.That(error!.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
    }

    [Test]
    public async Task Concurrent_bidirectional_streams_ping_pong_quickly()
    {
        const int Streams = 16, RoundTrips = 250, Size = 64;
        await using var session = await ConnectAsync();
        var watch = Stopwatch.StartNew();
        var lanes = Enumerable.Range(0, Streams).Select(async lane =>
        {
            var stream = await OpenAsync(session, 'E');
            var message = new byte[Size];
            for (int i = 0; i < RoundTrips; i++)
            {
                BitConverter.TryWriteBytes(message, lane);
                BitConverter.TryWriteBytes(message.AsSpan(4), i);
                await stream.Output.WriteAsync(message);
                var echo = await ReadExactlyAsync(stream.Input, Size);
                if (!echo.AsSpan().SequenceEqual(message))
                {
                    throw new InvalidDataException($"Stream {lane}, round trip {i}: wrong echo.");
                }
            }
            await stream.Output.CompleteAsync();
            return (await ReadToEndAsync(stream.Input)).Length;
        });
        var leftovers = await Task.WhenAll(lanes);
        watch.Stop();

        await Assert.That(leftovers.All(l => l == 0)).IsTrue();
        double perSecond = Streams * RoundTrips / watch.Elapsed.TotalSeconds;
        Console.WriteLine($"{Streams * RoundTrips} round trips over {Streams} streams in {watch.ElapsedMilliseconds} ms ({perSecond:F0}/s)");
        await Assert.That(watch.Elapsed).IsLessThan(TimeSpan.FromSeconds(30));
    }

    [Test]
    public async Task Large_payload_streams_both_ways_at_once()
    {
        var payload = new byte[16 * 1024 * 1024];
        Random.Shared.NextBytes(payload);
        await using var session = await ConnectAsync();
        var stream = await OpenAsync(session, 'E');

        var watch = Stopwatch.StartNew();
        var send = Task.Run(async () =>
        {
            for (int offset = 0; offset < payload.Length; offset += 64 * 1024)
            {
                await stream.Output.WriteAsync(payload.AsMemory(offset, Math.Min(64 * 1024, payload.Length - offset)));
            }
            await stream.Output.CompleteAsync();
        });
        var received = await ReadToEndAsync(stream.Input);
        await send;
        watch.Stop();

        await Assert.That(received.Length).IsEqualTo(payload.Length);
        await Assert.That(SHA256.HashData(received)).IsEquivalentTo(SHA256.HashData(payload));
        Console.WriteLine($"16 MiB echoed in {watch.ElapsedMilliseconds} ms ({payload.Length / 1048576.0 / watch.Elapsed.TotalSeconds:F1} MiB/s each way)");
    }

    [Test]
    public async Task Unidirectional_streams_reach_the_server()
    {
        string id = Guid.NewGuid().ToString("n");
        await using var session = await ConnectAsync(id);
        var control = await OpenAsync(session, 'C');
        var expected = new List<string>();
        var sends = Enumerable.Range(0, 6).Select(async i =>
        {
            var data = new byte[1000 * (i + 1) * (i + 1)];
            Random.Shared.NextBytes(data);
            lock (expected)
            {
                expected.Add($"{data.Length} {Convert.ToHexStringLower(SHA256.HashData(data))}");
            }
            var writer = await session.OpenUnidirectionalStreamAsync();
            await writer.WriteAsync(data);
            await writer.CompleteAsync();
        });
        await Task.WhenAll(sends);

        var reports = new List<string>();
        var text = new StringBuilder();
        while (reports.Count < expected.Count)
        {
            var read = control.Input.ReadAsync().AsTask();
            if (await Task.WhenAny(read, Task.Delay(TimeSpan.FromSeconds(20))) != read)
            {
                throw new TimeoutException($"Got {reports.Count} of {expected.Count} reports: {string.Join(", ", reports.Select(r => r.Split(' ')[0]))}; sent {string.Join(", ", expected.Select(r => r.Split(' ')[0]))}; server saw {string.Join(", ", WebTransportEndpoint.Events(id))}");
            }
            var result = await read;
            text.Append(Encoding.ASCII.GetString(result.Buffer));
            control.Input.AdvanceTo(result.Buffer.End);
            reports = text.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries).ToList();
            if (result.IsCompleted)
            {
                break;
            }
        }
        await Assert.That(reports).IsEquivalentTo(expected)
            .Because($"server saw: {string.Join(", ", WebTransportEndpoint.Events(id))}; reports: {string.Join(" | ", reports)}");
    }

    [Test]
    public async Task Closing_the_session_ends_it_on_the_server()
    {
        string id = Guid.NewGuid().ToString("n");
        var session = await ConnectAsync(id);
        var stream = await OpenAsync(session, 'E');
        await stream.Output.WriteAsync("x"u8.ToArray());
        await ReadExactlyAsync(stream.Input, 1);

        await session.DisposeAsync();

        await WebTransportEndpoint.Ended(id).WaitAsync(TimeSpan.FromSeconds(10));
        await Assert.That(async () => await session.OpenBidirectionalStreamAsync()).Throws<ObjectDisposedException>();
    }

    [Test]
    public async Task Server_abort_ends_the_session_on_the_client()
    {
        await using var session = await ConnectAsync();
        await OpenAsync(session, 'X');

        await session.Closed.WaitAsync(TimeSpan.FromSeconds(10));
        await Assert.That(async () => await session.OpenBidirectionalStreamAsync()).Throws<HttpRequestException>();
    }

    public void Dispose() => client.Dispose();
}
