using System.Buffers;
using System.Collections.Concurrent;
using System.IO.Pipelines;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;

using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

// Kestrel's WebTransport is a preview API (and behind an AppContext switch); these tests use it deliberately.
#pragma warning disable CA2252

namespace PqcHttp.Tests;

/// <summary>
/// The server side of the WebTransport tests, on Kestrel's (experimental, draft-02) WebTransport. Each bidirectional
/// stream starts with a mode byte: 'E' echoes the rest of the stream, 'C' is a control stream that receives a line
/// "&lt;length&gt; &lt;sha256&gt;" per unidirectional stream, 'X' aborts the session. A request header x-test-id
/// names the session for <see cref="Ended"/>; x-refuse makes the server answer 403.
/// </summary>
public static class WebTransportEndpoint
{
    public const int AbortCode = 42;

    private static readonly ConcurrentDictionary<string, TaskCompletionSource> ended = new();

    private static readonly ConcurrentDictionary<string, ConcurrentQueue<string>> events = new();

    /// <summary>What the server saw of the session named <paramref name="testId"/> (for diagnostics).</summary>
    public static ConcurrentQueue<string> Events(string testId) => events.GetOrAdd(testId, _ => new());

    /// <summary>Completes when the server has seen the session named <paramref name="testId"/> end.</summary>
    public static Task Ended(string testId) => ended.GetOrAdd(testId, _ => new(TaskCreationOptions.RunContinuationsAsynchronously)).Task;

    public static async Task HandleAsync(HttpContext context)
    {
        var feature = context.Features.Get<IHttpWebTransportFeature>();
        if (feature is not { IsWebTransportRequest: true })
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }
        if (context.Request.Headers.ContainsKey("x-refuse"))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }
        string testId = context.Request.Headers["x-test-id"].ToString();
        var session = await feature.AcceptAsync(context.RequestAborted);

        var uniReports = Channel.CreateUnbounded<string>();
        var handlers = new List<Task>();
        try
        {
            while (await session.AcceptStreamAsync(context.RequestAborted) is { } stream)
            {
                var direction = stream.Features.GetRequiredFeature<IStreamDirectionFeature>();
                Events(testId).Enqueue($"{(direction.CanWrite ? "bidi" : "uni")} {stream.ConnectionId}");
                handlers.Add(direction.CanWrite
                    ? HandleBidirectionalAsync(session, stream, uniReports.Reader)
                    : HandleUnidirectionalAsync(stream, uniReports.Writer));
            }
        }
        catch (Exception e) when (context.RequestAborted.IsCancellationRequested || e is ConnectionAbortedException)
        {
            Events(testId).Enqueue($"session ended: {e.GetType().Name}: {e.Message}");
        }
        finally
        {
            Events(testId).Enqueue("accept loop done");
            uniReports.Writer.TryComplete();
            try
            {
                await Task.WhenAll(handlers).WaitAsync(TimeSpan.FromSeconds(5));
            }
            catch
            {
                // Streams die with the session.
            }
            if (testId.Length > 0)
            {
                ended.GetOrAdd(testId, _ => new(TaskCreationOptions.RunContinuationsAsynchronously)).TrySetResult();
            }
        }
    }

    private static async Task HandleBidirectionalAsync(IWebTransportSession session, ConnectionContext stream, ChannelReader<string> uniReports)
    {
        var input = stream.Transport.Input;
        var output = stream.Transport.Output;
        try
        {
            var first = await input.ReadAtLeastAsync(1);
            if (first.Buffer.IsEmpty)
            {
                return;
            }
            byte mode = first.Buffer.FirstSpan[0];
            input.AdvanceTo(first.Buffer.GetPosition(1));
            switch (mode)
            {
                case (byte)'E':
                    while (true)
                    {
                        var result = await input.ReadAsync();
                        foreach (var segment in result.Buffer)
                        {
                            await output.WriteAsync(segment);
                        }
                        input.AdvanceTo(result.Buffer.End);
                        if (result.IsCompleted)
                        {
                            break;
                        }
                    }
                    break;
                case (byte)'C':
                    await foreach (var report in uniReports.ReadAllAsync())
                    {
                        await output.WriteAsync(Encoding.ASCII.GetBytes(report + "\n"));
                    }
                    break;
                case (byte)'X':
                    session.Abort(AbortCode);
                    return;
            }
            await output.CompleteAsync();
            await input.CompleteAsync();
        }
        catch (Exception e)
        {
            await output.CompleteAsync(e);
            await input.CompleteAsync(e);
        }
        finally
        {
            await stream.DisposeAsync();
        }
    }

    private static async Task HandleUnidirectionalAsync(ConnectionContext stream, ChannelWriter<string> reports)
    {
        var input = stream.Transport.Input;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        long length = 0;
        try
        {
            while (true)
            {
                var result = await input.ReadAsync();
                foreach (var segment in result.Buffer)
                {
                    hash.AppendData(segment.Span);
                    length += segment.Length;
                }
                input.AdvanceTo(result.Buffer.End);
                if (result.IsCompleted)
                {
                    break;
                }
            }
            await reports.WriteAsync($"{length} {Convert.ToHexStringLower(hash.GetHashAndReset())}");
        }
        catch (Exception e)
        {
            await reports.WriteAsync($"error {e.GetType().Name}: {e.Message}");
        }
        finally
        {
            await input.CompleteAsync();
            await stream.DisposeAsync();
        }
    }
}
