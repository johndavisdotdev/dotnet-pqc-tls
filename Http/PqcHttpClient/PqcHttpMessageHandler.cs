using System.IO.Pipelines;
using System.Net;

namespace PqcHttpClient;

/// <summary>
/// Adapts <see cref="IPqcHttpClient"/> to <see cref="HttpMessageHandler"/>, for <see cref="HttpClient"/> and libraries
/// built on it (Grpc.Net.Client: <c>GrpcChannel.ForAddress(uri, new() { HttpHandler = new PqcHttpMessageHandler(client) })</c>).
/// Request content streams while the response is read, and response trailers reach
/// <see cref="HttpResponseMessage.TrailingHeaders"/> once the body has been read to the end.
/// </summary>
public sealed class PqcHttpMessageHandler(IPqcHttpClient client, bool disposeClient = false) : HttpMessageHandler
{
    /// <summary>Hop-by-hop headers, which HTTP/2 and HTTP/3 forbid; the native layer sets framing headers itself.</summary>
    private static readonly HashSet<string> Excluded = new(StringComparer.OrdinalIgnoreCase)
    {
        "Host", "Connection", "Keep-Alive", "Proxy-Connection", "Transfer-Encoding", "Upgrade", "Content-Length",
    };

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request.RequestUri);
        if (!Enum.TryParse<PqcHttpMethod>(request.Method.Method, ignoreCase: false, out var method))
        {
            throw new NotSupportedException($"The method {request.Method} is not supported.");
        }

        var pqcRequest = new PqcHttpRequest(method, request.RequestUri)
        {
            Version = request.Version.Major switch { >= 3 => PqcHttpVersion.Http3, 2 => PqcHttpVersion.Http2, _ => PqcHttpVersion.Http11 },
            VersionPolicy = request.VersionPolicy switch
            {
                HttpVersionPolicy.RequestVersionExact => PqcHttpVersionPolicy.Exact,
                HttpVersionPolicy.RequestVersionOrHigher => PqcHttpVersionPolicy.OrHigher,
                _ => PqcHttpVersionPolicy.OrLower,
            },
        };
        AddHeaders(pqcRequest.Headers, request.Headers);

        Task? serialize = null;
        if (request.Content is { } content)
        {
            AddHeaders(pqcRequest.Headers, content.Headers);
            if (content.Headers.ContentLength is { } length)
            {
                pqcRequest.Headers["Content-Length"] = [length.ToString(System.Globalization.CultureInfo.InvariantCulture)];
            }
            // Serialized while the request is in flight: streaming calls write as they go.
            var body = new Pipe(new PipeOptions(pauseWriterThreshold: 0));
            pqcRequest.Body = body.Reader.AsStream();
            serialize = SerializeAsync(content, body.Writer, cancellationToken);
        }

        var response = await client.SendAsync(pqcRequest, cancellationToken).ConfigureAwait(false);
        var message = new HttpResponseMessage((HttpStatusCode)response.StatusCode)
        {
            RequestMessage = request,
            Version = response.Version switch { PqcHttpVersion.Http3 => HttpVersion.Version30, PqcHttpVersion.Http2 => HttpVersion.Version20, _ => HttpVersion.Version11 },
        };
        message.Content = new StreamContent(new ResponseBodyStream(response, message, serialize));
        foreach (var (name, values) in response.Headers)
        {
            if (!message.Headers.TryAddWithoutValidation(name, values))
            {
                message.Content.Headers.TryAddWithoutValidation(name, values);
            }
        }
        return message;
    }

    private static void AddHeaders(Dictionary<string, string[]> target, System.Net.Http.Headers.HttpHeaders headers)
    {
        foreach (var (name, values) in headers.NonValidated)
        {
            if (!Excluded.Contains(name))
            {
                target[name] = [.. values];
            }
        }
    }

    private static async Task SerializeAsync(HttpContent content, PipeWriter writer, CancellationToken cancellationToken)
    {
        await Task.Yield();
        try
        {
            await content.CopyToAsync(writer.AsStream(leaveOpen: true), cancellationToken).ConfigureAwait(false);
            await writer.CompleteAsync().ConfigureAwait(false);
        }
        catch (Exception e)
        {
            await writer.CompleteAsync(e).ConfigureAwait(false);
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && disposeClient && client is IDisposable disposable)
        {
            disposable.Dispose();
        }
        base.Dispose(disposing);
    }

    /// <summary>The response body; at its end, copies the trailers into the message. Disposing releases the exchange.</summary>
    private sealed class ResponseBodyStream(PqcHttpResponse response, HttpResponseMessage message, Task? serialize) : Stream
    {
        private readonly Stream body = response.Stream.Input.AsStream();
        private int ended;
        private int disposed;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int read = await body.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0 && buffer.Length > 0 && Interlocked.Exchange(ref ended, 1) == 0)
            {
                if (await response.Trailers.ConfigureAwait(false) is { } trailers)
                {
                    foreach (var (name, values) in trailers)
                    {
                        message.TrailingHeaders.TryAddWithoutValidation(name, values);
                    }
                }
            }
            return read;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count) =>
            ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask DisposeAsync()
        {
            await ReleaseAsync().ConfigureAwait(false);
            GC.SuppressFinalize(this);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                ReleaseAsync().AsTask().GetAwaiter().GetResult();
            }
            base.Dispose(disposing);
        }

        private async ValueTask ReleaseAsync()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0)
            {
                return;
            }
            await response.DisposeAsync().ConfigureAwait(false);
            if (serialize is not null)
            {
                try
                {
                    await serialize.ConfigureAwait(false);
                }
                catch
                {
                    // The request was abandoned with the response.
                }
            }
        }
    }
}
