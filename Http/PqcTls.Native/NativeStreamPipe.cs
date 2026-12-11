using System.Buffers;
using System.IO.Pipelines;

namespace PqcTls.Native;

/// <summary>
/// Adapts a <see cref="NativeStream"/> to <see cref="IDuplexPipe"/> with two pumps: native reads fill
/// <see cref="Input"/>; what is written to <see cref="Output"/> is written natively, and completing
/// <see cref="Output"/> finishes the write side (completing it with an exception aborts it).
/// </summary>
public sealed class NativeStreamPipe : IDuplexPipe, IAsyncDisposable
{
    private readonly NativeStream stream;
    private readonly Pipe input;
    private readonly Pipe output;
    private readonly Func<Exception, Exception> mapError;
    private readonly long abortCode;
    private readonly CancellationTokenSource stop = new();
    private Task readPump = Task.CompletedTask;
    private Task writePump = Task.CompletedTask;
    private int started;

    /// <param name="stream">The native stream; disposed with this pipe.</param>
    /// <param name="canRead">False for a write-only stream: <see cref="Input"/> completes at once.</param>
    /// <param name="canWrite">False for a read-only stream: <see cref="Output"/> rejects writes.</param>
    /// <param name="abortCode">The code used when a side is abandoned (QUIC STOP_SENDING / RESET_STREAM).</param>
    /// <param name="mapError">Maps native failures to the exceptions consumers expect.</param>
    public NativeStreamPipe(NativeStream stream, bool canRead = true, bool canWrite = true, long abortCode = 0,
        Func<Exception, Exception>? mapError = null, PipeOptions? options = null)
    {
        this.stream = stream;
        this.abortCode = abortCode;
        this.mapError = mapError ?? (e => e);
        CanRead = canRead;
        CanWrite = canWrite;
        options ??= new PipeOptions(useSynchronizationContext: false);
        input = new Pipe(options);
        output = new Pipe(options);
    }

    public bool CanRead { get; }
    public bool CanWrite { get; }

    public NativeStream Stream => stream;

    public PipeReader Input => input.Reader;
    public PipeWriter Output => output.Writer;

    /// <summary>Supplies trailers when <see cref="Output"/> completes (HTTP request bodies).</summary>
    public Func<IEnumerable<KeyValuePair<string, string[]>>?>? TrailersProvider { get; set; }

    /// <summary>Completes when the read side has ended (end of stream, error or abort).</summary>
    public Task ReadCompleted => readPump;

    /// <summary>Completes when the write side has ended (finished, error or abort).</summary>
    public Task WriteCompleted => writePump;

    /// <summary>The first failure of either side, if any; mapped.</summary>
    public Exception? Error { get; private set; }

    public void Start()
    {
        if (Interlocked.Exchange(ref started, 1) != 0)
        {
            return;
        }
        if (CanRead)
        {
            readPump = Task.Run(ReadPumpAsync);
        }
        else
        {
            input.Writer.Complete();
        }
        if (CanWrite)
        {
            writePump = Task.Run(WritePumpAsync);
        }
        else
        {
            output.Reader.Complete();
        }
    }

    private async Task ReadPumpAsync()
    {
        var writer = input.Writer;
        try
        {
            while (true)
            {
                var memory = writer.GetMemory(16 * 1024);
                int read = await stream.ReadAsync(memory).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }
                writer.Advance(read);
                var flush = await writer.FlushAsync().ConfigureAwait(false);
                if (flush.IsCompleted || flush.IsCanceled)
                {
                    // The consumer stopped reading.
                    stream.AbortRead(abortCode);
                    break;
                }
            }
            await writer.CompleteAsync().ConfigureAwait(false);
        }
        catch (Exception e)
        {
            var mapped = mapError(e);
            Error ??= mapped;
            await writer.CompleteAsync(mapped).ConfigureAwait(false);
        }
    }

    private async Task WritePumpAsync()
    {
        var reader = output.Reader;
        try
        {
            while (true)
            {
                var result = await reader.ReadAsync(stop.Token).ConfigureAwait(false);
                if (result.IsCanceled)
                {
                    stream.AbortWrite(abortCode);
                    break;
                }
                foreach (var segment in result.Buffer)
                {
                    await stream.WriteAsync(segment).ConfigureAwait(false);
                }
                reader.AdvanceTo(result.Buffer.End);
                if (result.IsCompleted)
                {
                    await stream.FinishAsync(TrailersProvider?.Invoke()).ConfigureAwait(false);
                    break;
                }
            }
            await reader.CompleteAsync().ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            stream.AbortWrite(abortCode);
            await reader.CompleteAsync().ConfigureAwait(false);
        }
        catch (Exception e)
        {
            // Either the producer completed Output with an error (abort the stream), or the native write failed.
            stream.AbortWrite(abortCode);
            if (e is PqcTlsException)
            {
                var mapped = mapError(e);
                Error ??= mapped;
                await reader.CompleteAsync(mapped).ConfigureAwait(false);
            }
            else
            {
                await reader.CompleteAsync(e).ConfigureAwait(false);
            }
        }
    }

    /// <summary>Abandons both sides with <paramref name="code"/>; pending reads and writes fail.</summary>
    public void Abort(long code)
    {
        stream.AbortRead(code);
        stream.AbortWrite(code);
        stop.Cancel();
    }

    public void AbortRead(long code) => stream.AbortRead(code);

    public void AbortWrite(long code)
    {
        stream.AbortWrite(code);
        stop.Cancel();
    }

    /// <summary>
    /// How long <see cref="DisposeAsync"/> lets the write side finish (a completed <see cref="Output"/> being flushed
    /// and closed) before aborting it.
    /// </summary>
    public TimeSpan DisposeGracePeriod { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>Waits for both pumps, aborting whatever is still running, and releases the native stream.</summary>
    public async ValueTask DisposeAsync()
    {
        if (!readPump.IsCompleted)
        {
            stream.AbortRead(abortCode);
        }
        if (!writePump.IsCompleted && DisposeGracePeriod > TimeSpan.Zero)
        {
            await Task.WhenAny(writePump, Task.Delay(DisposeGracePeriod)).ConfigureAwait(false);
        }
        if (!writePump.IsCompleted)
        {
            stop.Cancel();
        }
        try
        {
            await Task.WhenAll(readPump, writePump).ConfigureAwait(false);
        }
        catch
        {
            // Pumps report failures through the pipes.
        }
        stream.Dispose();
        stop.Dispose();
    }
}
