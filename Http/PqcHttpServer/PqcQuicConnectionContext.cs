using System.IO.Pipelines;
using System.Net;

using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core.Features;

using PqcTls.Native;

namespace PqcHttpServer;

/// <summary>A QUIC connection for Kestrel's HTTP/3: streams are accepted and opened through it.</summary>
internal sealed class PqcQuicConnectionContext : MultiplexedConnectionContext, IProtocolErrorCodeFeature, IConnectionIdFeature,
    IConnectionItemsFeature, IConnectionLifetimeFeature, IConnectionEndPointFeature
{
    private readonly NativeQuicConnection connection;
    private readonly FeatureCollection features = new();
    private readonly CancellationTokenSource closed = new();

    public PqcQuicConnectionContext(NativeQuicConnection connection)
    {
        this.connection = connection;
        LocalEndPoint = connection.Info.LocalEndPoint;
        RemoteEndPoint = connection.Info.RemoteEndPoint;
        var tls = new PqcTlsFeatures(connection.Info);
        features.Set<IProtocolErrorCodeFeature>(this);
        features.Set<IConnectionIdFeature>(this);
        features.Set<IConnectionItemsFeature>(this);
        features.Set<IConnectionLifetimeFeature>(this);
        features.Set<IConnectionEndPointFeature>(this);
        features.Set<ITlsConnectionFeature>(tls);
        features.Set<ITlsApplicationProtocolFeature>(tls);
        features.Set<ITlsHandshakeFeature>(tls);
        features.Set<IPqcTlsConnectionFeature>(tls);
        connection.Closed.ContinueWith(t =>
        {
            if (t.Result.Error == PqcTlsError.Closed && t.Result.ApplicationErrorCode != 0 && Error == -1)
            {
                Error = t.Result.ApplicationErrorCode;
            }
            try { closed.Cancel(); } catch (ObjectDisposedException) { }
        }, TaskScheduler.Default);
    }

    public long Error { get; set; } = -1;
    public override string ConnectionId { get; set; } = CorrelationId.Next();
    public override IFeatureCollection Features => features;
    public override IDictionary<object, object?> Items { get; set; } = new ConnectionItems();
    public override CancellationToken ConnectionClosed { get => closed.Token; set => throw new NotSupportedException(); }
    public override EndPoint? LocalEndPoint { get; set; }
    public override EndPoint? RemoteEndPoint { get; set; }

    public override async ValueTask<ConnectionContext?> AcceptAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var stream = await connection.AcceptStreamAsync(cancellationToken).ConfigureAwait(false);
            return stream is null ? null : new PqcQuicStreamContext(this, stream);
        }
        catch (OperationCanceledException)
        {
            return null;
        }
    }

    public override async ValueTask<ConnectionContext> ConnectAsync(IFeatureCollection? features = null, CancellationToken cancellationToken = default)
    {
        var direction = features?.Get<IStreamDirectionFeature>();
        bool bidirectional = direction is null || (direction.CanRead && direction.CanWrite);
        try
        {
            var stream = await connection.OpenStreamAsync(bidirectional, cancellationToken).ConfigureAwait(false);
            return new PqcQuicStreamContext(this, stream);
        }
        catch (PqcTlsException e)
        {
            throw TransportErrors.Map(e);
        }
    }

    public override void Abort() => Abort(new ConnectionAbortedException("The connection was aborted by the application."));

    public override void Abort(ConnectionAbortedException abortReason)
    {
        connection.Close(Error == -1 ? 0x100 /* H3_NO_ERROR */ : Error);
    }

    public override async ValueTask DisposeAsync()
    {
        connection.Dispose();
        try { closed.Cancel(); } catch (ObjectDisposedException) { }
        await Task.Yield();
    }
}

/// <summary>A QUIC stream for Kestrel's HTTP/3.</summary>
internal sealed class PqcQuicStreamContext : ConnectionContext, IStreamDirectionFeature, IStreamIdFeature, IProtocolErrorCodeFeature,
    IStreamAbortFeature, IStreamClosedFeature, IConnectionIdFeature, IConnectionItemsFeature, IConnectionLifetimeFeature,
    IConnectionEndPointFeature, IConnectionTransportFeature, IPersistentStateFeature
{
    private readonly NativeStreamPipe pipe;
    private readonly FeatureCollection features = new();
    private readonly CancellationTokenSource closed = new();
    private readonly TaskCompletionSource inputConsumed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly ConsumerPipeReader input;
    private readonly List<(Action<object?> Callback, object? State)> closedCallbacks = [];
    private bool isClosed;

    public PqcQuicStreamContext(PqcQuicConnectionContext connection, NativeQuicStream stream)
    {
        CanRead = stream.CanRead;
        CanWrite = stream.CanWrite;
        StreamId = stream.StreamId;
        pipe = new NativeStreamPipe(stream.Stream, CanRead, CanWrite, mapError: MapError) { DisposeGracePeriod = TimeSpan.FromSeconds(5) };
        input = new ConsumerPipeReader(pipe.Input, inputConsumed);
        if (!CanRead)
        {
            inputConsumed.TrySetResult();
        }
        Transport = new StreamTransport(input, pipe.Output);
        LocalEndPoint = connection.LocalEndPoint;
        RemoteEndPoint = connection.RemoteEndPoint;
        ConnectionId = connection.ConnectionId + ":" + StreamId;
        features.Set<IStreamDirectionFeature>(this);
        features.Set<IStreamIdFeature>(this);
        features.Set<IProtocolErrorCodeFeature>(this);
        features.Set<IStreamAbortFeature>(this);
        features.Set<IStreamClosedFeature>(this);
        features.Set<IConnectionIdFeature>(this);
        features.Set<IConnectionItemsFeature>(this);
        features.Set<IConnectionLifetimeFeature>(this);
        features.Set<IConnectionEndPointFeature>(this);
        features.Set<IConnectionTransportFeature>(this);
        features.Set<IPersistentStateFeature>(this);
        foreach (var feature in new[] { typeof(ITlsConnectionFeature), typeof(ITlsApplicationProtocolFeature), typeof(ITlsHandshakeFeature), typeof(IPqcTlsConnectionFeature) })
        {
            features[feature] = connection.Features[feature];
        }
        pipe.Start();
        // Like MsQuic: the stream is closed once the application has consumed the receive side (completed Input) and
        // the send side is done; not merely when the FIN has arrived, which would cut off data not yet read.
        _ = Task.WhenAll(inputConsumed.Task, pipe.WriteCompleted).ContinueWith(_ => OnStreamClosed(), TaskScheduler.Default);
    }

    private sealed record StreamTransport(PipeReader Input, PipeWriter Output) : IDuplexPipe;

    /// <summary>The application's view of the receive side: completing it marks the receive side consumed.</summary>
    private sealed class ConsumerPipeReader(PipeReader inner, TaskCompletionSource consumed) : PipeReader
    {
        public override void AdvanceTo(SequencePosition consumed) => inner.AdvanceTo(consumed);
        public override void AdvanceTo(SequencePosition consumed, SequencePosition examined) => inner.AdvanceTo(consumed, examined);
        public override void CancelPendingRead() => inner.CancelPendingRead();
        public override ValueTask<ReadResult> ReadAsync(CancellationToken cancellationToken = default) => inner.ReadAsync(cancellationToken);
        public override bool TryRead(out ReadResult result) => inner.TryRead(out result);

        public override void Complete(Exception? exception = null)
        {
            inner.Complete(exception);
            consumed.TrySetResult();
        }

        public override async ValueTask CompleteAsync(Exception? exception = null)
        {
            await inner.CompleteAsync(exception).ConfigureAwait(false);
            consumed.TrySetResult();
        }
    }

    public bool CanRead { get; }
    public bool CanWrite { get; }
    public long StreamId { get; }

    /// <summary>Kestrel keeps per-stream pooled state here.</summary>
    public IDictionary<object, object?> State { get; } = new Dictionary<object, object?>();
    public long Error { get; set; } = -1;

    public override string ConnectionId { get; set; }
    public override IFeatureCollection Features => features;
    public override IDictionary<object, object?> Items { get; set; } = new ConnectionItems();
    public override IDuplexPipe Transport { get; set; }
    public override CancellationToken ConnectionClosed { get => closed.Token; set => throw new NotSupportedException(); }
    public override EndPoint? LocalEndPoint { get; set; }
    public override EndPoint? RemoteEndPoint { get; set; }

    private Exception MapError(Exception e)
    {
        if (e is PqcTlsException { Error: PqcTlsError.Reset or PqcTlsError.Closed } p && Error == -1)
        {
            Error = p.ApplicationErrorCode;
        }
        return TransportErrors.Map(e);
    }

    private long Code => Error == -1 ? 0x102 /* H3_INTERNAL_ERROR */ : Error;

    public void AbortRead(long errorCode, ConnectionAbortedException abortReason) => pipe.AbortRead(errorCode);

    public void AbortWrite(long errorCode, ConnectionAbortedException abortReason) => pipe.AbortWrite(errorCode);

    public override void Abort(ConnectionAbortedException abortReason)
    {
        if (CanRead)
        {
            pipe.AbortRead(Code);
        }
        if (CanWrite)
        {
            pipe.AbortWrite(Code);
        }
    }

    public void OnClosed(Action<object?> callback, object? state)
    {
        lock (closedCallbacks)
        {
            if (!isClosed)
            {
                closedCallbacks.Add((callback, state));
                return;
            }
        }
        callback(state);
    }

    private void OnStreamClosed()
    {
        List<(Action<object?>, object?)> callbacks;
        lock (closedCallbacks)
        {
            isClosed = true;
            callbacks = [.. closedCallbacks];
            closedCallbacks.Clear();
        }
        try { closed.Cancel(); } catch (ObjectDisposedException) { }
        foreach (var (callback, state) in callbacks)
        {
            callback(state);
        }
    }

    public override async ValueTask DisposeAsync()
    {
        await input.CompleteAsync().ConfigureAwait(false);
        await pipe.Output.CompleteAsync().ConfigureAwait(false);
        await pipe.DisposeAsync().ConfigureAwait(false);
    }
}
