using System.IO.Pipelines;
using System.Net;

using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core.Features;

using PqcTls.Native;

namespace PqcHttpServer;

/// <summary>Maps native stream failures to the exceptions Kestrel expects from a transport.</summary>
internal static class TransportErrors
{
    public static Exception Map(Exception e) => e switch
    {
        PqcTlsException { Error: PqcTlsError.Aborted } p => new ConnectionAbortedException(p.Message, p),
        PqcTlsException p => new ConnectionResetException(p.Message, p),
        _ => e,
    };
}

/// <summary>A TLS-over-TCP connection: Kestrel parses HTTP/1.1 or HTTP/2 from the decrypted bytes.</summary>
internal sealed class PqcConnectionContext : ConnectionContext, IConnectionIdFeature, IConnectionTransportFeature, IConnectionItemsFeature,
    IConnectionLifetimeFeature, IConnectionEndPointFeature
{
    private readonly NativeStreamPipe pipe;
    private readonly CancellationTokenSource closed = new();
    private readonly FeatureCollection features = new();

    public PqcConnectionContext(NativeStream stream, TlsConnectionInfo info)
    {
        pipe = new NativeStreamPipe(stream, mapError: TransportErrors.Map);
        Transport = pipe;
        LocalEndPoint = info.LocalEndPoint;
        RemoteEndPoint = info.RemoteEndPoint;
        var tls = new PqcTlsFeatures(info);
        features.Set<IConnectionIdFeature>(this);
        features.Set<IConnectionTransportFeature>(this);
        features.Set<IConnectionItemsFeature>(this);
        features.Set<IConnectionLifetimeFeature>(this);
        features.Set<IConnectionEndPointFeature>(this);
        features.Set<ITlsConnectionFeature>(tls);
        features.Set<ITlsApplicationProtocolFeature>(tls);
        features.Set<ITlsHandshakeFeature>(tls);
        features.Set<IPqcTlsConnectionFeature>(tls);
        pipe.Start();
        _ = Task.WhenAll(pipe.ReadCompleted, pipe.WriteCompleted).ContinueWith(_ => Close(), TaskScheduler.Default);
    }

    public override string ConnectionId { get; set; } = CorrelationId.Next();
    public override IFeatureCollection Features => features;
    public override IDictionary<object, object?> Items { get; set; } = new ConnectionItems();
    public override IDuplexPipe Transport { get; set; }
    public override CancellationToken ConnectionClosed { get => closed.Token; set => throw new NotSupportedException(); }
    public override EndPoint? LocalEndPoint { get; set; }
    public override EndPoint? RemoteEndPoint { get; set; }

    private void Close()
    {
        try { closed.Cancel(); } catch (ObjectDisposedException) { }
    }

    public override void Abort(ConnectionAbortedException abortReason)
    {
        pipe.Abort(0);
        Close();
    }

    public override async ValueTask DisposeAsync()
    {
        await pipe.Input.CompleteAsync().ConfigureAwait(false);
        await pipe.Output.CompleteAsync().ConfigureAwait(false);
        await pipe.DisposeAsync().ConfigureAwait(false);
        Close();
        closed.Dispose();
    }
}

internal static class CorrelationId
{
    private static long next = DateTime.UtcNow.Ticks;

    public static string Next() => "pqc-" + Interlocked.Increment(ref next).ToString("x");
}
