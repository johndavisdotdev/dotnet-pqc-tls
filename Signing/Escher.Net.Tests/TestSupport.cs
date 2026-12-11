namespace Escher.Net.Tests;

/// <summary>A clock frozen at a given instant, optionally moved by tests.</summary>
public sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;

    public override DateTimeOffset GetUtcNow() => Now;

    public void Advance(TimeSpan by) => Now += by;
}

/// <summary>A clock that runs with real time, shifted by a fixed offset (simulates a skewed client or server clock).</summary>
public sealed class OffsetTimeProvider(TimeSpan offset) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => System.GetUtcNow() + offset;
}

internal static class TestKeys
{
    public const string Scope = "eu-vienna/escher-net/escher_request";

    public static readonly EscherCredentials Client = new("client-key", "client-secret-c2VjcmV0");
    public static readonly EscherCredentials Admin = new("admin-key", "admin-secret-YWRtaW4=");
    public static readonly EscherCredentials Unknown = new("unknown-key", "whatever");
}

/// <summary>A read-only stream with no known length, so HttpClient cannot send a Content-Length header.</summary>
public sealed class NonSeekableStream(byte[] data) : Stream
{
    private readonly MemoryStream _inner = new(data);
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
