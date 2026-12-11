using System.Diagnostics.CodeAnalysis;

namespace PqcHttpClient;

public sealed class PqcHttpRequest
{
    public PqcHttpRequest()
    {
    }

    [SetsRequiredMembers]
    public PqcHttpRequest(PqcHttpMethod method, Uri endpoint)
    {
        this.Method = method;
        this.Endpoint = endpoint;
    }

    public required PqcHttpMethod Method { get; set; }

    /// <summary>Absolute https URI.</summary>
    public required Uri Endpoint { get; set; }

    /// <summary>The request body, copied while the request is sent. Unless <see cref="Duplex"/>, the body ends with it.</summary>
    public Stream? Body { get; set; }

    public Dictionary<string, string[]> Headers { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Trailers sent after the body (HTTP/2 and HTTP/3; chunked HTTP/1.1).</summary>
    public Dictionary<string, string[]>? Trailers { get; set; }

    /// <summary>The HTTP version; null for the client's default.</summary>
    public PqcHttpVersion? Version { get; set; }

    /// <summary>The version policy; null for the client's default.</summary>
    public PqcHttpVersionPolicy? VersionPolicy { get; set; }

    /// <summary>
    /// Keeps the request body open after <see cref="Body"/> (if any): the caller continues it through
    /// <see cref="PqcHttpResponse.Stream"/>'s Output and completes that to end it. The response headers must arrive
    /// before the body ends, so the server has to respond early.
    /// </summary>
    public bool Duplex { get; set; }
}
