namespace Escher.Net;

/// <summary>
/// Transport-neutral view of an HTTP request: everything Escher needs to canonicalize it.
/// Adapters exist for <see cref="HttpRequestMessage"/> (<see cref="EscherSigningHandler"/>) and ASP.NET Core (Escher.Net.Server).
/// </summary>
public sealed class EscherRequest
{
    /// <param name="method">HTTP method, e.g. <c>GET</c>.</param>
    /// <param name="url">Origin-form request target: the path plus an optional query, e.g. <c>/path?x=1</c>. Never an absolute URL.</param>
    /// <param name="headers">Headers in wire order. Repeat a name to represent repeated header lines.</param>
    /// <param name="body">The payload. <see langword="null"/> means "no body supplied", which POST/PUT/PATCH refuse to sign.</param>
    public EscherRequest(string method, string url, IEnumerable<KeyValuePair<string, string>>? headers = null, ReadOnlyMemory<byte>? body = null)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(url);
        Method = method;
        Url = url;
        Headers = headers is null ? [] : [.. headers];
        Body = body;
    }

    public string Method { get; }

    public string Url { get; }

    public List<KeyValuePair<string, string>> Headers { get; }

    public ReadOnlyMemory<byte>? Body { get; set; }

    /// <summary>First value of a header, matched case-insensitively.</summary>
    public string? GetHeader(string name)
    {
        foreach (var (key, value) in Headers)
        {
            if (string.Equals(key.Trim(), name, StringComparison.OrdinalIgnoreCase))
                return value;
        }
        return null;
    }

    public bool HasHeader(string name) => GetHeader(name) is not null;

    public void AddHeader(string name, string value) => Headers.Add(new(name, value));
}
