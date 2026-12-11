namespace Escher.Net;

/// <summary>
/// <see cref="DelegatingHandler"/> that Escher-signs every outgoing <see cref="HttpRequestMessage"/>.
/// <code>
/// services.AddHttpClient("api").AddHttpMessageHandler(() => new EscherSigningHandler(signer));
/// </code>
/// The handler pins the Host header and collapses every signed multi-valued header into the single line HttpClient
/// would send anyway, so the signature covers exactly what goes on the wire.
/// </summary>
public sealed class EscherSigningHandler : DelegatingHandler
{
    private static readonly HttpRequestOptionsKey<bool> DateAddedKey = new("Escher.Net.DateHeaderAdded");

    private readonly EscherSigner _signer;
    private readonly string[] _headersToSign;

    /// <param name="signer">Signer holding the configuration and credentials.</param>
    /// <param name="headersToSign">Headers to sign in addition to host and the date header, e.g. <c>content-type</c>.</param>
    public EscherSigningHandler(EscherSigner signer, IEnumerable<string>? headersToSign = null)
    {
        ArgumentNullException.ThrowIfNull(signer);
        _signer = signer;
        _headersToSign = headersToSign?.Select(h => h.Trim().ToLowerInvariant()).Distinct().ToArray() ?? [];
    }

    /// <param name="signer">Signer holding the configuration and credentials.</param>
    /// <param name="innerHandler">Handler to forward the signed request to, for use outside IHttpClientFactory.</param>
    /// <param name="headersToSign">Headers to sign in addition to host and the date header.</param>
    public EscherSigningHandler(EscherSigner signer, HttpMessageHandler innerHandler, IEnumerable<string>? headersToSign = null)
        : this(signer, headersToSign)
    {
        InnerHandler = innerHandler;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        await SignAsync(request, cancellationToken).ConfigureAwait(false);
        return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
    }

    protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        SignAsync(request, cancellationToken).GetAwaiter().GetResult();
        return base.Send(request, cancellationToken);
    }

    /// <summary>Signs <paramref name="request"/> in place without sending it.</summary>
    public async Task SignAsync(HttpRequestMessage request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var uri = request.RequestUri ?? throw new InvalidOperationException("The request has no RequestUri.");
        if (!uri.IsAbsoluteUri)
            throw new InvalidOperationException("The request URI must be absolute when it reaches the Escher signing handler.");

        var config = _signer.Config;

        // Drop signature headers from a previous attempt (e.g. a retry policy re-sending the same message),
        // so a retry gets a fresh date instead of an ageing one.
        request.Headers.Remove(config.AuthHeaderName);
        if (request.Options.TryGetValue(DateAddedKey, out var dateAdded) && dateAdded)
            request.Headers.Remove(config.DateHeaderName);

        // Buffer the body: it is hashed now and must still be sendable afterwards.
        byte[] body = [];
        if (request.Content is { } content)
        {
            body = await content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
            _ = content.Headers.ContentLength; // materializes the computed Content-Length so it can be signed
        }

        request.Headers.Host ??= EscherSigner.HostHeaderValue(uri);

        var signedNames = new HashSet<string>(_headersToSign, StringComparer.OrdinalIgnoreCase) { "host", config.DateHeaderName };
        var headers = new List<KeyValuePair<string, string>>();
        CollectHeaders(request.Headers, signedNames, headers);
        if (request.Content is not null)
            CollectHeaders(request.Content.Headers, signedNames, headers);

        var escherRequest = new EscherRequest(request.Method.Method, uri.PathAndQuery, headers, body);
        var result = _signer.SignRequest(escherRequest, _headersToSign);

        if (result.DateHeaderAdded)
        {
            request.Headers.TryAddWithoutValidation(result.DateHeaderName, result.DateHeaderValue);
            request.Options.Set(DateAddedKey, true);
        }
        request.Headers.TryAddWithoutValidation(result.AuthHeaderName, result.AuthHeaderValue);
    }

    private static void CollectHeaders(System.Net.Http.Headers.HttpHeaders source, HashSet<string> signedNames,
        List<KeyValuePair<string, string>> target)
    {
        var collapse = new List<(string Name, string Value)>();
        foreach (var (name, values) in source.NonValidated)
        {
            if (values.Count > 1 && signedNames.Contains(name))
            {
                // HttpClient writes multiple values as one line joined with the header's separator; sign that line.
                var joined = values.ToString();
                collapse.Add((name, joined));
                target.Add(new(name, joined));
                continue;
            }
            foreach (var value in values)
                target.Add(new(name, value));
        }
        foreach (var (name, value) in collapse)
        {
            source.Remove(name);
            source.TryAddWithoutValidation(name, value);
        }
    }
}
