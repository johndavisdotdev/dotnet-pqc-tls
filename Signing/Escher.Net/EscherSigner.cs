using System.Text;

namespace Escher.Net;

/// <summary>Every intermediate value of one signature calculation, useful for debugging interoperability problems.</summary>
public sealed record EscherSignatureDetails(
    string CanonicalRequest,
    string StringToSign,
    string SignedHeaders,
    string Signature,
    string AuthHeaderValue,
    DateTimeOffset Date);

/// <summary>Headers that <see cref="EscherSigner.SignRequest"/> added to the request.</summary>
public sealed record EscherSignResult(
    string AuthHeaderName,
    string AuthHeaderValue,
    string DateHeaderName,
    string DateHeaderValue,
    bool DateHeaderAdded,
    EscherSignatureDetails Details);

/// <summary>
/// Client side of Escher: signs requests (spec §2) and presigns URLs (spec §3).
/// Canonicalization and key derivation are hidden; callers only supply configuration, credentials and the request.
/// </summary>
public sealed class EscherSigner
{
    private static readonly string[] AllowedMethods = ["OPTIONS", "GET", "HEAD", "POST", "PUT", "DELETE", "TRACE", "PATCH", "CONNECT"];

    /// <summary>Default lifetime of a presigned URL: 86400 seconds (spec §3).</summary>
    public static readonly TimeSpan DefaultPresignExpiry = TimeSpan.FromSeconds(86400);

    internal const string UnsignedPayload = "UNSIGNED-PAYLOAD";

    private readonly EscherConfig _config;
    private readonly EscherCredentials _credentials;

    public EscherSigner(EscherConfig config, EscherCredentials credentials)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(credentials);
        config.Validate();
        _config = config.Clone();
        _credentials = credentials;
    }

    public EscherConfig Config => _config.Clone();

    public string AccessKeyId => _credentials.AccessKeyId;

    /// <summary>
    /// Signs <paramref name="request"/> in place: adds the date header when it is missing and appends the auth header.
    /// <c>host</c> and the date header are always signed, in addition to <paramref name="headersToSign"/>.
    /// If the request already carries a date header, its value is used as the signing date.
    /// </summary>
    public EscherSignResult SignRequest(EscherRequest request, IEnumerable<string>? headersToSign = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        ValidateRequest(request.Method, request.Url, request.Body, requireBody: true);
        if (!request.HasHeader("host"))
            throw new EscherException("The host header is missing");

        var dateHeaderName = _config.DateHeaderName;
        var existingDate = request.GetHeader(dateHeaderName);
        DateTimeOffset date;
        string dateValue;
        if (existingDate is not null)
        {
            date = EscherDates.ParseHeaderValue(_config, existingDate);
            dateValue = existingDate;
        }
        else
        {
            date = TruncateToSeconds(_config.TimeProvider.GetUtcNow());
            dateValue = EscherDates.ToHeaderValue(_config, date);
            request.AddHeader(dateHeaderName, dateValue);
        }

        var allHeadersToSign = new List<string> { "host", dateHeaderName.ToLowerInvariant() };
        if (headersToSign is not null)
            allHeadersToSign.AddRange(headersToSign);

        var details = ComputeSignature(request, allHeadersToSign, date);
        request.AddHeader(_config.AuthHeaderName, details.AuthHeaderValue);
        return new EscherSignResult(_config.AuthHeaderName, details.AuthHeaderValue, dateHeaderName, dateValue, existingDate is null, details);
    }

    /// <summary>
    /// Low-level signature calculation over exactly <paramref name="headersToSign"/> at <paramref name="date"/>;
    /// it does not touch the request. Prefer <see cref="SignRequest"/>.
    /// </summary>
    public EscherSignatureDetails ComputeSignature(EscherRequest request, IEnumerable<string> headersToSign, DateTimeOffset date)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(headersToSign);
        return Compute(_config, _config.HashAlgorithm, _config.CredentialScope, _credentials, request.Method, request.Url,
            request.Headers, request.Body is { } body ? body.Span : [], headersToSign, date);
    }

    /// <summary>
    /// Presigns a GET URL (spec §3): appends <c>X-{VendorKey}-Algorithm</c>, <c>-Credentials</c>, <c>-Date</c>,
    /// <c>-Expires</c>, <c>-SignedHeaders</c> and <c>-Signature</c> query parameters. Only the host is signed.
    /// </summary>
    public string PresignUrl(string url, TimeSpan? expires = null) => PresignUrl(new Uri(url, UriKind.Absolute), expires);

    /// <inheritdoc cref="PresignUrl(string, TimeSpan?)"/>
    public string PresignUrl(Uri url, TimeSpan? expires = null)
    {
        ArgumentNullException.ThrowIfNull(url);
        if (!url.IsAbsoluteUri)
            throw new ArgumentException("A presigned URL must be absolute.", nameof(url));
        var expiry = expires ?? DefaultPresignExpiry;
        if (expiry < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(expires), "The expiry must not be negative.");
        if (string.IsNullOrEmpty(_credentials.Secret))
            throw new EscherException("Invalid Escher key");

        var date = TruncateToSeconds(_config.TimeProvider.GetUtcNow());
        var host = HostHeaderValue(url);

        // Work on the original text so the caller's query is preserved byte for byte.
        var original = url.OriginalString;
        var hashIndex = original.IndexOf('#');
        var fragment = hashIndex >= 0 ? original[hashIndex..] : "";
        var builder = new StringBuilder(hashIndex >= 0 ? original[..hashIndex] : original);

        void Append(string name, string value) =>
            builder.Append(builder.ToString().Contains('?') ? '&' : '?')
                .Append(EscherCanonicalizer.UriEncode(_config.QueryParamKey(name)))
                .Append('=')
                .Append(EscherCanonicalizer.UriEncode(value));

        Append("Algorithm", _config.AlgorithmId(_config.HashAlgorithm));
        Append("Credentials", FullCredential(_credentials.AccessKeyId, date, _config.CredentialScope));
        Append("Date", EscherDates.ToLongDate(date));
        Append("Expires", ((long)expiry.TotalSeconds).ToString(System.Globalization.CultureInfo.InvariantCulture));
        Append("SignedHeaders", "host");

        var unsigned = new Uri(builder.ToString(), UriKind.Absolute);
        var details = Compute(_config, _config.HashAlgorithm, _config.CredentialScope, _credentials, "GET", unsigned.PathAndQuery,
            [new("host", host)], Encoding.UTF8.GetBytes(UnsignedPayload), ["host"], date);

        Append("Signature", details.Signature);
        return builder.Append(fragment).ToString();
    }

    // ------------------------------------------------------------------ shared with the authenticator

    internal static EscherSignatureDetails Compute(
        EscherConfig config,
        EscherHashAlgorithm algorithm,
        string credentialScope,
        EscherCredentials credentials,
        string method,
        string url,
        IEnumerable<KeyValuePair<string, string>> headers,
        ReadOnlySpan<byte> body,
        IEnumerable<string> headersToSign,
        DateTimeOffset date,
        string? excludedQueryKey = null)
    {
        if (string.IsNullOrEmpty(credentials.Secret))
            throw new EscherException("Invalid Escher key");

        var canonical = EscherCanonicalizer.CanonicalizeRequest(method, url, headers, body, headersToSign, algorithm,
            out var signedHeaders, excludedQueryKey);

        var algorithmId = config.AlgorithmId(algorithm);
        var shortDate = EscherDates.ToShortDate(date);
        var stringToSign = string.Join('\n',
            algorithmId,
            EscherDates.ToLongDate(date),
            shortDate + "/" + credentialScope,
            EscherCrypto.HexHash(algorithm, canonical));

        var signingKey = EscherCrypto.SigningKey(algorithm, config.AlgoPrefix, credentials.Secret, shortDate, credentialScope);
        var signature = EscherCrypto.Signature(algorithm, signingKey, stringToSign);

        var authHeader = $"{algorithmId} Credential={FullCredential(credentials.AccessKeyId, date, credentialScope)}, SignedHeaders={signedHeaders}, Signature={signature}";
        return new EscherSignatureDetails(canonical, stringToSign, signedHeaders, signature, authHeader, date);
    }

    internal static void ValidateRequest(string method, string url, ReadOnlyMemory<byte>? body, bool requireBody)
    {
        if (!AllowedMethods.Contains(method.ToUpperInvariant()))
            throw new EscherException("The request method is invalid");

        if (requireBody && body is null && method.ToUpperInvariant() is "POST" or "PUT" or "PATCH")
            throw new EscherException($"The request body shouldn't be empty if the request method is {method}");

        if (url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            throw new EscherException("The request url shouldn't contains http or https");
    }

    internal static string FullCredential(string accessKeyId, DateTimeOffset date, string credentialScope) =>
        $"{accessKeyId}/{EscherDates.ToShortDate(date)}/{credentialScope}";

    /// <summary>The Host header value an HTTP client sends for <paramref name="uri"/>: the host, plus the port when it is not the default.</summary>
    public static string HostHeaderValue(Uri uri)
    {
        var host = uri.HostNameType == UriHostNameType.IPv6 ? uri.Host : uri.IdnHost;
        return uri.IsDefaultPort ? host : $"{host}:{uri.Port}";
    }

    private static DateTimeOffset TruncateToSeconds(DateTimeOffset value) =>
        new(value.UtcDateTime.Ticks - value.UtcDateTime.Ticks % TimeSpan.TicksPerSecond, TimeSpan.Zero);
}
