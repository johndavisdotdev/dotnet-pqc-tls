using System.Collections.Concurrent;
using System.Text;
using System.Text.RegularExpressions;

namespace Escher.Net;

/// <summary>Outcome of a successful authentication.</summary>
public sealed record EscherAuthenticationResult(
    string AccessKeyId,
    DateTimeOffset RequestDate,
    EscherHashAlgorithm HashAlgorithm,
    IReadOnlyList<string> SignedHeaders,
    bool IsPresignedUrl);

/// <summary>
/// Server side of Escher: verifies a signed request or presigned URL. Transport-neutral; Escher.Net.Server wraps it
/// in an ASP.NET Core authentication handler. Error messages match the shared Escher test suite.
/// </summary>
public sealed class EscherAuthenticator
{
    private const string CredentialPattern = @"([A-Za-z0-9\-_]+)/([0-9]{8})/([A-Za-z0-9\-_ /]+)";
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);
    private static readonly ConcurrentDictionary<string, (Regex Header, Regex Algorithm)> RegexCache = new(StringComparer.Ordinal);
    private static readonly Regex CredentialRegex = new($"^{CredentialPattern}\\z", RegexOptions.CultureInvariant, RegexTimeout);

    private readonly EscherConfig _config;
    private readonly IEscherKeyStore _keyStore;
    private readonly Regex _authHeaderRegex;
    private readonly Regex _algorithmRegex;

    public EscherAuthenticator(EscherConfig config, IEscherKeyStore keyStore)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(keyStore);
        config.Validate();
        _config = config.Clone();
        _keyStore = keyStore;
        (_authHeaderRegex, _algorithmRegex) = RegexCache.GetOrAdd(_config.AlgoPrefix, static prefix =>
        {
            var algo = Regex.Escape(prefix) + @"-HMAC-([A-Za-z0-9,]+)";
            return (
                new Regex($"^{algo} Credential={CredentialPattern}, SignedHeaders=([A-Za-z\\-;]+), Signature=([0-9a-f]+)\\z",
                    RegexOptions.CultureInvariant, RegexTimeout),
                new Regex($"^{algo}\\z", RegexOptions.CultureInvariant, RegexTimeout));
        });
    }

    /// <summary>Whether presigned URLs (signature in the query string) are accepted. Default: true.</summary>
    public bool AllowPresignedUrls { get; init; } = true;

    /// <summary>Returns <see langword="true"/> if the request carries Escher credentials this authenticator would examine.</summary>
    public bool HasCredentials(EscherRequest request) =>
        request.HasHeader(_config.AuthHeaderName) || IsPresigned(request.Method, request.Url);

    /// <summary>Verifies <paramref name="request"/> and returns the authenticated key; throws <see cref="EscherException"/> otherwise.</summary>
    /// <param name="request">The received request, including its body.</param>
    /// <param name="mandatorySignedHeaders">Extra headers that must be covered by the signature, besides host and the date header.</param>
    /// <param name="cancellationToken">Cancels the key store lookup.</param>
    public async ValueTask<EscherAuthenticationResult> AuthenticateAsync(
        EscherRequest request,
        IEnumerable<string>? mandatorySignedHeaders = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var now = _config.TimeProvider.GetUtcNow();

        EscherSigner.ValidateRequest(request.Method, request.Url, request.Body, requireBody: false);

        var presigned = IsPresigned(request.Method, request.Url);
        var parts = presigned ? ParseFromQuery(request.Url) : ParseFromHeaders(request);

        var host = request.GetHeader("host");
        if (host is null)
            throw new EscherException("The host header is missing");

        // Mandatory headers: caller supplied ones first, then host, then (for header auth) the date header.
        var required = new List<string>();
        if (mandatorySignedHeaders is not null)
            required.AddRange(mandatorySignedHeaders);
        required.Add("host");
        if (!presigned)
            required.Add(_config.DateHeaderName.ToLowerInvariant());
        foreach (var header in required)
        {
            if (!parts.SignedHeaders.Contains(header.ToLowerInvariant(), StringComparer.Ordinal))
                throw new EscherException($"The {header} header is not signed");
        }

        if (!EscherCrypto.FixedTimeEquals(parts.CredentialScope, _config.CredentialScope))
            throw new EscherException("Invalid Credential Scope");

        if (!EscherCrypto.TryParseName(parts.Algorithm, out var algorithm))
            throw new EscherException("Invalid hash algorithm, only SHA256 and SHA512 are allowed");

        if (!EscherCrypto.FixedTimeEquals(parts.ShortDate, EscherDates.ToShortDate(parts.Date)))
            throw new EscherException("Invalid date in authorization header, it should equal with date header");

        // requestDate - skew <= now < requestDate + expires + skew
        var earliest = parts.Date - _config.ClockSkew;
        var latest = parts.Date + TimeSpan.FromSeconds(parts.ExpiresSeconds) + _config.ClockSkew;
        if (now < earliest || now >= latest)
            throw new EscherException("The request date is not within the accepted time range");

        // The key store is only consulted for requests that passed the cheap structural checks.
        var secret = await _keyStore.GetSecretAsync(parts.AccessKeyId, cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrEmpty(secret))
            throw new EscherException("Invalid Escher key");

        var body = presigned ? Encoding.UTF8.GetBytes(EscherSigner.UnsignedPayload) : request.Body is { } b ? b.ToArray() : [];
        var expected = EscherSigner.Compute(_config, algorithm, parts.CredentialScope, new EscherCredentials(parts.AccessKeyId, secret),
            request.Method, request.Url, request.Headers, body, parts.SignedHeaders, parts.Date,
            excludedQueryKey: presigned ? _config.QueryParamKey("Signature") : null);

        if (!EscherCrypto.FixedTimeEquals(parts.Signature, expected.Signature))
            throw new EscherException("The signatures do not match");

        return new EscherAuthenticationResult(parts.AccessKeyId, parts.Date, algorithm, parts.SignedHeaders, presigned);
    }

    /// <summary>Synchronous convenience overload with a delegate key lookup, mirroring the reference API.</summary>
    public static string Authenticate(EscherConfig config, EscherRequest request, Func<string, string?> keyLookup,
        IEnumerable<string>? mandatorySignedHeaders = null)
    {
        var authenticator = new EscherAuthenticator(config, new DelegateKeyStore(keyLookup));
        return authenticator.AuthenticateAsync(request, mandatorySignedHeaders).AsTask().GetAwaiter().GetResult().AccessKeyId;
    }

    private bool IsPresigned(string method, string url)
    {
        if (!AllowPresignedUrls || !string.Equals(method, "GET", StringComparison.Ordinal))
            return false;
        var signatureKey = _config.QueryParamKey("Signature");
        return EscherCanonicalizer.ParseQuery(EscherCanonicalizer.SplitUrl(url).Query).Any(p => p.Key == signatureKey);
    }

    private sealed record AuthParts(
        string Algorithm,
        string AccessKeyId,
        string ShortDate,
        string CredentialScope,
        string[] SignedHeaders,
        string Signature,
        DateTimeOffset Date,
        long ExpiresSeconds);

    private AuthParts ParseFromHeaders(EscherRequest request)
    {
        var rawDate = request.GetHeader(_config.DateHeaderName)
            ?? throw new EscherException($"The {_config.DateHeaderName.ToLowerInvariant()} header is missing");
        var date = EscherDates.ParseHeaderValue(_config, rawDate);

        var authHeader = request.GetHeader(_config.AuthHeaderName)
            ?? throw new EscherException($"The {_config.AuthHeaderName.ToLowerInvariant()} header is missing");

        var m = Match(_authHeaderRegex, authHeader.Trim()) ?? throw new EscherException("Invalid auth header format");
        return new AuthParts(
            Algorithm: m.Groups[1].Value,
            AccessKeyId: m.Groups[2].Value,
            ShortDate: m.Groups[3].Value,
            CredentialScope: m.Groups[4].Value,
            SignedHeaders: m.Groups[5].Value.Split(';'),
            Signature: m.Groups[6].Value,
            Date: date,
            ExpiresSeconds: 0);
    }

    private AuthParts ParseFromQuery(string url)
    {
        var query = EscherCanonicalizer.ParseQuery(EscherCanonicalizer.SplitUrl(url).Query);
        string Param(string name) =>
            query.FirstOrDefault(p => p.Key == _config.QueryParamKey(name)).Value
            ?? throw new EscherException($"The {_config.QueryParamKey(name)} query parameter is missing");

        var date = EscherDates.ParseLongDate(Param("Date"));
        var credential = Match(CredentialRegex, Param("Credentials")) ?? throw new EscherException("Invalid credentials in presigned URL");
        var algorithm = Match(_algorithmRegex, Param("Algorithm")) ?? throw new EscherException("Invalid algorithm in presigned URL");

        // int range (~68 years) keeps the date arithmetic below from overflowing.
        if (!int.TryParse(Param("Expires"), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var expires))
            throw new EscherException("Invalid expiry in presigned URL");

        return new AuthParts(
            Algorithm: algorithm.Groups[1].Value,
            AccessKeyId: credential.Groups[1].Value,
            ShortDate: credential.Groups[2].Value,
            CredentialScope: credential.Groups[3].Value,
            SignedHeaders: Param("SignedHeaders").Split(';'),
            Signature: Param("Signature"),
            Date: date,
            ExpiresSeconds: expires);
    }

    private static Match? Match(Regex regex, string input)
    {
        try
        {
            var m = regex.Match(input);
            return m.Success ? m : null;
        }
        catch (RegexMatchTimeoutException)
        {
            return null;
        }
    }

    private sealed class DelegateKeyStore(Func<string, string?> lookup) : IEscherKeyStore
    {
        public ValueTask<string?> GetSecretAsync(string accessKeyId, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(lookup(accessKeyId));
    }
}
