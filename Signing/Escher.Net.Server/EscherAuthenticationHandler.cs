using System.Security.Claims;
using System.Text.Encodings.Web;
using Escher.Net;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;

namespace Escher.Net.Server;

/// <summary>
/// ASP.NET Core authentication handler for Escher. Requests without Escher credentials yield no result (so other
/// schemes or <c>[AllowAnonymous]</c> still work); requests with credentials either authenticate or fail with the
/// Escher error message.
/// </summary>
public class EscherAuthenticationHandler(
    IOptionsMonitor<EscherAuthenticationOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder)
    : AuthenticationHandler<EscherAuthenticationOptions>(options, logger, encoder)
{
    protected new EscherAuthenticationEvents Events
    {
        get => (EscherAuthenticationEvents)base.Events!;
        set => base.Events = value;
    }

    protected override Task<object> CreateEventsAsync() => Task.FromResult<object>(new EscherAuthenticationEvents());

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var config = Options.ToEscherConfig(Options.TimeProvider ?? TimeProvider.System);
        var authenticator = new EscherAuthenticator(config, ResolveKeyStore())
        {
            AllowPresignedUrls = Options.AllowPresignedUrls,
        };

        var target = Options.RequestTargetSelector?.Invoke(Request) ?? GetRawRequestTarget();
        var escherRequest = new EscherRequest(Request.Method, target, EnumerateHeaders());
        if (!authenticator.HasCredentials(escherRequest) || IsOtherSchemesAuthorizationHeader(escherRequest))
            return AuthenticateResult.NoResult();

        try
        {
            escherRequest.Body = await ReadBodyAsync();
            var result = await authenticator.AuthenticateAsync(escherRequest, Options.MandatorySignedHeaders, Context.RequestAborted);

            var validated = new EscherValidatedContext(Context, Scheme, Options, result)
            {
                Principal = CreatePrincipal(result),
            };
            await Events.Validated(validated);
            if (validated.Result is not null)
                return validated.Result;

            validated.Success();
            return validated.Result!;
        }
        catch (EscherException ex)
        {
            Logger.LogInformation("Escher authentication failed: {Reason}", ex.Message);
            var failed = new EscherAuthenticationFailedContext(Context, Scheme, Options, ex);
            await Events.AuthenticationFailed(failed);
            return failed.Result ?? AuthenticateResult.Fail(ex);
        }
    }

    protected override async Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        var authResult = await HandleAuthenticateOnceSafeAsync();
        var context = new EscherChallengeContext(Context, Scheme, Options, properties, authResult.Failure);
        await Events.Challenge(context);
        if (context.Handled)
            return;

        Response.StatusCode = StatusCodes.Status401Unauthorized;
        var challenge = $"{Options.AlgoPrefix}-HMAC-SHA256";
        if (Options.IncludeErrorDetails && authResult.Failure is { } failure)
            challenge += $" error=\"invalid_request\", error_description=\"{Sanitize(failure.Message)}\"";
        Response.Headers.Append(HeaderNames.WWWAuthenticate, challenge);
    }

    protected virtual ClaimsPrincipal CreatePrincipal(EscherAuthenticationResult result)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, result.AccessKeyId, ClaimValueTypes.String, ClaimsIssuer),
            new(ClaimTypes.Name, result.AccessKeyId, ClaimValueTypes.String, ClaimsIssuer),
            new(EscherClaimTypes.AccessKeyId, result.AccessKeyId, ClaimValueTypes.String, ClaimsIssuer),
            new(EscherClaimTypes.HashAlgorithm, result.HashAlgorithm == EscherHashAlgorithm.Sha512 ? "SHA512" : "SHA256", ClaimValueTypes.String, ClaimsIssuer),
            new(EscherClaimTypes.PresignedUrl, result.IsPresignedUrl ? "true" : "false", ClaimValueTypes.Boolean, ClaimsIssuer),
        };
        return new ClaimsPrincipal(new ClaimsIdentity(claims, Scheme.Name));
    }

    /// <summary>
    /// In AWS4-compatible mode the auth header is the shared <c>Authorization</c> header. Leave values that belong to
    /// other schemes (e.g. <c>Bearer</c>) to their own handlers instead of failing them.
    /// </summary>
    private bool IsOtherSchemesAuthorizationHeader(EscherRequest request)
    {
        if (!string.Equals(Options.AuthHeaderName, HeaderNames.Authorization, StringComparison.OrdinalIgnoreCase))
            return false;
        var value = request.GetHeader(HeaderNames.Authorization);
        return value is not null && !value.TrimStart().StartsWith(Options.AlgoPrefix + "-HMAC-", StringComparison.Ordinal)
            && request.GetHeader(Options.DateHeaderName) is null;
    }

    private IEscherKeyStore ResolveKeyStore() =>
        Options.KeyStore
        ?? Context.RequestServices.GetService<IEscherKeyStore>()
        ?? throw new InvalidOperationException(
            $"No Escher key store is configured for scheme '{Scheme.Name}'. Set EscherAuthenticationOptions.KeyStore or register an {nameof(IEscherKeyStore)} service.");

    /// <summary>The request target exactly as the client sent it; falls back to the decoded path for servers that do not expose it.</summary>
    private string GetRawRequestTarget()
    {
        var raw = Context.Features.Get<IHttpRequestFeature>()?.RawTarget;
        if (!string.IsNullOrEmpty(raw) && raw[0] == '/')
            return raw;
        return Request.PathBase.ToUriComponent() + Request.Path.ToUriComponent() + Request.QueryString.ToUriComponent();
    }

    private IEnumerable<KeyValuePair<string, string>> EnumerateHeaders()
    {
        foreach (var (name, values) in Request.Headers)
        {
            foreach (var value in values)
            {
                if (value is not null)
                    yield return new(name, value);
            }
        }
    }

    private async Task<ReadOnlyMemory<byte>> ReadBodyAsync()
    {
        // Never infer "no body" from HTTP/1.1 framing headers: HTTP/2 and HTTP/3 bodies may carry neither
        // Content-Length nor Transfer-Encoding. Skip reading only when the server itself says there is no body;
        // otherwise hash exactly the bytes the endpoint will read.
        var canHaveBody = Context.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody ?? true;
        if (Request.ContentLength == 0 || !canHaveBody)
            return ReadOnlyMemory<byte>.Empty;

        var limit = Options.MaxBufferedBodySize;
        if (limit is { } max && Request.ContentLength > max)
            throw new EscherException("The request body is too large to be authenticated");

        // Buffer so the endpoint can still read the body after it has been hashed.
        Request.EnableBuffering();
        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        int read;
        while ((read = await Request.Body.ReadAsync(chunk, Context.RequestAborted)) > 0)
        {
            if (limit is { } m && buffer.Length + read > m)
                throw new EscherException("The request body is too large to be authenticated");
            buffer.Write(chunk, 0, read);
        }
        Request.Body.Position = 0;
        return buffer.ToArray();
    }

    private static string Sanitize(string message) => message.Replace("\\", "\\\\").Replace("\"", "\\\"").ReplaceLineEndings(" ");
}
