using Escher.Net;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;

namespace Escher.Net.Server;

public static class EscherAuthenticationDefaults
{
    public const string AuthenticationScheme = "Escher";
}

/// <summary>Claim types issued for an Escher-authenticated request.</summary>
public static class EscherClaimTypes
{
    /// <summary>The client key (access key ID) that signed the request.</summary>
    public const string AccessKeyId = "escher:access_key_id";

    /// <summary>"true" when the request was authenticated by a presigned URL rather than the auth header.</summary>
    public const string PresignedUrl = "escher:presigned_url";

    /// <summary>The hash algorithm the client used, SHA256 or SHA512.</summary>
    public const string HashAlgorithm = "escher:hash_algorithm";
}

/// <summary>Options for <see cref="EscherAuthenticationHandler"/>. The Escher constants must match the clients' configuration.</summary>
public sealed class EscherAuthenticationOptions : AuthenticationSchemeOptions
{
    public EscherAuthenticationOptions()
    {
        Events = new EscherAuthenticationEvents();
    }

    /// <summary>Service credential scope, e.g. <c>eu-vienna/yourproductname/escher_request</c>. Required.</summary>
    public string CredentialScope { get; set; } = "";

    public string AlgoPrefix { get; set; } = EscherConfig.DefaultAlgoPrefix;

    public string VendorKey { get; set; } = EscherConfig.DefaultVendorKey;

    public string AuthHeaderName { get; set; } = EscherConfig.DefaultAuthHeaderName;

    public string DateHeaderName { get; set; } = EscherConfig.DefaultDateHeaderName;

    /// <summary>Accepted difference between the request date and the server clock. Default ±900 seconds.</summary>
    public TimeSpan ClockSkew { get; set; } = EscherConfig.DefaultClockSkew;

    /// <summary>Headers every request must sign, besides host and the date header (e.g. <c>content-type</c>).</summary>
    public IList<string> MandatorySignedHeaders { get; set; } = new List<string>();

    /// <summary>Accept presigned GET URLs (signature in the query string). Default: true.</summary>
    public bool AllowPresignedUrls { get; set; } = true;

    /// <summary>Key store to use. When null, <see cref="IEscherKeyStore"/> is resolved from the request services.</summary>
    public IEscherKeyStore? KeyStore { get; set; }

    /// <summary>
    /// Largest request body, in bytes, that is buffered to compute the payload hash. Larger requests fail authentication.
    /// Null removes this limit (the server's own request size limits still apply). Default: 10 MiB.
    /// </summary>
    public long? MaxBufferedBodySize { get; set; } = 10 * 1024 * 1024;

    /// <summary>Whether the 401 challenge carries the Escher error message in <c>WWW-Authenticate</c>. Default: true.</summary>
    public bool IncludeErrorDetails { get; set; } = true;

    /// <summary>
    /// Returns the origin-form request target the client signed (path and query). Defaults to the raw request target
    /// as received by the server. Override when a proxy rewrites paths before they reach this application.
    /// </summary>
    public Func<HttpRequest, string>? RequestTargetSelector { get; set; }

    public new EscherAuthenticationEvents Events
    {
        get => (EscherAuthenticationEvents)base.Events!;
        set => base.Events = value;
    }

    public override void Validate()
    {
        base.Validate();
        ToEscherConfig(TimeProvider.System).Validate();
        if (MaxBufferedBodySize is < 0)
            throw new ArgumentException("MaxBufferedBodySize must not be negative.", nameof(MaxBufferedBodySize));
    }

    /// <summary>The core <see cref="EscherConfig"/> these options describe.</summary>
    public EscherConfig ToEscherConfig(TimeProvider timeProvider) => new()
    {
        CredentialScope = CredentialScope,
        AlgoPrefix = AlgoPrefix,
        VendorKey = VendorKey,
        AuthHeaderName = AuthHeaderName,
        DateHeaderName = DateHeaderName,
        ClockSkew = ClockSkew,
        TimeProvider = timeProvider,
    };
}
