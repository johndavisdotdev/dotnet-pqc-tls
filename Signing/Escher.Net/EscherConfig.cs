namespace Escher.Net;

/// <summary>Hash algorithms supported by Escher (spec §2).</summary>
public enum EscherHashAlgorithm
{
    Sha256,
    Sha512,
}

/// <summary>
/// Service-wide Escher constants. Client and server must agree on every value here; in practice only
/// <see cref="CredentialScope"/> should be changed (see escherauth.io "Configuring Escher").
/// </summary>
public sealed class EscherConfig
{
    public const string DefaultAlgoPrefix = "ESR";
    public const string DefaultVendorKey = "Escher";
    public const string DefaultAuthHeaderName = "X-Escher-Auth";
    public const string DefaultDateHeaderName = "X-Escher-Date";

    /// <summary>Default clock skew, ±900 seconds, as documented by the Escher configuration guide.</summary>
    public static readonly TimeSpan DefaultClockSkew = TimeSpan.FromSeconds(900);

    /// <summary>Slash separated, hierarchical service scope, e.g. <c>eu-vienna/yourproductname/escher_request</c>. Required.</summary>
    public string CredentialScope { get; set; } = "";

    /// <summary>Prefix of the algorithm ID (<c>ESR</c>-HMAC-SHA256) and of the signing key derivation input.</summary>
    public string AlgoPrefix { get; set; } = DefaultAlgoPrefix;

    /// <summary>Vendor key used in presigned URL query parameter names: <c>X-{VendorKey}-Signature</c>.</summary>
    public string VendorKey { get; set; } = DefaultVendorKey;

    /// <summary>Hash algorithm used when signing. Servers accept both SHA256 and SHA512 regardless.</summary>
    public EscherHashAlgorithm HashAlgorithm { get; set; } = EscherHashAlgorithm.Sha256;

    public string AuthHeaderName { get; set; } = DefaultAuthHeaderName;

    /// <summary>
    /// Name of the date header. When it is <c>Date</c> (case-insensitive) the value uses the RFC 1123 HTTP date format,
    /// otherwise the ISO 8601 basic long date (<c>20141022T120000Z</c>).
    /// </summary>
    public string DateHeaderName { get; set; } = DefaultDateHeaderName;

    /// <summary>Maximum accepted difference between the request date and the server clock.</summary>
    public TimeSpan ClockSkew { get; set; } = DefaultClockSkew;

    /// <summary>Clock source; override in tests for repeatable signatures.</summary>
    public TimeProvider TimeProvider { get; set; } = TimeProvider.System;

    internal string AlgorithmId(EscherHashAlgorithm algorithm) => $"{AlgoPrefix}-HMAC-{EscherCrypto.Name(algorithm)}";

    internal string QueryParamKey(string name) => $"X-{VendorKey}-{name}";

    internal bool UsesHttpDateHeader => string.Equals(DateHeaderName, "date", StringComparison.OrdinalIgnoreCase);

    /// <summary>Throws <see cref="ArgumentException"/> if the configuration is unusable.</summary>
    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(CredentialScope))
            throw new ArgumentException("The Escher credential scope must be configured.", nameof(CredentialScope));
        if (string.IsNullOrWhiteSpace(AlgoPrefix))
            throw new ArgumentException("The Escher algorithm prefix must not be empty.", nameof(AlgoPrefix));
        if (string.IsNullOrWhiteSpace(VendorKey))
            throw new ArgumentException("The Escher vendor key must not be empty.", nameof(VendorKey));
        if (string.IsNullOrWhiteSpace(AuthHeaderName))
            throw new ArgumentException("The Escher auth header name must not be empty.", nameof(AuthHeaderName));
        if (string.IsNullOrWhiteSpace(DateHeaderName))
            throw new ArgumentException("The Escher date header name must not be empty.", nameof(DateHeaderName));
        if (ClockSkew < TimeSpan.Zero)
            throw new ArgumentException("The Escher clock skew must not be negative.", nameof(ClockSkew));
        if (!Enum.IsDefined(HashAlgorithm))
            throw new ArgumentException("Only SHA256 and SHA512 hash algorithms are allowed", nameof(HashAlgorithm));
        ArgumentNullException.ThrowIfNull(TimeProvider);
    }

    /// <summary>Returns a shallow copy, so callers can tweak a shared configuration safely.</summary>
    public EscherConfig Clone() => (EscherConfig)MemberwiseClone();
}

/// <summary>An Escher client key (access key ID) and the matching shared secret.</summary>
public sealed record EscherCredentials(string AccessKeyId, string Secret)
{
    // Keep the secret out of logs and debugger displays.
    public override string ToString() => $"EscherCredentials {{ AccessKeyId = {AccessKeyId} }}";
}

/// <summary>Raised when a request cannot be signed or fails authentication. Messages follow the shared Escher test suite.</summary>
public sealed class EscherException(string message) : Exception(message);
