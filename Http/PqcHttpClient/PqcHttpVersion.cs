namespace PqcHttpClient;

/// <summary>HTTP versions. All run over TLS 1.3 with a post-quantum KEM (HQC-256 by default) and SQIsign or QR-UOV certificates; HTTP/3 over QUIC.</summary>
public enum PqcHttpVersion
{
    Http11 = 11,
    Http2 = 20,
    Http3 = 30,
}

/// <summary>How strictly <see cref="PqcHttpRequest.Version"/> applies.</summary>
public enum PqcHttpVersionPolicy
{
    /// <summary>Use exactly the requested version, or fail.</summary>
    Exact = 0,

    /// <summary>
    /// The requested version or a lower one. From HTTP/3 this falls back to HTTP/2 or HTTP/1.1 over TCP when no QUIC
    /// connection can be made (after the connect timeout, since QUIC cannot tell a closed port from a lost packet).
    /// </summary>
    OrLower = 1,

    /// <summary>The requested version or a higher one over TCP (HTTP/3 is never discovered: there is no Alt-Svc support).</summary>
    OrHigher = 2,
}
