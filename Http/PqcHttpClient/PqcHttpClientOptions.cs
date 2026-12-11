using PqcCrypto;

using PqcTls.Native;

namespace PqcHttpClient;

public sealed class PqcHttpClientOptions
{
    /// <summary>
    /// Roots that server certificate chains must lead to. Required unless <see cref="DangerousAcceptAnyServerCertificate"/>;
    /// the system store is never used.
    /// </summary>
    public PqcX509CertificateCollection TrustAnchors { get; } = [];

    /// <summary>A client certificate with its SQIsign or QR-UOV private key, for servers that ask for one.</summary>
    public PqcX509Certificate? ClientCertificate { get; set; }

    /// <summary>Intermediate certificates sent after <see cref="ClientCertificate"/>.</summary>
    public PqcX509CertificateCollection ClientCertificateChain { get; } = [];

    /// <summary>Time allowed to connect, including the TLS handshake.</summary>
    public TimeSpan ConnectTimeout { get; set; } = TimeSpan.FromSeconds(10);

    public PqcHttpVersion DefaultVersion { get; set; } = PqcHttpVersion.Http3;

    public PqcHttpVersionPolicy DefaultVersionPolicy { get; set; } = PqcHttpVersionPolicy.OrLower;

    /// <summary>
    /// Accept any server certificate: no chain, validity or host name checks (curl --insecure). The TLS 1.3 handshake
    /// signature is still verified with the presented certificate's key, so the connection is encrypted and
    /// post-quantum, but not authenticated. For testing only; <see cref="PqcHttpResponse.Connection"/> carries the
    /// server's chain for callers that want to inspect or check it themselves.
    /// </summary>
    public bool DangerousAcceptAnyServerCertificate { get; set; }

    /// <summary>The one key-exchange KEM offered; the server must use the same.</summary>
    public PqcKeyExchange KeyExchange { get; set; } = PqcKeyExchange.Hqc256;
}
