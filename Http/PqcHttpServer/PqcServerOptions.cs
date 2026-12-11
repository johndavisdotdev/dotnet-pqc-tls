using PqcCrypto;

using PqcTls.Native;

namespace PqcHttpServer;

/// <summary>Configuration of the post-quantum TLS transports (TCP for HTTP/1.1 and HTTP/2, QUIC for HTTP/3).</summary>
public sealed class PqcServerOptions
{
    /// <summary>The server certificate (SQIsign or QR-UOV), with its private key.</summary>
    public PqcX509Certificate? ServerCertificate { get; set; }

    /// <summary>Intermediate certificates sent after <see cref="ServerCertificate"/>.</summary>
    public PqcX509CertificateCollection ServerCertificateChain { get; } = [];

    public PqcClientCertificateMode ClientCertificateMode { get; set; } = PqcClientCertificateMode.NoCertificate;

    /// <summary>Roots for client certificate chains; required when client certificates are allowed or required.</summary>
    public PqcX509CertificateCollection ClientCertificateTrustAnchors { get; } = [];

    /// <summary>Time allowed for a TLS handshake.</summary>
    public TimeSpan HandshakeTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>The one key-exchange KEM the server accepts; clients must use the same.</summary>
    public PqcKeyExchange KeyExchange { get; set; } = PqcKeyExchange.Hqc256;

    internal PqcTlsOptions ToTlsOptions(IEnumerable<string> applicationProtocols)
    {
        var certificate = ServerCertificate ?? throw new InvalidOperationException("PqcServerOptions.ServerCertificate is not set.");
        var key = certificate.PrivateKey ?? throw new InvalidOperationException("PqcServerOptions.ServerCertificate has no private key.");
        var tls = new PqcTlsOptions
        {
            PrivateKey = key.ExportPkcs8PrivateKey(),
            ClientCertificateMode = ClientCertificateMode,
            Timeout = HandshakeTimeout,
            KeyExchange = KeyExchange,
        };
        tls.CertificateChain.Add(certificate.RawData);
        tls.CertificateChain.AddRange(ServerCertificateChain.Select(c => c.RawData));
        tls.TrustAnchors.AddRange(ClientCertificateTrustAnchors.Select(c => c.RawData));
        tls.ApplicationProtocols.AddRange(applicationProtocols);
        return tls;
    }
}
