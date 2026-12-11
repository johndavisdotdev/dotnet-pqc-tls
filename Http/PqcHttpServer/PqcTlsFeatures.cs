using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core.Features;

using PqcCrypto;

using PqcTls.Native;

namespace PqcHttpServer;

/// <summary>The post-quantum TLS session of a connection, with the peer's certificates as <see cref="PqcX509Certificate"/>.</summary>
public interface IPqcTlsConnectionFeature
{
    TlsConnectionInfo Info { get; }

    /// <summary>The client's certificate chain, end-entity first; empty if it sent none.</summary>
    IReadOnlyList<PqcX509Certificate> ClientCertificateChain { get; }

    /// <summary>The negotiated key exchange group: e.g. "HQC256" or "MLKEM1024".</summary>
    string? KeyExchangeGroup { get; }

    /// <summary>The negotiated cipher suite: "TLS13_AES_256_GCM_SHA384".</summary>
    string? CipherSuite { get; }
}

/// <summary>TLS features for Kestrel: marks the connection as TLS (so Kestrel's HTTPS middleware passes it through).</summary>
internal sealed class PqcTlsFeatures : ITlsConnectionFeature, ITlsApplicationProtocolFeature, ITlsHandshakeFeature, IPqcTlsConnectionFeature
{
    private readonly Lazy<IReadOnlyList<PqcX509Certificate>> chain;
    private X509Certificate2? clientCertificate;
    private bool clientCertificateLoaded;

    public PqcTlsFeatures(TlsConnectionInfo info)
    {
        Info = info;
        ApplicationProtocol = info.ApplicationProtocol is null ? default : Encoding.ASCII.GetBytes(info.ApplicationProtocol);
        chain = new(() => info.PeerCertificates.Select(c => PqcX509Certificate.LoadCertificate(c)).ToList());
    }

    public TlsConnectionInfo Info { get; }
    public IReadOnlyList<PqcX509Certificate> ClientCertificateChain => chain.Value;
    public string? KeyExchangeGroup => Info.KeyExchangeGroup;
    public string? CipherSuite => Info.CipherSuite;

    /// <summary>
    /// The client certificate as <see cref="X509Certificate2"/>, when the platform can parse it (it cannot verify
    /// SQIsign or QR-UOV); see <see cref="IPqcTlsConnectionFeature"/> for the verified chain.
    /// </summary>
    public X509Certificate2? ClientCertificate
    {
        get
        {
            if (!clientCertificateLoaded)
            {
                clientCertificateLoaded = true;
                if (Info.PeerCertificates.Count > 0)
                {
                    try
                    {
                        clientCertificate = X509CertificateLoader.LoadCertificate(Info.PeerCertificates[0]);
                    }
                    catch (System.Security.Cryptography.CryptographicException)
                    {
                    }
                }
            }
            return clientCertificate;
        }
        set
        {
            clientCertificate = value;
            clientCertificateLoaded = true;
        }
    }

    public Task<X509Certificate2?> GetClientCertificateAsync(CancellationToken cancellationToken) => Task.FromResult(ClientCertificate);

    public ReadOnlyMemory<byte> ApplicationProtocol { get; }

    public SslProtocols Protocol => SslProtocols.Tls13;

    public string HostName => Info.ServerName ?? "";

#pragma warning disable SYSLIB0058 // the legacy algorithm properties cannot express ML-KEM, SQIsign or QR-UOV
    public CipherAlgorithmType CipherAlgorithm => CipherAlgorithmType.Aes256;
    public int CipherStrength => 256;
    public HashAlgorithmType HashAlgorithm => HashAlgorithmType.Sha384;
    public int HashStrength => 384;
    public ExchangeAlgorithmType KeyExchangeAlgorithm => ExchangeAlgorithmType.None;
    public int KeyExchangeStrength => 0;
#pragma warning restore SYSLIB0058

    public System.Net.Security.TlsCipherSuite? NegotiatedCipherSuite => System.Net.Security.TlsCipherSuite.TLS_AES_256_GCM_SHA384;
}
