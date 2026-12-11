using System.Text;

namespace PqcTls.Native;

/// <summary>Whether a server asks for client certificates.</summary>
public enum PqcClientCertificateMode
{
    NoCertificate = 0,
    AllowCertificate = 1,
    RequireCertificate = 2,
}

/// <summary>
/// The post-quantum KEM used for the TLS 1.3 key exchange. An endpoint offers (client) or accepts (server) exactly
/// one, so both ends must choose the same. HQC (FIPS 207) has no registered TLS codepoint yet, so its groups use
/// private-use codepoints and only interoperate with this stack.
/// </summary>
public enum PqcKeyExchange
{
    /// <summary>HQC-256, NIST level 5 (the default).</summary>
    Hqc256 = 0,
    /// <summary>HQC-192, NIST level 3.</summary>
    Hqc192 = 1,
    /// <summary>HQC-128, NIST level 1.</summary>
    Hqc128 = 2,
    /// <summary>ML-KEM-1024 (FIPS 203), NIST level 5, IANA group 0x0202.</summary>
    MlKem1024 = 3,
    /// <summary>
    /// Hybrid of HQC-256 and X25519 (private-use group 0xFE44): secure while either holds. Shares and secret are the
    /// HQC part followed by the X25519 part, as in X25519MLKEM768.
    /// </summary>
    X25519Hqc256 = 4,
}

/// <summary>
/// Certificate material and policy for a client or server. Everything is DER / PKCS#8: this layer does not parse
/// certificates. The TLS policy itself (TLS 1.3, AES-256-GCM, SQIsign or QR-UOV signatures) is fixed;
/// only the key-exchange KEM is selectable (<see cref="KeyExchange"/>).
/// </summary>
public sealed class PqcTlsOptions
{
    /// <summary>DER certificates that anchor peer chains. Required for clients, and for servers that ask for client certificates.</summary>
    public List<byte[]> TrustAnchors { get; } = [];

    /// <summary>Our DER certificate chain, end-entity first. Required for servers; optional for clients (mutual TLS).</summary>
    public List<byte[]> CertificateChain { get; } = [];

    /// <summary>PKCS#8 DER SQIsign or QR-UOV private key of <c>CertificateChain[0]</c>.</summary>
    public byte[]? PrivateKey { get; set; }

    /// <summary>ALPN protocols offered by a server, in preference order. Clients choose theirs from the HTTP version.</summary>
    public List<string> ApplicationProtocols { get; } = [];

    public PqcClientCertificateMode ClientCertificateMode { get; set; }

    /// <summary>Handshake timeout (servers) or connect timeout (clients).</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Clients: accept any server certificate chain and name, without trust anchors (curl --insecure). The TLS 1.3
    /// CertificateVerify signature is still checked against the presented certificate. Never use outside testing.
    /// </summary>
    public bool AcceptAnyServerCertificate { get; set; }

    /// <summary>The key-exchange KEM; both ends must use the same one.</summary>
    public PqcKeyExchange KeyExchange { get; set; } = PqcKeyExchange.Hqc256;

    internal unsafe T Use<T>(Func<nint, T> action)
    {
        var anchors = Blob.Encode(TrustAnchors.Select(c => (ReadOnlyMemory<byte>)c));
        var chain = Blob.Encode(CertificateChain.Select(c => (ReadOnlyMemory<byte>)c));
        var key = PrivateKey ?? [];
        var alpn = Blob.Encode(ApplicationProtocols.Select(p => (ReadOnlyMemory<byte>)Encoding.ASCII.GetBytes(p)));
        fixed (byte* a = anchors, c = chain, k = key, l = alpn)
        {
            var native = new Interop.TlsOptions
            {
                TrustAnchors = a,
                TrustAnchorsLength = (nuint)anchors.Length,
                CertificateChain = c,
                CertificateChainLength = (nuint)chain.Length,
                PrivateKey = k,
                PrivateKeyLength = (nuint)key.Length,
                Alpn = l,
                AlpnLength = (nuint)alpn.Length,
                ClientAuth = (uint)ClientCertificateMode,
                TimeoutMs = (uint)Math.Clamp(Timeout.TotalMilliseconds, 1, uint.MaxValue),
                Insecure = AcceptAnyServerCertificate ? 1u : 0u,
                KeyExchange = (uint)KeyExchange,
            };
            return action((nint)(&native));
        }
    }
}
