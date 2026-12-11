//! The TLS policy of this stack, for TCP (tokio-rustls) and QUIC (quinn):
//!
//! * TLS 1.3 only, cipher suite TLS_AES_256_GCM_SHA384 only;
//! * one post-quantum KEM for key exchange, chosen per endpoint ([`KeyExchange`]): HQC-256 by default, or HQC-128,
//!   HQC-192, ML-KEM-1024, or the X25519 + HQC-256 hybrid (no purely classical group);
//! * SQIsign or QR-UOV certificates and CertificateVerify signatures only (see [`crate::signature`]), validated
//!   against explicitly configured trust anchors (no system roots).
//!
//! QUIC exception: QUIC protects its Initial packets with AES-128-GCM keys derived from public values (RFC 9001), and
//! rustls only starts a QUIC session when TLS_AES_128_GCM_SHA256 is in the provider's suite list, which also makes it
//! negotiable. So for QUIC the list is [AES-256, AES-128] and AES-256 is enforced by the server: it chooses by its own
//! preference order and refuses any ClientHello that does not offer AES-256. Our client offers AES-256 first; it could
//! only end up with AES-128 against a server outside this policy (quinn does not report the negotiated suite).

use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};

use crate::signature;

/// The key-exchange group of an endpoint. A client offers exactly this group and a server accepts only it, so both
/// ends must agree. HQC groups use private-use codepoints (see [`crate::hqc`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KeyExchange {
    /// HQC-256 (FIPS 207, NIST level 5).
    #[default]
    Hqc256,
    /// HQC-192 (NIST level 3).
    Hqc192,
    /// HQC-128 (NIST level 1).
    Hqc128,
    /// ML-KEM-1024 (FIPS 203, NIST level 5), IANA codepoint 0x0202.
    MlKem1024,
    /// Hybrid of HQC-256 and X25519: secure while either holds.
    X25519Hqc256,
}

impl KeyExchange {
    pub const ALL: [KeyExchange; 5] = [Self::Hqc256, Self::Hqc192, Self::Hqc128, Self::MlKem1024, Self::X25519Hqc256];

    pub fn group(self) -> &'static dyn rustls::crypto::SupportedKxGroup {
        match self {
            Self::Hqc256 => crate::hqc::HQC256,
            Self::Hqc192 => crate::hqc::HQC192,
            Self::Hqc128 => crate::hqc::HQC128,
            Self::MlKem1024 => aws_lc_rs::kx_group::MLKEM1024,
            Self::X25519Hqc256 => crate::hqc::X25519HQC256,
        }
    }

    /// The name reported for the negotiated group, e.g. "HQC256".
    pub fn name(self) -> String {
        crate::hqc::group_name(self.group().name())
    }

    fn index(self) -> usize {
        self as usize
    }
}

/// The crypto provider for TCP: see the module documentation.
pub fn provider(kx: KeyExchange) -> Arc<CryptoProvider> {
    static PROVIDERS: [std::sync::OnceLock<Arc<CryptoProvider>>; KeyExchange::ALL.len()] =
        [const { std::sync::OnceLock::new() }; KeyExchange::ALL.len()];
    PROVIDERS[kx.index()]
        .get_or_init(|| Arc::new(make_provider(kx, vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384])))
        .clone()
}

/// The provider for QUIC: also lists the Initial-packet suite (see the module documentation).
pub fn quic_provider(kx: KeyExchange) -> Arc<CryptoProvider> {
    static PROVIDERS: [std::sync::OnceLock<Arc<CryptoProvider>>; KeyExchange::ALL.len()] =
        [const { std::sync::OnceLock::new() }; KeyExchange::ALL.len()];
    PROVIDERS[kx.index()]
        .get_or_init(|| {
            Arc::new(make_provider(
                kx,
                vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384, aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256],
            ))
        })
        .clone()
}

fn make_provider(kx: KeyExchange, cipher_suites: Vec<rustls::SupportedCipherSuite>) -> CryptoProvider {
    CryptoProvider {
        cipher_suites,
        kx_groups: vec![kx.group()],
        signature_verification_algorithms: signature::SUPPORTED_ALGORITHMS,
        secure_random: aws_lc_rs::default_provider().secure_random,
        key_provider: &signature::PqKeyProvider,
    }
}

/// Serves one certificate, but only to clients that offer TLS_AES_256_GCM_SHA384 (refusing the rest fails the
/// handshake). With the server's own preference order this guarantees AES-256 even where AES-128 is listed.
#[derive(Debug)]
struct RequireAes256(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for RequireAes256 {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        hello.cipher_suites().contains(&rustls::CipherSuite::TLS13_AES_256_GCM_SHA384).then(|| self.0.clone())
    }
}

/// Whether, and how, a server asks for client certificates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAuth {
    None,
    Optional,
    Required,
}

/// The certificate material and policy for one client or server.
#[derive(Clone, Debug, Default)]
pub struct TlsSettings {
    /// DER certificates that anchor peer chains. Required for a client; for a server, used for client certificates.
    pub trust_anchors: Vec<CertificateDer<'static>>,
    /// Our certificate chain, end-entity first. Required for a server; optional for a client (mutual TLS).
    pub certificate_chain: Vec<CertificateDer<'static>>,
    /// PKCS#8 DER private key for `certificate_chain[0]`.
    pub private_key: Option<Vec<u8>>,
    /// ALPN protocols in preference order.
    pub alpn: Vec<Vec<u8>>,
    pub client_auth: Option<ClientAuth>,
    /// Clients: accept any server certificate chain and name (curl --insecure). The handshake signature is still
    /// verified against the presented certificate, so the peer must hold its private key.
    pub insecure: bool,
    /// The one key-exchange group offered (clients) or accepted (servers).
    pub key_exchange: KeyExchange,
}

/// The server certificate verifier for [`TlsSettings::insecure`]: no chain, validity or name checks, but the TLS 1.3
/// CertificateVerify signature is still checked with the policy's algorithms (SQIsign and QR-UOV only).
#[derive(Debug)]
struct AcceptAnyServerCertificate(Arc<CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn roots(anchors: &[CertificateDer<'static>]) -> Result<Arc<RootCertStore>, String> {
    let mut store = RootCertStore::empty();
    for (i, anchor) in anchors.iter().enumerate() {
        store.add(anchor.clone()).map_err(|e| format!("trust anchor {i}: {e}"))?;
    }
    Ok(Arc::new(store))
}

fn identity(settings: &TlsSettings) -> Result<Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>, String> {
    match (&settings.private_key, settings.certificate_chain.is_empty()) {
        (None, true) => Ok(None),
        (Some(key), false) => Ok(Some((
            settings.certificate_chain.clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.clone())),
        ))),
        _ => Err("a certificate chain and its private key must be given together".into()),
    }
}

pub fn client_config(settings: &TlsSettings) -> Result<ClientConfig, String> {
    client_config_with(settings, provider(settings.key_exchange))
}

fn client_config_with(settings: &TlsSettings, provider: Arc<CryptoProvider>) -> Result<ClientConfig, String> {
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?;
    let builder = if settings.insecure {
        builder.dangerous().with_custom_certificate_verifier(Arc::new(AcceptAnyServerCertificate(provider)))
    } else {
        if settings.trust_anchors.is_empty() {
            return Err("a client needs at least one trust anchor".into());
        }
        let verifier = WebPkiServerVerifier::builder_with_provider(roots(&settings.trust_anchors)?, provider)
            .build()
            .map_err(|e| e.to_string())?;
        builder.with_webpki_verifier(verifier)
    };
    let mut config = match identity(settings)? {
        Some((chain, key)) => builder.with_client_auth_cert(chain, key).map_err(|e| e.to_string())?,
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = settings.alpn.clone();
    Ok(config)
}

pub fn server_config(settings: &TlsSettings) -> Result<ServerConfig, String> {
    server_config_with(settings, provider(settings.key_exchange))
}

fn server_config_with(settings: &TlsSettings, provider: Arc<CryptoProvider>) -> Result<ServerConfig, String> {
    let (chain, key) = identity(settings)?.ok_or("a server needs a certificate chain and private key")?;
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?;
    let builder = match settings.client_auth.unwrap_or(ClientAuth::None) {
        ClientAuth::None => builder.with_no_client_auth(),
        mode => {
            if settings.trust_anchors.is_empty() {
                return Err("client certificate authentication needs at least one trust anchor".into());
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(roots(&settings.trust_anchors)?, provider.clone());
            let verifier = if mode == ClientAuth::Optional { verifier.allow_unauthenticated() } else { verifier };
            builder.with_client_cert_verifier(verifier.build().map_err(|e| e.to_string())?)
        }
    };
    let signing_key = provider.key_provider.load_private_key(key).map_err(|e| e.to_string())?;
    let certified = rustls::sign::CertifiedKey::new(chain, signing_key);
    certified.keys_match().map_err(|e| format!("the private key does not match the certificate: {e}"))?;
    let mut config = builder.with_cert_resolver(Arc::new(RequireAes256(Arc::new(certified))));
    config.ignore_client_order = true;
    config.alpn_protocols = settings.alpn.clone();
    Ok(config)
}

fn quic_initial_suite() -> rustls::quic::Suite {
    aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(|s| s.quic_suite())
        .expect("AWS-LC provides the QUIC v1 initial suite")
}

/// The rustls configuration behind [`quic_client_config`].
pub fn quic_client_config_tls(settings: &TlsSettings) -> Result<ClientConfig, String> {
    let mut tls = client_config_with(settings, quic_provider(settings.key_exchange))?;
    tls.enable_early_data = false;
    Ok(tls)
}

/// The rustls configuration behind [`quic_server_config`].
pub fn quic_server_config_tls(settings: &TlsSettings) -> Result<ServerConfig, String> {
    let mut tls = server_config_with(settings, quic_provider(settings.key_exchange))?;
    tls.max_early_data_size = 0;
    Ok(tls)
}

pub fn quic_client_config(settings: &TlsSettings) -> Result<quinn::ClientConfig, String> {
    let tls = quic_client_config_tls(settings)?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::with_initial(Arc::new(tls), quic_initial_suite())
        .map_err(|e| e.to_string())?;
    Ok(quinn::ClientConfig::new(Arc::new(crypto)))
}

pub fn quic_server_config(settings: &TlsSettings) -> Result<quinn::ServerConfig, String> {
    let tls = quic_server_config_tls(settings)?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::with_initial(Arc::new(tls), quic_initial_suite())
        .map_err(|e| e.to_string())?;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(crypto)))
}

/// Facts about an established TLS session, reported to .NET.
#[derive(Clone, Debug, Default)]
pub struct SessionInfo {
    /// The TLS version, e.g. "TLSv1.3".
    pub protocol: Option<String>,
    pub alpn: Option<Vec<u8>>,
    pub server_name: Option<String>,
    pub cipher_suite: Option<String>,
    pub key_exchange_group: Option<String>,
    pub peer_certificates: Vec<Vec<u8>>,
}

impl SessionInfo {
    pub fn from_connection<D>(conn: &rustls::ConnectionCommon<D>, server_name: Option<&str>) -> Self {
        Self {
            protocol: conn.protocol_version().map(|v| match v {
                rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3".to_owned(),
                rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2".to_owned(),
                other => format!("{other:?}"),
            }),
            alpn: conn.alpn_protocol().map(<[u8]>::to_vec),
            server_name: server_name.map(str::to_owned),
            cipher_suite: conn.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite())),
            key_exchange_group: conn.negotiated_key_exchange_group().map(|g| crate::hqc::group_name(g.name())),
            peer_certificates: conn.peer_certificates().unwrap_or_default().iter().map(|c| c.to_vec()).collect(),
        }
    }

    pub fn from_quic(conn: &quinn::Connection, key_exchange: KeyExchange) -> Self {
        let mut info = SessionInfo::default();
        if let Some(data) = conn.handshake_data().and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok()) {
            info.alpn = data.protocol;
            info.server_name = data.server_name;
        }
        if let Some(certs) = conn.peer_identity().and_then(|p| p.downcast::<Vec<CertificateDer<'static>>>().ok()) {
            info.peer_certificates = certs.iter().map(|c| c.to_vec()).collect();
        }
        // quinn does not expose the negotiated suite or group. The provider has a single group (`key_exchange`), and a
        // server built by quic_server_config only completes handshakes that use AES-256 (RequireAes256). This is used
        // server-side.
        info.cipher_suite = Some("TLS13_AES_256_GCM_SHA384".into());
        info.key_exchange_group = Some(key_exchange.name());
        info.protocol = Some("TLSv1.3".into());
        info
    }

    /// As [`SessionInfo::from_quic`], for a client connection: QUIC is always TLS 1.3, and the provider has one key
    /// exchange group, but quinn does not report the cipher suite the server chose, so none is claimed.
    pub fn from_quic_client(conn: &quinn::Connection, key_exchange: KeyExchange) -> Self {
        let mut info = Self::from_quic(conn, key_exchange);
        info.cipher_suite = None;
        info
    }
}
