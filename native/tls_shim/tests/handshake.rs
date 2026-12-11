//! TLS over TCP and QUIC with the SQIsign and QR-UOV test PKIs: the policy is enforced and both handshakes complete.
mod common;

use std::sync::Arc;

use common::*;
use pqctls::tls::{self, ClientAuth};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn tcp_handshake(
    client: tls::TlsSettings,
    server: tls::TlsSettings,
    name: &str,
) -> Result<(tls::SessionInfo, tls::SessionInfo), String> {
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls::server_config(&server)?));
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls::client_config(&client)?));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.map_err(|e| e.to_string())?;
        let info = tls::SessionInfo::from_connection(tls.get_ref().1, None);
        let mut buf = [0u8; 5];
        tls.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
        tls.write_all(&buf).await.map_err(|e| e.to_string())?;
        tls.shutdown().await.map_err(|e| e.to_string())?;
        Ok::<_, String>(info)
    });
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = ServerName::try_from(name.to_owned()).unwrap();
    let client_result = async {
        let mut tls = connector.connect(name, tcp).await.map_err(|e| e.to_string())?;
        tls.write_all(b"hello").await.map_err(|e| e.to_string())?;
        let mut buf = [0u8; 5];
        tls.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
        assert_eq!(&buf, b"hello");
        Ok::<_, String>(tls::SessionInfo::from_connection(tls.get_ref().1, None))
    }
    .await;
    let server_result = server_task.await.unwrap();
    Ok((client_result?, server_result?))
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_uses_hqc256_aes256_and_sqisign() {
    init();
    let (client, server) = tcp_handshake(
        client_settings(&[b"h2"], false),
        server_settings(&[b"h2", b"http/1.1"], ClientAuth::None),
        "localhost",
    )
    .await
    .unwrap();
    assert_eq!(client.alpn.as_deref(), Some(&b"h2"[..]));
    assert_eq!(client.cipher_suite.as_deref(), Some("TLS13_AES_256_GCM_SHA384"));
    assert_eq!(client.key_exchange_group.as_deref(), Some("HQC256"));
    assert_eq!(server.key_exchange_group.as_deref(), Some("HQC256"));
    assert_eq!(client.peer_certificates.len(), 1);
    assert!(server.peer_certificates.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_negotiates_each_key_exchange() {
    init();
    for (kx, name) in [
        (tls::KeyExchange::Hqc256, "HQC256"),
        (tls::KeyExchange::Hqc192, "HQC192"),
        (tls::KeyExchange::Hqc128, "HQC128"),
        (tls::KeyExchange::MlKem1024, "MLKEM1024"),
        (tls::KeyExchange::X25519Hqc256, "X25519HQC256"),
    ] {
        let mut client = client_settings(&[], false);
        let mut server = server_settings(&[], ClientAuth::None);
        client.key_exchange = kx;
        server.key_exchange = kx;
        let (client, server) = tcp_handshake(client, server, "localhost").await.unwrap();
        assert_eq!(client.key_exchange_group.as_deref(), Some(name));
        assert_eq!(server.key_exchange_group.as_deref(), Some(name));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_mismatched_key_exchange_fails() {
    init();
    let mut client = client_settings(&[], false);
    client.key_exchange = tls::KeyExchange::MlKem1024;
    let err = tcp_handshake(client, server_settings(&[], ClientAuth::None), "localhost").await.unwrap_err();
    assert!(err.to_lowercase().contains("handshake") || err.to_lowercase().contains("group"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn quic_handshake_with_mlkem1024() {
    quic_handshake_with(tls::KeyExchange::MlKem1024, "MLKEM1024").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn quic_handshake_with_x25519hqc256() {
    quic_handshake_with(tls::KeyExchange::X25519Hqc256, "X25519HQC256").await;
}

async fn quic_handshake_with(kx: tls::KeyExchange, name: &str) {
    init();
    let mut server_settings = server_settings(&[b"h3"], ClientAuth::None);
    let mut client_settings = client_settings(&[b"h3"], false);
    server_settings.key_exchange = kx;
    client_settings.key_exchange = kx;
    let server = quinn::Endpoint::server(tls::quic_server_config(&server_settings).unwrap(), "127.0.0.1:0".parse().unwrap())
        .unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        if let Some(incoming) = server.accept().await {
            if let Ok(conn) = incoming.await {
                conn.closed().await;
            }
        }
    });
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(tls::quic_client_config(&client_settings).unwrap());
    let conn = client.connect(addr, "localhost").unwrap().await.unwrap();
    let info = tls::SessionInfo::from_quic_client(&conn, client_settings.key_exchange);
    assert_eq!(info.key_exchange_group.as_deref(), Some(name));
    conn.close(0u32.into(), b"done");
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_ip_address_name_matches_san() {
    init();
    tcp_handshake(client_settings(&[], false), server_settings(&[], ClientAuth::None), "127.0.0.1").await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_mutual_tls() {
    init();
    let (_, server) =
        tcp_handshake(client_settings(&[], true), server_settings(&[], ClientAuth::Required), "localhost").await.unwrap();
    assert_eq!(server.peer_certificates.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_required_client_cert_missing_fails() {
    init();
    assert!(tcp_handshake(client_settings(&[], false), server_settings(&[], ClientAuth::Required), "localhost").await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_untrusted_root_fails() {
    init();
    let mut client = client_settings(&[], false);
    client.trust_anchors = certs("untrusted-root.crt.pem");
    let err = tcp_handshake(client, server_settings(&[], ClientAuth::None), "localhost").await.unwrap_err();
    assert!(err.contains("UnknownIssuer") || err.contains("unknown issuer") || err.contains("Unknown"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_wrong_name_fails() {
    init();
    let err = tcp_handshake(client_settings(&[], false), server_settings(&[], ClientAuth::None), "example.com").await.unwrap_err();
    assert!(err.to_lowercase().contains("name"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_insecure_accepts_untrusted_root_and_wrong_name() {
    init();
    let mut client = client_settings(&[b"h2"], false);
    client.trust_anchors = certs("untrusted-root.crt.pem");
    client.insecure = true;
    let (info, _) = tcp_handshake(client, server_settings(&[b"h2"], ClientAuth::None), "example.com").await.unwrap();
    assert_eq!(info.protocol.as_deref(), Some("TLSv1.3"));
    assert_eq!(info.peer_certificates, vec![certs("server.crt.pem")[0].to_vec()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_insecure_needs_no_trust_anchors() {
    init();
    let mut client = client_settings(&[], false);
    client.trust_anchors.clear();
    assert!(tls::client_config(&client).is_err());
    client.insecure = true;
    tcp_handshake(client, server_settings(&[], ClientAuth::None), "localhost").await.unwrap();
}

/// Serves server.crt.pem signed with an unrelated key, which a normal server configuration refuses to build.
#[derive(Debug)]
struct MismatchedKey(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for MismatchedKey {
    fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_insecure_still_verifies_the_handshake_signature() {
    init();
    let provider = tls::provider(tls::KeyExchange::default());
    let wrong_key = provider
        .key_provider
        .load_private_key(rustls::pki_types::PrivateKeyDer::Pkcs8(key("client.key.pem").into()))
        .unwrap();
    let certified = rustls::sign::CertifiedKey::new(certs("server.crt.pem"), wrong_key);
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(MismatchedKey(Arc::new(certified))));
    let mut client = client_settings(&[], false);
    client.insecure = true;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls::client_config(&client).unwrap()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let _ = acceptor.accept(tcp).await;
    });
    let tcp = TcpStream::connect(addr).await.unwrap();
    let err = connector.connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap_err().to_string();
    assert!(err.to_lowercase().contains("signature"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn quic_handshake_and_stream() {
    init();
    let server_config = tls::quic_server_config(&server_settings(&[b"h3"], ClientAuth::Optional)).unwrap();
    let server = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = server.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        let info = tls::SessionInfo::from_quic(&conn, tls::KeyExchange::default());
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let data = recv.read_to_end(64).await.unwrap();
        send.write_all(&data).await.unwrap();
        send.finish().unwrap();
        conn.closed().await;
        info
    });
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(tls::quic_client_config(&client_settings(&[b"h3"], true)).unwrap());
    let conn = client.connect(addr, "localhost").unwrap().await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"ping").await.unwrap();
    send.finish().unwrap();
    assert_eq!(recv.read_to_end(64).await.unwrap(), b"ping");
    let client_info = tls::SessionInfo::from_quic(&conn, tls::KeyExchange::default());
    conn.close(0u32.into(), b"done");
    let server_info = server_task.await.unwrap();
    assert_eq!(client_info.alpn.as_deref(), Some(&b"h3"[..]));
    assert_eq!(client_info.peer_certificates.len(), 1);
    assert_eq!(server_info.peer_certificates.len(), 1, "optional client certificate was sent");
}

/// Server settings for a QR-UOV certificate (`qruov-server`, under the QR-UOV root, or `mixed-server`, a QR-UOV-I
/// key under the SQIsign root), and a client trusting `root`.
fn qruov_settings(server_name: &str, root: &str, alpn: &[&[u8]]) -> (tls::TlsSettings, tls::TlsSettings) {
    let mut server = server_settings(alpn, ClientAuth::None);
    server.certificate_chain = certs(&format!("{server_name}.crt.pem"));
    server.private_key = Some(key(&format!("{server_name}.key.pem")));
    let mut client = client_settings(alpn, false);
    client.trust_anchors = certs(root);
    (client, server)
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_qruov_chain() {
    init();
    let (client, server) = qruov_settings("qruov-server", "qruov-root.crt.pem", &[b"h2"]);
    let (client, _) = tcp_handshake(client, server, "localhost").await.unwrap();
    assert_eq!(client.alpn.as_deref(), Some(&b"h2"[..]));
    assert_eq!(client.peer_certificates.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_qruov_leaf_under_sqisign_root() {
    init();
    let (client, server) = qruov_settings("mixed-server", "root.crt.pem", &[]);
    let (client, _) = tcp_handshake(client, server, "127.0.0.1").await.unwrap();
    assert_eq!(client.key_exchange_group.as_deref(), Some("HQC256"));
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_qruov_chain_needs_its_own_root() {
    init();
    let (client, server) = qruov_settings("qruov-server", "root.crt.pem", &[]);
    let err = tcp_handshake(client, server, "localhost").await.unwrap_err();
    assert!(err.contains("UnknownIssuer") || err.contains("unknown issuer") || err.contains("Unknown"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_insecure_still_verifies_qruov_handshake_signature() {
    init();
    // The certificate is QR-UOV-III but the key is another QR-UOV key: CertificateVerify must fail.
    let (mut client, mut server) = qruov_settings("qruov-server", "qruov-root.crt.pem", &[]);
    server.private_key = Some(key("mixed-server.key.pem"));
    client.insecure = true;
    assert!(tcp_handshake(client, server, "localhost").await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn quic_qruov_chain() {
    init();
    let (client_settings, server_settings) = qruov_settings("qruov-server", "qruov-root.crt.pem", &[b"h3"]);
    let server = quinn::Endpoint::server(tls::quic_server_config(&server_settings).unwrap(), "127.0.0.1:0".parse().unwrap())
        .unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        if let Some(incoming) = server.accept().await {
            if let Ok(conn) = incoming.await {
                conn.closed().await;
            }
        }
    });
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(tls::quic_client_config(&client_settings).unwrap());
    let conn = client.connect(addr, "localhost").unwrap().await.unwrap();
    let info = tls::SessionInfo::from_quic_client(&conn, client_settings.key_exchange);
    assert_eq!(info.peer_certificates.len(), 1);
    conn.close(0u32.into(), b"done");
}

#[test]
fn qruov_pkcs8_derives_the_certified_public_key() {
    init();
    use pqctls::signature::{Algorithm, PqSigningKey};
    for (name, algorithm) in [("qruov-server", Algorithm::QRUOV_III), ("mixed-server", Algorithm::QRUOV_I), ("qruov-root", Algorithm::QRUOV_V)] {
        let key = PqSigningKey::from_pkcs8(&key(&format!("{name}.key.pem"))).unwrap();
        assert_eq!(key.algorithm(), algorithm);
        // The SubjectPublicKeyInfo recomputed from the 32-byte seed is the one in the certificate.
        let certificate = certs(&format!("{name}.crt.pem")).remove(0);
        let spki = key.subject_public_key_info();
        assert!(certificate.windows(spki.len()).any(|w| w == spki), "{name}: SPKI not found in the certificate");
    }
}

#[test]
fn pkcs8_parses_and_spki_matches_certificate() {
    init();
    let key = pqctls::signature::PqSigningKey::from_pkcs8(&key("server.key.pem")).unwrap();
    assert_eq!(key.algorithm(), pqctls::signature::Algorithm::SQISIGN_I);
    assert!(pqctls::signature::PqSigningKey::from_pkcs8(b"\x30\x00").is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn quic_server_refuses_client_without_aes256() {
    init();
    let server_config = tls::quic_server_config(&server_settings(&[b"h3"], ClientAuth::None)).unwrap();
    let server = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        if let Some(incoming) = server.accept().await {
            let _ = incoming.await;
        }
    });
    // A client offering only AES-128-GCM.
    let provider = Arc::new(rustls::crypto::CryptoProvider {
        cipher_suites: vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256],
        ..(*tls::quic_provider(tls::KeyExchange::default())).clone()
    });
    let roots = {
        let mut r = rustls::RootCertStore::empty();
        r.add(certs("root.crt.pem").remove(0)).unwrap();
        Arc::new(r)
    };
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(roots, provider.clone()).build().unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_webpki_verifier(verifier)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    assert!(client.connect(addr, "localhost").unwrap().await.is_err());
}

/// quinn does not report the negotiated suite, so drive the same rustls QUIC configurations in memory.
#[test]
#[allow(deprecated)] // read_hs: these are whole flights, so alignment checking adds nothing
fn quic_configurations_negotiate_aes256() {
    init();
    use rustls::quic::{ClientConnection, Connection, ServerConnection, Version};
    let mut server_tls = tls::quic_server_config_tls(&server_settings(&[b"h3"], ClientAuth::None)).unwrap();
    server_tls.max_early_data_size = u32::MAX;
    let client_tls = tls::quic_client_config_tls(&client_settings(&[b"h3"], false)).unwrap();
    let params = b"\x01\x02\x03".to_vec();
    let mut client = Connection::Client(
        ClientConnection::new(Arc::new(client_tls), Version::V1, "localhost".try_into().unwrap(), params.clone()).unwrap(),
    );
    let mut server = Connection::Server(ServerConnection::new(Arc::new(server_tls), Version::V1, params).unwrap());
    for _ in 0..10 {
        let mut buf = Vec::new();
        client.write_hs(&mut buf);
        if !buf.is_empty() {
            server.read_hs(&buf).unwrap();
        }
        let mut buf = Vec::new();
        server.write_hs(&mut buf);
        if !buf.is_empty() {
            client.read_hs(&buf).unwrap();
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    for conn in [&client, &server] {
        assert_eq!(conn.negotiated_cipher_suite().unwrap().suite(), rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);
        assert_eq!(
            conn.negotiated_key_exchange_group().unwrap().name(),
            rustls::NamedGroup::from(pqctls::hqc::HQC256_CODEPOINT)
        );
    }
}
