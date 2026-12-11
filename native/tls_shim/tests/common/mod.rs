#![allow(dead_code)]
use std::path::PathBuf;

use pqctls::tls::{ClientAuth, KeyExchange, TlsSettings};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

pub fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join(name)
}

/// The .NET runtime identifier of this host, which names the directory the CMake projects build into
/// (artifacts/native/<rid>; see eng/Native/NativeProject.props).
fn runtime_identifier() -> String {
    let os = match std::env::consts::OS {
        "windows" => "win",
        "macos" => "osx",
        _ => "linux",
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        "x86" => "x86",
        "arm" => "arm",
        other => other,
    };
    format!("{os}-{arch}")
}

pub fn init() {
    let dir = std::env::var_os("PQC_SQISIGN_DIR").map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../artifacts/native").join(runtime_identifier())
    });
    pqctls::signature::set_library_directory(&dir);
}

pub fn certs(name: &str) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_file_iter(fixture(name)).unwrap().map(Result::unwrap).collect()
}

pub fn key(name: &str) -> Vec<u8> {
    rustls::pki_types::PrivatePkcs8KeyDer::from_pem_file(fixture(name)).unwrap().secret_pkcs8_der().to_vec()
}

pub fn server_settings(alpn: &[&[u8]], client_auth: ClientAuth) -> TlsSettings {
    TlsSettings {
        trust_anchors: certs("root.crt.pem"),
        certificate_chain: certs("server.crt.pem"),
        private_key: Some(key("server.key.pem")),
        alpn: alpn.iter().map(|p| p.to_vec()).collect(),
        client_auth: Some(client_auth),
        insecure: false,
        key_exchange: KeyExchange::default(),
    }
}

pub fn client_settings(alpn: &[&[u8]], with_cert: bool) -> TlsSettings {
    TlsSettings {
        trust_anchors: certs("root.crt.pem"),
        certificate_chain: if with_cert { certs("client.crt.pem") } else { vec![] },
        private_key: with_cert.then(|| key("client.key.pem")),
        alpn: alpn.iter().map(|p| p.to_vec()).collect(),
        client_auth: None,
        insecure: false,
        key_exchange: KeyExchange::default(),
    }
}
