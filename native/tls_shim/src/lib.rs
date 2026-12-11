//! pqctls: a post-quantum TLS 1.3 / HTTP stack for .NET (PqcTls.Native).
//!
//! * [`signature`]: SQIsign and QR-UOV certificates and signatures, for rustls and webpki.
//! * [`hqc`]: HQC key exchange groups (and the X25519 + HQC-256 hybrid).
//! * [`tls`]: the TLS policy (HQC or ML-KEM, AES-256-GCM, SQIsign or QR-UOV) and rustls/quinn configurations.
//! * [`ffi`]: the C ABI: HTTP client (HTTP/1.1, HTTP/2, HTTP/3) and server transports (TLS/TCP, QUIC) for Kestrel.

pub mod ffi;
pub mod hqc;
pub mod signature;
pub mod tls;
