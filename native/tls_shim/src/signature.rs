//! Post-quantum signatures for rustls and webpki: SQIsign and QR-UOV, each at NIST levels I, III and V, through the
//! same native libraries the .NET wrappers use:
//!
//! * `libpqcsqisign_<parameter set>`, built from the-sqisign by TheSQISign.cmakeproj;
//! * `libpqcqruov_<parameter set>`, built from the vendored QR-UOV round 3 code by QRUOV.cmakeproj.
//!
//! [`PqSigningKey`] signs the TLS 1.3 CertificateVerify message (server, and client with mutual TLS), and
//! [`SUPPORTED_ALGORITHMS`] verifies certificate chains (webpki) and CertificateVerify signatures. A chain may mix the
//! two families (a SQIsign CA can certify a QR-UOV key and vice versa).
//!
//! Object identifiers name both the key and the signature algorithm, with no parameters, as in PqcCrypto:
//! 1.3.6.1.4.1.66221.11 / .12 / .13 for SQIsign and .21 / .22 / .23 for QR-UOV, at levels I / III / V. TLS has no
//! code points for either, so this uses the private-use SignatureScheme values 0xFE11 / 0xFE12 / 0xFE13 (SQIsign) and
//! 0xFE21 / 0xFE22 / 0xFE23 (QR-UOV).

use std::ffi::{c_int, c_uchar, c_ulonglong, c_void};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};

use libloading::Library;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer};
use rustls::sign::{Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};
use zeroize::Zeroizing;

/// A signature scheme family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    /// SQIsign (isogenies). The secret key embeds the public key.
    SqiSign,
    /// QR-UOV round 3, q = 127, L = 10, SHAKE public-seed expansion (multivariate). The secret key is a 32-byte seed
    /// from which the public key is recomputed.
    QrUov,
}

/// A NIST security level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Level {
    I,
    III,
    V,
}

/// One signature algorithm: a family at a level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Algorithm {
    pub family: Family,
    pub level: Level,
}

impl Algorithm {
    pub const SQISIGN_I: Algorithm = Algorithm { family: Family::SqiSign, level: Level::I };
    pub const SQISIGN_III: Algorithm = Algorithm { family: Family::SqiSign, level: Level::III };
    pub const SQISIGN_V: Algorithm = Algorithm { family: Family::SqiSign, level: Level::V };
    pub const QRUOV_I: Algorithm = Algorithm { family: Family::QrUov, level: Level::I };
    pub const QRUOV_III: Algorithm = Algorithm { family: Family::QrUov, level: Level::III };
    pub const QRUOV_V: Algorithm = Algorithm { family: Family::QrUov, level: Level::V };

    pub const ALL: [Algorithm; 6] =
        [Self::SQISIGN_I, Self::SQISIGN_III, Self::SQISIGN_V, Self::QRUOV_I, Self::QRUOV_III, Self::QRUOV_V];

    fn index(self) -> usize {
        let level = match self.level {
            Level::I => 0,
            Level::III => 1,
            Level::V => 2,
        };
        match self.family {
            Family::SqiSign => level,
            Family::QrUov => 3 + level,
        }
    }

    /// The display name, as PqcCrypto reports it: "SQIsign-I" ... "QR-UOV-V".
    pub fn name(self) -> &'static str {
        match (self.family, self.level) {
            (Family::SqiSign, Level::I) => "SQIsign-I",
            (Family::SqiSign, Level::III) => "SQIsign-III",
            (Family::SqiSign, Level::V) => "SQIsign-V",
            (Family::QrUov, Level::I) => "QR-UOV-I",
            (Family::QrUov, Level::III) => "QR-UOV-III",
            (Family::QrUov, Level::V) => "QR-UOV-V",
        }
    }

    /// The parameter set the native library implements.
    pub fn parameter_set(self) -> &'static str {
        match (self.family, self.level) {
            (Family::SqiSign, Level::I) => "p324_3",
            (Family::SqiSign, Level::III) => "p500_27",
            (Family::SqiSign, Level::V) => "p664_17",
            (Family::QrUov, Level::I) => "1q127L10",
            (Family::QrUov, Level::III) => "3q127L10",
            (Family::QrUov, Level::V) => "5q127L10",
        }
    }

    /// Library base name, and the prefix of its exported symbols.
    fn library(self) -> (String, &'static str) {
        match self.family {
            Family::SqiSign => (format!("pqcsqisign_{}", self.parameter_set()), "pqc_sqisign_"),
            Family::QrUov => (format!("pqcqruov_{}", self.parameter_set()), "pqc_qruov_"),
        }
    }

    /// The TLS SignatureScheme (private-use range) for CertificateVerify.
    pub fn scheme(self) -> SignatureScheme {
        let family = match self.family {
            Family::SqiSign => 0xFE10,
            Family::QrUov => 0xFE20,
        };
        let level = match self.level {
            Level::I => 1,
            Level::III => 2,
            Level::V => 3,
        };
        SignatureScheme::Unknown(family + level)
    }

    /// The DER OBJECT IDENTIFIER (tag, length, value).
    pub fn oid_der(self) -> &'static [u8] {
        // 1.3.6.1.4.1.66221.<arc>: 2B 06 01 04 01 | 84 85 2D (66221) | arc
        match (self.family, self.level) {
            (Family::SqiSign, Level::I) => &[0x06, 0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x84, 0x85, 0x2D, 0x0B],
            (Family::SqiSign, Level::III) => &[0x06, 0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x84, 0x85, 0x2D, 0x0C],
            (Family::SqiSign, Level::V) => &[0x06, 0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x84, 0x85, 0x2D, 0x0D],
            (Family::QrUov, Level::I) => &[0x06, 0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x84, 0x85, 0x2D, 0x15],
            (Family::QrUov, Level::III) => &[0x06, 0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x84, 0x85, 0x2D, 0x16],
            (Family::QrUov, Level::V) => &[0x06, 0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x84, 0x85, 0x2D, 0x17],
        }
    }

    /// The AlgorithmIdentifier contents (the OID; no parameters), as webpki compares them.
    pub fn algorithm_identifier(self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(self.oid_der())
    }

    pub fn from_oid_der(oid: &[u8]) -> Option<Algorithm> {
        Algorithm::ALL.into_iter().find(|a| a.oid_der() == oid)
    }

    pub fn from_scheme(scheme: SignatureScheme) -> Option<Algorithm> {
        Algorithm::ALL.into_iter().find(|a| a.scheme() == scheme)
    }
}

// ------------------------------------------------------------------------------------------------- native libraries

type RngCallback = unsafe extern "C" fn(ctx: *mut c_void, buf: *mut c_uchar, len: c_ulonglong) -> c_int;
type SizeFn = unsafe extern "C" fn() -> c_int;
type SignFn = unsafe extern "C" fn(
    sig: *mut c_uchar,
    siglen: *mut c_ulonglong,
    m: *const c_uchar,
    mlen: c_ulonglong,
    sk: *const c_uchar,
    rng: RngCallback,
    rng_ctx: *mut c_void,
) -> c_int;
type VerifyFn =
    unsafe extern "C" fn(sig: *const c_uchar, siglen: c_ulonglong, m: *const c_uchar, mlen: c_ulonglong, pk: *const c_uchar) -> c_int;
type PublicKeyFn = unsafe extern "C" fn(pk: *mut c_uchar, sk: *const c_uchar) -> c_int;

struct NativeLibrary {
    sign: SignFn,
    verify: VerifyFn,
    /// QR-UOV: recomputes the public key from the secret seed. (A SQIsign secret key starts with its public key.)
    public_key: Option<PublicKeyFn>,
    public_key_bytes: usize,
    secret_key_bytes: usize,
    signature_bytes: usize,
    // Keeps the function pointers above valid.
    _library: Library,
}

static LIBRARY_DIRECTORY: RwLock<Option<PathBuf>> = RwLock::new(None);
static LIBRARIES: [OnceLock<Result<NativeLibrary, String>>; Algorithm::ALL.len()] = [const { OnceLock::new() }; Algorithm::ALL.len()];

/// Sets the directory holding the `libpqcsqisign_*` and `libpqcqruov_*` libraries. Must be called before the first
/// signature operation to take effect; otherwise `$PQC_SIGNATURE_DIR` (or the older `$PQC_SQISIGN_DIR`) is used, and
/// then the platform's default library search.
pub fn set_library_directory(directory: &Path) {
    *LIBRARY_DIRECTORY.write().unwrap() = Some(directory.to_path_buf());
}

fn library_file_name(base: &str) -> String {
    if cfg!(target_os = "windows") {
        format!("{base}.dll")
    } else if cfg!(target_os = "macos") {
        format!("lib{base}.dylib")
    } else {
        format!("lib{base}.so")
    }
}

fn load(algorithm: Algorithm) -> Result<NativeLibrary, String> {
    let (base, prefix) = algorithm.library();
    let name = library_file_name(&base);
    let directory = LIBRARY_DIRECTORY
        .read()
        .unwrap()
        .clone()
        .or_else(|| std::env::var_os("PQC_SIGNATURE_DIR").map(PathBuf::from))
        .or_else(|| std::env::var_os("PQC_SQISIGN_DIR").map(PathBuf::from));
    let path = match directory {
        Some(dir) => dir.join(&name),
        None => PathBuf::from(&name),
    };
    // SAFETY: loading the shims runs no initialisation code with preconditions.
    let library = unsafe { Library::new(&path) }.map_err(|e| format!("cannot load {}: {e}", path.display()))?;
    let symbol = |name: &str| format!("{prefix}{name}\0").into_bytes();
    // SAFETY: the symbol types match pqc_sqisign.c and pqc_qruov.c.
    unsafe {
        let size = |name: &str| -> Result<usize, String> {
            let f = library.get::<SizeFn>(&symbol(name)).map_err(|e| e.to_string())?;
            Ok(f() as usize)
        };
        let public_key = match algorithm.family {
            Family::SqiSign => None,
            Family::QrUov => Some(*library.get::<PublicKeyFn>(&symbol("public_key")).map_err(|e| e.to_string())?),
        };
        Ok(NativeLibrary {
            public_key_bytes: size("public_key_bytes")?,
            secret_key_bytes: size("secret_key_bytes")?,
            signature_bytes: size("signature_bytes")?,
            sign: *library.get::<SignFn>(&symbol("sign")).map_err(|e| e.to_string())?,
            verify: *library.get::<VerifyFn>(&symbol("verify")).map_err(|e| e.to_string())?,
            public_key,
            _library: library,
        })
    }
}

fn library(algorithm: Algorithm) -> Result<&'static NativeLibrary, String> {
    LIBRARIES[algorithm.index()].get_or_init(|| load(algorithm)).as_ref().map_err(Clone::clone)
}

/// Fills the buffer from AWS-LC's CSPRNG. Returns non-zero on failure, which makes signing fail closed.
unsafe extern "C" fn fill_random(_ctx: *mut c_void, buf: *mut c_uchar, len: c_ulonglong) -> c_int {
    if len == 0 {
        return 0;
    }
    // SAFETY: the shim passes a writable buffer of `len` bytes.
    let out = unsafe { std::slice::from_raw_parts_mut(buf, len as usize) };
    match aws_lc_rs::rand::fill(out) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

pub fn public_key_size(algorithm: Algorithm) -> Result<usize, String> {
    Ok(library(algorithm)?.public_key_bytes)
}

/// The public key of a raw secret key.
pub fn public_key(algorithm: Algorithm, secret_key: &[u8]) -> Result<Vec<u8>, String> {
    let lib = library(algorithm)?;
    if secret_key.len() != lib.secret_key_bytes {
        return Err(format!("{} secret key must be {} bytes", algorithm.name(), lib.secret_key_bytes));
    }
    match lib.public_key {
        None => Ok(secret_key[..lib.public_key_bytes].to_vec()),
        Some(derive) => {
            let mut public_key = vec![0u8; lib.public_key_bytes];
            // SAFETY: buffer sizes match the parameter set.
            let rc = unsafe { derive(public_key.as_mut_ptr(), secret_key.as_ptr()) };
            if rc != 0 {
                return Err(format!("{} public key computation failed ({rc})", algorithm.name()));
            }
            Ok(public_key)
        }
    }
}

/// Signs `message` with a raw secret key.
pub fn sign(algorithm: Algorithm, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
    let lib = library(algorithm)?;
    if secret_key.len() != lib.secret_key_bytes {
        return Err(format!("{} secret key must be {} bytes", algorithm.name(), lib.secret_key_bytes));
    }
    let mut signature = vec![0u8; lib.signature_bytes];
    let mut length: c_ulonglong = 0;
    // SAFETY: buffer sizes match the parameter set; the RNG callback needs no context.
    let rc = unsafe {
        (lib.sign)(
            signature.as_mut_ptr(),
            &mut length,
            message.as_ptr(),
            message.len() as c_ulonglong,
            secret_key.as_ptr(),
            fill_random,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 || length as usize > signature.len() {
        return Err(format!("{} signing failed ({rc})", algorithm.name()));
    }
    signature.truncate(length as usize);
    Ok(signature)
}

/// Verifies a signature. Any failure, including a library that cannot be loaded, is "invalid".
pub fn verify(algorithm: Algorithm, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(lib) = library(algorithm) else { return false };
    if public_key.len() != lib.public_key_bytes || signature.len() != lib.signature_bytes {
        return false;
    }
    // SAFETY: sizes checked above.
    unsafe {
        (lib.verify)(
            signature.as_ptr(),
            signature.len() as c_ulonglong,
            message.as_ptr(),
            message.len() as c_ulonglong,
            public_key.as_ptr(),
        ) == 0
    }
}

// ------------------------------------------------------------------------------------------------- webpki

#[derive(Debug)]
struct PqVerification(Algorithm);

impl SignatureVerificationAlgorithm for PqVerification {
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        if verify(self.0, public_key, message, signature) { Ok(()) } else { Err(InvalidSignature) }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.0.algorithm_identifier()
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.0.algorithm_identifier()
    }

    fn fips(&self) -> bool {
        false
    }
}

pub static SQISIGN_I: &dyn SignatureVerificationAlgorithm = &PqVerification(Algorithm::SQISIGN_I);
pub static SQISIGN_III: &dyn SignatureVerificationAlgorithm = &PqVerification(Algorithm::SQISIGN_III);
pub static SQISIGN_V: &dyn SignatureVerificationAlgorithm = &PqVerification(Algorithm::SQISIGN_V);
pub static QRUOV_I: &dyn SignatureVerificationAlgorithm = &PqVerification(Algorithm::QRUOV_I);
pub static QRUOV_III: &dyn SignatureVerificationAlgorithm = &PqVerification(Algorithm::QRUOV_III);
pub static QRUOV_V: &dyn SignatureVerificationAlgorithm = &PqVerification(Algorithm::QRUOV_V);

/// The only signature algorithms this stack accepts, for certificates and for CertificateVerify.
pub static SUPPORTED_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[SQISIGN_I, SQISIGN_III, SQISIGN_V, QRUOV_I, QRUOV_III, QRUOV_V],
    mapping: &[
        // Offered in this order; a signer uses the one scheme of its key, so the order only matters to peers with
        // several keys. Strongest first within each family.
        (SignatureScheme::Unknown(0xFE13), &[SQISIGN_V]),
        (SignatureScheme::Unknown(0xFE12), &[SQISIGN_III]),
        (SignatureScheme::Unknown(0xFE11), &[SQISIGN_I]),
        (SignatureScheme::Unknown(0xFE23), &[QRUOV_V]),
        (SignatureScheme::Unknown(0xFE22), &[QRUOV_III]),
        (SignatureScheme::Unknown(0xFE21), &[QRUOV_I]),
    ],
};

// ------------------------------------------------------------------------------------------------- signing keys

/// A SQIsign or QR-UOV private key, signing TLS 1.3 CertificateVerify messages.
pub struct PqSigningKey {
    algorithm: Algorithm,
    secret_key: Arc<Zeroizing<Vec<u8>>>,
    spki: Vec<u8>,
}

impl std::fmt::Debug for PqSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqSigningKey").field("algorithm", &self.algorithm).finish_non_exhaustive()
    }
}

impl PqSigningKey {
    /// Parses a PKCS#8 PrivateKeyInfo as written by PqcCrypto (v0 or v1): the privateKey OCTET STRING holds the raw
    /// secret key (for SQIsign, which begins with the public key; for QR-UOV, the 32-byte seed).
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, String> {
        let (body, rest) = der::read(der, der::SEQUENCE).ok_or("PKCS#8: not a SEQUENCE")?;
        if !rest.is_empty() {
            return Err("PKCS#8: trailing data".into());
        }
        let (version, body) = der::read(body, der::INTEGER).ok_or("PKCS#8: missing version")?;
        if version != [0] && version != [1] {
            return Err("PKCS#8: unsupported version".into());
        }
        let (algorithm, body) = der::read(body, der::SEQUENCE).ok_or("PKCS#8: missing algorithm")?;
        let algorithm =
            Algorithm::from_oid_der(algorithm).ok_or("PKCS#8: not a SQIsign or QR-UOV key (or has parameters)")?;
        let (secret_key, _attributes_and_public_key) = der::read(body, der::OCTET_STRING).ok_or("PKCS#8: missing key")?;
        Self::from_raw(algorithm, secret_key.to_vec())
    }

    pub fn from_raw(algorithm: Algorithm, secret_key: Vec<u8>) -> Result<Self, String> {
        let secret_key = Zeroizing::new(secret_key);
        let public_key = public_key(algorithm, &secret_key)?;
        let spki = der::subject_public_key_info(algorithm, &public_key);
        Ok(Self { algorithm, secret_key: Arc::new(secret_key), spki })
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// DER SubjectPublicKeyInfo of the key.
    pub fn subject_public_key_info(&self) -> &[u8] {
        &self.spki
    }
}

impl SigningKey for PqSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = self.algorithm.scheme();
        offered.contains(&scheme).then(|| {
            Box::new(PqSigner { algorithm: self.algorithm, secret_key: self.secret_key.clone() }) as Box<dyn Signer>
        })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0xFE)
    }
}

#[derive(Debug)]
struct PqSigner {
    algorithm: Algorithm,
    secret_key: Arc<Zeroizing<Vec<u8>>>,
}

impl Signer for PqSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        sign(self.algorithm, &self.secret_key, message).map_err(rustls::Error::General)
    }

    fn scheme(&self) -> SignatureScheme {
        self.algorithm.scheme()
    }
}

/// Loads SQIsign and QR-UOV PKCS#8 keys for rustls ([`rustls::crypto::KeyProvider`]).
#[derive(Debug)]
pub struct PqKeyProvider;

impl rustls::crypto::KeyProvider for PqKeyProvider {
    fn load_private_key(&self, key_der: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, rustls::Error> {
        match key_der {
            PrivateKeyDer::Pkcs8(der) => PqSigningKey::from_pkcs8(der.secret_pkcs8_der())
                .map(|k| Arc::new(k) as Arc<dyn SigningKey>)
                .map_err(rustls::Error::General),
            _ => Err(rustls::Error::General("only SQIsign and QR-UOV PKCS#8 private keys are supported".into())),
        }
    }

    fn fips(&self) -> bool {
        false
    }
}

/// Minimal DER reading/writing for the structures above.
mod der {
    use super::Algorithm;

    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const SEQUENCE: u8 = 0x30;

    /// Reads one TLV with the given tag; returns (contents, remaining input).
    pub fn read(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        let (&t, rest) = input.split_first()?;
        if t != tag {
            return None;
        }
        let (&first, rest) = rest.split_first()?;
        let (length, rest) = if first < 0x80 {
            (first as usize, rest)
        } else {
            let n = (first & 0x7F) as usize;
            if n == 0 || n > 4 || rest.len() < n || rest[0] == 0 {
                return None;
            }
            let length = rest[..n].iter().fold(0usize, |acc, &b| (acc << 8) | b as usize);
            if length < 0x80 {
                return None; // not minimal
            }
            (length, &rest[n..])
        };
        (rest.len() >= length).then(|| rest.split_at(length))
    }

    pub fn write(tag: u8, contents: &[u8], out: &mut Vec<u8>) {
        out.push(tag);
        let n = contents.len();
        if n < 0x80 {
            out.push(n as u8);
        } else {
            let bytes = n.to_be_bytes();
            let skip = bytes.iter().take_while(|&&b| b == 0).count();
            out.push(0x80 | (bytes.len() - skip) as u8);
            out.extend_from_slice(&bytes[skip..]);
        }
        out.extend_from_slice(contents);
    }

    /// SEQUENCE { SEQUENCE { OID }, BIT STRING key }
    pub fn subject_public_key_info(algorithm: Algorithm, public_key: &[u8]) -> Vec<u8> {
        let mut algorithm_identifier = Vec::new();
        write(SEQUENCE, algorithm.oid_der(), &mut algorithm_identifier);
        let mut bits = vec![0u8];
        bits.extend_from_slice(public_key);
        let mut body = algorithm_identifier;
        write(BIT_STRING, &bits, &mut body);
        let mut out = Vec::new();
        write(SEQUENCE, &body, &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schemes_oids_and_indices_are_distinct() {
        for (i, a) in Algorithm::ALL.iter().enumerate() {
            assert_eq!(a.index(), i);
            assert_eq!(Algorithm::from_scheme(a.scheme()), Some(*a));
            assert_eq!(Algorithm::from_oid_der(a.oid_der()), Some(*a));
            assert!(SUPPORTED_ALGORITHMS.mapping.iter().any(|(s, _)| *s == a.scheme()), "{} not offered", a.name());
        }
        assert_eq!(Algorithm::QRUOV_III.scheme(), SignatureScheme::Unknown(0xFE22));
        assert_eq!(Algorithm::SQISIGN_V.scheme(), SignatureScheme::Unknown(0xFE13));
    }
}
