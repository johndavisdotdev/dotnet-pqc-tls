//! HQC (FIPS 207) as a TLS 1.3 key-exchange group, on RustCrypto's pure-Rust `hqc-kem`.
//!
//! The exchange follows the ML-KEM pattern (draft-ietf-tls-mlkem): the client's key share is an HQC encapsulation
//! key, the server encapsulates against it and answers with the ciphertext, and the KEM's 32-byte shared secret is the
//! TLS (EC)DHE input.
//!
//! No codepoint is registered for HQC in TLS, so the groups use the private-use range (RFC 8446 §4.2.7,
//! 0xFE00-0xFEFF). Only peers built with this shim understand them.
//!
//! [`X25519HQC256`] is a hybrid of HQC-256 and X25519, built like X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem): each
//! key share is the HQC part followed by the 32-byte X25519 part, and the shared secret is the HQC secret followed by
//! the X25519 secret (64 bytes). The session stays secure while either component holds.
//!
//! Randomness comes from AWS-LC (the provider's random source) and feeds the crate's deterministic entry points: key
//! generation from a 32-byte seed, encapsulation from a message and salt. Those are FIPS 207's internal algorithms,
//! which the randomized API also uses.

use std::marker::PhantomData;

use hqc_kem::{Ciphertext, EncapsulationKey, HqcKem, HqcParams};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroizing;

/// Private-use codepoint for HQC-128 (NIST level 1).
pub const HQC128_CODEPOINT: u16 = 0xFE41;
/// Private-use codepoint for HQC-192 (NIST level 3).
pub const HQC192_CODEPOINT: u16 = 0xFE42;
/// Private-use codepoint for HQC-256 (NIST level 5).
pub const HQC256_CODEPOINT: u16 = 0xFE43;
/// Private-use codepoint for the X25519 + HQC-256 hybrid.
pub const X25519HQC256_CODEPOINT: u16 = 0xFE44;

pub static HQC128: &dyn SupportedKxGroup = &HqcGroup::<hqc_kem::Hqc128Params>::new(HQC128_CODEPOINT, 16);
pub static HQC192: &dyn SupportedKxGroup = &HqcGroup::<hqc_kem::Hqc192Params>::new(HQC192_CODEPOINT, 24);
pub static HQC256: &dyn SupportedKxGroup = &HqcGroup::<hqc_kem::Hqc256Params>::new(HQC256_CODEPOINT, 32);
pub static X25519HQC256: &dyn SupportedKxGroup = &X25519Hqc256;

const X25519: &dyn SupportedKxGroup = rustls::crypto::aws_lc_rs::kx_group::X25519;
const X25519_SHARE_LEN: usize = 32;

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// The display name of a group this stack negotiates, e.g. "HQC256" or "MLKEM1024".
pub fn group_name(group: NamedGroup) -> String {
    match u16::from(group) {
        HQC128_CODEPOINT => "HQC128".into(),
        HQC192_CODEPOINT => "HQC192".into(),
        HQC256_CODEPOINT => "HQC256".into(),
        X25519HQC256_CODEPOINT => "X25519HQC256".into(),
        _ => format!("{group:?}"),
    }
}

fn random(buffer: &mut [u8]) -> Result<(), Error> {
    aws_lc_rs::rand::fill(buffer).map_err(|_| Error::FailedToGetRandomBytes)
}

pub struct HqcGroup<P> {
    group: u16,
    /// The encapsulated message size: the security level in bytes.
    message_size: usize,
    params: PhantomData<fn() -> P>,
}

impl<P> HqcGroup<P> {
    const fn new(group: u16, message_size: usize) -> Self {
        Self { group, message_size, params: PhantomData }
    }
}

impl<P: HqcParams> std::fmt::Debug for HqcGroup<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&group_name(NamedGroup::from(self.group)))
    }
}

impl<P: HqcParams> SupportedKxGroup for HqcGroup<P>
where
    hqc_kem::DecapsulationKey<P>: Send + Sync,
{
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        random(seed.as_mut())?;
        let (encapsulation_key, decapsulation_key) = HqcKem::<P>::generate_key_deterministic(&seed);
        Ok(Box::new(Active::<P> {
            decapsulation_key,
            encapsulation_key: encapsulation_key.as_ref().to_vec(),
            group: self.name(),
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let encapsulation_key = EncapsulationKey::<P>::try_from(client_share).map_err(|_| INVALID_KEY_SHARE)?;
        let mut message = Zeroizing::new(vec![0u8; self.message_size]);
        let mut salt = [0u8; 16];
        random(&mut message)?;
        random(&mut salt)?;
        let (ciphertext, shared_secret) =
            encapsulation_key.encapsulate_deterministic(&message, &salt).map_err(|e| Error::General(e.to_string()))?;
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: ciphertext.as_ref().to_vec(),
            secret: SharedSecret::from(shared_secret.as_ref()),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::from(self.group)
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Active<P: HqcParams> {
    decapsulation_key: hqc_kem::DecapsulationKey<P>,
    encapsulation_key: Vec<u8>,
    group: NamedGroup,
}

impl<P: HqcParams> ActiveKeyExchange for Active<P>
where
    hqc_kem::DecapsulationKey<P>: Send + Sync,
{
    /// `peer_pub_key` is the server's HQC ciphertext. HQC decapsulation never fails on a well-sized ciphertext (a
    /// tampered one yields an implicit-rejection secret, so the handshake fails at Finished).
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let ciphertext = Ciphertext::<P>::try_from(peer_pub_key).map_err(|_| INVALID_KEY_SHARE)?;
        Ok(SharedSecret::from(self.decapsulation_key.decapsulate(&ciphertext).as_ref()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.encapsulation_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        self.group
    }
}

/// The X25519 + HQC-256 hybrid group (see the module documentation for the share and secret layout).
#[derive(Debug)]
struct X25519Hqc256;

/// Splits a hybrid share into its HQC part and its trailing X25519 part.
fn split_share(share: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let at = share.len().checked_sub(X25519_SHARE_LEN).ok_or(INVALID_KEY_SHARE)?;
    Ok(share.split_at(at))
}

fn combine(hqc: &SharedSecret, x25519: &SharedSecret) -> SharedSecret {
    let mut secret = Vec::with_capacity(hqc.secret_bytes().len() + x25519.secret_bytes().len());
    secret.extend_from_slice(hqc.secret_bytes());
    secret.extend_from_slice(x25519.secret_bytes());
    SharedSecret::from(secret)
}

impl SupportedKxGroup for X25519Hqc256 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let hqc = HQC256.start()?;
        let x25519 = X25519.start()?;
        let share = [hqc.pub_key(), x25519.pub_key()].concat();
        Ok(Box::new(HybridActive { hqc, x25519, share }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (hqc_share, x25519_share) = split_share(client_share)?;
        let hqc = HQC256.start_and_complete(hqc_share)?;
        let x25519 = X25519.start_and_complete(x25519_share).map_err(|_| INVALID_KEY_SHARE)?;
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: [hqc.pub_key.as_slice(), x25519.pub_key.as_slice()].concat(),
            secret: combine(&hqc.secret, &x25519.secret),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::from(X25519HQC256_CODEPOINT)
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct HybridActive {
    hqc: Box<dyn ActiveKeyExchange>,
    x25519: Box<dyn ActiveKeyExchange>,
    share: Vec<u8>,
}

impl ActiveKeyExchange for HybridActive {
    /// `peer_pub_key` is the server's HQC ciphertext followed by its X25519 public key.
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let (hqc_part, x25519_part) = split_share(peer_pub_key)?;
        let hqc = self.hqc.complete(hqc_part)?;
        let x25519 = self.x25519.complete(x25519_part).map_err(|_| INVALID_KEY_SHARE)?;
        Ok(combine(&hqc, &x25519))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::from(X25519HQC256_CODEPOINT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(group: &dyn SupportedKxGroup, share: usize, ciphertext: usize, secret: usize) {
        let client = group.start().unwrap();
        assert_eq!(client.pub_key().len(), share);
        let server = group.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.pub_key.len(), ciphertext);
        let client_secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
        assert_eq!(client_secret.secret_bytes().len(), secret);
    }

    #[test]
    fn hqc_round_trips_at_every_level() {
        round_trip(HQC128, 2241, 4433, 32);
        round_trip(HQC192, 4514, 8978, 32);
        round_trip(HQC256, 7237, 14421, 32);
    }

    #[test]
    fn hybrid_round_trips() {
        round_trip(X25519HQC256, 7237 + 32, 14421 + 32, 64);
    }

    #[test]
    fn hybrid_secret_is_hqc_then_x25519() {
        let client = X25519HQC256.start().unwrap();
        let server = X25519HQC256.start_and_complete(client.pub_key()).unwrap();
        let (hqc_share, _) = split_share(client.pub_key()).unwrap();
        assert_eq!(hqc_share.len(), 7237);
        // Tampering with the X25519 part changes only the second half of the secret.
        let mut tampered = server.pub_key.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x40;
        let secret = client.complete(&tampered).unwrap();
        assert_eq!(secret.secret_bytes()[..32], server.secret.secret_bytes()[..32]);
        assert_ne!(secret.secret_bytes()[32..], server.secret.secret_bytes()[32..]);
    }

    #[test]
    fn hybrid_rejects_misshapen_shares() {
        assert!(X25519HQC256.start_and_complete(&[0u8; 16]).is_err());
        assert!(X25519HQC256.start_and_complete(&[0u8; 7237 + 31]).is_err());
        let client = X25519HQC256.start().unwrap();
        assert!(client.complete(&[0u8; 100]).is_err());
    }

    #[test]
    fn hqc_rejects_misshapen_shares() {
        assert!(HQC256.start_and_complete(&[0u8; 100]).is_err());
        let client = HQC256.start().unwrap();
        assert!(client.complete(&[0u8; 100]).is_err());
    }

    #[test]
    fn hqc_tampered_ciphertext_gives_a_different_secret() {
        let client = HQC256.start().unwrap();
        let mut server = HQC256.start_and_complete(client.pub_key()).unwrap();
        server.pub_key[10] ^= 1;
        let client_secret = client.complete(&server.pub_key).unwrap();
        assert_ne!(client_secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn group_names() {
        assert_eq!(group_name(HQC256.name()), "HQC256");
        assert_eq!(group_name(X25519HQC256.name()), "X25519HQC256");
        assert_eq!(group_name(NamedGroup::MLKEM1024), "MLKEM1024");
    }
}
