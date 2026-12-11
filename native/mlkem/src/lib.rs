//! libpqcmlkem: ML-KEM (FIPS 203) for PqcCrypto, on every platform (System.Security.Cryptography.MLKem is not
//! available on Apple platforms, and on Linux needs OpenSSL 3.5). Wraps RustCrypto's `ml-kem`. See
//! include/pqcmlkem.h for the C ABI.
//!
//! The functions are stateless and work on caller-owned buffers: keys are passed in their FIPS 203 byte encodings,
//! and the caller supplies all randomness (the keygen seed `d || z` and the encapsulation message `m`), so the
//! library needs no RNG of its own. Buffer lengths follow from the parameter set (see `pqc_mlkem_sizes`).

use std::slice;

use ml_kem::array::typenum::Unsigned;
use ml_kem::kem::{Decapsulate, KeyExport, KeySizeUser};
#[allow(deprecated)]
use ml_kem::ExpandedKeyEncoding;
use ml_kem::array::Array;
use ml_kem::{DecapsulationKey, EncapsulationKey, Kem, MlKem512, MlKem768, MlKem1024, Seed, B32};
use zeroize::Zeroize;

pub const PQC_MLKEM_OK: i32 = 0;
/// Unknown parameter set, or a null pointer.
pub const PQC_MLKEM_E_ARGUMENT: i32 = -1;
/// The key failed the FIPS 203 input checks (§7.2 for an encapsulation key, §7.3 for a decapsulation key).
pub const PQC_MLKEM_E_INVALID_KEY: i32 = -2;

pub const SEED_BYTES: usize = 64;
pub const MESSAGE_BYTES: usize = 32;
pub const SHARED_SECRET_BYTES: usize = 32;

/// Runs `$body` with `$P` bound to the ML-KEM parameter set named by `$ps` (512, 768 or 1024).
macro_rules! with_parameter_set {
    ($ps:expr, $P:ident => $body:expr) => {
        match $ps {
            512 => {
                type $P = MlKem512;
                $body
            }
            768 => {
                type $P = MlKem768;
                $body
            }
            1024 => {
                type $P = MlKem1024;
                $body
            }
            _ => PQC_MLKEM_E_ARGUMENT,
        }
    };
}

/// Byte lengths of the parameter set `$P`: (encapsulation key, expanded decapsulation key, ciphertext). A macro, not
/// a generic function: ml-kem keeps the trait bounds such a function would need private.
macro_rules! sizes {
    ($P:ty) => {{
        #[allow(deprecated)]
        let dk = <DecapsulationKey<$P> as ExpandedKeyEncoding>::EncodedSize::USIZE;
        (<EncapsulationKey<$P> as KeySizeUser>::KeySize::USIZE, dk, <$P as Kem>::CiphertextSize::USIZE)
    }};
}

/// # Safety
/// `pointer` must be valid for reads of `length` bytes (it is checked for null).
unsafe fn input<'a>(pointer: *const u8, length: usize) -> Option<&'a [u8]> {
    if pointer.is_null() { None } else { Some(unsafe { slice::from_raw_parts(pointer, length) }) }
}

/// # Safety
/// `pointer` must be valid for writes of `length` bytes (it is checked for null).
unsafe fn output<'a>(pointer: *mut u8, length: usize) -> Option<&'a mut [u8]> {
    if pointer.is_null() { None } else { Some(unsafe { slice::from_raw_parts_mut(pointer, length) }) }
}

/// Writes the encapsulation key, expanded decapsulation key and ciphertext lengths of a parameter set.
///
/// # Safety
/// Each pointer must be null or valid for writing one `size_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_mlkem_sizes(
    parameter_set: u32,
    encapsulation_key_bytes: *mut usize,
    decapsulation_key_bytes: *mut usize,
    ciphertext_bytes: *mut usize,
) -> i32 {
    with_parameter_set!(parameter_set, P => {
        let (ek, dk, ct) = sizes!(P);
        // SAFETY: caller contract.
        unsafe {
            if !encapsulation_key_bytes.is_null() { *encapsulation_key_bytes = ek; }
            if !decapsulation_key_bytes.is_null() { *decapsulation_key_bytes = dk; }
            if !ciphertext_bytes.is_null() { *ciphertext_bytes = ct; }
        }
        PQC_MLKEM_OK
    })
}

/// ML-KEM.KeyGen_internal(d, z) from the 64-byte seed `d || z`: writes the encapsulation key and the expanded
/// decapsulation key.
///
/// # Safety
/// `seed` must hold 64 readable bytes; the outputs must have room for the parameter set's key lengths.
#[unsafe(no_mangle)]
#[allow(deprecated)]
pub unsafe extern "C" fn pqc_mlkem_keypair_from_seed(
    parameter_set: u32,
    seed: *const u8,
    encapsulation_key: *mut u8,
    decapsulation_key: *mut u8,
) -> i32 {
    with_parameter_set!(parameter_set, P => {
        let (ek_len, dk_len, _) = sizes!(P);
        // SAFETY: caller contract.
        let (Some(seed), Some(ek_out), Some(dk_out)) = (unsafe { input(seed, SEED_BYTES) },
            unsafe { output(encapsulation_key, ek_len) }, unsafe { output(decapsulation_key, dk_len) }) else {
            return PQC_MLKEM_E_ARGUMENT;
        };
        let mut seed = Seed::try_from(seed).expect("seed length");
        let dk = DecapsulationKey::<P>::from_seed(seed);
        seed.zeroize();
        ek_out.copy_from_slice(&dk.encapsulation_key().to_bytes());
        let mut expanded = dk.to_expanded_bytes();
        dk_out.copy_from_slice(&expanded);
        expanded.zeroize();
        PQC_MLKEM_OK
    })
}

/// Checks an expanded decapsulation key (FIPS 203 §7.3: its embedded encapsulation key passes §7.2 and matches the
/// embedded hash H(ek)), and writes that encapsulation key.
///
/// # Safety
/// `decapsulation_key` must hold the parameter set's expanded key length; `encapsulation_key` must have room for an
/// encapsulation key.
#[unsafe(no_mangle)]
#[allow(deprecated)]
pub unsafe extern "C" fn pqc_mlkem_check_decapsulation_key(
    parameter_set: u32,
    decapsulation_key: *const u8,
    encapsulation_key: *mut u8,
) -> i32 {
    with_parameter_set!(parameter_set, P => {
        let (ek_len, dk_len, _) = sizes!(P);
        // SAFETY: caller contract.
        let (Some(dk), Some(ek_out)) = (unsafe { input(decapsulation_key, dk_len) },
            unsafe { output(encapsulation_key, ek_len) }) else {
            return PQC_MLKEM_E_ARGUMENT;
        };
        let mut expanded = Array::try_from(dk).expect("decapsulation key length");
        let parsed = DecapsulationKey::<P>::from_expanded_bytes(&expanded);
        expanded.zeroize();
        match parsed {
            Ok(dk) => {
                ek_out.copy_from_slice(&dk.encapsulation_key().to_bytes());
                PQC_MLKEM_OK
            }
            Err(_) => PQC_MLKEM_E_INVALID_KEY,
        }
    })
}

/// Checks an encapsulation key (FIPS 203 §7.2: every coefficient is reduced modulo q).
///
/// # Safety
/// `encapsulation_key` must hold the parameter set's encapsulation key length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_mlkem_check_encapsulation_key(parameter_set: u32, encapsulation_key: *const u8) -> i32 {
    with_parameter_set!(parameter_set, P => {
        let (ek_len, _, _) = sizes!(P);
        // SAFETY: caller contract.
        let Some(ek) = (unsafe { input(encapsulation_key, ek_len) }) else { return PQC_MLKEM_E_ARGUMENT };
        match EncapsulationKey::<P>::new(&Array::try_from(ek).expect("encapsulation key length")) {
            Ok(_) => PQC_MLKEM_OK,
            Err(_) => PQC_MLKEM_E_INVALID_KEY,
        }
    })
}

/// ML-KEM.Encaps_internal(ek, m): writes the ciphertext and the 32-byte shared secret. `m` must be 32 fresh,
/// uniformly random bytes, never reused.
///
/// # Safety
/// `encapsulation_key` must hold an encapsulation key and `message` 32 bytes; `ciphertext` must have room for the
/// parameter set's ciphertext length and `shared_secret` for 32 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_mlkem_encapsulate(
    parameter_set: u32,
    encapsulation_key: *const u8,
    message: *const u8,
    ciphertext: *mut u8,
    shared_secret: *mut u8,
) -> i32 {
    with_parameter_set!(parameter_set, P => {
        let (ek_len, _, ct_len) = sizes!(P);
        // SAFETY: caller contract.
        let (Some(ek), Some(m), Some(ct_out), Some(ss_out)) = (unsafe { input(encapsulation_key, ek_len) },
            unsafe { input(message, MESSAGE_BYTES) }, unsafe { output(ciphertext, ct_len) },
            unsafe { output(shared_secret, SHARED_SECRET_BYTES) }) else {
            return PQC_MLKEM_E_ARGUMENT;
        };
        let Ok(ek) = EncapsulationKey::<P>::new(&Array::try_from(ek).expect("encapsulation key length")) else {
            return PQC_MLKEM_E_INVALID_KEY;
        };
        let mut m = B32::try_from(m).expect("message length");
        let (ct, mut ss) = ek.encapsulate_deterministic(&m);
        m.zeroize();
        ct_out.copy_from_slice(&ct);
        ss_out.copy_from_slice(&ss);
        ss.zeroize();
        PQC_MLKEM_OK
    })
}

/// ML-KEM.Decaps(dk, c) with an expanded decapsulation key: writes the 32-byte shared secret. A ciphertext that
/// was tampered with yields an unrelated pseudorandom secret (implicit rejection), not an error.
///
/// # Safety
/// `decapsulation_key` must hold an expanded decapsulation key and `ciphertext` a ciphertext of the parameter
/// set's lengths; `shared_secret` must have room for 32 bytes.
#[unsafe(no_mangle)]
#[allow(deprecated)]
pub unsafe extern "C" fn pqc_mlkem_decapsulate(
    parameter_set: u32,
    decapsulation_key: *const u8,
    ciphertext: *const u8,
    shared_secret: *mut u8,
) -> i32 {
    with_parameter_set!(parameter_set, P => {
        let (_, dk_len, ct_len) = sizes!(P);
        // SAFETY: caller contract.
        let (Some(dk), Some(ct), Some(ss_out)) = (unsafe { input(decapsulation_key, dk_len) },
            unsafe { input(ciphertext, ct_len) }, unsafe { output(shared_secret, SHARED_SECRET_BYTES) }) else {
            return PQC_MLKEM_E_ARGUMENT;
        };
        let mut expanded = Array::try_from(dk).expect("decapsulation key length");
        let parsed = DecapsulationKey::<P>::from_expanded_bytes(&expanded);
        expanded.zeroize();
        let Ok(dk) = parsed else { return PQC_MLKEM_E_INVALID_KEY };
        let mut ss = dk.decapsulate(&Array::try_from(ct).expect("ciphertext length"));
        ss_out.copy_from_slice(&ss);
        ss.zeroize();
        PQC_MLKEM_OK
    })
}
