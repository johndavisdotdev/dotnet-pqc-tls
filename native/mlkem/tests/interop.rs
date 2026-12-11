//! The C ABI, checked against AWS-LC's independent ML-KEM implementation (aws-lc-rs), at every parameter set.

use aws_lc_rs::kem::{self, Ciphertext, DecapsulationKey, EncapsulationKey};
use pqcmlkem::*;

const PARAMETER_SETS: [u32; 3] = [512, 768, 1024];

fn aws_algorithm(ps: u32) -> &'static kem::Algorithm {
    match ps {
        512 => &kem::ML_KEM_512,
        768 => &kem::ML_KEM_768,
        _ => &kem::ML_KEM_1024,
    }
}

fn sizes(ps: u32) -> (usize, usize, usize) {
    let (mut ek, mut dk, mut ct) = (0, 0, 0);
    assert_eq!(unsafe { pqc_mlkem_sizes(ps, &mut ek, &mut dk, &mut ct) }, PQC_MLKEM_OK);
    (ek, dk, ct)
}

fn keypair(ps: u32, seed: &[u8; 64]) -> (Vec<u8>, Vec<u8>) {
    let (ek_len, dk_len, _) = sizes(ps);
    let (mut ek, mut dk) = (vec![0; ek_len], vec![0; dk_len]);
    assert_eq!(unsafe { pqc_mlkem_keypair_from_seed(ps, seed.as_ptr(), ek.as_mut_ptr(), dk.as_mut_ptr()) }, PQC_MLKEM_OK);
    (ek, dk)
}

fn encapsulate(ps: u32, ek: &[u8], m: &[u8; 32]) -> Result<(Vec<u8>, [u8; 32]), i32> {
    let (_, _, ct_len) = sizes(ps);
    let (mut ct, mut ss) = (vec![0; ct_len], [0; 32]);
    match unsafe { pqc_mlkem_encapsulate(ps, ek.as_ptr(), m.as_ptr(), ct.as_mut_ptr(), ss.as_mut_ptr()) } {
        PQC_MLKEM_OK => Ok((ct, ss)),
        e => Err(e),
    }
}

fn decapsulate(ps: u32, dk: &[u8], ct: &[u8]) -> Result<[u8; 32], i32> {
    let mut ss = [0; 32];
    match unsafe { pqc_mlkem_decapsulate(ps, dk.as_ptr(), ct.as_ptr(), ss.as_mut_ptr()) } {
        PQC_MLKEM_OK => Ok(ss),
        e => Err(e),
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    aws_lc_rs::rand::fill(&mut bytes).unwrap();
    bytes
}

#[test]
fn sizes_match_fips_203() {
    assert_eq!(sizes(512), (800, 1632, 768));
    assert_eq!(sizes(768), (1184, 2400, 1088));
    assert_eq!(sizes(1024), (1568, 3168, 1568));
}

#[test]
fn unknown_parameter_set_and_null_pointers_are_argument_errors() {
    let mut n = 0;
    assert_eq!(unsafe { pqc_mlkem_sizes(256, &mut n, &mut n, &mut n) }, PQC_MLKEM_E_ARGUMENT);
    let mut out = [0u8; 4000];
    assert_eq!(
        unsafe { pqc_mlkem_keypair_from_seed(768, std::ptr::null(), out.as_mut_ptr(), out.as_mut_ptr()) },
        PQC_MLKEM_E_ARGUMENT
    );
    assert_eq!(unsafe { pqc_mlkem_check_encapsulation_key(768, std::ptr::null()) }, PQC_MLKEM_E_ARGUMENT);
}

#[test]
fn keygen_is_deterministic_in_the_seed() {
    for ps in PARAMETER_SETS {
        let seed = random::<64>();
        assert_eq!(keypair(ps, &seed), keypair(ps, &seed));
        assert_ne!(keypair(ps, &seed).0, keypair(ps, &random::<64>()).0);
    }
}

#[test]
fn round_trips_and_checks_its_own_keys() {
    for ps in PARAMETER_SETS {
        let (ek, dk) = keypair(ps, &random());
        assert_eq!(unsafe { pqc_mlkem_check_encapsulation_key(ps, ek.as_ptr()) }, PQC_MLKEM_OK);
        let mut embedded = vec![0; ek.len()];
        assert_eq!(unsafe { pqc_mlkem_check_decapsulation_key(ps, dk.as_ptr(), embedded.as_mut_ptr()) }, PQC_MLKEM_OK);
        assert_eq!(embedded, ek);

        let (ct, ss) = encapsulate(ps, &ek, &random()).unwrap();
        assert_eq!(decapsulate(ps, &dk, &ct).unwrap(), ss);
    }
}

#[test]
fn our_encapsulation_decapsulates_in_aws_lc() {
    for ps in PARAMETER_SETS {
        // AWS-LC cannot derive keys from a seed, but imports the expanded decapsulation key we derive.
        let (ek, dk) = keypair(ps, &random());
        let aws_dk = DecapsulationKey::new(aws_algorithm(ps), &dk).expect("AWS-LC accepts our expanded key");
        // (AWS-LC cannot recompute the public key of a raw imported key; aws_lc_keys_work_here checks they agree.)

        let (ct, ss) = encapsulate(ps, &ek, &random()).unwrap();
        let aws_ss = aws_dk.decapsulate(Ciphertext::from(ct.as_slice())).unwrap();
        assert_eq!(aws_ss.as_ref(), ss.as_slice());
    }
}

#[test]
fn aws_lc_encapsulation_decapsulates_here() {
    for ps in PARAMETER_SETS {
        let (ek, dk) = keypair(ps, &random());
        let aws_ek = EncapsulationKey::new(aws_algorithm(ps), &ek).unwrap();
        let (ct, aws_ss) = aws_ek.encapsulate().unwrap();
        assert_eq!(decapsulate(ps, &dk, ct.as_ref()).unwrap().as_slice(), aws_ss.as_ref());
    }
}

#[test]
fn aws_lc_keys_work_here() {
    for ps in PARAMETER_SETS {
        let aws_dk = DecapsulationKey::generate(aws_algorithm(ps)).unwrap();
        let ek = aws_dk.encapsulation_key().unwrap().key_bytes().unwrap().as_ref().to_vec();
        let dk = aws_dk.key_bytes().unwrap().as_ref().to_vec();
        let mut embedded = vec![0; ek.len()];
        assert_eq!(unsafe { pqc_mlkem_check_decapsulation_key(ps, dk.as_ptr(), embedded.as_mut_ptr()) }, PQC_MLKEM_OK);
        assert_eq!(embedded, ek);

        let (ct, ss) = encapsulate(ps, &ek, &random()).unwrap();
        assert_eq!(aws_dk.decapsulate(Ciphertext::from(ct.as_slice())).unwrap().as_ref(), ss.as_slice());
    }
}

#[test]
fn tampered_ciphertext_gives_an_unrelated_secret() {
    for ps in PARAMETER_SETS {
        let (ek, dk) = keypair(ps, &random());
        let (mut ct, ss) = encapsulate(ps, &ek, &random()).unwrap();
        ct[0] ^= 1;
        let rejected = decapsulate(ps, &dk, &ct).unwrap();
        assert_ne!(rejected, ss);
        // Implicit rejection is deterministic: the same bad ciphertext gives the same secret.
        assert_eq!(decapsulate(ps, &dk, &ct).unwrap(), rejected);
    }
}

#[test]
fn unreduced_encapsulation_key_is_rejected() {
    for ps in PARAMETER_SETS {
        let (mut ek, _) = keypair(ps, &random());
        // The first 12-bit coefficient becomes 0xFFF >= q = 3329.
        ek[0] = 0xFF;
        ek[1] |= 0x0F;
        assert_eq!(unsafe { pqc_mlkem_check_encapsulation_key(ps, ek.as_ptr()) }, PQC_MLKEM_E_INVALID_KEY);
        assert_eq!(encapsulate(ps, &ek, &random()), Err(PQC_MLKEM_E_INVALID_KEY));
    }
}

#[test]
fn decapsulation_key_with_wrong_hash_is_rejected() {
    for ps in PARAMETER_SETS {
        let (ek, mut dk) = keypair(ps, &random());
        // dk = dk_pke || ek || H(ek) || z: corrupt H(ek).
        let h = dk.len() - 64;
        dk[h] ^= 1;
        let mut out = vec![0; ek.len()];
        assert_eq!(unsafe { pqc_mlkem_check_decapsulation_key(ps, dk.as_ptr(), out.as_mut_ptr()) }, PQC_MLKEM_E_INVALID_KEY);
        let (ct, _) = encapsulate(ps, &ek, &random()).unwrap();
        assert_eq!(decapsulate(ps, &dk, &ct), Err(PQC_MLKEM_E_INVALID_KEY));
    }
}
