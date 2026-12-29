//! The pair's public encoding, its weak-key guard, its signature encoding
//! and verifier, and the recovery identity, against key pairs made here
//! with the provider (the service holds no private key: these are test
//! keys only).

use aws_lc_rs::{
    agreement::{self, ECDH_P384},
    rand::SystemRandom,
    signature::{
        ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, ML_DSA_87_SIGNING,
        PqdsaKeyPair,
    },
};
use sha2::{Digest as _, Sha384};

use super::*;

/// The secrets of the fixed pair, the same as the workstation's tests
/// (`skyoauth-operator`, `recovery::pair_sign`), whose identity both pin.
const MLDSA_SEED: [u8; 32] = *b"skyoauth pair test mldsa87 seed!";
const P384_SCALAR: [u8; 48] = *b"skyoauth pair test p384 scalar, 48 bytes long!!!";
const FIXED_PAIR_IDENTITY: &str = "recovery-sha384:a189fb51a109d8dec66140440d5225f694da59a9f5f03282f1022d36ffeccd26cea0c4c73c714bc0e7c9960c593ffddf";

/// The P-384 field prime and group order, big-endian.
const P384_P: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff";
const P384_N: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";

const MESSAGE: &[u8] = b"skyoauth.recovery_challenge.v2\n{\"test\":1}";

fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// The public encoding of the two halves.
fn encode(mldsa: &[u8], point: &[u8]) -> [u8; PAIR_PUBLIC_KEY_LENGTH] {
    let encoding: Vec<u8> = [
        &[PAIR_ENCODING_VERSION, PAIR_SUITE][..],
        &MLDSA87_KEY_FIELD,
        mldsa,
        &P384_POINT_FIELD,
        point,
    ]
    .concat();
    encoding.try_into().unwrap()
}

/// The signature encoding of the two halves.
fn encode_signature(mldsa: &[u8], p384: &[u8]) -> Vec<u8> {
    [
        &[PAIR_ENCODING_VERSION, PAIR_SUITE][..],
        &MLDSA87_SIGNATURE_FIELD,
        mldsa,
        &P384_SIGNATURE_FIELD,
        p384,
    ]
    .concat()
}

/// A key pair made with the provider, and its encoding.
struct TestPair {
    mldsa: PqdsaKeyPair,
    p384: EcdsaKeyPair,
    encoding: [u8; PAIR_PUBLIC_KEY_LENGTH],
}

impl TestPair {
    fn generate() -> Self {
        let mldsa = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
        let p384 = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
        let encoding = encode(mldsa.public_key().as_ref(), p384.public_key().as_ref());
        Self {
            mldsa,
            p384,
            encoding,
        }
    }

    fn key(&self) -> PairPublicKey {
        PairPublicKey::from_bytes(&self.encoding).unwrap()
    }

    fn halves(&self, message: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut mldsa = vec![0_u8; MLDSA87_SIGNATURE_LENGTH];
        assert_eq!(
            self.mldsa.sign(message, &mut mldsa).unwrap(),
            MLDSA87_SIGNATURE_LENGTH
        );
        let p384 = self.p384.sign(&SystemRandom::new(), message).unwrap();
        (mldsa, p384.as_ref().to_vec())
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let (mldsa, p384) = self.halves(message);
        encode_signature(&mldsa, &p384)
    }
}

/// The 10-bit coefficients packed as `t1` is (FIPS 204 `SimpleBitPack`).
fn pack_t1(coefficients: &[u16; 2048]) -> Vec<u8> {
    let mut t1 = Vec::with_capacity(2560);
    for group in coefficients.as_chunks::<4>().0 {
        let packed = group.iter().enumerate().fold(0_u64, |packed, (index, c)| {
            packed | (u64::from(*c) << (10 * index))
        });
        t1.extend_from_slice(&packed.to_le_bytes()[..5]);
    }
    t1
}

fn with_t1(encoding: &[u8; PAIR_PUBLIC_KEY_LENGTH], t1: &[u8]) -> Vec<u8> {
    let mut changed = encoding.to_vec();
    changed[MLDSA87_KEY_AT + RHO_LENGTH..P384_FIELD_AT].copy_from_slice(t1);
    changed
}

#[test]
fn a_generated_key_round_trips_in_the_layout_of_section_2() {
    let pair = TestPair::generate();
    let key = pair.key();
    let bytes = key.as_bytes();
    assert_eq!(bytes[..4], [0x01, 0x01, 0x0a, 0x20]);
    assert_eq!(bytes[4..2596], *pair.mldsa.public_key().as_ref());
    assert_eq!(bytes[2596..2598], [0x00, 0x61]);
    assert_eq!(bytes[2598..], *pair.p384.public_key().as_ref());
    assert_eq!(PairPublicKey::from_bytes(&bytes[..]).unwrap(), key);
    assert_ne!(TestPair::generate().key(), key);
    assert_eq!(format!("{key:?}"), "PairPublicKey(..)");
}

#[test]
fn the_fixed_pair_has_the_workstations_identity() {
    let mldsa = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &MLDSA_SEED).unwrap();
    let point = agreement::PrivateKey::from_private_key(&ECDH_P384, &P384_SCALAR)
        .unwrap()
        .compute_public_key()
        .unwrap();
    let key =
        PairPublicKey::from_bytes(&encode(mldsa.public_key().as_ref(), point.as_ref())).unwrap();
    assert_eq!(key.identity(), FIXED_PAIR_IDENTITY);
}

#[test]
fn each_header_byte_and_length_is_checked_in_order() {
    let encoding = TestPair::generate().encoding;
    for length in [0, 1, 2694, 2696, 2614, 2592, 2689] {
        let mut bytes = encoding.to_vec();
        bytes.resize(length, 0x01);
        assert_eq!(
            PairPublicKey::from_bytes(&bytes).unwrap_err(),
            PairKeyError::Length,
            "{length}"
        );
    }
    let changed = |at: usize, value: u8| {
        let mut bytes = encoding;
        bytes[at] = value;
        PairPublicKey::from_bytes(&bytes).unwrap_err()
    };
    for value in [0x00, 0x02, 0xff] {
        assert_eq!(changed(0, value), PairKeyError::Version);
        assert_eq!(changed(1, value), PairKeyError::Suite);
    }
    for (at, value) in [
        (2, 0x20),
        (3, 0x21),
        (2596, 0x01),
        (2597, 0x60),
        (2597, 0x62),
    ] {
        assert_eq!(changed(at, value), PairKeyError::LengthField, "{at}");
    }
}

#[test]
fn only_an_uncompressed_point_on_the_curve_is_a_p384_half() {
    let encoding = TestPair::generate().encoding;
    for first in [0x00, 0x02, 0x03, 0x06, 0x07, 0xff] {
        let mut bytes = encoding;
        bytes[P384_POINT_AT] = first;
        assert_eq!(
            PairPublicKey::from_bytes(&bytes).unwrap_err(),
            PairKeyError::P384Encoding
        );
    }
    let x_at = P384_POINT_AT + 1;
    let y_at = x_at + P384_COORDINATE_LENGTH;
    let p = unhex(P384_P);
    let mut cases: Vec<[u8; PAIR_PUBLIC_KEY_LENGTH]> = Vec::new();
    for at in [PAIR_PUBLIC_KEY_LENGTH - 1, x_at] {
        let mut bytes = encoding;
        bytes[at] ^= 0x01;
        cases.push(bytes);
    }
    for (at, value) in [(x_at, &p), (y_at, &p), (x_at, &vec![0xff; 48])] {
        let mut bytes = encoding;
        bytes[at..at + 48].copy_from_slice(value);
        cases.push(bytes);
    }
    let mut zero = encoding;
    zero[x_at..].fill(0);
    cases.push(zero);
    for bytes in cases {
        // Both checks refuse it, the service's first.
        let point = &bytes[P384_POINT_AT..];
        assert!(check_ec(EcCurve::P384, &point[1..49], &point[49..]).is_err());
        assert!(ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point).is_err());
        assert_eq!(
            PairPublicKey::from_bytes(&bytes).unwrap_err(),
            PairKeyError::P384Point
        );
    }
    // `Y` replaced by `p - Y`: the point's negative, on the curve.
    let mut negative = encoding;
    let mut borrow = 0_i16;
    for index in (0..48).rev() {
        let difference = i16::from(p[index]) - i16::from(encoding[y_at + index]) - borrow;
        borrow = i16::from(difference < 0);
        negative[y_at + index] = u8::try_from(difference.rem_euclid(256)).unwrap();
    }
    assert!(PairPublicKey::from_bytes(&negative).is_ok());
}

#[test]
fn the_weak_key_guard_refuses_fills_and_takes_half() {
    let encoding = TestPair::generate().encoding;
    let refused = |t1: &[u8]| PairPublicKey::from_bytes(&with_t1(&encoding, t1)).unwrap_err();
    assert_eq!(refused(&[0x00; 2560]), PairKeyError::WeakKey);
    assert_eq!(refused(&[0xff; 2560]), PairKeyError::WeakKey);
    for weak in [1_u16, 1022] {
        assert_eq!(refused(&pack_t1(&[weak; 2048])), PairKeyError::WeakKey);
    }
    let mut mix = [0_u16; 2048];
    for c in mix.iter_mut().step_by(3) {
        *c = 1023;
    }
    assert_eq!(refused(&pack_t1(&mix)), PairKeyError::WeakKey);
    for (strong, accepted) in [(1023, false), (1024, true)] {
        let mut coefficients = [1023_u16; 2048];
        for c in coefficients.iter_mut().step_by(2).take(strong) {
            *c = 2;
        }
        let t1 = pack_t1(&coefficients);
        assert_eq!(strong_coefficients(&t1), strong);
        assert_eq!(
            PairPublicKey::from_bytes(&with_t1(&encoding, &t1)).is_ok(),
            accepted
        );
    }
    assert!(PairPublicKey::from_bytes(&with_t1(&encoding, &pack_t1(&[2; 2048]))).is_ok());
    for _ in 0..10 {
        let pair = TestPair::generate();
        assert!(
            strong_coefficients(&pair.encoding[MLDSA87_KEY_AT + RHO_LENGTH..P384_FIELD_AT]) >= 2000
        );
    }
}

#[test]
fn a_signature_verifies_and_is_randomized() {
    let pair = TestPair::generate();
    let key = pair.key();
    let (first, second) = (pair.sign(MESSAGE), pair.sign(MESSAGE));
    assert_ne!(first, second);
    assert_eq!(first.len(), PAIR_SIGNATURE_LENGTH);
    assert_eq!(first[..4], [0x01, 0x01, 0x12, 0x13]);
    assert_eq!(first[4631..4633], [0x00, 0x60]);
    for signature in [first, second] {
        assert_eq!(verify_pair_signature(&key, MESSAGE, &signature), Ok(()));
    }
}

#[test]
fn every_malformed_or_tampered_signature_is_one_refusal() {
    let pair = TestPair::generate();
    let key = pair.key();
    let signature = pair.sign(MESSAGE);
    let refused = |bytes: &[u8]| {
        assert_eq!(
            verify_pair_signature(&key, MESSAGE, bytes),
            Err(PairVerifyError::BadSignature)
        );
    };
    for at in [
        0,
        1,
        2,
        3,
        MLDSA87_SIGNATURE_AT,
        P384_SIGNATURE_FIELD_AT - 1,
        P384_SIGNATURE_FIELD_AT,
        P384_SIGNATURE_FIELD_AT + 1,
        P384_SIGNATURE_AT,
        PAIR_SIGNATURE_LENGTH - 1,
    ] {
        let mut bytes = signature.clone();
        bytes[at] ^= 0x01;
        refused(&bytes);
    }
    refused(&signature[..PAIR_SIGNATURE_LENGTH - 1]);
    refused(&[&signature[..], &[0]].concat());
    refused(&signature[MLDSA87_SIGNATURE_AT..P384_SIGNATURE_FIELD_AT]);
    refused(&signature[P384_SIGNATURE_AT..]);
    refused(&[]);
    let (mldsa, p384) = pair.halves(MESSAGE);
    refused(&encode_signature(&[0; MLDSA87_SIGNATURE_LENGTH], &p384));
    refused(&encode_signature(&mldsa, &[0; P384_SIGNATURE_LENGTH]));
    // Halves of two pairs.
    let other = TestPair::generate();
    let (other_mldsa, other_p384) = other.halves(MESSAGE);
    refused(&encode_signature(&mldsa, &other_p384));
    refused(&encode_signature(&other_mldsa, &p384));
    // Another message, another key.
    for message in [
        &b"skyoauth.recovery_challenge.v1\n{\"test\":1}"[..],
        b"skyoauth.administrative_operation.v1\n{\"test\":1}",
    ] {
        assert_eq!(
            verify_pair_signature(&key, message, &signature),
            Err(PairVerifyError::BadSignature)
        );
    }
    assert_eq!(
        verify_pair_signature(&other.key(), MESSAGE, &signature),
        Err(PairVerifyError::BadSignature)
    );
}

#[test]
fn the_p384_half_is_malleable_as_every_ecdsa_is() {
    let n = unhex(P384_N);
    let pair = TestPair::generate();
    let (mldsa, mut p384) = pair.halves(MESSAGE);
    let mut borrow = 0_i16;
    for index in (0..48).rev() {
        let difference = i16::from(n[index]) - i16::from(p384[48 + index]) - borrow;
        borrow = i16::from(difference < 0);
        p384[48 + index] = u8::try_from(difference.rem_euclid(256)).unwrap();
    }
    assert_eq!(
        verify_pair_signature(&pair.key(), MESSAGE, &encode_signature(&mldsa, &p384)),
        Ok(())
    );
}

#[test]
fn the_identity_is_sha384_of_the_labelled_preimage() {
    // RFC 8032 section 7.1, test 1's public key; the identity computed
    // independently (Python's hashlib).
    let ed25519 = unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    assert_eq!(
        recovery_key_identity(RecoveryKeyAlgorithm::Ed25519, &ed25519),
        "recovery-sha384:8e7da3a4fbb9fb1573ebbc13df01c722cf73cc34be079dd71cfd225e81464687d89d01fa96767cc8011f7c6cd4abc779"
    );
    let key = TestPair::generate().key();
    let identity = key.identity();
    assert_eq!(identity.len(), RECOVERY_IDENTITY_LENGTH);
    let digits = identity.strip_prefix(RECOVERY_IDENTITY_PREFIX).unwrap();
    let mut preimage = b"skyoauth.recovery_key_identity.v1\nmldsa87+p384\n".to_vec();
    preimage.extend_from_slice(key.as_bytes());
    assert_eq!(digits, lowercase(&Sha384::digest(&preimage)));
    assert_ne!(
        recovery_key_identity(RecoveryKeyAlgorithm::Ed25519, &ed25519),
        recovery_key_identity(RecoveryKeyAlgorithm::MlDsa87P384, &ed25519)
    );
}

#[test]
fn the_algorithms_are_named_exactly() {
    for (algorithm, name) in [
        (RecoveryKeyAlgorithm::Ed25519, "ed25519"),
        (RecoveryKeyAlgorithm::MlDsa87P384, "mldsa87+p384"),
    ] {
        assert_eq!(algorithm.name(), name);
        assert_eq!(RecoveryKeyAlgorithm::from_name(name), Some(algorithm));
    }
    for other in ["", "Ed25519", "mldsa87", "MLDSA87+P384", "mldsa87+p384 "] {
        assert_eq!(RecoveryKeyAlgorithm::from_name(other), None);
    }
}

#[test]
fn no_error_shows_a_key_byte() {
    let key = TestPair::generate().key();
    let text = lowercase(key.as_bytes());
    let mut shown = vec![format!("{key:?}"), format!("{key:#?}")];
    for error in [
        PairKeyError::Length,
        PairKeyError::Version,
        PairKeyError::Suite,
        PairKeyError::LengthField,
        PairKeyError::P384Encoding,
        PairKeyError::P384Point,
        PairKeyError::MlDsaKey,
        PairKeyError::WeakKey,
    ] {
        shown.extend([format!("{error:?}"), error.to_string()]);
    }
    shown.push(PairVerifyError::BadSignature.to_string());
    for text_shown in &shown {
        assert!(!text_shown.contains(&text[8..24]), "{text_shown}");
        assert!(!text_shown.contains(&text[5374..]), "{text_shown}");
    }
}
