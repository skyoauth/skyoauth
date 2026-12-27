//! The pair's public encoding, its weak-key guard, its signature encoding
//! and verifier, and the recovery identity, against key pairs made here
//! with the provider directly (not with `PairSigner`, which has its own
//! tests).

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{
        ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, ML_DSA_87_SIGNING,
        PqdsaKeyPair,
    },
};
use sha2::{Digest as _, Sha384};

use super::*;
use crate::recovery::RecoveryPublicKey;

/// A key pair made with the provider, and its encoding.
struct TestPair {
    mldsa: PqdsaKeyPair,
    p384: EcdsaKeyPair,
    encoding: [u8; PAIR_PUBLIC_KEY_LENGTH],
}

impl TestPair {
    /// A fresh pair.
    fn generate() -> Self {
        let mldsa = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
        let p384 = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
        let encoding = encode_public_key(
            mldsa.public_key().as_ref().try_into().unwrap(),
            p384.public_key().as_ref().try_into().unwrap(),
        );
        Self {
            mldsa,
            p384,
            encoding,
        }
    }

    fn key(&self) -> PairPublicKey {
        PairPublicKey::from_bytes(&self.encoding).unwrap()
    }

    /// The two halves of a signature of `message`.
    fn halves(
        &self,
        message: &[u8],
    ) -> ([u8; MLDSA87_SIGNATURE_LENGTH], [u8; P384_SIGNATURE_LENGTH]) {
        let mut mldsa = [0_u8; MLDSA87_SIGNATURE_LENGTH];
        assert_eq!(
            self.mldsa.sign(message, &mut mldsa).unwrap(),
            MLDSA87_SIGNATURE_LENGTH
        );
        let p384 = self.p384.sign(&SystemRandom::new(), message).unwrap();
        (mldsa, p384.as_ref().try_into().unwrap())
    }

    fn sign(&self, message: &[u8]) -> [u8; PAIR_SIGNATURE_LENGTH] {
        let (mldsa, p384) = self.halves(message);
        encode_signature(&mldsa, &p384)
    }
}

const MESSAGE: &[u8] = b"skyoauth.recovery_challenge.v2\n{\"test\":1}";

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

/// `encoding` with its `t1` replaced.
fn with_t1(encoding: &[u8; PAIR_PUBLIC_KEY_LENGTH], t1: &[u8]) -> Vec<u8> {
    let mut changed = encoding.to_vec();
    changed[MLDSA87_KEY_AT + RHO_LENGTH..P384_FIELD_AT].copy_from_slice(t1);
    changed
}

/// The P-384 field prime, big-endian.
const P384_P: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff";

fn unhex(text: &str) -> Vec<u8> {
    decode_hex(text).unwrap()
}

#[test]
fn a_generated_key_round_trips_in_the_layout_of_section_2() {
    let pair = TestPair::generate();
    let key = pair.key();
    let bytes = key.as_bytes();
    assert_eq!(bytes.len(), 2695);
    assert_eq!(bytes[..4], [0x01, 0x01, 0x0a, 0x20]);
    assert_eq!(bytes[4..2596], *pair.mldsa.public_key().as_ref());
    assert_eq!(bytes[2596..2598], [0x00, 0x61]);
    assert_eq!(bytes[2598], 0x04);
    assert_eq!(bytes[2598..], *pair.p384.public_key().as_ref());
    let text = key.to_hex();
    assert_eq!(text.len(), 5390);
    assert!(text.starts_with("01010a20"));
    assert_eq!(PairPublicKey::from_hex(&text).unwrap(), key);
    assert_eq!(PairPublicKey::from_bytes(&bytes[..]).unwrap(), key);
    assert_ne!(TestPair::generate().key(), key);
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
    for version in [0x00, 0x02, 0xff] {
        assert_eq!(changed(0, version), PairKeyError::Version);
    }
    for suite in [0x00, 0x02, 0xff] {
        assert_eq!(changed(1, suite), PairKeyError::Suite);
    }
    for (at, value) in [
        (2, 0x20),
        (2, 0x0b),
        (3, 0x21),
        (3, 0x1f),
        (2596, 0x01),
        (2597, 0x60),
        (2597, 0x62),
        (2597, 0x31),
    ] {
        assert_eq!(changed(at, value), PairKeyError::LengthField, "{at}");
    }
    // A version error is reported before a suite or length error.
    let mut bytes = encoding;
    bytes[..4].copy_from_slice(&[0x02, 0x02, 0x00, 0x00]);
    assert_eq!(
        PairPublicKey::from_bytes(&bytes).unwrap_err(),
        PairKeyError::Version
    );
    bytes[0] = 0x01;
    assert_eq!(
        PairPublicKey::from_bytes(&bytes).unwrap_err(),
        PairKeyError::Suite
    );
}

#[test]
fn only_an_uncompressed_point_on_the_curve_is_a_p384_half() {
    let encoding = TestPair::generate().encoding;
    for first in [0x00, 0x02, 0x03, 0x05, 0x06, 0x07, 0xff] {
        let mut bytes = encoding;
        bytes[P384_POINT_AT] = first;
        assert_eq!(
            PairPublicKey::from_bytes(&bytes).unwrap_err(),
            PairKeyError::P384Encoding,
            "{first:#04x}"
        );
    }
    // Off the curve: the last byte of `Y` changed, and the first of `X`.
    for at in [PAIR_PUBLIC_KEY_LENGTH - 1, P384_POINT_AT + 1] {
        let mut bytes = encoding;
        bytes[at] ^= 0x01;
        assert_eq!(
            PairPublicKey::from_bytes(&bytes).unwrap_err(),
            PairKeyError::P384Point
        );
    }
    // `X` at or above the field prime, `X` and `Y` zero.
    let p = unhex(P384_P);
    for x in [p.clone(), vec![0xff; 48]] {
        let mut bytes = encoding;
        bytes[P384_POINT_AT + 1..P384_POINT_AT + 49].copy_from_slice(&x);
        assert_eq!(
            PairPublicKey::from_bytes(&bytes).unwrap_err(),
            PairKeyError::P384Point
        );
    }
    let mut bytes = encoding;
    bytes[P384_POINT_AT + 1..].fill(0);
    assert_eq!(
        PairPublicKey::from_bytes(&bytes).unwrap_err(),
        PairKeyError::P384Point
    );
    // The P-384 checks come before the ML-DSA-87 ones.
    let mut bytes = encoding;
    bytes[MLDSA87_KEY_AT + RHO_LENGTH..P384_FIELD_AT].fill(0);
    bytes[P384_POINT_AT] = 0x02;
    assert_eq!(
        PairPublicKey::from_bytes(&bytes).unwrap_err(),
        PairKeyError::P384Encoding
    );
}

#[test]
fn the_guard_counts_ten_bit_coefficients_little_endian() {
    assert_eq!(strong_coefficients(&[0; 5]), 0);
    // Coefficient 0 is the low 10 bits, coefficient 3 the high 10.
    assert_eq!(strong_coefficients(&[0x02, 0, 0, 0, 0]), 1);
    assert_eq!(strong_coefficients(&[0, 0, 0, 0, 0x80]), 1);
    assert_eq!(strong_coefficients(&[0xff, 0x03, 0, 0, 0]), 0);
    assert_eq!(strong_coefficients(&[0x01, 0x04, 0, 0, 0]), 0);
    assert_eq!(strong_coefficients(&[0xfe, 0x03, 0, 0, 0]), 0);
    assert_eq!(strong_coefficients(&[0xfd, 0x03, 0, 0, 0]), 1);
    // 1022 then 3: the second coefficient starts at bit 10.
    assert_eq!(strong_coefficients(&[0xfe, 0x0f, 0, 0, 0]), 1);
    assert_eq!(strong_coefficients(&[0xff; 5]), 0);
    assert_eq!(strong_coefficients(&[0x55; 5]), 4);
    let mut coefficients = [0_u16; 2048];
    for (index, c) in coefficients.iter_mut().enumerate() {
        *c = u16::try_from(index % 1024).unwrap();
    }
    assert_eq!(strong_coefficients(&pack_t1(&coefficients)), 2048 - 8);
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
    // Mixes of 0 and 1023, the forgeable keys of section 2.
    let mut mix = [0_u16; 2048];
    for (index, c) in mix.iter_mut().enumerate() {
        if index % 3 == 0 {
            *c = 1023;
        }
    }
    assert_eq!(refused(&pack_t1(&mix)), PairKeyError::WeakKey);
    // The threshold: 1024 coefficients outside the set accepted, 1023
    // refused.
    for (strong, accepted) in [(1023, false), (1024, true), (2048, true)] {
        let mut coefficients = [1023_u16; 2048];
        for c in coefficients.iter_mut().step_by(2).take(strong) {
            *c = 2;
        }
        for c in coefficients
            .iter_mut()
            .skip(1)
            .step_by(2)
            .take(strong.saturating_sub(1024))
        {
            *c = 700;
        }
        let t1 = pack_t1(&coefficients);
        assert_eq!(strong_coefficients(&t1), strong);
        let parsed = PairPublicKey::from_bytes(&with_t1(&encoding, &t1));
        assert_eq!(parsed.is_ok(), accepted, "{strong}");
        if !accepted {
            assert_eq!(parsed.unwrap_err(), PairKeyError::WeakKey);
        }
    }
    // A constant other than the four passes: an accident guard only.
    assert!(PairPublicKey::from_bytes(&with_t1(&encoding, &pack_t1(&[2; 2048]))).is_ok());
}

#[test]
fn generated_keys_pass_the_guard_by_a_wide_margin() {
    for _ in 0..20 {
        let pair = TestPair::generate();
        let strong =
            strong_coefficients(&pair.encoding[MLDSA87_KEY_AT + RHO_LENGTH..P384_FIELD_AT]);
        assert!(strong >= 2000, "{strong}");
    }
}

#[test]
fn from_hex_takes_only_its_lowercase_digits() {
    let text = TestPair::generate().key().to_hex();
    for bad in [
        String::new(),
        text[..5388].to_owned(),
        format!("{text}00"),
        format!("{}A", &text[..5389]),
        format!("{}g", &text[..5389]),
        text.to_ascii_uppercase(),
        format!(" {}", &text[1..]),
        format!("{}\n", &text[..5389]),
    ] {
        assert_eq!(
            PairPublicKey::from_hex(&bad).unwrap_err(),
            PairKeyError::NotHex
        );
    }
    // Digits of a refused key are that key's refusal.
    let mut zeroed = text.clone();
    zeroed.replace_range(..2, "02");
    assert_eq!(
        PairPublicKey::from_hex(&zeroed).unwrap_err(),
        PairKeyError::Version
    );
}

#[test]
fn a_signature_verifies_and_is_randomized() {
    let pair = TestPair::generate();
    let key = pair.key();
    let first = pair.sign(MESSAGE);
    let second = pair.sign(MESSAGE);
    assert_ne!(first, second, "signing is not randomized");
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
    // One bit flipped in each header byte, each length field and each
    // half (its first and last byte).
    for at in [
        0,
        1,
        2,
        3,
        MLDSA87_SIGNATURE_AT,
        MLDSA87_SIGNATURE_AT + 2000,
        P384_SIGNATURE_FIELD_AT - 1,
        P384_SIGNATURE_FIELD_AT,
        P384_SIGNATURE_FIELD_AT + 1,
        P384_SIGNATURE_AT,
        P384_SIGNATURE_AT + 47,
        P384_SIGNATURE_AT + 48,
        PAIR_SIGNATURE_LENGTH - 1,
    ] {
        for bit in [0x01, 0x80] {
            let mut bytes = signature;
            bytes[at] ^= bit;
            refused(&bytes);
        }
    }
    // Version and suite 2, and both 0.
    for (at, value) in [(0, 0x02), (1, 0x02), (0, 0x00), (1, 0x00)] {
        let mut bytes = signature;
        bytes[at] = value;
        refused(&bytes);
    }
    // Truncated and extended, the whole and each half.
    refused(&signature[..PAIR_SIGNATURE_LENGTH - 1]);
    refused(&[&signature[..], &[0]].concat());
    refused(
        &[
            &signature[..P384_SIGNATURE_FIELD_AT - 1],
            &signature[P384_SIGNATURE_FIELD_AT..],
        ]
        .concat(),
    );
    refused(
        &[
            &signature[..P384_SIGNATURE_FIELD_AT],
            &[0],
            &signature[P384_SIGNATURE_FIELD_AT..],
        ]
        .concat(),
    );
    refused(&[&signature[..], &[0]].concat()[1..]);
    // Either half alone, raw or as encoded, and nothing.
    refused(&signature[MLDSA87_SIGNATURE_AT..P384_SIGNATURE_FIELD_AT]);
    refused(&signature[P384_SIGNATURE_AT..]);
    refused(&signature[..P384_SIGNATURE_FIELD_AT]);
    refused(&[]);
    // A zeroed half.
    let (mldsa, p384) = pair.halves(MESSAGE);
    refused(&encode_signature(&[0; MLDSA87_SIGNATURE_LENGTH], &p384));
    refused(&encode_signature(&mldsa, &[0; P384_SIGNATURE_LENGTH]));
    assert_eq!(
        verify_pair_signature(&key, MESSAGE, &encode_signature(&mldsa, &p384)),
        Ok(())
    );
    // `r = 0`, `s = 0`.
    let mut zero_r = p384;
    zero_r[..48].fill(0);
    refused(&encode_signature(&mldsa, &zero_r));
    let mut zero_s = p384;
    zero_s[48..].fill(0);
    refused(&encode_signature(&mldsa, &zero_s));
}

#[test]
fn halves_of_two_pairs_another_key_or_another_message_are_refused() {
    let (first, second) = (TestPair::generate(), TestPair::generate());
    let (first_mldsa, first_p384) = first.halves(MESSAGE);
    let (second_mldsa, second_p384) = second.halves(MESSAGE);
    for key in [first.key(), second.key()] {
        for signature in [
            encode_signature(&first_mldsa, &second_p384),
            encode_signature(&second_mldsa, &first_p384),
        ] {
            assert_eq!(
                verify_pair_signature(&key, MESSAGE, &signature),
                Err(PairVerifyError::BadSignature)
            );
        }
    }
    let signature = first.sign(MESSAGE);
    assert_eq!(
        verify_pair_signature(&second.key(), MESSAGE, &signature),
        Err(PairVerifyError::BadSignature)
    );
    for other in [
        &b""[..],
        &MESSAGE[..MESSAGE.len() - 1],
        b"skyoauth.recovery_challenge.v1\n{\"test\":1}",
        b"skyoauth.administrative_operation.v1\n{\"test\":1}",
    ] {
        assert_eq!(
            verify_pair_signature(&first.key(), other, &signature),
            Err(PairVerifyError::BadSignature)
        );
    }
}

#[test]
fn the_p384_half_is_malleable_as_every_ecdsa_is() {
    let n = unhex(
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
    );
    let pair = TestPair::generate();
    let (mldsa, mut p384) = pair.halves(MESSAGE);
    // s' = n - s, big-endian.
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
    let ed25519 = RecoveryPublicKey::from_hex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    )
    .unwrap();
    assert_eq!(
        ed25519.identity(),
        "recovery-sha384:8e7da3a4fbb9fb1573ebbc13df01c722cf73cc34be079dd71cfd225e81464687d89d01fa96767cc8011f7c6cd4abc779"
    );
    let key = TestPair::generate().key();
    let identity = key.identity();
    assert_eq!(identity.len(), RECOVERY_IDENTITY_LENGTH);
    let digits = identity.strip_prefix(RECOVERY_IDENTITY_PREFIX).unwrap();
    assert!(
        digits
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
    // `sha2`'s SHA-384, a second implementation, agrees.
    let mut preimage = b"skyoauth.recovery_key_identity.v1\nmldsa87+p384\n".to_vec();
    preimage.extend_from_slice(key.as_bytes());
    assert_eq!(digits, encode_hex(&Sha384::digest(&preimage)));
    assert_eq!(
        identity,
        recovery_key_identity(RecoveryKeyAlgorithm::MlDsa87P384, key.as_bytes())
    );
    // The algorithm is in the preimage.
    assert_ne!(
        recovery_key_identity(RecoveryKeyAlgorithm::Ed25519, ed25519.as_bytes()),
        recovery_key_identity(RecoveryKeyAlgorithm::MlDsa87P384, ed25519.as_bytes())
    );
}

#[test]
fn the_algorithms_are_named_exactly() {
    assert_eq!(RecoveryKeyAlgorithm::Ed25519.name(), "ed25519");
    assert_eq!(RecoveryKeyAlgorithm::MlDsa87P384.name(), "mldsa87+p384");
    for algorithm in [
        RecoveryKeyAlgorithm::Ed25519,
        RecoveryKeyAlgorithm::MlDsa87P384,
    ] {
        assert_eq!(
            RecoveryKeyAlgorithm::from_name(algorithm.name()),
            Some(algorithm)
        );
    }
    for other in [
        "",
        "Ed25519",
        "ed25519 ",
        "mldsa87",
        "p384",
        "MLDSA87+P384",
        "mldsa87+p384\n",
    ] {
        assert_eq!(RecoveryKeyAlgorithm::from_name(other), None, "{other:?}");
    }
}

#[test]
fn nothing_shows_a_key_byte() {
    let key = TestPair::generate().key();
    let text = key.to_hex();
    let mut shown = vec![format!("{key:?}"), format!("{key:#?}")];
    assert_eq!(shown[0], "PairPublicKey(..)");
    for error in [
        PairKeyError::NotHex,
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
    shown.extend([
        format!("{:?}", PairVerifyError::BadSignature),
        PairVerifyError::BadSignature.to_string(),
    ]);
    for text_shown in &shown {
        assert!(!text_shown.contains(&text[8..24]), "{text_shown}");
        assert!(!text_shown.contains(&text[5374..]), "{text_shown}");
    }
}
