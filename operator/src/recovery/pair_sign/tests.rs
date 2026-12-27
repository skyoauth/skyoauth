//! `PairSigner`: built from its two secrets, which it wipes, the keys the
//! provider would generate, its refusals, and its signatures, checked by
//! `verify_pair_signature`. A `SigningRequestV2` is made only by
//! `sign_challenge_v2`, so a signature is taken from a wrapping Ed25519
//! signer that passes the request it is given on to the pair. The pair
//! takes no `SigningRequest`, the format v1's, by its type.

use std::{cell::RefCell, marker::PhantomData};

use aws_lc_rs::{
    encoding::AsBigEndian as _,
    signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, PqdsaKeyPair},
};

use super::*;
use crate::{
    recovery::{
        CHALLENGE_PREFIX_V2, ExpectationsV2, PAIR_PUBLIC_KEY_LENGTH, PairVerifyError, RecoveryKey,
        RecoveryPublicKey, RecoverySigner, RecoverySignerV2, RestorationPlanV2, SigningRequest,
        SoftwareSigner, challenge_message_v2, check_challenge_v2, parse_challenge_v2,
        sign_challenge_v2, verify_pair_signature,
    },
    text::decode_hex,
};

/// 32 distinctive bytes: the ML-DSA-87 seed of the fixed pair.
const MLDSA_SEED: [u8; 32] = *b"skyoauth pair test mldsa87 seed!";

/// 48 distinctive bytes, below the group order: the P-384 scalar of the
/// fixed pair.
const P384_SCALAR: [u8; 48] = *b"skyoauth pair test p384 scalar, 48 bytes long!!!";

/// The recovery identity of the fixed pair. The service's tests pin the
/// same value for the same two secrets
/// (`persistence::registry::recovery_pair`).
const FIXED_PAIR_IDENTITY: &str = "recovery-sha384:a189fb51a109d8dec66140440d5225f694da59a9f5f03282f1022d36ffeccd26cea0c4c73c714bc0e7c9960c593ffddf";

/// The P-384 group order `n`, big-endian.
const P384_N: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";

fn fixed_signer() -> PairSigner {
    let (mut seed, mut scalar) = (MLDSA_SEED, P384_SCALAR);
    PairSigner::from_seeds(&mut seed, &mut scalar).unwrap()
}

fn scalar_of(text: &str) -> [u8; 48] {
    decode_hex(text).unwrap().try_into().unwrap()
}

/// An Ed25519 signer that, asked to sign a challenge of the format v2,
/// also has the pair sign the same request, and keeps the pair's signature
/// and the message. Asked to sign one of the format v1, it signs with
/// Ed25519 alone: the pair cannot take that request.
struct Wrapping<'a> {
    ed25519: SoftwareSigner,
    pair: &'a PairSigner,
    signed: RefCell<Option<(Vec<u8>, [u8; PAIR_SIGNATURE_LENGTH])>>,
}

impl RecoverySigner for Wrapping<'_> {
    fn public_key(&self) -> RecoveryPublicKey {
        self.ed25519.public_key()
    }

    fn sign(&self, request: &SigningRequest<'_>) -> Result<[u8; 64], SignerError> {
        self.ed25519.sign(request)
    }
}

impl RecoverySignerV2 for Wrapping<'_> {
    fn sign_v2(&self, request: &SigningRequestV2<'_>) -> Result<[u8; 64], SignerError> {
        let signature = self.pair.sign(request)?;
        *self.signed.borrow_mut() = Some((request.message().to_vec(), signature));
        self.ed25519.sign_v2(request)
    }
}

/// `M` of a challenge of the format v2 that moves an Ed25519 key to the
/// pair, and the pair's signature of it, through `sign_challenge_v2`.
fn pair_sign(pair: &PairSigner) -> (Vec<u8>, [u8; PAIR_SIGNATURE_LENGTH]) {
    let ed25519 = SoftwareSigner::from_seed(&mut [7; 32]).unwrap();
    let new_key = RecoveryKey::Pair(pair.public_key().clone());
    let plan = RestorationPlanV2 {
        instance_id: "instance".into(),
        recovery_key_epoch: 3,
        admin_id: "adm_1".into(),
        credential_id: "crd_1".into(),
        binding_id: "rb_1".into(),
        public_identity: "spki-sha256:identity".into(),
        trust_anchor_ref: "anchor".into(),
        recovery_public_key: RecoveryKey::Ed25519(ed25519.public_key()),
        new_recovery_public_key: new_key.clone(),
    };
    let message = challenge_message_v2("op_1", 4, 1_790_000_300_000_000, &plan);
    assert!(message.starts_with(CHALLENGE_PREFIX_V2));
    let challenge = parse_challenge_v2(&message).unwrap();
    let expectations = ExpectationsV2 {
        instance_id: "instance",
        now_micros: 1_790_000_000_000_000,
        recovery_key_epoch: Some(3),
        replacement_public_identity: Some("spki-sha256:identity"),
        trust_anchor_ref: Some("anchor"),
        new_recovery_public_key: Some(&new_key),
    };
    let verified = check_challenge_v2(&challenge, &expectations).unwrap();
    let wrapping = Wrapping {
        ed25519,
        pair,
        signed: RefCell::new(None),
    };
    sign_challenge_v2(&verified, &wrapping).unwrap();
    let (signed, signature) = wrapping.signed.into_inner().unwrap();
    assert_eq!(signed, message);
    (signed, signature)
}

/// The pair signs a `SigningRequestV2` and nothing else: its `sign` has
/// exactly this type (this test does not compile otherwise), and Rust has
/// no overloading, so a `SigningRequest` of the format v1 is not signable
/// by the pair. Neither request converts into the other.
#[test]
fn the_pair_signs_only_requests_of_the_format_v2() {
    type PairSign =
        fn(&PairSigner, &SigningRequestV2<'_>) -> Result<[u8; PAIR_SIGNATURE_LENGTH], SignerError>;
    use as_ref_v2::Fallback as _;
    use deref_v2::Fallback as _;
    use from_v1::Fallback as _;
    use into_v2::Fallback as _;
    let sign: PairSign = PairSigner::sign;
    let _ = sign;
    assert!(!from_v1::Probe::<SigningRequestV2<'static>>(PhantomData).has());
    assert!(!into_v2::Probe::<SigningRequest<'static>>(PhantomData).has());
    assert!(!deref_v2::Probe::<SigningRequest<'static>>(PhantomData).has());
    assert!(!as_ref_v2::Probe::<SigningRequest<'static>>(PhantomData).has());
    // The probes see a conversion where there is one: every type from and
    // into itself, and a box's to what it holds.
    assert!(into_v2::Probe::<SigningRequestV2<'static>>(PhantomData).has());
    assert!(from_v1::Probe::<SigningRequest<'static>>(PhantomData).has());
    assert!(deref_v2::Probe::<Box<SigningRequestV2<'static>>>(PhantomData).has());
    assert!(as_ref_v2::Probe::<Box<SigningRequestV2<'static>>>(PhantomData).has());
}

#[test]
fn from_seeds_is_deterministic_and_wipes_both_secrets() {
    let (mut seed, mut scalar) = (MLDSA_SEED, P384_SCALAR);
    let signer = PairSigner::from_seeds(&mut seed, &mut scalar).unwrap();
    assert_eq!(seed, [0; 32], "the seed lent is not wiped");
    assert_eq!(scalar, [0; 48], "the scalar lent is not wiped");
    assert_eq!(signer.public_key(), fixed_signer().public_key());
    assert_eq!(signer.public_key().as_bytes().len(), PAIR_PUBLIC_KEY_LENGTH);
    // Each secret makes its own half.
    let (mut other_seed, mut same_scalar) = (MLDSA_SEED, P384_SCALAR);
    other_seed[0] ^= 1;
    let other = PairSigner::from_seeds(&mut other_seed, &mut same_scalar).unwrap();
    let (left, right) = (
        signer.public_key().as_bytes(),
        other.public_key().as_bytes(),
    );
    assert_ne!(left[4..2596], right[4..2596]);
    assert_eq!(left[2598..], right[2598..]);
    let (mut same_seed, mut other_scalar) = (MLDSA_SEED, P384_SCALAR);
    other_scalar[47] ^= 1;
    let other = PairSigner::from_seeds(&mut same_seed, &mut other_scalar).unwrap();
    let right = other.public_key().as_bytes();
    assert_eq!(left[4..2596], right[4..2596]);
    assert_ne!(left[2598..], right[2598..]);
}

#[test]
fn the_fixed_pair_has_its_pinned_identity() {
    assert_eq!(fixed_signer().public_key().identity(), FIXED_PAIR_IDENTITY);
}

#[test]
fn from_seeds_gives_the_keys_the_provider_generates() {
    for _ in 0..3 {
        // ML-DSA-87: the PKCS#8 v1 form of a generated key ends with its
        // seed.
        let mldsa = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
        let pkcs8 = mldsa.to_pkcs8v1().unwrap();
        let mut seed: [u8; 32] = pkcs8.as_ref()[pkcs8.as_ref().len() - 32..]
            .try_into()
            .unwrap();
        let p384 = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
        let mut scalar: [u8; 48] = p384
            .private_key()
            .as_be_bytes()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let signer = PairSigner::from_seeds(&mut seed, &mut scalar).unwrap();
        let bytes = signer.public_key().as_bytes();
        assert_eq!(bytes[4..2596], *mldsa.public_key().as_ref());
        assert_eq!(bytes[2598..], *p384.public_key().as_ref());
    }
}

#[test]
fn a_scalar_the_provider_refuses_is_refused_and_still_wiped() {
    let n = scalar_of(P384_N);
    let mut n_minus_1 = n;
    n_minus_1[47] -= 1;
    let mut n_plus_1 = n;
    n_plus_1[47] += 1;
    let mut one = [0_u8; 48];
    one[47] = 1;
    for (scalar, accepted) in [
        ([0_u8; 48], false),
        (n, false),
        (n_plus_1, false),
        ([0xff; 48], false),
        (n_minus_1, true),
        (one, true),
    ] {
        let (mut seed, mut lent) = (MLDSA_SEED, scalar);
        let made = PairSigner::from_seeds(&mut seed, &mut lent);
        assert_eq!((seed, lent), ([0; 32], [0; 48]), "not wiped");
        match made {
            Ok(_) => assert!(accepted, "{scalar:02x?}"),
            Err(err) => {
                assert!(!accepted, "{scalar:02x?}");
                assert_eq!(err, PairSeedError::P384Scalar);
            }
        }
    }
    // Every 32 bytes are an ML-DSA-87 seed.
    for seed in [[0_u8; 32], [0xff; 32]] {
        let (mut seed, mut scalar) = (seed, P384_SCALAR);
        assert!(PairSigner::from_seeds(&mut seed, &mut scalar).is_ok());
    }
}

#[test]
fn a_signature_verifies_with_the_signers_key_only_and_is_randomized() {
    let signer = fixed_signer();
    let (message, first) = pair_sign(&signer);
    let (_, second) = pair_sign(&signer);
    assert_ne!(first, second, "signing is not randomized");
    for signature in [first, second] {
        assert_eq!(
            verify_pair_signature(signer.public_key(), &message, &signature),
            Ok(())
        );
    }
    let (mut seed, mut scalar) = (MLDSA_SEED, P384_SCALAR);
    scalar[0] ^= 1;
    let other = PairSigner::from_seeds(&mut seed, &mut scalar).unwrap();
    assert_eq!(
        verify_pair_signature(other.public_key(), &message, &first),
        Err(PairVerifyError::BadSignature)
    );
    let mut tampered = first;
    tampered[100] ^= 1;
    assert_eq!(
        verify_pair_signature(signer.public_key(), &message, &tampered),
        Err(PairVerifyError::BadSignature)
    );
}

/// A probe for a trait, by method resolution: the inherent method exists
/// only when `T` has the trait, and takes precedence over the fallback.
macro_rules! probe {
    ($name:ident, $($bound:tt)+) => {
        mod $name {
            use super::*;
            pub struct Probe<T>(pub PhantomData<T>);
            impl<T: $($bound)+> Probe<T> {
                pub fn has(&self) -> bool {
                    true
                }
            }
            pub trait Fallback {
                fn has(&self) -> bool {
                    false
                }
            }
            impl<T> Fallback for Probe<T> {}
        }
    };
}

probe!(clone, Clone);
probe!(copy, Copy);
probe!(display, std::fmt::Display);
probe!(default, Default);
probe!(deref, std::ops::Deref);
probe!(as_bytes, AsRef<[u8]>);
probe!(partial_eq, PartialEq);
probe!(from_v1, From<SigningRequest<'static>>);
probe!(into_v2, Into<SigningRequestV2<'static>>);
probe!(
    deref_v2,
    std::ops::Deref<Target = SigningRequestV2<'static>>
);
probe!(as_ref_v2, AsRef<SigningRequestV2<'static>>);

#[test]
fn the_signer_has_no_trait_that_copies_compares_or_shows_it() {
    use as_bytes::Fallback as _;
    use clone::Fallback as _;
    use copy::Fallback as _;
    use default::Fallback as _;
    use deref::Fallback as _;
    use display::Fallback as _;
    use partial_eq::Fallback as _;
    let of_signer = [
        clone::Probe::<PairSigner>(PhantomData).has(),
        copy::Probe::<PairSigner>(PhantomData).has(),
        display::Probe::<PairSigner>(PhantomData).has(),
        default::Probe::<PairSigner>(PhantomData).has(),
        deref::Probe::<PairSigner>(PhantomData).has(),
        as_bytes::Probe::<PairSigner>(PhantomData).has(),
        partial_eq::Probe::<PairSigner>(PhantomData).has(),
    ];
    assert_eq!(of_signer, [false; 7]);
    // The probe sees the traits where they are.
    assert!(clone::Probe::<PairPublicKey>(PhantomData).has());
    assert!(partial_eq::Probe::<PairPublicKey>(PhantomData).has());
    assert!(display::Probe::<String>(PhantomData).has());
    assert!(as_bytes::Probe::<Vec<u8>>(PhantomData).has());
    assert!(copy::Probe::<u8>(PhantomData).has());
    assert!(default::Probe::<Vec<u8>>(PhantomData).has());
    assert!(deref::Probe::<Box<u8>>(PhantomData).has());
}

#[test]
fn nothing_shows_a_secret_or_key_byte() {
    let signer = fixed_signer();
    let key = signer.public_key().to_hex();
    let mut shown = vec![format!("{signer:?}"), format!("{signer:#?}")];
    assert_eq!(shown[0], "PairSigner(..)");
    for error in [
        PairSeedError::MlDsaSeed,
        PairSeedError::P384Scalar,
        PairSeedError::PublicKey(PairKeyError::WeakKey),
    ] {
        shown.extend([format!("{error:?}"), error.to_string()]);
    }
    let needles = [
        decode_free_hex(&MLDSA_SEED),
        decode_free_hex(&P384_SCALAR),
        "skyoauth pair".to_owned(),
        key[8..24].to_owned(),
    ];
    for text in &shown {
        for needle in &needles {
            assert!(!text.contains(needle.as_str()), "{text}");
        }
    }
}

/// `bytes` in lowercase hexadecimal, the first 8 bytes.
fn decode_free_hex(bytes: &[u8]) -> String {
    bytes[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
