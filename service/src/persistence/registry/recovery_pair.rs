//! The hybrid recovery key, ML-DSA-87 and ECDSA P-384 (`mldsa87+p384`,
//! T13.11; `docs/proposals/recovery-hybrid-key.md`, sections 2 to 4):
//! [`PairPublicKey`], the canonical public encoding with the weak-key
//! guard; [`verify_pair_signature`], the signature encoding and its
//! verification; and [`recovery_key_identity`], the recovery identity of
//! either algorithm.
//!
//! PR 1a of the proposal: nothing calls them yet. The bootstrap, the issue
//! and the restore still take and verify the raw Ed25519 key of
//! `super::recovery`; the cutover (the proposal's PR 2) dispatches on the
//! stored algorithm. The workstation (`skyoauth-operator`,
//! `recovery::PairPublicKey` and its neighbours) reimplements each of
//! these; the shared fixtures pin both.
//!
//! # The P-384 half
//!
//! The service runs its own point check, the hand-written
//! `check_ec` of `crate::jwk::point` that it also runs on mTLS P-256
//! keys (`crate::identity`), and then the provider's parse, a second one
//! (section 2, step 4, proposed pick): a coordinate at or above the field
//! prime, or a point off the curve, is refused by both.

use std::fmt;

use aws_lc_rs::{
    digest::{Context, SHA384},
    signature::{ECDSA_P384_SHA384_FIXED, ML_DSA_87, ParsedPublicKey},
};

use crate::hex::lowercase;
use crate::jwk::EcCurve;
use crate::jwk::point::check_ec;

/// The name of the Ed25519 recovery key's algorithm, in the identity's
/// preimage (section 3).
pub const ED25519_ALGORITHM: &str = "ed25519";

/// The name of the hybrid pair's algorithm, ML-DSA-87 and ECDSA P-384
/// with SHA-384 (section 2; approved, 2026-12-19).
pub const PAIR_ALGORITHM: &str = "mldsa87+p384";

/// The encoding version byte of the pair's public encoding and of its
/// signature encoding, the first byte of each (sections 2 and 4).
pub const PAIR_ENCODING_VERSION: u8 = 0x01;

/// The suite byte of [`PAIR_ALGORITHM`], the second byte of the public
/// encoding and of the signature encoding: pure ML-DSA-87 with an empty
/// context and ECDSA P-384 with SHA-384, permanently (ruled, 2026-12-19).
pub const PAIR_SUITE: u8 = 0x01;

/// The length of an ML-DSA-87 public key, in bytes (FIPS 204: `rho`, 32
/// bytes, and `t1`, 2560 bytes).
pub const MLDSA87_PUBLIC_KEY_LENGTH: usize = 2592;

/// The length of an uncompressed SEC1 P-384 point, in bytes: `0x04`, `X`
/// and `Y`, 48 bytes each.
pub const P384_POINT_LENGTH: usize = 97;

/// The length of the pair's public encoding, in bytes (section 2).
pub const PAIR_PUBLIC_KEY_LENGTH: usize = 4 + MLDSA87_PUBLIC_KEY_LENGTH + 2 + P384_POINT_LENGTH;

/// The length of an ML-DSA-87 signature, in bytes.
pub const MLDSA87_SIGNATURE_LENGTH: usize = 4627;

/// The length of a fixed-size P-384 signature, `r` and `s`, 48 bytes each,
/// big-endian.
pub const P384_SIGNATURE_LENGTH: usize = 96;

/// The length of the pair's signature encoding, in bytes (section 4).
pub const PAIR_SIGNATURE_LENGTH: usize = 4 + MLDSA87_SIGNATURE_LENGTH + 2 + P384_SIGNATURE_LENGTH;

/// The prefix of a recovery identity (section 3).
pub const RECOVERY_IDENTITY_PREFIX: &str = "recovery-sha384:";

/// The length of a recovery identity, in characters: the prefix and the
/// 96 lowercase hexadecimal digits of a SHA-384 digest.
pub const RECOVERY_IDENTITY_LENGTH: usize = 112;

/// The label that starts the identity's preimage, with its newline
/// (section 3).
const IDENTITY_LABEL: &[u8] = b"skyoauth.recovery_key_identity.v1\n";

/// The big-endian length field before the ML-DSA-87 key: 2592.
const MLDSA87_KEY_FIELD: [u8; 2] = [0x0a, 0x20];

/// The big-endian length field before the P-384 point: 97.
const P384_POINT_FIELD: [u8; 2] = [0x00, 0x61];

/// The big-endian length field before the ML-DSA-87 signature: 4627.
const MLDSA87_SIGNATURE_FIELD: [u8; 2] = [0x12, 0x13];

/// The big-endian length field before the P-384 signature: 96.
const P384_SIGNATURE_FIELD: [u8; 2] = [0x00, 0x60];

/// The value of a big-endian length field.
const fn field_value(field: [u8; 2]) -> usize {
    (field[0] as usize) << 8 | field[1] as usize
}

// Each length field holds the length of the half that follows it.
const _: () = {
    assert!(field_value(MLDSA87_KEY_FIELD) == MLDSA87_PUBLIC_KEY_LENGTH);
    assert!(field_value(P384_POINT_FIELD) == P384_POINT_LENGTH);
    assert!(field_value(MLDSA87_SIGNATURE_FIELD) == MLDSA87_SIGNATURE_LENGTH);
    assert!(field_value(P384_SIGNATURE_FIELD) == P384_SIGNATURE_LENGTH);
    assert!(PAIR_PUBLIC_KEY_LENGTH == 2695);
    assert!(PAIR_SIGNATURE_LENGTH == 4729);
};

/// Where the ML-DSA-87 key starts in the public encoding.
const MLDSA87_KEY_AT: usize = 4;

/// Where the P-384 point's length field starts in the public encoding.
const P384_FIELD_AT: usize = MLDSA87_KEY_AT + MLDSA87_PUBLIC_KEY_LENGTH;

/// Where the P-384 point starts in the public encoding.
const P384_POINT_AT: usize = P384_FIELD_AT + 2;

/// The length of one P-384 coordinate, in bytes.
const P384_COORDINATE_LENGTH: usize = 48;

/// Where the ML-DSA-87 signature starts in the signature encoding.
const MLDSA87_SIGNATURE_AT: usize = 4;

/// Where the P-384 signature's length field starts in the signature
/// encoding.
const P384_SIGNATURE_FIELD_AT: usize = MLDSA87_SIGNATURE_AT + MLDSA87_SIGNATURE_LENGTH;

/// Where the P-384 signature starts in the signature encoding.
const P384_SIGNATURE_AT: usize = P384_SIGNATURE_FIELD_AT + 2;

/// The length of `rho` at the start of an ML-DSA-87 key; `t1` is the
/// rest.
const RHO_LENGTH: usize = 32;

/// The fewest `t1` coefficients outside {0, 1, 1022, 1023} a key must have
/// (the weak-key guard, section 2; ruled, 2026-12-19): half of the 2048.
const WEAK_KEY_THRESHOLD: usize = 1024;

/// The first byte of an uncompressed SEC1 point.
const UNCOMPRESSED: u8 = 0x04;

/// The algorithm of a recovery key, as the identity's preimage names it
/// (section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecoveryKeyAlgorithm {
    /// The raw 32-byte Ed25519 key, [`ED25519_ALGORITHM`].
    Ed25519,
    /// The hybrid pair's public encoding, [`PAIR_ALGORITHM`].
    MlDsa87P384,
}

impl RecoveryKeyAlgorithm {
    /// The algorithm's name: [`ED25519_ALGORITHM`] or [`PAIR_ALGORITHM`].
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => ED25519_ALGORITHM,
            Self::MlDsa87P384 => PAIR_ALGORITHM,
        }
    }

    /// The algorithm named `name`, exactly; `None` for any other text.
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Ed25519, Self::MlDsa87P384]
            .into_iter()
            .find(|algorithm| algorithm.name() == name)
    }
}

/// The recovery identity of the key of `algorithm` whose encoding is
/// `encoding` (section 3): [`RECOVERY_IDENTITY_PREFIX`] and the 96
/// lowercase hexadecimal digits of
///
/// ```text
/// SHA-384("skyoauth.recovery_key_identity.v1\n" || algorithm || "\n" || encoding)
/// ```
///
/// [`RECOVERY_IDENTITY_LENGTH`] characters. The encoding is the raw 32
/// bytes of an Ed25519 key or the public encoding of a pair. It is not
/// checked here: the caller gives the encoding of a key it has checked
/// (the Ed25519 recovery key check of the registry's `recovery` module, or
/// [`PairPublicKey::from_bytes`], whose [`PairPublicKey::identity`] is
/// this function's value).
pub fn recovery_key_identity(algorithm: RecoveryKeyAlgorithm, encoding: &[u8]) -> String {
    let mut context = Context::new(&SHA384);
    context.update(IDENTITY_LABEL);
    context.update(algorithm.name().as_bytes());
    context.update(b"\n");
    context.update(encoding);
    let digest = lowercase(context.finish().as_ref());
    let mut identity = String::with_capacity(RECOVERY_IDENTITY_LENGTH);
    identity.push_str(RECOVERY_IDENTITY_PREFIX);
    identity.push_str(&digest);
    identity
}

/// Why bytes are not a pair public key. Carries no input byte: `Debug`
/// names the variant only, `Display` is fixed text.
///
/// The checks run in the order of section 2, and the first that fails is
/// the error: [`PairKeyError::Length`], [`PairKeyError::Version`],
/// [`PairKeyError::Suite`], [`PairKeyError::LengthField`],
/// [`PairKeyError::P384Encoding`], [`PairKeyError::P384Point`],
/// [`PairKeyError::MlDsaKey`], [`PairKeyError::WeakKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairKeyError {
    /// Not [`PAIR_PUBLIC_KEY_LENGTH`] bytes.
    Length,
    /// The encoding version is not [`PAIR_ENCODING_VERSION`].
    Version,
    /// The suite is not [`PAIR_SUITE`].
    Suite,
    /// A length field is not the length of its half, 2592 and 97.
    LengthField,
    /// The P-384 half is not an uncompressed point (its first byte is not
    /// `0x04`).
    P384Encoding,
    /// The P-384 half is not a point of the curve: refused by the
    /// service's point check (a coordinate not below the field prime, or
    /// off the curve) or by the provider's parse.
    P384Point,
    /// The provider refuses the ML-DSA-87 key.
    MlDsaKey,
    /// The ML-DSA-87 key fails the weak-key guard: fewer than 1024 of its
    /// 2048 `t1` coefficients lie outside {0, 1, 1022, 1023}.
    WeakKey,
}

impl fmt::Display for PairKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Length => "recovery key pair is not 2695 bytes",
            Self::Version => "recovery key pair has an unknown encoding version",
            Self::Suite => "recovery key pair has an unknown suite",
            Self::LengthField => "recovery key pair has a length field that is not its half's",
            Self::P384Encoding => "recovery key pair's P-384 half is not an uncompressed point",
            Self::P384Point => "recovery key pair's P-384 half is not a P-384 point",
            Self::MlDsaKey => "recovery key pair's ML-DSA-87 half is not an ML-DSA-87 key",
            Self::WeakKey => "recovery key pair's ML-DSA-87 half is a weak key",
        })
    }
}

impl std::error::Error for PairKeyError {}

/// The number of the 2048 coefficients of `t1`, 10-bit values packed
/// little-endian, four in five bytes (FIPS 204 `SimpleBitPack`), that lie
/// outside {0, 1, 1022, 1023}.
fn strong_coefficients(t1: &[u8]) -> usize {
    let (groups, _) = t1.as_chunks::<5>();
    groups
        .iter()
        .map(|group| {
            let packed = group
                .iter()
                .rev()
                .fold(0_u64, |packed, byte| packed << 8 | u64::from(*byte));
            (0..4)
                .map(|index| (packed >> (10 * index)) & 0x3ff)
                .filter(|coefficient| !matches!(coefficient, 0 | 1 | 1022 | 1023))
                .count()
        })
        .sum()
}

/// A hybrid recovery public key, ML-DSA-87 and ECDSA P-384, in its
/// canonical public encoding (section 2), that passed every check:
///
/// ```text
/// offset  bytes  content
/// 0       1      encoding version 0x01
/// 1       1      suite 0x01
/// 2       2      u16 big-endian 2592
/// 4       2592   ML-DSA-87 public key (FIPS 204)
/// 2596    2      u16 big-endian 97
/// 2598    97     P-384 public key, uncompressed SEC1: 0x04 || X || Y
/// ```
///
/// One accepted form per key, so one identity per key: the provider would
/// also take the SPKI form of either half, a compressed or hybrid point,
/// so the length fields and the first byte of the point are checked here,
/// never used to size a read.
///
/// A public key is not secret, but `Debug` prints no byte of it, like the
/// crate's other types that carry key material.
#[derive(Clone)]
pub struct PairPublicKey {
    encoding: Box<[u8; PAIR_PUBLIC_KEY_LENGTH]>,
    mldsa: ParsedPublicKey,
    p384: ParsedPublicKey,
}

impl fmt::Debug for PairPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairPublicKey(..)")
    }
}

impl PartialEq for PairPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.encoding == other.encoding
    }
}

impl Eq for PairPublicKey {}

impl PairPublicKey {
    /// The key in `bytes`, checked by section 2:
    ///
    /// 1. exactly [`PAIR_PUBLIC_KEY_LENGTH`] bytes;
    /// 2. version [`PAIR_ENCODING_VERSION`], suite [`PAIR_SUITE`];
    /// 3. the length fields 2592 and 97 exactly;
    /// 4. the P-384 half starts with `0x04`, its coordinates pass the
    ///    service's point check (`check_ec`), and the provider parses it
    ///    as a P-384 point;
    /// 5. the provider parses the ML-DSA-87 half, and at least 1024 of
    ///    its 2048 `t1` coefficients lie outside {0, 1, 1022, 1023}.
    ///
    /// The weak-key guard is an accident guard against byte fills (a
    /// zeroed, erased or padded key), not a FIPS 204 validation.
    ///
    /// # Errors
    ///
    /// The [`PairKeyError`] of the first check that fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PairKeyError> {
        let encoding: &[u8; PAIR_PUBLIC_KEY_LENGTH] =
            bytes.try_into().map_err(|_| PairKeyError::Length)?;
        if encoding[0] != PAIR_ENCODING_VERSION {
            return Err(PairKeyError::Version);
        }
        if encoding[1] != PAIR_SUITE {
            return Err(PairKeyError::Suite);
        }
        if encoding[2..MLDSA87_KEY_AT] != MLDSA87_KEY_FIELD
            || encoding[P384_FIELD_AT..P384_POINT_AT] != P384_POINT_FIELD
        {
            return Err(PairKeyError::LengthField);
        }
        let mldsa = &encoding[MLDSA87_KEY_AT..P384_FIELD_AT];
        let point = &encoding[P384_POINT_AT..];
        if point[0] != UNCOMPRESSED {
            return Err(PairKeyError::P384Encoding);
        }
        let (x, y) = point[1..].split_at(P384_COORDINATE_LENGTH);
        check_ec(EcCurve::P384, x, y).map_err(|_| PairKeyError::P384Point)?;
        let p384 = ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point)
            .map_err(|_| PairKeyError::P384Point)?;
        let parsed_mldsa =
            ParsedPublicKey::new(&ML_DSA_87, mldsa).map_err(|_| PairKeyError::MlDsaKey)?;
        if strong_coefficients(&mldsa[RHO_LENGTH..]) < WEAK_KEY_THRESHOLD {
            return Err(PairKeyError::WeakKey);
        }
        Ok(Self {
            encoding: Box::new(*encoding),
            mldsa: parsed_mldsa,
            p384,
        })
    }

    /// The [`PAIR_PUBLIC_KEY_LENGTH`] bytes of the encoding.
    pub fn as_bytes(&self) -> &[u8; PAIR_PUBLIC_KEY_LENGTH] {
        &self.encoding
    }

    /// The key's recovery identity (section 3), of [`PAIR_ALGORITHM`].
    pub fn identity(&self) -> String {
        recovery_key_identity(RecoveryKeyAlgorithm::MlDsa87P384, &self.encoding[..])
    }
}

/// Why [`verify_pair_signature`] refused a signature: one reason for a
/// malformed encoding and for either half or both failing (section 4,
/// "Constant error behaviour"; the restore will report it as
/// `NotRestorable(BadSignature)`). Carries no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairVerifyError {
    /// The signature is not a pair signature that verifies, in both
    /// halves, with the key over the message.
    BadSignature,
}

impl fmt::Display for PairVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadSignature => {
                "the signature does not verify with the recovery key pair over the message"
            }
        })
    }
}

impl std::error::Error for PairVerifyError {}

/// Checks `signature` over `message` with the pair `key` (section 4,
/// "Verification", steps 2 to 4):
///
/// 1. the signature is exactly [`PAIR_SIGNATURE_LENGTH`] bytes, encoding
///    version [`PAIR_ENCODING_VERSION`], the key's suite, and length fields
///    4627 and 96;
/// 2. ML-DSA-87 (pure, empty context) verifies its half over `message`
///    with the key's ML-DSA-87 half, and ECDSA P-384 with SHA-384 verifies
///    the fixed `r || s` over `message` with the key's P-384 half; both
///    are computed, whatever the first gives, and the result is their
///    conjunction.
///
/// So a single half, a zeroed or missing half, or halves of two pairs are
/// refused. An ECDSA signature `(r, n - s)` verifies as `(r, s)` does: a
/// signature is never an identifier.
///
/// # Errors
///
/// [`PairVerifyError::BadSignature`] for every failure.
pub fn verify_pair_signature(
    key: &PairPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), PairVerifyError> {
    let signature: &[u8; PAIR_SIGNATURE_LENGTH] = signature
        .try_into()
        .map_err(|_| PairVerifyError::BadSignature)?;
    if signature[0] != PAIR_ENCODING_VERSION
        || signature[1] != key.encoding[1]
        || signature[2..MLDSA87_SIGNATURE_AT] != MLDSA87_SIGNATURE_FIELD
        || signature[P384_SIGNATURE_FIELD_AT..P384_SIGNATURE_AT] != P384_SIGNATURE_FIELD
    {
        return Err(PairVerifyError::BadSignature);
    }
    let mldsa = key
        .mldsa
        .verify_sig(
            message,
            &signature[MLDSA87_SIGNATURE_AT..P384_SIGNATURE_FIELD_AT],
        )
        .is_ok();
    let p384 = key
        .p384
        .verify_sig(message, &signature[P384_SIGNATURE_AT..])
        .is_ok();
    // Not `&&`: the P-384 half is verified whatever the ML-DSA-87 half
    // gave.
    if mldsa & p384 {
        Ok(())
    } else {
        Err(PairVerifyError::BadSignature)
    }
}

#[cfg(test)]
mod tests;
