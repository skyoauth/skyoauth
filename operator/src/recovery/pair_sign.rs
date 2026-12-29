//! [`PairSigner`], the hybrid recovery pair built from its two secrets
//! (docs/proposals/recovery-hybrid-key.md, sections 1 and 4).
//!
//! It signs only a [`SigningRequestV2`], which
//! [`sign_challenge_v2`](super::sign_challenge_v2) alone makes, so no
//! caller has it sign other bytes; and by its type never a
//! [`SigningRequest`](super::SigningRequest), so never a challenge of the
//! format v1, whose `M` names no algorithm and no signing key. The one other
//! message it signs is `keygen`'s fixed self-test, whose signature is
//! verified and discarded.

use std::fmt;

use aws_lc_rs::{
    agreement::{self, ECDH_P384},
    rand::SystemRandom,
    signature::{
        ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, ML_DSA_87_SIGNING,
        PqdsaKeyPair,
    },
};
use zeroize::Zeroize as _;

use super::{
    MLDSA87_PUBLIC_KEY_LENGTH, MLDSA87_SEED_LENGTH, MLDSA87_SIGNATURE_LENGTH, P384_POINT_LENGTH,
    P384_SCALAR_LENGTH, P384_SIGNATURE_LENGTH, PAIR_SIGNATURE_LENGTH, PairKeyError, PairPublicKey,
    SignerError, SigningRequestV2,
    pair::{encode_public_key, encode_signature},
    verify_pair_signature,
};

/// What [`PairSigner::self_test`] signs: a label that is never a prefix of
/// `M`, so the signature is worthless to anyone.
const SELF_TEST_MESSAGE: &[u8] = b"skyoauth.recovery_keygen_self_test.v1\n";

/// Why [`PairSigner::from_seeds`] made no signer. Carries no byte of
/// either secret: `Debug` names the variant only, `Display` is fixed text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairSeedError {
    /// The provider refuses the ML-DSA-87 seed.
    MlDsaSeed,
    /// The provider refuses the P-384 scalar: zero, or not below the
    /// group order `n`.
    P384Scalar,
    /// The public key derived from the two secrets fails the checks of
    /// [`PairPublicKey::from_bytes`]. A key generated from a seed passes
    /// the weak-key guard in practice, so this is not expected; the key is
    /// checked as the service checks a recovery key all the same.
    PublicKey(PairKeyError),
}

impl fmt::Display for PairSeedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MlDsaSeed => "the ML-DSA-87 seed is refused",
            Self::P384Scalar => "the P-384 private scalar is refused",
            Self::PublicKey(_) => "the key pair's public key is refused",
        })
    }
}

impl std::error::Error for PairSeedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PublicKey(err) => Some(err),
            _ => None,
        }
    }
}

/// The hybrid recovery pair, ML-DSA-87 and ECDSA P-384, built from its
/// secrets held in memory: the 32-byte ML-DSA-87 seed and the 48-byte
/// P-384 scalar (section 1).
///
/// # The secrets
///
/// Nothing in this crate writes either secret anywhere or shows it: the
/// signer has no `Clone`, `Copy`, `Display`, `Default`, `Deref` or `AsRef`,
/// no serialization and no method that returns a secret or a key pair,
/// and its `Debug` prints `PairSigner(..)`. It signs only a
/// [`SigningRequestV2`]: a challenge of the format v2.
///
/// - [`PairSigner::from_seeds`] borrows the caller's two arrays mutably
///   and wipes them in place, with `zeroize`'s writes, as soon as the key
///   pairs are made from them, before any other step, on every return.
/// - `aws-lc-rs` 1.19.0 wipes what it holds: each key pair holds an
///   `EVP_PKEY` that AWS-LC cleanses when it frees it. Neither
///   `PqdsaKeyPair` nor `EcdsaKeyPair` implements `ZeroizeOnDrop`, so no
///   compile-time check covers them, unlike the
///   [`SoftwareSigner`](super::SoftwareSigner)'s signing key. Both derive
///   `Clone`, and a clone takes another reference to the same `EVP_PKEY`:
///   the signer holds one of each and never clones them, so the secret is
///   freed and cleansed when the signer drops
///   (docs/proposals/recovery-hybrid-key.md, section 1, "In memory").
///
/// What is not wiped here: other copies the caller made before it called
/// [`PairSigner::from_seeds`]; a bitwise copy the compiler leaves when it
/// moves an array; the provider's intermediate values that it does not
/// cleanse; registers and spilled temporaries; any copy outside the
/// process's control (swap, a core dump, a hibernation image). The wipe is
/// a best effort, not a guarantee that no copy remains.
///
/// # Randomized signing
///
/// Both halves sign with hedged randomness drawn by AWS-LC's `RAND_bytes`
/// from the operating system (the owner's ruling, 2026-12-12): two
/// signatures of one message differ, and both verify. AWS-LC aborts the
/// process if the draw fails, so no signature is made from a failed draw.
pub struct PairSigner {
    mldsa: PqdsaKeyPair,
    p384: EcdsaKeyPair,
    public_key: PairPublicKey,
}

impl fmt::Debug for PairSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairSigner(..)")
    }
}

/// The P-384 key pair of `scalar`: its point computed by the provider
/// (`agreement::PrivateKey::compute_public_key`), then the key pair from
/// the scalar and that point. `None` when the provider refuses the scalar.
fn p384_key_pair(scalar: &[u8]) -> Option<EcdsaKeyPair> {
    let point = agreement::PrivateKey::from_private_key(&ECDH_P384, scalar)
        .ok()?
        .compute_public_key()
        .ok()?;
    EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P384_SHA384_FIXED_SIGNING,
        scalar,
        point.as_ref(),
    )
    .ok()
}

impl PairSigner {
    /// The pair of the ML-DSA-87 seed `mldsa_seed` (FIPS 204 key
    /// generation from a seed, deterministic) and the P-384 private scalar
    /// `p384_scalar`, 48 bytes big-endian.
    ///
    /// Both arrays are borrowed mutably and wiped in place, all zeros,
    /// once the key pairs are made from them, before any other step, on
    /// every return, an error included. Its public key is then checked as
    /// [`PairPublicKey::from_bytes`] checks a key.
    ///
    /// # Errors
    ///
    /// [`PairSeedError::MlDsaSeed`] or [`PairSeedError::P384Scalar`] for a
    /// secret the provider refuses (a zero scalar, `n` or a scalar above
    /// it), in that order; then [`PairSeedError::PublicKey`].
    pub fn from_seeds(
        mldsa_seed: &mut [u8; MLDSA87_SEED_LENGTH],
        p384_scalar: &mut [u8; P384_SCALAR_LENGTH],
    ) -> Result<Self, PairSeedError> {
        let mldsa = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &mldsa_seed[..]);
        let p384 = p384_key_pair(&p384_scalar[..]);
        // The key pairs hold their own copies, cleansed when they are
        // freed: the caller's are wiped now.
        mldsa_seed.zeroize();
        p384_scalar.zeroize();
        let mldsa = mldsa.map_err(|_| PairSeedError::MlDsaSeed)?;
        let p384 = p384.ok_or(PairSeedError::P384Scalar)?;
        let mldsa_public: &[u8; MLDSA87_PUBLIC_KEY_LENGTH] = mldsa
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| PairSeedError::PublicKey(PairKeyError::Length))?;
        let point: &[u8; P384_POINT_LENGTH] = p384
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| PairSeedError::PublicKey(PairKeyError::Length))?;
        let public_key = PairPublicKey::from_bytes(&encode_public_key(mldsa_public, point))
            .map_err(PairSeedError::PublicKey)?;
        Ok(Self {
            mldsa,
            p384,
            public_key,
        })
    }

    /// The pair's public key.
    pub const fn public_key(&self) -> &PairPublicKey {
        &self.public_key
    }

    /// The pair signature (section 4) of [`SigningRequestV2::message`], a
    /// challenge `M` of the format v2: ML-DSA-87, pure with an empty
    /// context, and ECDSA P-384 with SHA-384 in its fixed `r || s` form,
    /// both over the message itself, both randomized, in the encoding
    /// [`verify_pair_signature`](super::verify_pair_signature) reads.
    ///
    /// It takes no [`SigningRequest`](super::SigningRequest): a challenge of
    /// the format v1 is not signable by the pair.
    ///
    /// # Errors
    ///
    /// [`SignerError::Failed`] when the provider does not sign.
    pub fn sign(
        &self,
        request: &SigningRequestV2<'_>,
    ) -> Result<[u8; PAIR_SIGNATURE_LENGTH], SignerError> {
        self.sign_message(request.message())
    }

    /// Signs [`SELF_TEST_MESSAGE`] and verifies it with this pair's public
    /// key; the signature goes nowhere.
    ///
    /// # Errors
    ///
    /// [`SignerError::Failed`] when the provider does not sign, or the
    /// signature does not verify.
    pub(super) fn self_test(&self) -> Result<(), SignerError> {
        let signature = self.sign_message(SELF_TEST_MESSAGE)?;
        verify_pair_signature(&self.public_key, SELF_TEST_MESSAGE, &signature)
            .map_err(|_| SignerError::Failed)
    }

    fn sign_message(&self, message: &[u8]) -> Result<[u8; PAIR_SIGNATURE_LENGTH], SignerError> {
        let mut mldsa = [0_u8; MLDSA87_SIGNATURE_LENGTH];
        let length = self
            .mldsa
            .sign(message, &mut mldsa)
            .map_err(|_| SignerError::Failed)?;
        if length != MLDSA87_SIGNATURE_LENGTH {
            return Err(SignerError::Failed);
        }
        // `EcdsaKeyPair::sign` ignores its random source argument: AWS-LC
        // draws the nonce itself.
        let p384 = self
            .p384
            .sign(&SystemRandom::new(), message)
            .map_err(|_| SignerError::Failed)?;
        let p384: &[u8; P384_SIGNATURE_LENGTH] =
            p384.as_ref().try_into().map_err(|_| SignerError::Failed)?;
        Ok(encode_signature(&mldsa, p384))
    }
}

#[cfg(test)]
mod tests;
