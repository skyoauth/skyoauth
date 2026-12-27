//! [`sign_challenge`], which signs a checked challenge with a
//! [`RecoverySigner`], and [`verify_response`], which checks a signature as
//! the service checks it.
//!
//! The private key stays behind [`RecoverySigner`]: [`sign_challenge`] sees
//! only the signer's public key and the 64 bytes it returns, so a signer
//! backed by a device or an OS key store can take the place of
//! [`SoftwareSigner`] without a change here.
//!
//! A signer signs only a [`SigningRequest`], which [`sign_challenge`] alone
//! makes, after its checks. So no caller can have a signer of this crate
//! sign other bytes, and the gates of [`sign_challenge`] (a confirmed
//! replacement, a new key that is not the signer's) hold for every
//! signature a [`SoftwareSigner`] makes.
//!
//! The challenge format v2 has its own request, [`SigningRequestV2`],
//! which [`sign_challenge_v2`] alone makes, and its own signer trait,
//! [`RecoverySignerV2`]: a request of one format is never a request of the
//! other, so a signer that signs only the format v2 (the
//! [`PairSigner`](super::PairSigner)) cannot be asked to sign a challenge
//! of the format v1.

use std::fmt;

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use zeroize::{Zeroize as _, ZeroizeOnDrop};

use super::{
    Challenge, ChallengeV2, KeyError, PAIR_SIGNATURE_LENGTH, PairSigner,
    RECOVERY_PUBLIC_KEY_LENGTH, RecoveryKey, RecoveryPublicKey, SIGNATURE_LENGTH,
    VerifiedChallenge, VerifiedChallengeV2, verify_pair_signature,
};

/// What [`sign_challenge`] asks a [`RecoverySigner`] to sign: `M` of a
/// challenge that passed every check of [`sign_challenge`].
///
/// Only [`sign_challenge`] makes one: it has no public constructor and no
/// `Clone`, `Copy` or `Default`, so a signer is never asked to sign bytes
/// that did not pass those checks. A signer may pass the request it was
/// given on, to a signer it wraps.
///
/// `Debug` prints `SigningRequest(..)`.
pub struct SigningRequest<'a> {
    message: &'a [u8],
}

impl fmt::Debug for SigningRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningRequest(..)")
    }
}

impl<'a> SigningRequest<'a> {
    /// The bytes to sign: `M`, the challenge exactly as the service issued
    /// it.
    pub const fn message(&self) -> &'a [u8] {
        self.message
    }
}

/// What [`sign_challenge_v2`] asks a signer to sign: `M` of a challenge of
/// the format v2 that passed every check of [`sign_challenge_v2`].
///
/// Only [`sign_challenge_v2`] makes one, as only [`sign_challenge`] makes
/// a [`SigningRequest`]: it has no public constructor and no `Clone`,
/// `Copy` or `Default`, and no conversion from or to a [`SigningRequest`].
/// So a signer that takes only this type, the
/// [`PairSigner`](super::PairSigner), never signs a challenge of the format
/// v1. A signer may pass the request it was given on, to a signer it wraps.
///
/// `Debug` prints `SigningRequestV2(..)`.
pub struct SigningRequestV2<'a> {
    message: &'a [u8],
}

impl fmt::Debug for SigningRequestV2<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningRequestV2(..)")
    }
}

impl<'a> SigningRequestV2<'a> {
    /// The bytes to sign: `M`, the challenge of the format v2 exactly as
    /// the service issued it.
    pub const fn message(&self) -> &'a [u8] {
        self.message
    }
}

/// Signs the bytes of a recovery challenge with the recovery private key,
/// wherever that key is kept.
///
/// [`sign_challenge`] calls [`RecoverySigner::public_key`] once, then
/// [`RecoverySigner::sign`] once with a [`SigningRequest`] for `M`, and
/// checks the signature it gets with that public key before it returns it:
/// a signer whose key or output is wrong is refused, never passed on.
///
/// A signer of another crate can implement this trait; it is asked to sign
/// only through [`sign_challenge`], since nothing else can make a
/// [`SigningRequest`].
///
/// # Which key
///
/// The offline self-check of [`sign_challenge`] establishes only that the
/// signature is consistent with the key the signer reports: it cannot tell
/// the enrolled recovery key from another one. Choosing the signer that
/// holds the enrolled key is the caller's job. A signer holding a retired
/// key still passes the self-check against its own reported public key;
/// the service then refuses the signature against the enrolled key
/// (`NotRestorable(BadSignature)`).
pub trait RecoverySigner {
    /// The signer's recovery public key. A [`RecoveryPublicKey`] passed the
    /// service's key checks when it was made, so a signer cannot present a
    /// small-order, non-canonically encoded or undecodable key.
    fn public_key(&self) -> RecoveryPublicKey;

    /// The pure Ed25519 signature (RFC 8032) of
    /// [`SigningRequest::message`], 64 bytes.
    ///
    /// # Errors
    ///
    /// [`SignerError`] when the signer does not sign.
    fn sign(&self, request: &SigningRequest<'_>) -> Result<[u8; SIGNATURE_LENGTH], SignerError>;
}

/// A [`RecoverySigner`] that also signs challenges of the format v2 with
/// its Ed25519 key.
///
/// [`sign_challenge_v2`] calls [`RecoverySigner::public_key`] once, then
/// [`RecoverySignerV2::sign_v2`] once with a [`SigningRequestV2`] for `M`,
/// and checks the signature with that public key before it returns it, as
/// [`sign_challenge`] does. A signer of another crate can implement it; it
/// is asked to sign only through [`sign_challenge_v2`], since nothing else
/// can make a [`SigningRequestV2`].
pub trait RecoverySignerV2: RecoverySigner {
    /// The pure Ed25519 signature (RFC 8032) of
    /// [`SigningRequestV2::message`], 64 bytes.
    ///
    /// # Errors
    ///
    /// [`SignerError`] when the signer does not sign.
    fn sign_v2(
        &self,
        request: &SigningRequestV2<'_>,
    ) -> Result<[u8; SIGNATURE_LENGTH], SignerError>;
}

/// Why a [`RecoverySigner`] did not sign. Carries nothing from the signer:
/// `Debug` names the variant only, `Display` is fixed text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignerError {
    /// The signer did not produce a signature: its key store or device is
    /// not available, or it refused.
    Failed,
}

impl fmt::Display for SignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Failed => "the recovery signer did not sign",
        })
    }
}

impl std::error::Error for SignerError {}

/// A [`RecoverySigner`] over an Ed25519 seed held in memory: for tests and
/// for a workstation that keeps the seed itself.
///
/// # The seed
///
/// Nothing in this crate writes the seed anywhere or shows it: the signer
/// has no `Clone`, `Copy`, `Display`, `Default`, `Deref` or `AsRef`, no
/// serialization and no method that returns the seed or the signing key,
/// and its `Debug` prints `SoftwareSigner(..)`. It signs only a
/// [`SigningRequest`] or a [`SigningRequestV2`], so only through
/// [`sign_challenge`] or [`sign_challenge_v2`] and their checks.
///
/// It is wiped from memory, with `zeroize`'s writes (volatile, and kept
/// in order by a compiler fence, so the compiler does not drop them as
/// dead stores):
///
/// - [`SoftwareSigner::from_seed`] borrows the caller's seed mutably and
///   wipes it, in place, as soon as the signing key is made from it,
///   before it checks the public key, so on every return: no copy of the
///   seed is made by value, and the caller sees an all-zero array after;
/// - the signing key that holds the seed is wiped when the signer is
///   dropped: the crate builds `ed25519-dalek` with its `zeroize` feature,
///   whose `SigningKey` wipes its secret half on drop, as it wipes the
///   `ExpandedSecretKey` (the clamped scalar and the hash prefix) it
///   derives for the public key and for each signature. Without that
///   feature the crate does not build: a compile-time check requires
///   `SigningKey` to be wiped on drop.
///
/// What is not wiped here:
///
/// - other copies of the seed the caller made before it called
///   [`SoftwareSigner::from_seed`];
/// - a bitwise copy the compiler leaves when it moves the signer (or the
///   `Result` that carries it): a move does not wipe its old place, and
///   Rust gives no way to control it;
/// - the intermediate values of `ed25519-dalek` 3.0.0 and `sha2`:
///   `ExpandedSecretKey::from` (run by `SigningKey::from_bytes` and by
///   each signature) leaves on the stack, unwiped, the 64-byte SHA-512
///   digest of the seed, which is the expanded key itself, and the
///   `scalar_bytes` copy of its first half; the SHA-512 state over the
///   seed is not wiped either; nor are registers and spilled
///   temporaries;
/// - any copy outside the process's control, such as swap, a core dump or
///   a hibernation image.
///
/// The wipe is a best effort that shortens the seed's life in memory, not
/// a guarantee that no copy remains.
///
/// Signing is deterministic (RFC 8032): no random source is used.
pub struct SoftwareSigner {
    signing_key: SigningKey,
    public_key: RecoveryPublicKey,
}

/// Compiles only for a type that is wiped on drop.
const fn assert_wiped_on_drop<T: ZeroizeOnDrop>() {}

// The signing key is wiped on drop (`ed25519-dalek`'s `zeroize` feature),
// or the crate does not build.
const _: () = assert_wiped_on_drop::<SigningKey>();

impl fmt::Debug for SoftwareSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SoftwareSigner(..)")
    }
}

impl SoftwareSigner {
    /// The signer of the 32-byte Ed25519 seed `seed` (the RFC 8032 private
    /// key).
    ///
    /// The seed is borrowed mutably and wiped in place, all zeros, once
    /// the signing key is made from it, before any other step, on every
    /// return, an error included. Another copy the caller made is the
    /// caller's to wipe (see [`SoftwareSigner`], "The seed").
    ///
    /// # Errors
    ///
    /// The [`KeyError`] of [`RecoveryPublicKey::from_bytes`] for the seed's
    /// public key. The public key of a seed is a canonically encoded point
    /// of large order, so this is not expected to happen; the key is
    /// checked as the service checks a recovery key all the same, rather
    /// than assumed to pass.
    pub fn from_seed(seed: &mut [u8; 32]) -> Result<Self, KeyError> {
        let signing_key = SigningKey::from_bytes(seed);
        // The signing key holds its own copy, wiped on drop: the caller's
        // is wiped now.
        seed.zeroize();
        let public_key = RecoveryPublicKey::from_bytes(signing_key.verifying_key().as_bytes())?;
        Ok(Self {
            signing_key,
            public_key,
        })
    }
}

impl RecoverySigner for SoftwareSigner {
    fn public_key(&self) -> RecoveryPublicKey {
        self.public_key
    }

    fn sign(&self, request: &SigningRequest<'_>) -> Result<[u8; SIGNATURE_LENGTH], SignerError> {
        self.signing_key
            .try_sign(request.message())
            .map(|signature| signature.to_bytes())
            .map_err(|_| SignerError::Failed)
    }
}

impl RecoverySignerV2 for SoftwareSigner {
    fn sign_v2(
        &self,
        request: &SigningRequestV2<'_>,
    ) -> Result<[u8; SIGNATURE_LENGTH], SignerError> {
        self.signing_key
            .try_sign(request.message())
            .map(|signature| signature.to_bytes())
            .map_err(|_| SignerError::Failed)
    }
}

/// Why [`sign_challenge`] did not sign. Carries no value of the challenge,
/// the key or the signature: `Debug` names the reason only, `Display` is
/// fixed text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignError {
    /// [`check_challenge`](super::check_challenge) was not given all of
    /// the replacement's public identity, its trust anchor and the new
    /// recovery public key to compare with the plan (see
    /// [`VerifiedChallenge::replacement_confirmed`]).
    ReplacementNotConfirmed,
    /// The plan's new recovery public key is the signer's own key. The
    /// used key must be retired, so the service refuses such a plan at the
    /// issue (`NotIssuable`) and at the restore (`RecoveryKeyUnchanged`).
    RecoveryKeyUnchanged,
    /// The signer did not sign.
    Signer(SignerError),
    /// The signer's signature does not verify, strictly, with the signer's
    /// public key over `M`: a wrong key, a wrong message or a malformed
    /// signature. It is not returned.
    NotVerified,
    /// Format v2 only ([`sign_challenge_v2`]): the signer's key is not the
    /// plan's `recovery_public_key`, of its algorithm: the challenge is for
    /// another recovery key, or for a key of the pair. Nothing is signed.
    OtherSigningKey,
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ReplacementNotConfirmed => {
                "the replacement's public identity, trust anchor and new recovery public key were \
                 not all confirmed"
            }
            Self::RecoveryKeyUnchanged => {
                "the challenge's new recovery public key is the signer's own key"
            }
            Self::Signer(_) => "the recovery signer did not sign",
            Self::NotVerified => {
                "the signer's signature does not verify with its public key over the challenge"
            }
            Self::OtherSigningKey => "the challenge is for another recovery key than the signer's",
        })
    }
}

impl std::error::Error for SignError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Signer(err) => Some(err),
            _ => None,
        }
    }
}

/// Why [`verify_response`] refused a signature. Carries no value: `Debug`
/// names the reason only, `Display` is fixed text. The service refuses both
/// with `NotRestorable(BadSignature)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// The signature is not [`SIGNATURE_LENGTH`] bytes.
    Length,
    /// The signature does not verify with the key over `M`, as
    /// `ed25519-dalek`'s `verify_strict` checks it (for a pair, in the
    /// format v2: as [`verify_pair_signature`] checks it, its length
    /// included).
    NotVerified,
    /// Format v2 only ([`verify_response_v2`]): the key is not the plan's
    /// `recovery_public_key`, of its algorithm. The service verifies only
    /// with the key the plan names, which must be its state's.
    OtherKey,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Length => "the signature is not 64 bytes",
            Self::NotVerified => {
                "the signature does not verify with the recovery public key over the challenge"
            }
            Self::OtherKey => "the challenge is for another recovery key",
        })
    }
}

impl std::error::Error for VerifyError {}

/// The workstation's answer to a challenge: the challenge's operation ID
/// and the signature over its `M`, what the deployment operator hands to
/// the service's preview and restore.
///
/// A signature is not secret, but it authorizes the replacement the plan
/// names until the challenge expires, so `Debug` prints `SignedResponse(..)`,
/// none of the values, like the service's `SignedRecoveryResponse`.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedResponse {
    operation_id: String,
    signature: [u8; SIGNATURE_LENGTH],
}

impl fmt::Debug for SignedResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignedResponse(..)")
    }
}

impl SignedResponse {
    /// The operation ID of the challenge, `C`'s `id`.
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    /// The Ed25519 signature over the challenge's `M`.
    pub const fn signature(&self) -> &[u8; SIGNATURE_LENGTH] {
        &self.signature
    }
}

/// Signs a checked challenge, in this order:
///
/// 1. the challenge's replacement was confirmed:
///    [`check_challenge`](super::check_challenge) compared the
///    replacement's public identity, its trust anchor and the new recovery
///    public key with what the operator approves
///    ([`VerifiedChallenge::replacement_confirmed`]);
/// 2. the plan's new recovery public key is not the signer's
///    ([`RecoverySigner::public_key`], called once): the service would
///    refuse it;
/// 3. the signer signs `M`, the challenge's bytes exactly as received, not
///    its hash and not `C`, as a [`SigningRequest`]: the one way any
///    signer is asked to sign, so steps 1 and 2 hold for every signature;
/// 4. the signature verifies with the signer's public key over `M` as the
///    service verifies it ([`verify_response`]: `verify_strict`), so a
///    signer that returns another key's signature, a signature over other
///    bytes or a malformed one is refused here and nothing is returned.
///
/// The self-check of step 4 establishes consistency with the key the
/// signer reports, not that this key is the enrolled recovery key: the
/// caller selects the signer of the enrolled key. A retired key's
/// signature still verifies against that key's own reported public key
/// here, and the service refuses it against the enrolled one
/// (`NotRestorable(BadSignature)`).
///
/// # Errors
///
/// The [`SignError`] of the first step that fails.
pub fn sign_challenge(
    challenge: &VerifiedChallenge<'_>,
    signer: &dyn RecoverySigner,
) -> Result<SignedResponse, SignError> {
    if !challenge.replacement_confirmed() {
        return Err(SignError::ReplacementNotConfirmed);
    }
    let checked = challenge.challenge();
    let public_key = signer.public_key();
    if public_key == checked.plan().new_recovery_public_key {
        return Err(SignError::RecoveryKeyUnchanged);
    }
    let request = SigningRequest {
        message: checked.message(),
    };
    let signature = signer.sign(&request).map_err(SignError::Signer)?;
    verify_message(&public_key, checked.message(), &signature)
        .map_err(|_| SignError::NotVerified)?;
    Ok(SignedResponse {
        operation_id: checked.operation_id().to_owned(),
        signature,
    })
}

/// Checks `signature` over the challenge's `M` with the recovery public key
/// `key` as the service's restore checks it: 64 bytes, then
/// `ed25519-dalek`'s `verify_strict`, which refuses an `S` not below the
/// group order, a non-canonical `R` and a small-order `R` (a small-order
/// key cannot be a [`RecoveryPublicKey`]).
///
/// # Errors
///
/// [`VerifyError::Length`] for a signature that is not 64 bytes, then
/// [`VerifyError::NotVerified`].
pub fn verify_response(
    key: &RecoveryPublicKey,
    challenge: &Challenge,
    signature: &[u8],
) -> Result<(), VerifyError> {
    let signature: &[u8; SIGNATURE_LENGTH] =
        signature.try_into().map_err(|_| VerifyError::Length)?;
    verify_message(key, challenge.message(), signature)
}

/// Signs a checked challenge of the format v2 with Ed25519, in this order:
///
/// 1. the challenge's replacement was confirmed
///    ([`VerifiedChallengeV2::replacement_confirmed`]);
/// 2. the plan's `recovery_public_key` is the signer's key
///    ([`RecoverySigner::public_key`], called once), an Ed25519 key with
///    the same 32 bytes: a challenge for another key, or for a pair, is
///    refused before anything is signed;
/// 3. the plan's new recovery key is not the signer's: the service would
///    refuse it;
/// 4. the signer signs `M`, the challenge's bytes exactly as received, as
///    a [`SigningRequestV2`]: the one way any signer is asked to sign a
///    challenge of the format v2, so steps 1 to 3 hold for every such
///    signature;
/// 5. the signature verifies with the signer's public key over `M` as the
///    service verifies it (`verify_strict`), or nothing is returned.
///
/// The result is the challenge's operation ID and the 64-byte signature,
/// as for [`sign_challenge`].
///
/// # Errors
///
/// The [`SignError`] of the first step that fails:
/// [`SignError::ReplacementNotConfirmed`], [`SignError::OtherSigningKey`],
/// [`SignError::RecoveryKeyUnchanged`], [`SignError::Signer`],
/// [`SignError::NotVerified`].
pub fn sign_challenge_v2(
    challenge: &VerifiedChallengeV2<'_>,
    signer: &dyn RecoverySignerV2,
) -> Result<SignedResponse, SignError> {
    if !challenge.replacement_confirmed() {
        return Err(SignError::ReplacementNotConfirmed);
    }
    let checked = challenge.challenge();
    let public_key = signer.public_key();
    let signing = RecoveryKey::Ed25519(public_key);
    if checked.plan().recovery_public_key != signing {
        return Err(SignError::OtherSigningKey);
    }
    if checked.plan().new_recovery_public_key == signing {
        return Err(SignError::RecoveryKeyUnchanged);
    }
    let request = SigningRequestV2 {
        message: checked.message(),
    };
    let signature = signer.sign_v2(&request).map_err(SignError::Signer)?;
    verify_message(&public_key, checked.message(), &signature)
        .map_err(|_| SignError::NotVerified)?;
    Ok(SignedResponse {
        operation_id: checked.operation_id().to_owned(),
        signature,
    })
}

/// The pair's answer to a challenge of the format v2: the challenge's
/// operation ID and the pair signature over its `M`
/// ([`PAIR_SIGNATURE_LENGTH`] bytes). Made only by [`sign_challenge_pair`].
///
/// `Debug` prints `PairSignedResponse(..)`, none of the values, as for
/// [`SignedResponse`].
#[derive(Clone, PartialEq, Eq)]
pub struct PairSignedResponse {
    operation_id: String,
    signature: Box<[u8; PAIR_SIGNATURE_LENGTH]>,
}

impl fmt::Debug for PairSignedResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairSignedResponse(..)")
    }
}

impl PairSignedResponse {
    /// The operation ID of the challenge, `C`'s `id`.
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    /// The pair signature over the challenge's `M`.
    pub fn signature(&self) -> &[u8; PAIR_SIGNATURE_LENGTH] {
        &self.signature
    }
}

/// Signs a checked challenge of the format v2 with the hybrid pair: the
/// pair's own entry point, beside [`sign_challenge_v2`] (Ed25519), in this
/// order:
///
/// 1. the challenge's replacement was confirmed
///    ([`VerifiedChallengeV2::replacement_confirmed`]);
/// 2. the plan's `recovery_public_key` is the signer's pair
///    ([`PairSigner::public_key`]): of the pair's algorithm, with the same
///    public encoding; a challenge for an Ed25519 key or for another pair
///    is refused before anything is signed;
/// 3. the plan's new recovery key is not the signer's pair: the service
///    would refuse it;
/// 4. the pair signs `M`, the challenge's bytes exactly as received, as a
///    [`SigningRequestV2`] (randomized: two signatures of one `M` differ);
/// 5. the signature verifies with the pair's public key over `M` as the
///    service verifies it ([`verify_pair_signature`]: its encoding and both
///    halves), or nothing is returned.
///
/// # Errors
///
/// The [`SignError`] of the first step that fails:
/// [`SignError::ReplacementNotConfirmed`], [`SignError::OtherSigningKey`],
/// [`SignError::RecoveryKeyUnchanged`], [`SignError::Signer`],
/// [`SignError::NotVerified`].
pub fn sign_challenge_pair(
    challenge: &VerifiedChallengeV2<'_>,
    signer: &PairSigner,
) -> Result<PairSignedResponse, SignError> {
    if !challenge.replacement_confirmed() {
        return Err(SignError::ReplacementNotConfirmed);
    }
    let checked = challenge.challenge();
    let public_key = signer.public_key();
    let signing = RecoveryKey::Pair(public_key.clone());
    if checked.plan().recovery_public_key != signing {
        return Err(SignError::OtherSigningKey);
    }
    if checked.plan().new_recovery_public_key == signing {
        return Err(SignError::RecoveryKeyUnchanged);
    }
    let request = SigningRequestV2 {
        message: checked.message(),
    };
    let signature = signer.sign(&request).map_err(SignError::Signer)?;
    verify_pair_signature(public_key, checked.message(), &signature)
        .map_err(|_| SignError::NotVerified)?;
    Ok(PairSignedResponse {
        operation_id: checked.operation_id().to_owned(),
        signature: Box::new(signature),
    })
}

/// Checks `signature` over the challenge's `M`, of the format v2, with the
/// recovery key `key`, in this order:
///
/// 1. `key` is the plan's `recovery_public_key`: of its algorithm, with
///    its encoding;
/// 2. by the key's algorithm: for Ed25519, as [`verify_response`] checks
///    a signature (64 bytes, then `verify_strict`); for a pair, as
///    [`verify_pair_signature`] checks it (its encoding and both halves,
///    one refusal for every failure).
///
/// # Errors
///
/// [`VerifyError::OtherKey`]; then, for Ed25519,
/// [`VerifyError::Length`] and [`VerifyError::NotVerified`]; for a pair,
/// [`VerifyError::NotVerified`] for every failure, a signature of another
/// length included.
pub fn verify_response_v2(
    key: &RecoveryKey,
    challenge: &ChallengeV2,
    signature: &[u8],
) -> Result<(), VerifyError> {
    if *key != challenge.plan().recovery_public_key {
        return Err(VerifyError::OtherKey);
    }
    match key {
        RecoveryKey::Ed25519(key) => {
            let signature: &[u8; SIGNATURE_LENGTH] =
                signature.try_into().map_err(|_| VerifyError::Length)?;
            verify_message(key, challenge.message(), signature)
        }
        RecoveryKey::Pair(key) => verify_pair_signature(key, challenge.message(), signature)
            .map_err(|_| VerifyError::NotVerified),
    }
}

/// `verify_strict` of `signature` over `message` with `key`.
fn verify_message(
    key: &RecoveryPublicKey,
    message: &[u8],
    signature: &[u8; SIGNATURE_LENGTH],
) -> Result<(), VerifyError> {
    // An Ed25519 `RecoveryPublicKey` always decodes; a pair's encoding is
    // not 32 bytes, and a failure is refused all the same.
    let Ok(key) = <&[u8; RECOVERY_PUBLIC_KEY_LENGTH]>::try_from(key.as_bytes()) else {
        return Err(VerifyError::NotVerified);
    };
    let key = VerifyingKey::from_bytes(key).map_err(|_| VerifyError::NotVerified)?;
    key.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| VerifyError::NotVerified)
}
