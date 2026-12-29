//! The recovery challenge of the format v2 (T13.11, PR 1b of
//! `docs/proposals/recovery-hybrid-key.md`, section 4;
//! `docs/proposals/recovery-key-signature-format.md`, section 4): its
//! encoder [`encode_challenge_v2`], its strict reader
//! [`parse_challenge_v2`], the format checks of its plan
//! [`parse_plan_v2`], and the verification of a response signed over it,
//! [`verify_recovery_response_v2`], by the algorithm of the stored recovery
//! key.
//!
//! Since the cutover (the proposal's PR 2), the issue, the preview and the
//! restore of `super::recovery` write and verify the format v2 only, and
//! refuse a v1 row at the restore. The workstation
//! (`skyoauth-operator`, `recovery::parse_challenge_v2` and its neighbours)
//! reimplements each of these; the shared fixtures pin both.
//!
//! # What is signed
//!
//! ```text
//! C              = canonical JSON of {"actor_id": "deployment_operator",
//!                    "expected_revision", "expires_at" (µs), "id",
//!                    "kind": "operator_restoration", "plan", "tenant_id": null}
//!                  with a plan of eleven members: the eight of the format v1,
//!                    "recovery_key_algorithm", "recovery_public_key" and
//!                    "new_recovery_key_algorithm"
//! request_digest = SHA-256("skyoauth.administrative_operation.v1\n" || C)
//! M              = "skyoauth.recovery_challenge.v2\n" || C
//! challenge_hash = SHA-256(M)
//! signature      = Sign(current recovery private key, M), by the algorithm
//!                  "recovery_key_algorithm" names
//! ```
//!
//! `C` is the canonical JSON of the second-approver flow
//! ([`DigestEnvelope`]), as in the format v1, and the request digest keeps
//! its own prefix: only the plan and the prefix of `M` change. Each
//! algorithm member is [`ED25519_ALGORITHM`](super::ED25519_ALGORITHM) or
//! [`PAIR_ALGORITHM`](super::PAIR_ALGORITHM); each key member is the
//! lowercase hexadecimal of the key's encoding under the algorithm member
//! before it: 64 digits for an Ed25519 key, 5390 for a pair
//! ([`PAIR_PUBLIC_KEY_LENGTH`](super::PAIR_PUBLIC_KEY_LENGTH) bytes).
//!
//! # The checks of a plan
//!
//! [`parse_plan_v2`] checks the format only, in the order the workstation
//! reads a plan: no member other than the eleven
//! ([`ChallengeV2Error::UnknownMember`]), then each member in byte-wise
//! order of its name (`admin_id`, `binding_id`, `credential_id`,
//! `instance_id`, `new_recovery_key_algorithm`, `new_recovery_public_key`,
//! `public_identity`, `recovery_key_algorithm`, `recovery_key_epoch`,
//! `recovery_public_key`, `trust_anchor_ref`): present, of its type, and
//! for an algorithm a known name, for a key a key of the algorithm before
//! it that passes that algorithm's checks (the Ed25519 checks of
//! `super::recovery`, or [`PairPublicKey::from_bytes`]), for
//! `public_identity` and `trust_anchor_ref` 1 to 2048 bytes. Any pair of
//! algorithms is read. The policy of the issue (a reserved actor ID, the
//! grammar of a trust anchor reference, a downgrade from a pair to Ed25519,
//! a new key equal to the current one, the stored key copied into the plan)
//! is the cutover's, not the format's.
//!
//! # The reader and the workstation's
//!
//! [`parse_challenge_v2`] reads `M` with `serde_json` and then requires `M`
//! to be byte for byte what [`encode_challenge_v2`] writes for what it
//! holds; the workstation reads it with a reader of its own. Both accept
//! exactly the same `M`. A refused `M` with one defect gets the same
//! [`ChallengeV2Error`] variant as the workstation's error, except that
//! here a duplicate member and members out of byte-wise order are
//! [`ChallengeV2Error::NotCanonical`] (the workstation names them), a
//! number with a leading zero is [`ChallengeV2Error::Syntax`] (the
//! workstation's `Number`), and a boolean, an array or an object is
//! [`ChallengeV2Error::WrongType`] only where a known member is read (the
//! workstation refuses one wherever it is read, before a member is
//! checked). With more than one defect, the first found may differ.
//!
//! No `Display` or `Debug` of an error holds an input byte.

use std::fmt;

use serde_json::Value;
use sha2::{Digest as _, Sha256};

use super::{
    DEPLOYMENT_OPERATOR_ACTOR, JsonObject, NotRestorableReason, OPERATOR_RESTORATION,
    PLAN_ADMIN_ID, PLAN_BINDING_ID, PLAN_CREDENTIAL_ID, PLAN_INSTANCE_ID,
    PLAN_NEW_RECOVERY_PUBLIC_KEY, PLAN_PUBLIC_IDENTITY, PLAN_RECOVERY_KEY_EPOCH,
    PLAN_TRUST_ANCHOR_REF, PairPublicKey, RECOVERY_PUBLIC_KEY_LENGTH, RecoveryKeyAlgorithm,
    recovery::{bounded, hex_digit, recovery_key, verify_signature},
    recovery_key_identity, verify_pair_signature,
};
use crate::operation::DigestEnvelope;

/// The prefix of a challenge `M` of the format v2, its newline included.
pub const CHALLENGE_PREFIX_V2: &[u8] = b"skyoauth.recovery_challenge.v2\n";

/// The most bytes of a challenge `M` of the format v2 that
/// [`parse_challenge_v2`] reads, and that [`encode_challenge_v2`] writes:
/// 64 KiB, the workstation's bound.
pub const MAX_CHALLENGE_V2_BYTES: usize = 64 * 1024;

/// The format v2 plan member naming the algorithm of the recovery key that
/// signs (the stored state's).
pub const PLAN_RECOVERY_KEY_ALGORITHM: &str = "recovery_key_algorithm";

/// The format v2 plan member holding the recovery key that signs, in
/// lowercase hexadecimal of its encoding.
pub const PLAN_RECOVERY_PUBLIC_KEY: &str = "recovery_public_key";

/// The format v2 plan member naming the algorithm of the new recovery key,
/// [`PLAN_NEW_RECOVERY_PUBLIC_KEY`](super::PLAN_NEW_RECOVERY_PUBLIC_KEY).
pub const PLAN_NEW_RECOVERY_KEY_ALGORITHM: &str = "new_recovery_key_algorithm";

/// The seven members of `C`, in byte-wise order.
const CHALLENGE_MEMBERS: [&str; 7] = [
    "actor_id",
    "expected_revision",
    "expires_at",
    "id",
    "kind",
    "plan",
    "tenant_id",
];

/// The eleven members of a plan of the format v2, in byte-wise order.
const PLAN_MEMBERS_V2: [&str; 11] = [
    PLAN_ADMIN_ID,
    PLAN_BINDING_ID,
    PLAN_CREDENTIAL_ID,
    PLAN_INSTANCE_ID,
    PLAN_NEW_RECOVERY_KEY_ALGORITHM,
    PLAN_NEW_RECOVERY_PUBLIC_KEY,
    PLAN_PUBLIC_IDENTITY,
    PLAN_RECOVERY_KEY_ALGORITHM,
    PLAN_RECOVERY_KEY_EPOCH,
    PLAN_RECOVERY_PUBLIC_KEY,
    PLAN_TRUST_ANCHOR_REF,
];

/// A recovery public key of either algorithm, checked: the 32 bytes of an
/// Ed25519 key that passed the Ed25519 checks of `super::recovery` (a
/// canonically encoded point, not of small order), or a pair.
///
/// `Debug` names the algorithm and prints no byte of the key, like
/// [`PairPublicKey`].
#[derive(Clone, PartialEq, Eq)]
pub enum RecoveryKey {
    /// An Ed25519 key, [`ED25519_ALGORITHM`](super::ED25519_ALGORITHM).
    Ed25519([u8; RECOVERY_PUBLIC_KEY_LENGTH]),
    /// A pair, [`PAIR_ALGORITHM`](super::PAIR_ALGORITHM).
    Pair(PairPublicKey),
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ed25519(_) => "Ed25519(..)",
            Self::Pair(_) => "Pair(..)",
        })
    }
}

impl RecoveryKey {
    /// The key of `algorithm` whose encoding is `encoding`, if it passes
    /// that algorithm's checks.
    ///
    /// An `ed25519` key is a key only in a build with the
    /// `ed25519-recovery` feature (`docs/proposals/recovery-hybrid-key.md`,
    /// section 6): without it every Ed25519 recovery key is refused here,
    /// at enrollment, in a plan and at verification alike.
    pub fn from_bytes(algorithm: RecoveryKeyAlgorithm, encoding: &[u8]) -> Option<Self> {
        match algorithm {
            RecoveryKeyAlgorithm::Ed25519 if !super::ED25519_RECOVERY => None,
            RecoveryKeyAlgorithm::Ed25519 => {
                let key = recovery_key(encoding).ok()?;
                Some(Self::Ed25519(*key.as_bytes()))
            }
            RecoveryKeyAlgorithm::MlDsa87P384 => {
                PairPublicKey::from_bytes(encoding).ok().map(Self::Pair)
            }
        }
    }

    /// The key's algorithm.
    pub const fn algorithm(&self) -> RecoveryKeyAlgorithm {
        match self {
            Self::Ed25519(_) => RecoveryKeyAlgorithm::Ed25519,
            Self::Pair(_) => RecoveryKeyAlgorithm::MlDsa87P384,
        }
    }

    /// The key's encoding: the raw 32 bytes of an Ed25519 key, or the
    /// pair's public encoding.
    pub fn encoding(&self) -> &[u8] {
        match self {
            Self::Ed25519(bytes) => bytes,
            Self::Pair(key) => key.as_bytes(),
        }
    }

    /// The key's recovery identity
    /// ([`recovery_key_identity`](super::recovery_key_identity)).
    pub fn identity(&self) -> String {
        recovery_key_identity(self.algorithm(), self.encoding())
    }
}

/// A plan of the format v2 that passed [`parse_plan_v2`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorationPlanV2 {
    /// `instance_id`.
    pub instance_id: String,
    /// `recovery_key_epoch`.
    pub recovery_key_epoch: i64,
    /// `admin_id`.
    pub admin_id: String,
    /// `credential_id`.
    pub credential_id: String,
    /// `binding_id`.
    pub binding_id: String,
    /// `public_identity`, 1 to 2048 bytes.
    pub public_identity: String,
    /// `trust_anchor_ref`, 1 to 2048 bytes.
    pub trust_anchor_ref: String,
    /// `recovery_public_key`, of the algorithm `recovery_key_algorithm`
    /// names: the key that signs.
    pub recovery_public_key: RecoveryKey,
    /// `new_recovery_public_key`, of the algorithm
    /// `new_recovery_key_algorithm` names: the key the restoration
    /// enrolls.
    pub new_recovery_public_key: RecoveryKey,
}

/// A challenge of the format v2, written by [`encode_challenge_v2`] or
/// read by [`parse_challenge_v2`], and what it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryChallengeV2 {
    message: Vec<u8>,
    operation_id: String,
    expected_revision: i64,
    expires_at_us: i64,
    plan: RestorationPlanV2,
    request_digest: [u8; 32],
    challenge_hash: [u8; 32],
}

impl RecoveryChallengeV2 {
    /// `M`: [`CHALLENGE_PREFIX_V2`] and `C`, the bytes the recovery key
    /// signs.
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// The operation ID, `C`'s `id`.
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    /// `C`'s `expected_revision`.
    pub const fn expected_revision(&self) -> i64 {
        self.expected_revision
    }

    /// `C`'s `expires_at`, in whole microseconds since the Unix epoch.
    pub const fn expires_at_us(&self) -> i64 {
        self.expires_at_us
    }

    /// The plan.
    pub const fn plan(&self) -> &RestorationPlanV2 {
        &self.plan
    }

    /// SHA-256 of `skyoauth.administrative_operation.v1\n` and `C`.
    pub const fn request_digest(&self) -> &[u8; 32] {
        &self.request_digest
    }

    /// SHA-256 of `M`.
    pub const fn challenge_hash(&self) -> &[u8; 32] {
        &self.challenge_hash
    }
}

/// Why bytes or a plan are not a challenge of the format v2. Carries no
/// input byte: `Debug` names the variant only, `Display` is fixed text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeV2Error {
    /// `M` is more than [`MAX_CHALLENGE_V2_BYTES`] bytes; nothing of it is
    /// read (or would be, for an encoded challenge).
    TooLarge,
    /// `M` does not begin with [`CHALLENGE_PREFIX_V2`], its newline
    /// included.
    Prefix,
    /// `C` is not UTF-8.
    NotUtf8,
    /// `C` is not one JSON value (`serde_json` refuses it), a number with a
    /// leading zero included.
    Syntax,
    /// A number anywhere in `C` that is not an `i64` integer: a fraction,
    /// an exponent, `-0`, or a value outside the `i64` range.
    Number,
    /// `C` or one of its known members is not of its type: `C` or the plan
    /// not an object, a string member not a string, an integer member not
    /// an integer.
    WrongType,
    /// `C` has a member other than its seven, or the plan one other than
    /// its eleven.
    UnknownMember,
    /// `C` lacks one of its seven members, or the plan one of its eleven.
    MissingMember,
    /// `actor_id` is not `deployment_operator`, `kind` not
    /// `operator_restoration`, or `tenant_id` not `null`.
    FixedValue,
    /// `recovery_key_algorithm` or `new_recovery_key_algorithm` is neither
    /// [`ED25519_ALGORITHM`](super::ED25519_ALGORITHM) nor
    /// [`PAIR_ALGORITHM`](super::PAIR_ALGORITHM).
    Algorithm,
    /// `public_identity` or `trust_anchor_ref` is empty or over 2048 bytes.
    TextBounds,
    /// `recovery_public_key` is not the lowercase hexadecimal of a key of
    /// the algorithm `recovery_key_algorithm` names, of its length, that
    /// passes that algorithm's checks.
    RecoveryKey,
    /// `new_recovery_public_key` is not the lowercase hexadecimal of a key
    /// of the algorithm `new_recovery_key_algorithm` names, of its length,
    /// that passes that algorithm's checks.
    NewRecoveryKey,
    /// `C` is not byte for byte the canonical encoding of what it holds
    /// (whitespace, an escape the canonical form does not use, a duplicate
    /// member, members out of byte-wise order, ...).
    NotCanonical,
}

impl fmt::Display for ChallengeV2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "the challenge is larger than 64 KiB",
            Self::Prefix => "the challenge does not begin with the v2 recovery challenge prefix",
            Self::NotUtf8 => "the challenge is not UTF-8",
            Self::Syntax => "the challenge is not one JSON value",
            Self::Number => "the challenge holds a number that is not a 64-bit integer",
            Self::WrongType => "the challenge holds a value of the wrong type",
            Self::UnknownMember => "the challenge holds an unknown member",
            Self::MissingMember => "the challenge lacks a member",
            Self::FixedValue => "the challenge's actor, kind or tenant is not the fixed value",
            Self::Algorithm => "the plan names an unknown recovery key algorithm",
            Self::TextBounds => "the plan's identity or trust anchor is empty or too long",
            Self::RecoveryKey => "the plan's recovery public key is refused",
            Self::NewRecoveryKey => "the plan's new recovery public key is refused",
            Self::NotCanonical => "the challenge is not in its canonical encoding",
        })
    }
}

impl std::error::Error for ChallengeV2Error {}

/// The member `name` of `members`.
fn member<'a>(members: &'a JsonObject, name: &str) -> Result<&'a Value, ChallengeV2Error> {
    members.get(name).ok_or(ChallengeV2Error::MissingMember)
}

/// [`ChallengeV2Error::UnknownMember`] for a member of `members` not in
/// `names`.
fn closed(members: &JsonObject, names: &[&str]) -> Result<(), ChallengeV2Error> {
    if members.keys().all(|name| names.contains(&name.as_str())) {
        Ok(())
    } else {
        Err(ChallengeV2Error::UnknownMember)
    }
}

/// A string member.
fn text(value: &Value) -> Result<&str, ChallengeV2Error> {
    value.as_str().ok_or(ChallengeV2Error::WrongType)
}

/// An integer member. Every number was checked to be an `i64` before.
fn integer(value: &Value) -> Result<i64, ChallengeV2Error> {
    match value {
        Value::Number(number) => number.as_i64().ok_or(ChallengeV2Error::Number),
        _ => Err(ChallengeV2Error::WrongType),
    }
}

/// A string member that must be `expected`.
fn fixed(value: &Value, expected: &str) -> Result<(), ChallengeV2Error> {
    if text(value)? == expected {
        Ok(())
    } else {
        Err(ChallengeV2Error::FixedValue)
    }
}

/// A plan string that must be 1 to 2048 bytes long.
fn bounded_text(value: &Value) -> Result<String, ChallengeV2Error> {
    let text = text(value)?;
    if bounded(text) {
        Ok(text.to_owned())
    } else {
        Err(ChallengeV2Error::TextBounds)
    }
}

/// An algorithm member.
fn algorithm(value: &Value) -> Result<RecoveryKeyAlgorithm, ChallengeV2Error> {
    RecoveryKeyAlgorithm::from_name(text(value)?).ok_or(ChallengeV2Error::Algorithm)
}

/// The bytes of `digits`, lowercase hexadecimal, two digits a byte. Shared
/// with `super::recovery`, which reads a caller's plan with it.
pub(super) fn lowercase_hex(digits: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = digits.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|[high, low]| Some((hex_digit(*high)? << 4) | hex_digit(*low)?))
        .collect()
}

/// A key member of `algorithm`, refused with `refused`.
fn key(
    value: &Value,
    algorithm: RecoveryKeyAlgorithm,
    refused: ChallengeV2Error,
) -> Result<RecoveryKey, ChallengeV2Error> {
    let encoding = lowercase_hex(text(value)?).ok_or(refused)?;
    RecoveryKey::from_bytes(algorithm, &encoding).ok_or(refused)
}

/// The format checks of a plan of the format v2 (see the module docs, "The
/// checks of a plan"): no member other than the eleven, then each member in
/// byte-wise order of its name, each key read by the algorithm member
/// before it.
///
/// # Errors
///
/// The [`ChallengeV2Error`] of the first check that fails:
/// [`ChallengeV2Error::UnknownMember`]; then, member by member,
/// [`ChallengeV2Error::MissingMember`], [`ChallengeV2Error::WrongType`]
/// (or [`ChallengeV2Error::Number`] for an epoch that is a number but not
/// an `i64`), and [`ChallengeV2Error::Algorithm`],
/// [`ChallengeV2Error::NewRecoveryKey`], [`ChallengeV2Error::TextBounds`]
/// or [`ChallengeV2Error::RecoveryKey`] for the member that has one.
pub fn parse_plan_v2(plan: &JsonObject) -> Result<RestorationPlanV2, ChallengeV2Error> {
    closed(plan, &PLAN_MEMBERS_V2)?;
    let member = |name| member(plan, name);
    let admin_id = text(member(PLAN_ADMIN_ID)?)?.to_owned();
    let binding_id = text(member(PLAN_BINDING_ID)?)?.to_owned();
    let credential_id = text(member(PLAN_CREDENTIAL_ID)?)?.to_owned();
    let instance_id = text(member(PLAN_INSTANCE_ID)?)?.to_owned();
    let new_algorithm = algorithm(member(PLAN_NEW_RECOVERY_KEY_ALGORITHM)?)?;
    let new_recovery_public_key = key(
        member(PLAN_NEW_RECOVERY_PUBLIC_KEY)?,
        new_algorithm,
        ChallengeV2Error::NewRecoveryKey,
    )?;
    let public_identity = bounded_text(member(PLAN_PUBLIC_IDENTITY)?)?;
    let signing_algorithm = algorithm(member(PLAN_RECOVERY_KEY_ALGORITHM)?)?;
    let recovery_key_epoch = integer(member(PLAN_RECOVERY_KEY_EPOCH)?)?;
    let recovery_public_key = key(
        member(PLAN_RECOVERY_PUBLIC_KEY)?,
        signing_algorithm,
        ChallengeV2Error::RecoveryKey,
    )?;
    let trust_anchor_ref = bounded_text(member(PLAN_TRUST_ANCHOR_REF)?)?;
    Ok(RestorationPlanV2 {
        instance_id,
        recovery_key_epoch,
        admin_id,
        credential_id,
        binding_id,
        public_identity,
        trust_anchor_ref,
        recovery_public_key,
        new_recovery_public_key,
    })
}

/// Encodes the challenge of `plan` (already through [`parse_plan_v2`]).
fn encode(
    id: &str,
    expected_revision: i64,
    expires_at_us: i64,
    plan: &JsonObject,
    parsed: RestorationPlanV2,
) -> Result<RecoveryChallengeV2, ChallengeV2Error> {
    let envelope = DigestEnvelope {
        id,
        tenant_id: None,
        actor_id: DEPLOYMENT_OPERATOR_ACTOR,
        kind: OPERATOR_RESTORATION,
        expected_revision,
        expires_at_us,
        plan,
    };
    // A plan through `parse_plan_v2` holds strings and one `i64`, so it
    // has a canonical form.
    let canonical = envelope
        .canonical_json()
        .map_err(|_| ChallengeV2Error::Number)?;
    let request_digest = envelope.digest().map_err(|_| ChallengeV2Error::Number)?;
    if CHALLENGE_PREFIX_V2.len() + canonical.len() > MAX_CHALLENGE_V2_BYTES {
        return Err(ChallengeV2Error::TooLarge);
    }
    let mut message = Vec::with_capacity(CHALLENGE_PREFIX_V2.len() + canonical.len());
    message.extend_from_slice(CHALLENGE_PREFIX_V2);
    message.extend_from_slice(canonical.as_bytes());
    Ok(RecoveryChallengeV2 {
        challenge_hash: Sha256::digest(&message).into(),
        message,
        operation_id: id.to_owned(),
        expected_revision,
        expires_at_us,
        plan: parsed,
        request_digest: *request_digest.as_bytes(),
    })
}

/// Encodes the challenge of the format v2 with this ID, expected revision,
/// expiry (whole microseconds since the Unix epoch) and plan: `C`, `M`,
/// the request digest and the challenge hash (see the module docs, "What
/// is signed").
///
/// # Errors
///
/// The [`parse_plan_v2`] error of a plan that is not of the format v2, or
/// [`ChallengeV2Error::TooLarge`] for an `M` that
/// [`parse_challenge_v2`] would not read.
pub fn encode_challenge_v2(
    id: &str,
    expected_revision: i64,
    expires_at_us: i64,
    plan: &JsonObject,
) -> Result<RecoveryChallengeV2, ChallengeV2Error> {
    let parsed = parse_plan_v2(plan)?;
    encode(id, expected_revision, expires_at_us, plan, parsed)
}

/// Whether every number in `value` is an `i64`.
fn integers_only(value: &Value) -> bool {
    match value {
        Value::Number(number) => number.is_i64(),
        Value::Array(items) => items.iter().all(integers_only),
        Value::Object(members) => members.values().all(integers_only),
        Value::Null | Value::Bool(_) | Value::String(_) => true,
    }
}

/// Reads a challenge `M` of the format v2, strictly: `M` must be
/// [`CHALLENGE_PREFIX_V2`] followed by `C`, the UTF-8 text of one JSON
/// object with exactly the seven members of a challenge, `actor_id`,
/// `kind` and `tenant_id` their fixed values, and a plan that passes
/// [`parse_plan_v2`]; and `M` must be byte for byte what
/// [`encode_challenge_v2`] writes for what it holds. A challenge of the
/// format v1 is refused ([`ChallengeV2Error::Prefix`]).
///
/// It checks nothing against the recovery state or a clock.
///
/// # Errors
///
/// The [`ChallengeV2Error`] of the first check that fails, in this order:
/// [`ChallengeV2Error::TooLarge`], [`ChallengeV2Error::Prefix`],
/// [`ChallengeV2Error::NotUtf8`], [`ChallengeV2Error::Syntax`],
/// [`ChallengeV2Error::Number`], [`ChallengeV2Error::WrongType`] for a `C`
/// that is not an object, [`ChallengeV2Error::UnknownMember`]; then, in
/// byte-wise order of the members (`actor_id`, `expected_revision`,
/// `expires_at`, `id`, `kind`, `plan`, `tenant_id`),
/// [`ChallengeV2Error::MissingMember`], [`ChallengeV2Error::WrongType`],
/// [`ChallengeV2Error::FixedValue`] and the errors of [`parse_plan_v2`];
/// last [`ChallengeV2Error::NotCanonical`].
pub fn parse_challenge_v2(message: &[u8]) -> Result<RecoveryChallengeV2, ChallengeV2Error> {
    if message.len() > MAX_CHALLENGE_V2_BYTES {
        return Err(ChallengeV2Error::TooLarge);
    }
    let canonical = message
        .strip_prefix(CHALLENGE_PREFIX_V2)
        .ok_or(ChallengeV2Error::Prefix)?;
    let text_of_c = std::str::from_utf8(canonical).map_err(|_| ChallengeV2Error::NotUtf8)?;
    let root: Value = serde_json::from_str(text_of_c).map_err(|_| ChallengeV2Error::Syntax)?;
    if !integers_only(&root) {
        return Err(ChallengeV2Error::Number);
    }
    let Value::Object(members) = root else {
        return Err(ChallengeV2Error::WrongType);
    };
    closed(&members, &CHALLENGE_MEMBERS)?;
    let member = |name| member(&members, name);
    fixed(member("actor_id")?, DEPLOYMENT_OPERATOR_ACTOR)?;
    let expected_revision = integer(member("expected_revision")?)?;
    let expires_at_us = integer(member("expires_at")?)?;
    let id = text(member("id")?)?;
    fixed(member("kind")?, OPERATOR_RESTORATION)?;
    let Value::Object(plan) = member("plan")? else {
        return Err(ChallengeV2Error::WrongType);
    };
    let parsed = parse_plan_v2(plan)?;
    if !member("tenant_id")?.is_null() {
        return Err(ChallengeV2Error::FixedValue);
    }
    let challenge = encode(id, expected_revision, expires_at_us, plan, parsed)?;
    if challenge.message != message {
        return Err(ChallengeV2Error::NotCanonical);
    }
    Ok(challenge)
}

/// Whether `signature` over the challenge's `M` verifies with the stored
/// recovery key, of `algorithm` and encoding `key`, in this order:
///
/// 1. the stored key passes its algorithm's checks (the Ed25519 checks of
///    `super::recovery`, or [`PairPublicKey::from_bytes`]);
/// 2. the plan's `recovery_key_algorithm` and `recovery_public_key` are
///    the stored algorithm and key;
/// 3. the signature verifies over `M` with that key: for Ed25519 64 bytes
///    and `verify_strict`, as the format v1 is verified; for a pair,
///    [`verify_pair_signature`] (both halves).
///
/// The rest of a restore's checks (the instance, the epoch, the revision,
/// the expiry, the row) are the caller's.
///
/// # Errors
///
/// [`NotRestorableReason::WeakKey`], [`NotRestorableReason::NotBound`],
/// [`NotRestorableReason::BadSignature`], by step.
pub fn verify_recovery_response_v2(
    algorithm: RecoveryKeyAlgorithm,
    key: &[u8],
    challenge: &RecoveryChallengeV2,
    signature: &[u8],
) -> Result<(), NotRestorableReason> {
    let stored = RecoveryKey::from_bytes(algorithm, key).ok_or(NotRestorableReason::WeakKey)?;
    if stored != challenge.plan.recovery_public_key {
        return Err(NotRestorableReason::NotBound);
    }
    match &stored {
        RecoveryKey::Ed25519(bytes) => verify_signature(bytes, &challenge.message, signature),
        RecoveryKey::Pair(pair) => verify_pair_signature(pair, &challenge.message, signature)
            .map_err(|_| NotRestorableReason::BadSignature),
    }
}

#[cfg(test)]
mod tests;
