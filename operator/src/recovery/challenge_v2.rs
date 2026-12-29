//! The challenge format v2 (docs/proposals/recovery-hybrid-key.md, section
//! 4; the format note, section 4): [`RecoveryKey`], a recovery public key
//! of either algorithm; [`parse_challenge_v2`], which reads a v2 `M`; and
//! [`check_challenge_v2`], which checks what it read against the
//! operator's expectations.
//!
//! The reader is the format v1's ([`parse_challenge`](super::parse_challenge)),
//! with the v2 prefix and the eleven-member plan; so is the order of the
//! checks. No command uses the format yet (PR 1b of the proposal).

use std::fmt;

use super::{
    CHALLENGE_PREFIX_V2, ChallengeError, PLAN_ADMIN_ID, PLAN_BINDING_ID, PLAN_CREDENTIAL_ID,
    PLAN_INSTANCE_ID, PLAN_NEW_RECOVERY_KEY_ALGORITHM, PLAN_NEW_RECOVERY_PUBLIC_KEY,
    PLAN_PUBLIC_IDENTITY, PLAN_RECOVERY_KEY_ALGORITHM, PLAN_RECOVERY_KEY_EPOCH,
    PLAN_RECOVERY_PUBLIC_KEY, PLAN_TRUST_ANCHOR_REF, PairPublicKey, RecoveryKeyAlgorithm,
    RecoveryPublicKey, Refusal, canonical_json_v2,
    challenge::{EXPIRY_HORIZON, Value, bounded, closed, integer, read_challenge, take, text},
};

/// The members of the plan of the format v2, in byte-wise order.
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

/// A recovery public key of either algorithm, checked as its algorithm's
/// keys are: an Ed25519 key by [`RecoveryPublicKey::from_bytes`], a pair by
/// [`PairPublicKey::from_bytes`]. The algorithm is the variant, so a key
/// and its algorithm cannot disagree.
///
/// Two keys are equal when they are of one algorithm and their encodings
/// are equal. `Debug` prints no byte of either key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "a RecoveryPublicKey holds a pair's encoding inline so that it stays Copy for the \
              transport's source-compatible requests; a RecoveryKey is made one at a time"
)]
pub enum RecoveryKey {
    /// A raw 32-byte Ed25519 key, [`ED25519_ALGORITHM`](super::ED25519_ALGORITHM).
    Ed25519(RecoveryPublicKey),
    /// The hybrid pair's public encoding, [`PAIR_ALGORITHM`](super::PAIR_ALGORITHM).
    Pair(PairPublicKey),
}

impl RecoveryKey {
    /// The key's algorithm.
    pub const fn algorithm(&self) -> RecoveryKeyAlgorithm {
        match self {
            Self::Ed25519(_) => RecoveryKeyAlgorithm::Ed25519,
            Self::Pair(_) => RecoveryKeyAlgorithm::MlDsa87P384,
        }
    }

    /// The key's encoding in lowercase hexadecimal digits, the form of the
    /// plan: 64 digits for an Ed25519 key, 5390 for a pair.
    pub fn to_hex(&self) -> String {
        match self {
            Self::Ed25519(key) => key.to_hex(),
            Self::Pair(key) => key.to_hex(),
        }
    }

    /// The key's recovery identity (docs/proposals/recovery-hybrid-key.md,
    /// section 3).
    pub fn identity(&self) -> String {
        match self {
            Self::Ed25519(key) => key.identity(),
            Self::Pair(key) => key.identity(),
        }
    }
}

/// The plan of an operator restoration in the challenge format v2: the
/// eight members of the format v1 (see [`RestorationPlan`](super::RestorationPlan))
/// with the new key of either algorithm, and the recovery key that must
/// sign.
///
/// `C` writes three members from the two keys: `recovery_key_algorithm`
/// and `recovery_public_key` from [`RestorationPlanV2::recovery_public_key`],
/// `new_recovery_key_algorithm` and `new_recovery_public_key` from
/// [`RestorationPlanV2::new_recovery_public_key`].
///
/// As in the format v1, the operator does not copy the service's refusal
/// of a reserved `admin_id`, nor its refusal of a new key that is the
/// current one, of a weaker algorithm or already retired: the service stays
/// authoritative.
///
/// `Debug` prints `RestorationPlanV2(..)`, none of the values.
#[derive(Clone, PartialEq, Eq)]
pub struct RestorationPlanV2 {
    pub instance_id: String,
    pub recovery_key_epoch: i64,
    pub admin_id: String,
    pub credential_id: String,
    pub binding_id: String,
    pub public_identity: String,
    pub trust_anchor_ref: String,
    /// The recovery key that must sign: the instance's key at
    /// `recovery_key_epoch`, as the service copied it from its state.
    pub recovery_public_key: RecoveryKey,
    /// The recovery key the restoration enrolls.
    pub new_recovery_public_key: RecoveryKey,
}

impl fmt::Debug for RestorationPlanV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RestorationPlanV2(..)")
    }
}

/// A challenge of the format v2 that [`parse_challenge_v2`] accepted: `M`,
/// exactly as received, and what it holds. Not yet checked against anything
/// the operator expects (see [`check_challenge_v2`]).
///
/// `Debug` prints `ChallengeV2(..)`, none of the values.
#[derive(Clone, PartialEq, Eq)]
pub struct ChallengeV2 {
    message: Vec<u8>,
    operation_id: String,
    expected_revision: i64,
    expires_at_micros: i64,
    plan: RestorationPlanV2,
}

impl fmt::Debug for ChallengeV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChallengeV2(..)")
    }
}

impl ChallengeV2 {
    /// `M`, the bytes [`parse_challenge_v2`] accepted.
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// `C`'s `id`, the operation ID of the challenge.
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    /// `C`'s `expected_revision`, the recovery state revision the challenge
    /// is bound to.
    pub const fn expected_revision(&self) -> i64 {
        self.expected_revision
    }

    /// `C`'s `expires_at`, in whole microseconds since the Unix epoch.
    pub const fn expires_at_micros(&self) -> i64 {
        self.expires_at_micros
    }

    /// `C`'s plan.
    pub const fn plan(&self) -> &RestorationPlanV2 {
        &self.plan
    }
}

/// An algorithm member: [`ChallengeError::Algorithm`] for a name that is
/// not exactly one of the two.
fn algorithm(value: Value) -> Result<RecoveryKeyAlgorithm, ChallengeError> {
    RecoveryKeyAlgorithm::from_name(&text(value)?).ok_or(ChallengeError::Algorithm)
}

/// A key member of `algorithm`, refused with `ed25519` or `pair`.
fn key(
    value: Value,
    algorithm: RecoveryKeyAlgorithm,
    ed25519: fn(super::KeyError) -> ChallengeError,
    pair: fn(super::PairKeyError) -> ChallengeError,
) -> Result<RecoveryKey, ChallengeError> {
    let digits = text(value)?;
    match algorithm {
        RecoveryKeyAlgorithm::Ed25519 => RecoveryPublicKey::from_hex(&digits)
            .map(RecoveryKey::Ed25519)
            .map_err(ed25519),
        RecoveryKeyAlgorithm::MlDsa87P384 => PairPublicKey::from_hex(&digits)
            .map(RecoveryKey::Pair)
            .map_err(pair),
    }
}

/// The plan of the format v2, from the members of its object: a member
/// other than its eleven, then each member in byte-wise order. Each key is
/// read by the algorithm member before it.
fn plan_v2(members: Vec<(String, Value)>) -> Result<RestorationPlanV2, ChallengeError> {
    let mut members = closed(members, &PLAN_MEMBERS_V2)?;
    let mut member = |name| take(&mut members, name);
    let admin_id = text(member(PLAN_ADMIN_ID)?)?;
    let binding_id = text(member(PLAN_BINDING_ID)?)?;
    let credential_id = text(member(PLAN_CREDENTIAL_ID)?)?;
    let instance_id = text(member(PLAN_INSTANCE_ID)?)?;
    let new_algorithm = algorithm(member(PLAN_NEW_RECOVERY_KEY_ALGORITHM)?)?;
    let new_recovery_public_key = key(
        member(PLAN_NEW_RECOVERY_PUBLIC_KEY)?,
        new_algorithm,
        ChallengeError::NewRecoveryKey,
        ChallengeError::NewRecoveryKeyPair,
    )?;
    let public_identity = bounded(member(PLAN_PUBLIC_IDENTITY)?)?;
    let signing_algorithm = algorithm(member(PLAN_RECOVERY_KEY_ALGORITHM)?)?;
    let recovery_key_epoch = integer(member(PLAN_RECOVERY_KEY_EPOCH)?)?;
    let recovery_public_key = key(
        member(PLAN_RECOVERY_PUBLIC_KEY)?,
        signing_algorithm,
        ChallengeError::RecoveryKey,
        ChallengeError::RecoveryKeyPair,
    )?;
    let trust_anchor_ref = bounded(member(PLAN_TRUST_ANCHOR_REF)?)?;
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

/// Reads a challenge `M` of the format v2, strictly: `M` must be
/// [`CHALLENGE_PREFIX_V2`] followed by `C`, the UTF-8 text of one JSON
/// object with exactly the seven members of a challenge, its `actor_id`,
/// `kind` and `tenant_id` the fixed values of the format v1, and a plan with
/// exactly its eleven members; and `C` must be the byte-for-byte canonical
/// encoding ([`canonical_json_v2`]) of what it holds.
///
/// Each key member is read as a key of the algorithm its algorithm member
/// names: 64 lowercase hexadecimal digits checked by
/// [`RecoveryPublicKey::from_hex`], or 5390 checked by
/// [`PairPublicKey::from_hex`]. Any pair of algorithms is read: refusing a
/// downgrade, or a new key equal to the current one, is the service's (and
/// the signer's, [`sign_challenge_v2`](super::sign_challenge_v2), for the
/// second).
///
/// It checks nothing against the operator's expectations or clock: see
/// [`check_challenge_v2`]. A challenge of the format v1 is refused
/// ([`ChallengeError::Prefix`]), as [`parse_challenge`](super::parse_challenge)
/// refuses one of the format v2.
///
/// `M` is read only when it is at most
/// [`MAX_CHALLENGE_BYTES`](super::MAX_CHALLENGE_BYTES) long, and then in
/// time linear in its length.
///
/// # Errors
///
/// The first [`ChallengeError`] met, in the order of
/// [`parse_challenge`](super::parse_challenge) (steps 1 to 5), the plan's
/// members taken one by one in byte-wise order:
///
/// 1. `admin_id`, `binding_id`, `credential_id` and `instance_id`:
///    missing, or not a string;
/// 2. `new_recovery_key_algorithm`: missing, not a string, or
///    [`ChallengeError::Algorithm`];
/// 3. `new_recovery_public_key`: missing, not a string, or refused as a key
///    of that algorithm, [`ChallengeError::NewRecoveryKey`] (Ed25519) or
///    [`ChallengeError::NewRecoveryKeyPair`];
/// 4. `public_identity`: missing, not a string, or
///    [`ChallengeError::TextBounds`];
/// 5. `recovery_key_algorithm`: as in 2;
/// 6. `recovery_key_epoch`: missing, or not an integer;
/// 7. `recovery_public_key`: missing, not a string, or refused as a key of
///    that algorithm, [`ChallengeError::RecoveryKey`] (Ed25519) or
///    [`ChallengeError::RecoveryKeyPair`];
/// 8. `trust_anchor_ref`: as in 4.
pub fn parse_challenge_v2(message: &[u8]) -> Result<ChallengeV2, ChallengeError> {
    let read = read_challenge(message, CHALLENGE_PREFIX_V2, plan_v2)?;
    let encoded = canonical_json_v2(
        &read.operation_id,
        read.expected_revision,
        read.expires_at_micros,
        &read.plan,
    );
    if encoded.as_bytes() != read.canonical {
        return Err(ChallengeError::NotCanonical);
    }
    Ok(ChallengeV2 {
        message: message.to_vec(),
        operation_id: read.operation_id,
        expected_revision: read.expected_revision,
        expires_at_micros: read.expires_at_micros,
        plan: read.plan,
    })
}

/// What the operator expects of a challenge of the format v2, and the
/// operator's clock: the [`Expectations`](super::Expectations) of the
/// format v1, with a new recovery key of either algorithm.
///
/// [`sign_challenge_v2`](super::sign_challenge_v2) signs only a challenge
/// checked with [`ExpectationsV2::replacement_public_identity`],
/// [`ExpectationsV2::trust_anchor_ref`] and
/// [`ExpectationsV2::new_recovery_public_key`] all given (see
/// [`VerifiedChallengeV2::replacement_confirmed`]).
///
/// `Debug` prints `ExpectationsV2(..)`, none of the values.
#[derive(Clone, Copy)]
pub struct ExpectationsV2<'a> {
    /// The instance the operator means to restore, compared byte-wise with
    /// the plan's `instance_id`.
    pub instance_id: &'a str,
    /// The operator's time, in whole microseconds since the Unix epoch.
    /// The library reads no clock.
    pub now_micros: i64,
    /// The epoch of the recovery key the operator holds, when known.
    pub recovery_key_epoch: Option<i64>,
    /// The public identity of the replacement credential the operator
    /// approves, when known.
    pub replacement_public_identity: Option<&'a str>,
    /// The trust anchor the replacement credential is enrolled under, as
    /// the operator approves it, when known; compared byte-wise with the
    /// plan's `trust_anchor_ref`.
    pub trust_anchor_ref: Option<&'a str>,
    /// The new recovery key the operator approves, when known: equal to
    /// the plan's only when of the same algorithm with the same encoding.
    pub new_recovery_public_key: Option<&'a RecoveryKey>,
}

impl fmt::Debug for ExpectationsV2<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExpectationsV2(..)")
    }
}

/// A challenge of the format v2 that passed [`check_challenge_v2`]. Only
/// that function makes one, so a value of this type is a challenge checked
/// against the operator's expectations; it is what the operator signs.
///
/// `Debug` prints `VerifiedChallengeV2(..)`, none of the values.
pub struct VerifiedChallengeV2<'c> {
    challenge: &'c ChallengeV2,
    replacement_confirmed: bool,
}

impl fmt::Debug for VerifiedChallengeV2<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedChallengeV2(..)")
    }
}

impl<'c> VerifiedChallengeV2<'c> {
    /// The challenge that was checked.
    pub const fn challenge(&self) -> &'c ChallengeV2 {
        self.challenge
    }

    /// `M`, the bytes to sign.
    pub fn message(&self) -> &'c [u8] {
        &self.challenge.message
    }

    /// Whether the operator confirmed the replacement: the check was given
    /// the replacement's public identity, its trust anchor and the new
    /// recovery key, and all three are the plan's (as
    /// [`VerifiedChallenge::replacement_confirmed`](super::VerifiedChallenge::replacement_confirmed)).
    pub const fn replacement_confirmed(&self) -> bool {
        self.replacement_confirmed
    }
}

/// Checks `challenge` against what the operator expects, with the checks
/// of [`check_challenge`](super::check_challenge), in its order:
///
/// 1. the plan's `instance_id` is `expected.instance_id`, byte for byte;
/// 2. `expected.now_micros < expires_at`;
/// 3. `expires_at` is at most [`MAX_CHALLENGE_TTL`](super::MAX_CHALLENGE_TTL)
///    after `expected.now_micros` (the same inferred horizon);
/// 4. the plan's `recovery_key_epoch`, `public_identity`,
///    `trust_anchor_ref` and new recovery key (its algorithm and its
///    encoding) are the expected ones, in that order, for each that
///    `expected` gives.
///
/// The plan's `recovery_public_key` is not compared here: the signer's key
/// is, by [`sign_challenge_v2`](super::sign_challenge_v2).
///
/// # Errors
///
/// The [`Refusal`] of the first check that fails.
pub fn check_challenge_v2<'c>(
    challenge: &'c ChallengeV2,
    expected: &ExpectationsV2<'_>,
) -> Result<VerifiedChallengeV2<'c>, Refusal> {
    let plan = &challenge.plan;
    if plan.instance_id.as_bytes() != expected.instance_id.as_bytes() {
        return Err(Refusal::OtherInstance);
    }
    if expected.now_micros >= challenge.expires_at_micros {
        return Err(Refusal::Expired);
    }
    let ahead = i128::from(challenge.expires_at_micros) - i128::from(expected.now_micros);
    if u128::try_from(ahead).is_ok_and(|ahead| ahead > EXPIRY_HORIZON.as_micros()) {
        return Err(Refusal::ExpiresTooLate);
    }
    if expected
        .recovery_key_epoch
        .is_some_and(|epoch| epoch != plan.recovery_key_epoch)
    {
        return Err(Refusal::OtherEpoch);
    }
    if expected
        .replacement_public_identity
        .is_some_and(|identity| identity.as_bytes() != plan.public_identity.as_bytes())
    {
        return Err(Refusal::OtherReplacementIdentity);
    }
    if expected
        .trust_anchor_ref
        .is_some_and(|anchor| anchor.as_bytes() != plan.trust_anchor_ref.as_bytes())
    {
        return Err(Refusal::OtherTrustAnchor);
    }
    if expected
        .new_recovery_public_key
        .is_some_and(|key| *key != plan.new_recovery_public_key)
    {
        return Err(Refusal::OtherNewRecoveryKey);
    }
    Ok(VerifiedChallengeV2 {
        challenge,
        replacement_confirmed: expected.replacement_public_identity.is_some()
            && expected.trust_anchor_ref.is_some()
            && expected.new_recovery_public_key.is_some(),
    })
}

#[cfg(test)]
mod tests;
