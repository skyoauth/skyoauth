//! One-time instance bootstrap at the registry level: [`bootstrap_instance`]
//! enrolls the first `security_admin` operator with its mTLS credential and
//! the offline recovery public key, records one audit event and closes
//! bootstrap for good, all in the caller's transaction (design section 7.2;
//! ADR-013 item 5; identity-registry IR-053, IR-057 and section 5.2;
//! T13.4, T13.6).
//!
//! # Steps
//!
//! In the caller's [`Transaction`], inside a savepoint of bootstrap's own
//! (see "Errors and rollback"), in this order:
//!
//! 1. Lock the policy row, `SELECT instance_id FROM instance_security_policy
//!    FOR UPDATE`, then, in a separate statement, read whether a
//!    `recovery_state` row exists. A row there means bootstrap is closed:
//!    [`BootstrapError::AlreadyClosed`], whatever valid request it is given
//!    (the checks of "Validation and trust" come first). With a policy row
//!    and no recovery state, bootstrap adopts the row (see "Adopting a
//!    policy row"). With no policy row, it inserts one with the request's
//!    `instance_id` and the column defaults for the rest, with
//!    `INSERT ... ON CONFLICT DO NOTHING RETURNING`, with no conflict
//!    target. An insert that returns no row found
//!    a policy row another transaction committed meanwhile; bootstrap then
//!    locks the row and reads the recovery state again, as above, and is
//!    `AlreadyClosed`, adopts the row or is
//!    [`BootstrapError::InstanceIdMismatch`] (see "Closure"). Then read
//!    the held or inserted row's signature algorithm policy
//!    (`docs/proposals/signature-algorithm-policy.md`, slice 2) and check
//!    the credential key's algorithm against it: a refused one is
//!    [`BootstrapError::AlgorithmRefused`], after a WARN
//!    `signature_algorithm.refused`, and nothing is written; a flagged one
//!    is a WARN `signature_algorithm.flagged` once the credential exists,
//!    and no event (bootstrap is one event, below).
//! 2. Insert the `recovery_state` row: the effective `instance_id`,
//!    `bootstrap_closed = true`, the recovery public key and its algorithm
//!    and `recovery_key_epoch = 1` (the first epoch, `0005`), at revision
//!    1; then the key's `recovery_key_history` row of epoch 1. The state
//!    row comes first, so a concurrent bootstrap's loser still fails on
//!    the state's keys ([`BootstrapError::AlreadyClosed`]); the foreign key
//!    between the two is checked at commit.
//! 3. Create the operator with [`create_admin_identity`],
//!    [`create_admin_credential`] (which derives the credential's
//!    `public_identity` and `key_algorithm` from the request's DER key) and
//!    [`create_admin_role_binding`], all
//!    enabled, the credential unrevoked and the binding `security_admin` of
//!    the instance (no tenant). Each takes the `recovery_state` row of step
//!    2 `FOR SHARE`, a row bootstrap's own transaction inserted, so it waits
//!    for no one there (the operator module, "Writes and a restoration").
//! 4. Append the audit event with [`append_audit_event`], last, as for
//!    every audited write (see [`append_audit_event`]'s module): an
//!    instance-scope event (no tenant, so no tenant row is locked), action
//!    `recovery_state.create`, `object_id` the effective `instance_id`
//!    (IR-057), actor `{"type": "operator", "id": "deployment_operator"}`
//!    ([`DEPLOYMENT_OPERATOR_ACTOR`]; identity-registry section 5.2),
//!    `previous_revision` none, `new_revision` the recovery state's
//!    revision, 1, outcome `success` (inferred: the value the audit tests
//!    use; no table of outcomes exists), timestamp the request's `now`.
//!
//! Bootstrap is one event: `recovery_state.create` records the policy row
//! too when bootstrap inserts it, so `instance_security_policy.create`,
//! which the server's startup mirror writes when it creates the row
//! ([`super::mirror`]), is not written here (provisional lead pick, 2026-11-21; identity-registry
//! section 5.2 and IR-059). A distinct bootstrap action may replace the name later;
//! that changes no stored event's hash. No `administrative_operation` row
//! is written (inferred: bootstrap is not an operator API write and has no
//! pending, approved or challenged operation to record).
//!
//! # Closure
//!
//! The database alone says whether bootstrap is closed: a `recovery_state`
//! row exists. Nothing here reads a configuration, an environment variable
//! or a clock, so a restart or an empty configuration cannot reopen it
//! (T13.4). The row cannot be deleted or truncated (`0006`),
//! `recovery_state_set_once` keeps `bootstrap_closed` true once it is
//! (`0005`), and `recovery_state_single_row` allows one row. A row whose
//! `bootstrap_closed` is false, which only a write by other means can
//! leave, still counts as closed here (inferred): the single row is taken.
//!
//! Two concurrent bootstraps serialize (T13.6). Under `READ COMMITTED`:
//!
//! - On an empty database neither finds a policy row to lock, and both
//!   insert one. The second waits on the first's unique index entry
//!   (`instance_security_policy_single_row`, or
//!   `instance_security_policy_pkey` for the same ID). When the first
//!   commits, the second's insert returns no row, and its repeated lock and
//!   check, statements after the wait, see the first's committed recovery
//!   state: [`BootstrapError::AlreadyClosed`]. When the first rolls back,
//!   the second's insert goes on and it bootstraps. A transaction that
//!   commits only a policy row meanwhile, as the startup mirror might, is
//!   adopted like a row found by the first lock: the same `instance_id`
//!   bootstraps, another is [`BootstrapError::InstanceIdMismatch`].
//! - With a policy row, the second waits for the first's row lock; when
//!   the first commits, the recovery state check, a statement after the
//!   lock, sees its committed row: [`BootstrapError::AlreadyClosed`].
//! - A `23505` on `recovery_state_single_row` or `recovery_state_pkey` is
//!   [`BootstrapError::AlreadyClosed`] too.
//!
//! Under `REPEATABLE READ` and `SERIALIZABLE` the repeated lock cannot see
//! a policy row committed after the transaction's snapshot, so it cannot
//! tell whether that row closes bootstrap. PostgreSQL fails the insert
//! itself with `40001` when the conflicting row is not in the snapshot;
//! should the insert still return no row and the repeated lock find none,
//! bootstrap returns [`RegistryError::Retry`] in [`BootstrapError::Store`]
//! (wrapping [`sqlx::Error::RowNotFound`]), never a closure. With a policy
//! row present, a bootstrap whose snapshot predates another's commit
//! misses the recovery state, adopts the row (which the other only locked)
//! and fails its recovery state insert with `23505` on
//! `recovery_state_pkey`: `AlreadyClosed`. That holds when the committed
//! bootstrap ran under `READ COMMITTED`; when both ran under
//! `SERIALIZABLE`, the late one fails with `40001` instead (both tested on
//! PostgreSQL 17.12, the CI pin). Any `40001` or `40P01` is
//! [`RegistryError::Retry`] in [`BootstrapError::Store`], and retrying the
//! whole transaction then gives `AlreadyClosed`.
//!
//! Only the two unique keys of step 2 mean "closed". The policy insert
//! raises no `23505` on its own keys (`ON CONFLICT DO NOTHING`), and one
//! that did would stay [`RegistryError::AlreadyExists`]. A `23505` of
//! step 3 or 4 is a collision of a caller-supplied value with an existing
//! row and stays the typed [`RegistryError::AlreadyExists`] in
//! [`BootstrapError::Store`], naming only the constraint:
//! `admin_identity_pkey`, `admin_credential_pkey`,
//! `admin_credential_public_identity_key` (a key already registered,
//! revoked or not), `admin_role_binding_pkey` or `audit_event_pkey`.
//!
//! Bootstrap locks or inserts the `instance_security_policy` row before
//! its `0005` writes and takes the audit head last, and it locks no tenant
//! row, so it cannot form a lock cycle with appenders that lock a tenant
//! and then the head.
//!
//! # Adopting a policy row
//!
//! IR-053 says "`single_actor_mode` is set at install, and the row mirrors
//! it", and that a change is "recorded in an audit event at startup".
//! IR-057 said the `instance_id` is "generated once, at first bootstrap,
//! and stored immutably on the `InstanceSecurityPolicy` row". Neither said
//! whether the policy row exists before bootstrap. Reading them together,
//! the lead ruled (2026-11-21, provisional) that bootstrap adopts a policy
//! row it finds without a recovery state, the state of a service started
//! before bootstrap: it keeps the stored `instance_id` and writes nothing
//! to the row. The request's `instance_id` must equal the stored one byte
//! for byte; another is [`BootstrapError::InstanceIdMismatch`], which names
//! neither value, and nothing is written.
//!
//! The server's start creates the row before any bootstrap can run on its
//! database ([`super::mirror::sync_with_algorithms`], S8), so it
//! generates the `instance_id` then, with the generator of this module,
//! and bootstrap adopts it: the ID is generated once, before the first
//! bootstrap, and never changes, as IR-057 now says (amended 2026-12-03
//! for the startup mirror). The deployment-local `status` reports it
//! before bootstrap
//! ([`super::read_recovery_status`]), so the operator learns from the
//! service the ID the request must name. When
//! bootstrap inserts the row itself (no server has started on the
//! database), the other columns take their defaults (`single_actor_mode`
//! and `widening_second_approver` false, no audit sink) until the next
//! start mirrors the deployment configuration: that mirror, not
//! bootstrap, writes it into the row. Two consequences:
//!
//! - a stored `instance_id` that is not a lowercase hyphenated UUIDv7 (the
//!   database checks only its length) equals no request that passes
//!   validation, so bootstrap is impossible on that database and fails
//!   closed with [`BootstrapError::InstanceIdMismatch`]; the start writes
//!   a lowercase UUIDv7 ([`InstanceIdError`] when it cannot);
//! - a start's insert that races a bootstrap on an empty database and
//!   commits first is adopted by that bootstrap (or is a mismatch), not a
//!   false [`BootstrapError::AlreadyClosed`].
//!
//! # Validation and trust
//!
//! Before any statement, bootstrap rejects, as an encode error
//! ([`RegistryError::Other`] in [`BootstrapError::Store`], naming no
//! value):
//!
//! - an `admin_id` reserved for an actor that is not an operator identity,
//!   as [`RegistryError::ReservedActorId`] through the check of
//!   [`create_admin_identity`] ([`is_reserved_actor_id`]), first;
//! - an `instance_id` that is not a UUIDv7 in lowercase hyphenated form
//!   (IR-057): 36 bytes, hyphens at 8, 13, 18 and 23, lowercase hex
//!   elsewhere, version nibble `7` and the RFC 9562 variant (`8`, `9`, `a`
//!   or `b` at 19). The timestamp bits are not checked;
//! - a recovery public key that is not exactly 32 bytes, the raw Ed25519
//!   public key of the identity-registry section 5.2 pick, or whose bytes
//!   do not decode to a curve point, do not encode it canonically, or
//!   encode a point of small order (a weak key): the checks every
//!   enrollment of a recovery key runs (the recovery module, "Keys";
//!   provisional lead pick, 2026-11-24), so a key that could never verify
//!   a restoration, or one that verifies a fixed signature over any
//!   message, is not enrolled;
//! - a credential key that is not the DER `SubjectPublicKeyInfo` of a valid
//!   Ed25519 or ECDSA P-256 key in its one accepted form: bootstrap derives
//!   the credential's `public_identity` from it with
//!   [`canonical_public_identity`](crate::identity::canonical_public_identity)
//!   and never takes an identity string (identity-registry section 7.3),
//!   and the error wraps that function's
//!   [`IdentityError`](crate::identity::IdentityError), which names no input
//!   byte;
//! - a `trust_anchor_ref` that
//!   [`is_valid_trust_anchor_ref`](super::is_valid_trust_anchor_ref)
//!   refuses: empty, over 2048 bytes, or with a space or a control
//!   character (the `0005` checks; the one format check of every
//!   enrollment);
//! - a `now` outside the `0007` range (`timestamp out of range`, as
//!   everywhere in the registry), or inside it but outside the years `0000`
//!   to `9999`, from `0000-01-01T00:00:00.000000Z` to
//!   `9999-12-31T23:59:59.999999Z` after truncation to the microsecond:
//!   the audit writer's bound and message (`audit timestamp outside the
//!   years 0000 to 9999`), checked with the writer's own helper, so a time
//!   the event could not carry writes nothing.
//!
//! A failure of these runs no statement, writes nothing and leaves the
//! transaction usable; the caller still rolls back on every `Err`.
//!
//! Bootstrap trusts its caller, the deployment-local bootstrap command
//! (ADR-013 items 5 and 7), for the rest: it does not resolve
//! `trust_anchor_ref`, which names the configured trust anchor of the mTLS
//! chain (the lead, 2026-12-04: a trust anchor reference is validated for
//! its format only and never resolved), and it checks no proof of
//! possession of the credential key. Other bad input fails at a statement
//! as in [`create_admin_credential`] and its neighbours.
//!
//! [`bootstrap_instance`] takes an [`InstanceBootstrap`], whose credential
//! is the DER key. It is generic over the sealed [`BootstrapInput`] only so
//! that the tests of the workspace, built with the `test-support` feature,
//! can also pass the test-only `BootstrapRequest`, whose `public_identity`
//! is an identity string stored as given after a 1-to-2048-byte bound
//! check, as before S5; a normal build has neither that type nor any other
//! input but [`InstanceBootstrap`].
//!
//! # Errors and rollback
//!
//! Bootstrap neither commits nor rolls back the caller's transaction. It
//! runs steps 1 to 4 inside a savepoint of its own and rolls the savepoint
//! back on every `Err`, including one the audit writer returns in Rust
//! after the head lock, so a caller that commits after an `Err` commits
//! none of bootstrap's rows. The caller must still roll the transaction
//! back on `Err`: a failed savepoint rollback leaves the rows in place.
//! That is how a missing store or a failed audit append fails closed
//! (T13.6): nothing commits without the audit event, and the next attempt
//! finds bootstrap open. On `Ok` the caller commits; a commit failure
//! leaves bootstrap open too.
//!
//! When the commit's outcome is unknown, for example because the
//! connection failed during `COMMIT`, the caller keeps all the request's
//! material (its IDs, the operator's credential and the recovery public
//! key) until it has reconnected and reconciled the durable state, and
//! then retries the same request: `AlreadyClosed` if the first attempt
//! committed. The same rule applies to
//! [`restore_operator`](super::restore_operator) too.
//!
//! [`create_admin_identity`]: super::create_admin_identity
//! [`create_admin_credential`]: super::create_admin_credential
//! [`create_admin_role_binding`]: super::create_admin_role_binding
//! [`append_audit_event`]: super::append_audit_event
//! [`DEPLOYMENT_OPERATOR_ACTOR`]: super::DEPLOYMENT_OPERATOR_ACTOR
//! [`is_reserved_actor_id`]: super::is_reserved_actor_id

use std::{fmt, time::SystemTime};

use sqlx::{Connection, Postgres, Row, Transaction};

#[cfg(feature = "test-support")]
use super::KeyAlgorithm;
use super::{
    AdminRole, AuditActor, AuditEvent, DEPLOYMENT_OPERATOR_ACTOR, NewAdminCredentialKey,
    NewAdminIdentity, NewAdminRoleBinding, NewAuditEvent, RegistryError, Status,
    append_audit_event, create_admin_credential, create_admin_identity, create_admin_role_binding,
    events::{YEAR_OUT_OF_RANGE, in_envelope_years},
    get_signature_algorithm_policy, is_reserved_actor_id,
    model::since_epoch,
    operator::{check_trust_anchor_ref, derive_public_identity},
    recovery::INSERT_RECOVERY_KEY_HISTORY,
    recovery_pair::RecoveryKeyAlgorithm,
    recovery_v2::RecoveryKey,
};
#[cfg(feature = "test-support")]
use super::{NewAdminCredential, insert_admin_credential};
use crate::algorithm_enforcement::{Refused, check_new_use, warn_flagged};
use crate::algorithm_policy::PolicyKey;

/// The length of a raw Ed25519 public key, the recovery key of the
/// algorithm `ed25519` (identity-registry section 5.2). A pair,
/// `mldsa87+p384`, is [`PAIR_PUBLIC_KEY_LENGTH`](super::PAIR_PUBLIC_KEY_LENGTH)
/// bytes.
pub const RECOVERY_PUBLIC_KEY_LENGTH: usize = 32;

/// The longest `public_identity` of the test-only `BootstrapRequest`, in
/// bytes (`0005`).
#[cfg(feature = "test-support")]
const MAX_EXACT_STRING: usize = 2048;

/// The epoch of the first recovery key (`0005`, inferred there).
const FIRST_RECOVERY_KEY_EPOCH: i64 = 1;

/// The action of the bootstrap event (see the module docs).
const BOOTSTRAP_ACTION: &str = "recovery_state.create";

/// The outcome of the bootstrap event (inferred).
const SUCCESS: &str = "success";

/// `unique_violation`.
const UNIQUE_VIOLATION: &str = "23505";

/// The unique keys of step 2 whose `23505` means another bootstrap got
/// there first: [`BootstrapError::AlreadyClosed`]. Not the policy row's
/// keys: a policy row may be another writer's, which bootstrap adopts.
const CLOSING_KEYS: &[&str] = &["recovery_state_pkey", "recovery_state_single_row"];

/// Locks the policy row, if there is one.
const LOCK_POLICY: &str = "SELECT instance_id FROM instance_security_policy FOR UPDATE";

/// Whether bootstrap is closed. A statement of its own after the lock, so
/// that under `READ COMMITTED` it sees what a bootstrap that held the lock
/// committed.
const RECOVERY_STATE_EXISTS: &str = "SELECT EXISTS (SELECT FROM recovery_state) AS closed";

/// Inserts the policy row, or nothing when a committed row conflicts on
/// any unique key. No conflict target, so it needs only `INSERT`.
const INSERT_POLICY: &str = "INSERT INTO instance_security_policy (instance_id) VALUES ($1) \
     ON CONFLICT DO NOTHING RETURNING instance_id";

const INSERT_RECOVERY_STATE: &str = "INSERT INTO recovery_state \
     (instance_id, bootstrap_closed, recovery_public_key, recovery_key_epoch, \
     recovery_key_algorithm) \
     VALUES ($1, true, $2, $3, $4) RETURNING recovery_key_epoch, revision";

/// The input of [`bootstrap_instance`]. Every value is the caller's: IDs
/// (T10.2 generates them), the keys and the time; the credential's
/// `public_identity` is not among them, since bootstrap derives it from the
/// DER key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstanceBootstrap<'a> {
    /// A UUIDv7 in lowercase hyphenated form (IR-057). With a policy row
    /// already present, it must equal the stored one.
    pub instance_id: &'a str,
    /// The first operator's ID; not reserved
    /// ([`is_reserved_actor_id`](super::is_reserved_actor_id)).
    pub admin_id: &'a str,
    pub credential_id: &'a str,
    /// The DER `SubjectPublicKeyInfo` of the operator's mTLS key, a valid
    /// Ed25519 or ECDSA P-256 key in its one accepted form; the
    /// credential's `public_identity` is derived from it
    /// ([`canonical_public_identity`](crate::identity::canonical_public_identity)).
    pub credential_public_key_der: &'a [u8],
    /// The name of the configured trust anchor of the operator's mTLS
    /// chain, in the format
    /// [`is_valid_trust_anchor_ref`](super::is_valid_trust_anchor_ref)
    /// accepts.
    pub trust_anchor_ref: &'a str,
    pub binding_id: &'a str,
    /// The algorithm of [`Self::recovery_public_key`], stated by the
    /// caller, never inferred. `ed25519` only in a build with the
    /// `ed25519-recovery` feature.
    pub recovery_key_algorithm: RecoveryKeyAlgorithm,
    /// The offline recovery key holder's public key in its algorithm's
    /// encoding: for `ed25519` the raw key, exactly
    /// [`RECOVERY_PUBLIC_KEY_LENGTH`] bytes, a canonically encoded point
    /// not of small order (see "Validation and trust"); for `mldsa87+p384`
    /// the pair's public encoding ([`PairPublicKey`](super::PairPublicKey)).
    pub recovery_public_key: &'a [u8],
    pub audit_event_id: &'a str,
    /// The time of the operator's `created_at` and of the audit event.
    pub now: SystemTime,
}

/// Test only (the `test-support` feature): an input of
/// [`bootstrap_instance`] whose `public_identity` is an identity string,
/// stored as given after a 1-to-2048-byte bound check, so that the
/// workspace's tests can enroll operators under any identity string. Every
/// other value is checked as for [`InstanceBootstrap`]. A normal build has
/// no such type, so its only bootstrap input is the DER key.
#[cfg(feature = "test-support")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootstrapRequest<'a> {
    /// As [`InstanceBootstrap::instance_id`].
    pub instance_id: &'a str,
    /// As [`InstanceBootstrap::admin_id`].
    pub admin_id: &'a str,
    pub credential_id: &'a str,
    /// The identity string stored as the credential's `public_identity`, 1
    /// to 2048 bytes, not derived. A string has no key, so the credential's
    /// `key_algorithm` is recorded as `ed25519`.
    pub public_identity: &'a str,
    /// As [`InstanceBootstrap::trust_anchor_ref`].
    pub trust_anchor_ref: &'a str,
    pub binding_id: &'a str,
    /// As [`InstanceBootstrap::recovery_public_key`]; its algorithm is
    /// inferred from its length (32 bytes `ed25519`, 2695 `mldsa87+p384`),
    /// in this test-only input only.
    pub recovery_public_key: &'a [u8],
    pub audit_event_id: &'a str,
    /// The time of the operator's `created_at` and of the audit event.
    pub now: SystemTime,
}

/// What [`bootstrap_instance`] takes: an [`InstanceBootstrap`], and, in a
/// build with the `test-support` feature, the test-only
/// `BootstrapRequest`. Sealed: no other crate can implement it.
pub trait BootstrapInput: sealed::Sealed {
    /// The request's values, for [`bootstrap_instance`] only.
    #[doc(hidden)]
    fn bootstrap_fields(&self) -> sealed::Fields<'_>;
}

/// The seal of [`BootstrapInput`] and the values it gives.
mod sealed {
    use std::time::SystemTime;

    pub trait Sealed {}

    /// The values of a bootstrap input, its credential as given.
    pub struct Fields<'a> {
        pub(super) instance_id: &'a str,
        pub(super) admin_id: &'a str,
        pub(super) credential_id: &'a str,
        pub(super) credential: super::Credential<'a>,
        pub(super) trust_anchor_ref: &'a str,
        pub(super) binding_id: &'a str,
        /// `None` for a test-only input whose key length names no
        /// algorithm.
        pub(super) recovery_key_algorithm: Option<super::RecoveryKeyAlgorithm>,
        pub(super) recovery_public_key: &'a [u8],
        pub(super) audit_event_id: &'a str,
        pub(super) now: SystemTime,
    }
}

/// The operator credential of a bootstrap input.
#[derive(Clone, Copy)]
enum Credential<'a> {
    /// The DER key of an [`InstanceBootstrap`], from which the identity is
    /// derived.
    Key(&'a [u8]),
    /// The identity string of the test-only `BootstrapRequest`.
    #[cfg(feature = "test-support")]
    Identity(&'a str),
}

impl sealed::Sealed for InstanceBootstrap<'_> {}

impl BootstrapInput for InstanceBootstrap<'_> {
    fn bootstrap_fields(&self) -> sealed::Fields<'_> {
        sealed::Fields {
            instance_id: self.instance_id,
            admin_id: self.admin_id,
            credential_id: self.credential_id,
            credential: Credential::Key(self.credential_public_key_der),
            trust_anchor_ref: self.trust_anchor_ref,
            binding_id: self.binding_id,
            recovery_key_algorithm: Some(self.recovery_key_algorithm),
            recovery_public_key: self.recovery_public_key,
            audit_event_id: self.audit_event_id,
            now: self.now,
        }
    }
}

#[cfg(feature = "test-support")]
impl sealed::Sealed for BootstrapRequest<'_> {}

#[cfg(feature = "test-support")]
impl BootstrapInput for BootstrapRequest<'_> {
    fn bootstrap_fields(&self) -> sealed::Fields<'_> {
        sealed::Fields {
            instance_id: self.instance_id,
            admin_id: self.admin_id,
            credential_id: self.credential_id,
            credential: Credential::Identity(self.public_identity),
            trust_anchor_ref: self.trust_anchor_ref,
            binding_id: self.binding_id,
            recovery_key_algorithm: super::recovery::inferred_algorithm(self.recovery_public_key),
            recovery_public_key: self.recovery_public_key,
            audit_event_id: self.audit_event_id,
            now: self.now,
        }
    }
}

/// What [`bootstrap_instance`] wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapOutcome {
    /// The instance's ID: the stored one when bootstrap adopted a policy
    /// row, equal to the request's, or the request's.
    pub instance_id: String,
    pub admin_id: String,
    pub credential_id: String,
    pub binding_id: String,
    /// The `recovery_state.create` event, with its sequence and hash.
    pub audit_event: AuditEvent,
    /// Always 1, the first epoch.
    pub recovery_key_epoch: i64,
}

/// Why [`bootstrap_instance`] did not bootstrap. On every variant the
/// caller rolls back.
#[derive(Debug)]
pub enum BootstrapError {
    /// Bootstrap is closed: a recovery state exists, or a concurrent
    /// bootstrap committed first. No detail, no value.
    AlreadyClosed,
    /// A policy row exists without a recovery state, and its `instance_id`
    /// is not the request's. Neither value is carried. Bootstrap is still
    /// open.
    InstanceIdMismatch,
    /// The credential key's algorithm is one the signature algorithm policy
    /// of the policy row refuses (`docs/proposals/signature-algorithm-policy.md`,
    /// section 5; slice 2), checked after step 1 locked the row; the server
    /// logs a WARN `signature_algorithm.refused` naming the algorithm. No
    /// detail, no value. Bootstrap is still open.
    AlgorithmRefused,
    /// Invalid input or a store failure; see the module docs.
    /// [`RegistryError::Retry`] means retry the whole transaction.
    Store(RegistryError),
}

impl fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyClosed => f.write_str("bootstrap is already closed"),
            Self::InstanceIdMismatch => f.write_str(
                "the instance security policy holds another instance ID; bootstrap is still open",
            ),
            Self::AlgorithmRefused => f.write_str(
                "the credential key's algorithm is refused by the signature algorithm policy",
            ),
            Self::Store(err) => write!(f, "bootstrap failed: {err}"),
        }
    }
}

impl std::error::Error for BootstrapError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::AlreadyClosed | Self::InstanceIdMismatch | Self::AlgorithmRefused => None,
            Self::Store(err) => Some(err),
        }
    }
}

impl From<RegistryError> for BootstrapError {
    fn from(err: RegistryError) -> Self {
        Self::Store(err)
    }
}

impl From<sqlx::Error> for BootstrapError {
    fn from(err: sqlx::Error) -> Self {
        Self::Store(err.into())
    }
}

/// The error of the step 2 insert: [`BootstrapError::AlreadyClosed`]
/// for a `23505` on one of [`CLOSING_KEYS`], otherwise the registry
/// error.
fn closed_or_store(err: sqlx::Error) -> BootstrapError {
    let closing = err.as_database_error().is_some_and(|db| {
        db.code().as_deref() == Some(UNIQUE_VIOLATION)
            && db
                .constraint()
                .is_some_and(|name| CLOSING_KEYS.contains(&name))
    });
    if closing {
        BootstrapError::AlreadyClosed
    } else {
        err.into()
    }
}

fn encode_error(message: &'static str) -> BootstrapError {
    sqlx::Error::Encode(message.into()).into()
}

/// Whether `id` is a UUIDv7 in lowercase hyphenated form (IR-057): the
/// 8-4-4-4-12 layout of lowercase hex digits, version `7` and the RFC 9562
/// variant `10xx`. Shared with `crate::local_transport`, which checks a
/// request's value before it calls [`bootstrap_instance`].
pub(crate) fn is_lowercase_uuid_v7(id: &str) -> bool {
    let bytes = id.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, &byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        })
        && bytes[14] == b'7'
        && matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
}

/// Why `new_instance_id` gave no `instance_id`. `Display` is fixed text
/// per variant; neither carries the clock's value or the operating
/// system's error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstanceIdError {
    /// The clock reads before 1970 or past the 48-bit millisecond range of
    /// a UUIDv7 (the year 10889).
    Clock,
    /// The operating system's CSPRNG failed; no ID is made from another
    /// source.
    SourceFailed,
}

impl fmt::Display for InstanceIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Clock => "the clock is outside the range of a UUIDv7 timestamp",
            Self::SourceFailed => "the operating system's random source failed",
        })
    }
}

impl std::error::Error for InstanceIdError {}

/// A new `instance_id` (IR-057): a UUIDv7 in lowercase hyphenated form, the
/// form [`is_lowercase_uuid_v7`] accepts, from `now` in whole milliseconds
/// and 74 bits of the operating system's CSPRNG (`getrandom::fill`). The
/// startup mirror inserts the policy row with it when there is none
/// (`docs/proposals/mirror-revision-rule.md`, section 3); bootstrap then
/// adopts the row.
pub(crate) fn new_instance_id(now: SystemTime) -> Result<String, InstanceIdError> {
    instance_id_from(now, getrandom::fill)
}

/// `new_instance_id` with the random source passed in (unit tests): the
/// RFC 9562 layout, 48 bits of Unix milliseconds big-endian, version `7`,
/// 12 random bits, the variant `10`, then 62 random bits. The 10 bytes
/// `fill` writes give the random bits; the version and variant overwrite
/// the top bits of bytes 0 and 2.
fn instance_id_from(
    now: SystemTime,
    fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<String, InstanceIdError> {
    let millis = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| InstanceIdError::Clock)?
        .as_millis();
    let millis = u64::try_from(millis)
        .ok()
        .filter(|millis| *millis < 1 << 48)
        .ok_or(InstanceIdError::Clock)?;
    let mut random = [0u8; 10];
    fill(&mut random).map_err(|_| InstanceIdError::SourceFailed)?;
    let mut bytes = [0u8; 16];
    bytes[..6].copy_from_slice(&millis.to_be_bytes()[2..]);
    bytes[6] = 0x70 | (random[0] & 0x0f);
    bytes[7] = random[1];
    bytes[8] = 0x80 | (random[2] & 0x3f);
    bytes[9..].copy_from_slice(&random[3..]);
    let mut id = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            id.push('-');
        }
        id.push_str(&format!("{byte:02x}"));
    }
    Ok(id)
}

/// The checks that run before any statement (see the module docs), in this
/// order: the reserved `admin_id`, the `instance_id`, the recovery key, the
/// credential (its identity derived from the DER key, or, for the test-only
/// `BootstrapRequest`, the string's bounds), the `trust_anchor_ref` and the
/// time.
fn validate(request: &sealed::Fields<'_>) -> Result<RecoveryKey, BootstrapError> {
    if is_reserved_actor_id(request.admin_id) {
        return Err(RegistryError::ReservedActorId.into());
    }
    if !is_lowercase_uuid_v7(request.instance_id) {
        return Err(encode_error(
            "instance ID is not a lowercase hyphenated UUIDv7",
        ));
    }
    // The key by its algorithm's checks; an `ed25519` key only where the
    // `ed25519-recovery` feature is on.
    let recovery_key = request
        .recovery_key_algorithm
        .and_then(|algorithm| RecoveryKey::from_bytes(algorithm, request.recovery_public_key))
        .ok_or_else(|| encode_error("recovery public key is not a valid key of its algorithm"))?;
    match request.credential {
        Credential::Key(der) => {
            derive_public_identity(der)?;
        }
        #[cfg(feature = "test-support")]
        Credential::Identity(public_identity) => {
            if !(1..=MAX_EXACT_STRING).contains(&public_identity.len()) {
                return Err(encode_error("public identity is empty or over 2048 bytes"));
            }
        }
    }
    check_trust_anchor_ref(request.trust_anchor_ref)?;
    // The audit writer's own bound, checked here so that a time it would
    // refuse fails before step 1 rather than after step 3.
    if !in_envelope_years(since_epoch(request.now)?.microseconds) {
        return Err(encode_error(YEAR_OUT_OF_RANGE));
    }
    Ok(recovery_key)
}

/// Locks the policy row, if there is one, and then reads whether bootstrap
/// is closed: [`BootstrapError::AlreadyClosed`], or the stored
/// `instance_id`.
async fn lock_open_policy(
    transaction: &mut Transaction<'_, Postgres>,
) -> Result<Option<String>, BootstrapError> {
    let stored: Option<String> = sqlx::query_scalar(LOCK_POLICY)
        .fetch_optional(&mut **transaction)
        .await?;
    let closed: bool = sqlx::query_scalar(RECOVERY_STATE_EXISTS)
        .fetch_one(&mut **transaction)
        .await?;
    if closed {
        return Err(BootstrapError::AlreadyClosed);
    }
    Ok(stored)
}

/// Step 1: the effective `instance_id`, from the policy row bootstrap
/// adopts or inserts.
async fn claim_policy(
    transaction: &mut Transaction<'_, Postgres>,
    request: &sealed::Fields<'_>,
) -> Result<String, BootstrapError> {
    let stored = match lock_open_policy(transaction).await? {
        Some(stored) => stored,
        None => {
            let inserted: Option<String> = sqlx::query_scalar(INSERT_POLICY)
                .bind(request.instance_id)
                .fetch_optional(&mut **transaction)
                .await?;
            if let Some(inserted) = inserted {
                return Ok(inserted);
            }
            // Another transaction committed a policy row. Under `READ
            // COMMITTED` these statements see it; an older snapshot that
            // misses it cannot tell whether bootstrap is closed: retry.
            lock_open_policy(transaction).await?.ok_or_else(|| {
                BootstrapError::Store(RegistryError::Retry(sqlx::Error::RowNotFound))
            })?
        }
    };
    if stored == request.instance_id {
        Ok(stored)
    } else {
        Err(BootstrapError::InstanceIdMismatch)
    }
}

/// Bootstraps the instance in `transaction` (see the module docs for the
/// steps, the adopt rule and the errors). `request` is an
/// [`InstanceBootstrap`]: the credential's `public_identity` is derived
/// from its DER key, never taken from the caller. Never commits or rolls
/// back the caller's transaction, only its own savepoint: the caller
/// commits on `Ok` and rolls back on `Err`.
pub async fn bootstrap_instance<R: BootstrapInput>(
    transaction: &mut Transaction<'_, Postgres>,
    request: &R,
) -> Result<BootstrapOutcome, BootstrapError> {
    let request = request.bootstrap_fields();
    let recovery_key = validate(&request)?;
    let mut savepoint = transaction.begin().await?;
    match bootstrap_steps(&mut savepoint, &request, &recovery_key).await {
        Ok(outcome) => {
            savepoint.commit().await?;
            Ok(outcome)
        }
        Err(err) => {
            // The caller rolls back on every `Err` anyway; the step's error
            // says more than a failed savepoint rollback would.
            let _ = savepoint.rollback().await;
            Err(err)
        }
    }
}

/// The surface bootstrap names in its WARN lines.
const BOOTSTRAP_SURFACE: &str = "bootstrap";

/// The end of step 1: the signature algorithm policy of the policy row,
/// which step 1 holds `FOR UPDATE` or inserted (with the column's default),
/// so it is read without a lock of its own
/// (`docs/proposals/signature-algorithm-policy.md`, section 2, L3), and the
/// credential key's algorithm checked against it: a `refused` one is
/// [`BootstrapError::AlgorithmRefused`], after a WARN. Returns the policy
/// key of a `flagged` one, which bootstrap logs once it has enrolled the
/// credential; it appends no event for it (bootstrap is one event; that
/// proposal's section 4). The test-only identity string has no key and is
/// checked as the `ed25519` it records.
async fn check_algorithm(
    transaction: &mut Transaction<'_, Postgres>,
    request: &sealed::Fields<'_>,
) -> Result<Option<PolicyKey>, BootstrapError> {
    let algorithm = match request.credential {
        Credential::Key(der) => derive_public_identity(der)?.1,
        #[cfg(feature = "test-support")]
        Credential::Identity(_) => KeyAlgorithm::Ed25519,
    };
    let policy = get_signature_algorithm_policy(&mut **transaction).await?;
    let key = algorithm.policy_key();
    match check_new_use(&policy, BOOTSTRAP_SURFACE, key) {
        Ok(flagged) => Ok(flagged.then_some(key)),
        Err(Refused) => Err(BootstrapError::AlgorithmRefused),
    }
}

/// Steps 1 to 4, in the savepoint of [`bootstrap_instance`].
async fn bootstrap_steps(
    transaction: &mut Transaction<'_, Postgres>,
    request: &sealed::Fields<'_>,
    recovery_key: &RecoveryKey,
) -> Result<BootstrapOutcome, BootstrapError> {
    // Step 1: lock, adopt or insert the policy row, after checking closure.
    let instance_id = claim_policy(transaction, request).await?;
    // Then the signature algorithm policy of that row, which bootstrap
    // holds `FOR UPDATE` or inserted (slice 2).
    let key = check_algorithm(transaction, request).await?;

    // Step 2: the recovery state closes bootstrap, then the key's history
    // row of the first epoch (the state first: see the module docs).
    let recovery = sqlx::query(INSERT_RECOVERY_STATE)
        .bind(&instance_id)
        .bind(recovery_key.encoding())
        .bind(FIRST_RECOVERY_KEY_EPOCH)
        .bind(recovery_key.algorithm().name())
        .fetch_one(&mut **transaction)
        .await
        .map_err(closed_or_store)?;
    let recovery_key_epoch: i64 = recovery.try_get("recovery_key_epoch")?;
    let recovery_revision: i64 = recovery.try_get("revision")?;
    sqlx::query(INSERT_RECOVERY_KEY_HISTORY)
        .bind(recovery_key_epoch)
        .bind(recovery_key.algorithm().name())
        .bind(recovery_key.encoding())
        .execute(&mut **transaction)
        .await?;

    // Step 3: the first security_admin.
    let identity = create_admin_identity(
        &mut **transaction,
        &NewAdminIdentity {
            id: request.admin_id.into(),
            status: Status::Enabled,
            created_at: request.now,
        },
    )
    .await?;
    let credential = match request.credential {
        Credential::Key(der) => {
            create_admin_credential(
                &mut **transaction,
                &NewAdminCredentialKey {
                    id: request.credential_id.into(),
                    admin_id: identity.id.clone(),
                    public_key_der: der.to_vec(),
                    trust_anchor_ref: request.trust_anchor_ref.into(),
                    status: Status::Enabled,
                },
            )
            .await?
        }
        // An identity string has no key, so no algorithm: the test-only
        // input records `ed25519` (see `BootstrapRequest`).
        #[cfg(feature = "test-support")]
        Credential::Identity(public_identity) => {
            insert_admin_credential(
                &mut **transaction,
                &NewAdminCredential {
                    id: request.credential_id.into(),
                    admin_id: identity.id.clone(),
                    public_identity: public_identity.into(),
                    trust_anchor_ref: request.trust_anchor_ref.into(),
                    status: Status::Enabled,
                },
                KeyAlgorithm::Ed25519,
            )
            .await?
        }
    };
    let binding = create_admin_role_binding(
        &mut **transaction,
        &NewAdminRoleBinding {
            id: request.binding_id.into(),
            admin_id: identity.id.clone(),
            role: AdminRole::SecurityAdmin,
            tenant_id: None,
            status: Status::Enabled,
        },
    )
    .await?;

    // Step 4, last: the audit event.
    let audit_event = append_audit_event(
        transaction,
        &NewAuditEvent {
            id: request.audit_event_id.into(),
            tenant_id: None,
            timestamp: request.now,
            actor: AuditActor::Operator(DEPLOYMENT_OPERATOR_ACTOR.into()),
            action: BOOTSTRAP_ACTION.into(),
            object_id: instance_id.clone(),
            previous_revision: None,
            new_revision: Some(recovery_revision),
            outcome: SUCCESS.into(),
        },
    )
    .await?;
    // A flagged key: the WARN only, no event (bootstrap is one event).
    if let Some(key) = key {
        warn_flagged(BOOTSTRAP_SURFACE, &credential.id, key);
    }

    Ok(BootstrapOutcome {
        instance_id,
        admin_id: identity.id,
        credential_id: credential.id,
        binding_id: binding.id,
        audit_event,
        recovery_key_epoch,
    })
}

#[cfg(test)]
mod tests {
    use std::{
        error::Error as _,
        time::{Duration, UNIX_EPOCH},
    };

    use super::*;

    const INSTANCE: &str = "01936f4e-8a2b-7c3d-9e4f-0123456789ab";
    /// A canonically encoded point of large order.
    const KEY: [u8; 32] = [0x11; 32];
    /// The DER `SubjectPublicKeyInfo` of the Ed25519 key [`KEY`].
    const SPKI: [u8; 44] = {
        let mut spki = [0x11; 44];
        let prefix = [
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        let mut index = 0;
        while index < prefix.len() {
            spki[index] = prefix[index];
            index += 1;
        }
        spki
    };

    fn request(instance_id: &str) -> InstanceBootstrap<'_> {
        InstanceBootstrap {
            instance_id,
            admin_id: "adm_first",
            credential_id: "crd_first",
            credential_public_key_der: &SPKI,
            trust_anchor_ref: "deployment/operator-ca",
            binding_id: "rb_first",
            recovery_key_algorithm: RecoveryKeyAlgorithm::Ed25519,
            recovery_public_key: &KEY,
            audit_event_id: "aud_bootstrap",
            now: UNIX_EPOCH + Duration::from_secs(1_790_000_000),
        }
    }

    /// The one message of a recovery key that fails its algorithm's checks.
    const KEY_REFUSED: &str = "recovery public key is not a valid key of its algorithm";

    /// The checks of [`super::validate`] on any bootstrap input.
    fn validate(request: &impl BootstrapInput) -> Result<(), BootstrapError> {
        super::validate(&request.bootstrap_fields()).map(drop)
    }

    #[track_caller]
    fn encode(result: Result<(), BootstrapError>) -> String {
        match result {
            Err(BootstrapError::Store(RegistryError::Other(sqlx::Error::Encode(err)))) => {
                err.to_string()
            }
            other => panic!("expected an encode error: {other:?}"),
        }
    }

    #[test]
    fn only_lowercase_hyphenated_uuid_v7_is_an_instance_id() {
        for id in [
            INSTANCE,
            "00000000-0000-7000-8000-000000000000",
            "ffffffff-ffff-7fff-bfff-ffffffffffff",
            "01936f4e-8a2b-7c3d-8e4f-0123456789ab",
            "01936f4e-8a2b-7c3d-ae4f-0123456789ab",
            "01936f4e-8a2b-7c3d-be4f-0123456789ab",
        ] {
            assert!(is_lowercase_uuid_v7(id), "{id}");
            assert!(validate(&request(id)).is_ok(), "{id}");
        }
        for id in [
            "",
            // Upper case.
            "01936F4E-8A2B-7C3D-9E4F-0123456789AB",
            "01936f4e-8a2b-7c3d-9e4f-0123456789aB",
            // Versions 4, 6 and 8.
            "01936f4e-8a2b-4c3d-9e4f-0123456789ab",
            "01936f4e-8a2b-6c3d-9e4f-0123456789ab",
            "01936f4e-8a2b-8c3d-9e4f-0123456789ab",
            // Variants NCS, Microsoft and reserved.
            "01936f4e-8a2b-7c3d-7e4f-0123456789ab",
            "01936f4e-8a2b-7c3d-0e4f-0123456789ab",
            "01936f4e-8a2b-7c3d-ce4f-0123456789ab",
            "01936f4e-8a2b-7c3d-fe4f-0123456789ab",
            // Nil and max.
            "00000000-0000-0000-0000-000000000000",
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
            // Layout.
            "01936f4e8a2b7c3d9e4f0123456789ab",
            "{01936f4e-8a2b-7c3d-9e4f-0123456789ab}",
            "urn:uuid:01936f4e-8a2b-7c3d-9e4f-0123456789ab",
            "01936f4e-8a2b-7c3d-9e4f-0123456789a",
            "01936f4e-8a2b-7c3d-9e4f-0123456789abc",
            "01936f4e-8a2b-7c3d-9e4f_0123456789ab",
            "01936f4e8-a2b-7c3d-9e4f-0123456789ab",
            " 01936f4e-8a2b-7c3d-9e4f-0123456789a",
            "01936f4e-8a2b-7c3d-9e4f-0123456789ag",
            "01936f4e-8a2b-7c3d-9e4f-01234567\u{e9}ab",
        ] {
            assert!(!is_lowercase_uuid_v7(id), "{id}");
            assert_eq!(
                encode(validate(&request(id))),
                "instance ID is not a lowercase hyphenated UUIDv7",
                "{id}"
            );
        }
    }

    fn filled(byte: u8) -> impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error> {
        move |bytes: &mut [u8]| {
            bytes.fill(byte);
            Ok(())
        }
    }

    /// The generator's layout, with the clock and the random source
    /// injected: the milliseconds big-endian first, then the version over
    /// the top of the first random byte and the variant over the top of
    /// the third, the rest random.
    #[test]
    fn a_generated_instance_id_is_a_lowercase_uuid_v7_of_the_clock() {
        let now = UNIX_EPOCH + Duration::from_millis(0x0193_6f4e_8a2b);
        let ones = instance_id_from(now, filled(0xff)).unwrap();
        assert_eq!(ones, "01936f4e-8a2b-7fff-bfff-ffffffffffff");
        let zeros = instance_id_from(now, filled(0x00)).unwrap();
        assert_eq!(zeros, "01936f4e-8a2b-7000-8000-000000000000");
        let counting = instance_id_from(now, |bytes: &mut [u8]| {
            assert_eq!(bytes.len(), 10);
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = 0x10 * u8::try_from(index).unwrap() + 0x0a;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(counting, "01936f4e-8a2b-7a1a-aa3a-4a5a6a7a8a9a");
        for id in [&ones, &zeros, &counting] {
            assert!(is_lowercase_uuid_v7(id), "{id}");
        }
        // Sub-millisecond time is dropped; the epoch and the last
        // millisecond of the 48-bit range are valid.
        assert_eq!(
            instance_id_from(now + Duration::from_micros(999), filled(0)).unwrap(),
            zeros
        );
        assert_eq!(
            instance_id_from(UNIX_EPOCH, filled(0)).unwrap(),
            "00000000-0000-7000-8000-000000000000"
        );
        let last = UNIX_EPOCH + Duration::from_millis((1 << 48) - 1);
        assert_eq!(
            instance_id_from(last, filled(0xff)).unwrap(),
            "ffffffff-ffff-7fff-bfff-ffffffffffff"
        );
    }

    /// IDs of later milliseconds sort after earlier ones, whatever their
    /// random bits; the production source gives distinct IDs.
    #[test]
    fn instance_ids_follow_the_clock_in_milliseconds() {
        let now = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
        let earlier = instance_id_from(now, filled(0xff)).unwrap();
        let later = instance_id_from(now + Duration::from_millis(1), filled(0x00)).unwrap();
        assert!(earlier < later, "{earlier} {later}");
        let first = new_instance_id(now).unwrap();
        let second = new_instance_id(now).unwrap();
        assert!(is_lowercase_uuid_v7(&first), "{first}");
        assert_ne!(first, second);
        assert_eq!(first[..13], second[..13]);
        assert_eq!(&first[..13], &earlier[..13]);
    }

    /// A clock before 1970 or past the 48-bit range, or a failed random
    /// source, gives no ID; the error text carries no value.
    #[test]
    fn no_instance_id_without_a_clock_in_range_or_a_random_source() {
        assert_eq!(
            instance_id_from(UNIX_EPOCH - Duration::from_millis(1), filled(0)),
            Err(InstanceIdError::Clock)
        );
        assert_eq!(
            instance_id_from(UNIX_EPOCH + Duration::from_millis(1 << 48), filled(0)),
            Err(InstanceIdError::Clock)
        );
        let failing = |_: &mut [u8]| Err(getrandom::Error::UNEXPECTED);
        assert_eq!(
            instance_id_from(UNIX_EPOCH, failing),
            Err(InstanceIdError::SourceFailed)
        );
        assert_eq!(
            InstanceIdError::Clock.to_string(),
            "the clock is outside the range of a UUIDv7 timestamp"
        );
        assert_eq!(
            InstanceIdError::SourceFailed.to_string(),
            "the operating system's random source failed"
        );
    }

    #[test]
    fn the_recovery_key_is_exactly_32_bytes() {
        for length in [0, 1, 31, 33, 64, 2695, 8192] {
            let key = vec![1; length];
            let mut bad = request(INSTANCE);
            bad.recovery_public_key = &key;
            assert_eq!(encode(validate(&bad)), KEY_REFUSED, "{length}");
        }
        assert!(validate(&request(INSTANCE)).is_ok());
        assert_eq!(RECOVERY_PUBLIC_KEY_LENGTH, 32);
    }

    /// The algorithm is the caller's, never inferred: an Ed25519 key stated
    /// as a pair is refused.
    #[test]
    fn the_recovery_key_is_checked_by_the_stated_algorithm() {
        let mut bad = request(INSTANCE);
        bad.recovery_key_algorithm = RecoveryKeyAlgorithm::MlDsa87P384;
        assert_eq!(encode(validate(&bad)), KEY_REFUSED);
    }

    /// The enrollment checks of the recovery module, "Keys": 32 bytes that
    /// are no point, a non-canonical encoding, or a small-order point are
    /// refused, with one message.
    #[test]
    fn the_recovery_key_is_a_canonical_point_of_large_order() {
        let mut identity_p_plus_1 = [0xff; 32];
        identity_p_plus_1[0] = 0xee;
        identity_p_plus_1[31] = 0x7f;
        let mut large_p_plus_3 = identity_p_plus_1;
        large_p_plus_3[0] = 0xf0;
        let mut identity = [0; 32];
        identity[0] = 1;
        for key in [
            [7; 32],
            [0; 32],
            identity,
            identity_p_plus_1,
            large_p_plus_3,
        ] {
            let mut bad = request(INSTANCE);
            bad.recovery_public_key = &key;
            assert_eq!(encode(validate(&bad)), KEY_REFUSED, "{key:?}");
        }
    }

    /// The credential key is a DER `SubjectPublicKeyInfo` the identity
    /// derivation accepts; a refusal wraps its [`IdentityError`], after the
    /// recovery key's check and before the trust anchor's.
    #[test]
    fn the_credential_key_is_an_accepted_der_spki() {
        use crate::identity::IdentityError;
        let mut small_order = SPKI;
        small_order[12..].copy_from_slice(&[0; 32]);
        small_order[12] = 1;
        let mut long_length = vec![0x30, 0x81, 0x2a];
        long_length.extend_from_slice(&SPKI[2..]);
        // The raw key in an OCTET STRING: DER, but not a SubjectPublicKeyInfo.
        let mut octets = vec![0x04, 0x20];
        octets.extend_from_slice(&SPKI[12..]);
        for (key, expected) in [
            (&[][..], IdentityError::Empty),
            (&SPKI[..43], IdentityError::Truncated),
            (&long_length[..], IdentityError::NotDer),
            (&small_order[..], IdentityError::UnsupportedKey),
            (&octets[..], IdentityError::NotSpki),
        ] {
            let mut bad = request(INSTANCE);
            bad.credential_public_key_der = key;
            match validate(&bad) {
                Err(BootstrapError::Store(RegistryError::Other(sqlx::Error::Encode(err)))) => {
                    assert_eq!(
                        err.downcast_ref::<IdentityError>(),
                        Some(&expected),
                        "{key:?}"
                    );
                }
                other => panic!("{key:?}: {other:?}"),
            }
            // The recovery key is checked first, the trust anchor after.
            let mut both = bad;
            both.recovery_public_key = &[];
            assert_eq!(encode(validate(&both)), KEY_REFUSED);
            both = bad;
            both.trust_anchor_ref = "";
            assert!(
                matches!(
                    validate(&both),
                    Err(BootstrapError::Store(RegistryError::Other(sqlx::Error::Encode(ref err))))
                        if err.downcast_ref::<IdentityError>() == Some(&expected)
                ),
                "{key:?}"
            );
        }
    }

    /// The trust anchor goes through the registry's one format check.
    #[test]
    fn the_trust_anchor_is_checked_with_the_shared_validator() {
        let long = "k".repeat(2049);
        let longest = "k".repeat(2048);
        for anchor in [
            "",
            &long[..],
            "operator ca",
            "operator\tca",
            "ca\u{85}",
            "ca\0",
        ] {
            let mut bad = request(INSTANCE);
            bad.trust_anchor_ref = anchor;
            assert!(!super::super::is_valid_trust_anchor_ref(anchor));
            assert_eq!(
                encode(validate(&bad)),
                super::super::operator::TRUST_ANCHOR_REF_REFUSED,
                "{anchor:?}"
            );
        }
        for anchor in [&longest[..], "a", "ca\u{a0}\u{2028}"] {
            let mut good = request(INSTANCE);
            good.trust_anchor_ref = anchor;
            assert!(validate(&good).is_ok(), "{anchor:?}");
        }
    }

    /// The test-only input keeps its identity string as given, bounded
    /// only, and its other values are checked as the production input's.
    #[cfg(feature = "test-support")]
    #[test]
    fn the_test_only_request_takes_a_bounded_identity_string() {
        let given = |public_identity, trust_anchor_ref| BootstrapRequest {
            instance_id: INSTANCE,
            admin_id: "adm_first",
            credential_id: "crd_first",
            public_identity,
            trust_anchor_ref,
            binding_id: "rb_first",
            recovery_public_key: &KEY,
            audit_event_id: "aud_bootstrap",
            now: UNIX_EPOCH + Duration::from_secs(1_790_000_000),
        };
        let long = "k".repeat(2049);
        let longest = "k".repeat(2048);
        for public_identity in [" Not Canonical ", "spki-sha256:first", &longest[..]] {
            assert!(validate(&given(public_identity, "ca")).is_ok());
        }
        for public_identity in ["", &long[..]] {
            assert_eq!(
                encode(validate(&given(public_identity, "ca"))),
                "public identity is empty or over 2048 bytes"
            );
        }
        assert_eq!(
            encode(validate(&given("spki-sha256:first", "operator ca"))),
            super::super::operator::TRUST_ANCHOR_REF_REFUSED
        );
    }

    #[test]
    fn a_reserved_admin_id_is_checked_first() {
        for id in [DEPLOYMENT_OPERATOR_ACTOR, "recovery_key:", "recovery_key:1"] {
            let mut reserved = request("not-a-uuid");
            reserved.admin_id = id;
            reserved.recovery_public_key = &[];
            assert!(
                matches!(
                    validate(&reserved),
                    Err(BootstrapError::Store(RegistryError::ReservedActorId))
                ),
                "{id}"
            );
        }
        let mut lookalike = request(INSTANCE);
        lookalike.admin_id = "Deployment_Operator";
        assert!(validate(&lookalike).is_ok());
    }

    #[test]
    fn a_time_outside_the_range_is_an_encode_error() {
        let mut far = request(INSTANCE);
        far.now = UNIX_EPOCH + Duration::from_micros(u64::try_from(i64::MAX).unwrap());
        assert_eq!(encode(validate(&far)), "timestamp out of range");
    }

    /// The audit writer's years, `0000-01-01T00:00:00.000000Z` to
    /// `9999-12-31T23:59:59.999999Z`, after truncation to the microsecond.
    #[test]
    fn only_the_audit_years_are_accepted() {
        const EARLIEST: u64 = 62_167_219_200_000_000;
        const LATEST: u64 = 253_402_300_799_999_999;
        let at = |time| {
            let mut timed = request(INSTANCE);
            timed.now = time;
            validate(&timed)
        };
        for time in [
            UNIX_EPOCH - Duration::from_micros(EARLIEST),
            UNIX_EPOCH + Duration::from_micros(LATEST),
            UNIX_EPOCH + Duration::from_micros(LATEST) + Duration::from_nanos(999),
        ] {
            assert!(at(time).is_ok(), "{time:?}");
        }
        for time in [
            UNIX_EPOCH - Duration::from_micros(EARLIEST + 1),
            UNIX_EPOCH - Duration::from_micros(EARLIEST) - Duration::from_nanos(1),
            UNIX_EPOCH + Duration::from_micros(LATEST + 1),
            // Inside the 0007 range, past the year 9999.
            UNIX_EPOCH + Duration::from_secs(253_402_300_800 * 2),
        ] {
            assert_eq!(
                encode(at(time)),
                "audit timestamp outside the years 0000 to 9999",
                "{time:?}"
            );
        }
    }

    #[test]
    fn the_closed_outcomes_carry_no_detail() {
        let closed = BootstrapError::AlreadyClosed;
        assert_eq!(closed.to_string(), "bootstrap is already closed");
        assert_eq!(format!("{closed:?}"), "AlreadyClosed");
        assert!(closed.source().is_none());
        let mismatch = BootstrapError::InstanceIdMismatch;
        assert_eq!(
            mismatch.to_string(),
            "the instance security policy holds another instance ID; bootstrap is still open"
        );
        assert_eq!(format!("{mismatch:?}"), "InstanceIdMismatch");
        assert!(mismatch.source().is_none());
        let store = BootstrapError::from(sqlx::Error::PoolClosed);
        assert_eq!(
            store.to_string(),
            "bootstrap failed: registry database error"
        );
        assert_eq!(format!("{store:?}"), "Store(Other { sqlstate: None, .. })");
        assert!(store.source().is_some());
    }

    #[test]
    fn only_the_recovery_state_keys_close_bootstrap() {
        assert_eq!(
            CLOSING_KEYS,
            ["recovery_state_pkey", "recovery_state_single_row"]
        );
        assert!(matches!(
            closed_or_store(sqlx::Error::PoolClosed),
            BootstrapError::Store(RegistryError::Other(_))
        ));
    }

    #[test]
    fn the_statements_close_bootstrap_at_the_first_epoch() {
        assert!(INSERT_RECOVERY_STATE.contains("VALUES ($1, true, $2, $3, $4)"));
        assert!(INSERT_RECOVERY_KEY_HISTORY.contains("VALUES ($1, $2, $3)"));
        // No conflict target: any unique key, and only `INSERT` needed.
        assert!(
            INSERT_POLICY.ends_with("VALUES ($1) ON CONFLICT DO NOTHING RETURNING instance_id")
        );
        assert_eq!(FIRST_RECOVERY_KEY_EPOCH, 1);
        assert_eq!(BOOTSTRAP_ACTION, "recovery_state.create");
        assert!(super::super::is_audit_action(BOOTSTRAP_ACTION));
        for sql in [
            LOCK_POLICY,
            RECOVERY_STATE_EXISTS,
            INSERT_POLICY,
            INSERT_RECOVERY_STATE,
        ] {
            assert!(!sql.contains("now()"), "{sql}");
            assert!(!sql.contains(';'), "{sql}");
        }
    }
}
