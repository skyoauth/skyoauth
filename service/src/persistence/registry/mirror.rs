//! The startup mirror of deployment configuration into the instance
//! security policy row (identity-registry IR-053; S8;
//! `docs/proposals/mirror-revision-rule.md`, sections 3, 4 and 6, decisions
//! O3, O4 and O7).
//!
//! `single_actor_mode`, the audit sink and the signature algorithm policy
//! (`docs/proposals/signature-algorithm-policy.md`, section 3) are
//! deployment configuration: set at install, read-only online, applied at
//! restart and audited. The row mirrors four columns: `single_actor_mode`,
//! `audit_sink_config_digest`, `audit_sink_validated_at` and
//! `signature_algorithm_policy`. This module is their only writer; it
//! never writes an operator-owned column
//! (`instance_id`, `widening_second_approver`, any column added later) and
//! never moves the row's `revision`, so no pending toggle goes stale
//! because of it (the `0002` trigger `skyoauth_check_policy_revision()`
//! refuses a mirrored change that bumps the revision, and one that also
//! changes an operator-owned column).
//!
//! # The write at start: [`sync_with_algorithms`]
//!
//! One transaction on the runtime pool, begun `READ COMMITTED` whatever
//! the connection's default, committed after the server bound its listener
//! and before it serves (a start that cannot listen writes nothing), with
//! `lock_timeout` and `statement_timeout` set to the caller's bound:
//!
//! 1. Lock the row `FOR NO KEY UPDATE` (the lock the toggle and its approve
//!    take; a trust write's `FOR SHARE` waits for it, as it waits for any
//!    write of the row).
//! 2. No row: insert it at revision 1 with a new lowercase UUIDv7
//!    `instance_id` (IR-057), the configured `single_actor_mode`, digest
//!    and signature algorithm policy, `audit_sink_validated_at` `NULL` and
//!    `widening_second_approver` at its default, `false`, with
//!    `INSERT ... ON CONFLICT DO NOTHING`; append
//!    `instance_security_policy.create`. Bootstrap later adopts the row.
//!    An insert that returns no row lost a race to another inserter
//!    (another replica, or bootstrap); the mirror then locks that row and
//!    goes on as in step 3. A new row widens nothing, so W1 (below) does
//!    not apply to it.
//! 3. A row: read its signature algorithm policy (a text
//!    [`AlgorithmPolicy::parse_canonical`] refuses is
//!    [`MirrorError::UnreadableAlgorithmPolicy`]: fail closed) and apply W1
//!    (below), which may refuse before any write. Then compare the mirrored
//!    columns with the configuration, the policy on the keys this release
//!    knows. Nothing differs: no `UPDATE`, no event. Otherwise one `UPDATE`
//!    of the mirrored columns: `single_actor_mode`, the digest and the
//!    policy take the configured values, the policy keeping the row's
//!    entries for unknown keys, and a changed digest always goes in
//!    with `audit_sink_validated_at` `NULL` (the validation of the new
//!    configuration runs in the background after the server listens, and
//!    `record_validation` writes its time). The revision stays.
//! 4. Append the events, after the row write, taking the audit head last:
//!    `instance_security_policy.change_sink` when a sink column changed,
//!    then `instance_security_policy.mirror` when `single_actor_mode`
//!    changed, then `instance_security_policy.change_algorithms` when the
//!    signature algorithm policy changed (O3: one event per concern, in
//!    that order; the algorithm proposal's pick).
//!
//! # A widening of the signature algorithm policy (W1)
//!
//! The user's ruling of 2026-12-04 (U3) on
//! `docs/proposals/signature-algorithm-policy.md`, section 3: a start whose
//! configured policy moves a key out of `refused` to `flagged` or
//! `allowed`, or out of `blocked` to any other state, against the locked
//! row ([`AlgorithmPolicy::widened_keys`]) is refused,
//! [`MirrorError::WideningNotAcknowledged`], before any write, unless the
//! configured acknowledgement
//! (`SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING`) is, byte for
//! byte, [`acknowledgement_of_texts`]`(event, from, to)`: `<event>` the ID of the
//! instance's latest `instance_security_policy.change_algorithms` event
//! (the highest `sequence`, never a timestamp; `initial` while there is
//! none), `<from>` the row's text and `<to>` the text the start would write
//! (the configured policy with the row's unknown entries), the event and the
//! row read in this transaction under the row lock. Each applied
//! change appends a new event, so an acknowledgement passes one start and
//! never again, and `initial` only before the first change. The refusal
//! carries the acknowledgement that would pass, since no served API reads
//! audit events. A start that widens nothing ignores an acknowledgement
//! ([`Acknowledgement::Ignored`]); the server logs whether it matched. The
//! change's event, like every mirror event, has actor `system`. This gate
//! is a departure from the mirror proposal ("Clearing a sink is not a
//! widening"), taken by the user with W1; it gates only this column.
//!
//! An unbuildable sink configuration (a partial or invalid
//! `SKYOAUTH_AUDIT_SINK_*` setting) is mirrored as no sink: digest and
//! validation time `NULL` (IR-053: such a sink is not configured).
//!
//! # The validation time: `record_validation`
//!
//! The second step of the sink's two-step write (O4). The server validates
//! the sink after the mirror committed, in the background, and records the
//! result through this function, which writes only under the digest it was
//! given: the `UPDATE` carries `audit_sink_config_digest = $digest` in its
//! `WHERE`, under the row lock, so a result for a digest the row no longer
//! holds (another replica's restart changed it) writes nothing. A pass
//! writes the validation time only where the stored time is `NULL` (no
//! refresh of an unchanged digest that validates again); a failure sets a
//! stored time to `NULL`, so a sink "present but failed validation" reads
//! as not configured (IR-053). Each write appends one `change_sink` event,
//! with the outcome [`VALIDATED`] for a written time and
//! [`VALIDATION_CLEARED`] for a cleared one.
//!
//! # Events
//!
//! Section 6 of the proposal: actor `{"type": "system", "id": "system"}`
//! (IR-058), no tenant, `object_id` the `instance_id`, `previous_revision`
//! and `new_revision` both the row's unchanged revision (O3), outcome
//! `success`; the create event has no previous revision and new revision
//! one. The `change_sink` events of `record_validation` carry their own
//! outcomes (D6d of `docs/proposals/audit-sink-forwarder.md`), so a
//! `change_sink` event with outcome `success` is the mirror's digest
//! change, the sink-changed record of IR-053 that the forwarder's handover
//! starts the new sink's stream with.
//!
//! # Replicas
//!
//! The last startup wins (O7(b)); there is no fencing, except that a
//! widening of the signature algorithm policy needs its acknowledgement
//! (W1), so a replica configured wider than the row fails closed. Every
//! change is audited, and the server logs one line naming the changed
//! columns, never a digest (the signature algorithm policy, which is not
//! secret, with its old and new canonical text). The events say which
//! column changed, not which way (no event carries the values; a
//! `change_sink` event's outcome tells only a digest change from a
//! recorded validation), so the log line and the row are the record of the
//! direction. A replica that runs with another sink configuration sees
//! `audit_sink.digest_mismatch` from its forwarder, and one still
//! configured with a sink after a start that mirrored none sees
//! `audit_sink.not_mirrored`.

use std::{
    ffi::{OsStr, OsString},
    fmt,
    time::Duration,
    time::SystemTime,
};

use sqlx::{Connection as _, PgConnection, PgPool, Postgres, Transaction, pool::PoolConnection};

use super::{
    AuditActor, InstanceSecurityPolicy, NewAuditEvent, RegistryError, append_audit_event,
    bootstrap::{InstanceIdError, new_instance_id},
    instance::policy_columns,
    lock_instance_security_policy, micros,
    model::since_epoch,
};
use crate::{
    algorithm_policy::{AlgorithmPolicy, PolicyKey, acknowledgement_of_texts, unknown_keys},
    ids::{IdError, IdGenerator, IdKind},
    persistence::{ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR, SIGNATURE_ALGORITHMS_VAR},
};

/// The audit action of a mirrored change of a sink column.
pub const CHANGE_SINK: &str = "instance_security_policy.change_sink";
/// The audit action of a mirrored change of `single_actor_mode`.
pub const MIRROR: &str = "instance_security_policy.mirror";
/// The audit action of a mirrored change of `signature_algorithm_policy`.
pub const CHANGE_ALGORITHMS: &str = "instance_security_policy.change_algorithms";
/// The audit action of the row's insert by the mirror.
pub const CREATE: &str = "instance_security_policy.create";

/// The outcome of every event of the write at start (inferred, as the
/// other events). The audit sink's handover (D6d) finds the mirror's
/// digest change by it: a `change_sink` event with this outcome.
pub(crate) const OUTCOME: &str = "success";

/// The outcome of the `change_sink` event of a passed validation that
/// `record_validation` wrote, apart from the mirror's own (D6d).
pub const VALIDATED: &str = "validated";

/// The outcome of the `change_sink` event of a failed validation that
/// `record_validation` cleared, apart from the mirror's own (D6d).
pub const VALIDATION_CLEARED: &str = "validation_cleared";

/// The insert of a missing row: `$1` the `instance_id`, `$2`
/// `single_actor_mode`, `$3` the digest, `$4` the signature algorithm
/// policy's canonical text. `widening_second_approver` and `revision` take
/// their defaults; `audit_sink_validated_at` is `NULL`.
const INSERT: &str = concat!(
    "INSERT INTO instance_security_policy \
     (instance_id, single_actor_mode, audit_sink_config_digest, signature_algorithm_policy) \
     VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING RETURNING ",
    policy_columns!()
);

/// The mirrored columns' update: `$1` the `instance_id`, `$2`
/// `single_actor_mode`, `$3` the digest, `$4` the signature algorithm
/// policy's canonical text, with the row's entries for keys this release
/// does not know. A changed digest clears the validation time. No
/// operator-owned column and no `revision`.
const UPDATE: &str = concat!(
    "UPDATE instance_security_policy SET single_actor_mode = $2, \
     audit_sink_config_digest = $3, \
     audit_sink_validated_at = CASE WHEN audit_sink_config_digest IS DISTINCT FROM $3 \
     THEN NULL ELSE audit_sink_validated_at END, \
     signature_algorithm_policy = $4 \
     WHERE instance_id = $1 RETURNING ",
    policy_columns!()
);

/// The locked row's `signature_algorithm_policy` (`$1` the `instance_id`),
/// read apart from [`InstanceSecurityPolicy`], which does not carry it.
const SELECT_ALGORITHMS: &str =
    "SELECT signature_algorithm_policy FROM instance_security_policy WHERE instance_id = $1";

/// The ID of the latest `change_algorithms` event of the instance `$2`
/// (`$1` the action), by `sequence`: the `<event>` of W1's
/// acknowledgement. Instance-scope events have no tenant. Its filter and
/// order are those of the `0002` partial index
/// `audit_event_instance_action_object_id_sequence_idx`
/// (`(action, object_id, sequence DESC) WHERE tenant_id IS NULL`), so it
/// reads one index entry, not the instance's whole history, under the
/// row lock.
pub(super) const LATEST_CHANGE_ALGORITHMS: &str = "SELECT id FROM audit_event \
     WHERE tenant_id IS NULL AND action = $1 AND object_id = $2 \
     ORDER BY sequence DESC LIMIT 1";

/// A passed validation: `$1` the `instance_id`, `$2` the digest validated,
/// `$3` the validation time since the epoch. Only under that digest, and
/// only over a `NULL` time.
const RECORD_PASSED: &str = concat!(
    "UPDATE instance_security_policy \
     SET audit_sink_validated_at = timestamptz 'epoch' + $3::interval \
     WHERE instance_id = $1 AND audit_sink_config_digest = $2 \
     AND audit_sink_validated_at IS NULL RETURNING ",
    policy_columns!()
);

/// A failed validation: `$1` the `instance_id`, `$2` the digest. Only under
/// that digest, and only over a stored time.
const RECORD_FAILED: &str = concat!(
    "UPDATE instance_security_policy SET audit_sink_validated_at = NULL \
     WHERE instance_id = $1 AND audit_sink_config_digest = $2 \
     AND audit_sink_validated_at IS NOT NULL RETURNING ",
    policy_columns!()
);

/// Every transaction of [`sync_with_algorithms`] and `record_validation`,
/// explicitly: under a `REPEATABLE READ` default
/// (`default_transaction_isolation` set on the role or the database), a
/// mirror whose insert lost to another inserter
/// would fail with `40001` instead of locking the committed row, and a
/// record that waited for the row's lock would fail the same way.
const BEGIN: &str = "BEGIN ISOLATION LEVEL READ COMMITTED";

/// The transaction's `lock_timeout` and `statement_timeout`, both `$1`.
pub(super) const SET_TIMEOUTS: &str = "SELECT set_config('lock_timeout', $1, true), \
     set_config('statement_timeout', $1, true)";

/// The audit sink as the deployment configures it, for the mirror.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MirroredSink {
    /// No sink, or a partial or invalid configuration: the row holds no
    /// digest and no validation time.
    Absent,
    /// A sink whose configuration digest is `digest`
    /// ([`SinkConfig::digest`](crate::audit_sink::SinkConfig::digest)).
    Configured { digest: [u8; 32] },
}

impl MirroredSink {
    fn digest(&self) -> Option<&[u8; 32]> {
        match self {
            Self::Absent => None,
            Self::Configured { digest } => Some(digest),
        }
    }
}

impl fmt::Debug for MirroredSink {
    /// Never the digest.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Absent => "Absent",
            Self::Configured { .. } => "Configured",
        })
    }
}

/// The deployment configuration the row mirrors, but the signature
/// algorithm policy, which [`ConfiguredAlgorithms`] carries (so a test
/// caller of the legacy `sync`, which names no policy, keeps its build: it
/// mirrors the default).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deployment {
    /// `SKYOAUTH_SINGLE_ACTOR_MODE`.
    pub single_actor_mode: bool,
    pub sink: MirroredSink,
}

/// The signature algorithm policy as the deployment configures it, with
/// its widening acknowledgement (W1, see the module docs). The default is
/// a deployment that sets neither variable: every key `allowed`, no
/// acknowledgement. `Debug` shows the policy and whether an
/// acknowledgement is set, never its value.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ConfiguredAlgorithms {
    /// `SKYOAUTH_SIGNATURE_ALGORITHMS`, parsed.
    pub policy: AlgorithmPolicy,
    /// `SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING`, as given
    /// (unset or empty: `None`); compared byte for byte.
    pub acknowledge_widening: Option<OsString>,
}

impl fmt::Debug for ConfiguredAlgorithms {
    /// Never the acknowledgement's value.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfiguredAlgorithms")
            .field("policy", &self.policy)
            .field(
                "acknowledge_widening",
                &self.acknowledge_widening.as_ref().map(|_| "<set>"),
            )
            .finish()
    }
}

/// What became of the configured widening acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acknowledgement {
    /// None was configured.
    NotSet,
    /// It named exactly the widening this start applied.
    Applied,
    /// One was configured, but this start widened nothing (a narrowing,
    /// no change, or a new row), so it was ignored.
    Ignored,
}

/// What the mirror did to the columns other than the signature algorithm
/// policy ([`SyncOutcome::mirror`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorOutcome {
    /// The row's `instance_id`; generated when the row was created.
    pub instance_id: String,
    /// The row's revision, which the mirror never moves.
    pub revision: i64,
    /// The mirror inserted the row.
    pub created: bool,
    /// An existing row's `single_actor_mode` changed.
    pub single_actor_mode_changed: bool,
    /// An existing row's `audit_sink_config_digest` changed.
    pub digest_changed: bool,
    /// A changed digest cleared a stored `audit_sink_validated_at`.
    pub validated_at_cleared: bool,
}

impl MirrorOutcome {
    /// The mirrored columns the write changed in an existing row, in table
    /// order, but `signature_algorithm_policy` ([`SyncOutcome`] names it);
    /// empty when it wrote nothing or created the row.
    pub fn changed_columns(&self) -> Vec<&'static str> {
        [
            (self.single_actor_mode_changed, "single_actor_mode"),
            (self.digest_changed, "audit_sink_config_digest"),
            (self.validated_at_cleared, "audit_sink_validated_at"),
        ]
        .into_iter()
        .filter_map(|(changed, column)| changed.then_some(column))
        .collect()
    }
}

/// What [`sync_with_algorithms`] did: the [`MirrorOutcome`] of the other
/// mirrored columns, which the test-only `sync` returns alone, and what
/// became of the signature algorithm policy and its acknowledgement (kept
/// apart, so [`MirrorOutcome`] keeps its shape for the callers of `sync`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncOutcome {
    pub mirror: MirrorOutcome,
    /// An existing row's `signature_algorithm_policy` changed: the policy
    /// it held before (the row now holds the configured one).
    pub algorithms_changed_from: Option<AlgorithmPolicy>,
    /// The keys an existing row's policy holds that this release does not
    /// know, so does not enforce; the row keeps them.
    pub unknown_algorithm_keys: Vec<String>,
    /// What became of the widening acknowledgement.
    pub acknowledgement: Acknowledgement,
}

impl SyncOutcome {
    /// The mirrored columns the write changed in an existing row, in table
    /// order; empty when it wrote nothing or created the row.
    pub fn changed_columns(&self) -> Vec<&'static str> {
        let mut columns = self.mirror.changed_columns();
        if self.algorithms_changed_from.is_some() {
            columns.push("signature_algorithm_policy");
        }
        columns
    }
}

/// Why the mirror wrote nothing. `Display` and `Debug` carry no value from
/// the configuration or the row (a [`RegistryError`] names at most a
/// constraint or a SQLSTATE), except the signature algorithm policy's
/// canonical texts and an event ID in
/// [`MirrorError::WideningNotAcknowledged`]: a policy is not secret, and the
/// refusal must say which acknowledgement would pass (W1).
#[derive(Debug)]
#[non_exhaustive]
pub enum MirrorError {
    /// A statement failed (the transaction is rolled back).
    Store(RegistryError),
    /// No `instance_id` could be generated for a new row.
    InstanceId(InstanceIdError),
    /// No audit event ID could be generated.
    Id(IdError),
    /// [`AlgorithmPolicy::parse_canonical`] refuses the row's
    /// `signature_algorithm_policy` (a first-release key missing, or a text
    /// its dropped `CHECK` would not admit): the row is read as no policy,
    /// never as every key `allowed`, and the start refuses.
    UnreadableAlgorithmPolicy,
    /// The configured signature algorithm policy widens `keys` against the
    /// row and the configured acknowledgement is not exactly
    /// `acknowledgement`, the one that would pass (W1). Nothing is written.
    WideningNotAcknowledged {
        keys: Vec<PolicyKey>,
        acknowledgement: String,
    },
}

impl fmt::Display for MirrorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(f, "the policy mirror's write failed: {error}"),
            Self::InstanceId(error) => {
                write!(f, "the policy mirror has no instance ID: {error}")
            }
            Self::Id(error) => write!(f, "the policy mirror has no event ID: {error}"),
            Self::UnreadableAlgorithmPolicy => f.write_str(
                "the row's signature_algorithm_policy is not a canonical policy text, so the \
                 row holds no signature algorithm policy",
            ),
            Self::WideningNotAcknowledged {
                keys,
                acknowledgement,
            } => {
                let keys: Vec<&str> = keys.iter().map(|key| key.name()).collect();
                write!(
                    f,
                    "{SIGNATURE_ALGORITHMS_VAR} widens {} against the row, where refused or \
                     blocked, and {ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR} does not acknowledge \
                     this change; \
                     to apply it once, set {ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR} to exactly \
                     {acknowledgement}",
                    keys.join(",")
                )
            }
        }
    }
}

impl std::error::Error for MirrorError {}

impl From<RegistryError> for MirrorError {
    fn from(error: RegistryError) -> Self {
        Self::Store(error)
    }
}

impl From<sqlx::Error> for MirrorError {
    fn from(error: sqlx::Error) -> Self {
        Self::Store(error.into())
    }
}

impl From<IdError> for MirrorError {
    fn from(error: IdError) -> Self {
        Self::Id(error)
    }
}

/// Mirrors `deployment` with the default signature algorithm policy (every
/// key `allowed`, no acknowledgement: a deployment that sets neither
/// variable) into the policy row: [`sync_with_algorithms`] with
/// [`ConfiguredAlgorithms::default`], returning its [`SyncOutcome::mirror`].
///
/// **For tests only**, so compiled only with the `test-support` feature,
/// which only test targets turn on (the A48 scenario and this package's
/// tests call it). The server calls [`sync_with_algorithms`] with the
/// configured policy. Called in production, `sync` would mirror the
/// default whatever the deployment configures: a `flagged` key in the row
/// would become `allowed`, clearing the flag with no acknowledgement (only
/// a move out of `refused` needs one).
///
/// # Errors
///
/// As [`sync_with_algorithms`]: against a row that refuses a key, the
/// default policy is a widening, refused without its acknowledgement.
#[cfg(feature = "test-support")]
pub async fn sync(
    pool: &PgPool,
    deployment: &Deployment,
    ids: &dyn IdGenerator,
    now: SystemTime,
    bound: Duration,
) -> Result<MirrorOutcome, MirrorError> {
    sync_with_algorithms(
        pool,
        deployment,
        &ConfiguredAlgorithms::default(),
        ids,
        now,
        bound,
    )
    .await
    .map(|outcome| outcome.mirror)
}

/// Mirrors `deployment` and `algorithms` into the policy row in one
/// transaction of its own on `pool`, with `lock_timeout` and
/// `statement_timeout` at `bound`, and commits (see the module docs). Event
/// IDs come from `ids`; `now` is the events' timestamp and the clock of a
/// new `instance_id`.
///
/// Cancel-safe: dropped before the `COMMIT` is sent, it closes its
/// connection rather than return it to the pool mid-statement, and nothing
/// commits.
///
/// # Errors
///
/// [`MirrorError`], [`MirrorError::WideningNotAcknowledged`] among them
/// (W1). The server then refuses to start (fail closed: the row would not
/// reflect the deployment). Nothing is written, with one exception: when
/// the `COMMIT` was sent and its answer is lost (the connection breaks, or
/// the caller's bound or a stop signal drops the future while it waits),
/// the transaction may have committed. Then the write is in the row with
/// its events, so it is audited, and the next start finds the row matching
/// and writes nothing: it converges.
pub async fn sync_with_algorithms(
    pool: &PgPool,
    deployment: &Deployment,
    algorithms: &ConfiguredAlgorithms,
    ids: &dyn IdGenerator,
    now: SystemTime,
    bound: Duration,
) -> Result<SyncOutcome, MirrorError> {
    let mut guard = CloseUnlessKept::acquire(pool).await?;
    let mut transaction = begin(guard.connection(), bound).await?;
    let outcome = sync_in(&mut transaction, deployment, algorithms, ids, now, || {
        new_instance_id(now)
    })
    .await?;
    transaction.commit().await?;
    guard.keep();
    Ok(outcome)
}

/// [`sync_with_algorithms`]' steps in the caller's transaction,
/// `new_instance_id` giving the `instance_id` of a row it inserts. The
/// caller commits.
pub(crate) async fn sync_in(
    transaction: &mut Transaction<'_, Postgres>,
    deployment: &Deployment,
    algorithms: &ConfiguredAlgorithms,
    ids: &dyn IdGenerator,
    now: SystemTime,
    new_instance_id: impl FnOnce() -> Result<String, InstanceIdError>,
) -> Result<SyncOutcome, MirrorError> {
    let digest = deployment.sink.digest().map(|digest| digest.to_vec());
    let configured = &algorithms.policy;
    let unused = match algorithms.acknowledge_widening {
        Some(_) => Acknowledgement::Ignored,
        None => Acknowledgement::NotSet,
    };
    let locked = match lock_instance_security_policy(transaction).await {
        Ok(locked) => locked,
        Err(RegistryError::NotFound) => {
            let instance_id = new_instance_id().map_err(MirrorError::InstanceId)?;
            let inserted: Option<InstanceSecurityPolicy> = sqlx::query_as(INSERT)
                .bind(&instance_id)
                .bind(deployment.single_actor_mode)
                .bind(&digest)
                .bind(configured.canonical())
                .fetch_optional(&mut **transaction)
                .await?;
            if let Some(row) = inserted {
                append_mirror_event(
                    transaction,
                    ids,
                    now,
                    (CREATE, OUTCOME),
                    &row.instance_id,
                    (None, 1),
                )
                .await?;
                return Ok(SyncOutcome {
                    mirror: MirrorOutcome {
                        instance_id: row.instance_id,
                        revision: row.revision,
                        created: true,
                        single_actor_mode_changed: false,
                        digest_changed: false,
                        validated_at_cleared: false,
                    },
                    algorithms_changed_from: None,
                    unknown_algorithm_keys: Vec::new(),
                    acknowledgement: unused,
                });
            }
            // Another transaction committed a row meanwhile.
            match lock_instance_security_policy(transaction).await {
                Err(RegistryError::NotFound) => {
                    return Err(RegistryError::Retry(sqlx::Error::RowNotFound).into());
                }
                locked => locked?,
            }
        }
        Err(error) => return Err(error.into()),
    };
    // Under the row lock this transaction holds: the locked version.
    let stored_text: String = sqlx::query_scalar(SELECT_ALGORITHMS)
        .bind(&locked.instance_id)
        .fetch_one(&mut **transaction)
        .await?;
    let stored = AlgorithmPolicy::parse_canonical(&stored_text)
        .map_err(|_| MirrorError::UnreadableAlgorithmPolicy)?;
    let acknowledgement = check_widening(
        transaction,
        &locked.instance_id,
        (&stored, &stored_text),
        algorithms,
        unused,
    )
    .await?;
    let single_actor_mode_changed = locked.single_actor_mode != deployment.single_actor_mode;
    let digest_changed = locked.audit_sink_config_digest != digest;
    let algorithms_changed = stored != *configured;
    let mut outcome = SyncOutcome {
        mirror: MirrorOutcome {
            instance_id: locked.instance_id.clone(),
            revision: locked.revision,
            created: false,
            single_actor_mode_changed,
            digest_changed,
            validated_at_cleared: digest_changed && locked.audit_sink_validated_at.is_some(),
        },
        algorithms_changed_from: algorithms_changed.then_some(stored),
        unknown_algorithm_keys: unknown_keys(&stored_text)
            .into_iter()
            .map(str::to_owned)
            .collect(),
        acknowledgement,
    };
    if !single_actor_mode_changed && !digest_changed && !algorithms_changed {
        return Ok(outcome);
    }
    // An unchanged policy is written back byte for byte.
    let written_text = if algorithms_changed {
        configured.canonical_keeping(&stored_text)
    } else {
        stored_text
    };
    let written: InstanceSecurityPolicy = sqlx::query_as(UPDATE)
        .bind(&locked.instance_id)
        .bind(deployment.single_actor_mode)
        .bind(&digest)
        .bind(written_text)
        .fetch_one(&mut **transaction)
        .await
        .map_err(RegistryError::from)?;
    outcome.mirror.revision = written.revision;
    let revisions = (Some(locked.revision), written.revision);
    let id = &written.instance_id;
    for (changed, action) in [
        (digest_changed, CHANGE_SINK),
        (single_actor_mode_changed, MIRROR),
        (algorithms_changed, CHANGE_ALGORITHMS),
    ] {
        if changed {
            append_mirror_event(transaction, ids, now, (action, OUTCOME), id, revisions).await?;
        }
    }
    Ok(outcome)
}

/// W1 (see the module docs): when `algorithms.policy` widens a key against
/// `stored`, the row's policy, the configured acknowledgement must be
/// exactly the one for this transition, read under the row lock the caller
/// holds: [`Acknowledgement::Applied`], or
/// [`MirrorError::WideningNotAcknowledged`]. Otherwise `unused`: no
/// widening needs one.
async fn check_widening(
    transaction: &mut Transaction<'_, Postgres>,
    instance_id: &str,
    (stored, stored_text): (&AlgorithmPolicy, &str),
    algorithms: &ConfiguredAlgorithms,
    unused: Acknowledgement,
) -> Result<Acknowledgement, MirrorError> {
    let keys = algorithms.policy.widened_keys(stored);
    if keys.is_empty() {
        return Ok(unused);
    }
    let latest: Option<String> = sqlx::query_scalar(LATEST_CHANGE_ALGORITHMS)
        .bind(CHANGE_ALGORITHMS)
        .bind(instance_id)
        .fetch_optional(&mut **transaction)
        .await?;
    let written = algorithms.policy.canonical_keeping(stored_text);
    let expected = acknowledgement_of_texts(latest.as_deref(), stored_text, &written);
    if algorithms.acknowledge_widening.as_deref() == Some(OsStr::new(&expected)) {
        Ok(Acknowledgement::Applied)
    } else {
        Err(MirrorError::WideningNotAcknowledged {
            keys,
            acknowledgement: expected,
        })
    }
}

/// A sink validation's result, for `record_validation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Validation {
    /// The validation passed at this time.
    Passed(SystemTime),
    /// The validation failed.
    Failed,
}

/// What `record_validation` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    /// A pass wrote the validation time over a `NULL` one.
    Written,
    /// A failure set a stored validation time to `NULL`.
    Cleared,
    /// The row holds the digest and already says what the result says (a
    /// time for a pass, `NULL` for a failure): nothing written.
    Unchanged,
    /// The row holds another digest, or none, or there is no row: nothing
    /// written.
    OtherDigest,
}

/// Records the result of a validation of the sink whose configuration
/// digest is `digest`, in one transaction of its own on `pool` (bounded as
/// [`sync_with_algorithms`]), with its `change_sink` event when it writes
/// (see the module docs). Event IDs come from `ids`; `now` is the event's
/// timestamp. Begun `READ COMMITTED` whatever the connection's default, as
/// [`sync_with_algorithms`].
///
/// # Errors
///
/// [`MirrorError`]; nothing is written, except as for
/// [`sync_with_algorithms`] when the
/// `COMMIT`'s answer is lost: the forwarder then writes the result again,
/// which finds the row already saying so ([`Recorded::Unchanged`]).
pub(crate) async fn record_validation(
    pool: &PgPool,
    digest: &[u8; 32],
    validation: Validation,
    ids: &dyn IdGenerator,
    now: SystemTime,
    bound: Duration,
) -> Result<Recorded, MirrorError> {
    let mut guard = CloseUnlessKept::acquire(pool).await?;
    let mut transaction = begin(guard.connection(), bound).await?;
    let recorded = record_validation_in(&mut transaction, digest, validation, ids, now).await?;
    transaction.commit().await?;
    guard.keep();
    Ok(recorded)
}

/// `record_validation`'s steps in the caller's transaction.
pub(crate) async fn record_validation_in(
    transaction: &mut Transaction<'_, Postgres>,
    digest: &[u8; 32],
    validation: Validation,
    ids: &dyn IdGenerator,
    now: SystemTime,
) -> Result<Recorded, MirrorError> {
    let locked = match lock_instance_security_policy(transaction).await {
        Ok(locked) => locked,
        Err(RegistryError::NotFound) => return Ok(Recorded::OtherDigest),
        Err(error) => return Err(error.into()),
    };
    // The digest is compared by the UPDATE's WHERE, not here: the locked
    // row only names the outcome when nothing was written.
    let (query, done, outcome) = match validation {
        Validation::Passed(at) => (
            sqlx::query_as(RECORD_PASSED)
                .bind(&locked.instance_id)
                .bind(digest.as_slice())
                .bind(since_epoch(at)?),
            Recorded::Written,
            VALIDATED,
        ),
        Validation::Failed => (
            sqlx::query_as(RECORD_FAILED)
                .bind(&locked.instance_id)
                .bind(digest.as_slice()),
            Recorded::Cleared,
            VALIDATION_CLEARED,
        ),
    };
    let written: Option<InstanceSecurityPolicy> = query.fetch_optional(&mut **transaction).await?;
    let Some(written) = written else {
        let same = locked.audit_sink_config_digest.as_deref() == Some(digest.as_slice());
        return Ok(if same {
            Recorded::Unchanged
        } else {
            Recorded::OtherDigest
        });
    };
    let revisions = (Some(locked.revision), written.revision);
    append_mirror_event(
        transaction,
        ids,
        now,
        (CHANGE_SINK, outcome),
        &written.instance_id,
        revisions,
    )
    .await?;
    Ok(done)
}

/// Begins the mirror's transaction on `connection`, `READ COMMITTED`
/// whatever the connection's default, with its timeouts at `bound`.
async fn begin(
    connection: &mut PgConnection,
    bound: Duration,
) -> Result<Transaction<'_, Postgres>, MirrorError> {
    let mut transaction = connection.begin_with(BEGIN).await?;
    let millis = bound.as_millis().max(1);
    sqlx::query(SET_TIMEOUTS)
        .bind(format!("{millis}ms"))
        .execute(&mut *transaction)
        .await?;
    Ok(transaction)
}

/// Appends the mirror event `action` with `outcome` for the row
/// `instance_id`, with the revisions before and after (section 6 of the
/// proposal).
async fn append_mirror_event(
    transaction: &mut Transaction<'_, Postgres>,
    ids: &dyn IdGenerator,
    now: SystemTime,
    (action, outcome): (&str, &str),
    instance_id: &str,
    (previous_revision, new_revision): (Option<i64>, i64),
) -> Result<(), MirrorError> {
    append_audit_event(
        transaction,
        &NewAuditEvent {
            id: ids.new_id(IdKind::AuditEvent)?,
            tenant_id: None,
            timestamp: now,
            actor: AuditActor::System,
            action: action.into(),
            object_id: instance_id.into(),
            previous_revision,
            new_revision: Some(new_revision),
            outcome: outcome.into(),
        },
    )
    .await?;
    Ok(())
}

/// A pool connection that is closed when dropped, unless kept: one
/// dropped in the middle of a statement (a stop signal, a timeout) would
/// otherwise go back to the pool, which pings it and so waits for that
/// statement to end (as the start checks' guard). Also the guard of the
/// start's flagged-key count (`count_keyset_versions_by_policy_key`).
pub(super) struct CloseUnlessKept {
    connection: PoolConnection<Postgres>,
    kept: bool,
}

impl CloseUnlessKept {
    pub(super) async fn acquire(pool: &PgPool) -> Result<Self, sqlx::Error> {
        Ok(Self {
            connection: pool.acquire().await?,
            kept: false,
        })
    }

    pub(super) fn connection(&mut self) -> &mut PgConnection {
        &mut self.connection
    }

    pub(super) fn keep(&mut self) {
        self.kept = true;
    }

    /// [`keep`](Self::keep), and the connection given back now through
    /// [`release_in_place`](crate::persistence::release_in_place).
    pub(super) fn release(mut self) {
        self.keep();
        crate::persistence::release_in_place(&mut self.connection);
    }
}

impl Drop for CloseUnlessKept {
    fn drop(&mut self) {
        if !self.kept {
            self.connection.close_on_drop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The statements write only mirrored columns, never `revision` or an
    /// operator-owned column, and the validation writes compare the
    /// digest.
    #[test]
    fn the_statements_write_only_the_mirrored_columns() {
        for statement in [UPDATE, RECORD_PASSED, RECORD_FAILED] {
            let set = statement
                .split_once(" SET ")
                .and_then(|(_, rest)| rest.split_once(" WHERE "))
                .map(|(set, _)| set)
                .unwrap();
            assert!(!set.contains("revision"), "{statement}");
            assert!(!set.contains("widening_second_approver"), "{statement}");
            assert!(!set.contains("instance_id"), "{statement}");
        }
        for statement in [RECORD_PASSED, RECORD_FAILED] {
            assert!(
                statement.contains("WHERE instance_id = $1 AND audit_sink_config_digest = $2 "),
                "{statement}"
            );
        }
        assert!(INSERT.starts_with(
            "INSERT INTO instance_security_policy \
             (instance_id, single_actor_mode, audit_sink_config_digest, \
             signature_algorithm_policy) VALUES"
        ));
        assert!(UPDATE.contains(" signature_algorithm_policy = $4 WHERE"));
        assert!(LATEST_CHANGE_ALGORITHMS.contains("ORDER BY sequence DESC LIMIT 1"));
        assert_eq!(BEGIN, "BEGIN ISOLATION LEVEL READ COMMITTED");
    }

    #[test]
    fn the_changed_columns_are_named_in_table_order() {
        let mut outcome = SyncOutcome {
            mirror: MirrorOutcome {
                instance_id: "01936f4e-8a2b-7c3d-9e4f-0123456789ab".into(),
                revision: 3,
                created: false,
                single_actor_mode_changed: false,
                digest_changed: false,
                validated_at_cleared: false,
            },
            algorithms_changed_from: None,
            unknown_algorithm_keys: Vec::new(),
            acknowledgement: Acknowledgement::NotSet,
        };
        assert!(outcome.changed_columns().is_empty());
        outcome.algorithms_changed_from = Some(AlgorithmPolicy::default());
        assert_eq!(outcome.changed_columns(), ["signature_algorithm_policy"]);
        assert!(outcome.mirror.changed_columns().is_empty());
        outcome.mirror.validated_at_cleared = true;
        outcome.mirror.digest_changed = true;
        outcome.mirror.single_actor_mode_changed = true;
        assert_eq!(
            outcome.changed_columns(),
            [
                "single_actor_mode",
                "audit_sink_config_digest",
                "audit_sink_validated_at",
                "signature_algorithm_policy"
            ]
        );
        assert_eq!(
            outcome.mirror.changed_columns(),
            [
                "single_actor_mode",
                "audit_sink_config_digest",
                "audit_sink_validated_at"
            ]
        );
    }

    /// The W1 refusal names both variables, the widened keys and the
    /// acknowledgement that would pass; the unreadable row names no value.
    #[test]
    fn the_algorithm_refusals_say_what_would_pass() {
        let error = MirrorError::WideningNotAcknowledged {
            keys: vec![PolicyKey::P256, PolicyKey::Rsa2048],
            acknowledgement: "initial;a;b".into(),
        };
        assert_eq!(
            error.to_string(),
            "SKYOAUTH_SIGNATURE_ALGORITHMS widens p256,rsa2048 against the row, where \
             refused or blocked, and SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING does \
             not acknowledge this change; to apply it once, set \
             SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING to exactly initial;a;b"
        );
        assert_eq!(
            MirrorError::UnreadableAlgorithmPolicy.to_string(),
            "the row's signature_algorithm_policy is not a canonical policy text, so the row \
             holds no signature algorithm policy"
        );
    }

    #[test]
    fn neither_the_sink_nor_an_error_shows_a_value() {
        let sink = MirroredSink::Configured { digest: [0xab; 32] };
        assert_eq!(format!("{sink:?}"), "Configured");
        let deployment = Deployment {
            single_actor_mode: true,
            sink,
        };
        assert!(!format!("{deployment:?}").contains("171"));
        assert!(!format!("{deployment:?}").contains("ab"));
        assert_eq!(
            MirrorError::InstanceId(InstanceIdError::Clock).to_string(),
            "the policy mirror has no instance ID: the clock is outside the range of a \
             UUIDv7 timestamp"
        );
    }

    #[test]
    fn the_configured_algorithms_never_show_the_acknowledgement() {
        let algorithms = ConfiguredAlgorithms {
            policy: AlgorithmPolicy::default(),
            acknowledge_widening: Some("initial;value-4b7e;x".into()),
        };
        let shown = format!("{algorithms:?}");
        assert!(!shown.contains("value-4b7e"), "{shown}");
        assert!(
            shown.contains("acknowledge_widening: Some(\"<set>\")"),
            "{shown}"
        );
        let unset = format!("{:?}", ConfiguredAlgorithms::default());
        assert!(unset.contains("acknowledge_widening: None"), "{unset}");
    }
}
