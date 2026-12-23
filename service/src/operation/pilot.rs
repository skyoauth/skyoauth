//! The core pilot (AIP-0001, "Migration and acceptance", step 3): one
//! approval of a pending `service_grant_create`, run through the verified
//! decisions of `skyoauth_core::approval` against PostgreSQL, and compared
//! with the service's [`approve_operation`]. Test builds only: no
//! production code calls the core, and nothing here widens what a normal
//! build exposes.
//!
//! # The adapter
//!
//! [`approve_with_core`] takes what [`approve_operation`] takes and runs, in
//! one savepoint of the caller's transaction (released on `Ok`, rolled back
//! on `Err`, as the service's):
//!
//! 1. [`open_attempt`]: a token of its own, set as the transaction-local
//!    setting [`ATTEMPT_SETTING`] inside the savepoint;
//! 2. [`stage`]: the service's steps 0 to 4 (the approver, the header, the
//!    plan, both operators' rows, the operation row), then the core's
//!    [`check_operation`], [`begin_grant_create`] and, one read each, the
//!    dependency steps to [`check_stored_objects`]: a [`Staged`];
//! 3. [`write`]: the insert of the locked plan's grant (the service's
//!    [`apply_grant_create`]), the three `jsonb` comparisons of the written
//!    row (the service's [`grant_changes`] statement) and the one clock
//!    sample, kept together in a [`Written`];
//! 4. [`finish`]: the core's [`finish_approval`], a [`Receipt`];
//! 5. [`record`]: the four records of the receipt's [`CommitIntent`], in
//!    its order: the approve event, the approval operation, the grant's
//!    `service_grant.create` event and the consume.
//!
//! A [`Staged`], a [`Written`] and a [`Receipt`] each carry the token of the
//! attempt that made it, and [`write`] and [`record`] go on only when the
//! attempt they are given has that token and the transaction's setting
//! still holds it. A rollback of the attempt's savepoint (or of the
//! transaction) reverts the setting, and another attempt sets its own
//! token, so a stage or a receipt of an attempt rolled back, or of another
//! attempt whose rows are identical, writes nothing:
//! [`PilotError::OtherAttempt`]. The comparisons and the clock sample are
//! taken by [`write`] in the attempt that inserts the row, so a retry takes
//! them again. These are run-time checks: the types hold no borrow of the
//! savepoint, and code in this module can read a token (the fields are
//! private to it), so they refuse a mix-up, not a forgery.
//!
//! # Where each fact comes from
//!
//! | Core step | Input | Read from |
//! |---|---|---|
//! | [`check_operation`] | `operation_id`, `revision`, `tenant_id`, `requester` (`actor_id`), `consumed`, `revoked`, `stored_digest`, `expected_revision`, `expires_at` | the operation row as [`lock_administrative_operation`] locked it (`FOR NO KEY UPDATE`), after both operators' rows |
//! | | `recomputed_digest` | the service's `recompute` of that row (`None` without an expiry, or for a row with no canonical form) |
//! | | `approver` | the approver's `admin_id` as [`authorize_approval_locked`] returned it |
//! | | `echoed_digest`, `echoed_expected_revision` | the caller's [`ApprovalEcho`] |
//! | | `prepared_digest` | the [`PreparedApproval`]'s digest |
//! | | `plan` | the locked row's plan through [`CreateGrantPlan::from_plan`] (for an operation of kind `service_grant_create` only), its IDs and stored objects' keys from the parsed plan, `name`, `max_ttl`, `valid_until`, `status` and `activation_state` from the locked plan's members, `insertable` from [`CreateGrantPlan::to_new`] |
//! | | `plan_equals_prepared` | the parsed locked plan `==` the prepared one |
//! | [`begin_grant_create`] | (none) | what [`check_operation`] kept |
//! | [`check_tenant`] | [`TenantState`] | the service's tenant statement, `FOR SHARE` (`check_tenant`'s), on the staged tenant |
//! | [`check_assignments`] | [`Assignment`]s | the service's assignment statement, `FOR SHARE`, on the plan's resource servers (`check_grant_references`' step 1) |
//! | [`check_actor`] | `actor_is_workload` | [`get_principal`] of the plan's actor, without a lock: found and of kind `workload` |
//! | [`check_target`] | `exists` | the service's existence statement of the plan's target, without a lock (not run for a plan without a target) |
//! | [`check_principal`] | the principal's [`ObjectRead`] | [`lock_principal_shared`] of the target (`FOR SHARE`); `as_planned` is [`principal_object`] of the row `==` the plan's `service_principal` |
//! | [`check_bindings`] | [`BindingRead`]s | [`lock_principal_bindings_shared`] of the plan's `allowed_binding_ids` (`FOR SHARE`, by ID byte-wise); `as_planned` is [`binding_object`] of the row `==` the plan's binding at the same position |
//! | [`check_stored_objects`] | resource servers' [`ObjectRead`]s | [`read_resource_servers`] of the plan's `resource_server_ids`, `FOR SHARE`; `as_planned` is [`resource_server_object`] of the row `==` the plan's at the same position |
//! | [`finish_approval`] | [`WrittenGrant`] | the row [`apply_grant_create`] returned (`RETURNING`, lists sorted `COLLATE "C"`) |
//! | | [`JsonEqual`] | the [`grant_changes`] statement on that row, at its own revision, against the locked plan's `scopes`, `default_scopes` and `resource_constraints` as [`CreateGrantPlan::to_new`] converts them (`jsonb` equality) |
//! | | `now` | one sample of the caller's [`Clock`], after the comparisons, floored to a microsecond ([`floor_to_microsecond`]) |
//!
//! The records' IDs are the caller's [`ApprovalIds`]; their text (the
//! approval's kind and action, the grant event's action, the outcomes) is
//! the service's constants.
//!
//! # Lock order and error precedence (for step 6)
//!
//! The pilot runs the service's statements in the service's order: the
//! approver (no lock), the header and the plan (no lock), both operators'
//! rows `FOR SHARE`, the operation row `FOR NO KEY UPDATE`, the tenant row
//! `FOR SHARE`, the assignments `FOR SHARE`, the actor and the target's
//! existence (no lock), the target's principal, the bindings and the
//! resource servers `FOR SHARE`, the insert, then the appends and the
//! consume. It adds two statements that take no row lock: the
//! `set_config` of its attempt before step 0 (and a `current_setting`
//! before the insert and before the first append), and the `jsonb`
//! comparison after the insert. A refusal of an early step returns before
//! the next step's statement runs, as the service's does, so it waits for
//! no later lock (tested with another connection holding those rows).
//!
//! The decisions differ from the service's where the core decides more:
//!
//! - an operation whose stored expected revision is not 0 is
//!   `PlanIntegrity` in the core; the service applies it;
//! - after the insert, the core compares the written row with the reviewed
//!   plan (every member, both lists as byte-sorted copies with repeats
//!   kept, the three `jsonb` comparisons), first, and refuses a row unlike
//!   it with `PlanIntegrity`; the service compares nothing and applies
//!   such a row (tested with triggers that reorder `scopes`, change a
//!   value, or swap a binding). For a row both unlike the plan and past
//!   the expiry the core answers `PlanIntegrity`, the service `Expired`;
//! - `RevisionOverflow` has no service error: the pilot reports it as
//!   `PlanIntegrity`. The service computes the approve event's revision as
//!   `locked.revision + 1`, which overflows (a panic with overflow checks,
//!   a wrap without) for an operation at revision `i64::MAX`; no write of
//!   the service leaves one there;
//! - a target principal whose `created_at` [`principal_object`] cannot
//!   render is `PlanIntegrity` in the core (`as_planned` false) and
//!   `StaleRevision` in the service (no object, a moved key); no stored row
//!   is outside that range;
//! - the core's own `SelfApproval` is not reachable through the adapter:
//!   the service's step 2 (the header) and step 3 (the operators' rows)
//!   refuse a self-approval first, as the service does.
//!
//! Every new refusal of the core's result checks is `PlanIntegrity` here
//! (500 `server_error` on today's wire); step 6 decides the wire mapping.
//! Errors of the shared reads and writes are the service's own, mapped as
//! the service maps them (a read of the grant references in
//! [`ApprovalError::Grant`], an append in [`ApprovalError::Registry`]).
//!
//! # Tests
//!
//! Each database test (`SKYOAUTH_IT_DATABASE_URL`, `--ignored`) seeds a
//! database of its own and runs [`approve_operation`] and the pilot on it,
//! each in a transaction rolled back, with the same IDs and clock, and
//! compares the answers and every row of the grant, its two list tables,
//! `administrative_operation`, `audit_event` (hashes included) and
//! `audit_chain_head` (but the database's default `created_at`); a pilot's
//! approval is also checked record by record against its intent's steps.
//! A dependency is made missing past the registry's delete guards, and an
//! object unequal at its revision past its revision trigger: no write of
//! the service leaves either. `the_final_list_check_at_the_list_bound` is a
//! measurement, for a release build.

use std::{
    fmt,
    sync::atomic::{AtomicU64, Ordering},
    time::SystemTime,
};

use serde_json::Value;
use skyoauth_core::approval::{
    ActivationState as CoreActivation, Assignment, AuditRecord, BindingRead, CommitIntent,
    GrantCreatePlan, GrantMode as CoreMode, JsonEqual, ObjectKey, ObjectRead, OperationFacts,
    Refusal, StagedChange, Status as CoreStatus, TenantState, WrittenGrant, begin_grant_create,
    check_actor, check_assignments, check_bindings, check_operation, check_principal,
    check_stored_objects, check_target, check_tenant, finish_approval,
};
use skyoauth_core::opaque::{Microseconds, Opaque, ResourceServerKind, Revision};
use sqlx::{Postgres, Transaction};

use super::approval::pilot_shared as approval_shared;
#[cfg(doc)]
use super::approve_operation;
use super::grant_plan::{
    CreateGrantPlan, binding_object, principal_object, resource_server_object,
};
use super::{
    ApprovalEcho, ApprovalError, ApprovalIds, ApprovalScope, Clock, NotApprovableReason,
    OUTCOME_APPLIED, OUTCOME_SUCCESS, OperationKind, PLAN_REQUESTER_CREDENTIAL_ID,
    PreparedApproval, RequestDigest, Requester, from_microseconds, microseconds_since_epoch,
};
use crate::admin::AdminWriteError;
use crate::admin::workload::pilot_shared as workload_shared;
use crate::admin::workload::{apply_grant_create, grant_changes};
use crate::persistence::registry::{
    ActivationState, AdministrativeOperation, ApprovalAuthority, AuditActor, GrantMode,
    InvariantKind, JsonObject, NewAdministrativeOperation, NewAuditEvent, NewServiceGrant,
    PrincipalKind, RegistryError, ServiceGrant, ServiceGrantChanges, Status,
    authorize_approval_locked, authorize_operator, floor_to_microsecond, get_principal,
    lock_administrative_operation, lock_principal_bindings_shared, lock_principal_shared,
    read_resource_servers,
};
use crate::persistence::registry::{
    append_audit_event, consume_administrative_operation, insert_administrative_operation,
};
use crate::trust::write::{in_savepoint, require_read_committed};

/// The transaction-local setting that holds the running attempt's token.
const ATTEMPT_SETTING: &str = "skyoauth_pilot.attempt";

/// The attempts of this process: each token is the process ID and the
/// next count, so no two attempts share one.
static ATTEMPTS: AtomicU64 = AtomicU64::new(0);

/// Why the pilot did not approve.
pub(super) enum PilotError {
    /// A decision of the core refused.
    Refused(Refusal),
    /// A step the pilot shares with the service refused or failed, with the
    /// service's error for it.
    Service(ApprovalError),
    /// A stage, a written row or a receipt of another attempt, or of an
    /// attempt rolled back.
    OtherAttempt,
    /// The prepared approval is not of a grant create, the one kind the
    /// pilot approves.
    NotGrantCreate,
}

impl From<sqlx::Error> for PilotError {
    fn from(err: sqlx::Error) -> Self {
        Self::Service(err.into())
    }
}

impl From<ApprovalError> for PilotError {
    fn from(err: ApprovalError) -> Self {
        Self::Service(err)
    }
}

impl From<RegistryError> for PilotError {
    fn from(err: RegistryError) -> Self {
        Self::Service(err.into())
    }
}

impl fmt::Debug for PilotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => write!(f, "Refused({})", refusal_name(refusal)),
            Self::Service(err) => write!(f, "Service({err:?})"),
            Self::OtherAttempt => f.write_str("OtherAttempt"),
            Self::NotGrantCreate => f.write_str("NotGrantCreate"),
        }
    }
}

impl PilotError {
    /// The service's error in this one's place, as its `Debug`: a
    /// refusal's as [`service_error`] maps it, the service's own as is.
    pub(super) fn as_service(&self) -> String {
        match self {
            Self::Refused(refusal) => format!("{:?}", service_error(refusal)),
            Self::Service(err) => format!("{err:?}"),
            other => format!("{other:?}"),
        }
    }
}

/// The name of a refusal (the core's types derive nothing).
pub(super) fn refusal_name(refusal: &Refusal) -> &'static str {
    match refusal {
        Refusal::SelfApproval => "SelfApproval",
        Refusal::Consumed => "Consumed",
        Refusal::Revoked => "Revoked",
        Refusal::Expired => "Expired",
        Refusal::PlanIntegrity => "PlanIntegrity",
        Refusal::EchoMismatch => "EchoMismatch",
        Refusal::TenantNotFound => "TenantNotFound",
        Refusal::TenantDisabled => "TenantDisabled",
        Refusal::AssignmentMissing => "AssignmentMissing",
        Refusal::AssignmentDisabled => "AssignmentDisabled",
        Refusal::ActorNotWorkload => "ActorNotWorkload",
        Refusal::TargetServiceMissing => "TargetServiceMissing",
        Refusal::BindingNotActors => "BindingNotActors",
        Refusal::StaleRevision => "StaleRevision",
        Refusal::RevisionOverflow => "RevisionOverflow",
    }
}

/// A foreign-key refusal of the grant insert, in [`ApprovalError::Grant`].
fn foreign_key(constraint: &'static str) -> ApprovalError {
    ApprovalError::Grant(AdminWriteError::Registry(RegistryError::Invariant {
        kind: InvariantKind::ForeignKey,
        constraint: Some(constraint),
    }))
}

/// The service's error for each refusal of the core (each refusal's docs
/// name it). `RevisionOverflow`, which the service does not have, is
/// `PlanIntegrity` (see the module docs).
pub(super) fn service_error(refusal: &Refusal) -> ApprovalError {
    match refusal {
        Refusal::SelfApproval => ApprovalError::SelfApproval,
        Refusal::Consumed => ApprovalError::NotApprovable(NotApprovableReason::Consumed),
        Refusal::Revoked => ApprovalError::NotApprovable(NotApprovableReason::Revoked),
        Refusal::Expired => ApprovalError::NotApprovable(NotApprovableReason::Expired),
        Refusal::PlanIntegrity | Refusal::RevisionOverflow => ApprovalError::PlanIntegrity,
        Refusal::EchoMismatch => ApprovalError::EchoMismatch,
        Refusal::TenantNotFound => {
            ApprovalError::Grant(AdminWriteError::Registry(RegistryError::NotFound))
        }
        Refusal::TenantDisabled => ApprovalError::Grant(AdminWriteError::TenantDisabled),
        Refusal::AssignmentMissing => foreign_key("service_grant_resource_server_assignment_fkey"),
        Refusal::AssignmentDisabled => {
            ApprovalError::Grant(AdminWriteError::Registry(RegistryError::Invariant {
                kind: InvariantKind::AssignmentActive,
                constraint: Some("service_grant_resource_server_assignment_active"),
            }))
        }
        Refusal::ActorNotWorkload => foreign_key("service_grant_actor_principal_id_fkey"),
        Refusal::TargetServiceMissing => foreign_key("service_grant_target_service_id_fkey"),
        Refusal::BindingNotActors => foreign_key("service_grant_binding_binding_id_fkey"),
        Refusal::StaleRevision => {
            ApprovalError::Grant(AdminWriteError::Registry(RegistryError::StaleRevision))
        }
    }
}

/// A refusal of a read of the grant's references, as the service's
/// `approve_grant_create` returns it.
fn grant_error(err: impl Into<AdminWriteError>) -> PilotError {
    PilotError::Service(ApprovalError::Grant(err.into()))
}

/// `text` as an opaque string of any kind.
fn opaque<Kind>(text: &str) -> Opaque<Kind> {
    Opaque::new(text.as_bytes().to_vec())
}

/// An opaque string as text: every one here was made from text, so
/// anything else is `PlanIntegrity`.
fn text<Kind>(value: &Opaque<Kind>) -> Result<String, PilotError> {
    String::from_utf8(value.bytes.clone()).map_err(|_| ApprovalError::PlanIntegrity.into())
}

/// `time` in whole microseconds (floored), or `PlanIntegrity` outside
/// `i64`.
fn micros(time: SystemTime) -> Result<Microseconds, PilotError> {
    microseconds_since_epoch(time)
        .map(Microseconds)
        .ok_or(ApprovalError::PlanIntegrity.into())
}

fn time(at: &Microseconds) -> Result<SystemTime, PilotError> {
    from_microseconds(at.0).ok_or(ApprovalError::PlanIntegrity.into())
}

fn core_mode(mode: GrantMode) -> CoreMode {
    match mode {
        GrantMode::Direct => CoreMode::Direct,
        GrantMode::Delegation => CoreMode::Delegation,
        GrantMode::Impersonation => CoreMode::Impersonation,
    }
}

fn core_status(status: Status) -> CoreStatus {
    match status {
        Status::Enabled => CoreStatus::Enabled,
        Status::Disabled => CoreStatus::Disabled,
    }
}

fn core_activation(state: ActivationState) -> CoreActivation {
    match state {
        ActivationState::NotRequired => CoreActivation::NotRequired,
        ActivationState::RequiresReapproval => CoreActivation::RequiresReapproval,
    }
}

/// The ID and revision of a stored object as a plan renders it.
fn object_key<Kind>(object: &JsonObject) -> Option<ObjectKey<Kind>> {
    Some(ObjectKey {
        id: opaque(object.get("id")?.as_str()?),
        revision: Revision(object.get("revision")?.as_i64()?),
    })
}

/// The reviewed plan as the core takes it: the parsed locked plan's IDs
/// and stored objects' keys, and the members the core compares the written
/// row with, from the locked plan's own members (`raw`, which
/// [`CreateGrantPlan::from_plan`] has read with their types); `None` for a
/// member that is not there, which a parsed plan always has.
fn core_plan(
    plan: &CreateGrantPlan,
    raw: &JsonObject,
    tenant_id: Option<&str>,
) -> Option<GrantCreatePlan> {
    let valid_until = match raw.get("valid_until")? {
        Value::Null => None,
        value => Some(Microseconds(value.as_i64()?)),
    };
    let status: Status = raw.get("status")?.as_str()?.parse().ok()?;
    let activation_state: ActivationState = raw.get("activation_state")?.as_str()?.parse().ok()?;
    let service_principal = match &plan.service_principal {
        None => None,
        Some(object) => Some(object_key(object)?),
    };
    Some(GrantCreatePlan {
        grant_id: opaque(&plan.grant_id),
        name: opaque(raw.get("name")?.as_str()?),
        actor_principal_id: opaque(&plan.actor_principal_id),
        target_service_id: plan.target_service_id.as_deref().map(opaque),
        mode: core_mode(plan.mode),
        max_ttl: i32::try_from(raw.get("max_ttl")?.as_i64()?).ok()?,
        valid_until,
        status: core_status(status),
        activation_state: core_activation(activation_state),
        allowed_binding_ids: plan
            .allowed_binding_ids
            .iter()
            .map(|id| opaque(id))
            .collect(),
        resource_server_ids: plan
            .resource_server_ids
            .iter()
            .map(|id| opaque(id))
            .collect(),
        bindings: plan
            .bindings
            .iter()
            .map(object_key)
            .collect::<Option<_>>()?,
        resource_servers: plan
            .resource_servers
            .iter()
            .map(object_key)
            .collect::<Option<_>>()?,
        service_principal,
        insertable: plan.to_new(tenant_id.unwrap_or_default()).is_some(),
    })
}

/// The facts of [`check_operation`]: the locked row, the approver's
/// `admin_id` as the locked lookup returned it, the prepared approval's
/// digest and plan, the echo, and the locked plan as parsed (`None` when it
/// does not parse as a grant create's). See the module docs, "Where each
/// fact comes from".
pub(super) fn operation_facts(
    locked: &AdministrativeOperation,
    approver: &str,
    (prepared_digest, prepared_plan): (&RequestDigest, &CreateGrantPlan),
    echo: &ApprovalEcho,
    parsed: Option<&CreateGrantPlan>,
) -> OperationFacts {
    let recomputed = locked
        .expires_at
        .and_then(|expires_at| approval_shared::recompute(locked, expires_at).ok());
    OperationFacts {
        operation_id: opaque(&locked.id),
        revision: Revision(locked.revision),
        tenant_id: locked.tenant_id.as_deref().map(opaque),
        approver: opaque(approver),
        requester: opaque(&locked.actor_id),
        consumed: locked.consumed_at.is_some(),
        revoked: locked.revoked_at.is_some(),
        stored_digest: Opaque::new(locked.request_digest.clone()),
        recomputed_digest: recomputed.map(|digest| Opaque::new(digest.as_bytes().to_vec())),
        echoed_digest: Opaque::new(echo.request_digest.as_bytes().to_vec()),
        prepared_digest: Opaque::new(prepared_digest.as_bytes().to_vec()),
        expected_revision: Revision(locked.expected_revision),
        echoed_expected_revision: Revision(echo.expected_revision),
        expires_at: locked
            .expires_at
            .and_then(microseconds_since_epoch)
            .map(Microseconds),
        plan: parsed
            .and_then(|plan| core_plan(plan, &locked.immutable_plan, locked.tenant_id.as_deref())),
        plan_equals_prepared: parsed == Some(prepared_plan),
    }
}

/// What [`approve_with_core`] approves, as [`approve_operation`] takes it.
pub(super) struct PilotRequest<'a> {
    pub(super) approver_public_identity: &'a str,
    pub(super) scope: ApprovalScope<'a>,
    pub(super) prepared: &'a PreparedApproval,
    pub(super) echo: &'a ApprovalEcho,
}

/// One attempt: its token, set in the transaction by [`open_attempt`].
pub(super) struct Attempt {
    token: String,
}

/// A stage of the core ([`check_stored_objects`]' result), with the grant
/// the locked plan converts to in the staged tenant and the requester as
/// the locked lookup returned it, of one attempt.
pub(super) struct Staged {
    token: String,
    staged: StagedChange,
    new: NewServiceGrant,
    requester: Requester,
}

/// The stage, the written row (as the service returned it and as the core
/// takes it), its three `jsonb` comparisons and the clock sample, of one
/// attempt.
pub(super) struct Written {
    token: String,
    staged: StagedChange,
    row: ServiceGrant,
    written: WrittenGrant,
    json: JsonEqual,
    now: Microseconds,
}

/// The core's [`CommitIntent`] and the written row, of one attempt.
pub(super) struct Receipt {
    token: String,
    intent: CommitIntent,
    row: ServiceGrant,
}

/// An approval the pilot recorded: the grant and the intent whose records
/// it wrote.
pub(super) struct Approved {
    pub(super) row: ServiceGrant,
    pub(super) intent: CommitIntent,
}

/// Starts an attempt in `transaction` (the attempt's savepoint): a new
/// token, set as [`ATTEMPT_SETTING`] until the transaction ends or the
/// savepoint is rolled back.
pub(super) async fn open_attempt(
    transaction: &mut Transaction<'_, Postgres>,
) -> Result<Attempt, PilotError> {
    let count = ATTEMPTS.fetch_add(1, Ordering::Relaxed);
    let token = format!("{}-{count}", std::process::id());
    sqlx::query("SELECT set_config($1, $2, true)")
        .bind(ATTEMPT_SETTING)
        .bind(&token)
        .execute(&mut **transaction)
        .await?;
    Ok(Attempt { token })
}

/// Goes on only when `token` (of a stage or a receipt) is `attempt`'s and
/// the transaction still holds it.
async fn check_attempt(
    transaction: &mut Transaction<'_, Postgres>,
    attempt: &Attempt,
    token: &str,
) -> Result<(), PilotError> {
    if token != attempt.token {
        return Err(PilotError::OtherAttempt);
    }
    let held: Option<String> = sqlx::query_scalar("SELECT current_setting($1, true)")
        .bind(ATTEMPT_SETTING)
        .fetch_one(&mut **transaction)
        .await?;
    if held.as_deref() != Some(token) {
        return Err(PilotError::OtherAttempt);
    }
    Ok(())
}

/// The service's steps 0 to 4 and the core's decisions up to the stage,
/// each dependency step on its own read (see the module docs).
pub(super) async fn stage(
    transaction: &mut Transaction<'_, Postgres>,
    attempt: &Attempt,
    request: &PilotRequest<'_>,
) -> Result<Staged, PilotError> {
    let (prepared_digest, prepared_plan) =
        approval_shared::grant_create(request.prepared).ok_or(PilotError::NotGrantCreate)?;
    let id = request.prepared.operation_id();
    // Step 0.
    require_read_committed::<ApprovalError>(transaction).await?;
    // Step 2: the approver, then the header and the plan.
    let approver = authorize_operator(
        &mut **transaction,
        &approval_shared::approver_request(request.approver_public_identity),
    )
    .await?
    .ok_or(ApprovalError::Unauthorized)?;
    let (tenant_id, actor_id, kind) =
        approval_shared::checked_header(&mut **transaction, id, request.scope, &approver).await?;
    let (requester_scope, requester_role) = kind
        .requester_role(tenant_id.as_deref())
        .ok_or(ApprovalError::NotApprovable(NotApprovableReason::WrongKind))?;
    let (_, plan) = approval_shared::read_plan(&mut **transaction, id).await?;
    let credential_id = plan
        .get(PLAN_REQUESTER_CREDENTIAL_ID)
        .and_then(Value::as_str)
        .ok_or(ApprovalError::PlanIntegrity)?;
    // Step 3: both operators' rows FOR SHARE.
    let authority = authorize_approval_locked(
        transaction,
        request.approver_public_identity,
        &actor_id,
        credential_id,
        requester_scope,
        requester_role,
    )
    .await?;
    let (approver, requester) = match authority {
        ApprovalAuthority::Authorized {
            approver,
            requester,
        } => (approver, requester),
        ApprovalAuthority::ApproverNotAuthorized => return Err(ApprovalError::Unauthorized.into()),
        ApprovalAuthority::SelfApproval => return Err(ApprovalError::SelfApproval.into()),
        ApprovalAuthority::RequesterNotAuthorized => {
            return Err(ApprovalError::RequesterNotAuthorized.into());
        }
    };
    // Step 4: the operation row FOR NO KEY UPDATE, then the core's first
    // decision.
    let locked = lock_administrative_operation(transaction, id)
        .await?
        .ok_or(ApprovalError::NotFound)?;
    let parsed = if kind == OperationKind::ServiceGrantCreate {
        CreateGrantPlan::from_plan(&locked.immutable_plan)
    } else {
        None
    };
    let facts = operation_facts(
        &locked,
        &approver.admin_id,
        (prepared_digest, prepared_plan),
        request.echo,
        parsed.as_ref(),
    );
    let checked = check_operation(facts).map_err(PilotError::Refused)?;
    let step = begin_grant_create(checked).map_err(PilotError::Refused)?;
    // The core accepted a parsed plan that converts.
    let plan = parsed.ok_or(ApprovalError::PlanIntegrity)?;
    let tenant = text(step.tenant_id())?;
    let new = plan.to_new(&tenant).ok_or(ApprovalError::PlanIntegrity)?;
    // Step 5, one read for each of the core's steps.
    let disabled: Option<bool> = sqlx::query_scalar(workload_shared::TENANT_DISABLED)
        .bind(&tenant)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(grant_error)?;
    let tenant_state = match disabled {
        None => TenantState::Missing,
        Some(true) => TenantState::Disabled,
        Some(false) => TenantState::Enabled,
    };
    let step = check_tenant(step, tenant_state).map_err(PilotError::Refused)?;
    let rows: Vec<(String, String)> = sqlx::query_as(workload_shared::GRANT_ASSIGNMENTS)
        .bind(&tenant)
        .bind(&plan.resource_server_ids)
        .fetch_all(&mut **transaction)
        .await
        .map_err(grant_error)?;
    let assignments: Vec<Assignment> = rows
        .iter()
        .map(|(server, status)| Assignment {
            resource_server_id: opaque(server),
            enabled: status == Status::Enabled.as_str(),
        })
        .collect();
    let step = check_assignments(step, &assignments).map_err(PilotError::Refused)?;
    let actor_is_workload =
        match get_principal(&mut **transaction, &tenant, &plan.actor_principal_id).await {
            Ok(actor) => actor.kind == PrincipalKind::Workload,
            Err(RegistryError::NotFound) => false,
            Err(err) => return Err(grant_error(err)),
        };
    let step = check_actor(step, actor_is_workload).map_err(PilotError::Refused)?;
    let exists = match &plan.target_service_id {
        None => false,
        Some(target) => sqlx::query_scalar(workload_shared::TARGET_EXISTS)
            .bind(&tenant)
            .bind(target)
            .fetch_one(&mut **transaction)
            .await
            .map_err(grant_error)?,
    };
    let step = check_target(step, exists).map_err(PilotError::Refused)?;
    let principal = match &plan.target_service_id {
        None => None,
        Some(target) => match lock_principal_shared(&mut **transaction, &tenant, target).await {
            Ok(row) => Some(ObjectRead {
                id: opaque(&row.id),
                revision: Revision(row.revision),
                as_planned: principal_object(&row).is_some()
                    && principal_object(&row) == plan.service_principal,
            }),
            Err(RegistryError::NotFound) => None,
            Err(err) => return Err(grant_error(err)),
        },
    };
    let step = check_principal(step, principal).map_err(PilotError::Refused)?;
    let bindings =
        lock_principal_bindings_shared(&mut **transaction, &tenant, &plan.allowed_binding_ids)
            .await
            .map_err(grant_error)?;
    let bindings: Vec<BindingRead> = bindings
        .iter()
        .enumerate()
        .map(|(at, row)| BindingRead {
            id: opaque(&row.id),
            workload_principal_id: opaque(&row.workload_principal_id),
            revision: Revision(row.revision),
            as_planned: plan.bindings.get(at) == Some(&binding_object(row)),
        })
        .collect();
    let step = check_bindings(step, bindings).map_err(PilotError::Refused)?;
    let servers = read_resource_servers(&mut **transaction, &plan.resource_server_ids, true)
        .await
        .map_err(grant_error)?;
    let servers: Vec<ObjectRead<ResourceServerKind>> = servers
        .iter()
        .enumerate()
        .map(|(at, row)| ObjectRead {
            id: opaque(&row.id),
            revision: Revision(row.revision),
            as_planned: plan.resource_servers.get(at) == Some(&resource_server_object(row)),
        })
        .collect();
    let staged = check_stored_objects(step, &servers).map_err(PilotError::Refused)?;
    Ok(Staged {
        token: attempt.token.clone(),
        staged,
        new,
        requester: Requester {
            admin_id: requester.admin_id,
            credential_id: requester.credential_id,
        },
    })
}

/// The row as the core takes it.
fn written_grant(row: &ServiceGrant) -> Result<WrittenGrant, PilotError> {
    Ok(WrittenGrant {
        id: opaque(&row.id),
        tenant_id: opaque(&row.tenant_id),
        name: opaque(&row.name),
        actor_principal_id: opaque(&row.actor_principal_id),
        target_service_id: row.target_service_id.as_deref().map(opaque),
        mode: core_mode(row.mode),
        max_ttl: row.max_ttl,
        valid_until: row.valid_until.map(micros).transpose()?,
        status: core_status(row.status),
        activation_state: core_activation(row.activation_state),
        allowed_binding_ids: row
            .allowed_binding_ids
            .iter()
            .map(|id| opaque(id))
            .collect(),
        resource_server_ids: row
            .resource_server_ids
            .iter()
            .map(|id| opaque(id))
            .collect(),
        revision: Revision(row.revision),
    })
}

/// The insert of `staged`'s grant, the three `jsonb` comparisons of the
/// written row with the locked plan's members, and the one clock sample, in
/// `attempt`, which must be `staged`'s and still held.
pub(super) async fn write(
    transaction: &mut Transaction<'_, Postgres>,
    attempt: &Attempt,
    staged: Staged,
    clock: &dyn Clock,
) -> Result<Written, PilotError> {
    check_attempt(transaction, attempt, &staged.token).await?;
    let Staged {
        token,
        staged,
        new,
        requester,
    } = staged;
    let (row, _) = apply_grant_create(transaction, &requester, &new)
        .await
        .map_err(grant_error)?;
    let planned = ServiceGrantChanges {
        name: new.name,
        scopes: new.scopes,
        default_scopes: new.default_scopes,
        resource_constraints: new.resource_constraints,
        max_ttl: new.max_ttl,
        valid_until: new.valid_until,
        status: new.status,
        activation_state: new.activation_state,
    };
    let (_, same) = grant_changes(
        transaction,
        (&row.tenant_id, &row.id, row.revision),
        &row,
        &planned,
    )
    .await
    .map_err(grant_error)?;
    let json = JsonEqual {
        scopes: same.scopes,
        default_scopes: same.default_scopes,
        resource_constraints: same.resource_constraints,
    };
    let written = written_grant(&row)?;
    // Step 6: the one clock sample.
    let now = micros(floor_to_microsecond(clock.now()))?;
    Ok(Written {
        token,
        staged,
        row,
        written,
        json,
        now,
    })
}

/// The core's last decision on a written row.
pub(super) fn finish(written: Written) -> Result<Receipt, PilotError> {
    let Written {
        token,
        staged,
        row,
        written,
        json,
        now,
    } = written;
    let intent = finish_approval(staged, &written, json, now).map_err(PilotError::Refused)?;
    Ok(Receipt { token, intent, row })
}

/// Writes the receipt's records, in its intent's order, with `ids`, in
/// `attempt`, which must be the receipt's and still held.
pub(super) async fn record(
    transaction: &mut Transaction<'_, Postgres>,
    attempt: &Attempt,
    receipt: Receipt,
    ids: &ApprovalIds<'_>,
) -> Result<Approved, PilotError> {
    check_attempt(transaction, attempt, &receipt.token).await?;
    let Receipt { intent, row, .. } = receipt;
    let tenant_id = Some(text(intent.tenant_id())?);
    for step in intent.steps() {
        match step {
            AuditRecord::ApproveEvent { approve_event } => {
                let event = NewAuditEvent {
                    id: ids.approve_event_id.into(),
                    tenant_id: tenant_id.clone(),
                    timestamp: time(&approve_event.at)?,
                    actor: AuditActor::Operator(text(&approve_event.actor)?),
                    action: approval_shared::APPROVE_ACTION.into(),
                    object_id: text(&approve_event.operation_id)?,
                    previous_revision: approve_event.previous_revision.as_ref().map(|r| r.0),
                    new_revision: Some(approve_event.new_revision.0),
                    outcome: OUTCOME_SUCCESS.into(),
                };
                append_audit_event(transaction, &event).await?;
            }
            AuditRecord::ApprovalOperation { approval_operation } => {
                let operation = NewAdministrativeOperation {
                    id: ids.approve_operation_id.into(),
                    tenant_id: tenant_id.clone(),
                    actor_id: text(&approval_operation.actor)?,
                    kind: approval_shared::APPROVE_KIND.into(),
                    request_digest: approval_operation.digest.bytes.clone(),
                    expected_revision: approval_operation.expected_revision.0,
                    immutable_plan: JsonObject::new(),
                    expires_at: None,
                    approves_operation_id: Some(text(&approval_operation.approves)?),
                    outcome: OUTCOME_SUCCESS.into(),
                    audit_id: ids.approve_event_id.into(),
                };
                insert_administrative_operation(transaction, &operation).await?;
            }
            AuditRecord::GrantCreateEvent { grant_create_event } => {
                let event = NewAuditEvent {
                    id: ids.write_event_id.into(),
                    tenant_id: tenant_id.clone(),
                    timestamp: time(&grant_create_event.at)?,
                    actor: AuditActor::Operator(text(&grant_create_event.actor)?),
                    action: workload_shared::GRANT_CREATE_ACTION.into(),
                    object_id: text(&grant_create_event.grant_id)?,
                    previous_revision: grant_create_event.previous_revision.as_ref().map(|r| r.0),
                    new_revision: Some(grant_create_event.new_revision.0),
                    outcome: OUTCOME_SUCCESS.into(),
                };
                append_audit_event(transaction, &event).await?;
            }
            AuditRecord::ConsumeApplied { consume_applied } => {
                let id = text(&consume_applied.operation_id)?;
                let at = time(&consume_applied.at)?;
                consume_administrative_operation(transaction, &id, at, OUTCOME_APPLIED).await?;
            }
        }
    }
    Ok(Approved { row, intent })
}

/// The approval of `request` through the core, in a savepoint of
/// `transaction`: the attempt's stage, write, finish and record (see the
/// module docs). The caller commits on `Ok` and rolls back on `Err`; an
/// `Err` leaves nothing in the transaction either way.
pub(super) async fn approve_with_core(
    transaction: &mut Transaction<'_, Postgres>,
    request: &PilotRequest<'_>,
    ids: &ApprovalIds<'_>,
    clock: &dyn Clock,
) -> Result<Approved, PilotError> {
    in_savepoint(transaction, async |savepoint| {
        let attempt = open_attempt(savepoint).await?;
        let staged = stage(savepoint, &attempt, request).await?;
        let written = write(savepoint, &attempt, staged, clock).await?;
        let receipt = finish(written)?;
        record(savepoint, &attempt, receipt, ids).await
    })
    .await
}

/// Each database test seeds a database of its own and runs both sides on
/// it: [`approve_operation`] and [`approve_with_core`], each in a
/// transaction rolled back (or, where a test says so, committed), with the
/// same IDs and the same fixed clock.
#[cfg(test)]
mod tests {
    use std::{
        str::FromStr,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering as AtomicOrdering},
        },
        time::{Duration, Instant, UNIX_EPOCH},
    };

    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Method, Request, StatusCode, header},
    };
    use serde_json::json;
    use skyoauth_core::opaque::PrincipalKind as CorePrincipalKind;
    use sqlx::{
        AssertSqlSafe, Connection, PgConnection, PgPool,
        postgres::{PgConnectOptions, PgPoolOptions},
        types::Json,
    };
    use tokio::task::JoinHandle;
    use tower::ServiceExt;

    use super::*;
    use crate::admin::{AdminRequest, GrantCreate};
    use crate::admin_http::{
        AdminState, admin_router, approved_body_bytes, test_support::with_admin_peer,
    };
    use crate::ids::{IdGenerator, IdKind, test_support::SequentialIds};
    use crate::jwk::DEFAULT_ALLOWED_ALGORITHMS;
    use crate::operation::{
        Applied, DigestEnvelope, Gated, MAX_OPERATION_BYTES, OPERATION_ANSWER_MARGIN,
        PendingOperation, RevokeIds, approve_operation, cancel_operation, prepare_approval,
    };
    use crate::persistence::{
        self,
        registry::{BootstrapRequest, bootstrap_instance},
    };

    const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
    const T0: u64 = 1_790_000_000_123_456;
    /// The pending operation's lifetime in microseconds.
    const DAY: u64 = 86_400_000_000;
    const TENANT_A: ApprovalScope<'static> = ApprovalScope::Tenant("ten_a");
    /// `adm_trust_a`, the `trust_admin` of `ten_a`: the requester.
    const KEY_TRUST_A: &str = "key_trust_a";
    /// `adm_both_a`, `trust_admin` of `ten_a` and instance `security_admin`.
    const KEY_BOTH_A: &str = "key_both_a";
    /// `adm_sec2`, an instance `security_admin`: the approver.
    const KEY_SEC2: &str = "key_sec2";
    /// `adm_aud`, an instance `auditor`.
    const KEY_AUD: &str = "key_aud";
    /// The largest operation, as the operation read renders it, that a
    /// request queues.
    const LIMIT: usize = MAX_OPERATION_BYTES - OPERATION_ANSWER_MARGIN;
    /// The operator client's cap on a 2xx body (1 MiB).
    const CLIENT_CAP: usize = 1024 * 1024;
    /// The tables an approval of a grant create writes.
    const COMPARED: [&str; 6] = [
        "service_grant",
        "service_grant_binding",
        "service_grant_resource_server",
        "administrative_operation",
        "audit_event",
        "audit_chain_head",
    ];
    /// A bound on every lock wait of the approving transaction, for the
    /// tests that show an approval does not wait.
    const NO_WAIT: &str = "SET LOCAL lock_timeout = '2s'";
    /// A shorter bound, for the controls that show it would wait.
    const SHORT_WAIT: &str = "SET LOCAL lock_timeout = '200ms'";

    /// `micros` after `T0`, with sub-microsecond digits, so a write
    /// truncates it.
    fn at(micros: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_micros(T0 + micros) + Duration::from_nanos(789)
    }

    /// [`at`] as stored: truncated to the microsecond.
    fn stored(micros: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_micros(T0 + micros)
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    fn object(value: Value) -> JsonObject {
        match value {
            Value::Object(map) => map,
            other => panic!("not an object: {other}"),
        }
    }

    /// The create `new` by `key` at `at(5)`, acknowledged, which must be
    /// pending; committed. (Before any `impl` of this module, so that the
    /// source check of `tests/ungated_writes_private.rs` keys its one
    /// mention of the public write to `mod tests`.)
    async fn request(
        pool: &PgPool,
        ids: &dyn IdGenerator,
        key: &str,
        new: &GrantCreate,
    ) -> PendingOperation {
        let mut transaction = pool.begin().await.unwrap();
        let request = AdminRequest {
            public_identity: key,
            ids,
            now: at(5),
        };
        let gated =
            crate::admin::create_service_grant(&mut transaction, &request, "ten_a", new, true)
                .await;
        transaction.commit().await.unwrap();
        match gated {
            Ok(Gated::Pending(pending)) => pending,
            other => panic!("not pending: {other:?}"),
        }
    }

    /// A clock that always answers the same time.
    struct Fixed(SystemTime);

    impl Clock for Fixed {
        fn now(&self) -> SystemTime {
            self.0
        }
    }

    /// A database of its own, dropped by [`Db::drop`] or, after a failure,
    /// by `Drop` (as `admin_http::write`'s tests).
    struct Db {
        admin_url: String,
        name: String,
        pool: Option<PgPool>,
    }

    impl Db {
        /// A fresh database, migrated and [`seed`]ed, and a pool whose
        /// sessions start with no `lock_timeout` and no
        /// `statement_timeout`.
        async fn create() -> Self {
            let admin_url = std::env::var("SKYOAUTH_IT_DATABASE_URL")
                .ok()
                .filter(|url| !url.is_empty())
                .expect("SKYOAUTH_IT_DATABASE_URL must be set to run this database test");
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let count = COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let name = format!("skyoauth_test_{}_pilot_{count}_{nanos}", std::process::id());
            let mut admin = PgConnection::connect(&admin_url).await.unwrap();
            // The name is digits, letters and underscores.
            sqlx::raw_sql(AssertSqlSafe(format!(
                "CREATE DATABASE {name} TEMPLATE template0 ENCODING 'UTF8'"
            )))
            .execute(&mut admin)
            .await
            .unwrap();
            admin.close().await.unwrap();
            let mut db = Self {
                admin_url,
                name,
                pool: None,
            };
            let connect = PgConnectOptions::from_str(&db.admin_url)
                .unwrap()
                .database(&db.name)
                .options([("lock_timeout", "0"), ("statement_timeout", "0")]);
            let pool = PgPoolOptions::new()
                .max_connections(8)
                .acquire_timeout(Duration::from_secs(10))
                .connect_with(connect)
                .await
                .unwrap();
            persistence::migrate(&pool).await.unwrap();
            seed(&pool).await;
            db.pool = Some(pool);
            db
        }

        fn pool(&self) -> &PgPool {
            self.pool.as_ref().unwrap()
        }

        async fn drop(mut self) {
            if let Some(pool) = self.pool.take() {
                pool.close().await;
            }
            drop_database(&self.admin_url, &self.name).await;
            self.name.clear();
        }
    }

    impl Drop for Db {
        fn drop(&mut self) {
            if self.name.is_empty() {
                return;
            }
            let (admin_url, name) = (self.admin_url.clone(), self.name.clone());
            let cleanup = std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .ok()?;
                runtime.block_on(drop_database(&admin_url, &name));
                Some(())
            });
            let _ = cleanup.join();
        }
    }

    /// `DROP DATABASE … WITH (FORCE)`, retried for up to 5 s while it is
    /// refused with 42501.
    async fn drop_database(admin_url: &str, name: &str) {
        let Ok(mut admin) = PgConnection::connect(admin_url).await else {
            return;
        };
        let start = Instant::now();
        loop {
            let result = sqlx::raw_sql(AssertSqlSafe(format!(
                "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
            )))
            .execute(&mut admin)
            .await;
            let Err(err) = result else { return };
            let denied = err
                .as_database_error()
                .and_then(|err| err.code())
                .is_some_and(|code| code == "42501");
            if !denied || start.elapsed() >= Duration::from_secs(5) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// The tenant `ten_a` with: the workloads `wld_1` and `wld_2`; the
    /// services `svc_1` and `svc_2` (principal and identity, audience
    /// `rs_1`); the resource servers `rs_1` and `rs_3`, each assigned; the
    /// source `src_a`; the bindings `bnd_1`, `bnd_2`, `bnd_3` (enabled)
    /// and `bnd_off` (disabled) of `wld_1` and `bnd_w2` of `wld_2`; the
    /// operators `adm_trust_a` ([`KEY_TRUST_A`]), `adm_both_a`
    /// ([`KEY_BOTH_A`]), `adm_sec2` ([`KEY_SEC2`]) and `adm_aud`
    /// ([`KEY_AUD`]). In plain SQL, after the bootstrap: the registry's
    /// writers stay with their listed callers. The gate is on.
    const SEED: &str = r#"
        INSERT INTO tenant (id, name, secret_namespace, status)
          VALUES ('ten_a', 'Tenant ten_a', 'ns_ten_a', 'enabled');
        INSERT INTO principal (id, tenant_id, kind, name, status) VALUES
          ('wld_1', 'ten_a', 'workload', 'principal-wld_1', 'enabled'),
          ('wld_2', 'ten_a', 'workload', 'principal-wld_2', 'enabled'),
          ('svc_1', 'ten_a', 'service', 'principal-svc_1', 'enabled'),
          ('svc_2', 'ten_a', 'service', 'principal-svc_2', 'enabled');
        INSERT INTO resource_server
          (id, audience, name, allowed_profiles, scopes, constraint_versions, status) VALUES
          ('rs_1', 'rs_1-api', 'Server rs_1', '["wif"]', '["read", "deploy:write"]', '[]', 'enabled'),
          ('rs_3', 'rs_3-api', 'Server rs_3', '["wif"]', '["read", "deploy:write"]', '[]', 'enabled');
        INSERT INTO audience_tenant_assignment
          (id, resource_server_id, tenant_id, allowed_profiles, allowed_scopes,
           constraint_versions, status) VALUES
          ('ata_1', 'rs_1', 'ten_a', '["wif"]', '["read", "deploy:write"]', '[]', 'enabled'),
          ('ata_3', 'rs_3', 'ten_a', '["wif"]', '["read", "deploy:write"]', '[]', 'enabled');
        INSERT INTO egress_allowlist_entry (id, purpose, exact_destination, status)
          VALUES ('egr_gh', 'oidc_discovery',
          'https://token.actions.githubusercontent.com/.well-known/openid-configuration',
          'enabled');
        INSERT INTO trust_source
          (id, tenant_id, name, kind, exact_issuer, discovery_url, audiences, algorithms,
           proof_bounds, assertion_profile, replay_mode, status) VALUES
          ('src_a', 'ten_a', 'github', 'oidc_discovery',
           'https://token.actions.githubusercontent.com',
           'https://token.actions.githubusercontent.com/.well-known/openid-configuration',
           '["https://identity.example.com"]', '["RS256"]', '{}', 'on_demand_jwt',
           'single_use', 'enabled');
        INSERT INTO principal_binding
          (id, tenant_id, name, trust_source_id, profile, claim_match_policy,
           workload_principal_id, status)
          SELECT id, 'ten_a', 'binding-' || id, 'src_a', 'github_production',
            jsonb_build_object('repository_owner_id', '123456', 'repository_id', '456789',
              'event_name', 'push', 'ref', 'refs/heads/main', 'environment', environment,
              'workflow_ref', 'acme/platform/.github/workflows/deploy.yml@refs/heads/main'),
            workload, status
          FROM (VALUES
            ('bnd_1', 'production-1', 'wld_1', 'enabled'),
            ('bnd_2', 'production-2', 'wld_1', 'enabled'),
            ('bnd_3', 'production-3', 'wld_1', 'enabled'),
            ('bnd_off', 'staging', 'wld_1', 'disabled'),
            ('bnd_w2', 'production-w2', 'wld_2', 'enabled'))
          AS b(id, environment, workload, status);
        INSERT INTO service_identity
          (id, tenant_id, name, max_scopes, max_resource_constraints, status) VALUES
          ('svc_1', 'ten_a', 'service-svc_1', '["read", "deploy:write"]', '{"version": 1}', 'enabled'),
          ('svc_2', 'ten_a', 'service-svc_2', '["read", "deploy:write"]', '{"version": 1}', 'enabled');
        INSERT INTO service_identity_resource_server (service_id, tenant_id, resource_server_id)
          VALUES ('svc_1', 'ten_a', 'rs_1'), ('svc_2', 'ten_a', 'rs_1');
        INSERT INTO admin_identity (id, status, created_at)
          SELECT id, 'enabled', timestamptz 'epoch' + interval '1790000000 seconds'
          FROM unnest(ARRAY['adm_trust_a', 'adm_both_a', 'adm_sec2', 'adm_aud']) AS a(id);
        INSERT INTO admin_credential
          (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) VALUES
          ('crd_adm_trust_a', 'adm_trust_a', 'key_trust_a', 'ed25519', 'deployment/operator-ca', 'enabled'),
          ('crd_adm_both_a', 'adm_both_a', 'key_both_a', 'ed25519', 'deployment/operator-ca', 'enabled'),
          ('crd_adm_sec2', 'adm_sec2', 'key_sec2', 'ed25519', 'deployment/operator-ca', 'enabled'),
          ('crd_adm_aud', 'adm_aud', 'key_aud', 'ed25519', 'deployment/operator-ca', 'enabled');
        INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) VALUES
          ('rb_adm_trust_a_0', 'adm_trust_a', 'trust_admin', 'ten_a', 'enabled'),
          ('rb_adm_both_a_0', 'adm_both_a', 'trust_admin', 'ten_a', 'enabled'),
          ('rb_adm_both_a_1', 'adm_both_a', 'security_admin', NULL, 'enabled'),
          ('rb_adm_sec2_0', 'adm_sec2', 'security_admin', NULL, 'enabled'),
          ('rb_adm_aud_0', 'adm_aud', 'auditor', NULL, 'enabled');
        UPDATE instance_security_policy
          SET widening_second_approver = true, revision = revision + 1;
    "#;

    async fn seed(pool: &PgPool) {
        let mut transaction = pool.begin().await.unwrap();
        bootstrap_instance(
            &mut transaction,
            &BootstrapRequest {
                instance_id: INSTANCE_ID,
                admin_id: "adm_first",
                credential_id: "crd_first",
                public_identity: "spki-sha256:first",
                trust_anchor_ref: "deployment/operator-ca",
                binding_id: "rb_first",
                recovery_public_key: &[0x11; 32],
                audit_event_id: "aud_bootstrap",
                now: at(0),
            },
        )
        .await
        .unwrap();
        sqlx::raw_sql(SEED)
            .execute(&mut *transaction)
            .await
            .unwrap();
        transaction.commit().await.unwrap();
    }

    /// A direct, enabled grant `name` of `wld_1`, bindings `bnd_1` and
    /// `bnd_2`, audiences `rs_1` and `rs_3`.
    fn direct(name: &str) -> GrantCreate {
        GrantCreate {
            name: name.into(),
            actor_principal_id: "wld_1".into(),
            target_service_id: None,
            mode: GrantMode::Direct,
            scopes: strings(&["read", "deploy:write"]),
            default_scopes: Some(strings(&["read"])),
            resource_constraints: object(json!({"version": 1})),
            max_ttl: 300,
            valid_until: Some(stored(2_000_000)),
            status: Status::Enabled,
            activation_state: ActivationState::NotRequired,
            allowed_binding_ids: strings(&["bnd_1", "bnd_2"]),
            resource_server_ids: strings(&["rs_1", "rs_3"]),
        }
    }

    /// A delegation of `wld_1` on `service` (audience `rs_1`): its plan
    /// carries the service principal.
    fn delegation(name: &str, service: &str) -> GrantCreate {
        GrantCreate {
            target_service_id: Some(service.into()),
            mode: GrantMode::Delegation,
            scopes: strings(&["read"]),
            resource_server_ids: strings(&["rs_1"]),
            ..direct(name)
        }
    }

    /// [`prepare_approval`] by [`KEY_SEC2`] on the tenant path at `at(6)`.
    async fn prepare(pool: &PgPool, op: &str) -> PreparedApproval {
        prepare_approval(
            pool,
            KEY_SEC2,
            TENANT_A,
            op,
            DEFAULT_ALLOWED_ALGORITHMS,
            at(6),
        )
        .await
        .unwrap()
    }

    fn echo(pending: &PendingOperation) -> ApprovalEcho {
        ApprovalEcho {
            request_digest: pending.request_digest,
            expected_revision: pending.expected_revision,
        }
    }

    /// The IDs of an approval of `op`, told apart by `tag`.
    struct Ids([String; 3]);

    impl Ids {
        fn new(op: &str, tag: &str) -> Self {
            Self([
                format!("appr_{op}_{tag}"),
                format!("evt_appr_{op}_{tag}"),
                format!("evt_write_{op}_{tag}"),
            ])
        }

        fn get(&self) -> ApprovalIds<'_> {
            ApprovalIds {
                approve_operation_id: &self.0[0],
                approve_event_id: &self.0[1],
                write_event_id: &self.0[2],
            }
        }
    }

    /// A cancel of `op` by its requester at `at(7)`, committed.
    async fn cancel(pool: &PgPool, op: &str) {
        let mut transaction = pool.begin().await.unwrap();
        cancel_in(&mut transaction, op).await.unwrap();
        transaction.commit().await.unwrap();
    }

    async fn cancel_in(
        transaction: &mut Transaction<'_, Postgres>,
        op: &str,
    ) -> Result<(), ApprovalError> {
        let (revoking_operation_id, event_id) =
            (format!("cancel_{op}"), format!("evt_cancel_{op}"));
        let ids = RevokeIds {
            revoking_operation_id: &revoking_operation_id,
            event_id: &event_id,
        };
        cancel_operation(transaction, KEY_TRUST_A, TENANT_A, op, &ids, at(7)).await
    }

    /// Every row of [`COMPARED`] as text, but the database's default
    /// `created_at`.
    async fn snapshot(connection: &mut PgConnection) -> Vec<String> {
        let mut rows = Vec::new();
        for table in COMPARED {
            let texts: Vec<String> = sqlx::query_scalar(AssertSqlSafe(format!(
                "SELECT (to_jsonb(t) - 'created_at')::text FROM {table} AS t ORDER BY 1"
            )))
            .fetch_all(&mut *connection)
            .await
            .unwrap();
            rows.extend(texts.into_iter().map(|text| format!("{table} {text}")));
        }
        rows
    }

    /// The first row where two snapshots differ, cut short, or none.
    fn difference(left: &[String], right: &[String]) -> Option<String> {
        if left == right {
            return None;
        }
        let at = left
            .iter()
            .zip(right)
            .position(|(left, right)| left != right)
            .unwrap_or(left.len().min(right.len()));
        let cut = |rows: &[String]| {
            rows.get(at)
                .map(|row| row.chars().take(600).collect::<String>())
        };
        Some(format!(
            "row {at} of {} and {}: {:?} / {:?}",
            left.len(),
            right.len(),
            cut(left),
            cut(right)
        ))
    }

    /// The pilot's error as its `Debug`, or `Ok`.
    fn error<T>(result: Result<T, PilotError>) -> String {
        match result {
            Ok(_) => "Ok".into(),
            Err(err) => format!("{err:?}"),
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Side {
        Service,
        Pilot,
    }

    /// One approval: the grant, or the service's error (for the pilot, the
    /// service's error in its place) as its `Debug`; and the side's own
    /// error, or `Ok`.
    #[derive(Debug)]
    struct Outcome {
        result: Result<ServiceGrant, String>,
        own: String,
    }

    /// An approval of `prepared` by `key` on `side` in `transaction`. A
    /// pilot's approval is checked against its intent: every record it
    /// wrote is a step of the intent, in its order ([`assert_recorded`]).
    async fn approve_on(
        transaction: &mut Transaction<'_, Postgres>,
        side: Side,
        key: &str,
        prepared: &PreparedApproval,
        echo: &ApprovalEcho,
        ids: &ApprovalIds<'_>,
        now: SystemTime,
    ) -> Outcome {
        let clock = Fixed(now);
        match side {
            Side::Service => {
                let result =
                    approve_operation(transaction, key, TENANT_A, prepared, echo, ids, &clock)
                        .await;
                match result {
                    Ok(Applied::ServiceGrant(row)) => Outcome {
                        result: Ok(row),
                        own: "Ok".into(),
                    },
                    Ok(other) => panic!("not a grant: {other:?}"),
                    Err(err) => Outcome {
                        result: Err(format!("{err:?}")),
                        own: format!("{err:?}"),
                    },
                }
            }
            Side::Pilot => {
                let request = PilotRequest {
                    approver_public_identity: key,
                    scope: TENANT_A,
                    prepared,
                    echo,
                };
                match approve_with_core(transaction, &request, ids, &clock).await {
                    Ok(approved) => {
                        assert_recorded(transaction, &approved, ids).await;
                        Outcome {
                            result: Ok(approved.row),
                            own: "Ok".into(),
                        }
                    }
                    Err(err) => Outcome {
                        result: Err(err.as_service()),
                        own: format!("{err:?}"),
                    },
                }
            }
        }
    }

    /// An audit event as stored: sequence, tenant, actor, action, object,
    /// revisions, outcome, microseconds since the epoch.
    type EventRow = (
        i64,
        Option<String>,
        String,
        String,
        String,
        Option<i64>,
        Option<i64>,
        String,
        i64,
    );

    async fn event_row(connection: &mut PgConnection, id: &str) -> EventRow {
        sqlx::query_as(
            "SELECT sequence, tenant_id, actor, action, object_id, previous_revision, \
             new_revision, outcome, (extract(epoch FROM timestamp) * 1000000)::bigint \
             FROM audit_event WHERE id = $1",
        )
        .bind(id)
        .fetch_one(connection)
        .await
        .unwrap()
    }

    fn micros_of(time: Option<SystemTime>) -> Option<i64> {
        time.and_then(microseconds_since_epoch)
    }

    /// What the pilot wrote is its intent's steps, in order (as
    /// `tests/grant_approval.rs` checks the service's): the approve event
    /// by the approver from the operation's revision to the next; the
    /// approval operation, whose `audit_id` is the approve event's ID; the
    /// grant's event by the requester, after it; the consume, at the
    /// intent's one time.
    async fn assert_recorded(
        transaction: &mut Transaction<'_, Postgres>,
        approved: &Approved,
        ids: &ApprovalIds<'_>,
    ) {
        let intent = &approved.intent;
        let tenant = Some(text(intent.tenant_id()).unwrap());
        let at = intent.at().0;
        let steps = intent.steps();
        assert_eq!(steps.len(), 4);
        let AuditRecord::ApproveEvent { approve_event } = &steps[0] else {
            panic!("the first step is not the approve event");
        };
        let operation_id = text(&approve_event.operation_id).unwrap();
        let approve = event_row(transaction, ids.approve_event_id).await;
        assert_eq!(
            (
                &approve.1,
                &approve.2,
                approve.3.as_str(),
                &approve.4,
                approve.5,
                approve.6,
                approve.7.as_str(),
                approve.8
            ),
            (
                &tenant,
                &AuditActor::Operator(text(&approve_event.actor).unwrap()).canonical_json(),
                approval_shared::APPROVE_ACTION,
                &operation_id,
                approve_event.previous_revision.as_ref().map(|r| r.0),
                Some(approve_event.new_revision.0),
                OUTCOME_SUCCESS,
                at
            )
        );
        assert_eq!(approve_event.at.0, at);

        let AuditRecord::ApprovalOperation { approval_operation } = &steps[1] else {
            panic!("the second step is not the approval operation");
        };
        let approval = lock_administrative_operation(transaction, ids.approve_operation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (
                approval.kind.as_str(),
                approval.tenant_id.as_ref(),
                approval.actor_id,
                approval.approves_operation_id,
                &approval.request_digest,
                approval.expected_revision,
                approval.audit_id.as_str(),
                approval.outcome.as_str(),
                approval.expires_at,
                approval.immutable_plan.is_empty(),
            ),
            (
                approval_shared::APPROVE_KIND,
                tenant.as_ref(),
                text(&approval_operation.actor).unwrap(),
                Some(text(&approval_operation.approves).unwrap()),
                &approval_operation.digest.bytes,
                approval_operation.expected_revision.0,
                ids.approve_event_id,
                OUTCOME_SUCCESS,
                None,
                true,
            )
        );

        let AuditRecord::GrantCreateEvent { grant_create_event } = &steps[2] else {
            panic!("the third step is not the grant's event");
        };
        let write = event_row(transaction, ids.write_event_id).await;
        assert_eq!(
            (
                &write.1,
                &write.2,
                write.3.as_str(),
                &write.4,
                write.5,
                write.6,
                write.7.as_str(),
                write.8
            ),
            (
                &tenant,
                &AuditActor::Operator(text(&grant_create_event.actor).unwrap()).canonical_json(),
                workload_shared::GRANT_CREATE_ACTION,
                &text(&grant_create_event.grant_id).unwrap(),
                grant_create_event.previous_revision.as_ref().map(|r| r.0),
                Some(grant_create_event.new_revision.0),
                OUTCOME_SUCCESS,
                at
            )
        );
        assert_eq!(write.0, approve.0 + 1, "the grant's event follows");
        assert_eq!(&write.4, &approved.row.id);

        let AuditRecord::ConsumeApplied { consume_applied } = &steps[3] else {
            panic!("the fourth step is not the consume");
        };
        let consumed = lock_administrative_operation(transaction, &operation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(text(&consume_applied.operation_id).unwrap(), operation_id);
        assert_eq!(
            (
                micros_of(consumed.consumed_at),
                consumed.outcome.as_str(),
                consumed.revision
            ),
            (Some(at), OUTCOME_APPLIED, approve_event.new_revision.0)
        );
        assert_eq!(consume_applied.at.0, at);
    }

    /// Both sides on one database, each in a transaction rolled back after
    /// `setup` (SQL run first in it): the rows before, each side's outcome
    /// and rows after.
    struct Compared {
        before: Vec<String>,
        service: Outcome,
        service_after: Vec<String>,
        pilot: Outcome,
        pilot_after: Vec<String>,
    }

    impl Compared {
        /// Both sides answer the same (the pilot's error mapped to the
        /// service's) and leave the same rows; an error leaves none. The
        /// pilot's own outcome.
        #[track_caller]
        fn same(&self) -> &str {
            assert_eq!(
                self.service.result, self.pilot.result,
                "pilot: {}",
                self.pilot.own
            );
            if let Some(difference) = difference(&self.service_after, &self.pilot_after) {
                panic!("the rows differ: {difference}");
            }
            if self.pilot.result.is_err() {
                assert_eq!(difference(&self.before, &self.pilot_after), None);
            }
            &self.pilot.own
        }

        /// The service applied and the pilot refused, with `own`, leaving
        /// nothing.
        #[track_caller]
        fn applied_by_the_service_only(&self, own: &str) {
            assert!(self.service.result.is_ok(), "{:?}", self.service);
            assert_eq!(self.pilot.own, own);
            assert_eq!(difference(&self.before, &self.pilot_after), None);
        }
    }

    async fn compare(
        pool: &PgPool,
        setup: &str,
        key: &str,
        prepared: &PreparedApproval,
        echo: &ApprovalEcho,
        now: SystemTime,
    ) -> Compared {
        let ids = Ids::new(prepared.operation_id(), "cmp");
        let mut runs = Vec::new();
        for side in [Side::Service, Side::Pilot] {
            let mut transaction = pool.begin().await.unwrap();
            if !setup.is_empty() {
                sqlx::raw_sql(AssertSqlSafe(setup.to_owned()))
                    .execute(&mut *transaction)
                    .await
                    .unwrap();
            }
            let before = snapshot(&mut transaction).await;
            let outcome =
                approve_on(&mut transaction, side, key, prepared, echo, &ids.get(), now).await;
            let after = snapshot(&mut transaction).await;
            transaction.rollback().await.unwrap();
            runs.push((before, outcome, after));
        }
        let (pilot_before, pilot, pilot_after) = runs.pop().unwrap();
        let (before, service, service_after) = runs.pop().unwrap();
        assert_eq!(before, pilot_before);
        Compared {
            before,
            service,
            service_after,
            pilot,
            pilot_after,
        }
    }

    /// A pending create of `new` by [`KEY_TRUST_A`] and its approval as
    /// prepared by [`KEY_SEC2`].
    async fn pending(
        pool: &PgPool,
        ids: &dyn IdGenerator,
        new: &GrantCreate,
    ) -> (PendingOperation, PreparedApproval) {
        let pending = request(pool, ids, KEY_TRUST_A, new).await;
        let prepared = prepare(pool, &pending.id).await;
        (pending, prepared)
    }

    /// Direct and delegated creates, with their lists in the requested
    /// order or reversed, and a `jsonb` number the plan renders as `1e16`:
    /// the pilot writes exactly the service's rows (the grant, its list
    /// rows, the approval operation, the consumed operation, both events
    /// with their hashes and the chain head) and answers the same grant.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn the_pilot_writes_the_services_rows() {
        let db = Db::create().await;
        let pool = db.pool();
        let ids = SequentialIds::with_seed(1);
        let creates = [
            direct("grant-direct"),
            delegation("grant-delegated", "svc_1"),
            GrantCreate {
                allowed_binding_ids: strings(&["bnd_2", "bnd_1"]),
                resource_server_ids: strings(&["rs_3", "rs_1"]),
                ..direct("grant-reversed")
            },
            GrantCreate {
                resource_constraints: object(json!({"version": 1, "n": 1e16})),
                ..direct("grant-number")
            },
        ];
        for new in &creates {
            let (pending, prepared) = pending(pool, &ids, new).await;
            let compared = compare(pool, "", KEY_SEC2, &prepared, &echo(&pending), at(10)).await;
            assert_eq!(compared.same(), "Ok", "{}", new.name);
            let row = compared.pilot.result.as_ref().unwrap();
            assert_eq!((row.name.as_str(), row.revision), (new.name.as_str(), 1));
        }
        db.drop().await;
    }

    /// A list member repeated in the request fails the insert of the list
    /// rows on both sides, with the same error; nothing is written.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_repeated_list_member_fails_the_insert_on_both_sides() {
        let db = Db::create().await;
        let pool = db.pool();
        let ids = SequentialIds::with_seed(2);
        let new = GrantCreate {
            allowed_binding_ids: strings(&["bnd_1", "bnd_2", "bnd_1"]),
            ..direct("grant-repeated")
        };
        let (pending, prepared) = pending(pool, &ids, &new).await;
        let compared = compare(pool, "", KEY_SEC2, &prepared, &echo(&pending), at(10)).await;
        let own = compared.same();
        assert_eq!(
            own,
            "Service(Grant(Registry(AlreadyExists { constraint: \"service_grant_binding_pkey\" })))"
        );
        db.drop().await;
    }

    /// Triggers that write a row unlike the plan: `scopes` reordered, a
    /// value of `resource_constraints` changed, `max_ttl` lowered, or the
    /// binding `bnd_2` swapped for `bnd_3` (the lists `[bnd_2, bnd_1]`
    /// requested, `[bnd_1, bnd_3]` written). The service applies each; the
    /// core refuses each with `PlanIntegrity`, and the pilot's savepoint
    /// takes the insert back.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_written_row_unlike_the_plan_is_refused_and_rolled_back() {
        let db = Db::create().await;
        let pool = db.pool();
        let ids = SequentialIds::with_seed(3);
        let new = GrantCreate {
            allowed_binding_ids: strings(&["bnd_2", "bnd_1"]),
            ..direct("grant-unlike")
        };
        let (pending, prepared) = pending(pool, &ids, &new).await;
        let trigger = |table: &str, body: &str| {
            format!(
                "CREATE FUNCTION pilot_unlike() RETURNS trigger LANGUAGE plpgsql AS $$ \
                 BEGIN {body} RETURN NEW; END $$; \
                 CREATE TRIGGER pilot_unlike BEFORE INSERT ON {table} \
                 FOR EACH ROW EXECUTE FUNCTION pilot_unlike();"
            )
        };
        for setup in [
            trigger(
                "service_grant",
                "NEW.scopes := (SELECT jsonb_agg(e ORDER BY o DESC) \
                 FROM jsonb_array_elements(NEW.scopes) WITH ORDINALITY AS s(e, o));",
            ),
            trigger(
                "service_grant",
                "NEW.resource_constraints := jsonb_set(NEW.resource_constraints, \
                 '{version}', '2');",
            ),
            trigger("service_grant", "NEW.max_ttl := NEW.max_ttl - 1;"),
            trigger(
                "service_grant_binding",
                "IF NEW.binding_id = 'bnd_2' THEN NEW.binding_id := 'bnd_3'; END IF;",
            ),
        ] {
            let compared =
                compare(pool, &setup, KEY_SEC2, &prepared, &echo(&pending), at(10)).await;
            compared.applied_by_the_service_only("Refused(PlanIntegrity)");
            assert_eq!(compared.pilot.result, Err("PlanIntegrity".to_owned()));
        }
        db.drop().await;
    }

    /// Rewrites the stored plan of `id` and its expected revision, past
    /// the immutability guard, with the digest of the tenant envelope;
    /// returns the echo an approver of it sends.
    async fn rewrite(
        pool: &PgPool,
        id: &str,
        plan: &JsonObject,
        expected_revision: i64,
    ) -> ApprovalEcho {
        let mut transaction = pool.begin().await.unwrap();
        let row = lock_administrative_operation(&mut transaction, id)
            .await
            .unwrap()
            .unwrap();
        let expires_at = row.expires_at.unwrap().duration_since(UNIX_EPOCH).unwrap();
        let digest = DigestEnvelope {
            id,
            tenant_id: row.tenant_id.as_deref(),
            actor_id: &row.actor_id,
            kind: &row.kind,
            expected_revision,
            expires_at_us: i64::try_from(expires_at.as_micros()).unwrap(),
            plan,
        }
        .digest()
        .unwrap();
        sqlx::raw_sql(
            "ALTER TABLE administrative_operation \
             DISABLE TRIGGER administrative_operation_immutable",
        )
        .execute(&mut *transaction)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE administrative_operation SET immutable_plan = $2, request_digest = $3, \
             expected_revision = $4, revision = revision + 1 WHERE id = $1",
        )
        .bind(id)
        .bind(Json(plan))
        .bind(digest.as_bytes().to_vec())
        .bind(expected_revision)
        .execute(&mut *transaction)
        .await
        .unwrap();
        sqlx::raw_sql(
            "ALTER TABLE administrative_operation \
             ENABLE ALWAYS TRIGGER administrative_operation_immutable",
        )
        .execute(&mut *transaction)
        .await
        .unwrap();
        transaction.commit().await.unwrap();
        ApprovalEcho {
            request_digest: digest,
            expected_revision,
        }
    }

    /// Deletes the rows of each table where its condition holds, as setup
    /// SQL, past the registry's delete guards (the table's own triggers,
    /// off for the statement; its foreign keys still checked): a
    /// dependency missing, which no write of the service leaves.
    fn deleted(rows: &[(&str, &str)]) -> String {
        rows.iter()
            .map(|(table, condition)| {
                format!(
                    "ALTER TABLE {table} DISABLE TRIGGER USER; \
                     DELETE FROM {table} WHERE {condition}; \
                     ALTER TABLE {table} ENABLE TRIGGER USER;"
                )
            })
            .collect()
    }

    /// `set` on the row `id` of `table` at its revision, past its revision
    /// trigger, as setup SQL: an object unequal to the plan's at the plan's
    /// revision.
    fn tampered(table: &str, id: &str, set: &str) -> String {
        format!(
            "ALTER TABLE {table} DISABLE TRIGGER {table}_revision; \
             UPDATE {table} SET {set} WHERE id = '{id}'; \
             ALTER TABLE {table} ENABLE ALWAYS TRIGGER {table}_revision;"
        )
    }

    /// Each early return of the core's steps (and the service's own steps
    /// before them) answers the service's error, and both sides leave
    /// nothing: the approver is the requester, the approver is no
    /// approver, the operation is consumed or cancelled, its digest is not
    /// its row's, the echo's digest or revision differs, the tenant is
    /// disabled, an assignment is missing or disabled, the actor is
    /// missing, the target is missing, a binding is missing, a binding, a
    /// resource server or the service principal moved, or a binding or a
    /// resource server is unequal at its revision.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn each_early_refusal_is_the_services() {
        let db = Db::create().await;
        let pool = db.pool();
        let ids = SequentialIds::with_seed(4);
        let (direct_op, direct_prepared) = pending(pool, &ids, &direct("grant-d")).await;
        let (delegated_op, delegated_prepared) =
            pending(pool, &ids, &delegation("grant-g", "svc_1")).await;
        let (svc2_op, svc2_prepared) = pending(pool, &ids, &delegation("grant-g2", "svc_2")).await;
        let actor2 = GrantCreate {
            actor_principal_id: "wld_2".into(),
            allowed_binding_ids: strings(&["bnd_w2"]),
            ..direct("grant-a2")
        };
        let (actor2_op, actor2_prepared) = pending(pool, &ids, &actor2).await;
        let bnd3 = GrantCreate {
            allowed_binding_ids: strings(&["bnd_1", "bnd_3"]),
            ..direct("grant-b3")
        };
        let (bnd3_op, bnd3_prepared) = pending(pool, &ids, &bnd3).await;
        let (cancelled_op, cancelled_prepared) = pending(pool, &ids, &direct("grant-x")).await;
        cancel(pool, &cancelled_op.id).await;
        // Applied: a delegation, whose grant names neither `rs_3` nor
        // `bnd_3`, which cases below delete.
        let consumed = delegation("grant-y", "svc_1");
        let (consumed_op, consumed_prepared) = pending(pool, &ids, &consumed).await;
        let mut transaction = pool.begin().await.unwrap();
        let first = Ids::new(&consumed_op.id, "first");
        let outcome = approve_on(
            &mut transaction,
            Side::Service,
            KEY_SEC2,
            &consumed_prepared,
            &echo(&consumed_op),
            &first.get(),
            at(10),
        )
        .await;
        assert_eq!(outcome.own, "Ok");
        transaction.commit().await.unwrap();

        let cases: [(
            &str,
            &PendingOperation,
            &PreparedApproval,
            String,
            &str,
            &str,
        ); 15] = [
            (
                "disabled tenant",
                &direct_op,
                &direct_prepared,
                "UPDATE tenant SET status = 'disabled', revision = revision + 1 \
                 WHERE id = 'ten_a'"
                    .into(),
                "Grant(TenantDisabled)",
                "Refused(TenantDisabled)",
            ),
            (
                "missing assignment",
                &direct_op,
                &direct_prepared,
                deleted(&[("audience_tenant_assignment", "id = 'ata_3'")]),
                "Grant(Registry(Invariant { kind: ForeignKey, \
                 constraint: Some(\"service_grant_resource_server_assignment_fkey\") }))",
                "Refused(AssignmentMissing)",
            ),
            (
                "disabled assignment",
                &direct_op,
                &direct_prepared,
                "UPDATE audience_tenant_assignment SET status = 'disabled', \
                 revision = revision + 1 WHERE id = 'ata_3'"
                    .into(),
                "Grant(Registry(Invariant { kind: AssignmentActive, \
                 constraint: Some(\"service_grant_resource_server_assignment_active\") }))",
                "Refused(AssignmentDisabled)",
            ),
            (
                "missing actor",
                &actor2_op,
                &actor2_prepared,
                deleted(&[
                    ("principal_binding", "id = 'bnd_w2'"),
                    ("principal", "id = 'wld_2'"),
                ]),
                "Grant(Registry(Invariant { kind: ForeignKey, \
                 constraint: Some(\"service_grant_actor_principal_id_fkey\") }))",
                "Refused(ActorNotWorkload)",
            ),
            (
                "missing target",
                &svc2_op,
                &svc2_prepared,
                deleted(&[
                    ("service_identity_resource_server", "service_id = 'svc_2'"),
                    ("service_identity", "id = 'svc_2'"),
                ]),
                "Grant(Registry(Invariant { kind: ForeignKey, \
                 constraint: Some(\"service_grant_target_service_id_fkey\") }))",
                "Refused(TargetServiceMissing)",
            ),
            (
                "missing binding",
                &bnd3_op,
                &bnd3_prepared,
                deleted(&[("principal_binding", "id = 'bnd_3'")]),
                "Grant(Registry(Invariant { kind: ForeignKey, \
                 constraint: Some(\"service_grant_binding_binding_id_fkey\") }))",
                "Refused(BindingNotActors)",
            ),
            (
                "moved binding",
                &direct_op,
                &direct_prepared,
                "UPDATE principal_binding SET name = 'moved-bnd_2', revision = revision + 1 \
                 WHERE id = 'bnd_2'"
                    .into(),
                "Grant(Registry(StaleRevision))",
                "Refused(StaleRevision)",
            ),
            (
                "moved resource server",
                &direct_op,
                &direct_prepared,
                "UPDATE resource_server SET name = 'Moved', revision = revision + 1 \
                 WHERE id = 'rs_3'"
                    .into(),
                "Grant(Registry(StaleRevision))",
                "Refused(StaleRevision)",
            ),
            (
                "moved service principal",
                &delegated_op,
                &delegated_prepared,
                "UPDATE principal SET name = 'moved-svc_1', revision = revision + 1 \
                 WHERE id = 'svc_1'"
                    .into(),
                "Grant(Registry(StaleRevision))",
                "Refused(StaleRevision)",
            ),
            (
                "unequal binding",
                &direct_op,
                &direct_prepared,
                tampered("principal_binding", "bnd_2", "name = 'tampered-bnd_2'"),
                "PlanIntegrity",
                "Refused(PlanIntegrity)",
            ),
            (
                "unequal resource server",
                &direct_op,
                &direct_prepared,
                tampered("resource_server", "rs_3", "name = 'Tampered'"),
                "PlanIntegrity",
                "Refused(PlanIntegrity)",
            ),
            (
                "digest not the row's",
                &direct_op,
                &direct_prepared,
                format!(
                    "ALTER TABLE administrative_operation DISABLE TRIGGER USER; \
                     UPDATE administrative_operation SET request_digest = sha256('x') \
                     WHERE id = '{}'; \
                     ALTER TABLE administrative_operation ENABLE TRIGGER USER;",
                    direct_op.id
                ),
                "PlanIntegrity",
                "Refused(PlanIntegrity)",
            ),
            (
                "cancelled",
                &cancelled_op,
                &cancelled_prepared,
                String::new(),
                "NotApprovable(Revoked)",
                "Refused(Revoked)",
            ),
            (
                "consumed",
                &consumed_op,
                &consumed_prepared,
                String::new(),
                "NotApprovable(Consumed)",
                "Refused(Consumed)",
            ),
            (
                "requester's role disabled",
                &direct_op,
                &direct_prepared,
                "UPDATE admin_role_binding SET status = 'disabled', revision = revision + 1 \
                 WHERE id = 'rb_adm_trust_a_0'"
                    .into(),
                "RequesterNotAuthorized",
                "Service(RequesterNotAuthorized)",
            ),
        ];
        for (name, pending, prepared, setup, service, own) in &cases {
            let compared = compare(pool, setup, KEY_SEC2, prepared, &echo(pending), at(10)).await;
            assert_eq!(compared.same(), *own, "{name}");
            assert_eq!(compared.service.result, Err(service.to_string()), "{name}");
        }

        // The echo: another operation's digest, another revision.
        let other = echo(&delegated_op);
        for (name, echo) in [
            (
                "echoed digest",
                ApprovalEcho {
                    request_digest: other.request_digest,
                    ..echo(&direct_op)
                },
            ),
            (
                "echoed revision",
                ApprovalEcho {
                    expected_revision: 7,
                    ..echo(&direct_op)
                },
            ),
        ] {
            let compared = compare(pool, "", KEY_SEC2, &direct_prepared, &echo, at(10)).await;
            assert_eq!(compared.same(), "Refused(EchoMismatch)", "{name}");
        }

        // The approver: the requester itself, or an auditor (the service's
        // own steps, which the pilot runs first).
        let both_op = request(pool, &ids, KEY_BOTH_A, &direct("grant-self")).await;
        let both_prepared = prepare_approval(
            pool,
            KEY_SEC2,
            TENANT_A,
            &both_op.id,
            DEFAULT_ALLOWED_ALGORITHMS,
            at(6),
        )
        .await
        .unwrap();
        let compared = compare(
            pool,
            "",
            KEY_BOTH_A,
            &both_prepared,
            &echo(&both_op),
            at(10),
        )
        .await;
        assert_eq!(compared.same(), "Service(SelfApproval)");
        let compared = compare(
            pool,
            "",
            KEY_AUD,
            &direct_prepared,
            &echo(&direct_op),
            at(10),
        )
        .await;
        assert_eq!(compared.same(), "Service(Unauthorized)");
        db.drop().await;
    }

    /// An operation whose stored expected revision is not 0 (rewritten
    /// with its digest): the service applies it; the core refuses it with
    /// `PlanIntegrity`, before reading any dependency.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn an_expected_revision_other_than_zero_is_refused_by_the_core_only() {
        let db = Db::create().await;
        let pool = db.pool();
        let ids = SequentialIds::with_seed(5);
        let pending = request(pool, &ids, KEY_TRUST_A, &direct("grant-rev")).await;
        let plan = {
            let mut transaction = pool.begin().await.unwrap();
            let row = lock_administrative_operation(&mut transaction, &pending.id)
                .await
                .unwrap()
                .unwrap();
            transaction.rollback().await.unwrap();
            row.immutable_plan
        };
        let echo = rewrite(pool, &pending.id, &plan, 1).await;
        let prepared = prepare(pool, &pending.id).await;
        let compared = compare(pool, "", KEY_SEC2, &prepared, &echo, at(10)).await;
        compared.applied_by_the_service_only("Refused(PlanIntegrity)");
        db.drop().await;
    }

    /// The expiry, on the one clock sample after the insert, floored to the
    /// microsecond: one microsecond before it (with sub-microsecond
    /// digits) applies on both sides; at it, both refuse `Expired`.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn the_expiry_boundary_is_the_services() {
        let db = Db::create().await;
        let pool = db.pool();
        let ids = SequentialIds::with_seed(6);
        let (pending, prepared) = pending(pool, &ids, &direct("grant-expiry")).await;
        assert_eq!(pending.expires_at, stored(5 + DAY));
        let before = stored(5 + DAY - 1) + Duration::from_nanos(999);
        let compared = compare(pool, "", KEY_SEC2, &prepared, &echo(&pending), before).await;
        assert_eq!(compared.same(), "Ok");
        let compared = compare(
            pool,
            "",
            KEY_SEC2,
            &prepared,
            &echo(&pending),
            stored(5 + DAY),
        )
        .await;
        assert_eq!(compared.same(), "Refused(Expired)");
        assert_eq!(
            compared.service.result,
            Err("NotApprovable(Expired)".to_owned())
        );
        db.drop().await;
    }

    /// A failed append (the grant's event under an ID already taken): both
    /// sides answer the same error; a caller that commits after the error
    /// commits nothing, and the operation stays pending.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_failed_append_and_a_commit_after_the_error_leave_nothing() {
        let db = Db::create().await;
        let pool = db.pool();
        let ids = SequentialIds::with_seed(7);
        let (pending, prepared) = pending(pool, &ids, &direct("grant-append")).await;
        let taken = Ids([
            format!("appr_{}", pending.id),
            format!("evt_appr_{}", pending.id),
            "aud_bootstrap".to_owned(),
        ]);
        let mut connection = pool.acquire().await.unwrap();
        let before = snapshot(&mut connection).await;
        drop(connection);
        let mut errors = Vec::new();
        for side in [Side::Service, Side::Pilot] {
            let mut transaction = pool.begin().await.unwrap();
            let outcome = approve_on(
                &mut transaction,
                side,
                KEY_SEC2,
                &prepared,
                &echo(&pending),
                &taken.get(),
                at(10),
            )
            .await;
            transaction.commit().await.unwrap();
            let mut connection = pool.acquire().await.unwrap();
            assert_eq!(difference(&before, &snapshot(&mut connection).await), None);
            errors.push(outcome.result.unwrap_err());
        }
        assert_eq!(errors[0], errors[1]);
        assert_eq!(
            errors[0],
            "Registry(AlreadyExists { constraint: \"audit_event_pkey\" })"
        );
        // Still approvable.
        let compared = compare(pool, "", KEY_SEC2, &prepared, &echo(&pending), at(10)).await;
        assert_eq!(compared.same(), "Ok");
        db.drop().await;
    }

    /// A delegation plan whose target is dropped while the service
    /// principal's snapshot is kept: the plan reader does not parse it, so
    /// a new approval cannot be prepared (`PlanIntegrity`), an approval
    /// prepared before it is refused on both sides (the prepared digest is
    /// not the stored one), and the core's facts of the locked row, echoed
    /// and prepared at its own digest, are `PlanIntegrity`.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_plan_whose_target_is_dropped_is_plan_integrity() {
        let db = Db::create().await;
        let pool = db.pool();
        let ids = SequentialIds::with_seed(8);
        let (pending, stale) = pending(pool, &ids, &delegation("grant-drop", "svc_1")).await;
        let mut transaction = pool.begin().await.unwrap();
        let mut plan = lock_administrative_operation(&mut transaction, &pending.id)
            .await
            .unwrap()
            .unwrap()
            .immutable_plan;
        transaction.rollback().await.unwrap();
        assert!(plan["service_principal"].is_object());
        plan.insert("target_service_id".into(), Value::Null);
        assert!(CreateGrantPlan::from_plan(&plan).is_none());
        let echo = rewrite(pool, &pending.id, &plan, 0).await;

        let prepared = prepare_approval(
            pool,
            KEY_SEC2,
            TENANT_A,
            &pending.id,
            DEFAULT_ALLOWED_ALGORITHMS,
            at(6),
        )
        .await;
        assert_eq!(format!("{:?}", prepared.err()), "Some(PlanIntegrity)");
        let compared = compare(pool, "", KEY_SEC2, &stale, &echo, at(10)).await;
        assert_eq!(compared.same(), "Refused(EchoMismatch)");

        let mut transaction = pool.begin().await.unwrap();
        let locked = lock_administrative_operation(&mut transaction, &pending.id)
            .await
            .unwrap()
            .unwrap();
        transaction.rollback().await.unwrap();
        let (_, stale_plan) = approval_shared::grant_create(&stale).unwrap();
        let parsed = CreateGrantPlan::from_plan(&locked.immutable_plan);
        let facts = operation_facts(
            &locked,
            "adm_sec2",
            (&echo.request_digest, stale_plan),
            &echo,
            parsed.as_ref(),
        );
        assert!(facts.plan.is_none());
        assert_eq!(begun(facts), "PlanIntegrity");
        db.drop().await;
    }

    /// The core's first two decisions: the refusal's name, or `begun`.
    fn begun(facts: OperationFacts) -> &'static str {
        match check_operation(facts).and_then(begin_grant_create) {
            Ok(_) => "begun",
            Err(refusal) => refusal_name(&refusal),
        }
    }

    /// The core's decisions up to the service principal, with an enabled
    /// tenant (or `tenant`), every resource server of `servers` assigned,
    /// a workload actor and an existing target: the refusal's name, or
    /// `passed`.
    fn through_principal(
        facts: OperationFacts,
        tenant: TenantState,
        servers: &[&str],
        principal: Option<(&str, i64)>,
    ) -> &'static str {
        let assignments: Vec<Assignment> = servers
            .iter()
            .map(|id| Assignment {
                resource_server_id: opaque(id),
                enabled: true,
            })
            .collect();
        let principal = principal.map(|(id, revision)| ObjectRead::<CorePrincipalKind> {
            id: opaque(id),
            revision: Revision(revision),
            as_planned: true,
        });
        let result = check_operation(facts)
            .and_then(begin_grant_create)
            .and_then(|step| check_tenant(step, tenant))
            .and_then(|step| check_assignments(step, &assignments))
            .and_then(|step| check_actor(step, true))
            .and_then(|step| check_target(step, true))
            .and_then(|step| check_principal(step, principal));
        match result {
            Ok(_) => "passed",
            Err(refusal) => refusal_name(&refusal),
        }
    }

    /// The refusals no stored row reaches through the adapter, on the
    /// facts of a real locked row with one fact changed: the approver is
    /// the requester (the service's own steps refuse that first), the plan
    /// does not parse or is not the prepared one, it does not convert, the
    /// operation has no tenant, no recomputed digest, a digest of another
    /// length, another prepared digest, no expiry; the tenant is missing
    /// (`TenantNotFound`, the service's `NotFound`); the target's principal
    /// is missing though its identity exists. And `RevisionOverflow`, on
    /// an operation at revision `i64::MAX` (the service would compute the
    /// next revision with `+ 1`): the pilot refuses it, reported as
    /// `PlanIntegrity`, and writes nothing.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn the_refusals_the_adapter_cannot_reach_are_the_cores() {
        let db = Db::create().await;
        let pool = db.pool();
        let ids = SequentialIds::with_seed(9);
        let (pending, prepared) = pending(pool, &ids, &delegation("grant-facts", "svc_1")).await;
        let echo = echo(&pending);
        let mut transaction = pool.begin().await.unwrap();
        let locked = lock_administrative_operation(&mut transaction, &pending.id)
            .await
            .unwrap()
            .unwrap();
        transaction.rollback().await.unwrap();
        let parsed = CreateGrantPlan::from_plan(&locked.immutable_plan);
        let facts = || {
            operation_facts(
                &locked,
                "adm_sec2",
                approval_shared::grant_create(&prepared).unwrap(),
                &echo,
                parsed.as_ref(),
            )
        };
        let svc_1 = parsed
            .as_ref()
            .and_then(|plan| plan.service_principal.as_ref())
            .and_then(|principal| principal["revision"].as_i64())
            .unwrap();
        assert_eq!(begun(facts()), "begun");
        assert_eq!(
            through_principal(
                facts(),
                TenantState::Enabled,
                &["rs_1"],
                Some(("svc_1", svc_1))
            ),
            "passed"
        );
        type Change = fn(&mut OperationFacts);
        let changes: [(&str, Change, &str); 9] = [
            (
                "self",
                |f| f.approver = opaque("adm_trust_a"),
                "SelfApproval",
            ),
            ("no plan", |f| f.plan = None, "PlanIntegrity"),
            (
                "not prepared",
                |f| f.plan_equals_prepared = false,
                "PlanIntegrity",
            ),
            (
                "not insertable",
                |f| f.plan.as_mut().unwrap().insertable = false,
                "PlanIntegrity",
            ),
            ("no tenant", |f| f.tenant_id = None, "PlanIntegrity"),
            (
                "no recomputed digest",
                |f| f.recomputed_digest = None,
                "PlanIntegrity",
            ),
            (
                "short digest",
                |f| {
                    f.stored_digest = Opaque::new(vec![0; 31]);
                    f.recomputed_digest = Some(Opaque::new(vec![0; 31]));
                },
                "PlanIntegrity",
            ),
            (
                "prepared digest",
                |f| f.prepared_digest = Opaque::new(vec![0; 32]),
                "EchoMismatch",
            ),
            ("no expiry", |f| f.expires_at = None, "PlanIntegrity"),
        ];
        for (name, change, expected) in changes {
            let mut changed = facts();
            change(&mut changed);
            assert_eq!(begun(changed), expected, "{name}");
        }
        assert_eq!(
            through_principal(facts(), TenantState::Missing, &["rs_1"], None),
            "TenantNotFound"
        );
        assert_eq!(
            format!("{:?}", service_error(&Refusal::TenantNotFound)),
            "Grant(Registry(NotFound))"
        );
        assert_eq!(
            through_principal(facts(), TenantState::Enabled, &["rs_1"], None),
            "TargetServiceMissing"
        );

        // Past the immutability and revision guards.
        let setup = format!(
            "ALTER TABLE administrative_operation DISABLE TRIGGER USER; \
             UPDATE administrative_operation SET revision = 9223372036854775807 \
             WHERE id = '{}'; \
             ALTER TABLE administrative_operation ENABLE TRIGGER USER;",
            pending.id
        );
        let mut transaction = pool.begin().await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(setup))
            .execute(&mut *transaction)
            .await
            .unwrap();
        let before = snapshot(&mut transaction).await;
        let ids = Ids::new(&pending.id, "max");
        let outcome = approve_on(
            &mut transaction,
            Side::Pilot,
            KEY_SEC2,
            &prepared,
            &echo,
            &ids.get(),
            at(10),
        )
        .await;
        assert_eq!(outcome.own, "Refused(RevisionOverflow)");
        assert_eq!(outcome.result, Err("PlanIntegrity".to_owned()));
        assert_eq!(difference(&before, &snapshot(&mut transaction).await), None);
        transaction.rollback().await.unwrap();
        db.drop().await;
    }

    /// Takes `locks` (SQL) in a transaction of its own, held until it is
    /// rolled back.
    async fn holding(pool: &PgPool, locks: &str) -> Transaction<'static, Postgres> {
        let mut holder = pool.begin().await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(locks.to_owned()))
            .execute(&mut *holder)
            .await
            .unwrap();
        holder
    }

    /// Whether both sides failed on a lock wait (`55P03`).
    #[track_caller]
    fn both_waited(compared: &Compared) {
        for outcome in [&compared.service, &compared.pilot] {
            let err = outcome.result.as_ref().unwrap_err();
            assert!(err.contains("55P03"), "{err}");
        }
    }

    /// While another connection holds the tenant row `FOR UPDATE`, an
    /// approval of a consumed operation, or with a wrong echo, is refused
    /// on both sides without waiting for it (each under a 2 s lock
    /// timeout); an approval that reaches the tenant step waits (the
    /// control, under 200 ms).
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn refusals_before_the_tenant_step_do_not_wait_for_its_lock() {
        let db = Db::create().await;
        let pool = db.pool();
        let ids = SequentialIds::with_seed(10);
        let (consumed, consumed_prepared) = pending(pool, &ids, &direct("grant-c")).await;
        let mut transaction = pool.begin().await.unwrap();
        let first = Ids::new(&consumed.id, "first");
        let outcome = approve_on(
            &mut transaction,
            Side::Service,
            KEY_SEC2,
            &consumed_prepared,
            &echo(&consumed),
            &first.get(),
            at(10),
        )
        .await;
        assert!(outcome.result.is_ok());
        transaction.commit().await.unwrap();
        let (open, open_prepared) = pending(pool, &ids, &direct("grant-o")).await;

        let holder = holding(pool, "SELECT FROM tenant WHERE id = 'ten_a' FOR UPDATE").await;
        let compared = compare(
            pool,
            NO_WAIT,
            KEY_SEC2,
            &consumed_prepared,
            &echo(&consumed),
            at(10),
        )
        .await;
        assert_eq!(compared.same(), "Refused(Consumed)");
        let wrong = ApprovalEcho {
            expected_revision: 3,
            ..echo(&open)
        };
        let compared = compare(pool, NO_WAIT, KEY_SEC2, &open_prepared, &wrong, at(10)).await;
        assert_eq!(compared.same(), "Refused(EchoMismatch)");
        let compared = compare(
            pool,
            SHORT_WAIT,
            KEY_SEC2,
            &open_prepared,
            &echo(&open),
            at(10),
        )
        .await;
        both_waited(&compared);
        holder.rollback().await.unwrap();
        db.drop().await;
    }

    /// A disabled tenant, and a missing assignment, are refused on both
    /// sides without waiting for the rows of the steps after them, which
    /// another connection holds `FOR UPDATE` (the assignments, bindings,
    /// resource servers and principals; for the assignment, all but the
    /// assignments); with the tenant enabled and the assignment present,
    /// the same approval waits (the control).
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_disabled_tenant_and_a_missing_assignment_do_not_wait_for_later_locks() {
        let db = Db::create().await;
        let pool = db.pool();
        let ids = SequentialIds::with_seed(11);
        let (pending, prepared) = pending(pool, &ids, &direct("grant-w")).await;
        let echo = echo(&pending);

        let holder = holding(
            pool,
            "SELECT FROM audience_tenant_assignment FOR UPDATE; \
             SELECT FROM principal_binding FOR UPDATE; \
             SELECT FROM resource_server FOR UPDATE; \
             SELECT FROM principal FOR UPDATE;",
        )
        .await;
        let disabled = format!(
            "{NO_WAIT}; UPDATE tenant SET status = 'disabled', revision = revision + 1 \
             WHERE id = 'ten_a'"
        );
        let compared = compare(pool, &disabled, KEY_SEC2, &prepared, &echo, at(10)).await;
        assert_eq!(compared.same(), "Refused(TenantDisabled)");
        let compared = compare(pool, SHORT_WAIT, KEY_SEC2, &prepared, &echo, at(10)).await;
        both_waited(&compared);
        holder.rollback().await.unwrap();

        let holder = holding(
            pool,
            "SELECT FROM principal_binding FOR UPDATE; \
             SELECT FROM resource_server FOR UPDATE; \
             SELECT FROM principal FOR UPDATE;",
        )
        .await;
        let missing = format!(
            "{NO_WAIT}; {}",
            deleted(&[("audience_tenant_assignment", "id = 'ata_3'")])
        );
        let compared = compare(pool, &missing, KEY_SEC2, &prepared, &echo, at(10)).await;
        assert_eq!(compared.same(), "Refused(AssignmentMissing)");
        let compared = compare(pool, SHORT_WAIT, KEY_SEC2, &prepared, &echo, at(10)).await;
        both_waited(&compared);
        holder.rollback().await.unwrap();
        db.drop().await;
    }

    /// A detached connection and its backend PID.
    async fn connection(pool: &PgPool) -> (PgConnection, i32) {
        let mut connection = pool.acquire().await.unwrap().detach();
        let pid = backend(&mut connection).await;
        (connection, pid)
    }

    async fn backend(connection: &mut PgConnection) -> i32 {
        sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(connection)
            .await
            .unwrap()
    }

    /// Waits until the backend `blocked`, which runs `task`, waits for a
    /// lock held by `holder`. Fails at once if `task` finished without
    /// waiting.
    async fn wait_until_blocked<T>(pool: &PgPool, blocked: i32, holder: i32, task: &JoinHandle<T>) {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let waiting: bool = sqlx::query_scalar("SELECT $1 = ANY (pg_blocking_pids($2))")
                    .bind(holder)
                    .bind(blocked)
                    .fetch_one(pool)
                    .await
                    .unwrap();
                if waiting {
                    return;
                }
                assert!(!task.is_finished(), "finished without waiting for the lock");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("never waited for the lock");
    }

    async fn joined<T>(task: JoinHandle<T>) -> T {
        tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap()
    }

    /// An approval of `pending` on `side` by [`KEY_SEC2`], prepared now,
    /// on a connection of its own, committed either way: its backend PID
    /// and its outcome.
    async fn spawn_approval(
        pool: &PgPool,
        side: Side,
        pending: &PendingOperation,
        tag: &'static str,
    ) -> (i32, JoinHandle<Outcome>) {
        let prepared = prepare(pool, &pending.id).await;
        let echo = echo(pending);
        let op = pending.id.clone();
        let (mut connection, pid) = connection(pool).await;
        let task = tokio::spawn(async move {
            let ids = Ids::new(&op, tag);
            let mut transaction = connection.begin().await.unwrap();
            let outcome = approve_on(
                &mut transaction,
                side,
                KEY_SEC2,
                &prepared,
                &echo,
                &ids.get(),
                at(10),
            )
            .await;
            transaction.commit().await.unwrap();
            outcome
        });
        (pid, task)
    }

    /// An approval of `pending` on `side` in a transaction of a connection
    /// of its own, left open: the transaction and its backend PID.
    async fn approved_open(
        pool: &PgPool,
        side: Side,
        pending: &PendingOperation,
    ) -> (Transaction<'static, Postgres>, i32) {
        let prepared = prepare(pool, &pending.id).await;
        let mut holder = pool.begin().await.unwrap();
        let pid = backend(&mut holder).await;
        let ids = Ids::new(&pending.id, "held");
        let outcome = approve_on(
            &mut holder,
            side,
            KEY_SEC2,
            &prepared,
            &echo(pending),
            &ids.get(),
            at(10),
        )
        .await;
        assert_eq!(outcome.own, "Ok");
        (holder, pid)
    }

    async fn outcome_of(pool: &PgPool, op: &str) -> (String, bool, bool) {
        sqlx::query_as(
            "SELECT outcome, consumed_at IS NOT NULL, revoked_at IS NOT NULL \
             FROM administrative_operation WHERE id = $1",
        )
        .bind(op)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    const PAIRS: [(Side, Side); 3] = [
        (Side::Service, Side::Pilot),
        (Side::Pilot, Side::Service),
        (Side::Pilot, Side::Pilot),
    ];

    /// Two approvals of one operation on two connections: the second waits
    /// for the first's lock on the operation row and, once the first
    /// commits, finds it consumed; one grant, one approval.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn two_approvals_race() {
        let db = Db::create().await;
        let pool = db.pool();
        let ids = SequentialIds::with_seed(12);
        for (n, (first, second)) in PAIRS.into_iter().enumerate() {
            let pending = request(pool, &ids, KEY_TRUST_A, &direct(&format!("grant-r{n}"))).await;
            let (holder, holder_pid) = approved_open(pool, first, &pending).await;
            let (pid, task) = spawn_approval(pool, second, &pending, "second").await;
            wait_until_blocked(pool, pid, holder_pid, &task).await;
            holder.commit().await.unwrap();
            let outcome = joined(task).await;
            assert_eq!(
                outcome.result,
                Err("NotApprovable(Consumed)".to_owned()),
                "{first:?} then {second:?}"
            );
            if second == Side::Pilot {
                assert_eq!(outcome.own, "Refused(Consumed)");
            }
            assert_eq!(
                outcome_of(pool, &pending.id).await,
                (OUTCOME_APPLIED.to_owned(), true, false)
            );
        }
        db.drop().await;
    }

    /// An approval and the requester's cancel on two connections: an
    /// approval that waits for the cancel finds the operation revoked; a
    /// cancel that waits for the approval finds it consumed, and the
    /// approval stands.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn an_approval_races_a_cancel() {
        let db = Db::create().await;
        let pool = db.pool();
        let ids = SequentialIds::with_seed(13);
        for (n, side) in [Side::Service, Side::Pilot].into_iter().enumerate() {
            let pending = request(pool, &ids, KEY_TRUST_A, &direct(&format!("grant-x{n}"))).await;
            let mut holder = pool.begin().await.unwrap();
            let holder_pid = backend(&mut holder).await;
            cancel_in(&mut holder, &pending.id).await.unwrap();
            let (pid, task) = spawn_approval(pool, side, &pending, "late").await;
            wait_until_blocked(pool, pid, holder_pid, &task).await;
            holder.commit().await.unwrap();
            let outcome = joined(task).await;
            assert_eq!(
                outcome.result,
                Err("NotApprovable(Revoked)".to_owned()),
                "{side:?}"
            );

            let pending = request(pool, &ids, KEY_TRUST_A, &direct(&format!("grant-y{n}"))).await;
            let (holder, holder_pid) = approved_open(pool, side, &pending).await;
            let (mut connection, pid) = connection(pool).await;
            let op = pending.id.clone();
            let task = tokio::spawn(async move {
                let mut transaction = connection.begin().await.unwrap();
                let result = cancel_in(&mut transaction, &op).await;
                transaction.commit().await.unwrap();
                format!("{result:?}")
            });
            wait_until_blocked(pool, pid, holder_pid, &task).await;
            holder.commit().await.unwrap();
            assert_eq!(
                joined(task).await,
                "Err(NotApprovable(Consumed))",
                "{side:?}"
            );
            assert_eq!(
                outcome_of(pool, &pending.id).await,
                (OUTCOME_APPLIED.to_owned(), true, false)
            );
        }
        db.drop().await;
    }

    /// An approval and the revocation of the requester's role on two
    /// connections: an approval that waits for the revocation finds the
    /// requester unauthorized; a revocation that waits for the approval
    /// (the approval holds the role's row `FOR SHARE`) follows it, and the
    /// approval stands.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn an_approval_races_the_requesters_role_revocation() {
        const REVOKE: &str = "UPDATE admin_role_binding SET status = 'disabled', \
             revision = revision + 1 WHERE id = 'rb_adm_trust_a_0'";
        const RESTORE: &str = "UPDATE admin_role_binding SET status = 'enabled', \
             revision = revision + 1 WHERE id = 'rb_adm_trust_a_0'";
        let db = Db::create().await;
        let pool = db.pool();
        let ids = SequentialIds::with_seed(14);
        for (n, side) in [Side::Service, Side::Pilot].into_iter().enumerate() {
            let pending = request(pool, &ids, KEY_TRUST_A, &direct(&format!("grant-v{n}"))).await;
            let mut holder = pool.begin().await.unwrap();
            let holder_pid = backend(&mut holder).await;
            sqlx::raw_sql(REVOKE).execute(&mut *holder).await.unwrap();
            let (pid, task) = spawn_approval(pool, side, &pending, "late").await;
            wait_until_blocked(pool, pid, holder_pid, &task).await;
            holder.commit().await.unwrap();
            let outcome = joined(task).await;
            assert_eq!(
                outcome.result,
                Err("RequesterNotAuthorized".to_owned()),
                "{side:?}"
            );
            sqlx::raw_sql(RESTORE).execute(pool).await.unwrap();

            let pending = request(pool, &ids, KEY_TRUST_A, &direct(&format!("grant-u{n}"))).await;
            let (holder, holder_pid) = approved_open(pool, side, &pending).await;
            let (mut connection, pid) = connection(pool).await;
            let task = tokio::spawn(async move {
                sqlx::raw_sql(REVOKE)
                    .execute(&mut connection)
                    .await
                    .unwrap();
            });
            wait_until_blocked(pool, pid, holder_pid, &task).await;
            holder.commit().await.unwrap();
            joined(task).await;
            assert_eq!(
                outcome_of(pool, &pending.id).await,
                (OUTCOME_APPLIED.to_owned(), true, false)
            );
            sqlx::raw_sql(RESTORE).execute(pool).await.unwrap();
        }
        db.drop().await;
    }

    /// A stage of an attempt whose savepoint was rolled back writes
    /// nothing in a later savepoint (`OtherAttempt`); a retry compares the
    /// written row again: after a trigger changes the written value, the
    /// retry's own comparison refuses (`PlanIntegrity`), and the receipt of
    /// the attempt before the trigger, whose comparisons held, cannot be
    /// recorded in it.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_rolled_back_attempt_cannot_go_on_and_a_retry_compares_again() {
        let db = Db::create().await;
        let pool = db.pool();
        let ids = SequentialIds::with_seed(15);
        let (pending, prepared) = pending(pool, &ids, &direct("grant-retry")).await;
        let echo = echo(&pending);
        let request = PilotRequest {
            approver_public_identity: KEY_SEC2,
            scope: TENANT_A,
            prepared: &prepared,
            echo: &echo,
        };
        let approval_ids = Ids::new(&pending.id, "retry");
        let clock = Fixed(at(10));
        let mut transaction = pool.begin().await.unwrap();
        let before = snapshot(&mut transaction).await;

        let mut savepoint = transaction.begin().await.unwrap();
        let first = open_attempt(&mut savepoint).await.unwrap();
        let staged = stage(&mut savepoint, &first, &request).await.unwrap();
        savepoint.rollback().await.unwrap();
        let mut savepoint = transaction.begin().await.unwrap();
        assert_eq!(
            error(write(&mut savepoint, &first, staged, &clock).await),
            "OtherAttempt"
        );
        savepoint.rollback().await.unwrap();

        let mut savepoint = transaction.begin().await.unwrap();
        let second = open_attempt(&mut savepoint).await.unwrap();
        let staged = stage(&mut savepoint, &second, &request).await.unwrap();
        let written = write(&mut savepoint, &second, staged, &clock)
            .await
            .unwrap();
        let receipt = finish(written).unwrap();
        savepoint.rollback().await.unwrap();

        sqlx::raw_sql(
            "CREATE FUNCTION pilot_changed() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN NEW.resource_constraints := '{\"version\": 2}'; RETURN NEW; END $$; \
             CREATE TRIGGER pilot_changed BEFORE INSERT ON service_grant \
             FOR EACH ROW EXECUTE FUNCTION pilot_changed();",
        )
        .execute(&mut *transaction)
        .await
        .unwrap();
        let mut savepoint = transaction.begin().await.unwrap();
        let third = open_attempt(&mut savepoint).await.unwrap();
        let staged = stage(&mut savepoint, &third, &request).await.unwrap();
        let written = write(&mut savepoint, &third, staged, &clock).await.unwrap();
        assert_eq!(error(finish(written)), "Refused(PlanIntegrity)");
        assert_eq!(
            error(record(&mut savepoint, &third, receipt, &approval_ids.get()).await),
            "OtherAttempt"
        );
        savepoint.rollback().await.unwrap();
        assert_eq!(difference(&before, &snapshot(&mut transaction).await), None);
        transaction.rollback().await.unwrap();
        db.drop().await;
    }

    /// Receipts of other attempts whose rows are identical to the running
    /// attempt's (the same request, IDs and clock) record nothing in it:
    /// one of an attempt rolled back, given with the running attempt
    /// (another token), and one given with its own attempt (the
    /// transaction's setting holds the running attempt's token), in the
    /// same transaction or in another; the running attempt's own receipt
    /// records.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_receipt_of_another_attempt_with_identical_rows_records_nothing() {
        let db = Db::create().await;
        let pool = db.pool();
        let ids = SequentialIds::with_seed(16);
        let (pending, prepared) = pending(pool, &ids, &direct("grant-receipt")).await;
        let echo = echo(&pending);
        let request = PilotRequest {
            approver_public_identity: KEY_SEC2,
            scope: TENANT_A,
            prepared: &prepared,
            echo: &echo,
        };
        // The IDs [`compare`] uses, so that the rows (hashes included) can
        // be compared.
        let approval_ids = Ids::new(&pending.id, "cmp");
        let clock = Fixed(at(10));

        // Two receipts in another transaction, rolled back.
        let mut elsewhere = pool.begin().await.unwrap();
        let mut receipts = Vec::new();
        for _ in 0..2 {
            let mut savepoint = elsewhere.begin().await.unwrap();
            let attempt = open_attempt(&mut savepoint).await.unwrap();
            let staged = stage(&mut savepoint, &attempt, &request).await.unwrap();
            let written = write(&mut savepoint, &attempt, staged, &clock)
                .await
                .unwrap();
            receipts.push((attempt, finish(written).unwrap()));
            savepoint.rollback().await.unwrap();
        }
        elsewhere.rollback().await.unwrap();
        // Two in this transaction, rolled back.
        let mut transaction = pool.begin().await.unwrap();
        let before = snapshot(&mut transaction).await;
        for _ in 0..2 {
            let mut savepoint = transaction.begin().await.unwrap();
            let attempt = open_attempt(&mut savepoint).await.unwrap();
            let staged = stage(&mut savepoint, &attempt, &request).await.unwrap();
            let written = write(&mut savepoint, &attempt, staged, &clock)
                .await
                .unwrap();
            receipts.push((attempt, finish(written).unwrap()));
            savepoint.rollback().await.unwrap();
        }

        let mut savepoint = transaction.begin().await.unwrap();
        let running = open_attempt(&mut savepoint).await.unwrap();
        let staged = stage(&mut savepoint, &running, &request).await.unwrap();
        let written = write(&mut savepoint, &running, staged, &clock)
            .await
            .unwrap();
        let own = finish(written).unwrap();
        let rows = snapshot(&mut savepoint).await;
        for (n, (attempt, receipt)) in receipts.into_iter().enumerate() {
            let attempt = if n % 2 == 0 { &running } else { &attempt };
            assert_eq!(
                error(record(&mut savepoint, attempt, receipt, &approval_ids.get()).await),
                "OtherAttempt",
                "receipt {n}"
            );
            assert_eq!(difference(&rows, &snapshot(&mut savepoint).await), None);
        }
        let approved = record(&mut savepoint, &running, own, &approval_ids.get())
            .await
            .unwrap();
        assert_recorded(&mut savepoint, &approved, &approval_ids.get()).await;
        savepoint.commit().await.unwrap();
        let recorded = snapshot(&mut transaction).await;
        transaction.rollback().await.unwrap();
        assert_ne!(recorded, before);

        // The same as the adapter's one run, and the service's.
        let compared = compare(pool, "", KEY_SEC2, &prepared, &echo, at(10)).await;
        assert_eq!(compared.same(), "Ok");
        assert_eq!(difference(&recorded, &compared.pilot_after), None);
        db.drop().await;
    }

    /// The admin router of `pool` at `at(10)`, with the IDs of
    /// `SequentialIds::with_seed(99)`.
    fn router(pool: &PgPool) -> Router {
        let state = AdminState::new(pool.clone(), Arc::new(Fixed(at(10))))
            .with_ids(Arc::new(SequentialIds::with_seed(99)));
        admin_router(state)
    }

    /// `method uri` with `body` by the peer `key` through `router`: the
    /// status and the body's bytes.
    async fn http(
        router: &Router,
        key: &str,
        method: Method,
        uri: &str,
        body: String,
    ) -> (StatusCode, Vec<u8>) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = router
            .clone()
            .oneshot(with_admin_peer(request, key))
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, bytes.to_vec())
    }

    /// The operation `op` as the tenant operation read serves it.
    async fn served(router: &Router, op: &str) -> Vec<u8> {
        let uri = format!("/admin/v1/tenants/ten_a/operations/{op}");
        let (status, body) = http(router, KEY_SEC2, Method::GET, &uri, String::new()).await;
        assert_eq!(status, StatusCode::OK);
        body
    }

    /// A direct create of `name` whose `resource_constraints` holds `pad`
    /// `x` characters.
    fn padded(name: &str, pad: usize) -> GrantCreate {
        GrantCreate {
            resource_constraints: object(json!({"pad": "x".repeat(pad)})),
            ..direct(name)
        }
    }

    /// A create queued at the operation bound (its operation served at
    /// exactly the limit), approved through the pilot with the IDs and
    /// the clock the approve route draws, in a transaction rolled back:
    /// the answer the route would serve for the pilot's grant is, byte for
    /// byte, the route's own answer, within the client's cap, and the rows
    /// are the route's.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_maximal_queued_grant_answers_the_routes_bytes() {
        let db = Db::create().await;
        let pool = db.pool();
        let ids = SequentialIds::with_seed(17);
        let router = router(pool);
        let probe = request(pool, &ids, KEY_TRUST_A, &padded("grant-s1", 1_000)).await;
        let length = served(&router, &probe.id).await.len();
        cancel(pool, &probe.id).await;
        let largest = 1_000 + LIMIT - length;
        let at_bound = request(pool, &ids, KEY_TRUST_A, &padded("grant-s2", largest)).await;
        let body = served(&router, &at_bound.id).await;
        assert_eq!(body.len(), LIMIT);

        let route_ids = SequentialIds::with_seed(99);
        let drawn = [
            IdKind::AdministrativeOperation,
            IdKind::AuditEvent,
            IdKind::AuditEvent,
        ]
        .map(|kind| route_ids.new_id(kind).unwrap());
        let approval_ids = Ids(drawn);
        let prepared = prepare(pool, &at_bound.id).await;
        let mut transaction = pool.begin().await.unwrap();
        let started = Instant::now();
        let outcome = approve_on(
            &mut transaction,
            Side::Pilot,
            KEY_SEC2,
            &prepared,
            &echo(&at_bound),
            &approval_ids.get(),
            at(10),
        )
        .await;
        let elapsed = started.elapsed();
        let pilot_rows = snapshot(&mut transaction).await;
        transaction.rollback().await.unwrap();
        let row = outcome.result.unwrap();
        let pilot_bytes = approved_body_bytes(&at_bound.id, Applied::ServiceGrant(row)).unwrap();

        let operation: Value = serde_json::from_slice(&body).unwrap();
        let uri = format!("/admin/v1/tenants/ten_a/operations/{}/approve", at_bound.id);
        let echo_body = json!({
            "request_digest": operation["request_digest"],
            "expected_revision": operation["expected_revision"],
        });
        let (status, answer) =
            http(&router, KEY_SEC2, Method::POST, &uri, echo_body.to_string()).await;
        assert_eq!(status, StatusCode::OK);
        assert!(answer.len() <= CLIENT_CAP, "{}", answer.len());
        assert_eq!(answer.len(), pilot_bytes.len());
        assert!(answer == pilot_bytes, "the answers differ");
        let mut connection = pool.acquire().await.unwrap();
        assert_eq!(
            difference(&snapshot(&mut connection).await, &pilot_rows),
            None
        );
        drop(connection);
        println!(
            "pilot approval of a {LIMIT}-byte operation: {elapsed:?}, answer {} bytes",
            answer.len()
        );
        db.drop().await;
    }

    /// An ID of `prefix` and `n`, 255 bytes long (the column bound): every
    /// one shares a 250-byte prefix with the others.
    fn long_id(prefix: &str, n: usize) -> String {
        let width = 255 - prefix.len();
        format!("{prefix}{n:0>width$}")
    }

    /// The final list check at the list bound: 1,024 bindings and 1,024
    /// resource servers, every ID 255 bytes long, planned in descending
    /// order and written ascending, so the check sorts and compares every
    /// byte. A measurement: run it in a release build
    /// (`cargo test --release -p skyoauth-service --lib
    /// operation::pilot::tests::the_final_list_check -- --ignored
    /// --nocapture`).
    #[test]
    #[ignore = "a measurement; run in a release build"]
    fn the_final_list_check_at_the_list_bound() {
        const N: usize = 1024;
        let bindings: Vec<String> = (0..N).rev().map(|n| long_id("bnd_", n)).collect();
        let servers: Vec<String> = (0..N).rev().map(|n| long_id("rs_", n)).collect();
        let staged = || {
            let plan = GrantCreatePlan {
                grant_id: opaque("grt_max"),
                name: opaque("grant-max"),
                actor_principal_id: opaque("wld_1"),
                target_service_id: None,
                mode: CoreMode::Direct,
                max_ttl: 300,
                valid_until: None,
                status: CoreStatus::Enabled,
                activation_state: CoreActivation::NotRequired,
                allowed_binding_ids: bindings.iter().map(|id| opaque(id)).collect(),
                resource_server_ids: servers.iter().map(|id| opaque(id)).collect(),
                bindings: bindings
                    .iter()
                    .map(|id| ObjectKey {
                        id: opaque(id),
                        revision: Revision(1),
                    })
                    .collect(),
                resource_servers: servers
                    .iter()
                    .map(|id| ObjectKey {
                        id: opaque(id),
                        revision: Revision(1),
                    })
                    .collect(),
                service_principal: None,
                insertable: true,
            };
            let facts = OperationFacts {
                operation_id: opaque("op_max"),
                revision: Revision(1),
                tenant_id: Some(opaque("ten_a")),
                approver: opaque("adm_sec2"),
                requester: opaque("adm_trust_a"),
                consumed: false,
                revoked: false,
                stored_digest: Opaque::new(vec![7; 32]),
                recomputed_digest: Some(Opaque::new(vec![7; 32])),
                echoed_digest: Opaque::new(vec![7; 32]),
                prepared_digest: Opaque::new(vec![7; 32]),
                expected_revision: Revision(0),
                echoed_expected_revision: Revision(0),
                expires_at: Some(Microseconds(i64::MAX / 2)),
                plan: Some(plan),
                plan_equals_prepared: true,
            };
            let assignments: Vec<Assignment> = servers
                .iter()
                .map(|id| Assignment {
                    resource_server_id: opaque(id),
                    enabled: true,
                })
                .collect();
            let reads: Vec<BindingRead> = bindings
                .iter()
                .map(|id| BindingRead {
                    id: opaque(id),
                    workload_principal_id: opaque("wld_1"),
                    revision: Revision(1),
                    as_planned: true,
                })
                .collect();
            let objects: Vec<ObjectRead<ResourceServerKind>> = servers
                .iter()
                .map(|id| ObjectRead {
                    id: opaque(id),
                    revision: Revision(1),
                    as_planned: true,
                })
                .collect();
            check_operation(facts)
                .and_then(begin_grant_create)
                .and_then(|step| check_tenant(step, TenantState::Enabled))
                .and_then(|step| check_assignments(step, &assignments))
                .and_then(|step| check_actor(step, true))
                .and_then(|step| check_target(step, false))
                .and_then(|step| check_principal(step, None))
                .and_then(|step| check_bindings(step, reads))
                .and_then(|step| check_stored_objects(step, &objects))
                .map_err(|refusal| refusal_name(&refusal))
                .unwrap()
        };
        let written = || WrittenGrant {
            id: opaque("grt_max"),
            tenant_id: opaque("ten_a"),
            name: opaque("grant-max"),
            actor_principal_id: opaque("wld_1"),
            target_service_id: None,
            mode: CoreMode::Direct,
            max_ttl: 300,
            valid_until: None,
            status: CoreStatus::Enabled,
            activation_state: CoreActivation::NotRequired,
            allowed_binding_ids: bindings.iter().rev().map(|id| opaque(id)).collect(),
            resource_server_ids: servers.iter().rev().map(|id| opaque(id)).collect(),
            revision: Revision(1),
        };
        let mut times = Vec::new();
        // CI runs the ignored tests too, in a debug build, where the timing
        // means nothing and each round takes seconds: one round there checks
        // that the lists at the bound are still accepted.
        let rounds = if cfg!(debug_assertions) { 1 } else { 21 };
        for _ in 0..rounds {
            let (staged, row) = (staged(), written());
            let json = JsonEqual {
                scopes: true,
                default_scopes: true,
                resource_constraints: true,
            };
            let started = Instant::now();
            let intent = finish_approval(staged, &row, json, Microseconds(1));
            times.push(started.elapsed());
            assert!(intent.is_ok());
        }
        times.sort();
        println!(
            "finish_approval, 2 x {N} IDs of 255 bytes: min {:?}, median {:?}, max {:?}",
            times[0],
            times[times.len() / 2],
            times[times.len() - 1]
        );
    }
}
