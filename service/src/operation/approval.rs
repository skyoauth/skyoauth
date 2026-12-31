//! The approval of a pending operation, and its cancel and reject
//! (proposal section 3, "Approve" and "Cancel and reject"). See the module
//! docs of [`crate::operation`] for the steps and the picks.

use std::{fmt, time::SystemTime};

use serde_json::Value;
use sqlx::{
    PgConnection, PgExecutor, PgPool, Postgres, Row, Transaction, postgres::PgRow,
    postgres::types::PgInterval, types::Json,
};

use super::{
    Applied, ApprovalEcho, ApprovalError, ApprovalIds, ApprovalScope, Clock, DigestEnvelope,
    NotApprovableReason, OUTCOME_APPLIED, OUTCOME_CANCELLED, OUTCOME_REJECTED, OUTCOME_SUCCESS,
    OperationKind, PLAN_REQUESTER_CREDENTIAL_ID, RequestDigest, Requester, RevokeIds,
    UnstampedEvent,
    binding_plan::{
        CreateBindingPlan, DeleteBindingPlan, UpdateBindingPlan,
        changed_members as binding_changed_members, prior_members as binding_prior_members,
        trust_source_object,
    },
    digest::{from_microseconds, microseconds_since_epoch},
    egress_plan::EgressEntryPlan,
    grant_plan::{
        AudienceAddPlan, BindingAddPlan, CreateGrantPlan, DeleteGrantPlan, UpdateGrantPlan,
        assignment_object, binding_object, grant_object, principal_object, prior_members,
        resource_server_object,
    },
    keyset_plan::{CreateKeysetPlan, CreatePlan, EnableKeysetPlan, EnablePlan},
    operator_plan::{BindingPlan, CredentialAddPlan, EnrollPlan},
    source_plan::{CreateSourcePlan, UpdateSourcePlan, changed_members},
    toggle::{TogglePlan, apply_policy_toggle, lock_policy_at},
};
use crate::admin::AdminWriteError;
use crate::admin::egress::{
    apply_entry_create, apply_entry_status, is_valid_destination, lock_egress_entry,
};
use crate::admin::operator::{
    apply_binding_create, apply_binding_enable, apply_credential_add, apply_enroll,
    check_binding_create, check_binding_tenant, check_credential_add, check_policy,
    lock_role_binding,
};
use crate::admin::workload::{
    BindingLock, GrantLock, GrantNames, apply_grant_audience_add, apply_grant_binding_add,
    apply_grant_create, apply_grant_delete, apply_grant_update, apply_principal_binding_create,
    apply_principal_binding_delete, apply_principal_binding_update, check_binding_deletable,
    check_binding_references, check_deletable, check_grant_references, check_no_policy_snapshot,
    check_tenant, check_unreferenced, grant_changes, lock_added_assignment, lock_added_binding,
    lock_binding, lock_grant,
};
use crate::algorithm_enforcement::{
    APPROVAL_REQUESTER_SURFACE, CredentialKey, KEYSET_VERSION_FLAGGED, TRUST_SOURCE_FLAGGED,
    warn_blocked,
};
use crate::jwk::{Algorithm, ValidatedKeyset};
use crate::persistence::registry::{
    AdminRole, AdminRoleBinding, AdministrativeOperation, ApprovalAuthority, AuditActor,
    AuthorityScope, AuthorizedOperator, GrantMode, JsonObject, NewAdministrativeOperation,
    NewAuditEvent, NewEgressAllowlistEntry, NewTrustKeyset, OperatorRequest, OperatorScope,
    RegistryError, Status, TrustKeysetChanges, append_audit_event, authorize_approval_locked,
    authorize_operator, authorize_operator_locked, consume_administrative_operation,
    create_trust_keyset, credential_key_policy, floor_to_microsecond,
    insert_administrative_operation, lock_administrative_operation, lock_authority_write,
    revoke_administrative_operation, update_trust_keyset,
};
use crate::trust::{
    KeysetWriteError, NewKeysetVersion,
    keyset::{
        CREATE_SURFACE as KEYSET_CREATE_SURFACE, apply_create_version, apply_enable_version,
        check_key_policy, check_provenance, read_version_identity, require_enabled_tenant,
        warn_flagged_keys,
    },
    keyset_parent::{created_event, lock_keyset_row, updated_event},
    source::{
        UpdateClass, apply_create_source, apply_locked_update, lock_source, proof_bounds_equal,
        require_enabled_tenant as require_enabled_source_tenant, update_class,
    },
    validate_upload,
    write::{append_flagged_use, in_savepoint, read_algorithm_policy, require_read_committed},
};

/// The kind of an approval (IR-054), of a cancel and of a reject (section
/// 2; inferred names, as the audit verbs).
const APPROVE_KIND: &str = "approve";
const CANCEL_KIND: &str = "cancel";
const REJECT_KIND: &str = "reject";

const APPROVE_ACTION: &str = "administrative_operation.approve";
const CANCEL_ACTION: &str = "administrative_operation.cancel";
const REJECT_ACTION: &str = "administrative_operation.reject";

/// The operation's immutable columns that decide its scope, its requester
/// and its kind, read without a lock (approve step 2).
const READ_HEADER: &str =
    "SELECT tenant_id, actor_id, kind FROM administrative_operation WHERE id = $1";

/// [`READ_HEADER`] with the state [`prepare_approval`] checks without a
/// lock: whether the operation is consumed, revoked, or still open at `$2`
/// (the caller's `now`, floored to a microsecond: `now < expires_at`).
const READ_STATE: &str = "SELECT tenant_id, actor_id, kind, \
     consumed_at IS NOT NULL AS consumed, revoked_at IS NOT NULL AS revoked, \
     (expires_at IS NOT NULL AND expires_at > timestamptz 'epoch' + $2::interval) AS open \
     FROM administrative_operation WHERE id = $1";

/// The digest and the plan, read only once the caller is authorized (D20).
const READ_PLAN: &str =
    "SELECT request_digest, immutable_plan FROM administrative_operation WHERE id = $1";

/// What an approval needs of a kind's plan: the plan parsed as the kind's.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Payload {
    TrustKeysetVersionCreate(CreatePlan),
    TrustKeysetVersionEnable(EnablePlan),
    TrustSourceCreate(CreateSourcePlan),
    TrustSourceUpdate(UpdateSourcePlan),
    InstanceSecurityPolicyUpdate(TogglePlan),
    OperatorEnroll(EnrollPlan),
    OperatorCredentialAdd(CredentialAddPlan),
    OperatorRoleBindingCreate(BindingPlan),
    OperatorRoleBindingEnable(BindingPlan),
    EgressAllowlistEntryCreate(EgressEntryPlan),
    EgressAllowlistEntryEnable(EgressEntryPlan),
    ServiceGrantCreate(CreateGrantPlan),
    ServiceGrantUpdate(UpdateGrantPlan),
    ServiceGrantDelete(DeleteGrantPlan),
    ServiceGrantBindingAdd(BindingAddPlan),
    ServiceGrantAudienceAdd(AudienceAddPlan),
    PrincipalBindingCreate(CreateBindingPlan),
    PrincipalBindingUpdate(UpdateBindingPlan),
    PrincipalBindingDelete(DeleteBindingPlan),
    TrustKeysetCreate(CreateKeysetPlan),
    TrustKeysetEnable(EnableKeysetPlan),
}

impl Payload {
    /// The plan of an operation of `kind`, or `None` when it is not one.
    fn parse(kind: OperationKind, plan: &JsonObject) -> Option<Self> {
        match kind {
            OperationKind::TrustKeysetVersionCreate => {
                CreatePlan::from_plan(plan).map(Self::TrustKeysetVersionCreate)
            }
            OperationKind::TrustKeysetVersionEnable => {
                EnablePlan::from_plan(plan).map(Self::TrustKeysetVersionEnable)
            }
            OperationKind::TrustSourceCreate => {
                CreateSourcePlan::from_plan(plan).map(Self::TrustSourceCreate)
            }
            OperationKind::TrustSourceUpdate => {
                UpdateSourcePlan::from_plan(plan).map(Self::TrustSourceUpdate)
            }
            OperationKind::InstanceSecurityPolicyUpdate => {
                TogglePlan::from_plan(plan).map(Self::InstanceSecurityPolicyUpdate)
            }
            OperationKind::OperatorEnroll => EnrollPlan::from_plan(plan).map(Self::OperatorEnroll),
            OperationKind::OperatorCredentialAdd => {
                CredentialAddPlan::from_plan(plan).map(Self::OperatorCredentialAdd)
            }
            OperationKind::OperatorRoleBindingCreate => {
                BindingPlan::from_plan(plan).map(Self::OperatorRoleBindingCreate)
            }
            OperationKind::OperatorRoleBindingEnable => {
                BindingPlan::from_plan(plan).map(Self::OperatorRoleBindingEnable)
            }
            OperationKind::EgressAllowlistEntryCreate => {
                EgressEntryPlan::from_plan(plan).map(Self::EgressAllowlistEntryCreate)
            }
            OperationKind::EgressAllowlistEntryEnable => {
                EgressEntryPlan::from_plan(plan).map(Self::EgressAllowlistEntryEnable)
            }
            OperationKind::ServiceGrantCreate => {
                CreateGrantPlan::from_plan(plan).map(Self::ServiceGrantCreate)
            }
            OperationKind::ServiceGrantUpdate => {
                UpdateGrantPlan::from_plan(plan).map(Self::ServiceGrantUpdate)
            }
            OperationKind::ServiceGrantDelete => {
                DeleteGrantPlan::from_plan(plan).map(Self::ServiceGrantDelete)
            }
            OperationKind::ServiceGrantBindingAdd => {
                BindingAddPlan::from_plan(plan).map(Self::ServiceGrantBindingAdd)
            }
            OperationKind::ServiceGrantAudienceAdd => {
                AudienceAddPlan::from_plan(plan).map(Self::ServiceGrantAudienceAdd)
            }
            OperationKind::PrincipalBindingCreate => {
                CreateBindingPlan::from_plan(plan).map(Self::PrincipalBindingCreate)
            }
            OperationKind::PrincipalBindingUpdate => {
                UpdateBindingPlan::from_plan(plan).map(Self::PrincipalBindingUpdate)
            }
            OperationKind::PrincipalBindingDelete => {
                DeleteBindingPlan::from_plan(plan).map(Self::PrincipalBindingDelete)
            }
            OperationKind::TrustKeysetCreate => {
                CreateKeysetPlan::from_plan(plan).map(Self::TrustKeysetCreate)
            }
            OperationKind::TrustKeysetEnable => {
                EnableKeysetPlan::from_plan(plan).map(Self::TrustKeysetEnable)
            }
        }
    }

    fn kind(&self) -> OperationKind {
        match self {
            Self::TrustKeysetVersionCreate(_) => OperationKind::TrustKeysetVersionCreate,
            Self::TrustKeysetVersionEnable(_) => OperationKind::TrustKeysetVersionEnable,
            Self::TrustSourceCreate(_) => OperationKind::TrustSourceCreate,
            Self::TrustSourceUpdate(_) => OperationKind::TrustSourceUpdate,
            Self::InstanceSecurityPolicyUpdate(_) => OperationKind::InstanceSecurityPolicyUpdate,
            Self::OperatorEnroll(_) => OperationKind::OperatorEnroll,
            Self::OperatorCredentialAdd(_) => OperationKind::OperatorCredentialAdd,
            Self::OperatorRoleBindingCreate(_) => OperationKind::OperatorRoleBindingCreate,
            Self::OperatorRoleBindingEnable(_) => OperationKind::OperatorRoleBindingEnable,
            Self::EgressAllowlistEntryCreate(_) => OperationKind::EgressAllowlistEntryCreate,
            Self::EgressAllowlistEntryEnable(_) => OperationKind::EgressAllowlistEntryEnable,
            Self::ServiceGrantCreate(_) => OperationKind::ServiceGrantCreate,
            Self::ServiceGrantUpdate(_) => OperationKind::ServiceGrantUpdate,
            Self::ServiceGrantDelete(_) => OperationKind::ServiceGrantDelete,
            Self::ServiceGrantBindingAdd(_) => OperationKind::ServiceGrantBindingAdd,
            Self::ServiceGrantAudienceAdd(_) => OperationKind::ServiceGrantAudienceAdd,
            Self::PrincipalBindingCreate(_) => OperationKind::PrincipalBindingCreate,
            Self::PrincipalBindingUpdate(_) => OperationKind::PrincipalBindingUpdate,
            Self::PrincipalBindingDelete(_) => OperationKind::PrincipalBindingDelete,
            Self::TrustKeysetCreate(_) => OperationKind::TrustKeysetCreate,
            Self::TrustKeysetEnable(_) => OperationKind::TrustKeysetEnable,
        }
    }
}

/// An operation authorized and read without a lock, its plan parsed
/// outside any transaction, by [`prepare_approval`]: the input of
/// [`approve_operation`]. `Debug` prints the kind only.
pub struct PreparedApproval {
    operation_id: String,
    request_digest: RequestDigest,
    payload: Payload,
    /// A keyset create's projection, parsed in full on the Stage A pool
    /// (D25); `None` for every other kind.
    keys: Option<ValidatedKeyset>,
}

impl PreparedApproval {
    /// The operation to approve.
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    /// Its kind.
    pub fn kind(&self) -> OperationKind {
        self.payload.kind()
    }
}

impl fmt::Debug for PreparedApproval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedApproval")
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

/// The operation's immutable columns of [`READ_HEADER`].
struct Header {
    tenant_id: Option<String>,
    actor_id: String,
    kind: String,
}

impl Header {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            tenant_id: row.try_get("tenant_id")?,
            actor_id: row.try_get("actor_id")?,
            kind: row.try_get("kind")?,
        })
    }

    /// The kind of the flow, and its requester's scope and role, or
    /// [`NotApprovableReason::WrongKind`].
    fn kind(&self) -> Result<(OperationKind, OperatorScope<'_>, AdminRole), ApprovalError> {
        let wrong_kind = ApprovalError::NotApprovable(NotApprovableReason::WrongKind);
        let kind = OperationKind::from_name(&self.kind).ok_or(wrong_kind)?;
        let (scope, role) = kind
            .requester_role(self.tenant_id.as_deref())
            .ok_or(ApprovalError::NotApprovable(NotApprovableReason::WrongKind))?;
        Ok((kind, scope, role))
    }

    /// The approver's checks of approve step 2, in order: the path's scope
    /// ([`ApprovalError::NotFound`]), the approver is not the requester
    /// ([`ApprovalError::SelfApproval`]), the kind.
    fn check_approver(
        &self,
        scope: ApprovalScope<'_>,
        approver: &AuthorizedOperator,
    ) -> Result<(OperationKind, OperatorScope<'_>, AdminRole), ApprovalError> {
        if !scope.holds(self.tenant_id.as_deref()) {
            return Err(ApprovalError::NotFound);
        }
        if self.actor_id == approver.admin_id {
            return Err(ApprovalError::SelfApproval);
        }
        self.kind()
    }
}

/// Whether an approval of `kind` writes a row the exchange reads.
fn writes_authority(kind: OperationKind) -> bool {
    match kind {
        OperationKind::TrustKeysetVersionCreate
        | OperationKind::TrustKeysetVersionEnable
        | OperationKind::TrustSourceCreate
        | OperationKind::TrustSourceUpdate
        | OperationKind::ServiceGrantCreate
        | OperationKind::ServiceGrantUpdate
        | OperationKind::ServiceGrantDelete
        | OperationKind::ServiceGrantBindingAdd
        | OperationKind::ServiceGrantAudienceAdd
        | OperationKind::PrincipalBindingCreate
        | OperationKind::PrincipalBindingUpdate
        | OperationKind::PrincipalBindingDelete
        | OperationKind::TrustKeysetCreate
        | OperationKind::TrustKeysetEnable => true,
        OperationKind::InstanceSecurityPolicyUpdate
        | OperationKind::OperatorEnroll
        | OperationKind::OperatorCredentialAdd
        | OperationKind::OperatorRoleBindingCreate
        | OperationKind::OperatorRoleBindingEnable
        | OperationKind::EgressAllowlistEntryCreate
        | OperationKind::EgressAllowlistEntryEnable => false,
    }
}

/// The approver's request: instance `security_admin` (IR-054).
fn approver_request(public_identity: &str) -> OperatorRequest<'_> {
    OperatorRequest {
        public_identity,
        scope: OperatorScope::Instance,
        role: AdminRole::SecurityAdmin,
    }
}

/// The requester's request on a path (inferred: every instance kind of the
/// flow is an instance `security_admin` write, every tenant kind a tenant
/// `trust_admin` write; section 6).
fn requester_request<'a>(
    public_identity: &'a str,
    scope: ApprovalScope<'a>,
) -> OperatorRequest<'a> {
    let (scope, role) = match scope {
        ApprovalScope::Instance => (OperatorScope::Instance, AdminRole::SecurityAdmin),
        ApprovalScope::Tenant(tenant_id) => {
            (OperatorScope::Tenant(tenant_id), AdminRole::TrustAdmin)
        }
    };
    OperatorRequest {
        public_identity,
        scope,
        role,
    }
}

async fn read_header<'e>(executor: impl PgExecutor<'e>, id: &str) -> Result<Header, ApprovalError> {
    let row = sqlx::query(READ_HEADER)
        .bind(id)
        .fetch_optional(executor)
        .await?
        .ok_or(ApprovalError::NotFound)?;
    Ok(Header::from_row(&row)?)
}

async fn read_plan<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
) -> Result<(Vec<u8>, JsonObject), ApprovalError> {
    let row = sqlx::query(READ_PLAN)
        .bind(id)
        .fetch_optional(executor)
        .await?
        .ok_or(ApprovalError::NotFound)?;
    let plan: Json<JsonObject> = row.try_get("immutable_plan")?;
    Ok((row.try_get("request_digest")?, plan.0))
}

/// `time` as an interval from the epoch, floored to a whole microsecond.
fn since_epoch(time: SystemTime) -> Result<PgInterval, ApprovalError> {
    let microseconds = microseconds_since_epoch(time).ok_or_else(|| {
        ApprovalError::from(RegistryError::Other(sqlx::Error::Encode(
            "the time is outside the time range".into(),
        )))
    })?;
    Ok(PgInterval {
        months: 0,
        days: 0,
        microseconds,
    })
}

/// The digest recomputed from the stored row (D6), or
/// [`ApprovalError::PlanIntegrity`] when the row has no canonical form.
fn recompute(
    row: &AdministrativeOperation,
    expires_at: SystemTime,
) -> Result<RequestDigest, ApprovalError> {
    let expires_at_us = microseconds_since_epoch(expires_at).ok_or(ApprovalError::PlanIntegrity)?;
    DigestEnvelope {
        id: &row.id,
        tenant_id: row.tenant_id.as_deref(),
        actor_id: &row.actor_id,
        kind: &row.kind,
        expected_revision: row.expected_revision,
        expires_at_us,
        plan: &row.immutable_plan,
    }
    .digest()
    .map_err(|_| ApprovalError::PlanIntegrity)
}

/// A stored digest as a [`RequestDigest`]: 32 bytes, or
/// [`ApprovalError::PlanIntegrity`] (the column allows 32 to 64 bytes, and
/// this flow writes 32 only).
fn stored_digest(bytes: &[u8]) -> Result<RequestDigest, ApprovalError> {
    RequestDigest::try_from(bytes).map_err(|_| ApprovalError::PlanIntegrity)
}

/// The locked row's stored digest, checked before the echo is compared
/// (D6): 32 bytes, and equal to the digest recomputed from the row's ID,
/// tenant, actor, kind, expected revision, expiry and plan. Anything else
/// is [`ApprovalError::PlanIntegrity`], a data-integrity error, never an
/// [`ApprovalError::EchoMismatch`].
fn verified_digest(locked: &AdministrativeOperation) -> Result<RequestDigest, ApprovalError> {
    let stored = stored_digest(&locked.request_digest)?;
    let expires_at = locked.expires_at.ok_or(ApprovalError::PlanIntegrity)?;
    if recompute(locked, expires_at)? != stored {
        return Err(ApprovalError::PlanIntegrity);
    }
    Ok(stored)
}

/// Consumed or revoked, under the row lock.
fn check_open(locked: &AdministrativeOperation) -> Result<(), ApprovalError> {
    if locked.consumed_at.is_some() {
        return Err(ApprovalError::NotApprovable(NotApprovableReason::Consumed));
    }
    if locked.revoked_at.is_some() {
        return Err(ApprovalError::NotApprovable(NotApprovableReason::Revoked));
    }
    Ok(())
}

/// Authorizes the operator of `approver_public_identity` to approve the
/// operation `operation_id` on the path `scope`, reads it without a lock
/// and parses its plan, outside any transaction, in this order (D20): the
/// approver's lookup ([`ApprovalError::Unauthorized`]), the operation's
/// scope ([`ApprovalError::NotFound`]), self-approval, its kind, whether it
/// is consumed, revoked or expired at `now` ([`ApprovalError::NotApprovable`]);
/// only then the digest and the plan ([`ApprovalError::PlanIntegrity`] for a
/// stored digest that is not 32 bytes, or a plan that is not its kind's).
/// For a keyset create it then parses the plan's projection in full on the
/// Stage A pool ([`validate_upload`]) against the plan's
/// `allowed_algorithms` intersected with `allowed`, the caller's current
/// set (D25; a refusal is [`ApprovalError::Keyset`]), and compares its
/// fingerprint with the plan's ([`ApprovalError::PlanIntegrity`]); whether
/// the projection is byte for byte the plan's is the approve's check, under
/// the lock (D24). Takes no lock and writes nothing.
///
/// The reads (the crate-private `read_approval_in`) run on one connection
/// of `pool`, each statement on its own (autocommit), and the connection
/// goes back to the pool before the plan is parsed
/// (`ApprovalRead::prepare`), so it is not held while the parse waits for a
/// Stage A worker. The admin router runs the same two steps itself, the
/// reads in a bounded read transaction that it ends before the parse (the
/// S7 note, 2(c)).
pub async fn prepare_approval(
    pool: &PgPool,
    approver_public_identity: &str,
    scope: ApprovalScope<'_>,
    operation_id: &str,
    allowed: &[Algorithm],
    now: SystemTime,
) -> Result<PreparedApproval, ApprovalError> {
    let mut connection = pool.acquire().await?;
    let read = read_approval_in(
        &mut connection,
        approver_public_identity,
        scope,
        operation_id,
        now,
    )
    .await?;
    drop(connection);
    read.prepare(allowed).await
}

/// What [`read_approval_in`] read of an operation the approver may
/// approve: its ID, kind, stored digest and plan, not yet checked or
/// parsed. `Debug` prints the kind only.
#[must_use = "an approval's reads are used only once the plan is prepared"]
pub(crate) struct ApprovalRead {
    operation_id: String,
    kind: OperationKind,
    request_digest: Vec<u8>,
    plan: JsonObject,
}

impl fmt::Debug for ApprovalRead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalRead")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// The reads of [`prepare_approval`], in its order and with its errors, on
/// `connection`, which it neither begins nor ends a transaction on: the
/// approver's lookup, the operation's state at `now` and its checks, then
/// the digest and the plan. Takes no lock and writes nothing. The caller
/// releases the connection, or ends its transaction, before
/// [`ApprovalRead::prepare`], which reads nothing (the admin router's
/// approve: a bounded `REPEATABLE READ`, `READ ONLY` transaction, ended
/// before the parse, so no connection, snapshot or lock is held while the
/// parse waits for a Stage A worker).
pub(crate) async fn read_approval_in(
    connection: &mut PgConnection,
    approver_public_identity: &str,
    scope: ApprovalScope<'_>,
    operation_id: &str,
    now: SystemTime,
) -> Result<ApprovalRead, ApprovalError> {
    let approver = authorize_operator(
        &mut *connection,
        &approver_request(approver_public_identity),
    )
    .await?
    .ok_or(ApprovalError::Unauthorized)?;
    let row = sqlx::query(READ_STATE)
        .bind(operation_id)
        .bind(since_epoch(now)?)
        .fetch_optional(&mut *connection)
        .await?
        .ok_or(ApprovalError::NotFound)?;
    let header = Header::from_row(&row)?;
    let (kind, _, _) = header.check_approver(scope, &approver)?;
    for (column, reason) in [
        ("consumed", NotApprovableReason::Consumed),
        ("revoked", NotApprovableReason::Revoked),
    ] {
        if row.try_get::<bool, _>(column)? {
            return Err(ApprovalError::NotApprovable(reason));
        }
    }
    if !row.try_get::<bool, _>("open")? {
        return Err(ApprovalError::NotApprovable(NotApprovableReason::Expired));
    }
    let (request_digest, plan) = read_plan(&mut *connection, operation_id).await?;
    Ok(ApprovalRead {
        operation_id: operation_id.into(),
        kind,
        request_digest,
        plan,
    })
}

impl ApprovalRead {
    /// The rest of [`prepare_approval`], after its reads, with no
    /// connection: the stored digest and the plan checked and parsed and,
    /// for a keyset create, its projection parsed on the Stage A pool
    /// against `allowed`, the caller's current set.
    pub(crate) async fn prepare(
        self,
        allowed: &[Algorithm],
    ) -> Result<PreparedApproval, ApprovalError> {
        let request_digest = stored_digest(&self.request_digest)?;
        let payload = Payload::parse(self.kind, &self.plan).ok_or(ApprovalError::PlanIntegrity)?;
        let keys = match &payload {
            Payload::TrustKeysetVersionCreate(plan) => Some(prepare_keys(plan, allowed).await?),
            Payload::TrustKeysetVersionEnable(_)
            | Payload::TrustSourceCreate(_)
            | Payload::TrustSourceUpdate(_)
            | Payload::InstanceSecurityPolicyUpdate(_)
            | Payload::OperatorEnroll(_)
            | Payload::OperatorCredentialAdd(_)
            | Payload::OperatorRoleBindingCreate(_)
            | Payload::OperatorRoleBindingEnable(_)
            | Payload::EgressAllowlistEntryCreate(_)
            | Payload::EgressAllowlistEntryEnable(_)
            | Payload::ServiceGrantCreate(_)
            | Payload::ServiceGrantUpdate(_)
            | Payload::ServiceGrantDelete(_)
            | Payload::ServiceGrantBindingAdd(_)
            | Payload::ServiceGrantAudienceAdd(_)
            | Payload::PrincipalBindingCreate(_)
            | Payload::PrincipalBindingUpdate(_)
            | Payload::PrincipalBindingDelete(_)
            | Payload::TrustKeysetCreate(_)
            | Payload::TrustKeysetEnable(_) => None,
        };
        Ok(PreparedApproval {
            operation_id: self.operation_id,
            request_digest,
            payload,
            keys,
        })
    }
}

/// A keyset create's projection parsed in full on the Stage A pool, against
/// the plan's algorithms that `allowed` holds too (D25), with the plan's
/// fingerprint. Text that is not JSON, or a fingerprint other than the
/// plan's, is [`ApprovalError::PlanIntegrity`]; a set the rules refuse,
/// an empty intersection included, is [`ApprovalError::Keyset`].
async fn prepare_keys(
    plan: &CreatePlan,
    allowed: &[Algorithm],
) -> Result<ValidatedKeyset, ApprovalError> {
    let value: Value =
        serde_json::from_str(&plan.public_jwks).map_err(|_| ApprovalError::PlanIntegrity)?;
    let both: Vec<Algorithm> = plan
        .allowed_algorithms
        .iter()
        .copied()
        .filter(|alg| allowed.contains(alg))
        .collect();
    let keys = validate_upload(value, &both).await?;
    if keys.fingerprint().as_str() != plan.fingerprint {
        return Err(ApprovalError::PlanIntegrity);
    }
    Ok(keys)
}

/// Approves the operation `prepared` names, on the path `scope`, for the
/// instance `security_admin` whose credential has
/// `approver_public_identity`, with the approver's `echo`, and applies it:
/// the approve operation, the write and the events (see the module docs,
/// "Approve"; `clock` is sampled once, after the write, D28). Runs in a
/// savepoint of `transaction`, only under `READ COMMITTED`; the caller
/// commits on `Ok` and rolls back on `Err`.
pub async fn approve_operation(
    transaction: &mut Transaction<'_, Postgres>,
    approver_public_identity: &str,
    scope: ApprovalScope<'_>,
    prepared: &PreparedApproval,
    echo: &ApprovalEcho,
    ids: &ApprovalIds<'_>,
    clock: &dyn Clock,
) -> Result<Applied, ApprovalError> {
    let approval = Approval {
        approver_public_identity,
        scope,
        prepared,
        echo,
        ids,
        clock,
        flagged_event_id: None,
    };
    in_savepoint(transaction, async |savepoint| {
        approve_steps(savepoint, &approval).await
    })
    .await
}

/// [`approve_operation`] with the ID of the signature algorithm policy's
/// flagged-use event (`docs/proposals/signature-algorithm-policy.md`,
/// section 4; slice 2): an approval whose write creates or enables an
/// object that now uses a flagged key appends its
/// `<entity>.use_flagged_algorithm` event after the write's event and
/// before the consume, with `flagged_event_id`; the entry point above
/// draws that ID from the production generator instead. This one exists
/// so a caller (the admin API, which draws the ID with the approval's
/// others, and tests) names that event. An approval that uses no flagged
/// key writes no fourth event either way.
#[expect(
    clippy::too_many_arguments,
    reason = "approve_operation's arguments and the one added ID"
)]
pub async fn approve_operation_with_flagged_event(
    transaction: &mut Transaction<'_, Postgres>,
    approver_public_identity: &str,
    scope: ApprovalScope<'_>,
    prepared: &PreparedApproval,
    echo: &ApprovalEcho,
    ids: &ApprovalIds<'_>,
    flagged_event_id: &str,
    clock: &dyn Clock,
) -> Result<Applied, ApprovalError> {
    let approval = Approval {
        approver_public_identity,
        scope,
        prepared,
        echo,
        ids,
        clock,
        flagged_event_id: Some(flagged_event_id),
    };
    in_savepoint(transaction, async |savepoint| {
        approve_steps(savepoint, &approval).await
    })
    .await
}

/// The input of [`approve_steps`].
struct Approval<'a> {
    approver_public_identity: &'a str,
    scope: ApprovalScope<'a>,
    prepared: &'a PreparedApproval,
    echo: &'a ApprovalEcho,
    ids: &'a ApprovalIds<'a>,
    clock: &'a dyn Clock,
    flagged_event_id: Option<&'a str>,
}

async fn approve_steps(
    transaction: &mut Transaction<'_, Postgres>,
    approval: &Approval<'_>,
) -> Result<Applied, ApprovalError> {
    let Approval {
        approver_public_identity,
        scope,
        prepared,
        echo,
        ids,
        clock,
        flagged_event_id,
    } = *approval;
    let id = prepared.operation_id.as_str();
    // Step 0.
    require_read_committed::<ApprovalError>(transaction).await?;
    // Step 2: the approver before anything about the operation is read.
    let approver = authorize_operator(
        &mut **transaction,
        &approver_request(approver_public_identity),
    )
    .await?
    .ok_or(ApprovalError::Unauthorized)?;
    let header = read_header(&mut **transaction, id).await?;
    let (kind, requester_scope, requester_role) = header.check_approver(scope, &approver)?;
    let (_, plan) = read_plan(&mut **transaction, id).await?;
    let credential_id = plan
        .get(PLAN_REQUESTER_CREDENTIAL_ID)
        .and_then(Value::as_str)
        .ok_or(ApprovalError::PlanIntegrity)?;
    // Step 3: both operators' rows FOR SHARE.
    let authority = authorize_approval_locked(
        transaction,
        approver_public_identity,
        &header.actor_id,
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
        ApprovalAuthority::ApproverNotAuthorized => return Err(ApprovalError::Unauthorized),
        ApprovalAuthority::SelfApproval => return Err(ApprovalError::SelfApproval),
        ApprovalAuthority::RequesterNotAuthorized => {
            return Err(ApprovalError::RequesterNotAuthorized);
        }
    };
    // Step 3, the requester's key (signature algorithm policy, slice 4): a
    // requester whose credential is on a blocked key is refused as one
    // whose credential is disabled. A policy that cannot be read is no
    // policy: refused once step 4's checks have run, so a mismatched echo
    // is still `EchoMismatch` whatever the policy row holds.
    let requester_policy_unavailable =
        match credential_key_policy(&mut **transaction, &requester.credential_id).await? {
            CredentialKey::Usable => false,
            CredentialKey::Blocked(key) => {
                warn_blocked(APPROVAL_REQUESTER_SURFACE, &requester.credential_id, key);
                return Err(ApprovalError::RequesterNotAuthorized);
            }
            CredentialKey::Unavailable => true,
        };
    // Step 3, a kind that writes rows of the exchange's authority: the
    // tenant's authority key, before any row of those tables is locked.
    if let Some(tenant_id) = &header.tenant_id
        && writes_authority(kind)
    {
        lock_authority_write(transaction, AuthorityScope::Tenant(tenant_id)).await?;
    }
    // Step 3, a binding enable only: the binding it updates FOR NO KEY
    // UPDATE, before the operation row, in the `0005` order of the tables
    // (`admin_role_binding` before `administrative_operation`). The ID is
    // the prepared plan's, which step 4 compares with the locked plan; what
    // was found is checked in step 5, after the operation's checks.
    let binding = match &prepared.payload {
        Payload::OperatorRoleBindingEnable(plan) => {
            Some(lock_role_binding(transaction, &plan.binding_id).await?)
        }
        _ => None,
    };
    // Step 4: the operation row FOR NO KEY UPDATE.
    let locked = lock_administrative_operation(transaction, id)
        .await?
        .ok_or(ApprovalError::NotFound)?;
    check_open(&locked)?;
    // The stored digest first: a row that does not match its own digest is
    // a data-integrity error whatever the echo says.
    let stored = verified_digest(&locked)?;
    if stored != echo.request_digest
        || locked.expected_revision != echo.expected_revision
        || stored != prepared.request_digest
    {
        return Err(ApprovalError::EchoMismatch);
    }
    let expires_at = locked.expires_at.ok_or(ApprovalError::PlanIntegrity)?;
    let payload =
        Payload::parse(kind, &locked.immutable_plan).ok_or(ApprovalError::PlanIntegrity)?;
    if payload != prepared.payload {
        return Err(ApprovalError::PlanIntegrity);
    }
    // D24: what the preparation parsed is byte for byte the locked plan's
    // projection.
    if let Payload::TrustKeysetVersionCreate(plan) = &payload
        && prepared.keys.as_ref().map(ValidatedKeyset::public_json) != Some(&plan.public_jwks)
    {
        return Err(ApprovalError::PlanIntegrity);
    }
    // Step 3's unreadable policy, after the operation's checks.
    if requester_policy_unavailable {
        return Err(ApprovalError::PolicyUnavailable);
    }
    // Step 5: the kind's post-authorization step, through the registry
    // write.
    let requester = Requester {
        admin_id: requester.admin_id,
        credential_id: requester.credential_id,
    };
    // An enrollment's second domain event, with the ID its plan holds.
    let mut second = None;
    let (applied, event, flagged_use) = match payload {
        Payload::TrustKeysetVersionCreate(plan) => {
            apply_create(transaction, &locked, prepared, &requester, &plan).await?
        }
        Payload::TrustKeysetVersionEnable(plan) => {
            apply_enable(transaction, &locked, &requester, &plan).await?
        }
        Payload::TrustSourceCreate(plan) => {
            apply_source_create(transaction, &locked, &requester, &plan).await?
        }
        Payload::TrustSourceUpdate(plan) => {
            apply_source_update(transaction, &locked, &requester, &plan).await?
        }
        Payload::InstanceSecurityPolicyUpdate(plan) => {
            let policy = lock_policy_at(transaction, locked.expected_revision).await?;
            let (row, event) = apply_policy_toggle(
                transaction,
                &requester,
                &policy,
                plan.widening_second_approver,
            )
            .await?;
            (Applied::InstanceSecurityPolicy(row), event, None)
        }
        Payload::OperatorEnroll(plan) => {
            let (applied, event, credential_event, flagged_use) =
                apply_operator_enroll(transaction, &requester, &plan).await?;
            second = Some((plan.credential_event_id, credential_event));
            (applied, event, flagged_use)
        }
        Payload::OperatorCredentialAdd(plan) => {
            // The signature algorithm policy read again, after the
            // operation row (`docs/proposals/signature-algorithm-policy.md`).
            let key_policy = check_credential_add(transaction, &plan.admin_id, &plan.key).await?;
            let ids = (plan.admin_id.as_str(), plan.credential_id.as_str());
            let key = (&plan.key, key_policy);
            let (row, event, flagged_use) =
                apply_credential_add(transaction, &requester, ids, key).await?;
            (Applied::OperatorCredential(row), event, flagged_use)
        }
        Payload::OperatorRoleBindingCreate(plan) => {
            check_binding_create(transaction, &plan.binding).await?;
            let (row, event) =
                apply_binding_create(transaction, &requester, &plan.binding_id, &plan.binding)
                    .await?;
            (Applied::OperatorRoleBinding(row), event, None)
        }
        Payload::OperatorRoleBindingEnable(plan) => {
            let stored = binding.ok_or(ApprovalError::PlanIntegrity)?;
            let (applied, event) =
                apply_operator_enable(transaction, &locked, &requester, &plan, stored).await?;
            (applied, event, None)
        }
        Payload::EgressAllowlistEntryCreate(plan) => {
            let (applied, event) = apply_egress_create(transaction, &requester, &plan).await?;
            (applied, event, None)
        }
        Payload::EgressAllowlistEntryEnable(plan) => {
            let (applied, event) =
                apply_egress_enable(transaction, &locked, &requester, &plan).await?;
            (applied, event, None)
        }
        Payload::ServiceGrantCreate(plan) => {
            let (applied, event) =
                approve_grant_create(transaction, &locked, &requester, &plan).await?;
            (applied, event, None)
        }
        Payload::ServiceGrantUpdate(plan) => {
            let (applied, event) =
                approve_grant_update(transaction, &locked, &requester, &plan).await?;
            (applied, event, None)
        }
        Payload::ServiceGrantDelete(plan) => {
            let (applied, event) =
                approve_grant_delete(transaction, &locked, &requester, &plan).await?;
            (applied, event, None)
        }
        Payload::ServiceGrantBindingAdd(plan) => {
            let (applied, event) =
                approve_grant_binding_add(transaction, &locked, &requester, &plan).await?;
            (applied, event, None)
        }
        Payload::ServiceGrantAudienceAdd(plan) => {
            let (applied, event) =
                approve_grant_audience_add(transaction, &locked, &requester, &plan).await?;
            (applied, event, None)
        }
        Payload::PrincipalBindingCreate(plan) => {
            let (applied, event) =
                approve_binding_create(transaction, &locked, &requester, &plan).await?;
            (applied, event, None)
        }
        Payload::PrincipalBindingUpdate(plan) => {
            let (applied, event) =
                approve_binding_update(transaction, &locked, &requester, &plan).await?;
            (applied, event, None)
        }
        Payload::PrincipalBindingDelete(plan) => {
            let (applied, event) =
                approve_binding_delete(transaction, &locked, &requester, &plan).await?;
            (applied, event, None)
        }
        Payload::TrustKeysetCreate(plan) => {
            let (applied, event) =
                approve_keyset_create(transaction, &locked, &requester, &plan).await?;
            (applied, event, None)
        }
        Payload::TrustKeysetEnable(plan) => {
            let (applied, event) =
                approve_keyset_enable(transaction, &locked, &requester, &plan).await?;
            (applied, event, None)
        }
    };
    // Step 6: the one clock sample (D28).
    let now = floor_to_microsecond(clock.now());
    if now >= expires_at {
        return Err(ApprovalError::NotApprovable(NotApprovableReason::Expired));
    }
    // The operation's next revision, after the expiry as the core's
    // `RevisionOverflow` and before the first append: an operation at
    // `i64::MAX` has none, a data-integrity error (no write leaves one
    // there), and the savepoint rollback undoes the write.
    let new_revision = locked
        .revision
        .checked_add(1)
        .ok_or(ApprovalError::PlanIntegrity)?;
    // Step 7: the audit head last.
    append_audit_event(
        transaction,
        &NewAuditEvent {
            id: ids.approve_event_id.into(),
            tenant_id: locked.tenant_id.clone(),
            timestamp: now,
            actor: AuditActor::Operator(approver.admin_id.clone()),
            action: APPROVE_ACTION.into(),
            object_id: locked.id.clone(),
            previous_revision: Some(locked.revision),
            new_revision: Some(new_revision),
            outcome: OUTCOME_SUCCESS.into(),
        },
    )
    .await?;
    insert_administrative_operation(
        transaction,
        &NewAdministrativeOperation {
            id: ids.approve_operation_id.into(),
            tenant_id: locked.tenant_id.clone(),
            actor_id: approver.admin_id,
            kind: APPROVE_KIND.into(),
            request_digest: locked.request_digest.clone(),
            expected_revision: locked.expected_revision,
            immutable_plan: JsonObject::new(),
            expires_at: None,
            approves_operation_id: Some(locked.id.clone()),
            outcome: OUTCOME_SUCCESS.into(),
            audit_id: ids.approve_event_id.into(),
        },
    )
    .await?;
    append_audit_event(
        transaction,
        &event.stamp(ids.write_event_id, now, OUTCOME_SUCCESS),
    )
    .await?;
    if let Some((event_id, event)) = second {
        append_audit_event(transaction, &event.stamp(&event_id, now, OUTCOME_SUCCESS)).await?;
    }
    // The flagged-use event, after the write's (an enrollment's two
    // included) and before the consume
    // (`docs/proposals/signature-algorithm-policy.md`, section 4).
    if let Some(flagged_use) = flagged_use {
        append_flagged_use::<ApprovalError>(transaction, flagged_use, flagged_event_id, now)
            .await?;
    }
    consume_administrative_operation(transaction, id, now, OUTCOME_APPLIED).await?;
    Ok(applied)
}

/// Step 5 of a keyset create's approve: the create's steps from the plan
/// (D26), on the projection [`prepare_approval`] parsed and step 4
/// compared with the locked plan. The provenance private-member check runs
/// again (section 4); the window is the plan's whole microseconds; the
/// tenant is the operation's, and its row is read `FOR SHARE` before the
/// create's steps: a tenant disabled since the request is
/// [`KeysetWriteError::TenantDisabled`] (lead ruling, 2026-12-11).
///
/// The signature algorithm policy is read first, `FOR SHARE` after the
/// operation row and before the tenant row (the request reads the same row
/// in its step 4, before the tenant row, and again after it;
/// `docs/proposals/signature-algorithm-policy.md`, section 2, L3): the
/// plan's keys are checked against it, not against the
/// preparation's intersection alone (F5), so a key the policy refuses since
/// the request is [`ApprovalError::Keyset`], 409 `not_approvable`, and
/// nothing is written.
///
/// [`KeysetWriteError::TenantDisabled`]: crate::trust::KeysetWriteError::TenantDisabled
async fn apply_create(
    transaction: &mut Transaction<'_, Postgres>,
    locked: &AdministrativeOperation,
    prepared: &PreparedApproval,
    requester: &Requester,
    plan: &CreatePlan,
) -> Result<StepApplied, ApprovalError> {
    let provenance = plan.provenance().ok_or(ApprovalError::PlanIntegrity)?;
    check_provenance(&provenance)?;
    let keys = prepared.keys.as_ref().ok_or(ApprovalError::PlanIntegrity)?;
    let tenant_id = locked
        .tenant_id
        .as_deref()
        .ok_or(ApprovalError::PlanIntegrity)?;
    let effective_at =
        from_microseconds(plan.effective_at_us).ok_or(ApprovalError::PlanIntegrity)?;
    let expires_at = match plan.expires_at_us {
        Some(micros) => Some(from_microseconds(micros).ok_or(ApprovalError::PlanIntegrity)?),
        None => None,
    };
    let new = NewKeysetVersion {
        id: &plan.version_id,
        tenant_id,
        keyset_id: &plan.keyset_id,
        keys,
        effective_at,
        expires_at,
        status: plan.status,
        provenance: &provenance,
    };
    let policy = read_algorithm_policy::<ApprovalError>(transaction).await?;
    require_enabled_tenant(transaction, tenant_id).await?;
    let flagged = check_key_policy(keys, &policy, KEYSET_CREATE_SURFACE)?;
    let (row, event) = apply_create_version(transaction, requester, &new).await?;
    warn_flagged_keys(KEYSET_CREATE_SURFACE, &row.id, &flagged);
    let flagged_use = flagged_use(&event, &flagged, KEYSET_VERSION_FLAGGED);
    Ok((Applied::KeysetVersion(row), event, flagged_use))
}

/// Step 5 of a keyset enable's approve: the operation's tenant row
/// `FOR SHARE`, a tenant disabled since the request being
/// [`KeysetWriteError::TenantDisabled`] (lead ruling, 2026-12-11), as the
/// request checks it before the version's identity; then the version's
/// keyset and stored fingerprint must be the plan's (inferred: both are
/// immutable, so another value is a data-integrity error,
/// [`ApprovalError::PlanIntegrity`]), then the enable's steps at the
/// operation's `expected_revision` (D26). The signature algorithm policy
/// is read first, as for a create, and the enable's steps check the stored
/// keys against it once parsed (F2, F5).
///
/// [`KeysetWriteError::TenantDisabled`]: crate::trust::KeysetWriteError::TenantDisabled
async fn apply_enable(
    transaction: &mut Transaction<'_, Postgres>,
    locked: &AdministrativeOperation,
    requester: &Requester,
    plan: &EnablePlan,
) -> Result<StepApplied, ApprovalError> {
    let tenant_id = locked
        .tenant_id
        .as_deref()
        .ok_or(ApprovalError::PlanIntegrity)?;
    let policy = read_algorithm_policy::<ApprovalError>(transaction).await?;
    require_enabled_tenant(transaction, tenant_id).await?;
    let identity = read_version_identity(transaction, tenant_id, &plan.version_id).await?;
    if identity.keyset_id != plan.keyset_id || identity.fingerprint != plan.fingerprint {
        return Err(ApprovalError::PlanIntegrity);
    }
    let target = (
        tenant_id,
        plan.version_id.as_str(),
        locked.expected_revision,
    );
    let (row, event, flagged) =
        apply_enable_version(transaction, requester, target, &policy).await?;
    let flagged_use = flagged_use(&event, &flagged, KEYSET_VERSION_FLAGGED);
    Ok((Applied::KeysetVersion(row), event, flagged_use))
}

/// Step 5 of a trust source create's approve: the create's steps from the
/// plan (D26): the syntax of its destinations again, its algorithm names
/// (a name outside the known set is [`ApprovalError::Source`]), each entry
/// `FOR SHARE` and the insert. The tenant is the operation's; a plan that
/// names another is [`ApprovalError::PlanIntegrity`] (inferred: the
/// request writes the operation in the source's tenant, so another value
/// is a data-integrity error).
///
/// The names are checked against the signature algorithm policy that the
/// approve reads first, `FOR SHARE` after the operation row
/// ([`read_algorithm_policy`]): a name the policy now refuses is
/// [`ApprovalError::Source`], 409 `not_approvable` (F5). Then the
/// operation's tenant row `FOR SHARE`, before the create's steps: a tenant
/// disabled since the request is
/// [`SourceWriteError::TenantDisabled`] (lead ruling, 2026-12-11, as for a
/// keyset create).
///
/// [`SourceWriteError::TenantDisabled`]: crate::trust::SourceWriteError::TenantDisabled
async fn apply_source_create(
    transaction: &mut Transaction<'_, Postgres>,
    locked: &AdministrativeOperation,
    requester: &Requester,
    plan: &CreateSourcePlan,
) -> Result<StepApplied, ApprovalError> {
    let new = plan.to_new().ok_or(ApprovalError::PlanIntegrity)?;
    if locked.tenant_id.as_deref() != Some(new.tenant_id.as_str()) {
        return Err(ApprovalError::PlanIntegrity);
    }
    let policy = read_algorithm_policy::<ApprovalError>(transaction).await?;
    require_enabled_source_tenant(transaction, &new.tenant_id).await?;
    let (row, event, flagged) =
        apply_create_source(transaction, requester, &new, Some(&policy)).await?;
    let flagged_use = flagged_use(&event, &flagged, TRUST_SOURCE_FLAGGED);
    Ok((Applied::Source(row), event, flagged_use))
}

/// Step 5 of a keyset create's approve (`trust_keyset_create`): the
/// operation's tenant row `FOR SHARE`, a tenant disabled since the request
/// being [`KeysetWriteError::TenantDisabled`] (as for a keyset version
/// create), then the insert of the plan's keyset in the operation's tenant
/// at revision 1 and its `trust_keyset.create` event, the requester its
/// actor (D26). An ID or a name taken since the request, or at it, which the
/// request does not read, is [`KeysetWriteError::Registry`]
/// ([`RegistryError::AlreadyExists`]), 409 `not_approvable`. No policy row
/// is read: the plan holds no key.
async fn approve_keyset_create(
    transaction: &mut Transaction<'_, Postgres>,
    locked: &AdministrativeOperation,
    requester: &Requester,
    plan: &CreateKeysetPlan,
) -> Result<(Applied, UnstampedEvent), ApprovalError> {
    let tenant_id = locked
        .tenant_id
        .as_deref()
        .ok_or(ApprovalError::PlanIntegrity)?;
    require_enabled_tenant(transaction, tenant_id).await?;
    let new = NewTrustKeyset {
        id: plan.keyset_id.clone(),
        tenant_id: tenant_id.to_owned(),
        name: plan.name.clone(),
        status: plan.status,
    };
    let row = create_trust_keyset(&mut **transaction, &new)
        .await
        .map_err(KeysetWriteError::from)?;
    let event = created_event(requester, &row);
    Ok((Applied::Keyset(row), event))
}

/// Step 5 of a keyset re-enable's approve (`trust_keyset_enable`): the
/// operation's tenant row `FOR SHARE`, a tenant disabled since the request
/// being [`KeysetWriteError::TenantDisabled`], then the keyset row
/// `FOR NO KEY UPDATE` at the operation's `expected_revision` (another
/// revision is [`RegistryError::StaleRevision`], 409 `not_approvable`, as
/// for every keyset kind), which must still be disabled and named the
/// plan's `prior_name` (inferred: the request found it so at that
/// revision, so another status or name at it is a data-integrity error,
/// [`ApprovalError::PlanIntegrity`], as a grant's or a binding's `prior`
/// that is not the stored row's), then the
/// compare-and-set to the plan's name and `enabled` and its event, as the
/// request's would have been (`trust_keyset.enable`, or
/// `trust_keyset.update` with a new name), the requester its actor (D26). A
/// name another keyset of the tenant took since the request is
/// [`RegistryError::AlreadyExists`], 409 `not_approvable`.
async fn approve_keyset_enable(
    transaction: &mut Transaction<'_, Postgres>,
    locked: &AdministrativeOperation,
    requester: &Requester,
    plan: &EnableKeysetPlan,
) -> Result<(Applied, UnstampedEvent), ApprovalError> {
    let tenant_id = locked
        .tenant_id
        .as_deref()
        .ok_or(ApprovalError::PlanIntegrity)?;
    require_enabled_tenant(transaction, tenant_id).await?;
    let stored = lock_keyset_row(
        transaction,
        tenant_id,
        &plan.keyset_id,
        locked.expected_revision,
    )
    .await?;
    if stored.status != Status::Disabled || stored.name != plan.prior_name {
        return Err(ApprovalError::PlanIntegrity);
    }
    let changes = TrustKeysetChanges {
        name: plan.name.clone(),
        status: Status::Enabled,
    };
    let row = update_trust_keyset(
        &mut **transaction,
        tenant_id,
        &stored.id,
        stored.revision,
        &changes,
    )
    .await
    .map_err(KeysetWriteError::from)?;
    let event = updated_event(requester, &stored, &row);
    Ok((Applied::Keyset(row), event))
}

/// Step 5's result: the row an approval wrote, the write's event and,
/// when it now uses a flagged key, its `<entity>.use_flagged_algorithm`
/// event (`docs/proposals/signature-algorithm-policy.md`, section 4), all
/// unstamped.
type StepApplied = (Applied, UnstampedEvent, Option<UnstampedEvent>);

/// The flagged-use event `action` of the write whose event is `event`,
/// when `flagged` holds a key.
fn flagged_use<K>(
    event: &UnstampedEvent,
    flagged: &[K],
    action: &'static str,
) -> Option<UnstampedEvent> {
    (!flagged.is_empty()).then(|| event.flagged_use(action))
}

/// Step 5 of a trust source update's approve: the stored row at the
/// operation's `expected_revision` `FOR NO KEY UPDATE`, whose members the
/// changes differ from must be the plan's `changed` (inferred: at the same
/// revision the row is the one the request read, so another list is a
/// data-integrity error, [`ApprovalError::PlanIntegrity`]); then the
/// update's steps (D26). Those classify the update on that row again, so a
/// widening one is held to the create's checks of its values, the shape of
/// `proof_bounds` (identity-registry IR-153) included; the tenant step
/// before the row takes the plan's own class.
///
/// Before the source row, after the policy row: the operation's tenant row
/// `FOR SHARE` unless the plan is disable-only (lead ruling, 2026-12-11), a
/// tenant disabled since the request being
/// [`SourceWriteError::TenantDisabled`]. The request applies a
/// disable-only update at once, so a pending plan is widening unless it was
/// written outside the service; its class is the plan's own
/// ([`update_class`] of its `status` and `changed`), read before the row is
/// locked, since the tenant row comes first in the lock order. A plan that
/// claims to be disable-only skips the tenant only to be held to it: the
/// row is locked at the operation's revision (another revision is
/// `StaleRevision`) and the plan's `changed` must be what its changes
/// change on that row (`PlanIntegrity` otherwise), so a plan the approval
/// applies without the tenant's status is disable-only against the locked
/// row, and a stale or forged one is refused, never applied.
///
/// [`SourceWriteError::TenantDisabled`]: crate::trust::SourceWriteError::TenantDisabled
async fn apply_source_update(
    transaction: &mut Transaction<'_, Postgres>,
    locked: &AdministrativeOperation,
    requester: &Requester,
    plan: &UpdateSourcePlan,
) -> Result<StepApplied, ApprovalError> {
    let tenant_id = locked
        .tenant_id
        .as_deref()
        .ok_or(ApprovalError::PlanIntegrity)?;
    let changes = plan.to_changes().ok_or(ApprovalError::PlanIntegrity)?;
    // The policy row before the source row, as at the request.
    let policy = read_algorithm_policy::<ApprovalError>(transaction).await?;
    if update_class(changes.status, &plan.changed) == UpdateClass::Widening {
        require_enabled_source_tenant(transaction, tenant_id).await?;
    }
    let stored = lock_source(
        transaction,
        tenant_id,
        &plan.source_id,
        locked.expected_revision,
    )
    .await?;
    let equal = proof_bounds_equal(transaction, &stored, &changes.proof_bounds).await?;
    if changed_members(&stored, &changes, equal) != plan.changed {
        return Err(ApprovalError::PlanIntegrity);
    }
    let update = (&changes, Some(&policy));
    let (row, event, flagged) =
        apply_locked_update(transaction, requester, &stored, update).await?;
    let flagged_use = flagged_use(&event, &flagged, TRUST_SOURCE_FLAGGED);
    Ok((Applied::Source(row), event, flagged_use))
}

/// Step 5 of an operator enrollment's approve: the key's check again, and
/// the signature algorithm policy read again from the policy row
/// `FOR SHARE`, after the operation row (a refusal is
/// [`ApprovalError::Operator`], as the direct write's;
/// `docs/proposals/signature-algorithm-policy.md`, slice 2), then the
/// enrollment's writes from the plan (D26), the identity created at the
/// plan's `created_at_us`. Returns both events: the identity's, which takes
/// the approve's `write_event_id`, and the credential's, which takes the
/// plan's `credential_event_id`; then the flagged-use event of a flagged
/// key, which takes the approval's flagged-use event ID.
async fn apply_operator_enroll(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    plan: &EnrollPlan,
) -> Result<OperatorEnrollApplied, ApprovalError> {
    let key_policy = check_policy(transaction, &plan.key).await?;
    let created_at = from_microseconds(plan.created_at_us).ok_or(ApprovalError::PlanIntegrity)?;
    let ids = (plan.admin_id.as_str(), plan.credential_id.as_str());
    let key = (&plan.key, key_policy);
    let (identity, credential, [identity_event, credential_event], flagged_use) =
        apply_enroll(transaction, requester, ids, key, created_at).await?;
    let applied = Applied::OperatorEnrolled {
        identity,
        credential,
    };
    Ok((applied, identity_event, credential_event, flagged_use))
}

/// What [`apply_operator_enroll`] returns.
type OperatorEnrollApplied = (
    Applied,
    UnstampedEvent,
    UnstampedEvent,
    Option<UnstampedEvent>,
);

/// Step 5 of a role binding enable's approve, on the binding step 3 locked
/// (`None`: [`RegistryError::NotFound`] in [`ApprovalError::Operator`]):
/// its operator, role and tenant must be the plan's (inferred: all three
/// are immutable, so another value is [`ApprovalError::PlanIntegrity`]);
/// then its tenant row `FOR SHARE`, a tenant disabled since the request
/// being [`AdminWriteError::TenantDisabled`] (lead ruling, 2026-12-11);
/// then the enable's compare-and-set at the operation's
/// `expected_revision` (D26).
async fn apply_operator_enable(
    transaction: &mut Transaction<'_, Postgres>,
    locked: &AdministrativeOperation,
    requester: &Requester,
    plan: &BindingPlan,
    stored: Option<AdminRoleBinding>,
) -> Result<(Applied, UnstampedEvent), ApprovalError> {
    let stored = stored.ok_or(AdminWriteError::Registry(RegistryError::NotFound))?;
    if stored.admin_id != plan.binding.admin_id
        || stored.role != plan.binding.role
        || stored.tenant_id != plan.binding.tenant_id
    {
        return Err(ApprovalError::PlanIntegrity);
    }
    check_binding_tenant(transaction, stored.tenant_id.as_deref()).await?;
    let (row, event) = apply_binding_enable(
        transaction,
        requester,
        &plan.binding_id,
        locked.expected_revision,
    )
    .await?;
    Ok((Applied::OperatorRoleBinding(row), event))
}

/// Step 5 of an `egress_allowlist_entry_create`'s approve
/// (`docs/proposals/egress-gated-operation-kinds.md`, section 6): no tenant
/// row and no policy row; the destination rule again (a plan written
/// outside the service fails it, and so does one requested before a
/// stricter rule shipped), then the insert of the plan's entry,
/// where a pair or an ID already taken is `AlreadyExists`. A refusal is the
/// direct write's error in [`ApprovalError::Egress`].
async fn apply_egress_create(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    plan: &EgressEntryPlan,
) -> Result<(Applied, UnstampedEvent), ApprovalError> {
    if !is_valid_destination(&plan.entry.exact_destination) {
        return Err(ApprovalError::Egress(AdminWriteError::InvalidDestination));
    }
    let new = NewEgressAllowlistEntry {
        id: plan.entry_id.clone(),
        purpose: plan.entry.purpose,
        exact_destination: plan.entry.exact_destination.clone(),
        status: plan.entry.status,
    };
    let (row, event) = apply_entry_create(transaction, requester, &new)
        .await
        .map_err(ApprovalError::Egress)?;
    Ok((Applied::EgressAllowlistEntry(row), event))
}

/// Step 5 of an `egress_allowlist_entry_enable`'s approve: the entry row
/// `FOR NO KEY UPDATE`, after the operation row; a missing entry is
/// [`RegistryError::NotFound`] and another revision than the operation's
/// `expected_revision` [`RegistryError::StaleRevision`] (the stale-plan
/// refusals, in [`ApprovalError::Egress`]); then its `purpose`,
/// `exact_destination` and `status` must be the plan's (inferred: the first
/// two are immutable and the revision pins the third, so another value is
/// [`ApprovalError::PlanIntegrity`]); then the locked row's destination
/// against the rule ([`AdminWriteError::InvalidStoredDestination`]), before
/// any write; then the enable's steps, the compare-and-set to `enabled`
/// (D26), whose own destination check then finds the same row.
async fn apply_egress_enable(
    transaction: &mut Transaction<'_, Postgres>,
    locked: &AdministrativeOperation,
    requester: &Requester,
    plan: &EgressEntryPlan,
) -> Result<(Applied, UnstampedEvent), ApprovalError> {
    let stored = lock_egress_entry(transaction, &plan.entry_id)
        .await
        .map_err(ApprovalError::Egress)?
        .ok_or(ApprovalError::Egress(AdminWriteError::Registry(
            RegistryError::NotFound,
        )))?;
    if stored.revision != locked.expected_revision {
        return Err(ApprovalError::Egress(AdminWriteError::Registry(
            RegistryError::StaleRevision,
        )));
    }
    if stored.purpose != plan.entry.purpose
        || stored.exact_destination != plan.entry.exact_destination
        || stored.status != plan.entry.status
    {
        return Err(ApprovalError::PlanIntegrity);
    }
    // The locked row's destination, before the compare-and-set, so no error
    // of the update can stand in for this refusal (section 6's order).
    if !is_valid_destination(&stored.exact_destination) {
        return Err(ApprovalError::Egress(
            AdminWriteError::InvalidStoredDestination,
        ));
    }
    let target = (plan.entry_id.as_str(), locked.expected_revision);
    let (row, event) = apply_entry_status(transaction, requester, target, Status::Enabled)
        .await
        .map_err(ApprovalError::Egress)?;
    Ok((Applied::EgressAllowlistEntry(row), event))
}

/// The stored objects a grant or binding plan carries, `planned`, against
/// the same objects read again under their locks at the approve, `read`
/// (each `None` when it has no rendering, which a row the registry reads
/// never lacks): first every revision, so that any object moved since the
/// request is [`RegistryError::StaleRevision`] (the stale-plan refusal, 409
/// `not_approvable`, in the kind's variant `refused`,
/// [`ApprovalError::Grant`] or [`ApprovalError::Binding`]) whatever another
/// object holds, an object gone or another one in its place included; then
/// every content, where an object at its planned revision with other
/// content is [`ApprovalError::PlanIntegrity`] (a revision has one content,
/// so only a plan written outside the service differs).
fn check_stored_objects(
    read: &[Option<JsonObject>],
    planned: &[&JsonObject],
    refused: fn(AdminWriteError) -> ApprovalError,
) -> Result<(), ApprovalError> {
    let key = |object: &JsonObject| (object.get("id").cloned(), object.get("revision").cloned());
    let moved = read.len() != planned.len()
        || read
            .iter()
            .zip(planned)
            .any(|(read, planned)| read.as_ref().map(key) != Some(key(planned)));
    if moved {
        return Err(refused(AdminWriteError::Registry(
            RegistryError::StaleRevision,
        )));
    }
    let unequal = read
        .iter()
        .zip(planned)
        .any(|(read, planned)| read.as_ref() != Some(*planned));
    if unequal {
        return Err(ApprovalError::PlanIntegrity);
    }
    Ok(())
}

/// Step 5 of a `service_grant_create`'s approve
/// (`docs/proposals/workload-admin-routes.md`, "The pending path"): the
/// operation's tenant row `FOR SHARE`, a tenant disabled since the request
/// being [`AdminWriteError::TenantDisabled`] (the operation stays pending);
/// then the request's reads again, from the plan, every stored object the
/// plan carries now under its lock ([`check_grant_references`] with
/// `approve`: the assignments, the service principal, the bindings and the
/// resource servers `FOR SHARE`, in the `0005` order), a reference the
/// stored state now refuses being the direct write's error; then those
/// objects against the plan's ([`check_stored_objects`]); then the insert
/// of the plan's grant, whose unique keys and checks the database
/// evaluates. A refusal of the write is in [`ApprovalError::Grant`].
async fn approve_grant_create(
    transaction: &mut Transaction<'_, Postgres>,
    locked: &AdministrativeOperation,
    requester: &Requester,
    plan: &CreateGrantPlan,
) -> Result<(Applied, UnstampedEvent), ApprovalError> {
    let tenant_id = locked
        .tenant_id
        .as_deref()
        .ok_or(ApprovalError::PlanIntegrity)?;
    let new = plan.to_new(tenant_id).ok_or(ApprovalError::PlanIntegrity)?;
    check_tenant(transaction, tenant_id, false)
        .await
        .map_err(ApprovalError::Grant)?;
    let names = GrantNames {
        tenant_id,
        actor_principal_id: &plan.actor_principal_id,
        target_service_id: plan.target_service_id.as_deref(),
        allowed_binding_ids: &plan.allowed_binding_ids,
        resource_server_ids: &plan.resource_server_ids,
    };
    let references = check_grant_references(transaction, &names, true)
        .await
        .map_err(ApprovalError::Grant)?;
    let mut read: Vec<Option<JsonObject>> = Vec::new();
    let mut planned: Vec<&JsonObject> = Vec::new();
    read.extend(
        references
            .bindings
            .iter()
            .map(|row| Some(binding_object(row))),
    );
    planned.extend(&plan.bindings);
    read.extend(
        references
            .resource_servers
            .iter()
            .map(|row| Some(resource_server_object(row))),
    );
    planned.extend(&plan.resource_servers);
    read.extend(references.service_principal.as_ref().map(principal_object));
    planned.extend(&plan.service_principal);
    check_stored_objects(&read, &planned, ApprovalError::Grant)?;
    let (row, event) = apply_grant_create(transaction, requester, &new)
        .await
        .map_err(ApprovalError::Grant)?;
    Ok((Applied::ServiceGrant(row), event))
}

/// Step 5 of a `service_grant_update`'s approve: the operation's tenant row
/// `FOR SHARE` ([`AdminWriteError::TenantDisabled`] for a tenant disabled
/// since the request; a pending update is never disable-only); then the
/// grant `FOR NO KEY UPDATE` ([`lock_grant`], the compare-and-set's mode), a
/// missing grant being [`RegistryError::NotFound`] and another revision than
/// the operation's `expected_revision` [`RegistryError::StaleRevision`] (the
/// stale-plan refusals); then the write's own checks on the locked row: an
/// impersonation grant is the registry's [`RegistryError::Guard`], and the
/// members the plan's changes change, by the request's comparison
/// ([`grant_changes`]), and their stored values must be the plan's
/// `changed` and `prior` ([`ApprovalError::PlanIntegrity`] otherwise: the
/// revision pins them); then the compare-and-set at `expected_revision`.
async fn approve_grant_update(
    transaction: &mut Transaction<'_, Postgres>,
    locked: &AdministrativeOperation,
    requester: &Requester,
    plan: &UpdateGrantPlan,
) -> Result<(Applied, UnstampedEvent), ApprovalError> {
    let tenant_id = locked
        .tenant_id
        .as_deref()
        .ok_or(ApprovalError::PlanIntegrity)?;
    let changes = plan.to_changes().ok_or(ApprovalError::PlanIntegrity)?;
    check_tenant(transaction, tenant_id, false)
        .await
        .map_err(ApprovalError::Grant)?;
    let target = (tenant_id, plan.grant_id.as_str(), locked.expected_revision);
    let before = lock_grant(transaction, target, GrantLock::NoKeyUpdate)
        .await
        .map_err(ApprovalError::Grant)?;
    if before.mode == GrantMode::Impersonation {
        return Err(ApprovalError::Grant(AdminWriteError::Registry(
            RegistryError::Guard,
        )));
    }
    let (changed, _) = grant_changes(transaction, target, &before, &changes)
        .await
        .map_err(ApprovalError::Grant)?;
    if changed != plan.changed || prior_members(&before, &changed).as_ref() != Some(&plan.prior) {
        return Err(ApprovalError::PlanIntegrity);
    }
    let (row, event) = apply_grant_update(
        transaction,
        requester,
        (&before, locked.expected_revision),
        &changes,
        &changed,
    )
    .await
    .map_err(ApprovalError::Grant)?;
    Ok((Applied::ServiceGrant(row), event))
}

/// Step 5 of a `service_grant_delete`'s approve: the operation's tenant row
/// `FOR SHARE` ([`AdminWriteError::TenantDisabled`]); then the grant
/// `FOR UPDATE` ([`lock_grant`], the delete's mode), read strictly
/// (`NotFound` and `StaleRevision` as for an update); then the locked grant
/// against the plan's ([`ApprovalError::PlanIntegrity`] when it differs at
/// the same revision); then the delete's guards on the locked row
/// ([`check_deletable`]: a grant enabled since the request is the
/// registry's [`RegistryError::Guard`], 409 `not_approvable`; its enable
/// moved the revision too, so the stale refusal comes first); then the
/// delete. The applied object is the grant as it was.
async fn approve_grant_delete(
    transaction: &mut Transaction<'_, Postgres>,
    locked: &AdministrativeOperation,
    requester: &Requester,
    plan: &DeleteGrantPlan,
) -> Result<(Applied, UnstampedEvent), ApprovalError> {
    let tenant_id = locked
        .tenant_id
        .as_deref()
        .ok_or(ApprovalError::PlanIntegrity)?;
    check_tenant(transaction, tenant_id, false)
        .await
        .map_err(ApprovalError::Grant)?;
    let target = (tenant_id, plan.grant_id.as_str(), locked.expected_revision);
    let before = lock_grant(transaction, target, GrantLock::Update)
        .await
        .map_err(ApprovalError::Grant)?;
    if grant_object(&before).as_ref() != Some(&plan.grant) {
        return Err(ApprovalError::PlanIntegrity);
    }
    check_deletable(&before).map_err(ApprovalError::Grant)?;
    check_no_policy_snapshot(transaction, tenant_id, &plan.grant_id)
        .await
        .map_err(ApprovalError::Grant)?;
    let event = apply_grant_delete(transaction, requester, &before, locked.expected_revision)
        .await
        .map_err(ApprovalError::Grant)?;
    Ok((Applied::ServiceGrant(before), event))
}

/// Step 5 of a `service_grant_binding_add`'s approve
/// (`docs/proposals/workload-admin-routes.md`, "The pending path"): the
/// operation's tenant row `FOR SHARE` ([`AdminWriteError::TenantDisabled`]
/// for a tenant disabled since the request); then the binding `FOR SHARE`
/// ([`lock_added_binding`], the request's lock; `principal_binding` before
/// `service_grant`, the `0005` order) against the plan's
/// ([`check_stored_objects`]): a binding at another revision, or none of
/// that ID in the tenant any more (the binding delete refuses a binding an
/// open `service_grant_binding_add` names, so only a database changed
/// outside the service lacks it), is
/// [`RegistryError::StaleRevision`], one at the plan's revision with other
/// content [`ApprovalError::PlanIntegrity`]; then the grant
/// `FOR NO KEY UPDATE` at the operation's `expected_revision`
/// ([`lock_grant`], the compare-and-set's mode), a missing grant being
/// [`RegistryError::NotFound`] and another revision
/// [`RegistryError::StaleRevision`], read strictly, which must be the
/// plan's grant ([`ApprovalError::PlanIntegrity`] otherwise: the revision
/// pins it); then the list statement at `expected_revision`
/// ([`apply_grant_binding_add`]). The binding and the grant being the
/// plan's, the statement's unique key, foreign key and `0009` guard refuse
/// only a plan the service did not write (the binding listed, another
/// actor's, or an impersonation grant). A refusal is in
/// [`ApprovalError::Grant`].
async fn approve_grant_binding_add(
    transaction: &mut Transaction<'_, Postgres>,
    locked: &AdministrativeOperation,
    requester: &Requester,
    plan: &BindingAddPlan,
) -> Result<(Applied, UnstampedEvent), ApprovalError> {
    let tenant_id = locked
        .tenant_id
        .as_deref()
        .ok_or(ApprovalError::PlanIntegrity)?;
    check_tenant(transaction, tenant_id, false)
        .await
        .map_err(ApprovalError::Grant)?;
    let binding = lock_added_binding(transaction, tenant_id, &plan.binding_id)
        .await
        .map_err(ApprovalError::Grant)?;
    let read = [binding.as_ref().map(binding_object)];
    check_stored_objects(&read, &[&plan.binding], ApprovalError::Grant)?;
    let target = (tenant_id, plan.grant_id.as_str(), locked.expected_revision);
    let before = lock_grant(transaction, target, GrantLock::NoKeyUpdate)
        .await
        .map_err(ApprovalError::Grant)?;
    if grant_object(&before).as_ref() != Some(&plan.grant) {
        return Err(ApprovalError::PlanIntegrity);
    }
    let (row, event) = apply_grant_binding_add(
        transaction,
        requester,
        (&before, locked.expected_revision),
        &plan.binding_id,
    )
    .await
    .map_err(ApprovalError::Grant)?;
    Ok((Applied::ServiceGrant(row), event))
}

/// Step 5 of a `service_grant_audience_add`'s approve, as
/// [`approve_grant_binding_add`]'s with the assignment in the binding's
/// place: the operation's tenant row `FOR SHARE`
/// ([`AdminWriteError::TenantDisabled`]); then the assignment of the plan's
/// resource server to the tenant `FOR SHARE` ([`lock_added_assignment`],
/// the mode of the `0010` guard; `audience_tenant_assignment` before
/// `service_grant`) against the plan's ([`check_stored_objects`]): an
/// assignment at another revision (disabled since the request, say), or
/// none any more (the `0006` triggers refuse an assignment's delete, so
/// only a database changed outside the service lacks it), is
/// [`RegistryError::StaleRevision`], one at the plan's
/// revision with other content [`ApprovalError::PlanIntegrity`]; then the
/// grant `FOR NO KEY UPDATE` at `expected_revision` ([`lock_grant`]:
/// `NotFound`, `StaleRevision`), which must be the plan's
/// ([`ApprovalError::PlanIntegrity`] otherwise); then the list statement
/// ([`apply_grant_audience_add`]), whose unique key, foreign key and
/// `0010` and `0009` guards refuse only a plan the service did not write.
/// A refusal is in [`ApprovalError::Grant`].
async fn approve_grant_audience_add(
    transaction: &mut Transaction<'_, Postgres>,
    locked: &AdministrativeOperation,
    requester: &Requester,
    plan: &AudienceAddPlan,
) -> Result<(Applied, UnstampedEvent), ApprovalError> {
    let tenant_id = locked
        .tenant_id
        .as_deref()
        .ok_or(ApprovalError::PlanIntegrity)?;
    check_tenant(transaction, tenant_id, false)
        .await
        .map_err(ApprovalError::Grant)?;
    let assignment = lock_added_assignment(transaction, tenant_id, &plan.resource_server_id)
        .await
        .map_err(ApprovalError::Grant)?;
    let read = [assignment.as_ref().map(assignment_object)];
    check_stored_objects(&read, &[&plan.assignment], ApprovalError::Grant)?;
    let target = (tenant_id, plan.grant_id.as_str(), locked.expected_revision);
    let before = lock_grant(transaction, target, GrantLock::NoKeyUpdate)
        .await
        .map_err(ApprovalError::Grant)?;
    if grant_object(&before).as_ref() != Some(&plan.grant) {
        return Err(ApprovalError::PlanIntegrity);
    }
    let (row, event) = apply_grant_audience_add(
        transaction,
        requester,
        (&before, locked.expected_revision),
        &plan.resource_server_id,
    )
    .await
    .map_err(ApprovalError::Grant)?;
    Ok((Applied::ServiceGrant(row), event))
}

/// Step 5 of a `principal_binding_create`'s approve
/// (`docs/proposals/workload-admin-routes.md`, "The pending path"): the
/// operation's tenant row `FOR SHARE`, a tenant disabled since the request
/// being [`AdminWriteError::TenantDisabled`] (the operation stays pending);
/// then the stored objects the plan carries, under their locks, in the
/// `0005` order ([`check_binding_references`] with `approve`: the workload
/// principal, then the trust source, each `FOR SHARE`), one gone or no
/// longer a workload principal being the insert's foreign-key refusal;
/// then those objects against the plan's ([`check_stored_objects`]); then
/// the insert of the plan's binding, whose predicate check, unique name and
/// constraints refuse what the stored state now refuses. A refusal of the
/// write is in [`ApprovalError::Binding`].
async fn approve_binding_create(
    transaction: &mut Transaction<'_, Postgres>,
    locked: &AdministrativeOperation,
    requester: &Requester,
    plan: &CreateBindingPlan,
) -> Result<(Applied, UnstampedEvent), ApprovalError> {
    let tenant_id = locked
        .tenant_id
        .as_deref()
        .ok_or(ApprovalError::PlanIntegrity)?;
    check_tenant(transaction, tenant_id, false)
        .await
        .map_err(ApprovalError::Binding)?;
    let names = (
        tenant_id,
        plan.trust_source_id.as_str(),
        plan.workload_principal_id.as_str(),
    );
    let (principal, source) = check_binding_references(transaction, names, true)
        .await
        .map_err(ApprovalError::Binding)?;
    let read = [
        principal_object(&principal),
        Some(trust_source_object(&source)),
    ];
    let planned = [&plan.workload_principal, &plan.trust_source];
    check_stored_objects(&read, &planned, ApprovalError::Binding)?;
    let (row, event) =
        apply_principal_binding_create(transaction, requester, &plan.to_new(tenant_id))
            .await
            .map_err(ApprovalError::Binding)?;
    Ok((Applied::PrincipalBinding(row), event))
}

/// Step 5 of a `principal_binding_update`'s approve: the operation's tenant
/// row `FOR SHARE` ([`AdminWriteError::TenantDisabled`] for a tenant
/// disabled since the request; a pending update is never disable-only);
/// then the binding `FOR NO KEY UPDATE` ([`lock_binding`], the
/// compare-and-set's mode) at the operation's `expected_revision`, a
/// missing binding being [`RegistryError::NotFound`] and another revision
/// [`RegistryError::StaleRevision`] (the stale-plan refusals); then the
/// members the plan's changes change on the locked row, and their stored
/// values, must be the plan's `changed` and `prior`
/// ([`ApprovalError::PlanIntegrity`] otherwise: the revision pins them);
/// then the compare-and-set, whose predicate check and unique name refuse
/// what the stored state now refuses.
async fn approve_binding_update(
    transaction: &mut Transaction<'_, Postgres>,
    locked: &AdministrativeOperation,
    requester: &Requester,
    plan: &UpdateBindingPlan,
) -> Result<(Applied, UnstampedEvent), ApprovalError> {
    let tenant_id = locked
        .tenant_id
        .as_deref()
        .ok_or(ApprovalError::PlanIntegrity)?;
    let changes = plan.to_changes();
    check_tenant(transaction, tenant_id, false)
        .await
        .map_err(ApprovalError::Binding)?;
    let target = (
        tenant_id,
        plan.binding_id.as_str(),
        locked.expected_revision,
    );
    let before = lock_binding(transaction, target, BindingLock::NoKeyUpdate)
        .await
        .map_err(ApprovalError::Binding)?;
    let changed = binding_changed_members(&before, &changes);
    if changed != plan.changed || binding_prior_members(&before, &changed) != plan.prior {
        return Err(ApprovalError::PlanIntegrity);
    }
    let (row, event) = apply_principal_binding_update(
        transaction,
        requester,
        (&before, locked.expected_revision),
        &changes,
    )
    .await
    .map_err(ApprovalError::Binding)?;
    Ok((Applied::PrincipalBinding(row), event))
}

/// Step 5 of a `principal_binding_delete`'s approve: the operation's tenant
/// row `FOR SHARE` ([`AdminWriteError::TenantDisabled`]); then the binding
/// `FOR UPDATE` ([`lock_binding`], the delete's mode) at the operation's
/// `expected_revision` (`NotFound` and `StaleRevision` as for an update),
/// before its references are read; then the locked binding against the
/// plan's ([`ApprovalError::PlanIntegrity`] when it differs at the same
/// revision); then the delete's guard ([`check_binding_deletable`]: a
/// binding enabled since is `Guard`, though its enable moved the revision,
/// so `StaleRevision` comes first); then its references again
/// ([`check_unreferenced`]), in a statement after the lock, so a reference
/// that appeared since the request (a pending grant create naming it, a
/// grant's binding row) is `Guard`, 409 `not_approvable`, and the operation
/// stays pending; then the delete. The applied object is the binding as it
/// was.
async fn approve_binding_delete(
    transaction: &mut Transaction<'_, Postgres>,
    locked: &AdministrativeOperation,
    requester: &Requester,
    plan: &DeleteBindingPlan,
) -> Result<(Applied, UnstampedEvent), ApprovalError> {
    let tenant_id = locked
        .tenant_id
        .as_deref()
        .ok_or(ApprovalError::PlanIntegrity)?;
    check_tenant(transaction, tenant_id, false)
        .await
        .map_err(ApprovalError::Binding)?;
    let target = (
        tenant_id,
        plan.binding_id.as_str(),
        locked.expected_revision,
    );
    let before = lock_binding(transaction, target, BindingLock::Update)
        .await
        .map_err(ApprovalError::Binding)?;
    if binding_object(&before) != plan.binding {
        return Err(ApprovalError::PlanIntegrity);
    }
    check_binding_deletable(&before).map_err(ApprovalError::Binding)?;
    check_unreferenced(transaction, tenant_id, &plan.binding_id)
        .await
        .map_err(ApprovalError::Binding)?;
    let event =
        apply_principal_binding_delete(transaction, requester, &before, locked.expected_revision)
            .await
            .map_err(ApprovalError::Binding)?;
    Ok((Applied::PrincipalBinding(before), event))
}

/// A cancel or a reject.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Revocation {
    Cancel,
    Reject,
}

/// Cancels the operation `operation_id` on the path `scope` for its
/// requester, whose operator's credential has `requester_public_identity`
/// (any enabled, unrevoked credential of that identity), at `now` (see the
/// module docs, "Cancel and reject"). Runs in a savepoint of
/// `transaction`, only under `READ COMMITTED`; the caller commits on `Ok`
/// and rolls back on `Err`.
pub async fn cancel_operation(
    transaction: &mut Transaction<'_, Postgres>,
    requester_public_identity: &str,
    scope: ApprovalScope<'_>,
    operation_id: &str,
    ids: &RevokeIds<'_>,
    now: SystemTime,
) -> Result<(), ApprovalError> {
    let revoke = Revoke {
        revocation: Revocation::Cancel,
        public_identity: requester_public_identity,
        scope,
        operation_id,
        ids,
        now,
    };
    in_savepoint(transaction, async |savepoint| {
        revoke_steps(savepoint, &revoke).await
    })
    .await
}

/// As [`cancel_operation`], by an instance `security_admin` who is not the
/// requester, whose credential has `approver_public_identity`.
pub async fn reject_operation(
    transaction: &mut Transaction<'_, Postgres>,
    approver_public_identity: &str,
    scope: ApprovalScope<'_>,
    operation_id: &str,
    ids: &RevokeIds<'_>,
    now: SystemTime,
) -> Result<(), ApprovalError> {
    let revoke = Revoke {
        revocation: Revocation::Reject,
        public_identity: approver_public_identity,
        scope,
        operation_id,
        ids,
        now,
    };
    in_savepoint(transaction, async |savepoint| {
        revoke_steps(savepoint, &revoke).await
    })
    .await
}

/// The input of [`revoke_steps`].
struct Revoke<'a> {
    revocation: Revocation,
    public_identity: &'a str,
    scope: ApprovalScope<'a>,
    operation_id: &'a str,
    ids: &'a RevokeIds<'a>,
    now: SystemTime,
}

async fn revoke_steps(
    transaction: &mut Transaction<'_, Postgres>,
    revoke: &Revoke<'_>,
) -> Result<(), ApprovalError> {
    let id = revoke.operation_id;
    require_read_committed::<ApprovalError>(transaction).await?;
    let request = match revoke.revocation {
        Revocation::Cancel => requester_request(revoke.public_identity, revoke.scope),
        Revocation::Reject => approver_request(revoke.public_identity),
    };
    // The actor's lookup, before anything about the operation is read.
    let actor = authorize_operator(&mut **transaction, &request)
        .await?
        .ok_or(ApprovalError::Unauthorized)?;
    let header = read_header(&mut **transaction, id).await?;
    match revoke.revocation {
        Revocation::Cancel => {
            if !revoke.scope.holds(header.tenant_id.as_deref()) {
                return Err(ApprovalError::NotFound);
            }
            // Another operator's operation: on a tenant path `NotFound`,
            // like a missing one, so one `trust_admin` learns nothing of
            // another's operations; on the instance path `Unauthorized`,
            // which tells an instance `security_admin` that the operation
            // exists, which it may read anyway there (Q1).
            if header.actor_id != actor.admin_id {
                return Err(match revoke.scope {
                    ApprovalScope::Tenant(_) => ApprovalError::NotFound,
                    ApprovalScope::Instance => ApprovalError::Unauthorized,
                });
            }
            let (_, scope, role) = header.kind()?;
            // The kind's role is the path's (see `requester_request`).
            if (scope, role) != (request.scope, request.role) {
                return Err(ApprovalError::NotApprovable(NotApprovableReason::WrongKind));
            }
        }
        Revocation::Reject => {
            header.check_approver(revoke.scope, &actor)?;
        }
    }
    // The actor's rows FOR SHARE, the lookup repeated.
    let locked_actor = authorize_operator_locked(transaction, &request).await?;
    if locked_actor.as_ref() != Some(&actor) {
        return Err(ApprovalError::Unauthorized);
    }
    let locked = lock_administrative_operation(transaction, id)
        .await?
        .ok_or(ApprovalError::NotFound)?;
    check_open(&locked)?;
    // The operation's next revision, before the first append: an operation
    // at `i64::MAX` has none, a data-integrity error (no write leaves one
    // there), and nothing is written.
    let new_revision = locked
        .revision
        .checked_add(1)
        .ok_or(ApprovalError::PlanIntegrity)?;
    let (kind, action, outcome) = match revoke.revocation {
        Revocation::Cancel => (CANCEL_KIND, CANCEL_ACTION, OUTCOME_CANCELLED),
        Revocation::Reject => (REJECT_KIND, REJECT_ACTION, OUTCOME_REJECTED),
    };
    let ids = revoke.ids;
    append_audit_event(
        transaction,
        &NewAuditEvent {
            id: ids.event_id.into(),
            tenant_id: locked.tenant_id.clone(),
            timestamp: revoke.now,
            actor: AuditActor::Operator(actor.admin_id.clone()),
            action: action.into(),
            object_id: locked.id.clone(),
            previous_revision: Some(locked.revision),
            new_revision: Some(new_revision),
            outcome: OUTCOME_SUCCESS.into(),
        },
    )
    .await?;
    insert_administrative_operation(
        transaction,
        &NewAdministrativeOperation {
            id: ids.revoking_operation_id.into(),
            tenant_id: locked.tenant_id.clone(),
            actor_id: actor.admin_id,
            kind: kind.into(),
            request_digest: locked.request_digest.clone(),
            expected_revision: locked.expected_revision,
            immutable_plan: JsonObject::new(),
            expires_at: None,
            approves_operation_id: None,
            outcome: OUTCOME_SUCCESS.into(),
            audit_id: ids.event_id.into(),
        },
    )
    .await?;
    revoke_administrative_operation(
        transaction,
        id,
        ids.revoking_operation_id,
        revoke.now,
        outcome,
    )
    .await?;
    Ok(())
}

/// What the core pilot ([`super::pilot`], test builds only) shares with the
/// approve of a grant create: the statements and checks of its steps 2 and
/// 4 that read the operation, and the parts of a [`PreparedApproval`] it
/// compares. Each forwards to the private item it names, unchanged.
#[cfg(test)]
pub(super) mod pilot_shared {
    use super::{
        ApprovalError, ApprovalScope, AuthorizedOperator, CreateGrantPlan, JsonObject,
        OperationKind, OperatorRequest, Payload, PgExecutor, PreparedApproval, RequestDigest,
        SystemTime,
    };
    use crate::persistence::registry::AdministrativeOperation;

    /// The `kind` of an approval's operation row.
    pub(in crate::operation) const APPROVE_KIND: &str = super::APPROVE_KIND;
    /// The action of an approval's event.
    pub(in crate::operation) const APPROVE_ACTION: &str = super::APPROVE_ACTION;

    /// The operation's header, read without a lock, and the approver's
    /// checks of step 2 on it (scope, self-approval, kind): the tenant, the
    /// requester and the kind.
    pub(in crate::operation) async fn checked_header<'e>(
        executor: impl PgExecutor<'e>,
        id: &str,
        scope: ApprovalScope<'_>,
        approver: &AuthorizedOperator,
    ) -> Result<(Option<String>, String, OperationKind), ApprovalError> {
        let header = super::read_header(executor, id).await?;
        let (kind, _, _) = header.check_approver(scope, approver)?;
        Ok((header.tenant_id, header.actor_id, kind))
    }

    /// Step 2's read of the plan once the approver is authorized.
    pub(in crate::operation) async fn read_plan<'e>(
        executor: impl PgExecutor<'e>,
        id: &str,
    ) -> Result<(Vec<u8>, JsonObject), ApprovalError> {
        super::read_plan(executor, id).await
    }

    /// The approver's request: instance `security_admin`.
    pub(in crate::operation) fn approver_request(public_identity: &str) -> OperatorRequest<'_> {
        super::approver_request(public_identity)
    }

    /// The digest recomputed from the stored row.
    pub(in crate::operation) fn recompute(
        row: &AdministrativeOperation,
        expires_at: SystemTime,
    ) -> Result<RequestDigest, ApprovalError> {
        super::recompute(row, expires_at)
    }

    /// The digest and the grant create plan the preparation read, or `None`
    /// for another kind.
    pub(in crate::operation) fn grant_create(
        prepared: &PreparedApproval,
    ) -> Option<(&RequestDigest, &CreateGrantPlan)> {
        match &prepared.payload {
            Payload::ServiceGrantCreate(plan) => Some((&prepared.request_digest, plan)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;

    use super::*;
    use crate::jwk::{DEFAULT_ALLOWED_ALGORITHMS, validate_keyset};
    use crate::operation::keyset_plan::CreateRequest;
    use crate::persistence::registry::Status;
    use crate::trust::keyset::{STAGE_A_ACQUIRES, VALIDATION_WORKERS, stage_a_pool};

    /// A bound on every wait of the Stage A test, so a hang fails instead
    /// (as `trust::keyset`'s tests' bound of the same name).
    const HANG: Duration = Duration::from_secs(10);

    /// The RFC 7517 appendix A.1 P-256 key.
    fn p256() -> Value {
        json!({"keys": [{
            "kty": "EC", "kid": "k", "crv": "P-256",
            "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
            "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
        }]})
    }

    /// A keyset create's plan of [`p256`], as its request stored it.
    fn keyset_create_plan() -> CreatePlan {
        let keys = validate_keyset(&p256(), DEFAULT_ALLOWED_ALGORITHMS).unwrap();
        CreatePlan::new(&CreateRequest {
            requester_credential_id: "crd_1",
            version_id: "ver_1",
            keyset_id: "ks_1",
            keys: &keys,
            allowed: DEFAULT_ALLOWED_ALGORITHMS,
            effective_at: SystemTime::UNIX_EPOCH + Duration::from_secs(1_790_000_000),
            expires_at: None,
            status: Status::Enabled,
            provenance: &JsonObject::new(),
        })
        .unwrap()
    }

    /// The approve's parse of a keyset create's projection
    /// ([`prepare_keys`], the step of [`prepare_approval`] after its reads)
    /// shares Stage A's pool with the uploads (the S7 design note, sections
    /// 2(a) and 4(a)): with Stage A's permits all held, neither it nor an
    /// upload's [`validate_upload`] finishes; once one permit is released,
    /// both finish (on that one permit: the other is still held). The test
    /// releases the permit only once each of the two is queued on Stage A's
    /// semaphore, its acquisition pending ([`STAGE_A_ACQUIRES`]), not after
    /// a sleep; an acquisition that did not block sends nothing, and the
    /// test fails within [`HANG`]. Under
    /// `cargo test`, other lib tests may run uploads on Stage A meanwhile,
    /// so the permit counts are not checked.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_approvals_keyset_parse_waits_for_stage_a() {
        let (_statics, pool) = stage_a_pool().await;
        let workers = u32::try_from(VALIDATION_WORKERS).unwrap();
        let mut held = tokio::time::timeout(HANG, pool.acquire_many(workers))
            .await
            .expect("Stage A has fewer permits than its workers")
            .unwrap();
        let plan = keyset_create_plan();
        let fingerprint = plan.fingerprint.clone();
        let (acquires, mut acquiring) = tokio::sync::mpsc::unbounded_channel();
        let approval = tokio::spawn(STAGE_A_ACQUIRES.scope(acquires.clone(), async move {
            prepare_keys(&plan, DEFAULT_ALLOWED_ALGORITHMS).await
        }));
        let upload = tokio::spawn(STAGE_A_ACQUIRES.scope(
            acquires,
            validate_upload(p256(), DEFAULT_ALLOWED_ALGORITHMS),
        ));
        // One signal from each: both are queued on Stage A, whose permits
        // are all held.
        for _ in 0..2 {
            tokio::time::timeout(HANG, acquiring.recv())
                .await
                .expect("the approval's parse or the upload never blocked on Stage A")
                .expect("the tasks ended without both blocking on Stage A");
        }
        assert!(
            !approval.is_finished(),
            "the approval's parse ran without a Stage A permit"
        );
        assert!(
            !upload.is_finished(),
            "the upload ran without a Stage A permit"
        );
        drop(held.split(1).unwrap());
        let keys = tokio::time::timeout(HANG, approval)
            .await
            .expect("the approval's parse hangs with a Stage A permit free")
            .unwrap()
            .unwrap();
        assert_eq!(keys.fingerprint().as_str(), fingerprint);
        let uploaded = tokio::time::timeout(HANG, upload)
            .await
            .expect("the upload hangs with a Stage A permit free")
            .unwrap()
            .unwrap();
        assert_eq!(uploaded.fingerprint().as_str(), fingerprint);
        drop(held);
    }

    /// A pending toggle row whose digest is the one recomputed from it.
    fn locked_row() -> AdministrativeOperation {
        let Value::Object(plan) = json!({
            "requester_credential_id": "crd_1",
            "widening_second_approver": true,
        }) else {
            unreachable!()
        };
        let mut row = AdministrativeOperation {
            id: "op_1".into(),
            tenant_id: None,
            actor_id: "adm_1".into(),
            kind: "instance_security_policy_update".into(),
            request_digest: Vec::new(),
            expected_revision: 1,
            immutable_plan: plan,
            challenge_hash: None,
            expires_at: Some(
                SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_790_000_000),
            ),
            consumed_at: None,
            revoked_at: None,
            revocation_operation_id: None,
            approves_operation_id: None,
            revision: 1,
            outcome: "pending".into(),
            audit_id: "evt_op_1".into(),
        };
        row.request_digest = recompute(&row, row.expires_at.unwrap())
            .unwrap()
            .as_bytes()
            .to_vec();
        row
    }

    #[test]
    fn a_stored_digest_is_32_bytes_and_its_rows_own() {
        let row = locked_row();
        let digest = verified_digest(&row).unwrap();
        assert_eq!(digest.as_bytes()[..], row.request_digest[..]);
        assert_eq!(stored_digest(&row.request_digest).unwrap(), digest);
        // Another length, even with the right 32 bytes first.
        for bytes in [
            [&row.request_digest[..], &[0][..]].concat(),
            [&row.request_digest[..], &row.request_digest[..]].concat(),
            row.request_digest[..31].to_vec(),
            Vec::new(),
        ] {
            assert!(matches!(
                stored_digest(&bytes),
                Err(ApprovalError::PlanIntegrity)
            ));
            let longer = AdministrativeOperation {
                request_digest: bytes,
                ..row.clone()
            };
            assert!(matches!(
                verified_digest(&longer),
                Err(ApprovalError::PlanIntegrity)
            ));
        }
        // 32 bytes that are not the row's digest, and a row changed under
        // its digest.
        let mut other = row.clone();
        other.request_digest[0] ^= 1;
        assert!(matches!(
            verified_digest(&other),
            Err(ApprovalError::PlanIntegrity)
        ));
        let mut moved = row.clone();
        moved.expected_revision = 2;
        assert!(matches!(
            verified_digest(&moved),
            Err(ApprovalError::PlanIntegrity)
        ));
        let mut no_expiry = row;
        no_expiry.expires_at = None;
        assert!(matches!(
            verified_digest(&no_expiry),
            Err(ApprovalError::PlanIntegrity)
        ));
    }

    #[test]
    fn the_unlocked_reads_take_no_lock_and_the_plan_comes_last() {
        for statement in [READ_HEADER, READ_STATE, READ_PLAN] {
            assert!(!statement.contains(" FOR "), "{statement}");
            assert!(
                statement.ends_with(" FROM administrative_operation WHERE id = $1"),
                "{statement}"
            );
        }
        for statement in [READ_HEADER, READ_STATE] {
            assert!(!statement.contains("immutable_plan"), "{statement}");
            assert!(!statement.contains("request_digest"), "{statement}");
        }
        assert!(READ_STATE.contains("expires_at > timestamptz 'epoch' + $2::interval"));
    }

    #[test]
    fn a_cancel_looks_up_the_paths_requester_role() {
        assert_eq!(
            requester_request("key", ApprovalScope::Instance),
            OperatorRequest {
                public_identity: "key",
                scope: OperatorScope::Instance,
                role: AdminRole::SecurityAdmin,
            }
        );
        assert_eq!(
            requester_request("key", ApprovalScope::Tenant("ten_a")),
            OperatorRequest {
                public_identity: "key",
                scope: OperatorScope::Tenant("ten_a"),
                role: AdminRole::TrustAdmin,
            }
        );
        assert_eq!(
            approver_request("key"),
            OperatorRequest {
                public_identity: "key",
                scope: OperatorScope::Instance,
                role: AdminRole::SecurityAdmin,
            }
        );
    }

    /// The cancel's guard that the kind's role is the path's cannot refuse
    /// a cancel the path check let through: for every kind, on every path
    /// that holds the operation, the kind's requester role is the one
    /// `requester_request` looked up, or the kind is refused as
    /// `WrongKind` before the guard. The guard stays as a defence against
    /// a future kind that breaks this.
    #[test]
    fn a_kinds_requester_role_is_its_paths() {
        for &kind in OperationKind::ALL {
            for scope in [ApprovalScope::Instance, ApprovalScope::Tenant("ten_a")] {
                for tenant_id in [None, Some("ten_a"), Some("ten_b")] {
                    if !scope.holds(tenant_id) {
                        continue;
                    }
                    let Some((role_scope, role)) = kind.requester_role(tenant_id) else {
                        continue;
                    };
                    let request = requester_request("key", scope);
                    assert_eq!(
                        (role_scope, role),
                        (request.scope, request.role),
                        "{kind:?} {tenant_id:?}"
                    );
                }
            }
        }
    }
}
