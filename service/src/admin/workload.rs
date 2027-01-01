//! The audited, authorized writes of the workload provisioning objects:
//! tenants, workload and service principals, service identities with their
//! audiences, principal bindings, service grants, resource servers,
//! audience tenant assignments, checkers with their tenant sets, and
//! resource actions. See the [module docs](super) for who may perform each
//! write, the steps, the audit event, the lock order and which writes D3
//! gates (the grant and binding writes only; of the changes to a grant's
//! bindings or audiences, an addition is gated and a removal is direct).
//!
//! Every list set (a grant's bindings and audiences, a service identity's
//! audiences, a checker's tenants) holds at most [`MAX_LIST_SET_MEMBERS`]
//! members: a create's input over the bound is
//! [`AdminWriteError::ListSetTooLarge`], an addition to a full set
//! [`AdminWriteError::ListSetFull`], each before the gate and the tenant
//! check.
//!
//! A create takes an input without an ID ([`TenantCreate`] and the other
//! `*Create` types): the ID comes from the request's generator. An update
//! takes the registry's patch or changes type and the expected revision,
//! but a checker's, which takes [`CheckerChanges`]: a checker's identity is
//! derived from the DER key a create or a rotation gives, never taken from
//! the caller. A `disable_*` write sets only `status` to `disabled` at the
//! expected revision and keeps every other column.
//!
//! The resource server and assignment writes check the form of
//! `constraint_versions`, and the action and resource server writes that an
//! enabled action's dimensions stay within its server's schema, under the
//! resource server row's lock; a disable checks neither (see the
//! [module docs](super), "Constraint schemas").

use std::{collections::BTreeMap, fmt, time::SystemTime};

use sqlx::{Postgres, Transaction, types::Json};

use super::constraint_schema;
use super::operator::request_pending;
use super::{
    AdminRequest, AdminWriteError, Audited, append_applied_event, check_identity_algorithm,
    widening_mode,
};
use crate::algorithm_enforcement::{CHECKER_FLAGGED, warn_flagged};
use crate::identity::canonical_public_identity_with_algorithm;
use crate::ids::{IdError, IdGenerator, IdKind};
use crate::operation::binding_plan::{
    CreateBindingPlan, DeleteBindingPlan, UpdateBindingPlan,
    changed_members as binding_changed_members,
};
use crate::operation::grant_plan::{
    AudienceAddPlan, BindingAddPlan, CreateGrantPlan, CreateReferences, DeleteGrantPlan,
    GrantJsonEqual, PLAN_ALLOWED_BINDING_IDS, PLAN_BINDING_ID, UpdateGrantPlan, changed_members,
    readable_in_plan,
};
use crate::operation::{
    Gated, OUTCOME_SUCCESS, OperationKind, RenderedGrant, Requester, UnstampedEvent,
    check_grant_answer_size, microseconds_since_epoch,
};
use crate::persistence::registry::{
    self, ActivationState, AdminRole, AudienceTenantAssignment, AudienceTenantAssignmentChanges,
    AuditActor, AuditEvent, BindingProfile, GrantMode, InvariantKind, JsonObject,
    NewAudienceTenantAssignment, NewAuditEvent, NewPrincipal, NewPrincipalBinding,
    NewResourceAction, NewResourceServer, NewResourceServerChecker, NewServiceGrant,
    NewServiceIdentity, NewTenant, OperatorRequest, OperatorScope, Principal, PrincipalBinding,
    PrincipalBindingChanges, PrincipalKind, PrincipalPatch, Profile, RegistryError, Rendered,
    ResourceAction, ResourceActionChanges, ResourceServer, ResourceServerChanges,
    ResourceServerChecker, ResourceServerCheckerChanges, ServiceGrant, ServiceGrantChanges,
    ServiceIdentity, ServiceIdentityChanges, Status, Tenant, TenantChild, TenantPatch, TrustSource,
    TrustSourceText, append_audit_event, authorize_operator_locked, check_tenant_child,
    template_fits, validate_claim_match_policy,
};
use crate::persistence::registry::{AuthorityScope, lock_authority_write};
use crate::policy::is_scope_token;
use crate::trust::write::{
    GatedRequester, Mode, authorize_gated_identity, in_savepoint, require_read_committed,
};

/// The audit actions of one table (identity-registry IR-059; the names of
/// [`AUDIT_ACTIONS`](crate::persistence::registry::AUDIT_ACTIONS)).
struct Actions {
    create: &'static str,
    update: &'static str,
    enable: &'static str,
    disable: &'static str,
}

impl Actions {
    /// The action of an update from a row of status `before` to one of
    /// status `after`: enable or disable when only the status changed
    /// (`status_only`, every other column equal), update otherwise.
    fn of_update(&self, status_only: bool, before: Status, after: Status) -> &'static str {
        match (status_only && before != after, after) {
            (true, Status::Enabled) => self.enable,
            (true, Status::Disabled) => self.disable,
            (false, _) => self.update,
        }
    }
}

const TENANT: Actions = Actions {
    create: "tenant.create",
    update: "tenant.update",
    enable: "tenant.enable",
    disable: "tenant.disable",
};

const PRINCIPAL: Actions = Actions {
    create: "principal.create",
    update: "principal.update",
    enable: "principal.enable",
    disable: "principal.disable",
};

const RESOURCE_SERVER: Actions = Actions {
    create: "resource_server.create",
    update: "resource_server.update",
    enable: "resource_server.enable",
    disable: "resource_server.disable",
};

const ASSIGNMENT: Actions = Actions {
    create: "audience_tenant_assignment.create",
    update: "audience_tenant_assignment.update",
    enable: "audience_tenant_assignment.enable",
    disable: "audience_tenant_assignment.disable",
};

const CHECKER: Actions = Actions {
    create: "resource_server_checker.create",
    update: "resource_server_checker.update",
    enable: "resource_server_checker.enable",
    disable: "resource_server_checker.disable",
};

const ACTION: Actions = Actions {
    create: "resource_action.create",
    update: "resource_action.update",
    enable: "resource_action.enable",
    disable: "resource_action.disable",
};

const SERVICE_IDENTITY: Actions = Actions {
    create: "service_identity.create",
    update: "service_identity.update",
    enable: "service_identity.enable",
    disable: "service_identity.disable",
};

const GRANT: Actions = Actions {
    create: "service_grant.create",
    update: "service_grant.update",
    enable: "service_grant.enable",
    disable: "service_grant.disable",
};

/// The audit action of [`delete_service_grant`].
const GRANT_DELETE: &str = "service_grant.delete";

const BINDING: Actions = Actions {
    create: "principal_binding.create",
    update: "principal_binding.update",
    enable: "principal_binding.enable",
    disable: "principal_binding.disable",
};

/// The audit action of [`delete_principal_binding`].
const BINDING_DELETE: &str = "principal_binding.delete";

/// The operation kinds whose open operations reference a binding, and the
/// plan member of each that names it
/// (`docs/proposals/workload-admin-routes.md`, "The binding delete"): a
/// `service_grant_create` whose `allowed_binding_ids` (an array of IDs)
/// holds it, and a `service_grant_binding_add` whose `binding_id` is it.
/// The member names are the plan builder's own constants
/// ([`PLAN_ALLOWED_BINDING_IDS`], [`PLAN_BINDING_ID`]), so a rename of a
/// plan member renames the check's, and the kinds are the
/// [`OperationKind`]s' own names.
const REFERENCING_GRANT_CREATE: (&str, &str) = (
    OperationKind::ServiceGrantCreate.as_str(),
    PLAN_ALLOWED_BINDING_IDS,
);
const REFERENCING_BINDING_ADD: (&str, &str) = (
    OperationKind::ServiceGrantBindingAdd.as_str(),
    PLAN_BINDING_ID,
);

/// The list-set bound (`docs/proposals/workload-admin-routes.md`,
/// "Conventions every new route keeps", **pick**): a grant's bindings, a
/// grant's audiences, a service identity's audiences and a checker's
/// tenants hold at most this many members each, so an object, its write
/// answer and a plan that carries it stay well under the operator client's
/// 1 MiB caps with generated IDs. A create whose input set is larger is
/// [`AdminWriteError::ListSetTooLarge`], and an addition to a set that
/// already holds this many [`AdminWriteError::ListSetFull`]. A row written
/// outside the service (SQL, a restore) can still hold more; such a set is
/// full, and a removal still applies to it.
pub const MAX_LIST_SET_MEMBERS: usize = 1024;

/// The input of [`create_tenant`]: a tenant without its ID and secret
/// namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantCreate {
    pub name: String,
    pub status: Status,
}

/// The input of [`create_workload_principal`]: a workload principal without
/// its ID, tenant and kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalCreate {
    /// Unique within the tenant among workload principals (IR-021).
    pub name: String,
    pub status: Status,
}

/// The input of [`create_resource_server`]: a resource server without its
/// ID.
#[derive(Debug, Clone, PartialEq)]
pub struct ResourceServerCreate {
    pub audience: String,
    pub name: String,
    pub allowed_profiles: Vec<Profile>,
    pub scopes: Vec<String>,
    pub constraint_versions: Vec<serde_json::Value>,
    pub status: Status,
}

/// The input of [`create_audience_tenant_assignment`]: an assignment
/// without its ID.
#[derive(Debug, Clone, PartialEq)]
pub struct AssignmentCreate {
    pub resource_server_id: String,
    pub tenant_id: String,
    pub allowed_profiles: Vec<Profile>,
    pub allowed_scopes: Vec<String>,
    pub constraint_versions: Vec<serde_json::Value>,
    pub status: Status,
}

/// The input of [`create_resource_server_checker`]: a checker without its
/// ID and identity. It starts with no tenants; see
/// [`add_resource_server_checker_tenant`].
///
/// `Debug` leaves out the key bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct CheckerCreate {
    pub resource_server_id: String,
    /// The DER `SubjectPublicKeyInfo` of the checker's mTLS key. The write
    /// derives `public_mtls_identity` and `key_algorithm` from it with
    /// [`canonical_public_identity_with_algorithm`] (the identity
    /// [`canonical_public_identity`](crate::identity::canonical_public_identity)
    /// gives); bytes that are not one well-formed
    /// DER `SubjectPublicKeyInfo` of a valid Ed25519 or P-256 key in its one
    /// accepted form are [`AdminWriteError::PublicKey`].
    pub public_key_der: Vec<u8>,
    pub status: Status,
}

impl fmt::Debug for CheckerCreate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckerCreate")
            .field("resource_server_id", &self.resource_server_id)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// The input of [`update_resource_server_checker`]: a checker's new key, or
/// none, and its status.
///
/// `Debug` leaves out the key bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct CheckerChanges {
    /// The DER `SubjectPublicKeyInfo` of the checker's new mTLS key (a
    /// rotation), from which the write derives the new
    /// `public_mtls_identity` as [`CheckerCreate`] does; `None` keeps the
    /// stored identity (a status-only write).
    pub public_key_der: Option<Vec<u8>>,
    pub status: Status,
}

impl fmt::Debug for CheckerChanges {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckerChanges")
            .field("rotates", &self.public_key_der.is_some())
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// The input of [`create_service_principal`]: a service principal and its
/// service identity, without their one ID and their tenant. Both rows take
/// the one `name` and `status` (inferred: the principal and its identity
/// are one service, created together, identity-registry section 5.1).
#[derive(Debug, Clone, PartialEq)]
pub struct ServiceCreate {
    /// Unique within the tenant among service principals (IR-021) and
    /// among service identities.
    pub name: String,
    pub max_scopes: Vec<String>,
    pub max_resource_constraints: JsonObject,
    /// The identity's initial audiences, each assigned to the tenant by an
    /// enabled assignment (the registry writer's rules).
    pub resource_server_ids: Vec<String>,
    pub status: Status,
}

/// What [`create_service_principal`] wrote: the service principal and its
/// service identity, each with its event.
#[derive(Debug, Clone, PartialEq)]
pub struct ServiceCreated {
    pub principal: Audited<Principal>,
    pub identity: Audited<ServiceIdentity>,
}

/// The input of [`create_service_grant`]: a grant without its ID and its
/// tenant, with its initial bindings and audiences.
#[derive(Debug, Clone, PartialEq)]
pub struct GrantCreate {
    pub name: String,
    pub actor_principal_id: String,
    pub target_service_id: Option<String>,
    pub mode: GrantMode,
    pub scopes: Vec<String>,
    pub default_scopes: Option<Vec<String>>,
    pub resource_constraints: JsonObject,
    pub max_ttl: i32,
    pub valid_until: Option<SystemTime>,
    pub status: Status,
    pub activation_state: ActivationState,
    /// Never empty (identity-registry section 10): an empty set is refused
    /// before any ID is generated.
    pub allowed_binding_ids: Vec<String>,
    pub resource_server_ids: Vec<String>,
}

impl GrantCreate {
    /// Whether this is a dormant impersonation grant, the one grant create
    /// D3 applies directly: mode `impersonation`, `disabled` and
    /// `requires_reapproval`, the only form `0004` stores one in. Any other
    /// create is gated; another impersonation input is refused before the
    /// gate (`check_grant_values`).
    fn is_dormant(&self) -> bool {
        self.mode == GrantMode::Impersonation
            && self.status == Status::Disabled
            && self.activation_state == ActivationState::RequiresReapproval
    }
}

/// The input of [`create_principal_binding`]: a binding without its ID and
/// its tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingCreate {
    /// Unique within the tenant.
    pub name: String,
    /// A trust source of the binding's tenant; immutable once created.
    pub trust_source_id: String,
    pub profile: BindingProfile,
    /// ANDed exact-string predicates, claim name to value: every predicate
    /// `profile` requires must be present and non-empty
    /// ([`validate_claim_match_policy`]).
    pub claim_match_policy: BTreeMap<String, String>,
    /// A workload principal of the binding's tenant; immutable once created.
    pub workload_principal_id: String,
    pub status: Status,
}

/// The input of [`create_resource_action`]: an action rule without its ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionCreate {
    pub resource_server_id: String,
    pub action_name: String,
    pub required_scopes: Vec<String>,
    pub accepted_profiles: Vec<Profile>,
    pub required_resource_dimensions: Vec<String>,
    pub live_check_required: bool,
    pub stream_capable: bool,
    pub max_stream_duration_seconds: Option<i32>,
    pub max_session_lease_seconds: i32,
    pub status: Status,
}

/// What one write's audit event records besides the request's time, the
/// requester and the generated ID.
struct Change<'a> {
    tenant_id: Option<&'a str>,
    action: &'static str,
    object_id: &'a str,
    previous_revision: Option<i64>,
    /// `None` only for a delete: the row has no revision after it.
    new_revision: Option<i64>,
    /// `success`: a gated grant or binding write appends its event, with the
    /// gate's outcome, through [`append_applied_event`] instead.
    outcome: &'static str,
}

/// Steps 1 and 2 of an instance write: `READ COMMITTED`, then an instance
/// `security_admin`, locked. Shared with [`super::egress`].
pub(super) async fn security_admin(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
) -> Result<Requester, AdminWriteError> {
    require_read_committed::<AdminWriteError>(transaction).await?;
    authorize(
        transaction,
        &OperatorRequest {
            public_identity: request.public_identity,
            scope: OperatorScope::Instance,
            role: AdminRole::SecurityAdmin,
        },
    )
    .await
}

/// Steps 1 and 2 of a principal write: `READ COMMITTED`, then a
/// `trust_admin` of exactly `tenant_id`, locked.
async fn trust_admin(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    tenant_id: &str,
) -> Result<Requester, AdminWriteError> {
    require_read_committed::<AdminWriteError>(transaction).await?;
    let requester = authorize(
        transaction,
        &OperatorRequest {
            public_identity: request.public_identity,
            scope: OperatorScope::Tenant(tenant_id),
            role: AdminRole::TrustAdmin,
        },
    )
    .await?;
    // Every write that follows is of the tenant's rows.
    lock_authority_write(transaction, AuthorityScope::Tenant(tenant_id)).await?;
    Ok(requester)
}

/// The locked lookup of `operator`; every miss is `Unauthorized`.
async fn authorize(
    transaction: &mut Transaction<'_, Postgres>,
    operator: &OperatorRequest<'_>,
) -> Result<Requester, AdminWriteError> {
    match authorize_operator_locked(transaction, operator).await? {
        Some(operator) => Ok(Requester {
            admin_id: operator.admin_id,
            credential_id: operator.credential_id,
        }),
        None => Err(AdminWriteError::Unauthorized),
    }
}

/// Steps 1 and 2 of a grant write that may be gated: `READ COMMITTED`,
/// then a `trust_admin` of exactly `tenant_id`, locked, with whether the
/// same credential's operator also holds instance `security_admin`, which
/// `single_actor_mode` asks for (Q4). Only the `trust_admin` authorizes; the
/// lookup is the gated trust writes' ([`authorize_gated_identity`]).
async fn gated_trust_admin(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    tenant_id: &str,
) -> Result<GatedRequester, AdminWriteError> {
    require_read_committed::<AdminWriteError>(transaction).await?;
    authorize_gated_identity::<AdminWriteError>(transaction, request.public_identity, tenant_id)
        .await
}

/// Step 3 of an update: the stored row is at the expected revision.
fn check_revision(stored: i64, expected: i64) -> Result<(), AdminWriteError> {
    if stored == expected {
        Ok(())
    } else {
        Err(RegistryError::StaleRevision.into())
    }
}

/// The list-set bound of a create's input set of `members` members: more
/// than [`MAX_LIST_SET_MEMBERS`] is [`AdminWriteError::ListSetTooLarge`].
fn check_input_set(members: usize) -> Result<(), AdminWriteError> {
    if members > MAX_LIST_SET_MEMBERS {
        Err(AdminWriteError::ListSetTooLarge)
    } else {
        Ok(())
    }
}

/// The list-set bound of an addition to a stored set of `members` members:
/// a set that already holds [`MAX_LIST_SET_MEMBERS`] or more (more only if
/// written outside the service) is [`AdminWriteError::ListSetFull`].
fn check_room(members: usize) -> Result<(), AdminWriteError> {
    if members >= MAX_LIST_SET_MEMBERS {
        Err(AdminWriteError::ListSetFull)
    } else {
        Ok(())
    }
}

/// The stored sets [`check_stored_room`] counts, for the additions that read
/// no stored row of their own before their compare-and-set: a closed set,
/// so that it runs one of two fixed statements and never one its caller
/// passes. A grant's sets are counted from the stored grant its additions
/// read ([`stored_list_grant`]), whose revision they check first.
#[derive(Clone, Copy)]
enum CountedSet<'a> {
    /// The audiences of a service identity of the tenant `tenant_id`, so
    /// another tenant's identity counts as missing.
    ServiceIdentityAudiences { tenant_id: &'a str },
    /// A checker's tenants (an instance object: no tenant).
    CheckerTenants,
}

/// [`check_room`] for the set `set` of the row `id`: the owner's revision
/// and its set's count, read in one statement (one snapshot), without a
/// lock. The count is used only when that revision is `expected_revision`:
/// a full set is then [`AdminWriteError::ListSetFull`] at once. A row that
/// is missing (another tenant's included) is [`RegistryError::NotFound`],
/// one at another revision [`RegistryError::StaleRevision`]; neither is
/// returned here but as the inner `Err`, which the caller returns after its
/// tenant check, where the compare-and-set would have reported it, and
/// without running the compare-and-set: a request that names a revision
/// the owner reaches only later (a concurrent addition commits it) must not
/// apply to a set this read never counted. A set that grows after the read
/// advances the owner's revision, so the compare-and-set at
/// `expected_revision` refuses the addition ([`RegistryError::StaleRevision`]):
/// the count holds for the revision the addition writes from.
async fn check_stored_room(
    transaction: &mut Transaction<'_, Postgres>,
    set: CountedSet<'_>,
    id: &str,
    expected_revision: i64,
) -> Result<Result<(), RegistryError>, AdminWriteError> {
    let query = match set {
        CountedSet::ServiceIdentityAudiences { tenant_id } => sqlx::query_as(
            "SELECT s.revision, (SELECT count(*) FROM service_identity_resource_server r \
             WHERE r.service_id = s.id) FROM service_identity s \
             WHERE s.id = $1 AND s.tenant_id = $2",
        )
        .bind(id)
        .bind(tenant_id),
        CountedSet::CheckerTenants => sqlx::query_as(
            "SELECT c.revision, (SELECT count(*) FROM resource_server_checker_tenant t \
             WHERE t.checker_id = c.id) FROM resource_server_checker c WHERE c.id = $1",
        )
        .bind(id),
    };
    let stored: Option<(i64, i64)> = query.fetch_optional(&mut **transaction).await?;
    match stored {
        None => Ok(Err(RegistryError::NotFound)),
        Some((revision, _)) if revision != expected_revision => {
            Ok(Err(RegistryError::StaleRevision))
        }
        // A count is never negative; one past `usize` would be full anyway.
        Some((_, members)) => {
            check_room(usize::try_from(members).unwrap_or(usize::MAX))?;
            Ok(Ok(()))
        }
    }
}

/// The tenant row of [`check_tenant`], `FOR SHARE`: whether it is not
/// enabled, or no row.
const TENANT_DISABLED: &str = "SELECT status <> 'enabled' FROM tenant WHERE id = $1 FOR SHARE";

/// The assignment rows of [`check_grant_references`]' step 1: the
/// resource server and status of each assignment of `$2` in the tenant
/// `$1`, `FOR SHARE`, in the `0005` order.
const GRANT_ASSIGNMENTS: &str = "SELECT resource_server_id, status FROM audience_tenant_assignment \
     WHERE tenant_id = $1 AND resource_server_id = ANY($2) \
     ORDER BY id COLLATE \"C\" FOR SHARE";

/// Whether the service identity `$2` of [`check_grant_references`]' step 2
/// exists in the tenant `$1`, without a lock.
const TARGET_EXISTS: &str =
    "SELECT EXISTS (SELECT FROM service_identity WHERE tenant_id = $1 AND id = $2)";

/// The three `jsonb` comparisons of [`grant_changes`]: whether the grant
/// `$1` at revision `$2` in the tenant `$3` has the `scopes` `$4`, the
/// `default_scopes` `$5` (two SQL `NULL`s are equal) and the
/// `resource_constraints` `$6`, or no row.
const GRANT_JSON_EQUAL: &str = "SELECT scopes = $4, default_scopes IS NOT DISTINCT FROM $5::jsonb, \
     resource_constraints = $6 \
     FROM service_grant WHERE id = $1 AND revision = $2 AND tenant_id = $3";

/// The statements and the audit action the core pilot
/// (`crate::operation::pilot`, test builds only) shares with
/// [`check_tenant`], [`check_grant_references`], [`grant_changes`] and
/// [`apply_grant_create`], so that it reads what the approve of a grant
/// create reads.
#[cfg(test)]
pub(crate) mod pilot_shared {
    pub(crate) const TENANT_DISABLED: &str = super::TENANT_DISABLED;
    pub(crate) const GRANT_ASSIGNMENTS: &str = super::GRANT_ASSIGNMENTS;
    pub(crate) const TARGET_EXISTS: &str = super::TARGET_EXISTS;
    pub(crate) const GRANT_JSON_EQUAL: &str = super::GRANT_JSON_EQUAL;
    pub(crate) const GRANT_CREATE_ACTION: &str = super::GRANT.create;
}

/// Step 3 of a write in a tenant: the write needs an eligible tenant, one
/// that exists and is enabled, or any tenant when the write is `narrowing`
/// (see the module docs, "Disabled tenants"). A tenant that does not exist
/// is [`RegistryError::NotFound`], and a disabled one for a write that is
/// not `narrowing` is [`AdminWriteError::TenantDisabled`]. The tenant row
/// is locked `FOR SHARE` in the write's savepoint: when the write succeeds
/// the lock is held until the caller's transaction ends, so a tenant enable
/// or disable waits for this write, and this write for it; when the write
/// returns `Err` the savepoint's rollback releases it. Shared with
/// [`super::operator`], whose tenant-scoped role binding creates and enables
/// check it the same way, and with the approve of the grant kinds
/// (`crate::operation`), which reads the operation's tenant again.
pub(crate) async fn check_tenant(
    transaction: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    narrowing: bool,
) -> Result<(), AdminWriteError> {
    let disabled: Option<bool> = sqlx::query_scalar(TENANT_DISABLED)
        .bind(tenant_id)
        .fetch_optional(&mut **transaction)
        .await?;
    match disabled {
        None => Err(RegistryError::NotFound.into()),
        Some(true) if !narrowing => Err(AdminWriteError::TenantDisabled),
        Some(_) => Ok(()),
    }
}

/// The resource server row `$1`, locked `FOR NO KEY UPDATE` (see the
/// module docs, "Constraint schemas"), its schema not read.
const LOCK_SERVER: &str = "SELECT revision FROM resource_server WHERE id = $1 FOR NO KEY UPDATE";

/// The resource server row `$1`, locked as [`LOCK_SERVER`] locks it, and its
/// `constraint_versions` as `jsonb` text, so that a stored value nested too
/// deep for `serde_json` is read, and then defines no names. Under
/// `READ COMMITTED`, a row a concurrent write changed is locked and read
/// as that write committed it.
const LOCK_SERVER_SCHEMA: &str =
    "SELECT constraint_versions::text FROM resource_server WHERE id = $1 FOR NO KEY UPDATE";

/// Whether an enabled action of the resource server `$1` requires a
/// dimension that is not in the `jsonb` array of names `$3`; `$2` is
/// `enabled`.
const DIMENSION_IN_USE: &str = "SELECT EXISTS (SELECT FROM resource_action \
     WHERE resource_server_id = $1 AND status = $2 \
     AND NOT required_resource_dimensions <@ $3)";

/// The form check of a resource server's `constraint_versions`
/// ([`constraint_schema::is_server_schema`]): any other value is
/// [`AdminWriteError::InvalidConstraintSchema`].
fn check_server_schema(versions: &[serde_json::Value]) -> Result<(), AdminWriteError> {
    if constraint_schema::is_server_schema(versions) {
        Ok(())
    } else {
        Err(AdminWriteError::InvalidConstraintSchema)
    }
}

/// The form check of an assignment's `constraint_versions`
/// ([`constraint_schema::is_assignment_versions`]): any other value is
/// [`AdminWriteError::InvalidConstraintSchema`].
fn check_assignment_versions(versions: &[serde_json::Value]) -> Result<(), AdminWriteError> {
    if constraint_schema::is_assignment_versions(versions) {
        Ok(())
    } else {
        Err(AdminWriteError::InvalidConstraintSchema)
    }
}

/// The dimension check of an action create or update that is not
/// disable-only: the resource server `server_id` locked `FOR NO KEY
/// UPDATE`, then, unless `required` is empty, every name of `required`
/// defined by version 1 of its schema, read in the lock's statement
/// ([`constraint_schema::defines_all`]: a stored schema not in its form
/// defines none, and a list holding an empty name is left to the column's
/// domain, which refuses it); a name it does not define is
/// [`AdminWriteError::UnknownResourceDimension`]. A server that does not
/// exist locks nothing and passes, `false`: an update is left to the
/// action's own refusals, and a create checks again before its insert. The
/// lock is held until the transaction ends, so a resource server update
/// waits for the action write, and the action write for it.
async fn check_action_dimensions(
    transaction: &mut Transaction<'_, Postgres>,
    server_id: &str,
    required: &[String],
) -> Result<bool, AdminWriteError> {
    if required.is_empty() {
        let locked = sqlx::query(LOCK_SERVER)
            .bind(server_id)
            .fetch_optional(&mut **transaction)
            .await?;
        return Ok(locked.is_some());
    }
    let stored: Option<String> = sqlx::query_scalar(LOCK_SERVER_SCHEMA)
        .bind(server_id)
        .fetch_optional(&mut **transaction)
        .await?;
    match stored {
        Some(stored) if !constraint_schema::defines_all(&stored, required) => {
            Err(AdminWriteError::UnknownResourceDimension)
        }
        stored => Ok(stored.is_some()),
    }
}

/// The dimension check of a resource server update that is not
/// disable-only, after its form check: the resource server `id` locked
/// `FOR NO KEY UPDATE` and its revision, as locked, compared with
/// `expected_revision` again (an update that waited for another is stale,
/// whatever the dimensions now say); then, in a statement of its own (so it sees every
/// action write that committed while the lock waited), no enabled action of
/// the server requiring a dimension that version 1 of `versions` leaves
/// out, or [`AdminWriteError::RequiredDimensionInUse`]. A disabled action
/// does not count.
async fn check_dimensions_kept(
    transaction: &mut Transaction<'_, Postgres>,
    id: &str,
    expected_revision: i64,
    versions: &[serde_json::Value],
) -> Result<(), AdminWriteError> {
    let revision: Option<i64> = sqlx::query_scalar(LOCK_SERVER)
        .bind(id)
        .fetch_optional(&mut **transaction)
        .await?;
    check_revision(revision.ok_or(RegistryError::NotFound)?, expected_revision)?;
    // The form check came first, so `None` is not reached; a schema of
    // another form would define no names.
    let names = constraint_schema::version_one_names(versions).unwrap_or_default();
    let in_use: bool = sqlx::query_scalar(DIMENSION_IN_USE)
        .bind(id)
        .bind(Status::Enabled.as_str())
        .bind(Json(&names))
        .fetch_one(&mut **transaction)
        .await?;
    if in_use {
        Err(AdminWriteError::RequiredDimensionInUse)
    } else {
        Ok(())
    }
}

/// The tables [`disable_status`] writes: a closed set, so that it runs one
/// of four fixed statements and never one its caller passes.
#[derive(Clone, Copy)]
enum DisableTable {
    ResourceServer,
    Assignment,
    ServiceIdentity,
    ServiceGrant,
}

/// Step 5 of [`disable_resource_server`],
/// [`disable_audience_tenant_assignment`], [`disable_service_identity`] and
/// [`disable_service_grant`]: one statement that sets only
/// `status` to `disabled` and advances `revision` of the row `id` of
/// `table`, as a compare-and-set at `expected_revision`, so the row's other
/// columns are not read back through Rust and written again (a `jsonb`
/// number that an `f64` cannot hold stays as stored). The caller read the
/// row at `expected_revision` first, so a miss is
/// [`RegistryError::StaleRevision`].
///
/// It authorizes nothing and appends no event, so it stays private to this
/// module; the proof test `service/tests/ungated_writes_private.rs` lists
/// it with the module's other helpers and refuses a wider visibility.
async fn disable_status(
    transaction: &mut Transaction<'_, Postgres>,
    table: DisableTable,
    id: &str,
    expected_revision: i64,
) -> Result<(), AdminWriteError> {
    let statement = match table {
        DisableTable::ResourceServer => {
            "UPDATE resource_server SET status = $3, revision = revision + 1 \
             WHERE id = $1 AND revision = $2"
        }
        DisableTable::Assignment => {
            "UPDATE audience_tenant_assignment SET status = $3, revision = revision + 1 \
             WHERE id = $1 AND revision = $2"
        }
        DisableTable::ServiceIdentity => {
            "UPDATE service_identity SET status = $3, revision = revision + 1 \
             WHERE id = $1 AND revision = $2"
        }
        DisableTable::ServiceGrant => {
            "UPDATE service_grant SET status = $3, revision = revision + 1 \
             WHERE id = $1 AND revision = $2"
        }
    };
    let updated = sqlx::query(statement)
        .bind(id)
        .bind(expected_revision)
        .bind(Status::Disabled.as_str())
        .execute(&mut **transaction)
        .await?;
    if updated.rows_affected() == 1 {
        Ok(())
    } else {
        Err(RegistryError::StaleRevision.into())
    }
}

/// Whether `changes` keeps every mutable column of the resource server `id`
/// at `expected_revision` but `status`, compared in PostgreSQL as
/// [`same_assignment_ceiling`] compares an assignment's: the `jsonb`
/// columns with `jsonb` equality (`1` and `1.0` are one number, and an
/// object's key order is not kept), so the two writers classify the same
/// `constraint_versions` alike. The row is read without a lock (the
/// compare-and-set after it holds the revision); a row no longer at
/// `expected_revision` is [`RegistryError::StaleRevision`].
async fn same_resource_server(
    transaction: &mut Transaction<'_, Postgres>,
    id: &str,
    expected_revision: i64,
    changes: &ResourceServerChanges,
) -> Result<bool, AdminWriteError> {
    let same: Option<bool> = sqlx::query_scalar(
        "SELECT name = $3 AND allowed_profiles = $4 AND scopes = $5 \
         AND constraint_versions = $6 \
         FROM resource_server WHERE id = $1 AND revision = $2",
    )
    .bind(id)
    .bind(expected_revision)
    .bind(&changes.name)
    .bind(Json(&changes.allowed_profiles))
    .bind(Json(&changes.scopes))
    .bind(Json(&changes.constraint_versions))
    .fetch_optional(&mut **transaction)
    .await?;
    same.ok_or(RegistryError::StaleRevision.into())
}

/// Whether `changes` keeps every mutable column of the assignment `id` at
/// `expected_revision` but `status`, compared in PostgreSQL with `jsonb`
/// equality, as the columns are stored: `1` and `1.0` are one number there,
/// though not as a `serde_json::Value`. The row is read without a lock
/// (the compare-and-set after it holds the revision); a row no longer at
/// `expected_revision` is [`RegistryError::StaleRevision`].
async fn same_assignment_ceiling(
    transaction: &mut Transaction<'_, Postgres>,
    id: &str,
    expected_revision: i64,
    changes: &AudienceTenantAssignmentChanges,
) -> Result<bool, AdminWriteError> {
    let same: Option<bool> = sqlx::query_scalar(
        "SELECT allowed_profiles = $3 AND allowed_scopes = $4 AND constraint_versions = $5 \
         FROM audience_tenant_assignment WHERE id = $1 AND revision = $2",
    )
    .bind(id)
    .bind(expected_revision)
    .bind(Json(&changes.allowed_profiles))
    .bind(Json(&changes.allowed_scopes))
    .bind(Json(&changes.constraint_versions))
    .fetch_optional(&mut **transaction)
    .await?;
    same.ok_or(RegistryError::StaleRevision.into())
}

/// Whether `changes` keeps every mutable column of the service identity
/// `id` of `tenant_id` at `expected_revision` but `status`, compared in
/// PostgreSQL as [`same_assignment_ceiling`] compares an assignment's: the
/// `jsonb` columns with `jsonb` equality. The row is read without a lock (the
/// compare-and-set after it holds the revision); a row no longer at
/// `expected_revision` is [`RegistryError::StaleRevision`].
async fn same_service_identity(
    transaction: &mut Transaction<'_, Postgres>,
    (tenant_id, id, expected_revision): (&str, &str, i64),
    changes: &ServiceIdentityChanges,
) -> Result<bool, AdminWriteError> {
    let same: Option<bool> = sqlx::query_scalar(
        "SELECT name = $4 AND max_scopes = $5 AND max_resource_constraints = $6 \
         FROM service_identity WHERE id = $1 AND revision = $2 AND tenant_id = $3",
    )
    .bind(id)
    .bind(expected_revision)
    .bind(tenant_id)
    .bind(&changes.name)
    .bind(Json(&changes.max_scopes))
    .bind(Json(&changes.max_resource_constraints))
    .fetch_optional(&mut **transaction)
    .await?;
    same.ok_or(RegistryError::StaleRevision.into())
}

/// The members of `changes` that differ from the grant `before` (the row
/// `id` of `tenant_id` at `expected_revision`), sorted byte-wise
/// ([`changed_members`]), with the `jsonb` comparison they were computed
/// from: its `jsonb` columns compared in PostgreSQL with `jsonb` equality,
/// as an assignment's are (`1` and `1.0` are one number there), the others
/// in Rust (`valid_until` floored to a whole microsecond, as the registry
/// writer stores it). The row is read without a lock (at an approve it is
/// already locked); a row no longer at `expected_revision` is
/// [`RegistryError::StaleRevision`]. Shared with the approve of a
/// `service_grant_update`, which compares the result with its plan.
pub(crate) async fn grant_changes(
    transaction: &mut Transaction<'_, Postgres>,
    (tenant_id, id, expected_revision): (&str, &str, i64),
    before: &ServiceGrant,
    changes: &ServiceGrantChanges,
) -> Result<(Vec<&'static str>, GrantJsonEqual), AdminWriteError> {
    let same: Option<(bool, bool, bool)> = sqlx::query_as(GRANT_JSON_EQUAL)
        .bind(id)
        .bind(expected_revision)
        .bind(tenant_id)
        .bind(Json(&changes.scopes))
        .bind(changes.default_scopes.as_ref().map(Json))
        .bind(Json(&changes.resource_constraints))
        .fetch_optional(&mut **transaction)
        .await?;
    let (scopes, default_scopes, resource_constraints) =
        same.ok_or(AdminWriteError::from(RegistryError::StaleRevision))?;
    let json_equal = GrantJsonEqual {
        scopes,
        default_scopes,
        resource_constraints,
    };
    Ok((changed_members(before, changes, json_equal), json_equal))
}

/// Whether the members `changed` names are `status` alone, or none: a
/// status-only update, whose event is `.enable` or `.disable`.
fn status_only(changed: &[&str]) -> bool {
    changed.iter().all(|name| *name == "status")
}

/// Step 6: the write's event, last, with a generated ID.
async fn append_event(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    requester: &Requester,
    change: Change<'_>,
) -> Result<AuditEvent, AdminWriteError> {
    let event = NewAuditEvent {
        id: request.ids.new_id(IdKind::AuditEvent)?,
        tenant_id: change.tenant_id.map(Into::into),
        timestamp: request.now,
        actor: AuditActor::Operator(requester.admin_id.clone()),
        action: change.action.into(),
        object_id: change.object_id.into(),
        previous_revision: change.previous_revision,
        new_revision: change.new_revision,
        outcome: change.outcome.into(),
    };
    Ok(append_audit_event(transaction, &event).await?)
}

/// The event of a create of `object_id` at `revision`.
fn created<'a>(
    actions: &Actions,
    tenant_id: Option<&'a str>,
    object_id: &'a str,
    revision: i64,
) -> Change<'a> {
    Change {
        tenant_id,
        action: actions.create,
        object_id,
        previous_revision: None,
        new_revision: Some(revision),
        outcome: OUTCOME_SUCCESS,
    }
}

/// The event of a write of `object_id` from `expected` to `revision`.
fn changed<'a>(
    action: &'static str,
    tenant_id: Option<&'a str>,
    object_id: &'a str,
    expected: i64,
    revision: i64,
) -> Change<'a> {
    Change {
        tenant_id,
        action,
        object_id,
        previous_revision: Some(expected),
        new_revision: Some(revision),
        outcome: OUTCOME_SUCCESS,
    }
}

// ---------------------------------------------------------------------------
// Tenants: instance `security_admin`.

/// Where [`create_tenant`] takes the new tenant's `secret_namespace` from.
/// IR-034 makes it a server-generated opaque value that no operator
/// chooses, so in a normal build [`GeneratedNamespace`] is the only one:
/// no request or route can choose it; a library caller supplies the
/// generator. With the `test-support` feature a `&str` is one too, taken as
/// given, so that tests can create a tenant with a namespace they name (of
/// another form included); no endpoint may use it. Sealed: no other crate
/// can implement it.
pub trait SecretNamespace: sealed::NamespaceSource {}

mod sealed {
    use crate::ids::{IdError, IdGenerator};

    /// The value of a `SecretNamespace`, taken once per create.
    pub trait NamespaceSource {
        /// The new tenant's `secret_namespace`, from `ids` when generated.
        fn take(&self, ids: &dyn IdGenerator) -> Result<String, IdError>;
    }
}

/// The `secret_namespace` of a tenant create in every build: a new
/// [`IdKind::TenantSecretNamespace`] from the request's generator, `tns-`
/// and 26 lowercase Crockford characters of 128 random bits, a DNS-1123
/// label ([`crate::ids`], "Secret namespaces"; lead ruling, 2026-12-19,
/// OQ-WR-2). A failure of the generator is [`AdminWriteError::Id`].
///
/// The generator is [`AdminRequest::ids`], which a library caller supplies:
/// the value is no more random than it. The admin router's production
/// state supplies [`RandomIds`](crate::ids::RandomIds).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GeneratedNamespace;

impl sealed::NamespaceSource for GeneratedNamespace {
    fn take(&self, ids: &dyn IdGenerator) -> Result<String, IdError> {
        ids.new_id(IdKind::TenantSecretNamespace)
    }
}

impl SecretNamespace for GeneratedNamespace {}

/// The given value, as is: tests only (see [`SecretNamespace`]).
#[cfg(feature = "test-support")]
impl sealed::NamespaceSource for &str {
    fn take(&self, _: &dyn IdGenerator) -> Result<String, IdError> {
        Ok((*self).to_owned())
    }
}

#[cfg(feature = "test-support")]
impl SecretNamespace for &str {}

/// Creates a tenant with a generated ID ([`IdKind::Tenant`]) and the
/// `secret_namespace` of `secret_namespace` ([`GeneratedNamespace`] but in
/// tests), and appends `tenant.create`. Served by `POST
/// /admin/v1/tenants` with [`GeneratedNamespace`] (S10a-6).
///
/// The ID, then the namespace, are taken after the authorization, so a
/// create refused there takes neither (one the database refuses has taken
/// both). A namespace already used is
/// [`RegistryError::AlreadyExists`] naming `tenant_secret_namespace_key`
/// (for a generated one, a collision of 128 random bits).
pub async fn create_tenant(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    secret_namespace: impl SecretNamespace,
    new: &TenantCreate,
) -> Result<Audited<Tenant>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        lock_authority_write(transaction, AuthorityScope::Instance).await?;
        let new = NewTenant {
            id: request.ids.new_id(IdKind::Tenant)?,
            name: new.name.clone(),
            secret_namespace: sealed::NamespaceSource::take(&secret_namespace, request.ids)?,
            status: new.status,
        };
        let row = registry::create_tenant(&mut **transaction, &new).await?;
        let change = created(&TENANT, None, &row.id, row.revision);
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

/// Changes the columns set in `patch` of the tenant `id` at
/// `expected_revision`, and appends `tenant.update`, or `tenant.enable` or
/// `tenant.disable` for a status-only change. An empty patch is the
/// registry's encode error. Served by `PATCH /admin/v1/tenants/{tenant}`'s
/// full replace, with both columns set (S10a-5).
pub async fn update_tenant(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    id: &str,
    expected_revision: i64,
    patch: &TenantPatch,
) -> Result<Audited<Tenant>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        lock_authority_write(transaction, AuthorityScope::Tenant(id)).await?;
        let before = registry::get_tenant(&mut **transaction, id).await?;
        check_revision(before.revision, expected_revision)?;
        // The tenant itself: a disabled tenant takes a status-only write (an
        // enable or a disable) and nothing else. The compare-and-set below
        // holds the status read here.
        let status_only = patch.name.as_ref().is_none_or(|name| *name == before.name);
        if before.status != Status::Enabled && !status_only {
            return Err(AdminWriteError::TenantDisabled);
        }
        let row = registry::update_tenant(&mut **transaction, id, expected_revision, patch).await?;
        let status_only = row.name == before.name;
        let action = TENANT.of_update(status_only, before.status, row.status);
        let change = changed(action, None, &row.id, expected_revision, row.revision);
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

/// Disables the tenant `id` at `expected_revision` and appends
/// `tenant.disable`. Served by `PATCH /admin/v1/tenants/{tenant}`'s short
/// disable, `{"status":"disabled","expected_revision":n}` (S10a-5).
pub async fn disable_tenant(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    id: &str,
    expected_revision: i64,
) -> Result<Audited<Tenant>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        lock_authority_write(transaction, AuthorityScope::Tenant(id)).await?;
        let patch = TenantPatch {
            name: None,
            status: Some(Status::Disabled),
        };
        let row =
            registry::update_tenant(&mut **transaction, id, expected_revision, &patch).await?;
        let change = changed(
            TENANT.disable,
            None,
            &row.id,
            expected_revision,
            row.revision,
        );
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

// ---------------------------------------------------------------------------
// Principals: `trust_admin` of the principal's tenant.

/// Creates a workload principal of `tenant_id` with a generated ID
/// ([`IdKind::WorkloadPrincipal`]) and appends `principal.create` in the
/// tenant. A name another workload principal of the tenant has is
/// [`RegistryError::AlreadyExists`]
/// naming `principal_tenant_id_kind_name_key`.
///
/// Only a workload principal: a `trust_admin` creates no human principal
/// (IR-043), and a service principal is created atomically with its
/// service identity, not here (identity-registry section 5.1).
pub async fn create_workload_principal(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    tenant_id: &str,
    new: &PrincipalCreate,
) -> Result<Audited<Principal>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = trust_admin(transaction, request, tenant_id).await?;
        check_tenant(transaction, tenant_id, false).await?;
        let new = NewPrincipal {
            id: request.ids.new_id(IdKind::WorkloadPrincipal)?,
            tenant_id: tenant_id.into(),
            kind: PrincipalKind::Workload,
            name: new.name.clone(),
            status: new.status,
        };
        let row = registry::create_principal(&mut **transaction, &new).await?;
        let change = created(&PRINCIPAL, Some(tenant_id), &row.id, row.revision);
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

/// Step 3 of a principal write: the principal `id` of `tenant_id`
/// (another tenant's is `NotFound`), of a kind this path changes, at
/// `expected_revision`.
async fn stored_principal(
    transaction: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
) -> Result<Principal, AdminWriteError> {
    let before = registry::get_principal(&mut **transaction, tenant_id, id).await?;
    match before.kind {
        PrincipalKind::Workload | PrincipalKind::Service => {}
        PrincipalKind::Human => return Err(AdminWriteError::PrincipalKindNotAllowed),
    }
    check_revision(before.revision, expected_revision)?;
    Ok(before)
}

/// Changes the columns set in `patch` of the workload or service principal
/// `id` of `tenant_id` at `expected_revision`, and appends
/// `principal.update`, or `principal.enable` or `principal.disable` for a
/// status-only change, in the tenant. A human principal is
/// [`AdminWriteError::PrincipalKindNotAllowed`]; another tenant's principal
/// is `NotFound`.
pub async fn update_principal(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    patch: &PrincipalPatch,
) -> Result<Audited<Principal>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = trust_admin(transaction, request, tenant_id).await?;
        let before = stored_principal(transaction, tenant_id, id, expected_revision).await?;
        let disable_only = patch.status.unwrap_or(before.status) == Status::Disabled
            && patch.name.as_ref().is_none_or(|name| *name == before.name);
        check_tenant(transaction, tenant_id, disable_only).await?;
        let row =
            registry::update_principal(&mut **transaction, tenant_id, id, expected_revision, patch)
                .await?;
        let status_only = row.name == before.name;
        let action = PRINCIPAL.of_update(status_only, before.status, row.status);
        let change = changed(
            action,
            Some(tenant_id),
            &row.id,
            expected_revision,
            row.revision,
        );
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

/// Disables the workload or service principal `id` of `tenant_id` at
/// `expected_revision` and appends `principal.disable` in the tenant, with
/// the refusals of [`update_principal`].
pub async fn disable_principal(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
) -> Result<Audited<Principal>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = trust_admin(transaction, request, tenant_id).await?;
        stored_principal(transaction, tenant_id, id, expected_revision).await?;
        check_tenant(transaction, tenant_id, true).await?;
        let patch = PrincipalPatch {
            name: None,
            status: Some(Status::Disabled),
        };
        let row = registry::update_principal(
            &mut **transaction,
            tenant_id,
            id,
            expected_revision,
            &patch,
        )
        .await?;
        let change = changed(
            PRINCIPAL.disable,
            Some(tenant_id),
            &row.id,
            expected_revision,
            row.revision,
        );
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

// ---------------------------------------------------------------------------
// Resource servers: instance `security_admin`.

/// Creates a resource server with a generated ID ([`IdKind::ResourceServer`])
/// and appends `resource_server.create`. A `constraint_versions` not in the
/// schema form is [`AdminWriteError::InvalidConstraintSchema`], after the
/// authorization and before the ID is generated (see the module docs,
/// "Constraint schemas"). An audience already registered is
/// [`RegistryError::AlreadyExists`].
pub async fn create_resource_server(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    new: &ResourceServerCreate,
) -> Result<Audited<ResourceServer>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        lock_authority_write(transaction, AuthorityScope::Instance).await?;
        check_server_schema(&new.constraint_versions)?;
        let new = NewResourceServer {
            id: request.ids.new_id(IdKind::ResourceServer)?,
            audience: new.audience.clone(),
            name: new.name.clone(),
            allowed_profiles: new.allowed_profiles.clone(),
            scopes: new.scopes.clone(),
            constraint_versions: new.constraint_versions.clone(),
            status: new.status,
        };
        let row = registry::create_resource_server(&mut **transaction, &new).await?;
        let change = created(&RESOURCE_SERVER, None, &row.id, row.revision);
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

/// The update of the resource server `id` from `before` to `changes`;
/// `status_only` is [`same_resource_server`]'s answer for them. A
/// disable-only update writes only `status` and `revision`
/// ([`disable_status`]): a submitted value that is `jsonb`-equal to the
/// stored one, `1.0` for `1`, say, is not written over it, so it cannot
/// leave the schema in another form, unchecked.
async fn write_resource_server(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    requester: &Requester,
    (id, expected_revision, before): (&str, i64, &ResourceServer),
    changes: &ResourceServerChanges,
    status_only: bool,
) -> Result<Audited<ResourceServer>, AdminWriteError> {
    let row = if status_only && changes.status == Status::Disabled {
        disable_status(
            transaction,
            DisableTable::ResourceServer,
            id,
            expected_revision,
        )
        .await?;
        registry::get_resource_server(&mut **transaction, id).await?
    } else {
        registry::update_resource_server(&mut **transaction, id, expected_revision, changes).await?
    };
    let action = RESOURCE_SERVER.of_update(status_only, before.status, row.status);
    let change = changed(action, None, &row.id, expected_revision, row.revision);
    let event = append_event(transaction, request, requester, change).await?;
    Ok(Audited { row, event })
}

/// Replaces the mutable columns of the resource server `id` at
/// `expected_revision` with `changes`, and appends `resource_server.update`,
/// or `.enable` or `.disable` for a status-only change. Whether the other
/// columns change is decided in PostgreSQL with `jsonb` equality, as for an
/// assignment ([`update_audience_tenant_assignment`]).
///
/// Unless the update is disable-only (status-only, to `disabled`), after
/// the stored row and its revision: a `constraint_versions` not in the
/// schema form is [`AdminWriteError::InvalidConstraintSchema`]; then the
/// resource server row is locked `FOR NO KEY UPDATE`, its revision is
/// checked again, and a schema whose
/// version 1 leaves out a dimension an enabled action of the server
/// requires is [`AdminWriteError::RequiredDimensionInUse`] (see the module
/// docs, "Constraint schemas"). A disable-only update checks neither, so it
/// applies whatever form the stored value has.
pub async fn update_resource_server(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    id: &str,
    expected_revision: i64,
    changes: &ResourceServerChanges,
) -> Result<Audited<ResourceServer>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        lock_authority_write(transaction, AuthorityScope::Instance).await?;
        let before = registry::get_resource_server(&mut **transaction, id).await?;
        check_revision(before.revision, expected_revision)?;
        let status_only = same_resource_server(transaction, id, expected_revision, changes).await?;
        if !(status_only && changes.status == Status::Disabled) {
            check_server_schema(&changes.constraint_versions)?;
            let versions = &changes.constraint_versions;
            check_dimensions_kept(transaction, id, expected_revision, versions).await?;
        }
        let target = (id, expected_revision, &before);
        write_resource_server(
            transaction,
            request,
            &requester,
            target,
            changes,
            status_only,
        )
        .await
    })
    .await
}

/// Disables the resource server `id` at `expected_revision`, writing only
/// its `status` and `revision`, and appends `resource_server.disable`. The
/// stored row and the answer are read with `constraint_versions` rendered
/// from its text ([`Rendered`]), so a stored value that cannot be rendered
/// does not stop the disable (the answer's `rendered` is false). It checks
/// neither the schema's form nor the actions' dimensions (see the module
/// docs, "Constraint schemas").
pub async fn disable_resource_server(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    id: &str,
    expected_revision: i64,
) -> Result<Audited<Rendered<ResourceServer>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        lock_authority_write(transaction, AuthorityScope::Instance).await?;
        let before = registry::get_resource_server_rendered(&mut **transaction, id).await?;
        check_revision(before.row.revision, expected_revision)?;
        disable_status(
            transaction,
            DisableTable::ResourceServer,
            id,
            expected_revision,
        )
        .await?;
        let row = registry::get_resource_server_rendered(&mut **transaction, id).await?;
        let change = changed(
            RESOURCE_SERVER.disable,
            None,
            &row.row.id,
            expected_revision,
            row.row.revision,
        );
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

// ---------------------------------------------------------------------------
// Audience tenant assignments: instance `security_admin`.

/// Creates an audience assignment of a tenant with a generated ID
/// ([`IdKind::AudienceAssignment`]) and appends
/// `audience_tenant_assignment.create`. The tenant must exist
/// ([`RegistryError::NotFound`] otherwise) and be enabled
/// ([`AdminWriteError::TenantDisabled`] otherwise), checked under its lock
/// before any ID is generated; then a `constraint_versions` not in the
/// form of an assignment's is [`AdminWriteError::InvalidConstraintSchema`],
/// before the ID is generated (see the module docs, "Constraint schemas";
/// whether the server defines the versions is not checked).
pub async fn create_audience_tenant_assignment(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    new: &AssignmentCreate,
) -> Result<Audited<AudienceTenantAssignment>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        lock_authority_write(transaction, AuthorityScope::Tenant(&new.tenant_id)).await?;
        check_tenant(transaction, &new.tenant_id, false).await?;
        check_assignment_versions(&new.constraint_versions)?;
        let new = NewAudienceTenantAssignment {
            id: request.ids.new_id(IdKind::AudienceAssignment)?,
            resource_server_id: new.resource_server_id.clone(),
            tenant_id: new.tenant_id.clone(),
            allowed_profiles: new.allowed_profiles.clone(),
            allowed_scopes: new.allowed_scopes.clone(),
            constraint_versions: new.constraint_versions.clone(),
            status: new.status,
        };
        let row = registry::create_audience_tenant_assignment(&mut **transaction, &new).await?;
        let change = created(&ASSIGNMENT, None, &row.id, row.revision);
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

/// The update of the assignment `id` from `before` to `changes`;
/// `status_only` is [`same_assignment_ceiling`]'s answer for them. A
/// disable-only update writes only `status` and `revision`, as for a
/// resource server ([`write_resource_server`]).
async fn write_assignment(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    requester: &Requester,
    (id, expected_revision, before): (&str, i64, &AudienceTenantAssignment),
    changes: &AudienceTenantAssignmentChanges,
    status_only: bool,
) -> Result<Audited<AudienceTenantAssignment>, AdminWriteError> {
    let row = if status_only && changes.status == Status::Disabled {
        disable_status(transaction, DisableTable::Assignment, id, expected_revision).await?;
        registry::get_audience_tenant_assignment(&mut **transaction, id).await?
    } else {
        registry::update_audience_tenant_assignment(
            &mut **transaction,
            id,
            expected_revision,
            changes,
        )
        .await?
    };
    let action = ASSIGNMENT.of_update(status_only, before.status, row.status);
    let change = changed(action, None, &row.id, expected_revision, row.revision);
    let event = append_event(transaction, request, requester, change).await?;
    Ok(Audited { row, event })
}

/// Replaces the mutable columns of the assignment `id` at
/// `expected_revision` with `changes`, and appends
/// `audience_tenant_assignment.update`, or `.enable` or `.disable` for a
/// status-only change. Whether the other columns change is decided in
/// PostgreSQL with `jsonb` equality, the stored columns' own (`1` and `1.0`
/// are one number), for the tenant check and the event's action alike. An
/// enable checks the assignment's version form (below) and revalidates no
/// row that references it; disabling strands those rows (the registry
/// writer's rules).
///
/// Unless the update is disable-only, after the tenant check: a
/// `constraint_versions` not in the form of an assignment's is
/// [`AdminWriteError::InvalidConstraintSchema`] (see the module docs,
/// "Constraint schemas"). A disable-only update is not checked, so it
/// applies whatever form the stored value has.
pub async fn update_audience_tenant_assignment(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    id: &str,
    expected_revision: i64,
    changes: &AudienceTenantAssignmentChanges,
) -> Result<Audited<AudienceTenantAssignment>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let before = registry::get_audience_tenant_assignment(&mut **transaction, id).await?;
        check_revision(before.revision, expected_revision)?;
        let status_only =
            same_assignment_ceiling(transaction, id, expected_revision, changes).await?;
        let disable_only = status_only && changes.status == Status::Disabled;
        lock_authority_write(transaction, AuthorityScope::Tenant(&before.tenant_id)).await?;
        check_tenant(transaction, &before.tenant_id, disable_only).await?;
        if !disable_only {
            check_assignment_versions(&changes.constraint_versions)?;
        }
        let target = (id, expected_revision, &before);
        write_assignment(
            transaction,
            request,
            &requester,
            target,
            changes,
            status_only,
        )
        .await
    })
    .await
}

/// Disables the assignment `id` at `expected_revision`, writing only its
/// `status` and `revision`, and appends `audience_tenant_assignment.disable`.
/// The stored row and the answer are read with `constraint_versions`
/// rendered ([`Rendered`]), as for [`disable_resource_server`], and their
/// form is not checked.
pub async fn disable_audience_tenant_assignment(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    id: &str,
    expected_revision: i64,
) -> Result<Audited<Rendered<AudienceTenantAssignment>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let before =
            registry::get_audience_tenant_assignment_rendered(&mut **transaction, id).await?;
        check_revision(before.row.revision, expected_revision)?;
        let scope = AuthorityScope::Tenant(&before.row.tenant_id);
        lock_authority_write(transaction, scope).await?;
        check_tenant(transaction, &before.row.tenant_id, true).await?;
        disable_status(transaction, DisableTable::Assignment, id, expected_revision).await?;
        let row = registry::get_audience_tenant_assignment_rendered(&mut **transaction, id).await?;
        let change = changed(
            ASSIGNMENT.disable,
            None,
            &row.row.id,
            expected_revision,
            row.row.revision,
        );
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

// ---------------------------------------------------------------------------
// Checkers and their tenant sets: instance `security_admin`.

/// Creates a checker, with no tenants, with a generated ID
/// ([`IdKind::Checker`]), the canonical public identity of
/// `new.public_key_der`
/// ([`canonical_public_identity`](crate::identity::canonical_public_identity))
/// and that key's
/// `key_algorithm` ([`canonical_public_identity_with_algorithm`]), and appends
/// `resource_server_checker.create`. Key bytes that are not one well-formed
/// DER `SubjectPublicKeyInfo` of a valid Ed25519 or P-256 key in its one
/// accepted form ([`crate::identity`], "One form per accepted algorithm")
/// are [`AdminWriteError::PublicKey`], after the authorization and before
/// any ID is generated; an identity another checker has is
/// [`RegistryError::AlreadyExists`]. Served by `POST
/// /admin/v1/resource-servers/{rs}/checker-identities` (S10a-4).
pub async fn create_resource_server_checker(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    new: &CheckerCreate,
) -> Result<Audited<ResourceServerChecker>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let (public_mtls_identity, key_algorithm) =
            canonical_public_identity_with_algorithm(&new.public_key_der)?;
        let flagged = check_identity_algorithm(transaction, key_algorithm, CHECKER_SURFACE).await?;
        let new = NewResourceServerChecker {
            id: request.ids.new_id(IdKind::Checker)?,
            resource_server_id: new.resource_server_id.clone(),
            public_mtls_identity,
            key_algorithm,
            status: new.status,
        };
        let row = registry::create_resource_server_checker(&mut **transaction, &new).await?;
        let change = created(&CHECKER, None, &row.id, row.revision);
        let event = append_event(transaction, request, &requester, change).await?;
        append_flagged_checker(transaction, request, &requester, &row, flagged).await?;
        Ok(Audited { row, event })
    })
    .await
}

/// The surface a checker create, rotation or re-enable names in its WARN
/// lines.
const CHECKER_SURFACE: &str = "resource_server_checker";

/// After the checker's own event, when its key is flagged: the WARN
/// `signature_algorithm.flagged` and the
/// `resource_server_checker.use_flagged_algorithm` event, outcome
/// `success` (`docs/proposals/signature-algorithm-policy.md`, section 4).
async fn append_flagged_checker(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    requester: &Requester,
    row: &ResourceServerChecker,
    flagged: bool,
) -> Result<(), AdminWriteError> {
    if !flagged {
        return Ok(());
    }
    warn_flagged(CHECKER_SURFACE, &row.id, row.key_algorithm.policy_key());
    let change = Change {
        tenant_id: None,
        action: CHECKER_FLAGGED,
        object_id: &row.id,
        previous_revision: None,
        new_revision: None,
        outcome: OUTCOME_SUCCESS,
    };
    append_event(transaction, request, requester, change).await?;
    Ok(())
}

/// The update of the checker `id` from `before` to `changes`.
async fn write_checker(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    requester: &Requester,
    (id, expected_revision, before): (&str, i64, &ResourceServerChecker),
    changes: &ResourceServerCheckerChanges,
    disable: bool,
) -> Result<Audited<ResourceServerChecker>, AdminWriteError> {
    let row = registry::update_resource_server_checker(
        &mut **transaction,
        id,
        expected_revision,
        changes,
    )
    .await?;
    let action = if disable {
        CHECKER.disable
    } else {
        // Compared in Rust, and needs no `jsonb` comparison in PostgreSQL as
        // a resource server's and an assignment's do: a checker has no
        // `jsonb` column (text columns, and a tenant set of text rows).
        let unchanged = ResourceServerChecker {
            status: row.status,
            revision: row.revision,
            ..before.clone()
        };
        CHECKER.of_update(unchanged == row, before.status, row.status)
    };
    let change = changed(action, None, &row.id, expected_revision, row.revision);
    let event = append_event(transaction, request, requester, change).await?;
    Ok(Audited { row, event })
}

/// Sets the status of the checker `id` at `expected_revision` and, for a
/// rotation, its identity to the canonical public identity of
/// `changes.public_key_der` and its `key_algorithm` to that key's, and appends `resource_server_checker.update`,
/// or `.enable` or `.disable` for a status-only change (no key, or a key of
/// the stored identity). Without a key the stored identity and algorithm
/// are kept. Key
/// bytes that [`create_resource_server_checker`] refuses are
/// [`AdminWriteError::PublicKey`], after the authorization and before the
/// stored row is read. Its tenant set is unchanged. Served by `PATCH
/// /admin/v1/resource-servers/{rs}/checker-identities/{checker}` (S10a-4).
pub async fn update_resource_server_checker(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    id: &str,
    expected_revision: i64,
    changes: &CheckerChanges,
) -> Result<Audited<ResourceServerChecker>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let rotated = (changes.public_key_der.as_deref())
            .map(canonical_public_identity_with_algorithm)
            .transpose()?;
        let before = registry::get_resource_server_checker(&mut **transaction, id).await?;
        check_revision(before.revision, expected_revision)?;
        // A rotation rewrites the identity and its algorithm together.
        let (public_mtls_identity, key_algorithm) =
            rotated.unwrap_or_else(|| (before.public_mtls_identity.clone(), before.key_algorithm));
        // A new use of the resulting key: a rotation to another identity,
        // or a re-enable of the stored one (slice 2).
        let new_use = public_mtls_identity != before.public_mtls_identity
            || (before.status == Status::Disabled && changes.status == Status::Enabled);
        let flagged = if new_use {
            check_identity_algorithm(transaction, key_algorithm, CHECKER_SURFACE).await?
        } else {
            false
        };
        let changes = ResourceServerCheckerChanges {
            public_mtls_identity,
            key_algorithm,
            status: changes.status,
        };
        let target = (id, expected_revision, &before);
        let written =
            write_checker(transaction, request, &requester, target, &changes, false).await?;
        append_flagged_checker(transaction, request, &requester, &written.row, flagged).await?;
        Ok(written)
    })
    .await
}

/// Disables the checker `id` at `expected_revision`, keeping its identity
/// and tenant set, and appends `resource_server_checker.disable`.
pub async fn disable_resource_server_checker(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    id: &str,
    expected_revision: i64,
) -> Result<Audited<ResourceServerChecker>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let before = registry::get_resource_server_checker(&mut **transaction, id).await?;
        check_revision(before.revision, expected_revision)?;
        let changes = ResourceServerCheckerChanges {
            public_mtls_identity: before.public_mtls_identity.clone(),
            key_algorithm: before.key_algorithm,
            status: Status::Disabled,
        };
        let target = (id, expected_revision, &before);
        write_checker(transaction, request, &requester, target, &changes, true).await
    })
    .await
}

/// Adds `tenant_id` to the tenant set of the checker `checker_id` at
/// `expected_revision` and appends `resource_server_checker.update`. The
/// tenant must exist ([`RegistryError::NotFound`] otherwise) and be enabled
/// ([`AdminWriteError::TenantDisabled`] otherwise), and needs an assignment
/// of the checker's resource server, whatever its status (the registry
/// writer's rules). A checker at `expected_revision` whose set already
/// holds [`MAX_LIST_SET_MEMBERS`] tenants is
/// [`AdminWriteError::ListSetFull`], checked after the authorization and
/// before the tenant; a missing checker, or one at another revision, is
/// [`RegistryError::NotFound`] or [`RegistryError::StaleRevision`] after
/// the tenant check, from the read that counts the set, never applied at a
/// revision that read did not count.
pub async fn add_resource_server_checker_tenant(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    checker_id: &str,
    expected_revision: i64,
    tenant_id: &str,
) -> Result<Audited<ResourceServerChecker>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let set = CountedSet::CheckerTenants;
        let stored = check_stored_room(transaction, set, checker_id, expected_revision).await?;
        check_tenant(transaction, tenant_id, false).await?;
        stored?;
        let revision = registry::add_resource_server_checker_tenant(
            &mut **transaction,
            checker_id,
            expected_revision,
            tenant_id,
        )
        .await?;
        let row = registry::get_resource_server_checker(&mut **transaction, checker_id).await?;
        let change = changed(CHECKER.update, None, &row.id, expected_revision, revision);
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

/// Removes `tenant_id` from the tenant set of the checker `checker_id` at
/// `expected_revision` and appends `resource_server_checker.update`. A
/// tenant not in the set, or not at all, is `NotFound`. The removal only
/// narrows, so it applies whatever the tenant's status; it still locks the
/// tenant row `FOR SHARE`, as the addition does, so a tenant status write
/// and the change of its checkers wait for each other.
pub async fn remove_resource_server_checker_tenant(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    checker_id: &str,
    expected_revision: i64,
    tenant_id: &str,
) -> Result<Audited<ResourceServerChecker>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        check_tenant(transaction, tenant_id, true).await?;
        let revision = registry::remove_resource_server_checker_tenant(
            &mut **transaction,
            checker_id,
            expected_revision,
            tenant_id,
        )
        .await?;
        let row = registry::get_resource_server_checker(&mut **transaction, checker_id).await?;
        let change = changed(CHECKER.update, None, &row.id, expected_revision, revision);
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

// ---------------------------------------------------------------------------
// Service principals with their service identities: `trust_admin` of the
// tenant. Never gated: service identity writes are in D3's open group (the
// user, 2026-11-27; see the module docs, "D3 and the grant writes").

/// Creates a service principal of `tenant_id` and its service identity in
/// one savepoint (identity-registry section 5.1: "atomically with its
/// `ServiceIdentity`"), both with one generated ID
/// ([`IdKind::ServicePrincipal`]; tasks section 3 "Ownership": a service
/// identity's ID is its principal's), and appends `principal.create`, then
/// `service_identity.create`, both in the tenant. The tenant must exist
/// ([`RegistryError::NotFound`] otherwise) and be enabled
/// ([`AdminWriteError::TenantDisabled`] otherwise), checked under its lock
/// before any ID is generated. A name another service principal or service
/// identity of the tenant has is [`RegistryError::AlreadyExists`]; an
/// audience not assigned to the tenant, or by a disabled assignment, is the
/// registry writer's [`RegistryError::Invariant`]. More than
/// [`MAX_LIST_SET_MEMBERS`] audiences are [`AdminWriteError::ListSetTooLarge`],
/// after the authorization and before the tenant. A service identity
/// carries no credential (IR-044), so nothing here derives a public
/// identity.
pub async fn create_service_principal(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    tenant_id: &str,
    new: &ServiceCreate,
) -> Result<ServiceCreated, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = trust_admin(transaction, request, tenant_id).await?;
        check_input_set(new.resource_server_ids.len())?;
        check_tenant(transaction, tenant_id, false).await?;
        check_constraint_values(&new.max_resource_constraints)?;
        let id = request.ids.new_id(IdKind::ServicePrincipal)?;
        let principal = NewPrincipal {
            id: id.clone(),
            tenant_id: tenant_id.into(),
            kind: PrincipalKind::Service,
            name: new.name.clone(),
            status: new.status,
        };
        let principal = registry::create_principal(&mut **transaction, &principal).await?;
        let identity = NewServiceIdentity {
            id,
            tenant_id: tenant_id.into(),
            name: new.name.clone(),
            max_scopes: new.max_scopes.clone(),
            max_resource_constraints: new.max_resource_constraints.clone(),
            resource_server_ids: new.resource_server_ids.clone(),
            status: new.status,
        };
        let identity = registry::create_service_identity(&mut **transaction, &identity).await?;
        let change = created(
            &PRINCIPAL,
            Some(tenant_id),
            &principal.id,
            principal.revision,
        );
        let principal_event = append_event(transaction, request, &requester, change).await?;
        let change = created(
            &SERVICE_IDENTITY,
            Some(tenant_id),
            &identity.id,
            identity.revision,
        );
        let identity_event = append_event(transaction, request, &requester, change).await?;
        Ok(ServiceCreated {
            principal: Audited {
                row: principal,
                event: principal_event,
            },
            identity: Audited {
                row: identity,
                event: identity_event,
            },
        })
    })
    .await
}

/// Replaces the mutable columns of the service identity `id` of `tenant_id`
/// at `expected_revision` with `changes`, and appends
/// `service_identity.update`, or `.enable` or `.disable` for a status-only
/// change, in the tenant. Whether the other columns change is decided in
/// PostgreSQL with `jsonb` equality, as for an assignment, for the tenant
/// check and the event's action alike. Another tenant's identity is
/// `NotFound`. Its audiences and its principal are unchanged.
pub async fn update_service_identity(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    changes: &ServiceIdentityChanges,
) -> Result<Audited<ServiceIdentity>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = trust_admin(transaction, request, tenant_id).await?;
        let before = registry::get_service_identity(&mut **transaction, tenant_id, id).await?;
        check_revision(before.revision, expected_revision)?;
        let target = (tenant_id, id, expected_revision);
        let status_only = same_service_identity(transaction, target, changes).await?;
        let disable_only = status_only && changes.status == Status::Disabled;
        check_tenant(transaction, tenant_id, disable_only).await?;
        if !disable_only {
            check_constraint_values(&changes.max_resource_constraints)?;
        }
        let row = registry::update_service_identity(
            &mut **transaction,
            tenant_id,
            id,
            expected_revision,
            changes,
        )
        .await?;
        let action = SERVICE_IDENTITY.of_update(status_only, before.status, row.status);
        let change = changed(
            action,
            Some(tenant_id),
            &row.id,
            expected_revision,
            row.revision,
        );
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

/// Disables the service identity `id` of `tenant_id` at
/// `expected_revision`, writing only its `status` and `revision`, and
/// appends `service_identity.disable` in the tenant. Another tenant's
/// identity is `NotFound`. Its principal is unchanged
/// ([`disable_principal`] disables that). The stored row and the answer
/// are read with `max_resource_constraints` rendered ([`Rendered`]), as for
/// [`disable_resource_server`].
pub async fn disable_service_identity(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
) -> Result<Audited<Rendered<ServiceIdentity>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = trust_admin(transaction, request, tenant_id).await?;
        let before =
            registry::get_service_identity_rendered(&mut **transaction, tenant_id, id).await?;
        check_revision(before.row.revision, expected_revision)?;
        check_tenant(transaction, tenant_id, true).await?;
        disable_status(
            transaction,
            DisableTable::ServiceIdentity,
            id,
            expected_revision,
        )
        .await?;
        let row =
            registry::get_service_identity_rendered(&mut **transaction, tenant_id, id).await?;
        let change = changed(
            SERVICE_IDENTITY.disable,
            Some(tenant_id),
            &row.row.id,
            expected_revision,
            row.row.revision,
        );
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

/// Adds `resource_server_id` to the audiences of the service identity
/// `service_id` of `tenant_id` at `expected_revision` and appends
/// `service_identity.update` in the tenant. The tenant must be enabled
/// ([`AdminWriteError::TenantDisabled`] otherwise); the audience must be
/// assigned to the tenant by an enabled assignment (the registry writer's
/// rules). Another tenant's identity is `NotFound`. An identity at
/// `expected_revision` that already has [`MAX_LIST_SET_MEMBERS`] audiences
/// is [`AdminWriteError::ListSetFull`], checked after the authorization and
/// before the tenant; a missing identity, or one at another revision, is
/// [`RegistryError::NotFound`] or [`RegistryError::StaleRevision`] after
/// the tenant check, from the read that counts the set, never applied at a
/// revision that read did not count.
///
/// The answer is read strictly ([`registry::get_service_identity`]), not
/// rendered as for [`remove_service_identity_resource_server`]: an addition
/// widens and is no incident path (lead ruling on S3c-2b, 2026-12-19), so a
/// stored `max_resource_constraints` that does not decode (written outside
/// the service only) rolls the addition back with a decode error, as for
/// the grant list additions ([`add_service_grant_binding`]).
pub async fn add_service_identity_resource_server(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    tenant_id: &str,
    service_id: &str,
    expected_revision: i64,
    resource_server_id: &str,
) -> Result<Audited<ServiceIdentity>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = trust_admin(transaction, request, tenant_id).await?;
        let set = CountedSet::ServiceIdentityAudiences { tenant_id };
        let stored = check_stored_room(transaction, set, service_id, expected_revision).await?;
        check_tenant(transaction, tenant_id, false).await?;
        stored?;
        let revision = registry::add_service_identity_resource_server(
            &mut **transaction,
            tenant_id,
            service_id,
            expected_revision,
            resource_server_id,
        )
        .await?;
        let row = registry::get_service_identity(&mut **transaction, tenant_id, service_id).await?;
        let change = changed(
            SERVICE_IDENTITY.update,
            Some(tenant_id),
            &row.id,
            expected_revision,
            revision,
        );
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

/// Removes `resource_server_id` from the audiences of the service identity
/// `service_id` of `tenant_id` at `expected_revision` and appends
/// `service_identity.update` in the tenant. An audience not listed, or an
/// identity of another tenant, is `NotFound`. The removal only narrows, so
/// it applies whatever the tenant's status. The answer is re-read with
/// `max_resource_constraints` rendered ([`Rendered`]), so a stored value
/// that cannot be rendered does not stop the removal, as for
/// [`disable_service_identity`].
pub async fn remove_service_identity_resource_server(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    tenant_id: &str,
    service_id: &str,
    expected_revision: i64,
    resource_server_id: &str,
) -> Result<Audited<Rendered<ServiceIdentity>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = trust_admin(transaction, request, tenant_id).await?;
        check_tenant(transaction, tenant_id, true).await?;
        let revision = registry::remove_service_identity_resource_server(
            &mut **transaction,
            tenant_id,
            service_id,
            expected_revision,
            resource_server_id,
        )
        .await?;
        let row =
            registry::get_service_identity_rendered(&mut **transaction, tenant_id, service_id)
                .await?;
        let change = changed(
            SERVICE_IDENTITY.update,
            Some(tenant_id),
            &row.row.id,
            expected_revision,
            revision,
        );
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

// ---------------------------------------------------------------------------
// Service grants: `trust_admin` of the tenant, gated as D3 says (see the
// module docs, "D3 and the grant writes").

/// Creates a grant of `tenant_id` with a generated ID
/// ([`IdKind::ServiceGrant`]), with its bindings and audiences, and appends
/// `service_grant.create` in the tenant.
///
/// A widening write (D3: "grant create"), enabled or disabled, but for a
/// dormant impersonation grant (mode `impersonation`, `disabled`,
/// `requires_reapproval`), which D3 applies directly with outcome
/// `success`. A widening create takes the gate's steps after the
/// authorization: `acknowledge_widening`, then the policy row `FOR SHARE`
/// and the mode, so it applies only with `widening_second_approver` off
/// (outcome `success_widening`) or single-actor with a requester who also
/// holds instance `security_admin` (`success_single_actor`), and goes
/// pending otherwise, a single-actor request by a `trust_admin` without
/// instance `security_admin` included. Before the gate,
/// more than [`MAX_LIST_SET_MEMBERS`] bindings or audiences are
/// [`AdminWriteError::ListSetTooLarge`] (the list-set bound, checked before
/// the gate for a gated write; a dormant create too). Then, still before
/// the gate and for a dormant create too, after the depth bound below, the
/// checks the database applies to the input's values alone
/// (`check_grant_create_values`: the name, the scopes, `max_ttl`, the
/// mode's activation state, status and target, every ID's 255 bytes, a
/// binding or an audience named twice), so that a create no approve could
/// insert is never queued: an enabled impersonation input, or one that
/// does not require reapproval, is the `0004` check's refusal, the same
/// with the gate on or off. Then the tenant
/// must exist and be enabled, a dormant impersonation create included, and
/// an empty binding set is the registry's [`RegistryError::Guard`] (the
/// commit-time check `service_grant_has_binding` would refuse it), before
/// any ID is generated, applied or pending. Applied, the registry writer
/// and the database check the rest (same-tenant actor, target and bindings,
/// enabled assignments, the `0004` mode, activation and default-scope
/// checks).
///
/// Pending (`docs/proposals/workload-admin-routes.md`, "The pending
/// path"), the request writes no grant row, so it checks as reads what the
/// insert leaves to the database (the crate-private
/// `check_grant_references`): each
/// audience's assignment `FOR SHARE`, existing and enabled; the actor, a
/// workload principal of the tenant; the target, a service of the tenant;
/// each named binding `FOR SHARE`, the tenant's and the actor's. A refusal
/// is the direct write's [`RegistryError::Invariant`], naming its
/// constraint. It reads no unique key: a name taken is the approve's
/// refusal (the checks of the values alone ran before the gate). Then the
/// grant's ID, then the operation's and its
/// event's, and a `service_grant_create` operation of the tenant at
/// expected revision 0, whose plan holds the grant's ID and members and the
/// stored bindings, resource servers and service principal it names
/// (`CreateGrantPlan` of the crate-private `operation::grant_plan`). A
/// `valid_until` outside the registry's range is
/// the direct write's encode error ([`RegistryError::Other`]). A
/// `resource_constraints` nested 128 levels or deeper is refused after the
/// list-set bound, before the gate, applied or pending alike (the
/// crate-private `check_plan_readable`). A pending create whose approve
/// would answer the grant over the operation size bound, its
/// `resource_constraints` as `jsonb` reads them back, is the registry's
/// check refusal before anything is written. A create applied at once, a
/// dormant one included, is held to the same bound on the grant it
/// answers (`check_applied_answer`), after the insert, with the same
/// refusal: the savepoint takes the insert back.
pub async fn create_service_grant(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    tenant_id: &str,
    new: &GrantCreate,
    acknowledge_widening: bool,
) -> Result<Gated<Audited<ServiceGrant>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let gated = gated_trust_admin(transaction, request, tenant_id).await?;
        check_input_set(new.allowed_binding_ids.len())?;
        check_input_set(new.resource_server_ids.len())?;
        check_plan_readable(&new.resource_constraints)?;
        check_grant_create_values(new)?;
        check_constraint_values(&new.resource_constraints)?;
        let mode = if new.is_dormant() {
            Mode::Apply(OUTCOME_SUCCESS)
        } else {
            widening_mode(transaction, acknowledge_widening, gated.security_admin()).await?
        };
        check_tenant(transaction, tenant_id, false).await?;
        if new.allowed_binding_ids.is_empty() {
            return Err(RegistryError::Guard.into());
        }
        let outcome = match mode {
            Mode::Apply(outcome) => outcome,
            Mode::Pending => {
                let names = GrantNames {
                    tenant_id,
                    actor_principal_id: &new.actor_principal_id,
                    target_service_id: new.target_service_id.as_deref(),
                    allowed_binding_ids: &new.allowed_binding_ids,
                    resource_server_ids: &new.resource_server_ids,
                };
                let references = check_grant_references(transaction, &names, false).await?;
                let id = request.ids.new_id(IdKind::ServiceGrant)?;
                let new = new_grant(id, tenant_id, new);
                let stored = CreateReferences {
                    bindings: &references.bindings,
                    resource_servers: &references.resource_servers,
                    service_principal: references.service_principal.as_ref(),
                };
                let plan = CreateGrantPlan::new(&gated.requester.credential_id, &new, &stored)
                    .ok_or_else(time_out_of_range)?;
                check_grant_answer(transaction, &new, 1).await?;
                let kind = (OperationKind::ServiceGrantCreate, Some(tenant_id));
                let plan = plan.to_plan();
                let pending =
                    request_pending(transaction, request, &gated.requester, kind, 0, plan).await?;
                return Ok(Gated::Pending(pending));
            }
        };
        let new = new_grant(request.ids.new_id(IdKind::ServiceGrant)?, tenant_id, new);
        let (row, event) = apply_grant_create(transaction, &gated.requester, &new).await?;
        check_created_parents(transaction, &row).await?;
        check_applied_answer(&row)?;
        let event = append_applied_event(transaction, request, event, outcome).await?;
        Ok(Gated::Applied(Audited { row, event }))
    })
    .await
}

/// The reads' parent check on the grant a create applied at once just wrote:
/// the foreign keys do not require the target identity's service principal
/// to be there (a restore can lose it), and a grant without it would be 404
/// to every read and write. Refused as the target's foreign key, before any
/// event; the savepoint takes the insert back. Then each audience's
/// resource server, whatever its status, counted by ID
/// (`registry::check_resource_servers`, no column read, so a stored
/// `constraint_versions` that no strict reader decodes is no refusal): one
/// missing is the assignment's foreign key
/// (`audience_tenant_assignment_resource_server_id_fkey`).
async fn check_created_parents(
    transaction: &mut Transaction<'_, Postgres>,
    row: &ServiceGrant,
) -> Result<(), AdminWriteError> {
    let child = TenantChild::Grant;
    match check_tenant_child(&mut **transaction, child, &row.tenant_id, &row.id).await {
        Err(RegistryError::NotFound) => {
            return Err(foreign_key("service_grant_target_service_id_fkey"));
        }
        other => other?,
    }
    // Nor do the audiences' foreign keys require the resource server behind
    // an assignment (a disabled server that is there stays valid). Counted
    // by ID, no column read: the applied create carries no server in a plan,
    // so a stored `constraint_versions` no strict reader decodes is no
    // refusal here (the pending request's plan reads each server whole).
    match registry::check_resource_servers(&mut **transaction, &row.resource_server_ids).await {
        Err(RegistryError::NotFound) => Err(lost_resource_server()),
        other => other.map_err(AdminWriteError::from),
    }
}

/// The refusal of a write naming an assignment whose resource server is not
/// there (a database a restore damaged), as the assignment's foreign key.
fn lost_resource_server() -> AdminWriteError {
    foreign_key("audience_tenant_assignment_resource_server_id_fkey")
}

/// Refuses a create naming an assigned resource server that is not there, as
/// the assignment's foreign key; `ids` name no server twice.
fn check_servers_there(servers: &[ResourceServer], ids: &[String]) -> Result<(), AdminWriteError> {
    if servers.len() != ids.len() {
        return Err(lost_resource_server());
    }
    Ok(())
}

/// The grant `new` describes, with the generated `id`, in `tenant_id`.
fn new_grant(id: String, tenant_id: &str, new: &GrantCreate) -> NewServiceGrant {
    NewServiceGrant {
        id,
        tenant_id: tenant_id.into(),
        name: new.name.clone(),
        actor_principal_id: new.actor_principal_id.clone(),
        target_service_id: new.target_service_id.clone(),
        mode: new.mode,
        scopes: new.scopes.clone(),
        default_scopes: new.default_scopes.clone(),
        resource_constraints: new.resource_constraints.clone(),
        max_ttl: new.max_ttl,
        valid_until: new.valid_until,
        status: new.status,
        activation_state: new.activation_state,
        allowed_binding_ids: new.allowed_binding_ids.clone(),
        resource_server_ids: new.resource_server_ids.clone(),
    }
}

/// The IDs a grant create names, in `tenant_id`, which
/// [`check_grant_references`] reads.
pub(crate) struct GrantNames<'a> {
    pub(crate) tenant_id: &'a str,
    pub(crate) actor_principal_id: &'a str,
    pub(crate) target_service_id: Option<&'a str>,
    pub(crate) allowed_binding_ids: &'a [String],
    pub(crate) resource_server_ids: &'a [String],
}

/// The stored objects a grant create names, as [`check_grant_references`]
/// read them: its bindings and resource servers, each once, by ID
/// byte-wise, and its service principal.
#[derive(Debug)]
pub(crate) struct GrantReferences {
    pub(crate) bindings: Vec<PrincipalBinding>,
    pub(crate) resource_servers: Vec<ResourceServer>,
    pub(crate) service_principal: Option<Principal>,
}

/// A foreign-key refusal of a create's insert, as the registry reports
/// it.
fn foreign_key(constraint: &'static str) -> AdminWriteError {
    RegistryError::Invariant {
        kind: InvariantKind::ForeignKey,
        constraint: Some(constraint),
    }
    .into()
}

/// Refuses a grant's `resource_constraints` nested to `serde_json`'s
/// recursion limit (128 levels, the object itself the first) or deeper,
/// before anything is written, applied or pending alike: such a value
/// cannot be read back from a plan (the approve's reader, the crate-private
/// `grant_plan::readable_in_plan`) nor from the row once stored (a strict
/// reader's decode error). The admin routes never pass one (they parse a
/// body with the same limit); a library caller can build one. The refusal
/// is the registry's check family, [`RegistryError::Invariant`] with
/// [`InvariantKind::Check`] and no constraint (the bound is the service's,
/// not a `0004` check), 400 `invalid_request` on the wire.
fn check_plan_readable(resource_constraints: &JsonObject) -> Result<(), AdminWriteError> {
    if readable_in_plan(resource_constraints) {
        Ok(())
    } else {
        Err(RegistryError::Invariant {
            kind: InvariantKind::Check,
            constraint: None,
        }
        .into())
    }
}

/// Refuses a grant's `resource_constraints`, or a service identity's
/// `max_resource_constraints`, with a member that is not a list of strings
/// ([`constraint_schema::is_constraint_values`]): the exchange's authority
/// read would refuse the stored row. See the module docs of [`super`],
/// "Constraint values". The refusal is [`check_plan_readable`]'s, 400
/// `invalid_request` on the wire.
fn check_constraint_values(constraints: &JsonObject) -> Result<(), AdminWriteError> {
    if constraint_schema::is_constraint_values(constraints) {
        Ok(())
    } else {
        Err(RegistryError::Invariant {
            kind: InvariantKind::Check,
            constraint: None,
        }
        .into())
    }
}

/// The registry's refusal of a time outside its range, as a direct write's
/// encode gives it (`since_epoch` of the registry model).
fn time_out_of_range() -> AdminWriteError {
    RegistryError::from(sqlx::Error::Encode("timestamp out of range".into())).into()
}

/// The grant an update of `before` to `changes` leaves: the new mutable
/// members, and the rest, both lists included, as stored.
fn updated_grant(before: &ServiceGrant, changes: &ServiceGrantChanges) -> NewServiceGrant {
    NewServiceGrant {
        id: before.id.clone(),
        tenant_id: before.tenant_id.clone(),
        name: changes.name.clone(),
        actor_principal_id: before.actor_principal_id.clone(),
        target_service_id: before.target_service_id.clone(),
        mode: before.mode,
        scopes: changes.scopes.clone(),
        default_scopes: changes.default_scopes.clone(),
        resource_constraints: changes.resource_constraints.clone(),
        max_ttl: changes.max_ttl,
        valid_until: changes.valid_until,
        status: changes.status,
        activation_state: changes.activation_state,
        allowed_binding_ids: before.allowed_binding_ids.clone(),
        resource_server_ids: before.resource_server_ids.clone(),
    }
}

/// The size bound on the answer of the approve of a queued grant create or
/// update ([`check_answer_at`]), which writes `resource_constraints`: they
/// are measured as the row will read them back, through `jsonb`
/// (`read_back_jsonb`).
async fn check_grant_answer(
    transaction: &mut Transaction<'_, Postgres>,
    grant: &NewServiceGrant,
    revision: i64,
) -> Result<(), AdminWriteError> {
    let resource_constraints =
        registry::read_back_jsonb(&mut **transaction, &grant.resource_constraints).await?;
    check_answer_at(grant, &resource_constraints, revision)
}

/// The size bound on the answer of the approve of a queued grant write
/// (`check_grant_answer_size`), which leaves `grant` at `revision` with
/// `resource_constraints` as the row reads them. A list addition leaves the
/// stored ones, so passes them as read: converting a stored value through
/// `jsonb` again could measure it longer than the row answers.
fn check_answer_at(
    grant: &NewServiceGrant,
    resource_constraints: &JsonObject,
    revision: i64,
) -> Result<(), AdminWriteError> {
    let valid_until = grant
        .valid_until
        .map(|at| microseconds_since_epoch(at).ok_or_else(time_out_of_range))
        .transpose()?;
    check_grant_answer_size(&RenderedGrant {
        id: &grant.id,
        tenant_id: &grant.tenant_id,
        name: &grant.name,
        actor_principal_id: &grant.actor_principal_id,
        target_service_id: grant.target_service_id.as_deref(),
        mode: grant.mode.as_str(),
        scopes: &grant.scopes,
        default_scopes: grant.default_scopes.as_deref(),
        resource_constraints,
        max_ttl: grant.max_ttl,
        valid_until,
        status: grant.status.as_str(),
        activation_state: grant.activation_state.as_str(),
        allowed_binding_ids: &grant.allowed_binding_ids,
        resource_server_ids: &grant.resource_server_ids,
        revision,
    })?;
    Ok(())
}

/// The size bound of a queued grant write's answer ([`check_answer_at`]),
/// on the grant `row` a widening write applied at once answers, as the
/// registry read it back: a direct create (a dormant one included), a
/// widening update, a list addition. Over the bound is the same refusal as
/// the queued write's request ([`RegistryError::Invariant`] with
/// [`InvariantKind::Check`] and no constraint), after the registry writer
/// and the database checked the rest, and the savepoint takes the write
/// back: nothing is written. A fail-safe write is never measured: a
/// disable-only update, the short disable, a list removal, a delete.
fn check_applied_answer(row: &ServiceGrant) -> Result<(), AdminWriteError> {
    check_answer_at(&stored_grant(row), &row.resource_constraints, row.revision)
}

/// The members of a grant that a create or an update writes and that a
/// `0004` check (or the `0003` scope domain) refuses alone, whatever the
/// stored rows: [`check_grant_values`] reads them.
struct GrantValues<'a> {
    name: &'a str,
    mode: GrantMode,
    scopes: &'a [String],
    default_scopes: Option<&'a [String]>,
    max_ttl: i32,
    status: Status,
    activation_state: ActivationState,
}

impl<'a> GrantValues<'a> {
    /// The values of a create.
    fn of_create(new: &'a GrantCreate) -> Self {
        Self {
            name: &new.name,
            mode: new.mode,
            scopes: &new.scopes,
            default_scopes: new.default_scopes.as_deref(),
            max_ttl: new.max_ttl,
            status: new.status,
            activation_state: new.activation_state,
        }
    }

    /// The values an update of `before` to `changes` leaves: the stored
    /// mode, the new mutable members.
    fn of_update(before: &ServiceGrant, changes: &'a ServiceGrantChanges) -> Self {
        Self {
            name: &changes.name,
            mode: before.mode,
            scopes: &changes.scopes,
            default_scopes: changes.default_scopes.as_deref(),
            max_ttl: changes.max_ttl,
            status: changes.status,
            activation_state: changes.activation_state,
        }
    }
}

/// The refusal of the `0004` check (or the `0003` domain check)
/// `constraint`, as the registry reports it: [`RegistryError::Invariant`]
/// with [`InvariantKind::Check`], 400 `invalid_request` on the wire.
fn check_refusal(constraint: &'static str) -> AdminWriteError {
    RegistryError::Invariant {
        kind: InvariantKind::Check,
        constraint: Some(constraint),
    }
    .into()
}

/// The checks of the grant row a create or a widening update would write
/// that the database applies to the caller's values alone, as reads, with
/// the constraint names the insert or update would give, in this order:
/// the name (not empty, `service_grant_name_check`; no space or control
/// character, `[[:space:][:cntrl:]]` under the `"C"` collation, the C1
/// controls included, `service_grant_name_no_space_check`; at most 2048
/// bytes, `service_grant_name_octet_length_check`); every scope, then
/// every default scope, a `scope-token` (`skyoauth_scope_list_check`);
/// `max_ttl` from 1 to 300 (`service_grant_max_ttl_check`);
/// `requires_reapproval` exactly for an impersonation grant
/// (`service_grant_activation_mode_check`); an impersonation grant
/// disabled (`service_grant_impersonation_disabled_check`); default scopes
/// absent, or not empty and each one of the scopes
/// (`service_grant_default_scopes_check`). Each refusal is
/// [`check_refusal`]'s. A grant write runs them before the gate, so a
/// request no approve could apply is never queued and is refused the same
/// with the gate on as with it off.
fn check_grant_values(values: &GrantValues<'_>) -> Result<(), AdminWriteError> {
    let name = values.name;
    let constraint = if name.is_empty() {
        "service_grant_name_check"
    } else if name.chars().any(|c| c == ' ' || c.is_control()) {
        "service_grant_name_no_space_check"
    } else if name.len() > 2048 {
        "service_grant_name_octet_length_check"
    } else if !values
        .scopes
        .iter()
        .chain(values.default_scopes.unwrap_or_default())
        .all(|scope| is_scope_token(scope))
    {
        "skyoauth_scope_list_check"
    } else if !(1..=300).contains(&values.max_ttl) {
        "service_grant_max_ttl_check"
    } else if (values.activation_state == ActivationState::RequiresReapproval)
        != (values.mode == GrantMode::Impersonation)
    {
        "service_grant_activation_mode_check"
    } else if values.mode == GrantMode::Impersonation && values.status != Status::Disabled {
        "service_grant_impersonation_disabled_check"
    } else if values.default_scopes.is_some_and(|defaults| {
        defaults.is_empty() || !defaults.iter().all(|scope| values.scopes.contains(scope))
    }) {
        "service_grant_default_scopes_check"
    } else {
        return Ok(());
    };
    Err(check_refusal(constraint))
}

/// The checks of a grant create's input that the database applies to the
/// caller's values alone, before the gate (see [`check_grant_values`]):
/// first [`check_grant_values`]'s; then the actor's and the target's IDs at
/// most 255 bytes (`service_grant_actor_principal_id_octet_length_check`,
/// `service_grant_target_service_id_octet_length_check`; the pending reads
/// would answer a longer one as a missing row, the foreign key's 409); a
/// target exactly for a mode other than `direct`
/// (`service_grant_target_mode_check`); each binding's, then each
/// audience's ID at most 255 bytes
/// (`service_grant_binding_binding_id_octet_length_check`,
/// `service_grant_resource_server_server_id_octet_length_check`), each a
/// [`check_refusal`]; then a binding, then an audience, named twice: the
/// list row's primary key (`service_grant_binding_pkey`,
/// `service_grant_resource_server_pkey`, [`RegistryError::AlreadyExists`],
/// 409 `conflict`), as the insert gives it.
fn check_grant_create_values(new: &GrantCreate) -> Result<(), AdminWriteError> {
    check_grant_values(&GrantValues::of_create(new))?;
    let long = |id: &str| id.len() > MAX_MEMBER_ID_BYTES;
    let constraint = if long(&new.actor_principal_id) {
        "service_grant_actor_principal_id_octet_length_check"
    } else if new.target_service_id.as_deref().is_some_and(long) {
        "service_grant_target_service_id_octet_length_check"
    } else if new.target_service_id.is_none() != (new.mode == GrantMode::Direct) {
        "service_grant_target_mode_check"
    } else if new.allowed_binding_ids.iter().any(|id| long(id)) {
        "service_grant_binding_binding_id_octet_length_check"
    } else if new.resource_server_ids.iter().any(|id| long(id)) {
        "service_grant_resource_server_server_id_octet_length_check"
    } else {
        let twice = |ids: &[String]| {
            let mut sorted: Vec<&String> = ids.iter().collect();
            sorted.sort_unstable();
            sorted.windows(2).any(|pair| pair[0] == pair[1])
        };
        let constraint = if twice(&new.allowed_binding_ids) {
            "service_grant_binding_pkey"
        } else if twice(&new.resource_server_ids) {
            "service_grant_resource_server_pkey"
        } else {
            return Ok(());
        };
        return Err(RegistryError::AlreadyExists { constraint }.into());
    };
    Err(check_refusal(constraint))
}

/// Steps 6 and 7 of a pending grant create
/// (`docs/proposals/workload-admin-routes.md`, "The pending path"), after
/// the tenant row, and the same reads again at its approve: as reads, the
/// checks the insert leaves to the database, with the locks of the
/// `0005` order (tables by name, rows by key), the tenant row already held
/// `FOR SHARE`:
///
/// 1. the assignments of `resource_server_ids` in the tenant `FOR SHARE`,
///    one statement: a missing one is the foreign key
///    `service_grant_resource_server_assignment_fkey`, a disabled one the
///    `0010` guard's [`InvariantKind::AssignmentActive`]
///    (`service_grant_resource_server_assignment_active`). The mode is the
///    order's intent, not a guard: the approve reads them again and the
///    insert's `0010` guard locks them again, so a weaker mode changes when
///    an assignment disable waits, not the outcome (no test pins it);
/// 2. the actor, without a lock: no workload principal of the tenant is the
///    foreign key `service_grant_actor_principal_id_fkey`; the target, a
///    service identity of the tenant (`service_grant_target_service_id_fkey`
///    otherwise; its existence only, without a lock and without decoding a
///    member, so a stored `max_resource_constraints` too deep to decode
///    refuses no delegation), and its service principal, `FOR SHARE` at the
///    approve (`approve`), without a lock at the request;
/// 3. the bindings of `allowed_binding_ids` in the tenant `FOR SHARE`, one
///    statement: one that is missing, or not the actor's, is the foreign key
///    `service_grant_binding_binding_id_fkey` (the composite key of `0004`);
/// 4. the resource servers of `resource_server_ids`, `FOR SHARE` at the
///    approve, without a lock at the request.
///
/// Returns the stored rows the plan carries. A write that waits for a lock
/// here holds only the operator rows, the policy row (a request), the
/// operation row (an approve) and the tenant row.
pub(crate) async fn check_grant_references(
    transaction: &mut Transaction<'_, Postgres>,
    names: &GrantNames<'_>,
    approve: bool,
) -> Result<GrantReferences, AdminWriteError> {
    let tenant_id = names.tenant_id;
    let assignments: Vec<(String, String)> = sqlx::query_as(GRANT_ASSIGNMENTS)
        .bind(tenant_id)
        .bind(names.resource_server_ids)
        .fetch_all(&mut **transaction)
        .await?;
    for server_id in names.resource_server_ids {
        match assignments.iter().find(|(id, _)| id == server_id) {
            None => return Err(foreign_key("service_grant_resource_server_assignment_fkey")),
            Some((_, status)) if status != Status::Enabled.as_str() => {
                return Err(RegistryError::Invariant {
                    kind: InvariantKind::AssignmentActive,
                    constraint: Some("service_grant_resource_server_assignment_active"),
                }
                .into());
            }
            Some(_) => {}
        }
    }
    match registry::get_principal(&mut **transaction, tenant_id, names.actor_principal_id).await {
        Ok(actor) if actor.kind == PrincipalKind::Workload => {}
        Ok(_) | Err(RegistryError::NotFound) => {
            return Err(foreign_key("service_grant_actor_principal_id_fkey"));
        }
        Err(err) => return Err(err.into()),
    }
    let service_principal = match names.target_service_id {
        None => None,
        Some(target) => {
            const TARGET: &str = "service_grant_target_service_id_fkey";
            // Its existence alone, by ID in the tenant: no member of the
            // identity is the plan's, so a stored `max_resource_constraints`
            // that no strict reader decodes refuses nothing here.
            let exists: bool = sqlx::query_scalar(TARGET_EXISTS)
                .bind(tenant_id)
                .bind(target)
                .fetch_one(&mut **transaction)
                .await?;
            if !exists {
                return Err(foreign_key(TARGET));
            }
            let principal = if approve {
                registry::lock_principal_shared(&mut **transaction, tenant_id, target).await
            } else {
                registry::get_principal(&mut **transaction, tenant_id, target).await
            };
            match principal {
                Ok(principal) if principal.kind == PrincipalKind::Service => Some(principal),
                Ok(_) | Err(RegistryError::NotFound) => return Err(foreign_key(TARGET)),
                Err(err) => return Err(err.into()),
            }
        }
    };
    let bindings = registry::lock_principal_bindings_shared(
        &mut **transaction,
        tenant_id,
        names.allowed_binding_ids,
    )
    .await?;
    for binding_id in names.allowed_binding_ids {
        let found = bindings.iter().find(|binding| &binding.id == binding_id);
        if found.is_none_or(|binding| binding.workload_principal_id != names.actor_principal_id) {
            return Err(foreign_key("service_grant_binding_binding_id_fkey"));
        }
    }
    let resource_servers =
        registry::read_resource_servers(&mut **transaction, names.resource_server_ids, approve)
            .await?;
    // A request only: an assignment whose resource server a restore lost
    // would queue a plan short of it, which no approve can read. The approve
    // compares each server with its plan.
    if !approve {
        check_servers_there(&resource_servers, names.resource_server_ids)?;
    }
    Ok(GrantReferences {
        bindings,
        resource_servers,
        service_principal,
    })
}

/// The insert of a grant create, applied at once or at the approve of a
/// `service_grant_create`: the registry's insert of `new` (in its
/// tenant), and its `service_grant.create` event, unstamped (the requester
/// as actor). Authorizes, gates and appends nothing: the direct write and
/// the approve do.
pub(crate) async fn apply_grant_create(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    new: &NewServiceGrant,
) -> Result<(ServiceGrant, UnstampedEvent), AdminWriteError> {
    check_constraint_values(&new.resource_constraints)?;
    let row = registry::create_service_grant(&mut **transaction, new).await?;
    let event = grant_event(requester, GRANT.create, &row, None, Some(row.revision));
    Ok((row, event))
}

/// The compare-and-set of a grant update, applied at once or at the
/// approve of a `service_grant_update`: `changes` written to the grant
/// `before` at `expected_revision`, and its event, unstamped:
/// `service_grant.enable` or `.disable` when `changed` (the members that
/// differ from `before`) is the status alone, else `service_grant.update`.
pub(crate) async fn apply_grant_update(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    (before, expected_revision): (&ServiceGrant, i64),
    changes: &ServiceGrantChanges,
    changed: &[&str],
) -> Result<(ServiceGrant, UnstampedEvent), AdminWriteError> {
    let disable_only = status_only(changed) && changes.status == Status::Disabled;
    if !disable_only {
        check_constraint_values(&changes.resource_constraints)?;
    }
    let row = registry::update_service_grant(
        &mut **transaction,
        &before.tenant_id,
        &before.id,
        expected_revision,
        changes,
    )
    .await?;
    let action = GRANT.of_update(status_only(changed), before.status, row.status);
    let event = grant_event(
        requester,
        action,
        &row,
        Some(expected_revision),
        Some(row.revision),
    );
    Ok((row, event))
}

/// The delete of the grant `before` at `expected_revision`, applied at once
/// or at the approve of a `service_grant_delete`, and its
/// `service_grant.delete` event, unstamped, with the expected revision as
/// the previous one and no new revision.
pub(crate) async fn apply_grant_delete(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    before: &ServiceGrant,
    expected_revision: i64,
) -> Result<UnstampedEvent, AdminWriteError> {
    registry::delete_service_grant(
        &mut **transaction,
        &before.tenant_id,
        &before.id,
        expected_revision,
    )
    .await?;
    Ok(grant_event(
        requester,
        GRANT_DELETE,
        before,
        Some(expected_revision),
        None,
    ))
}

/// The event of a grant write on `grant`, in its tenant, by `requester`.
fn grant_event(
    requester: &Requester,
    action: &'static str,
    grant: &ServiceGrant,
    previous_revision: Option<i64>,
    new_revision: Option<i64>,
) -> UnstampedEvent {
    UnstampedEvent {
        tenant_id: Some(grant.tenant_id.clone()),
        actor: AuditActor::Operator(requester.admin_id.clone()),
        action,
        object_id: grant.id.clone(),
        previous_revision,
        new_revision,
    }
}

/// The grant `id` of `tenant_id` locked at `expected_revision`, at the
/// approve of a `service_grant_update` (`lock` [`GrantLock::NoKeyUpdate`],
/// the mode of the compare-and-set that follows) or a
/// `service_grant_delete` ([`GrantLock::Update`], the delete's mode), after
/// the tenant row; then the row itself, read strictly
/// ([`registry::get_service_grant`]). None is [`RegistryError::NotFound`],
/// another revision [`RegistryError::StaleRevision`].
///
/// The mode is the lock order's intent (the mode the write that follows
/// takes), not a guard: that compare-and-set or delete at
/// `expected_revision` refuses a grant moved after this read whatever the
/// mode, so a weaker one gives the same outcome. The tests pin the revision
/// check and that this lock follows the tenant row, not the mode.
pub(crate) async fn lock_grant(
    transaction: &mut Transaction<'_, Postgres>,
    (tenant_id, id, expected_revision): (&str, &str, i64),
    lock: GrantLock,
) -> Result<ServiceGrant, AdminWriteError> {
    let statement = match lock {
        GrantLock::NoKeyUpdate => {
            "SELECT revision FROM service_grant WHERE tenant_id = $1 AND id = $2 \
             FOR NO KEY UPDATE"
        }
        GrantLock::Update => {
            "SELECT revision FROM service_grant WHERE tenant_id = $1 AND id = $2 FOR UPDATE"
        }
    };
    let revision: Option<i64> = sqlx::query_scalar(statement)
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(&mut **transaction)
        .await?;
    check_revision(revision.ok_or(RegistryError::NotFound)?, expected_revision)?;
    Ok(registry::get_service_grant(&mut **transaction, tenant_id, id).await?)
}

/// The mode [`lock_grant`] takes: a closed set, so that it runs one of two
/// fixed statements.
#[derive(Clone, Copy)]
pub(crate) enum GrantLock {
    NoKeyUpdate,
    Update,
}

/// Replaces the mutable columns of the grant `id` of `tenant_id` at
/// `expected_revision` with `changes`, and appends `service_grant.update`,
/// or `.enable` or `.disable` for a status-only change, in the tenant.
/// Another tenant's grant is `NotFound`. Its actor, target, mode, bindings
/// and audiences are unchanged.
///
/// A disable-only update (`status` disabled and every other mutable column
/// as stored, the `jsonb` ones under `jsonb` equality) applies directly
/// with outcome `success`, also in a disabled tenant (D3: "Applied
/// directly: disable-only updates"). Every other update, an enable and a
/// write that changes nothing included, is widening (D3: "any grant update
/// that is not disable-only") and takes the gate's steps as
/// [`create_service_grant`] does, after the stored row is read, and needs
/// an enabled tenant. An impersonation grant is never updated (`0009`):
/// the registry's [`RegistryError::Guard`], checked on the stored row
/// before the gate, so it writes nothing whatever the mode.
///
/// Pending, after the tenant row: a `service_grant_update` operation of the
/// tenant at `expected_revision`, whose plan holds the grant's ID, the
/// eight new mutable members, `changed` (the members that differ from the
/// stored row, by the same comparison, sorted byte-wise) and `prior` (their
/// stored values) (`UpdateGrantPlan`). A `valid_until` outside the
/// registry's range is the direct write's encode error. A
/// `resource_constraints` nested 128 levels or deeper is refused after the
/// stored row's checks, before the classification and the gate (the
/// crate-private `check_plan_readable`). A widening update then meets, before
/// the gate, the checks the database applies to its values alone
/// (`check_grant_values`: the name, the scopes, `max_ttl`, the activation
/// state the stored mode needs), so that one no approve could apply is
/// never queued; a disable-only update is not checked (the database checks
/// it as it applies). An update whose approve would
/// answer the grant, lists included and `resource_constraints` as `jsonb`
/// reads them back, over the operation size bound is the registry's check
/// refusal before anything is written; a widening update applied at once
/// is held to the same bound on the grant it answers, after the
/// compare-and-set, with the same refusal, the savepoint taking the write
/// back. A disable-only update is never measured: it is the fail-safe
/// write.
pub async fn update_service_grant(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    (tenant_id, id, expected_revision): (&str, &str, i64),
    changes: &ServiceGrantChanges,
    acknowledge_widening: bool,
) -> Result<Gated<Audited<ServiceGrant>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let gated = gated_trust_admin(transaction, request, tenant_id).await?;
        let before = registry::get_service_grant(&mut **transaction, tenant_id, id).await?;
        check_revision(before.revision, expected_revision)?;
        if before.mode == GrantMode::Impersonation {
            return Err(RegistryError::Guard.into());
        }
        check_plan_readable(&changes.resource_constraints)?;
        let target = (tenant_id, id, expected_revision);
        let (changed, json_equal) = grant_changes(transaction, target, &before, changes).await?;
        let disable_only = status_only(&changed) && changes.status == Status::Disabled;
        let outcome = if disable_only {
            OUTCOME_SUCCESS
        } else {
            check_grant_values(&GrantValues::of_update(&before, changes))?;
            check_constraint_values(&changes.resource_constraints)?;
            match widening_mode(transaction, acknowledge_widening, gated.security_admin()).await? {
                Mode::Apply(outcome) => outcome,
                Mode::Pending => {
                    check_tenant(transaction, tenant_id, false).await?;
                    let credential_id = &gated.requester.credential_id;
                    let plan = UpdateGrantPlan::new(credential_id, &before, changes, json_equal)
                        .ok_or_else(time_out_of_range)?;
                    let after = updated_grant(&before, changes);
                    let revision = expected_revision.saturating_add(1);
                    check_grant_answer(transaction, &after, revision).await?;
                    let kind = (OperationKind::ServiceGrantUpdate, Some(tenant_id));
                    let plan = plan.to_plan();
                    let pending = request_pending(
                        transaction,
                        request,
                        &gated.requester,
                        kind,
                        expected_revision,
                        plan,
                    )
                    .await?;
                    return Ok(Gated::Pending(pending));
                }
            }
        };
        check_tenant(transaction, tenant_id, disable_only).await?;
        let (row, event) = apply_grant_update(
            transaction,
            &gated.requester,
            (&before, expected_revision),
            changes,
            &changed,
        )
        .await?;
        if !disable_only {
            check_applied_answer(&row)?;
        }
        let event = append_applied_event(transaction, request, event, outcome).await?;
        Ok(Gated::Applied(Audited { row, event }))
    })
    .await
}

/// Disables the grant `id` of `tenant_id` at `expected_revision`, writing
/// only its `status` and `revision`, and appends `service_grant.disable` in
/// the tenant with outcome `success`: a soft disable is fail-safe and not
/// widening (ADR-008 item 3; D3), so it is never gated and applies in a
/// disabled tenant too. Another tenant's grant is `NotFound`; an
/// impersonation grant, never updated (`0009`), is the registry's
/// [`RegistryError::Guard`]. The stored row and the answer are read with
/// `resource_constraints` rendered ([`Rendered`]), as for
/// [`disable_resource_server`].
pub async fn disable_service_grant(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
) -> Result<Audited<Rendered<ServiceGrant>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = trust_admin(transaction, request, tenant_id).await?;
        let before =
            registry::get_service_grant_rendered(&mut **transaction, tenant_id, id).await?;
        check_revision(before.row.revision, expected_revision)?;
        check_tenant(transaction, tenant_id, true).await?;
        disable_status(
            transaction,
            DisableTable::ServiceGrant,
            id,
            expected_revision,
        )
        .await?;
        let row = registry::get_service_grant_rendered(&mut **transaction, tenant_id, id).await?;
        let change = changed(
            GRANT.disable,
            Some(tenant_id),
            &row.row.id,
            expected_revision,
            row.row.revision,
        );
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

/// Hard-deletes the grant `id` of `tenant_id` at `expected_revision` with
/// its binding and audience rows, and appends `service_grant.delete` in the
/// tenant, with the expected revision as the previous one and no new
/// revision; the returned row is the grant as it was. Another tenant's
/// grant is `NotFound`.
///
/// Only a disabled grant that is not an impersonation grant (ADR-008 item 3
/// and its errata; the `0006` guard): another is the registry's
/// [`RegistryError::Guard`], checked on the stored row before the gate, so
/// it writes nothing whatever the mode. Nothing in the schema references a
/// grant but its own list rows and the `0017` policy snapshots (inferred:
/// no approval or audit-required record names a grant in M1a). A grant that
/// a `policy_revision` row names has issued and is disable-only: its delete
/// is [`RegistryError::Guard`] (409 `conflict`), checked after the tenant and
/// before anything is queued, so it writes nothing. A snapshot written after
/// a pending delete's request is refused at its approve (409
/// `not_approvable`); one written after an applied delete's check makes the
/// `DELETE` fail on `policy_revision_grant_id_fkey` (409 `conflict`).
/// A widening
/// write (D3: "DELETE of a disabled, unreferenced binding or grant"), gated
/// as [`create_service_grant`] is, and refused in a disabled tenant, as
/// every write that is not disable-only.
///
/// Pending, after the tenant row: a `service_grant_delete` operation of the
/// tenant at `expected_revision`, whose plan holds the grant's ID and the
/// stored grant (`DeleteGrantPlan`), so the approver sees what goes. The
/// stored grant is read strictly ([`registry::get_service_grant`]), applied
/// or pending, not through a rendering read that would print an unreadable
/// member as `null`: the approver must see the whole grant that goes. A
/// row the strict read cannot return (a `resource_constraints` nested
/// beyond `serde_json`'s recursion limit, or holding a number beyond `f64`
/// range) fails the delete before the gate, writing nothing. Such a row is
/// reachable only by direct registry writes: creation caps the depth (the
/// admin routes parse a body with that same limit). The incident path for
/// it is the short disable ([`disable_service_grant`], which writes only
/// `status` and `revision` and reads the grant rendered, so it applies);
/// the runtime selection already fails closed on such a grant. The delete
/// stays refused, as does [`update_service_grant`] (also a strict read),
/// until the stored member is rewritten outside the admin writes. A grant
/// enabled since the request is the approve's `not_approvable`.
pub async fn delete_service_grant(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    (tenant_id, id, expected_revision): (&str, &str, i64),
    acknowledge_widening: bool,
) -> Result<Gated<Audited<ServiceGrant>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let gated = gated_trust_admin(transaction, request, tenant_id).await?;
        let before = registry::get_service_grant(&mut **transaction, tenant_id, id).await?;
        check_revision(before.revision, expected_revision)?;
        check_deletable(&before)?;
        let mode = widening_mode(transaction, acknowledge_widening, gated.security_admin()).await?;
        check_tenant(transaction, tenant_id, false).await?;
        check_no_policy_snapshot(transaction, tenant_id, id).await?;
        let outcome = match mode {
            Mode::Apply(outcome) => outcome,
            Mode::Pending => {
                let plan = DeleteGrantPlan::new(&gated.requester.credential_id, &before)
                    .ok_or_else(time_out_of_range)?;
                let kind = (OperationKind::ServiceGrantDelete, Some(tenant_id));
                let plan = plan.to_plan();
                let pending = request_pending(
                    transaction,
                    request,
                    &gated.requester,
                    kind,
                    expected_revision,
                    plan,
                )
                .await?;
                return Ok(Gated::Pending(pending));
            }
        };
        let event =
            apply_grant_delete(transaction, &gated.requester, &before, expected_revision).await?;
        let event = append_applied_event(transaction, request, event, outcome).await?;
        Ok(Gated::Applied(Audited { row: before, event }))
    })
    .await
}

/// The guards of a grant delete on the stored row `grant`: only a disabled
/// grant that is not an impersonation grant (the `0006` guard), another
/// being the registry's [`RegistryError::Guard`]. Shared with the approve of
/// a `service_grant_delete`.
pub(crate) fn check_deletable(grant: &ServiceGrant) -> Result<(), AdminWriteError> {
    if grant.status != Status::Disabled || grant.mode == GrantMode::Impersonation {
        Err(RegistryError::Guard.into())
    } else {
        Ok(())
    }
}

/// A grant that a `policy_revision` row names has issued and is disable-only
/// (ADR-008, Context): its delete is [`RegistryError::Guard`], read after the
/// tenant check, so that it is not requested as pending either, and again at
/// the approve of a pending delete, under the grant's `FOR UPDATE` lock,
/// which a snapshot's insert waits for. A row written after the unlocked
/// read of an applied delete is refused by `policy_revision_grant_id_fkey` as
/// the `DELETE` runs.
pub(crate) async fn check_no_policy_snapshot(
    transaction: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    grant_id: &str,
) -> Result<(), AdminWriteError> {
    let named: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM policy_revision \
         WHERE tenant_id = $1 AND grant_id = $2)",
    )
    .bind(tenant_id)
    .bind(grant_id)
    .fetch_one(&mut **transaction)
    .await?;
    if named {
        Err(RegistryError::Guard.into())
    } else {
        Ok(())
    }
}

/// Step 3 of a grant list-set write (S3c-2): the grant `id` of `tenant_id`
/// read without a lock (another tenant's or none is
/// [`RegistryError::NotFound`]), at `expected_revision`
/// ([`RegistryError::StaleRevision`] otherwise; the list statement's
/// compare-and-set checks it again), and not an impersonation grant, whose
/// list rows never change (`0009`): the registry's [`RegistryError::Guard`],
/// on the stored row and before the gate, so it writes nothing whatever the
/// mode.
///
/// An addition reads the grant strictly ([`registry::get_service_grant`]):
/// a gated widening write, not an incident path, so a stored
/// `resource_constraints` that does not decode refuses it (a
/// [`RegistryError::Other`] decode error, written outside the service
/// only). A removal reads it through [`stored_removal_grant`].
async fn stored_list_grant(
    transaction: &mut Transaction<'_, Postgres>,
    (tenant_id, id, expected_revision): (&str, &str, i64),
) -> Result<ServiceGrant, AdminWriteError> {
    let before = registry::get_service_grant(&mut **transaction, tenant_id, id).await?;
    check_list_grant(&before, expected_revision)?;
    Ok(before)
}

/// [`stored_list_grant`] for a removal, an incident path: the grant is read
/// with `resource_constraints` rendered ([`Rendered`],
/// [`registry::get_service_grant_rendered`]), so a stored value that cannot
/// be rendered does not stop the removal; the checks are the same.
async fn stored_removal_grant(
    transaction: &mut Transaction<'_, Postgres>,
    (tenant_id, id, expected_revision): (&str, &str, i64),
) -> Result<(), AdminWriteError> {
    let before = registry::get_service_grant_rendered(&mut **transaction, tenant_id, id).await?;
    check_list_grant(&before.row, expected_revision)
}

/// The checks of [`stored_list_grant`] on the stored grant `before`.
fn check_list_grant(before: &ServiceGrant, expected_revision: i64) -> Result<(), AdminWriteError> {
    check_revision(before.revision, expected_revision)?;
    if before.mode == GrantMode::Impersonation {
        return Err(RegistryError::Guard.into());
    }
    Ok(())
}

/// Adds the binding `binding_id` to the allowed bindings of the grant
/// `grant_id` of `tenant_id` at `expected_revision`, and appends
/// `service_grant.update` in the tenant; the applied row is the grant at
/// its new revision (one more than `expected_revision`).
///
/// A widening write (D3: "adding an allowed binding to a grant"; the kind
/// `service_grant_binding_add` of `docs/proposals/workload-admin-routes.md`),
/// gated as [`update_service_grant`] is: after the stored grant's checks
/// ([`RegistryError::NotFound`], [`RegistryError::StaleRevision`], an
/// impersonation grant's [`RegistryError::Guard`]) and the list-set bound (a
/// grant that already has [`MAX_LIST_SET_MEMBERS`] bindings is
/// [`AdminWriteError::ListSetFull`]), all before the gate, it takes
/// `acknowledge_widening`, the policy row `FOR SHARE` and the mode. Then the
/// tenant must exist and be enabled, applied or pending. Applied (outcome
/// `success_widening` with `widening_second_approver` off,
/// `success_single_actor` single-actor with a requester who also holds
/// instance `security_admin`): the registry writer and the database check
/// the rest, an ID of at most 255 bytes
/// (`service_grant_binding_binding_id_octet_length_check`, the
/// [`InvariantKind::Check`] refusal), a binding not listed yet
/// (`service_grant_binding_pkey`, [`RegistryError::AlreadyExists`]) and of
/// the grant's tenant and actor
/// (`service_grant_binding_binding_id_fkey`: another tenant's, another
/// actor's or none is [`RegistryError::Invariant`]), in that order (the
/// row's checks and its unique key are checked as the row is inserted, the
/// foreign key at the end of the statement). The binding's status is not checked (a disabled
/// binding authorizes nothing). The stored grant and the answer are read
/// strictly ([`registry::get_service_grant`]): a stored
/// `resource_constraints` that does not decode refuses the addition, unlike
/// the removals.
///
/// Pending, after the tenant row: the same refusals as reads, in the same
/// order (an ID over the column's 255 bytes, `check_member_length`; a
/// binding listed in the stored grant; then the binding locked
/// `FOR SHARE`, the lock order's step for the bindings an addition names,
/// `lock_added_binding`: none, or another actor's, is the foreign key's
/// [`RegistryError::Invariant`]); then a `service_grant_binding_add`
/// operation of the tenant at `expected_revision`, whose plan holds the
/// grant's ID, the binding's ID, the stored grant and the stored binding
/// with its revision (`BindingAddPlan`). An addition whose approve would
/// answer the grant (with the binding, at the next revision, its
/// `resource_constraints` as `jsonb` reads it back) over the operation size
/// bound is the registry's check refusal ([`RegistryError::Invariant`] with
/// [`InvariantKind::Check`] and no constraint) before anything is written.
/// An addition applied at once is held to the same bound on the grant it
/// answers (`check_applied_answer`), after the list statement and the
/// database's checks, with the same refusal: the savepoint takes the
/// statement back.
pub async fn add_service_grant_binding(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    (tenant_id, grant_id, expected_revision): (&str, &str, i64),
    binding_id: &str,
    acknowledge_widening: bool,
) -> Result<Gated<Audited<ServiceGrant>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let gated = gated_trust_admin(transaction, request, tenant_id).await?;
        let target = (tenant_id, grant_id, expected_revision);
        let before = stored_list_grant(transaction, target).await?;
        check_room(before.allowed_binding_ids.len())?;
        let mode = widening_mode(transaction, acknowledge_widening, gated.security_admin()).await?;
        check_tenant(transaction, tenant_id, false).await?;
        let outcome = match mode {
            Mode::Apply(outcome) => outcome,
            Mode::Pending => {
                check_member_length(
                    binding_id,
                    "service_grant_binding_binding_id_octet_length_check",
                )?;
                if before.allowed_binding_ids.iter().any(|id| id == binding_id) {
                    return Err(RegistryError::AlreadyExists {
                        constraint: "service_grant_binding_pkey",
                    }
                    .into());
                }
                let binding = lock_added_binding(transaction, tenant_id, binding_id)
                    .await?
                    .filter(|binding| binding.workload_principal_id == before.actor_principal_id)
                    .ok_or_else(|| foreign_key("service_grant_binding_binding_id_fkey"))?;
                let plan = BindingAddPlan::new(&gated.requester.credential_id, &before, &binding)
                    .ok_or_else(time_out_of_range)?;
                let mut after = stored_grant(&before);
                after.allowed_binding_ids.push(binding.id.clone());
                let revision = expected_revision.saturating_add(1);
                check_answer_at(&after, &after.resource_constraints, revision)?;
                let kind = (OperationKind::ServiceGrantBindingAdd, Some(tenant_id));
                let pending = request_pending(
                    transaction,
                    request,
                    &gated.requester,
                    kind,
                    expected_revision,
                    plan.to_plan(),
                )
                .await?;
                return Ok(Gated::Pending(pending));
            }
        };
        let (row, event) = apply_grant_binding_add(
            transaction,
            &gated.requester,
            (&before, expected_revision),
            binding_id,
        )
        .await?;
        check_applied_answer(&row)?;
        let event = append_applied_event(transaction, request, event, outcome).await?;
        Ok(Gated::Applied(Audited { row, event }))
    })
    .await
}

/// The grant `before` as stored, as the input of a create: every member,
/// both lists included. A list addition's request measures its answer on
/// it ([`check_answer_at`]), with the added member.
fn stored_grant(before: &ServiceGrant) -> NewServiceGrant {
    NewServiceGrant {
        id: before.id.clone(),
        tenant_id: before.tenant_id.clone(),
        name: before.name.clone(),
        actor_principal_id: before.actor_principal_id.clone(),
        target_service_id: before.target_service_id.clone(),
        mode: before.mode,
        scopes: before.scopes.clone(),
        default_scopes: before.default_scopes.clone(),
        resource_constraints: before.resource_constraints.clone(),
        max_ttl: before.max_ttl,
        valid_until: before.valid_until,
        status: before.status,
        activation_state: before.activation_state,
        allowed_binding_ids: before.allowed_binding_ids.clone(),
        resource_server_ids: before.resource_server_ids.clone(),
    }
}

/// The binding `binding_id` of `tenant_id` `FOR SHARE`, read strictly, or
/// none when the tenant has no such binding: the lock a pending binding
/// addition's request takes after the tenant row (so that a binding delete
/// waits for it, or it for the delete), and its approve again, after the
/// tenant row and before the grant (`principal_binding` before
/// `service_grant`, the `0005` order).
pub(crate) async fn lock_added_binding(
    transaction: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    binding_id: &str,
) -> Result<Option<PrincipalBinding>, AdminWriteError> {
    let ids = [binding_id.to_owned()];
    let bindings =
        registry::lock_principal_bindings_shared(&mut **transaction, tenant_id, &ids).await?;
    Ok(bindings.into_iter().next())
}

/// The assignment of `resource_server_id` to `tenant_id` `FOR SHARE` (the
/// mode of the `0010` guard), read strictly, or none when the tenant has no
/// such assignment: the lock a pending audience addition's request takes
/// after the tenant row, and its approve again, after the tenant row and
/// before the grant (`audience_tenant_assignment` before `service_grant`,
/// the `0005` order).
pub(crate) async fn lock_added_assignment(
    transaction: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    resource_server_id: &str,
) -> Result<Option<AudienceTenantAssignment>, AdminWriteError> {
    Ok(registry::lock_audience_tenant_assignment_shared(
        &mut **transaction,
        tenant_id,
        resource_server_id,
    )
    .await?)
}

/// The list statement of a grant binding addition, applied at once or at
/// the approve of a `service_grant_binding_add`: `binding_id` added to the
/// grant `before` at `expected_revision` by the registry's compare-and-set,
/// the grant read again strictly ([`registry::get_service_grant`]), and its
/// `service_grant.update` event, unstamped. Authorizes, gates and appends
/// nothing: the direct write and the approve do.
pub(crate) async fn apply_grant_binding_add(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    (before, expected_revision): (&ServiceGrant, i64),
    binding_id: &str,
) -> Result<(ServiceGrant, UnstampedEvent), AdminWriteError> {
    let revision = registry::add_service_grant_binding(
        &mut **transaction,
        &before.tenant_id,
        &before.id,
        expected_revision,
        binding_id,
    )
    .await?;
    let row =
        registry::get_service_grant(&mut **transaction, &before.tenant_id, &before.id).await?;
    let event = grant_event(
        requester,
        GRANT.update,
        &row,
        Some(expected_revision),
        Some(revision),
    );
    Ok((row, event))
}

/// The list statement of a grant audience addition, applied at once or at
/// the approve of a `service_grant_audience_add`, as
/// [`apply_grant_binding_add`]: `resource_server_id` added to the grant
/// `before` at `expected_revision`, the grant read again strictly, and its
/// `service_grant.update` event, unstamped.
pub(crate) async fn apply_grant_audience_add(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    (before, expected_revision): (&ServiceGrant, i64),
    resource_server_id: &str,
) -> Result<(ServiceGrant, UnstampedEvent), AdminWriteError> {
    let revision = registry::add_service_grant_resource_server(
        &mut **transaction,
        &before.tenant_id,
        &before.id,
        expected_revision,
        resource_server_id,
    )
    .await?;
    check_added_server(transaction, resource_server_id).await?;
    let row =
        registry::get_service_grant(&mut **transaction, &before.tenant_id, &before.id).await?;
    let event = grant_event(
        requester,
        GRANT.update,
        &row,
        Some(expected_revision),
        Some(revision),
    );
    Ok((row, event))
}

/// Removes the binding `binding_id` from the allowed bindings of the grant
/// `grant_id` of `tenant_id` at `expected_revision`, and appends
/// `service_grant.update` in the tenant with outcome `success`; the
/// returned row is the grant at its new revision.
///
/// A list removal only narrows (D3: "applied directly"), so it takes no gate
/// step, applies in a disabled tenant too (it still locks the tenant row
/// `FOR SHARE`, as every write in a tenant), and needs no list-set bound.
/// The stored grant is checked first as for [`add_service_grant_binding`]
/// (an impersonation grant is [`RegistryError::Guard`]); a binding not
/// listed is [`RegistryError::NotFound`]. The grant's last binding is
/// removed here, but the deferred `0004` check (`service_grant_binding_keeps_one`)
/// refuses the caller's commit with `SK001`, which
/// [`RegistryError::from`] maps to [`RegistryError::Guard`] (409 `conflict`
/// at commit), unless a binding is added in the same transaction first.
///
/// An incident path: the stored grant and the answer are read with
/// `resource_constraints` rendered ([`Rendered`]), as for
/// [`disable_service_grant`], so a stored value that cannot be rendered
/// does not stop the removal (the answer's `rendered` is false); the
/// additions read it strictly.
pub async fn remove_service_grant_binding(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    (tenant_id, grant_id, expected_revision): (&str, &str, i64),
    binding_id: &str,
) -> Result<Audited<Rendered<ServiceGrant>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = trust_admin(transaction, request, tenant_id).await?;
        let target = (tenant_id, grant_id, expected_revision);
        stored_removal_grant(transaction, target).await?;
        check_tenant(transaction, tenant_id, true).await?;
        let revision = registry::remove_service_grant_binding(
            &mut **transaction,
            tenant_id,
            grant_id,
            expected_revision,
            binding_id,
        )
        .await?;
        let row =
            registry::get_service_grant_rendered(&mut **transaction, tenant_id, grant_id).await?;
        let change = changed(
            GRANT.update,
            Some(tenant_id),
            &row.row.id,
            expected_revision,
            revision,
        );
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

/// Adds the audience `resource_server_id` to the grant `grant_id` of
/// `tenant_id` at `expected_revision`, and appends `service_grant.update`
/// in the tenant; the applied row is the grant at its new revision.
///
/// A widening write gated as a grant update (R1, the user, 2026-12-04; the
/// kind `service_grant_audience_add`), with the steps, the order and the
/// outcomes of [`add_service_grant_binding`]: the stored grant's checks and
/// the list-set bound (a grant that already has [`MAX_LIST_SET_MEMBERS`]
/// audiences is [`AdminWriteError::ListSetFull`]) before the gate, then the
/// gate, then an enabled tenant, the grant read strictly as there. Applied,
/// the registry writer and the database check the rest, in this order: an
/// ID of at most 255 bytes
/// (`service_grant_resource_server_server_id_octet_length_check`), not
/// listed yet (`service_grant_resource_server_pkey`,
/// [`RegistryError::AlreadyExists`], also when its assignment has been
/// disabled since), an audience assigned to the tenant
/// (`service_grant_resource_server_assignment_fkey`,
/// [`RegistryError::Invariant`]) by an enabled assignment (the `0010`
/// guard, [`RegistryError::Invariant`] with
/// `service_grant_resource_server_assignment_active`, which locks the
/// assignment `FOR SHARE` until the transaction ends); then the resource
/// server behind the assignment, which no foreign key requires (on a
/// database a restore damaged): missing, it is the assignment's foreign key
/// (`audience_tenant_assignment_resource_server_id_fkey`,
/// [`RegistryError::Invariant`]), as a create's, and the savepoint takes
/// the insert back.
///
/// Pending, after the tenant row: the same refusals as reads, in the same
/// order (an ID over 255 bytes; an audience listed in the stored grant;
/// then the assignment locked
/// `FOR SHARE`, `lock_added_assignment`: none is the foreign key's
/// [`RegistryError::Invariant`], a disabled one the `0010` guard's; then
/// its resource server, missing the assignment's foreign key); then a
/// `service_grant_audience_add` operation of the tenant at
/// `expected_revision`, whose plan holds the grant's ID, the resource
/// server's ID, the stored grant and the stored assignment with its
/// revision (`AudienceAddPlan`), bounded by the grant its approve would
/// answer as [`add_service_grant_binding`]'s is; applied at once, bounded by
/// the grant it answers as that addition is.
pub async fn add_service_grant_resource_server(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    (tenant_id, grant_id, expected_revision): (&str, &str, i64),
    resource_server_id: &str,
    acknowledge_widening: bool,
) -> Result<Gated<Audited<ServiceGrant>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let gated = gated_trust_admin(transaction, request, tenant_id).await?;
        let target = (tenant_id, grant_id, expected_revision);
        let before = stored_list_grant(transaction, target).await?;
        check_room(before.resource_server_ids.len())?;
        let mode = widening_mode(transaction, acknowledge_widening, gated.security_admin()).await?;
        check_tenant(transaction, tenant_id, false).await?;
        let outcome = match mode {
            Mode::Apply(outcome) => outcome,
            Mode::Pending => {
                check_member_length(
                    resource_server_id,
                    "service_grant_resource_server_server_id_octet_length_check",
                )?;
                if before
                    .resource_server_ids
                    .iter()
                    .any(|id| id == resource_server_id)
                {
                    return Err(RegistryError::AlreadyExists {
                        constraint: "service_grant_resource_server_pkey",
                    }
                    .into());
                }
                let assignment = lock_added_assignment(transaction, tenant_id, resource_server_id)
                    .await?
                    .ok_or_else(|| foreign_key("service_grant_resource_server_assignment_fkey"))?;
                check_assignment_active(&assignment)?;
                check_added_server(transaction, resource_server_id).await?;
                let plan =
                    AudienceAddPlan::new(&gated.requester.credential_id, &before, &assignment)
                        .ok_or_else(time_out_of_range)?;
                let mut after = stored_grant(&before);
                after
                    .resource_server_ids
                    .push(assignment.resource_server_id.clone());
                let revision = expected_revision.saturating_add(1);
                check_answer_at(&after, &after.resource_constraints, revision)?;
                let kind = (OperationKind::ServiceGrantAudienceAdd, Some(tenant_id));
                let pending = request_pending(
                    transaction,
                    request,
                    &gated.requester,
                    kind,
                    expected_revision,
                    plan.to_plan(),
                )
                .await?;
                return Ok(Gated::Pending(pending));
            }
        };
        let (row, event) = apply_grant_audience_add(
            transaction,
            &gated.requester,
            (&before, expected_revision),
            resource_server_id,
        )
        .await?;
        check_applied_answer(&row)?;
        let event = append_applied_event(transaction, request, event, outcome).await?;
        Ok(Gated::Applied(Audited { row, event }))
    })
    .await
}

/// The resource server behind the assignment an audience addition names,
/// which the foreign keys do not require (a restore can lose it): checked
/// by ID, whatever its status, reading no column of it
/// (`registry::check_resource_server`), after the assignment's own
/// refusals, as a grant create checks its audiences'. Missing, it is the
/// assignment's foreign key (`audience_tenant_assignment_resource_server_id_fkey`,
/// 409 `conflict`): the pending request queues nothing, and the savepoint of
/// an applied addition or of an approve ([`apply_grant_audience_add`], there
/// 409 `not_approvable`) takes the insert back.
async fn check_added_server(
    transaction: &mut Transaction<'_, Postgres>,
    resource_server_id: &str,
) -> Result<(), AdminWriteError> {
    match registry::check_resource_server(&mut **transaction, resource_server_id).await {
        Err(RegistryError::NotFound) => Err(lost_resource_server()),
        other => other.map_err(AdminWriteError::from),
    }
}

/// The `0004` length check of a list row's member column, as a read: the
/// pending request of a list addition refuses a member ID over 255 bytes
/// as the direct write's insert does, with the registry's
/// [`InvariantKind::Check`] naming `constraint` (400 `invalid_request`).
/// The insert checks the row before its unique key and its foreign key, so
/// this comes before the listed and the stored object's refusals; a
/// member listed in a stored grant is never that long.
fn check_member_length(member: &str, constraint: &'static str) -> Result<(), AdminWriteError> {
    if member.len() <= MAX_MEMBER_ID_BYTES {
        Ok(())
    } else {
        Err(RegistryError::Invariant {
            kind: InvariantKind::Check,
            constraint: Some(constraint),
        }
        .into())
    }
}

/// The `0004` bound of a list row's member ID, in bytes.
const MAX_MEMBER_ID_BYTES: usize = 255;

/// The `0010` guard's refusal of a grant audience whose assignment is not
/// enabled ([`InvariantKind::AssignmentActive`],
/// `service_grant_resource_server_assignment_active`), as a read: the
/// pending request of an audience addition (a grant create's reads,
/// [`check_grant_references`], give the same refusal).
fn check_assignment_active(assignment: &AudienceTenantAssignment) -> Result<(), AdminWriteError> {
    if assignment.status == Status::Enabled {
        Ok(())
    } else {
        Err(RegistryError::Invariant {
            kind: InvariantKind::AssignmentActive,
            constraint: Some("service_grant_resource_server_assignment_active"),
        }
        .into())
    }
}

/// Removes the audience `resource_server_id` from the grant `grant_id` of
/// `tenant_id` at `expected_revision`, and appends `service_grant.update`
/// in the tenant with outcome `success`; the returned row is the grant at
/// its new revision. Applied directly, as [`remove_service_grant_binding`]
/// is (no gate step, a disabled tenant too, no bound), after the same
/// stored grant's checks; an audience not listed is
/// [`RegistryError::NotFound`]. A grant may have no audience left. The
/// stored grant and the answer are read with `resource_constraints`
/// rendered ([`Rendered`]), as for [`remove_service_grant_binding`].
pub async fn remove_service_grant_resource_server(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    (tenant_id, grant_id, expected_revision): (&str, &str, i64),
    resource_server_id: &str,
) -> Result<Audited<Rendered<ServiceGrant>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = trust_admin(transaction, request, tenant_id).await?;
        let target = (tenant_id, grant_id, expected_revision);
        stored_removal_grant(transaction, target).await?;
        check_tenant(transaction, tenant_id, true).await?;
        let revision = registry::remove_service_grant_resource_server(
            &mut **transaction,
            tenant_id,
            grant_id,
            expected_revision,
            resource_server_id,
        )
        .await?;
        let row =
            registry::get_service_grant_rendered(&mut **transaction, tenant_id, grant_id).await?;
        let change = changed(
            GRANT.update,
            Some(tenant_id),
            &row.row.id,
            expected_revision,
            revision,
        );
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

// ---------------------------------------------------------------------------
// Principal bindings: `trust_admin` of the tenant, gated as D3 says (see the
// module docs, "D3 and the grant and binding writes").

/// The `0004` checks of a binding's `name`, with the refusal and the
/// constraint name the insert or update would give, in their order: not
/// empty, no space or control character (`[[:space:][:cntrl:]]` under the
/// `"C"` collation: the ASCII space and Unicode's `Cc` category, the C1
/// controls included), at most 2048 bytes.
fn check_binding_name(name: &str) -> Result<(), AdminWriteError> {
    let constraint = if name.is_empty() {
        "principal_binding_name_check"
    } else if name.chars().any(|c| c == ' ' || c.is_control()) {
        "principal_binding_name_no_space_check"
    } else if name.len() > 2048 {
        "principal_binding_name_octet_length_check"
    } else {
        return Ok(());
    };
    Err(RegistryError::Invariant {
        kind: InvariantKind::Check,
        constraint: Some(constraint),
    }
    .into())
}

/// The `0004` length checks of the two IDs a binding create names, with
/// the constraint names the insert would give: at most 255 bytes each. A
/// pending create reads them by ID, which would answer a longer one as a
/// missing row ([`RegistryError::Invariant`] of a foreign key) where the
/// insert's check comes first.
fn check_binding_reference_ids(new: &BindingCreate) -> Result<(), AdminWriteError> {
    let constraint = if new.trust_source_id.len() > 255 {
        "principal_binding_trust_source_id_octet_length_check"
    } else if new.workload_principal_id.len() > 255 {
        "principal_binding_workload_principal_id_octet_length_check"
    } else {
        return Ok(());
    };
    Err(RegistryError::Invariant {
        kind: InvariantKind::Check,
        constraint: Some(constraint),
    }
    .into())
}

/// Creates a binding of `tenant_id` with a generated ID
/// ([`IdKind::PrincipalBinding`]) and appends `principal_binding.create` in
/// the tenant, or, when the gate says so, queues the create as a pending
/// `principal_binding_create` (S3c-3b of
/// `docs/proposals/workload-admin-routes.md`, "The pending path").
///
/// A widening write (D3: "binding create"), enabled or disabled, as a grant
/// create is: after the authorization, the name's `0004` checks
/// (`check_binding_name`, so that a name no approve could insert is never
/// queued), then `acknowledge_widening`, then the policy row `FOR SHARE` and the mode, so it applies at once only with
/// `widening_second_approver` off (outcome `success_widening`) or
/// single-actor with a requester who also holds instance `security_admin`
/// (`success_single_actor`), and goes pending otherwise. Then the tenant
/// must exist and be enabled, and the policy must hold every predicate its
/// profile requires ([`RegistryError::RequiredPredicate`]), and the two
/// referenced IDs be at most 255 bytes (`check_binding_reference_ids`),
/// before any ID is generated. Applied at once, the source is then read
/// under `FOR KEY SHARE` for the profile's fit (ADR-016 item 4,
/// [`RegistryError::TemplateMisfit`]; `lock_source_and_check_fit`), and
/// the database checks the rest: a source
/// and a workload principal of the same tenant
/// (`principal_binding_trust_source_id_fkey`,
/// `principal_binding_workload_principal_id_fkey`, so another tenant's or a
/// service principal is [`RegistryError::Invariant`]), a name not taken
/// (`principal_binding_tenant_id_name_key`) and the `0004` and `0008`
/// checks. Pending, the request reads the workload principal and the trust
/// source it names (the same refusals, by the same constraint names,
/// before anything is written), and the plan (the crate-private
/// `operation::binding_plan`) carries both, each with its revision, for the
/// approver, who cannot read either; whether the name is taken is the
/// insert's check at the approve.
pub async fn create_principal_binding(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    tenant_id: &str,
    new: &BindingCreate,
    acknowledge_widening: bool,
) -> Result<Gated<Audited<PrincipalBinding>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let gated = gated_trust_admin(transaction, request, tenant_id).await?;
        check_binding_name(&new.name)?;
        let mode = widening_mode(transaction, acknowledge_widening, gated.security_admin()).await?;
        check_tenant(transaction, tenant_id, false).await?;
        validate_claim_match_policy(new.profile, &new.claim_match_policy)?;
        check_binding_reference_ids(new)?;
        let new = NewPrincipalBinding {
            id: request.ids.new_id(IdKind::PrincipalBinding)?,
            tenant_id: tenant_id.into(),
            name: new.name.clone(),
            trust_source_id: new.trust_source_id.clone(),
            profile: new.profile,
            claim_match_policy: new.claim_match_policy.clone(),
            workload_principal_id: new.workload_principal_id.clone(),
            status: new.status,
        };
        let outcome = match mode {
            Mode::Apply(outcome) => outcome,
            Mode::Pending => {
                let names = (
                    tenant_id,
                    new.trust_source_id.as_str(),
                    new.workload_principal_id.as_str(),
                );
                let (principal, source) =
                    check_binding_references(transaction, names, false).await?;
                check_binding_fit(new.profile, &source.source)?;
                let credential_id = &gated.requester.credential_id;
                let plan = CreateBindingPlan::new(credential_id, &new, &source, &principal)
                    .ok_or_else(time_out_of_range)?;
                let kind = (OperationKind::PrincipalBindingCreate, Some(tenant_id));
                let plan = plan.to_plan();
                let pending =
                    request_pending(transaction, request, &gated.requester, kind, 0, plan).await?;
                return Ok(Gated::Pending(pending));
            }
        };
        let (row, event) =
            apply_principal_binding_create(transaction, &gated.requester, &new).await?;
        let event = append_applied_event(transaction, request, event, outcome).await?;
        Ok(Gated::Applied(Audited { row, event }))
    })
    .await
}

/// The stored objects a binding create names, at a pending create's request
/// (`approve` false: read without a lock) and at its approve (`approve`:
/// each `FOR SHARE`), in the `0005` order of their tables: the workload
/// principal `workload_principal_id` of `tenant_id`, then its trust source
/// `trust_source_id`. A principal that is missing or not a workload
/// principal, and a source that is missing, are the insert's foreign-key
/// refusals ([`RegistryError::Invariant`] with
/// `principal_binding_workload_principal_id_fkey` or
/// `principal_binding_trust_source_id_fkey`), as a create applied at once
/// gives them. The source is read as the source reads read it, its
/// `proof_bounds` as the stored text (see the plan's module docs), so a
/// stored value `serde_json` refuses refuses no create.
pub(crate) async fn check_binding_references(
    transaction: &mut Transaction<'_, Postgres>,
    (tenant_id, trust_source_id, workload_principal_id): (&str, &str, &str),
    approve: bool,
) -> Result<(Principal, TrustSourceText), AdminWriteError> {
    let principal = if approve {
        registry::lock_principal_shared(&mut **transaction, tenant_id, workload_principal_id).await
    } else {
        registry::get_principal(&mut **transaction, tenant_id, workload_principal_id).await
    };
    let principal = match principal {
        Ok(principal) if principal.kind == PrincipalKind::Workload => principal,
        Ok(_) | Err(RegistryError::NotFound) => {
            return Err(foreign_key("principal_binding_workload_principal_id_fkey"));
        }
        Err(err) => return Err(err.into()),
    };
    let source = if approve {
        registry::lock_trust_source_text_shared(&mut **transaction, tenant_id, trust_source_id)
            .await
    } else {
        registry::read_trust_source_text(&mut **transaction, tenant_id, trust_source_id).await
    };
    let source = match source {
        Ok(source) => source,
        Err(RegistryError::NotFound) => {
            return Err(foreign_key("principal_binding_trust_source_id_fkey"));
        }
        Err(err) => return Err(err.into()),
    };
    Ok((principal, source))
}

/// Refuses a binding whose `profile` does not fit its `source` (ADR-016
/// item 4; [`template_fits`]).
fn check_binding_fit(profile: BindingProfile, source: &TrustSource) -> Result<(), AdminWriteError> {
    let fits = template_fits(
        profile,
        &source.exact_issuer,
        source.kind,
        source.assertion_profile,
    );
    if fits {
        Ok(())
    } else {
        Err(RegistryError::TemplateMisfit.into())
    }
}

/// Locks the source `trust_source_id` of `tenant_id` `FOR KEY SHARE` and
/// refuses a `profile` that does not fit it ([`check_binding_fit`]): a
/// source update that moves what the fit reads waits for the caller's
/// transaction, and this waits for such an update, then reads the row it
/// wrote. The short disable neither waits nor is waited for. A missing
/// source is the insert's foreign-key refusal
/// (`principal_binding_trust_source_id_fkey`).
async fn lock_source_and_check_fit(
    transaction: &mut Transaction<'_, Postgres>,
    (tenant_id, trust_source_id): (&str, &str),
    profile: BindingProfile,
) -> Result<(), AdminWriteError> {
    let source =
        registry::lock_trust_source_text_key_shared(&mut **transaction, tenant_id, trust_source_id)
            .await;
    match source {
        Ok(source) => check_binding_fit(profile, &source.source),
        Err(RegistryError::NotFound) => Err(foreign_key("principal_binding_trust_source_id_fkey")),
        Err(err) => Err(err.into()),
    }
}

/// The insert of a binding create, applied at once or at the approve of a
/// `principal_binding_create`: `new`, and its event, unstamped.
pub(crate) async fn apply_principal_binding_create(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    new: &NewPrincipalBinding,
) -> Result<(PrincipalBinding, UnstampedEvent), AdminWriteError> {
    lock_source_and_check_fit(
        transaction,
        (&new.tenant_id, &new.trust_source_id),
        new.profile,
    )
    .await?;
    let row = registry::create_principal_binding(&mut **transaction, new).await?;
    let event = binding_event(requester, BINDING.create, &row, None, Some(row.revision));
    Ok((row, event))
}

/// The compare-and-set of a binding update, applied at once or at the
/// approve of a `principal_binding_update`: `changes` written to the binding
/// `before` at `expected_revision`, and its event, unstamped:
/// `principal_binding.enable` or `.disable` when only the status changes,
/// else `principal_binding.update`. The registry writer checks the new
/// policy's required predicates before its statement.
pub(crate) async fn apply_principal_binding_update(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    (before, expected_revision): (&PrincipalBinding, i64),
    changes: &PrincipalBindingChanges,
) -> Result<(PrincipalBinding, UnstampedEvent), AdminWriteError> {
    // A disable always lands, whatever the binding; anything else leaves
    // one that fits its source.
    let disable_only = status_only(&binding_changed_members(before, changes))
        && changes.status == Status::Disabled;
    if !disable_only {
        // Before the fit, as a create and a pending update check them.
        validate_claim_match_policy(changes.profile, &changes.claim_match_policy)?;
        lock_source_and_check_fit(
            transaction,
            (&before.tenant_id, &before.trust_source_id),
            changes.profile,
        )
        .await?;
    }
    let row = registry::update_principal_binding(
        &mut **transaction,
        &before.tenant_id,
        &before.id,
        expected_revision,
        changes,
    )
    .await?;
    let status_only = status_only(&binding_changed_members(before, changes));
    let action = BINDING.of_update(status_only, before.status, row.status);
    let event = binding_event(
        requester,
        action,
        &row,
        Some(expected_revision),
        Some(row.revision),
    );
    Ok((row, event))
}

/// The delete of a binding, applied at once or at the approve of a
/// `principal_binding_delete`, of the binding `before` its caller locked
/// and checked at `expected_revision`, and its event, unstamped, with no
/// new revision.
pub(crate) async fn apply_principal_binding_delete(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    before: &PrincipalBinding,
    expected_revision: i64,
) -> Result<UnstampedEvent, AdminWriteError> {
    registry::delete_principal_binding(
        &mut **transaction,
        &before.tenant_id,
        &before.id,
        expected_revision,
    )
    .await?;
    Ok(binding_event(
        requester,
        BINDING_DELETE,
        before,
        Some(expected_revision),
        None,
    ))
}

/// The event of a binding write on `binding`, in its tenant, by
/// `requester`.
fn binding_event(
    requester: &Requester,
    action: &'static str,
    binding: &PrincipalBinding,
    previous_revision: Option<i64>,
    new_revision: Option<i64>,
) -> UnstampedEvent {
    UnstampedEvent {
        tenant_id: Some(binding.tenant_id.clone()),
        actor: AuditActor::Operator(requester.admin_id.clone()),
        action,
        object_id: binding.id.clone(),
        previous_revision,
        new_revision,
    }
}

/// The guard of a binding delete on the stored row `binding`: only a
/// disabled binding, an enabled one being the registry's
/// [`RegistryError::Guard`] (the `0006` guard's refusal), checked before
/// the gate at the request and on the locked row at the approve.
pub(crate) fn check_binding_deletable(binding: &PrincipalBinding) -> Result<(), AdminWriteError> {
    if binding.status == Status::Disabled {
        Ok(())
    } else {
        Err(RegistryError::Guard.into())
    }
}

/// How [`lock_binding`] locks a binding: `FOR NO KEY UPDATE` before a
/// compare-and-set, `FOR UPDATE` before a delete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BindingLock {
    NoKeyUpdate,
    Update,
}

/// The binding `id` of `tenant_id` locked at `expected_revision` with
/// `lock`, after the tenant row, then read strictly: none is
/// [`RegistryError::NotFound`], another revision
/// [`RegistryError::StaleRevision`] (at an approve, the stale-plan refusals).
pub(crate) async fn lock_binding(
    transaction: &mut Transaction<'_, Postgres>,
    (tenant_id, id, expected_revision): (&str, &str, i64),
    lock: BindingLock,
) -> Result<PrincipalBinding, AdminWriteError> {
    let statement = match lock {
        BindingLock::NoKeyUpdate => {
            "SELECT revision FROM principal_binding WHERE tenant_id = $1 AND id = $2 \
             FOR NO KEY UPDATE"
        }
        BindingLock::Update => {
            "SELECT revision FROM principal_binding WHERE tenant_id = $1 AND id = $2 FOR UPDATE"
        }
    };
    let revision: Option<i64> = sqlx::query_scalar(statement)
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(&mut **transaction)
        .await?;
    check_revision(revision.ok_or(RegistryError::NotFound)?, expected_revision)?;
    Ok(registry::get_principal_binding(&mut **transaction, tenant_id, id).await?)
}

/// Replaces the mutable columns of the binding `id` of `tenant_id` at
/// `expected_revision` with `changes`, and appends
/// `principal_binding.update`, or `.enable` or `.disable` for a status-only
/// change, in the tenant. Another tenant's binding is `NotFound`. Its
/// source and workload principal are immutable and unchanged.
///
/// A disable-only update (`status` disabled, and the name, the profile and
/// the claim match policy as stored) applies directly with outcome
/// `success`, also in a disabled tenant (D3: "binding disable
/// (disable-only update)"). Every other update, an enable and a write that
/// leaves an enabled binding as it is included, is widening (D3: removing an
/// optional predicate widens a binding, ADR-016 item 2): the new name's
/// `0004` checks (`check_binding_name`), then the gate's steps
/// as [`create_principal_binding`] takes them, after the stored row is read, and
/// needs an enabled tenant: applied at once, or pending as a
/// `principal_binding_update` whose plan carries the new members,
/// `changed` and `prior`, the requested policy's required predicates
/// checked at the request before anything is written. The new policy must
/// hold every predicate the new profile requires: the registry writer
/// checks it before its statement ([`RegistryError::RequiredPredicate`]).
/// The policy is a map of strings, so its comparison in Rust is the stored
/// `jsonb`'s.
pub async fn update_principal_binding(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    (tenant_id, id, expected_revision): (&str, &str, i64),
    changes: &PrincipalBindingChanges,
    acknowledge_widening: bool,
) -> Result<Gated<Audited<PrincipalBinding>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let gated = gated_trust_admin(transaction, request, tenant_id).await?;
        let before = registry::get_principal_binding(&mut **transaction, tenant_id, id).await?;
        check_revision(before.revision, expected_revision)?;
        let changed = binding_changed_members(&before, changes);
        let disable_only = status_only(&changed) && changes.status == Status::Disabled;
        let outcome = if disable_only {
            OUTCOME_SUCCESS
        } else {
            check_binding_name(&changes.name)?;
            match widening_mode(transaction, acknowledge_widening, gated.security_admin()).await? {
                Mode::Apply(outcome) => outcome,
                Mode::Pending => {
                    check_tenant(transaction, tenant_id, false).await?;
                    validate_claim_match_policy(changes.profile, &changes.claim_match_policy)?;
                    let source = registry::read_trust_source_text(
                        &mut **transaction,
                        tenant_id,
                        &before.trust_source_id,
                    )
                    .await?;
                    check_binding_fit(changes.profile, &source.source)?;
                    let credential_id = &gated.requester.credential_id;
                    let plan = UpdateBindingPlan::new(credential_id, &before, changes);
                    let kind = (OperationKind::PrincipalBindingUpdate, Some(tenant_id));
                    let plan = plan.to_plan();
                    let pending = request_pending(
                        transaction,
                        request,
                        &gated.requester,
                        kind,
                        expected_revision,
                        plan,
                    )
                    .await?;
                    return Ok(Gated::Pending(pending));
                }
            }
        };
        check_tenant(transaction, tenant_id, disable_only).await?;
        let (row, event) = apply_principal_binding_update(
            transaction,
            &gated.requester,
            (&before, expected_revision),
            changes,
        )
        .await?;
        let event = append_applied_event(transaction, request, event, outcome).await?;
        Ok(Gated::Applied(Audited { row, event }))
    })
    .await
}

/// Disables the binding `id` of `tenant_id` at `expected_revision`, keeping
/// its other columns as stored, and appends `principal_binding.disable` in
/// the tenant with outcome `success`: a soft disable is fail-safe and not
/// widening (ADR-008 item 3; D3), so it is never gated and applies in a
/// disabled tenant too. Another tenant's binding is `NotFound`.
pub async fn disable_principal_binding(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
) -> Result<Audited<PrincipalBinding>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = trust_admin(transaction, request, tenant_id).await?;
        let before = registry::get_principal_binding(&mut **transaction, tenant_id, id).await?;
        check_revision(before.revision, expected_revision)?;
        check_tenant(transaction, tenant_id, true).await?;
        // The stored policy passes the `0008` checks, so the registry
        // writer's predicate check, run again on it, cannot refuse it.
        let changes = PrincipalBindingChanges {
            name: before.name,
            profile: before.profile,
            claim_match_policy: before.claim_match_policy,
            status: Status::Disabled,
        };
        let row = registry::update_principal_binding(
            &mut **transaction,
            tenant_id,
            id,
            expected_revision,
            &changes,
        )
        .await?;
        let change = changed(
            BINDING.disable,
            Some(tenant_id),
            &row.id,
            expected_revision,
            row.revision,
        );
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

/// Hard-deletes the binding `id` of `tenant_id` at `expected_revision`, and
/// appends `principal_binding.delete` in the tenant, with the expected
/// revision as the previous one and no new revision; the returned row is
/// the binding as it was. Another tenant's binding is `NotFound`.
///
/// Only a disabled binding that nothing references (ADR-008 item 3;
/// public-api section 7.1, the `/bindings` row). An enabled one is the
/// registry's [`RegistryError::Guard`] (the `0006` guard), checked on the
/// stored row before the gate, so it writes nothing whatever the mode. A
/// widening write (D3: "DELETE of a disabled, unreferenced binding or
/// grant"), gated as [`create_principal_binding`] is, and refused in a
/// disabled tenant, as every write that is not disable-only. Applied at
/// once: after the tenant row, the binding is locked `FOR UPDATE` at the
/// expected revision and its references are read
/// (`lock_unreferenced_binding`): a referenced binding is
/// [`RegistryError::Guard`] too, writing nothing. Pending: after the tenant
/// row, its references are read without a lock, a referenced binding being
/// the same refusal before anything is written, and the plan carries the
/// stored binding; the approve takes the lock and reads them again.
pub async fn delete_principal_binding(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    (tenant_id, id, expected_revision): (&str, &str, i64),
    acknowledge_widening: bool,
) -> Result<Gated<Audited<PrincipalBinding>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let gated = gated_trust_admin(transaction, request, tenant_id).await?;
        let before = registry::get_principal_binding(&mut **transaction, tenant_id, id).await?;
        check_revision(before.revision, expected_revision)?;
        check_binding_deletable(&before)?;
        let mode = widening_mode(transaction, acknowledge_widening, gated.security_admin()).await?;
        check_tenant(transaction, tenant_id, false).await?;
        let target = (tenant_id, id, expected_revision);
        let outcome = match mode {
            Mode::Apply(outcome) => outcome,
            Mode::Pending => {
                check_unreferenced(transaction, tenant_id, id).await?;
                let plan = DeleteBindingPlan::new(&gated.requester.credential_id, &before);
                let kind = (OperationKind::PrincipalBindingDelete, Some(tenant_id));
                let plan = plan.to_plan();
                let pending = request_pending(
                    transaction,
                    request,
                    &gated.requester,
                    kind,
                    expected_revision,
                    plan,
                )
                .await?;
                return Ok(Gated::Pending(pending));
            }
        };
        let locked = lock_unreferenced_binding(transaction, target).await?;
        let event = apply_principal_binding_delete(
            transaction,
            &gated.requester,
            &locked,
            expected_revision,
        )
        .await?;
        let event = append_applied_event(transaction, request, event, outcome).await?;
        Ok(Gated::Applied(Audited { row: before, event }))
    })
    .await
}

/// The reference check of a binding delete
/// (`docs/proposals/workload-admin-routes.md`, "The binding delete"), for a
/// delete applied at once: the binding `id` of `tenant_id` locked
/// `FOR UPDATE` at `expected_revision` ([`lock_binding`]: none is
/// [`RegistryError::NotFound`], another revision
/// [`RegistryError::StaleRevision`]), then its references
/// ([`check_unreferenced`]). The approve of a pending delete takes the same
/// lock and makes the same check, with its plan's comparison and the
/// delete's guard between them. Returns the locked binding.
pub(crate) async fn lock_unreferenced_binding(
    transaction: &mut Transaction<'_, Postgres>,
    (tenant_id, id, expected_revision): (&str, &str, i64),
) -> Result<PrincipalBinding, AdminWriteError> {
    let target = (tenant_id, id, expected_revision);
    let binding = lock_binding(transaction, target, BindingLock::Update).await?;
    check_unreferenced(transaction, tenant_id, id).await?;
    Ok(binding)
}

/// Whether anything references the binding `id` of `tenant_id`, in a
/// statement of its own, so that after [`lock_binding`] its snapshot sees
/// what committed while the lock waited (`READ COMMITTED`); at a pending
/// delete's request, without a lock:
///
/// - a grant's binding row (`service_grant_binding.binding_id`, the only
///   column of `0002` to `0016` that names a binding);
/// - a policy snapshot of `0017` (`policy_revision.selected_binding_id`): a
///   binding that has issued is disable-only (ADR-008, Context). Its
///   foreign key, `policy_revision_selected_binding_id_fkey`, refuses the
///   `DELETE` too (`23503`, [`RegistryError::Invariant`] `ForeignKey`, also
///   409), but only once it runs: read here, a pending delete is refused at
///   its request, as for the other references;
/// - an operation of the tenant that is neither consumed nor revoked, an
///   expired one included (the approve reads no clock before its write,
///   D28, and its requester may still cancel it), of kind
///   `service_grant_create` whose plan's `allowed_binding_ids` holds the
///   binding, or `service_grant_binding_add` whose plan's `binding_id` is
///   it. The delete's own operation is never a reference, nor is a pending
///   create, update or delete of the same binding: their kinds are not
///   these two, whatever member names the binding (every binding plan
///   names it by `binding_id`).
///
/// A reference is [`RegistryError::Guard`], as the `0006` guard's refusal
/// of an enabled binding is (inferred: the stored state refuses the delete,
/// 409 `conflict` at a request; the approve maps it to `not_approvable`).
/// The binding's own audit events are no reference. The lock is taken after
/// the tenant row (S3c-0's order) and held until the transaction ends, so a
/// request that would add a reference (which locks the binding `FOR SHARE`,
/// S3c-3a) or a grant's binding row or policy snapshot insert (whose
/// foreign-key check locks it `FOR KEY SHARE`) waits for the delete, or the
/// delete for it.
pub(crate) async fn check_unreferenced(
    transaction: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    id: &str,
) -> Result<(), AdminWriteError> {
    let (create_kind, create_member) = REFERENCING_GRANT_CREATE;
    let (add_kind, add_member) = REFERENCING_BINDING_ADD;
    let referenced: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM service_grant_binding \
         WHERE tenant_id = $1 AND binding_id = $2) \
         OR EXISTS (SELECT FROM policy_revision \
         WHERE tenant_id = $1 AND selected_binding_id = $2) \
         OR EXISTS (SELECT FROM administrative_operation \
         WHERE tenant_id = $1 AND consumed_at IS NULL AND revoked_at IS NULL \
         AND ((kind = $3 AND jsonb_typeof(immutable_plan -> $4::text) = 'array' \
         AND immutable_plan -> $4::text ? $2::text) \
         OR (kind = $5 AND immutable_plan -> $6::text = to_jsonb($2::text))))",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(create_kind)
    .bind(create_member)
    .bind(add_kind)
    .bind(add_member)
    .fetch_one(&mut **transaction)
    .await?;
    if referenced {
        Err(RegistryError::Guard.into())
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Resource actions: instance `security_admin`.

/// Creates an action rule with a generated ID ([`IdKind::ResourceAction`])
/// and appends `resource_action.create`. After the authorization and before
/// the ID is generated, the resource server row is locked `FOR NO KEY
/// UPDATE`, and a required dimension that version 1 of its schema does not
/// define is [`AdminWriteError::UnknownResourceDimension`], whatever the
/// action's status (see the module docs, "Constraint schemas"); a resource
/// server that does not exist is the insert's foreign-key refusal, as
/// before.
pub async fn create_resource_action(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    new: &ActionCreate,
) -> Result<Audited<ResourceAction>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let server_locked = check_action_dimensions(
            transaction,
            &new.resource_server_id,
            &new.required_resource_dimensions,
        )
        .await?;
        let id = request.ids.new_id(IdKind::ResourceAction)?;
        // A server the check did not find may have committed since: check
        // again, before the insert, so the server row is still the first
        // row locked, and refuse one still missing as the insert would.
        if !server_locked
            && !check_action_dimensions(
                transaction,
                &new.resource_server_id,
                &new.required_resource_dimensions,
            )
            .await?
        {
            return Err(foreign_key("resource_action_resource_server_id_fkey"));
        }
        let new = NewResourceAction {
            id,
            resource_server_id: new.resource_server_id.clone(),
            action_name: new.action_name.clone(),
            required_scopes: new.required_scopes.clone(),
            accepted_profiles: new.accepted_profiles.clone(),
            required_resource_dimensions: new.required_resource_dimensions.clone(),
            live_check_required: new.live_check_required,
            stream_capable: new.stream_capable,
            max_stream_duration_seconds: new.max_stream_duration_seconds,
            max_session_lease_seconds: new.max_session_lease_seconds,
            status: new.status,
        };
        let row = registry::create_resource_action(&mut **transaction, &new).await?;
        let change = created(&ACTION, None, &row.id, row.revision);
        let event = append_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

/// The update of the action rule `id` from `before` to `changes`.
async fn write_action(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    requester: &Requester,
    (id, expected_revision, before): (&str, i64, &ResourceAction),
    changes: &ResourceActionChanges,
    disable: bool,
) -> Result<Audited<ResourceAction>, AdminWriteError> {
    let row = registry::update_resource_action(&mut **transaction, id, expected_revision, changes)
        .await?;
    let action = if disable {
        ACTION.disable
    } else {
        // Compared in Rust, and needs no `jsonb` comparison in PostgreSQL as
        // a resource server's and an assignment's do: an action's `jsonb`
        // columns hold only strings (their domains refuse any other element),
        // no number or object, so `jsonb` equality and `Vec` equality agree.
        let unchanged = ResourceAction {
            status: row.status,
            revision: row.revision,
            ..before.clone()
        };
        ACTION.of_update(unchanged == row, before.status, row.status)
    };
    let change = changed(action, None, &row.id, expected_revision, row.revision);
    let event = append_event(transaction, request, requester, change).await?;
    Ok(Audited { row, event })
}

/// The changes that keep every mutable column of the action rule `before`
/// but its status, set to `status`.
fn kept_action(before: &ResourceAction, status: Status) -> ResourceActionChanges {
    ResourceActionChanges {
        required_scopes: before.required_scopes.clone(),
        accepted_profiles: before.accepted_profiles.clone(),
        required_resource_dimensions: before.required_resource_dimensions.clone(),
        live_check_required: before.live_check_required,
        stream_capable: before.stream_capable,
        max_stream_duration_seconds: before.max_stream_duration_seconds,
        max_session_lease_seconds: before.max_session_lease_seconds,
        status,
    }
}

/// Replaces the mutable columns of the action rule `id` at
/// `expected_revision` with `changes`, and appends
/// `resource_action.update`, or `.enable` or `.disable` for a status-only
/// change.
///
/// Unless the update is disable-only (every other column as stored,
/// compared as values, and the status `disabled`), after the stored row
/// and its revision: the action's resource server row is locked `FOR NO KEY
/// UPDATE`, and a required dimension that version 1 of its schema does not
/// define is [`AdminWriteError::UnknownResourceDimension`], whatever the
/// new status; so an enable checks the stored dimensions again (see the
/// module docs, "Constraint schemas"). The revision is read again before
/// that error: an update that waited for another is stale.
pub async fn update_resource_action(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    id: &str,
    expected_revision: i64,
    changes: &ResourceActionChanges,
) -> Result<Audited<ResourceAction>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let before = registry::get_resource_action(&mut **transaction, id).await?;
        check_revision(before.revision, expected_revision)?;
        if *changes != kept_action(&before, Status::Disabled) {
            let checked = check_action_dimensions(
                transaction,
                &before.resource_server_id,
                &changes.required_resource_dimensions,
            )
            .await;
            // An action written while the server lock waited makes this
            // update stale, whatever the dimensions now say.
            if matches!(checked, Err(AdminWriteError::UnknownResourceDimension)) {
                let current = registry::get_resource_action(&mut **transaction, id).await?;
                check_revision(current.revision, expected_revision)?;
            }
            checked?;
        }
        let target = (id, expected_revision, &before);
        write_action(transaction, request, &requester, target, changes, false).await
    })
    .await
}

/// Disables the action rule `id` at `expected_revision`, keeping its other
/// columns, and appends `resource_action.disable`. It checks no dimension
/// and takes no lock of the resource server (see the module docs,
/// "Constraint schemas").
pub async fn disable_resource_action(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    id: &str,
    expected_revision: i64,
) -> Result<Audited<ResourceAction>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let before = registry::get_resource_action(&mut **transaction, id).await?;
        check_revision(before.revision, expected_revision)?;
        let changes = kept_action(&before, Status::Disabled);
        let target = (id, expected_revision, &before);
        write_action(transaction, request, &requester, target, &changes, true).await
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::registry::is_audit_action;

    #[test]
    fn every_action_is_in_the_table() {
        for actions in [
            &TENANT,
            &PRINCIPAL,
            &RESOURCE_SERVER,
            &ASSIGNMENT,
            &CHECKER,
            &ACTION,
            &SERVICE_IDENTITY,
            &GRANT,
            &BINDING,
        ] {
            for action in [
                actions.create,
                actions.update,
                actions.enable,
                actions.disable,
            ] {
                assert!(is_audit_action(action), "{action}");
            }
        }
        assert!(is_audit_action(GRANT_DELETE));
        assert!(is_audit_action(BINDING_DELETE));
    }

    #[test]
    fn an_update_is_enable_or_disable_only_for_a_status_only_change() {
        use Status::{Disabled, Enabled};
        assert_eq!(TENANT.of_update(true, Enabled, Disabled), "tenant.disable");
        assert_eq!(TENANT.of_update(true, Disabled, Enabled), "tenant.enable");
        assert_eq!(TENANT.of_update(true, Enabled, Enabled), "tenant.update");
        assert_eq!(TENANT.of_update(true, Disabled, Disabled), "tenant.update");
        assert_eq!(TENANT.of_update(false, Enabled, Disabled), "tenant.update");
        assert_eq!(TENANT.of_update(false, Disabled, Enabled), "tenant.update");
    }

    /// Only the one form `0004` stores an impersonation grant in is dormant:
    /// every other mode, status or activation state is a widening create.
    #[test]
    fn only_a_disabled_reapproval_impersonation_grant_is_dormant() {
        let dormant = GrantCreate {
            name: "g".into(),
            actor_principal_id: "wld".into(),
            target_service_id: Some("svc".into()),
            mode: GrantMode::Impersonation,
            scopes: vec![],
            default_scopes: None,
            resource_constraints: JsonObject::new(),
            max_ttl: 60,
            valid_until: None,
            status: Status::Disabled,
            activation_state: ActivationState::RequiresReapproval,
            allowed_binding_ids: vec!["bnd".into()],
            resource_server_ids: vec![],
        };
        assert!(dormant.is_dormant());
        for mode in [GrantMode::Direct, GrantMode::Delegation] {
            let other = GrantCreate {
                mode,
                ..dormant.clone()
            };
            assert!(!other.is_dormant(), "{mode:?}");
        }
        let enabled = GrantCreate {
            status: Status::Enabled,
            ..dormant.clone()
        };
        assert!(!enabled.is_dormant());
        let not_required = GrantCreate {
            activation_state: ActivationState::NotRequired,
            ..dormant
        };
        assert!(!not_required.is_dormant());
    }

    #[test]
    fn a_stale_revision_is_the_registrys() {
        assert!(check_revision(3, 3).is_ok());
        assert!(matches!(
            check_revision(4, 3),
            Err(AdminWriteError::Registry(RegistryError::StaleRevision))
        ));
    }

    #[test]
    fn the_list_set_bound_is_1024_members() {
        assert_eq!(MAX_LIST_SET_MEMBERS, 1024);
        // A create's input: up to the bound is accepted.
        for members in [0, 1, MAX_LIST_SET_MEMBERS - 1, MAX_LIST_SET_MEMBERS] {
            assert!(check_input_set(members).is_ok(), "{members}");
        }
        for members in [MAX_LIST_SET_MEMBERS + 1, usize::MAX] {
            assert!(
                matches!(
                    check_input_set(members),
                    Err(AdminWriteError::ListSetTooLarge)
                ),
                "{members}"
            );
        }
        // An addition: room for one more below the bound only.
        for members in [0, 1, MAX_LIST_SET_MEMBERS - 1] {
            assert!(check_room(members).is_ok(), "{members}");
        }
        for members in [MAX_LIST_SET_MEMBERS, MAX_LIST_SET_MEMBERS + 1, usize::MAX] {
            assert!(
                matches!(check_room(members), Err(AdminWriteError::ListSetFull)),
                "{members}"
            );
        }
    }
}
