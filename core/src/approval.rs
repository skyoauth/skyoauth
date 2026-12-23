//! The approval of a pending `service_grant_create` (AIP-0001, "Grant
//! approval on the existing service"): the three decisions of the approval
//! transaction, over the facts the service read under its locks.
//!
//! 1. [`check_operation`]: the locked operation, before anything about the
//!    tenant is read. The approver must not be the requester (compared byte
//!    for byte, first, as the operator lock refuses it before the operation
//!    row); the operation must be open; its stored digest must be 32 bytes and
//!    equal to the digest recomputed from the row (which needs its expiry);
//!    then the approver's echo and the prepared approval must name that digest
//!    and the locked expected revision; then the locked plan must parse and be
//!    the prepared one; and the expected revision of a create is 0.
//! 2. The dependencies, read after the operation, one step for each of the
//!    service's lock steps, each taking only what that step read and
//!    refusing before the next one locks anything: [`begin_grant_create`]
//!    (an operation with a tenant, and a plan that converts to the grant to
//!    insert), [`check_tenant`], [`check_assignments`] (in plan order, then
//!    every scope of the grant in the allowed scopes of at least one of
//!    those assignments), [`check_actor`], [`check_target`], [`check_principal`],
//!    [`check_bindings`], and [`check_stored_objects`]: the resource servers
//!    read, then every stored object the plan carries, every ID and revision
//!    before any content, so a moved object takes precedence over unequal
//!    content elsewhere. Each step consumes the [`CreateStep`] the previous
//!    one made, whose type names the step it awaits.
//! 3. [`finish_approval`]: the inserted row and the clock sample taken after
//!    the write. The row must be the planned grant at revision 1, with both
//!    lists the byte-sorted copies of the plan's (repeats kept) and the three
//!    `jsonb` comparisons true; then the sample must be before the
//!    operation's expiry; and the operation's revision must have a next one.
//!    The result carries the four records of the commit, each with its actor,
//!    object, revisions or link, and the one time.
//!
//! Each decision consumes the previous one's private result, which callers
//! cannot construct:
//!
//! ```compile_fail,E0451
//! use skyoauth_core::approval::{CheckedOperation, Reviewed};
//! fn forge(reviewed: Reviewed) -> CheckedOperation {
//!     CheckedOperation { reviewed, tenant_id: None }
//! }
//! ```
//!
//! nor use twice:
//!
//! ```compile_fail,E0382
//! use skyoauth_core::approval::{CheckedOperation, begin_grant_create};
//! fn twice(checked: CheckedOperation) {
//!     let _ = begin_grant_create(checked);
//!     let _ = begin_grant_create(checked);
//! }
//! ```
//!
//! nor take out of order:
//!
//! ```compile_fail,E0308
//! use skyoauth_core::approval::{CreateStep, TenantNext, check_actor};
//! fn skip(step: CreateStep<TenantNext>) {
//!     let _ = check_actor(step, true);
//! }
//! ```
//!
//! The core takes no JSON: whether a stored object is the plan's, and whether
//! the row's `scopes`, `default_scopes` and `resource_constraints` are, arrive
//! as the service's comparisons. A tenant's ID cannot stand for a grant's:
//!
//! ```compile_fail,E0308
//! use skyoauth_core::opaque::{GrantId, TenantId};
//! let _: GrantId = TenantId::new(Vec::new());
//! ```

use core::marker::PhantomData;

use vstd::prelude::*;

use crate::bytes::{Order, compare, equal};
// Specification items, which only the verifier sees.
#[cfg(verus_keep_ghost)]
use crate::bytes::{lex_lt, lex_lt_irreflexive, lex_lt_total, lex_lt_transitive};
#[cfg(verus_keep_ghost)]
use crate::opaque::views;
use crate::opaque::{
    AdminId, BindingId, BindingKind, Digest, GrantId, GrantName, Microseconds, Opaque, OperationId,
    PrincipalId, PrincipalKind, ResourceServerId, ResourceServerKind, Revision, ScopeToken,
    TenantId,
};

verus! {

/// Why an approval is refused, each the service's error of today.
pub enum Refusal {
    /// The approver is the requester: `SelfApproval`.
    SelfApproval,
    /// The operation is consumed: `NotApprovable(Consumed)`.
    Consumed,
    /// The operation is revoked: `NotApprovable(Revoked)`.
    Revoked,
    /// The clock sample after the write is not before the operation's
    /// expiry: `NotApprovable(Expired)`.
    Expired,
    /// The stored operation, its plan or the write's result is not what was
    /// reviewed: `PlanIntegrity`.
    PlanIntegrity,
    /// The approver's echo or the prepared approval names another digest or
    /// expected revision: `EchoMismatch`.
    EchoMismatch,
    /// The operation's tenant does not exist: the registry's `NotFound`.
    TenantNotFound,
    /// The operation's tenant is disabled: `TenantDisabled`.
    TenantDisabled,
    /// A resource server has no assignment to the tenant: the foreign key
    /// `service_grant_resource_server_assignment_fkey`.
    AssignmentMissing,
    /// A resource server's assignment is disabled: `AssignmentActive`
    /// (`service_grant_resource_server_assignment_active`).
    AssignmentDisabled,
    /// A scope of the grant is in the allowed scopes of no assignment of
    /// the plan's resource servers. The service has no such check: the
    /// pilot reports it as the check `service_grant_scope_assigned`.
    ScopeNotAssigned,
    /// The actor is no workload principal of the tenant: the foreign key
    /// `service_grant_actor_principal_id_fkey`.
    ActorNotWorkload,
    /// The target service, or its principal, is not in the tenant: the
    /// foreign key `service_grant_target_service_id_fkey`.
    TargetServiceMissing,
    /// A binding is missing, or not the actor's: the foreign key
    /// `service_grant_binding_binding_id_fkey`.
    BindingNotActors,
    /// A stored object the plan carries has moved: another ID or revision,
    /// or another number of objects: the registry's `StaleRevision`.
    StaleRevision,
    /// The operation is at the largest revision, so the approve event and
    /// the consume have no next one. The service has no error of its own
    /// for it: it checks the next revision after the clock sample and its
    /// expiry check, before the first append of its step 7, and refuses
    /// with its `PlanIntegrity`; its savepoint's rollback undoes its write,
    /// so nothing is written.
    RevisionOverflow,
}

/// `service_grant.mode`.
pub enum GrantMode {
    Direct,
    Delegation,
    Impersonation,
}

/// `service_grant.status`.
pub enum Status {
    Enabled,
    Disabled,
}

/// `service_grant.activation_state`.
pub enum ActivationState {
    NotRequired,
    RequiresReapproval,
}

/// The ID and revision of a stored object, as the plan carries it.
pub struct ObjectKey<Kind> {
    pub id: Opaque<Kind>,
    pub revision: Revision,
}

/// The reviewed plan of a `service_grant_create`, but its JSON members.
pub struct GrantCreatePlan {
    pub grant_id: GrantId,
    pub name: GrantName,
    pub actor_principal_id: PrincipalId,
    pub target_service_id: Option<PrincipalId>,
    pub mode: GrantMode,
    pub max_ttl: i32,
    pub valid_until: Option<Microseconds>,
    pub status: Status,
    pub activation_state: ActivationState,
    /// The grant's `scopes`, in the reviewed order, repeats included.
    pub scopes: Vec<ScopeToken>,
    /// In the reviewed order, repeats included.
    pub allowed_binding_ids: Vec<BindingId>,
    /// In the reviewed order, repeats included.
    pub resource_server_ids: Vec<ResourceServerId>,
    /// The stored bindings the plan carries, in its order.
    pub bindings: Vec<ObjectKey<BindingKind>>,
    /// The stored resource servers the plan carries, in its order.
    pub resource_servers: Vec<ObjectKey<ResourceServerKind>>,
    /// The stored service principal the plan carries.
    pub service_principal: Option<ObjectKey<PrincipalKind>>,
    /// Whether the plan converts to the grant to insert (`to_new`).
    pub insertable: bool,
}

/// The locked operation and what the approval compares with it.
pub struct OperationFacts {
    pub operation_id: OperationId,
    /// The locked row's own revision, which the approve event advances.
    pub revision: Revision,
    pub tenant_id: Option<TenantId>,
    /// The approver, as the operator lock authorized them.
    pub approver: AdminId,
    /// The requester, as the operator lock authorized them.
    pub requester: AdminId,
    pub consumed: bool,
    pub revoked: bool,
    /// The stored digest, of any length.
    pub stored_digest: Digest,
    /// The digest recomputed from the locked row; `None` when the row has
    /// no canonical form.
    pub recomputed_digest: Option<Digest>,
    pub echoed_digest: Digest,
    pub prepared_digest: Digest,
    /// The locked row's expected revision.
    pub expected_revision: Revision,
    pub echoed_expected_revision: Revision,
    /// The locked row's expiry; `None` when it has none, or one outside the
    /// microsecond range.
    pub expires_at: Option<Microseconds>,
    /// The locked plan; `None` when it does not parse as a create's.
    pub plan: Option<GrantCreatePlan>,
    /// Whether the locked plan is the prepared approval's.
    pub plan_equals_prepared: bool,
}

/// The operation's tenant row.
pub enum TenantState {
    Missing,
    Disabled,
    Enabled,
}

/// An assignment row of a resource server to the tenant.
pub struct Assignment {
    pub resource_server_id: ResourceServerId,
    pub enabled: bool,
    /// The assignment's `allowed_scopes`.
    pub allowed_scopes: Vec<ScopeToken>,
}

/// A stored object as read under its lock.
pub struct ObjectRead<Kind> {
    pub id: Opaque<Kind>,
    pub revision: Revision,
    /// Whether the object is, member for member, the plan's object at its
    /// position (bindings, then resource servers, then the service
    /// principal).
    pub as_planned: bool,
}

/// A binding row as read under its lock.
pub struct BindingRead {
    pub id: BindingId,
    pub workload_principal_id: PrincipalId,
    pub revision: Revision,
    /// As in [`ObjectRead`].
    pub as_planned: bool,
}

/// The grant row the insert returned, but its JSON members.
pub struct WrittenGrant {
    pub id: GrantId,
    pub tenant_id: TenantId,
    pub name: GrantName,
    pub actor_principal_id: PrincipalId,
    pub target_service_id: Option<PrincipalId>,
    pub mode: GrantMode,
    pub max_ttl: i32,
    pub valid_until: Option<Microseconds>,
    pub status: Status,
    pub activation_state: ActivationState,
    pub allowed_binding_ids: Vec<BindingId>,
    pub resource_server_ids: Vec<ResourceServerId>,
    pub revision: Revision,
}

/// The service's comparisons of the row's `jsonb` columns with the plan's
/// values, in the same transaction.
pub struct JsonEqual {
    pub scopes: bool,
    pub default_scopes: bool,
    pub resource_constraints: bool,
}

/// What was reviewed, carried from one decision to the next.
pub struct Reviewed {
    pub operation_id: OperationId,
    /// The locked operation's revision.
    pub revision: Revision,
    pub approver: AdminId,
    pub requester: AdminId,
    /// The verified stored digest.
    pub digest: Digest,
    /// The locked operation's expected revision (0, a create's).
    pub expected_revision: Revision,
    pub expires_at: Microseconds,
    pub plan: GrantCreatePlan,
}

/// An operation [`check_operation`] accepted.
pub struct CheckedOperation {
    reviewed: Reviewed,
    tenant_id: Option<TenantId>,
}

/// A grant create between two of the service's lock steps: what was
/// reviewed, the operation's tenant, and the stored objects read so far.
/// `Next` names the step it awaits, and only the step before makes one, so
/// the steps run in the service's order, each once.
pub struct CreateStep<Next> {
    reviewed: Reviewed,
    tenant_id: TenantId,
    /// The target's principal as read; `None` until [`check_principal`], and
    /// for a plan without a target.
    principal: Option<ObjectRead<PrincipalKind>>,
    /// The bindings as read; empty until [`check_bindings`].
    bindings: Vec<BindingRead>,
    next: PhantomData<Next>,
}

/// [`check_tenant`] is next.
pub struct TenantNext;

/// [`check_assignments`] is next.
pub struct AssignmentsNext;

/// [`check_actor`] is next.
pub struct ActorNext;

/// [`check_target`] is next.
pub struct TargetNext;

/// [`check_principal`] is next.
pub struct PrincipalNext;

/// [`check_bindings`] is next.
pub struct BindingsNext;

/// [`check_stored_objects`] is next.
pub struct StoredObjectsNext;

/// The insert [`check_stored_objects`] allows: the plan's grant in the
/// tenant.
pub struct StagedChange {
    reviewed: Reviewed,
    tenant_id: TenantId,
}

/// The operation's `approve` event, outcome `success`: by the approver, on
/// the operation, from its locked revision to the next one (the one the
/// consume gives it).
pub struct ApproveEvent {
    pub actor: AdminId,
    pub operation_id: OperationId,
    pub previous_revision: Option<Revision>,
    pub new_revision: Revision,
    pub at: Microseconds,
}

/// The approval operation, outcome `success`: by the approver, linked to the
/// operation it approves, with that operation's digest and expected
/// revision. Its row takes no time from the approval.
pub struct ApprovalOperation {
    pub actor: AdminId,
    pub approves: OperationId,
    pub digest: Digest,
    pub expected_revision: Revision,
}

/// The grant's `service_grant.create` event, outcome `success`: by the
/// requester, on the grant, from no revision to revision 1.
pub struct GrantCreateEvent {
    pub actor: AdminId,
    pub grant_id: GrantId,
    pub previous_revision: Option<Revision>,
    pub new_revision: Revision,
    pub at: Microseconds,
}

/// The consumption of the operation, outcome `applied`.
pub struct ConsumeApplied {
    pub operation_id: OperationId,
    pub at: Microseconds,
}

/// What [`finish_approval`] allows to be recorded and committed, all at one
/// time.
pub struct CommitIntent {
    reviewed: Reviewed,
    tenant_id: TenantId,
    at: Microseconds,
    steps: Vec<AuditRecord>,
}

impl CheckedOperation {
    pub closed spec fn spec_reviewed(self) -> Reviewed {
        self.reviewed
    }

    pub closed spec fn spec_tenant_id(self) -> Option<TenantId> {
        self.tenant_id
    }

    pub fn reviewed(&self) -> (reviewed: &Reviewed)
        ensures
            *reviewed == self.spec_reviewed(),
    {
        &self.reviewed
    }

    pub fn tenant_id(&self) -> (tenant_id: &Option<TenantId>)
        ensures
            *tenant_id == self.spec_tenant_id(),
    {
        &self.tenant_id
    }
}

impl<Next> CreateStep<Next> {
    pub closed spec fn spec_reviewed(self) -> Reviewed {
        self.reviewed
    }

    pub closed spec fn spec_tenant_id(self) -> TenantId {
        self.tenant_id
    }

    pub closed spec fn spec_principal(self) -> Option<ObjectRead<PrincipalKind>> {
        self.principal
    }

    pub closed spec fn spec_bindings(self) -> Seq<BindingRead> {
        self.bindings@
    }

    /// What was reviewed, whose plan names what the next step reads.
    pub fn reviewed(&self) -> (reviewed: &Reviewed)
        ensures
            *reviewed == self.spec_reviewed(),
    {
        &self.reviewed
    }

    pub fn tenant_id(&self) -> (tenant_id: &TenantId)
        ensures
            *tenant_id == self.spec_tenant_id(),
    {
        &self.tenant_id
    }
}

impl StagedChange {
    pub closed spec fn spec_reviewed(self) -> Reviewed {
        self.reviewed
    }

    pub closed spec fn spec_tenant_id(self) -> TenantId {
        self.tenant_id
    }

    pub fn reviewed(&self) -> (reviewed: &Reviewed)
        ensures
            *reviewed == self.spec_reviewed(),
    {
        &self.reviewed
    }

    pub fn tenant_id(&self) -> (tenant_id: &TenantId)
        ensures
            *tenant_id == self.spec_tenant_id(),
    {
        &self.tenant_id
    }
}

impl CommitIntent {
    pub closed spec fn spec_reviewed(self) -> Reviewed {
        self.reviewed
    }

    pub closed spec fn spec_tenant_id(self) -> TenantId {
        self.tenant_id
    }

    pub closed spec fn spec_at(self) -> Microseconds {
        self.at
    }

    pub closed spec fn spec_steps(self) -> Seq<AuditRecord> {
        self.steps@
    }

    pub fn reviewed(&self) -> (reviewed: &Reviewed)
        ensures
            *reviewed == self.spec_reviewed(),
    {
        &self.reviewed
    }

    pub fn tenant_id(&self) -> (tenant_id: &TenantId)
        ensures
            *tenant_id == self.spec_tenant_id(),
    {
        &self.tenant_id
    }

    /// The one time of every step.
    pub fn at(&self) -> (at: &Microseconds)
        ensures
            *at == self.spec_at(),
    {
        &self.at
    }

    /// The records, in the order they are written.
    pub fn steps(&self) -> (steps: &[AuditRecord])
        ensures
            steps@ == self.spec_steps(),
    {
        self.steps.as_slice()
    }
}

/// One record of the approval's commit, in [`CommitIntent::steps`], which
/// holds them in the order step 7 of the service's `approve_steps` writes
/// them. Every record is in the intent's tenant. The IDs the service
/// generates (the events', the approval operation's) are not here.
// Each variant's field has its own name: Verus makes a field that several
// variants share an unverified accessor, which the proof gate refuses. The
// enum comes after this module's last `impl`: Verus adds an `impl` of its
// field accessors after it, which would renumber every `impl` below it in
// the proof gate's comparison.
pub enum AuditRecord {
    ApproveEvent { approve_event: ApproveEvent },
    ApprovalOperation { approval_operation: ApprovalOperation },
    GrantCreateEvent { grant_create_event: GrantCreateEvent },
    ConsumeApplied { consume_applied: ConsumeApplied },
}

// ---------------------------------------------------------------------------
// check_operation
// ---------------------------------------------------------------------------
/// The stored digest is 32 bytes and the one recomputed from the row, which
/// needs its expiry.
pub open spec fn digest_verified(facts: OperationFacts) -> bool {
    &&& facts.stored_digest.bytes@.len() == 32
    &&& facts.expires_at is Some
    &&& match facts.recomputed_digest {
        Some(recomputed) => recomputed.bytes@ == facts.stored_digest.bytes@,
        None => false,
    }
}

/// The echo and the prepared approval name the stored digest, and the echo
/// the locked expected revision.
pub open spec fn echo_matches(facts: OperationFacts) -> bool {
    &&& facts.echoed_digest.bytes@ == facts.stored_digest.bytes@
    &&& facts.echoed_expected_revision == facts.expected_revision
    &&& facts.prepared_digest.bytes@ == facts.stored_digest.bytes@
}

/// The refusal of the operation, in precedence order, or none.
pub open spec fn operation_refusal(facts: OperationFacts) -> Option<Refusal> {
    if facts.approver.bytes@ == facts.requester.bytes@ {
        Some(Refusal::SelfApproval)
    } else if facts.consumed {
        Some(Refusal::Consumed)
    } else if facts.revoked {
        Some(Refusal::Revoked)
    } else if !digest_verified(facts) {
        Some(Refusal::PlanIntegrity)
    } else if !echo_matches(facts) {
        Some(Refusal::EchoMismatch)
    } else if facts.plan is None || !facts.plan_equals_prepared {
        Some(Refusal::PlanIntegrity)
    } else if facts.expected_revision.0 != 0 {
        Some(Refusal::PlanIntegrity)
    } else {
        None
    }
}

/// Accepts the locked operation exactly when `operation_refusal` is none,
/// carrying its identities, revisions, digest, expiry and plan unchanged;
/// otherwise returns that refusal. The first refusal is an approver who is
/// the requester.
pub fn check_operation(facts: OperationFacts) -> (checked: Result<CheckedOperation, Refusal>)
    ensures
        match checked {
            Ok(checked) => {
                &&& operation_refusal(facts) is None
                &&& checked.spec_reviewed() == Reviewed {
                    operation_id: facts.operation_id,
                    revision: facts.revision,
                    approver: facts.approver,
                    requester: facts.requester,
                    digest: facts.stored_digest,
                    expected_revision: facts.expected_revision,
                    expires_at: facts.expires_at->0,
                    plan: facts.plan->0,
                }
                &&& checked.spec_tenant_id() == facts.tenant_id
            },
            Err(refusal) => operation_refusal(facts) == Some(refusal),
        },
{
    // A distinct approver first, as the operator lock refuses it before the
    // operation row is read.
    if equal(facts.approver.bytes.as_slice(), facts.requester.bytes.as_slice()) {
        return Err(Refusal::SelfApproval);
    }
    if facts.consumed {
        return Err(Refusal::Consumed);
    }
    if facts.revoked {
        return Err(Refusal::Revoked);
    }
    let stored = facts.stored_digest.bytes.as_slice();
    let verified = stored.len() == 32 && facts.expires_at.is_some() && match &facts.recomputed_digest {
        Some(recomputed) => equal(recomputed.bytes.as_slice(), stored),
        None => false,
    };
    if !verified {
        return Err(Refusal::PlanIntegrity);
    }
    if !(equal(facts.echoed_digest.bytes.as_slice(), stored)
        && facts.echoed_expected_revision.0 == facts.expected_revision.0 && equal(
        facts.prepared_digest.bytes.as_slice(),
        stored,
    )) {
        return Err(Refusal::EchoMismatch);
    }
    if facts.plan.is_none() || !facts.plan_equals_prepared {
        return Err(Refusal::PlanIntegrity);
    }
    if facts.expected_revision.0 != 0 {
        return Err(Refusal::PlanIntegrity);
    }
    // Bound to other names: `verus!` writes a shorthand field pattern out in
    // full, which rustc's `non_shorthand_field_patterns` reports.
    let OperationFacts {
        operation_id: operation,
        revision: operation_revision,
        tenant_id: tenant,
        approver: approver_id,
        requester: requester_id,
        consumed: _,
        revoked: _,
        stored_digest: verified_digest,
        recomputed_digest: _,
        echoed_digest: _,
        prepared_digest: _,
        expected_revision: expected,
        echoed_expected_revision: _,
        expires_at: expiry,
        plan: locked_plan,
        plan_equals_prepared: _,
    } = facts;
    match (expiry, locked_plan) {
        (Some(expires_at), Some(plan)) => Ok(
            CheckedOperation {
                reviewed: Reviewed {
                    operation_id: operation,
                    revision: operation_revision,
                    approver: approver_id,
                    requester: requester_id,
                    digest: verified_digest,
                    expected_revision: expected,
                    expires_at,
                    plan,
                },
                tenant_id: tenant,
            },
        ),
        // Both are `Some`: checked above.
        _ => Err(Refusal::PlanIntegrity),
    }
}

// ---------------------------------------------------------------------------
// The grant create's dependency steps, begin_grant_create to
// check_stored_objects
// ---------------------------------------------------------------------------
/// Whether the first assignment of `id` from `at` on is enabled; `None` when
/// there is none.
pub open spec fn first_assignment(rows: Seq<Assignment>, id: Seq<u8>, at: int) -> Option<bool>
    decreases rows.len() - at,
{
    if at < 0 || at >= rows.len() {
        None
    } else if rows[at].resource_server_id.bytes@ == id {
        Some(rows[at].enabled)
    } else {
        first_assignment(rows, id, at + 1)
    }
}

/// The refusal of the first resource server from `at` on, in plan order,
/// whose assignment is missing or disabled.
pub open spec fn assignment_refusal(
    ids: Seq<ResourceServerId>,
    rows: Seq<Assignment>,
    at: int,
) -> Option<Refusal>
    decreases ids.len() - at,
{
    if at < 0 || at >= ids.len() {
        None
    } else {
        match first_assignment(rows, ids[at].bytes@, 0) {
            None => Some(Refusal::AssignmentMissing),
            Some(false) => Some(Refusal::AssignmentDisabled),
            Some(true) => assignment_refusal(ids, rows, at + 1),
        }
    }
}

/// Row `r` is the first assignment row of `id`, the one
/// [`first_assignment`] reads.
pub open spec fn first_row(rows: Seq<Assignment>, id: Seq<u8>, r: int) -> bool {
    &&& 0 <= r < rows.len()
    &&& rows[r].resource_server_id.bytes@ == id
    &&& forall|j: int| 0 <= j < r ==> (#[trigger] rows[j]).resource_server_id.bytes@ != id
}

/// The assignment (the first row) of at least one of the resource servers
/// `ids` allows `scope`.
pub open spec fn scope_assigned(
    ids: Seq<ResourceServerId>,
    rows: Seq<Assignment>,
    scope: Seq<u8>,
) -> bool {
    exists|k: int, r: int|
        0 <= k < ids.len() && #[trigger] first_row(rows, ids[k].bytes@, r) && views(
            rows[r].allowed_scopes@,
        ).contains(scope)
}

/// Every scope of `scopes` is allowed by the assignment of at least one of
/// the resource servers `ids`.
pub open spec fn scopes_assigned(
    scopes: Seq<ScopeToken>,
    ids: Seq<ResourceServerId>,
    rows: Seq<Assignment>,
) -> bool {
    forall|i: int| 0 <= i < scopes.len() ==> scope_assigned(ids, rows, #[trigger] scopes[i].bytes@)
}

/// The refusal of the assignment rows: the first resource server, in plan
/// order, whose assignment is missing or disabled; then a scope of the
/// grant that no assignment of the plan's resource servers allows.
pub open spec fn assignments_refusal(plan: GrantCreatePlan, rows: Seq<Assignment>) -> Option<
    Refusal,
> {
    match assignment_refusal(plan.resource_server_ids@, rows, 0) {
        Some(refusal) => Some(refusal),
        None => if scopes_assigned(plan.scopes@, plan.resource_server_ids@, rows) {
            None
        } else {
            Some(Refusal::ScopeNotAssigned)
        },
    }
}

/// The principal of the first binding row of `id` from `at` on; `None` when
/// there is none.
pub open spec fn first_holder(rows: Seq<BindingRead>, id: Seq<u8>, at: int) -> Option<Seq<u8>>
    decreases rows.len() - at,
{
    if at < 0 || at >= rows.len() {
        None
    } else if rows[at].id.bytes@ == id {
        Some(rows[at].workload_principal_id.bytes@)
    } else {
        first_holder(rows, id, at + 1)
    }
}

/// Every binding the plan allows is found, and is the actor's.
pub open spec fn bindings_held(ids: Seq<BindingId>, rows: Seq<BindingRead>, actor: Seq<u8>) -> bool {
    forall|k: int| 0 <= k < ids.len() ==> first_holder(rows, #[trigger] ids[k].bytes@, 0) == Some(actor)
}

/// The ID and revision of a stored object the plan carries.
pub open spec fn planned_key<Kind>(object: ObjectKey<Kind>) -> (Seq<u8>, i64) {
    (object.id.bytes@, object.revision.0)
}

/// The ID and revision of a stored object as read.
pub open spec fn read_key<Kind>(object: ObjectRead<Kind>) -> (Seq<u8>, i64) {
    (object.id.bytes@, object.revision.0)
}

/// The ID and revision of a binding row as read.
pub open spec fn binding_key(row: BindingRead) -> (Seq<u8>, i64) {
    (row.id.bytes@, row.revision.0)
}

/// [`planned_key`] of each object.
pub open spec fn planned_keys_of<Kind>(objects: Seq<ObjectKey<Kind>>) -> Seq<(Seq<u8>, i64)> {
    objects.map_values(|object: ObjectKey<Kind>| planned_key(object))
}

/// [`read_key`] of each object.
pub open spec fn read_keys_of<Kind>(objects: Seq<ObjectRead<Kind>>) -> Seq<(Seq<u8>, i64)> {
    objects.map_values(|object: ObjectRead<Kind>| read_key(object))
}

/// Whether each object is as planned.
pub open spec fn read_flags_of<Kind>(objects: Seq<ObjectRead<Kind>>) -> Seq<bool> {
    objects.map_values(|object: ObjectRead<Kind>| object.as_planned)
}

/// [`binding_key`] of each row.
pub open spec fn binding_keys_of(rows: Seq<BindingRead>) -> Seq<(Seq<u8>, i64)> {
    rows.map_values(|row: BindingRead| binding_key(row))
}

/// Whether each row is as planned.
pub open spec fn binding_flags_of(rows: Seq<BindingRead>) -> Seq<bool> {
    rows.map_values(|row: BindingRead| row.as_planned)
}

/// The stored objects the plan carries: bindings, resource servers, service
/// principal.
pub open spec fn planned_keys(plan: GrantCreatePlan) -> Seq<(Seq<u8>, i64)> {
    planned_keys_of(plan.bindings@) + planned_keys_of(plan.resource_servers@)
        + match plan.service_principal {
        Some(object) => seq![planned_key(object)],
        None => Seq::empty(),
    }
}

/// The stored objects read, in the order of [`planned_keys`].
pub open spec fn read_keys(
    bindings: Seq<BindingRead>,
    resource_servers: Seq<ObjectRead<ResourceServerKind>>,
    principal: Option<ObjectRead<PrincipalKind>>,
) -> Seq<(Seq<u8>, i64)> {
    binding_keys_of(bindings) + read_keys_of(resource_servers) + match principal {
        Some(object) => seq![read_key(object)],
        None => Seq::empty(),
    }
}

/// Whether each object read is the plan's, in the order of [`read_keys`].
pub open spec fn read_as_planned(
    bindings: Seq<BindingRead>,
    resource_servers: Seq<ObjectRead<ResourceServerKind>>,
    principal: Option<ObjectRead<PrincipalKind>>,
) -> Seq<bool> {
    binding_flags_of(bindings) + read_flags_of(resource_servers) + match principal {
        Some(object) => seq![object.as_planned],
        None => Seq::empty(),
    }
}

/// Every ID and revision first, then every content.
pub open spec fn objects_refusal(
    plan: GrantCreatePlan,
    bindings: Seq<BindingRead>,
    resource_servers: Seq<ObjectRead<ResourceServerKind>>,
    principal: Option<ObjectRead<PrincipalKind>>,
) -> Option<Refusal> {
    if read_keys(bindings, resource_servers, principal) != planned_keys(plan) {
        Some(Refusal::StaleRevision)
    } else if read_as_planned(bindings, resource_servers, principal).contains(false) {
        Some(Refusal::PlanIntegrity)
    } else {
        None
    }
}

/// `next` carries what `step` carried.
pub open spec fn carried<A, B>(next: CreateStep<A>, step: CreateStep<B>) -> bool {
    &&& next.spec_reviewed() == step.spec_reviewed()
    &&& next.spec_tenant_id() == step.spec_tenant_id()
    &&& next.spec_principal() == step.spec_principal()
    &&& next.spec_bindings() == step.spec_bindings()
}

/// `step`, awaiting the step after.
fn advance<A, B>(step: CreateStep<A>) -> (next: CreateStep<B>)
    ensures
        carried(next, step),
{
    // Bound to other names: `verus!` writes a shorthand field pattern out in
    // full, which rustc's `non_shorthand_field_patterns` reports.
    let CreateStep {
        reviewed: kept,
        tenant_id: tenant,
        principal: principal_read,
        bindings: bindings_read,
        next: _,
    } = step;
    CreateStep {
        reviewed: kept,
        tenant_id: tenant,
        principal: principal_read,
        bindings: bindings_read,
        next: PhantomData,
    }
}

/// The refusal before any lock: an operation without a tenant, or a plan
/// that does not convert to the grant to insert.
pub open spec fn begin_refusal(tenant_id: Option<TenantId>, plan: GrantCreatePlan) -> Option<
    Refusal,
> {
    if tenant_id is None || !plan.insertable {
        Some(Refusal::PlanIntegrity)
    } else {
        None
    }
}

/// Begins the dependency steps, before any lock, exactly when
/// `begin_refusal` is none; otherwise returns that refusal. The service:
/// the locked operation's tenant, then `to_new`.
pub fn begin_grant_create(checked: CheckedOperation) -> (step: Result<
    CreateStep<TenantNext>,
    Refusal,
>)
    ensures
        match step {
            Ok(step) => {
                &&& begin_refusal(checked.spec_tenant_id(), checked.spec_reviewed().plan) is None
                &&& step.spec_reviewed() == checked.spec_reviewed()
                &&& checked.spec_tenant_id() == Some(step.spec_tenant_id())
                &&& step.spec_principal() is None
                &&& step.spec_bindings() == Seq::<BindingRead>::empty()
            },
            Err(refusal) => begin_refusal(checked.spec_tenant_id(), checked.spec_reviewed().plan)
                == Some(refusal),
        },
{
    let CheckedOperation { reviewed: kept, tenant_id: tenant } = checked;
    let tenant_id = match tenant {
        Some(tenant_id) => tenant_id,
        None => return Err(Refusal::PlanIntegrity),
    };
    if !kept.plan.insertable {
        return Err(Refusal::PlanIntegrity);
    }
    let bindings: Vec<BindingRead> = Vec::new();
    assert(bindings@ =~= Seq::<BindingRead>::empty());
    Ok(CreateStep { reviewed: kept, tenant_id, principal: None, bindings, next: PhantomData })
}

/// The refusal of the tenant row.
pub open spec fn tenant_refusal(tenant: TenantState) -> Option<Refusal> {
    match tenant {
        TenantState::Missing => Some(Refusal::TenantNotFound),
        TenantState::Disabled => Some(Refusal::TenantDisabled),
        TenantState::Enabled => None,
    }
}

/// The tenant row, read `FOR SHARE` (the service's `check_tenant`): passes
/// exactly when `tenant_refusal` is none, carrying the rest; otherwise
/// returns that refusal.
pub fn check_tenant(step: CreateStep<TenantNext>, tenant: TenantState) -> (next: Result<
    CreateStep<AssignmentsNext>,
    Refusal,
>)
    ensures
        match next {
            Ok(next) => tenant_refusal(tenant) is None && carried(next, step),
            Err(refusal) => tenant_refusal(tenant) == Some(refusal),
        },
{
    match tenant {
        TenantState::Missing => return Err(Refusal::TenantNotFound),
        TenantState::Disabled => return Err(Refusal::TenantDisabled),
        TenantState::Enabled => {},
    }
    Ok(advance(step))
}

/// The assignment rows of the plan's resource servers in the tenant, read
/// `FOR SHARE` in one statement (the service's `check_grant_references`):
/// passes exactly when `assignments_refusal` is none, carrying the rest;
/// otherwise returns that refusal. It passes only when every resource
/// server's assignment is found and enabled and every scope of the grant is
/// in the allowed scopes of at least one of those assignments.
pub fn check_assignments(step: CreateStep<AssignmentsNext>, assignments: &[Assignment]) -> (next:
    Result<CreateStep<ActorNext>, Refusal>)
    ensures
        match next {
            Ok(next) => {
                &&& assignment_refusal(
                    step.spec_reviewed().plan.resource_server_ids@,
                    assignments@,
                    0,
                ) is None
                &&& scopes_assigned(
                    step.spec_reviewed().plan.scopes@,
                    step.spec_reviewed().plan.resource_server_ids@,
                    assignments@,
                )
                &&& carried(next, step)
            },
            Err(refusal) => assignments_refusal(step.spec_reviewed().plan, assignments@) == Some(
                refusal,
            ),
        },
{
    if let Some(refusal) = scan_assignments(
        step.reviewed.plan.resource_server_ids.as_slice(),
        assignments,
    ) {
        return Err(refusal);
    }
    if !scopes_are_assigned(
        step.reviewed.plan.scopes.as_slice(),
        step.reviewed.plan.resource_server_ids.as_slice(),
        assignments,
    ) {
        return Err(Refusal::ScopeNotAssigned);
    }
    Ok(advance(step))
}

/// The actor's principal, read in the tenant: passes exactly when it is a
/// workload principal, carrying the rest; otherwise `ActorNotWorkload`.
pub fn check_actor(step: CreateStep<ActorNext>, actor_is_workload: bool) -> (next: Result<
    CreateStep<TargetNext>,
    Refusal,
>)
    ensures
        match next {
            Ok(next) => actor_is_workload && carried(next, step),
            Err(refusal) => !actor_is_workload && refusal == Refusal::ActorNotWorkload,
        },
{
    if !actor_is_workload {
        return Err(Refusal::ActorNotWorkload);
    }
    Ok(advance(step))
}

/// The refusal of the target's existence: only a plan with a target reads it.
pub open spec fn target_refusal(plan: GrantCreatePlan, exists: bool) -> Option<Refusal> {
    if plan.target_service_id is Some && !exists {
        Some(Refusal::TargetServiceMissing)
    } else {
        None
    }
}

/// Whether the plan's target service identity exists in the tenant, before
/// its principal is locked: passes exactly when `target_refusal` is none,
/// carrying the rest; otherwise returns that refusal. For a plan without a
/// target the service reads nothing, and `exists` is not used.
pub fn check_target(step: CreateStep<TargetNext>, exists: bool) -> (next: Result<
    CreateStep<PrincipalNext>,
    Refusal,
>)
    ensures
        match next {
            Ok(next) => target_refusal(step.spec_reviewed().plan, exists) is None && carried(
                next,
                step,
            ),
            Err(refusal) => target_refusal(step.spec_reviewed().plan, exists) == Some(refusal),
        },
{
    if step.reviewed.plan.target_service_id.is_some() && !exists {
        return Err(Refusal::TargetServiceMissing);
    }
    Ok(advance(step))
}

/// The refusal of the target's principal: only a plan with a target reads
/// it.
pub open spec fn principal_refusal(
    plan: GrantCreatePlan,
    principal: Option<ObjectRead<PrincipalKind>>,
) -> Option<Refusal> {
    if plan.target_service_id is Some && principal is None {
        Some(Refusal::TargetServiceMissing)
    } else {
        None
    }
}

/// The target's principal, locked `FOR SHARE`: passes exactly when
/// `principal_refusal` is none, keeping the principal for a plan with a
/// target (none otherwise, whatever was passed) and carrying the rest;
/// otherwise returns that refusal.
pub fn check_principal(
    step: CreateStep<PrincipalNext>,
    principal: Option<ObjectRead<PrincipalKind>>,
) -> (next: Result<CreateStep<BindingsNext>, Refusal>)
    ensures
        match next {
            Ok(next) => {
                &&& principal_refusal(step.spec_reviewed().plan, principal) is None
                &&& next.spec_reviewed() == step.spec_reviewed()
                &&& next.spec_tenant_id() == step.spec_tenant_id()
                &&& next.spec_principal() == if step.spec_reviewed().plan.target_service_id is Some {
                    principal
                } else {
                    None
                }
                &&& next.spec_bindings() == step.spec_bindings()
            },
            Err(refusal) => principal_refusal(step.spec_reviewed().plan, principal) == Some(
                refusal,
            ),
        },
{
    let has_target = step.reviewed.plan.target_service_id.is_some();
    if has_target && principal.is_none() {
        return Err(Refusal::TargetServiceMissing);
    }
    let kept_principal = if has_target {
        principal
    } else {
        None
    };
    let CreateStep {
        reviewed: kept,
        tenant_id: tenant_kept,
        principal: _,
        bindings: bindings_kept,
        next: _,
    } = step;
    Ok(
        CreateStep {
            reviewed: kept,
            tenant_id: tenant_kept,
            principal: kept_principal,
            bindings: bindings_kept,
            next: PhantomData,
        },
    )
}

/// The rows of the plan's bindings, locked `FOR SHARE` in one statement:
/// passes exactly when every binding the plan allows is found and is the
/// actor's, keeping the rows and carrying the rest; otherwise
/// `BindingNotActors`.
pub fn check_bindings(step: CreateStep<BindingsNext>, bindings: Vec<BindingRead>) -> (next: Result<
    CreateStep<StoredObjectsNext>,
    Refusal,
>)
    ensures
        match next {
            Ok(next) => {
                &&& bindings_held(
                    step.spec_reviewed().plan.allowed_binding_ids@,
                    bindings@,
                    step.spec_reviewed().plan.actor_principal_id.bytes@,
                )
                &&& next.spec_reviewed() == step.spec_reviewed()
                &&& next.spec_tenant_id() == step.spec_tenant_id()
                &&& next.spec_principal() == step.spec_principal()
                &&& next.spec_bindings() == bindings@
            },
            Err(refusal) => {
                &&& !bindings_held(
                    step.spec_reviewed().plan.allowed_binding_ids@,
                    bindings@,
                    step.spec_reviewed().plan.actor_principal_id.bytes@,
                )
                &&& refusal == Refusal::BindingNotActors
            },
        },
{
    if !bindings_are_actors(
        step.reviewed.plan.allowed_binding_ids.as_slice(),
        bindings.as_slice(),
        step.reviewed.plan.actor_principal_id.bytes.as_slice(),
    ) {
        return Err(Refusal::BindingNotActors);
    }
    let CreateStep {
        reviewed: kept,
        tenant_id: tenant_kept,
        principal: principal_kept,
        bindings: _,
        next: _,
    } = step;
    Ok(
        CreateStep {
            reviewed: kept,
            tenant_id: tenant_kept,
            principal: principal_kept,
            bindings,
            next: PhantomData,
        },
    )
}

/// The plan's resource servers, read `FOR SHARE` in one statement (the
/// service's `read_resource_servers`, which refuses nothing itself), then
/// every stored object the plan carries against the plan's (the service's
/// `check_stored_objects`): stages the insert exactly when
/// `objects_refusal` is none, with what was reviewed and the tenant;
/// otherwise returns that refusal.
pub fn check_stored_objects(
    step: CreateStep<StoredObjectsNext>,
    resource_servers: &[ObjectRead<ResourceServerKind>],
) -> (staged: Result<StagedChange, Refusal>)
    ensures
        match staged {
            Ok(staged) => {
                &&& objects_refusal(
                    step.spec_reviewed().plan,
                    step.spec_bindings(),
                    resource_servers@,
                    step.spec_principal(),
                ) is None
                &&& staged.spec_reviewed() == step.spec_reviewed()
                &&& staged.spec_tenant_id() == step.spec_tenant_id()
            },
            Err(refusal) => objects_refusal(
                step.spec_reviewed().plan,
                step.spec_bindings(),
                resource_servers@,
                step.spec_principal(),
            ) == Some(refusal),
        },
{
    if let Some(refusal) = compare_objects(
        &step.reviewed.plan,
        step.bindings.as_slice(),
        resource_servers,
        &step.principal,
    ) {
        return Err(refusal);
    }
    let CreateStep { reviewed: kept, tenant_id: tenant_kept, principal: _, bindings: _, next: _ } =
        step;
    Ok(StagedChange { reviewed: kept, tenant_id: tenant_kept })
}

/// No row from `at` to `to` is of `id`, so the first one from `at` on is
/// the first one from `to` on.
proof fn first_assignment_after(rows: Seq<Assignment>, id: Seq<u8>, at: int, to: int)
    requires
        0 <= at <= to <= rows.len(),
        forall|k: int| at <= k < to ==> (#[trigger] rows[k]).resource_server_id.bytes@ != id,
    ensures
        first_assignment(rows, id, at) == first_assignment(rows, id, to),
    decreases to - at,
{
    if at < to {
        first_assignment_after(rows, id, at + 1, to);
    }
}

/// The ID of each assignment row, in row order.
fn assignment_ids(rows: &[Assignment]) -> (keys: Vec<&[u8]>)
    ensures
        keys@.len() == rows@.len(),
        forall|k: int|
            0 <= k < rows@.len() ==> keys@[k]@ == (#[trigger] rows@[k]).resource_server_id.bytes@,
{
    let mut keys: Vec<&[u8]> = Vec::new();
    let mut at: usize = 0;
    while at < rows.len()
        invariant
            at <= rows@.len(),
            keys@.len() == at,
            forall|k: int|
                0 <= k < at ==> keys@[k]@ == (#[trigger] rows@[k]).resource_server_id.bytes@,
        decreases rows@.len() - at,
    {
        keys.push(rows[at].resource_server_id.bytes.as_slice());
        at += 1;
    }
    keys
}

/// [`assignment_refusal`]: the rows sorted by ID once, then a binary search
/// for each resource server; O((n + m) log m) comparisons for n resource
/// servers and m rows.
fn scan_assignments(ids: &[ResourceServerId], rows: &[Assignment]) -> (refusal: Option<Refusal>)
    ensures
        refusal == assignment_refusal(ids@, rows@, 0),
{
    let keys = assignment_ids(rows);
    let order = sort_rows(keys.as_slice(), 0, keys.len());
    let mut at: usize = 0;
    while at < ids.len()
        invariant
            at <= ids@.len(),
            assignment_refusal(ids@, rows@, 0) == assignment_refusal(ids@, rows@, at as int),
            keys@.len() == rows@.len(),
            forall|k: int|
                0 <= k < rows@.len() ==> keys@[k]@ == (#[trigger] rows@[k]).resource_server_id.bytes@,
            sorted_rows(slice_views(keys@), order@, 0, keys@.len() as int),
        decreases ids@.len() - at,
    {
        let id = ids[at].bytes.as_slice();
        match find_first(keys.as_slice(), order.as_slice(), id) {
            None => {
                proof {
                    first_assignment_after(rows@, id@, 0, rows@.len() as int);
                }
                return Some(Refusal::AssignmentMissing);
            },
            Some(row) => {
                proof {
                    first_assignment_after(rows@, id@, 0, row as int);
                }
                if !rows[row].enabled {
                    return Some(Refusal::AssignmentDisabled);
                }
            },
        }
        at += 1;
    }
    None
}

/// Row `r` is the assignment (the first row) of one of the resource
/// servers `ids`.
spec fn named(ids: Seq<ResourceServerId>, rows: Seq<Assignment>, r: int) -> bool {
    exists|k: int| 0 <= k < ids.len() && #[trigger] first_row(rows, ids[k].bytes@, r)
}

/// Row `r` is named, and its allowed scopes hold `scope`.
spec fn named_allows(
    ids: Seq<ResourceServerId>,
    rows: Seq<Assignment>,
    r: int,
    scope: Seq<u8>,
) -> bool {
    &&& named(ids, rows, r)
    &&& views(rows[r].allowed_scopes@).contains(scope)
}

/// Some named row allows `scope`.
spec fn some_named_allows(
    ids: Seq<ResourceServerId>,
    rows: Seq<Assignment>,
    scope: Seq<u8>,
) -> bool {
    exists|r: int| #[trigger] named_allows(ids, rows, r, scope)
}

/// The bytes of each string of `list`, in its order.
fn opaque_keys<Kind>(list: &[Opaque<Kind>]) -> (keys: Vec<&[u8]>)
    ensures
        keys@.len() == list@.len(),
        forall|k: int| 0 <= k < list@.len() ==> keys@[k]@ == (#[trigger] list@[k]).bytes@,
{
    let mut keys: Vec<&[u8]> = Vec::new();
    let mut at: usize = 0;
    while at < list.len()
        invariant
            at <= list@.len(),
            keys@.len() == at,
            forall|k: int| 0 <= k < at ==> keys@[k]@ == (#[trigger] list@[k]).bytes@,
        decreases list@.len() - at,
    {
        keys.push(list[at].bytes.as_slice());
        at += 1;
    }
    keys
}

/// `tokens` with the bytes of each of `scopes` after them, in order.
fn push_scopes<'a>(tokens: &mut Vec<&'a [u8]>, scopes: &'a [ScopeToken])
    ensures
        slice_views(final(tokens)@) == slice_views(old(tokens)@) + views(scopes@),
{
    let ghost start = slice_views(tokens@);
    let mut at: usize = 0;
    proof {
        assert(slice_views(tokens@) =~= start + views(scopes@.take(0)));
    }
    while at < scopes.len()
        invariant
            at <= scopes@.len(),
            start == slice_views(old(tokens)@),
            slice_views(tokens@) == start + views(scopes@.take(at as int)),
        decreases scopes@.len() - at,
    {
        let ghost prior = tokens@;
        tokens.push(scopes[at].bytes.as_slice());
        proof {
            assert(slice_views(tokens@) =~= slice_views(prior).push(scopes@[at as int].bytes@));
            assert(scopes@.take(at + 1) =~= scopes@.take(at as int).push(scopes@[at as int]));
            assert(views(scopes@.take(at + 1)) =~= views(scopes@.take(at as int)).push(
                scopes@[at as int].bytes@,
            ));
            assert(slice_views(tokens@) =~= start + views(scopes@.take(at + 1)));
        }
        at += 1;
    }
    assert(scopes@.take(scopes@.len() as int) =~= scopes@);
}

/// The allowed scopes of each named row, once for each row however often
/// the plan names its resource server: each is a named row's, and each of
/// a named row's is there. The rows and the IDs sorted once, then two
/// binary searches for each row; O((n + m) log (n + m) + s) comparisons
/// for n resource servers, m rows and s allowed scopes.
fn named_scopes<'a>(ids: &[ResourceServerId], rows: &'a [Assignment]) -> (tokens: Vec<&'a [u8]>)
    ensures
        forall|i: int|
            0 <= i < tokens@.len() ==> #[trigger] some_named_allows(ids@, rows@, tokens@[i]@),
        forall|r: int, scope: Seq<u8>| #[trigger]
            named_allows(ids@, rows@, r, scope) ==> slice_views(tokens@).contains(scope),
{
    let keys = assignment_ids(rows);
    let order = sort_rows(keys.as_slice(), 0, keys.len());
    let plan = opaque_keys(ids);
    let plan_order = sort_rows(plan.as_slice(), 0, plan.len());
    let mut tokens: Vec<&'a [u8]> = Vec::new();
    let mut at: usize = 0;
    while at < rows.len()
        invariant
            at <= rows@.len(),
            keys@.len() == rows@.len(),
            forall|k: int|
                0 <= k < rows@.len() ==> keys@[k]@ == (#[trigger] rows@[k]).resource_server_id.bytes@,
            sorted_rows(slice_views(keys@), order@, 0, keys@.len() as int),
            plan@.len() == ids@.len(),
            forall|k: int| 0 <= k < ids@.len() ==> plan@[k]@ == (#[trigger] ids@[k]).bytes@,
            sorted_rows(slice_views(plan@), plan_order@, 0, plan@.len() as int),
            forall|i: int|
                0 <= i < tokens@.len() ==> #[trigger] some_named_allows(ids@, rows@, tokens@[i]@),
            forall|r: int, scope: Seq<u8>|
                r < at && #[trigger] named_allows(ids@, rows@, r, scope) ==> slice_views(
                    tokens@,
                ).contains(scope),
        decreases rows@.len() - at,
    {
        let id = rows[at].resource_server_id.bytes.as_slice();
        let found = find_first(keys.as_slice(), order.as_slice(), id);
        let listed = find_first(plan.as_slice(), plan_order.as_slice(), id);
        let is_named = match (found, listed) {
            (Some(row), Some(_)) => row == at,
            _ => false,
        };
        proof {
            if is_named {
                let k = listed->0 as int;
                assert(ids@[k].bytes@ == id@);
                assert forall|j: int| 0 <= j < at implies (
                #[trigger] rows@[j]).resource_server_id.bytes@ != id@ by {
                    assert(keys@[j]@ == rows@[j].resource_server_id.bytes@);
                }
                assert(first_row(rows@, ids@[k].bytes@, at as int));
                assert(named(ids@, rows@, at as int));
            } else if named(ids@, rows@, at as int) {
                let k = choose|k: int|
                    0 <= k < ids@.len() && #[trigger] first_row(rows@, ids@[k].bytes@, at as int);
                assert(ids@[k].bytes@ == id@);
                assert(keys@[at as int]@ == id@);
                assert(plan@[k]@ == id@);
                match found {
                    Some(row) => {
                        assert(keys@[row as int]@ == rows@[row as int].resource_server_id.bytes@);
                    },
                    None => {},
                }
                assert(false);
            }
        }
        if is_named {
            let ghost before = tokens@;
            let ghost row = rows@[at as int];
            push_scopes(&mut tokens, rows[at].allowed_scopes.as_slice());
            proof {
                let added = views(row.allowed_scopes@);
                assert(slice_views(tokens@) == slice_views(before) + added);
                assert(slice_views(tokens@).len() == tokens@.len());
                assert(slice_views(before).len() == before.len());
                assert forall|i: int| 0 <= i < tokens@.len() implies #[trigger] some_named_allows(
                    ids@,
                    rows@,
                    tokens@[i]@,
                ) by {
                    assert(slice_views(tokens@)[i] == tokens@[i]@);
                    if i < before.len() {
                        assert(slice_views(before)[i] == before[i]@);
                        assert(tokens@[i]@ == before[i]@);
                    } else {
                        let s = i - before.len();
                        assert(slice_views(tokens@)[i] == added[s]);
                        assert(added[s] == tokens@[i]@);
                        assert(added.contains(tokens@[i]@));
                        assert(named_allows(ids@, rows@, at as int, tokens@[i]@));
                    }
                }
                assert forall|r: int, scope: Seq<u8>|
                    r < at + 1 && #[trigger] named_allows(
                        ids@,
                        rows@,
                        r,
                        scope,
                    ) implies slice_views(tokens@).contains(scope) by {
                    if r < at {
                        let j = choose|j: int|
                            0 <= j < slice_views(before).len() && slice_views(before)[j] == scope;
                        assert(slice_views(tokens@)[j] == scope);
                    } else {
                        let s = choose|s: int| 0 <= s < added.len() && added[s] == scope;
                        assert(slice_views(tokens@)[before.len() + s] == scope);
                    }
                }
            }
        }
        at += 1;
    }
    tokens
}

/// [`scopes_assigned`]: the allowed scopes of the named rows gathered once
/// ([`named_scopes`]) and sorted, then a binary search for each scope;
/// O((n + m + s + t) log (n + m + s)) comparisons for n resource servers,
/// m rows, s allowed scopes and t scopes.
fn scopes_are_assigned(
    scopes: &[ScopeToken],
    ids: &[ResourceServerId],
    rows: &[Assignment],
) -> (assigned: bool)
    ensures
        assigned == scopes_assigned(scopes@, ids@, rows@),
{
    let tokens = named_scopes(ids, rows);
    let order = sort_rows(tokens.as_slice(), 0, tokens.len());
    let mut at: usize = 0;
    while at < scopes.len()
        invariant
            at <= scopes@.len(),
            forall|i: int|
                0 <= i < tokens@.len() ==> #[trigger] some_named_allows(ids@, rows@, tokens@[i]@),
            forall|r: int, scope: Seq<u8>| #[trigger]
                named_allows(ids@, rows@, r, scope) ==> slice_views(tokens@).contains(scope),
            sorted_rows(slice_views(tokens@), order@, 0, tokens@.len() as int),
            forall|i: int|
                0 <= i < at ==> scope_assigned(ids@, rows@, #[trigger] scopes@[i].bytes@),
        decreases scopes@.len() - at,
    {
        let scope = scopes[at].bytes.as_slice();
        assert(scope@ == scopes@[at as int].bytes@);
        let found = find_first(tokens.as_slice(), order.as_slice(), scope);
        proof {
            match found {
                None => {
                    if scope_assigned(ids@, rows@, scope@) {
                        let (k, r) = choose|k: int, r: int|
                            0 <= k < ids@.len() && #[trigger] first_row(rows@, ids@[k].bytes@, r)
                                && views(rows@[r].allowed_scopes@).contains(scope@);
                        assert(named(ids@, rows@, r));
                        assert(named_allows(ids@, rows@, r, scope@));
                        let views_of = slice_views(tokens@);
                        let j = choose|j: int| 0 <= j < views_of.len() && views_of[j] == scope@;
                        assert(tokens@[j]@ == scope@);
                    }
                },
                Some(j) => {
                    let token = tokens@[j as int]@;
                    assert(some_named_allows(ids@, rows@, token));
                    let r = choose|r: int| #[trigger] named_allows(ids@, rows@, r, token);
                    let k = choose|k: int|
                        0 <= k < ids@.len() && #[trigger] first_row(rows@, ids@[k].bytes@, r);
                    assert(scope_assigned(ids@, rows@, scope@));
                },
            }
        }
        if found.is_none() {
            return false;
        }
        at += 1;
    }
    true
}

/// No row from `at` to `to` is of `id`, so the first one from `at` on is
/// the first one from `to` on.
proof fn first_holder_after(rows: Seq<BindingRead>, id: Seq<u8>, at: int, to: int)
    requires
        0 <= at <= to <= rows.len(),
        forall|k: int| at <= k < to ==> (#[trigger] rows[k]).id.bytes@ != id,
    ensures
        first_holder(rows, id, at) == first_holder(rows, id, to),
    decreases to - at,
{
    if at < to {
        first_holder_after(rows, id, at + 1, to);
    }
}

/// The ID of each binding row, in row order.
fn binding_ids(rows: &[BindingRead]) -> (keys: Vec<&[u8]>)
    ensures
        keys@.len() == rows@.len(),
        forall|k: int| 0 <= k < rows@.len() ==> keys@[k]@ == (#[trigger] rows@[k]).id.bytes@,
{
    let mut keys: Vec<&[u8]> = Vec::new();
    let mut at: usize = 0;
    while at < rows.len()
        invariant
            at <= rows@.len(),
            keys@.len() == at,
            forall|k: int| 0 <= k < at ==> keys@[k]@ == (#[trigger] rows@[k]).id.bytes@,
        decreases rows@.len() - at,
    {
        keys.push(rows[at].id.bytes.as_slice());
        at += 1;
    }
    keys
}

/// [`bindings_held`]: the rows sorted by ID once, then a binary search for
/// each binding; O((n + m) log m) comparisons for n bindings and m rows.
fn bindings_are_actors(ids: &[BindingId], rows: &[BindingRead], actor: &[u8]) -> (held: bool)
    ensures
        held == bindings_held(ids@, rows@, actor@),
{
    let keys = binding_ids(rows);
    let order = sort_rows(keys.as_slice(), 0, keys.len());
    let mut at: usize = 0;
    while at < ids.len()
        invariant
            at <= ids@.len(),
            forall|k: int|
                0 <= k < at ==> first_holder(rows@, #[trigger] ids@[k].bytes@, 0) == Some(actor@),
            keys@.len() == rows@.len(),
            forall|k: int| 0 <= k < rows@.len() ==> keys@[k]@ == (#[trigger] rows@[k]).id.bytes@,
            sorted_rows(slice_views(keys@), order@, 0, keys@.len() as int),
        decreases ids@.len() - at,
    {
        let id = ids[at].bytes.as_slice();
        let held = match find_first(keys.as_slice(), order.as_slice(), id) {
            Some(row) => {
                proof {
                    first_holder_after(rows@, id@, 0, row as int);
                }
                equal(rows[row].workload_principal_id.bytes.as_slice(), actor)
            },
            None => {
                proof {
                    first_holder_after(rows@, id@, 0, rows@.len() as int);
                }
                false
            },
        };
        if !held {
            assert(first_holder(rows@, ids@[at as int].bytes@, 0) != Some(actor@));
            return false;
        }
        at += 1;
    }
    true
}

/// An ID and revision, as compared.
struct Key {
    id: Vec<u8>,
    revision: i64,
}

spec fn key_views(keys: Seq<Key>) -> Seq<(Seq<u8>, i64)> {
    keys.map_values(|key: Key| (key.id@, key.revision))
}

/// `keys` with the key of `id` and `revision` last.
fn push_key(keys: &mut Vec<Key>, id: &[u8], revision: i64)
    ensures
        key_views(final(keys)@) == key_views(old(keys)@).push((id@, revision)),
{
    keys.push(Key { id: vstd::slice::slice_to_vec(id), revision });
    assert(key_views(keys@) =~= key_views(old(keys)@).push((id@, revision)));
}

fn push_planned<Kind>(keys: &mut Vec<Key>, objects: &[ObjectKey<Kind>])
    ensures
        key_views(final(keys)@) == key_views(old(keys)@) + planned_keys_of(objects@),
{
    let ghost start = key_views(keys@);
    let mut at: usize = 0;
    while at < objects.len()
        invariant
            at <= objects@.len(),
            start == key_views(old(keys)@),
            key_views(keys@) == start + planned_keys_of(objects@.take(at as int)),
        decreases objects@.len() - at,
    {
        let object = &objects[at];
        push_key(keys, object.id.bytes.as_slice(), object.revision.0);
        proof {
            let done = objects@.take(at as int);
            assert(objects@.take(at + 1) =~= done.push(objects@[at as int]));
            assert(planned_keys_of(objects@.take(at + 1)) =~= planned_keys_of(done).push(
                planned_key(objects@[at as int]),
            ));
            assert(key_views(keys@) =~= start + planned_keys_of(objects@.take(at + 1)));
        }
        at += 1;
    }
    assert(objects@.take(objects@.len() as int) =~= objects@);
}

fn push_read<Kind>(keys: &mut Vec<Key>, flags: &mut Vec<bool>, objects: &[ObjectRead<Kind>])
    ensures
        key_views(final(keys)@) == key_views(old(keys)@) + read_keys_of(objects@),
        final(flags)@ == old(flags)@ + read_flags_of(objects@),
{
    let ghost start = key_views(keys@);
    let ghost start_flags = flags@;
    let mut at: usize = 0;
    while at < objects.len()
        invariant
            at <= objects@.len(),
            start == key_views(old(keys)@),
            start_flags == old(flags)@,
            key_views(keys@) == start + read_keys_of(objects@.take(at as int)),
            flags@ == start_flags + read_flags_of(objects@.take(at as int)),
        decreases objects@.len() - at,
    {
        let object = &objects[at];
        push_key(keys, object.id.bytes.as_slice(), object.revision.0);
        flags.push(object.as_planned);
        proof {
            let done = objects@.take(at as int);
            assert(objects@.take(at + 1) =~= done.push(objects@[at as int]));
            assert(read_keys_of(objects@.take(at + 1)) =~= read_keys_of(done).push(
                read_key(objects@[at as int]),
            ));
            assert(read_flags_of(objects@.take(at + 1)) =~= read_flags_of(done).push(
                objects@[at as int].as_planned,
            ));
            assert(key_views(keys@) =~= start + read_keys_of(objects@.take(at + 1)));
            assert(flags@ =~= start_flags + read_flags_of(objects@.take(at + 1)));
        }
        at += 1;
    }
    assert(objects@.take(objects@.len() as int) =~= objects@);
}

fn push_bindings(keys: &mut Vec<Key>, flags: &mut Vec<bool>, rows: &[BindingRead])
    ensures
        key_views(final(keys)@) == key_views(old(keys)@) + binding_keys_of(rows@),
        final(flags)@ == old(flags)@ + binding_flags_of(rows@),
{
    let ghost start = key_views(keys@);
    let ghost start_flags = flags@;
    let mut at: usize = 0;
    while at < rows.len()
        invariant
            at <= rows@.len(),
            start == key_views(old(keys)@),
            start_flags == old(flags)@,
            key_views(keys@) == start + binding_keys_of(rows@.take(at as int)),
            flags@ == start_flags + binding_flags_of(rows@.take(at as int)),
        decreases rows@.len() - at,
    {
        let row = &rows[at];
        push_key(keys, row.id.bytes.as_slice(), row.revision.0);
        flags.push(row.as_planned);
        proof {
            let done = rows@.take(at as int);
            assert(rows@.take(at + 1) =~= done.push(rows@[at as int]));
            assert(binding_keys_of(rows@.take(at + 1)) =~= binding_keys_of(done).push(
                binding_key(rows@[at as int]),
            ));
            assert(binding_flags_of(rows@.take(at + 1)) =~= binding_flags_of(done).push(
                rows@[at as int].as_planned,
            ));
            assert(key_views(keys@) =~= start + binding_keys_of(rows@.take(at + 1)));
            assert(flags@ =~= start_flags + binding_flags_of(rows@.take(at + 1)));
        }
        at += 1;
    }
    assert(rows@.take(rows@.len() as int) =~= rows@);
}

fn same_keys(a: &[Key], b: &[Key]) -> (same: bool)
    ensures
        same == (key_views(a@) == key_views(b@)),
{
    if a.len() != b.len() {
        assert(key_views(a@).len() != key_views(b@).len());
        return false;
    }
    let mut at: usize = 0;
    while at < a.len()
        invariant
            a@.len() == b@.len(),
            at <= a@.len(),
            forall|i: int| 0 <= i < at ==> #[trigger] key_views(a@)[i] == key_views(b@)[i],
        decreases a@.len() - at,
    {
        if !(equal(a[at].id.as_slice(), b[at].id.as_slice()) && a[at].revision == b[at].revision) {
            assert(key_views(a@)[at as int] != key_views(b@)[at as int]);
            return false;
        }
        at += 1;
    }
    assert(key_views(a@) =~= key_views(b@));
    true
}

fn all_true(flags: &[bool]) -> (all: bool)
    ensures
        all == !flags@.contains(false),
{
    let mut at: usize = 0;
    while at < flags.len()
        invariant
            at <= flags@.len(),
            forall|i: int| 0 <= i < at ==> #[trigger] flags@[i],
        decreases flags@.len() - at,
    {
        if !flags[at] {
            assert(flags@[at as int] == false);
            return false;
        }
        at += 1;
    }
    true
}

fn compare_objects(
    plan: &GrantCreatePlan,
    bindings: &[BindingRead],
    resource_servers: &[ObjectRead<ResourceServerKind>],
    principal: &Option<ObjectRead<PrincipalKind>>,
) -> (refusal: Option<Refusal>)
    ensures
        refusal == objects_refusal(*plan, bindings@, resource_servers@, *principal),
{
    let mut read: Vec<Key> = Vec::new();
    let mut flags: Vec<bool> = Vec::new();
    assert(key_views(read@) =~= Seq::empty());
    push_bindings(&mut read, &mut flags, bindings);
    push_read(&mut read, &mut flags, resource_servers);
    assert(key_views(read@) =~= binding_keys_of(bindings@) + read_keys_of(resource_servers@));
    assert(flags@ =~= binding_flags_of(bindings@) + read_flags_of(resource_servers@));
    if let Some(object) = principal {
        push_key(&mut read, object.id.bytes.as_slice(), object.revision.0);
        flags.push(object.as_planned);
    }
    assert(key_views(read@) =~= read_keys(bindings@, resource_servers@, *principal));
    assert(flags@ =~= read_as_planned(bindings@, resource_servers@, *principal));
    let mut planned: Vec<Key> = Vec::new();
    assert(key_views(planned@) =~= Seq::empty());
    push_planned(&mut planned, plan.bindings.as_slice());
    push_planned(&mut planned, plan.resource_servers.as_slice());
    assert(key_views(planned@) =~= planned_keys_of(plan.bindings@) + planned_keys_of(
        plan.resource_servers@,
    ));
    if let Some(object) = &plan.service_principal {
        push_key(&mut planned, object.id.bytes.as_slice(), object.revision.0);
    }
    assert(key_views(planned@) =~= planned_keys(*plan));
    if !same_keys(read.as_slice(), planned.as_slice()) {
        return Some(Refusal::StaleRevision);
    }
    if !all_true(flags.as_slice()) {
        return Some(Refusal::PlanIntegrity);
    }
    None
}

// ---------------------------------------------------------------------------
// finish_approval
// ---------------------------------------------------------------------------
/// The proof that the byte-wise order is asymmetric, irreflexivity included:
/// both ways round would put `a` before itself.
proof fn lex_lt_asymmetric(a: Seq<u8>, b: Seq<u8>)
    ensures
        lex_lt(a, b) ==> !lex_lt(b, a),
{
    lex_lt_irreflexive(a);
    if lex_lt(a, b) && lex_lt(b, a) {
        lex_lt_transitive(a, b, a);
    }
}

/// How many times `list` holds `item`.
pub open spec fn count(list: Seq<Seq<u8>>, item: Seq<u8>) -> nat
    decreases list.len(),
{
    if list.len() == 0 {
        0
    } else {
        count(list.drop_last(), item) + if list.last() == item {
            1nat
        } else {
            0nat
        }
    }
}

/// Ascending byte-wise, repeats allowed.
pub open spec fn ascending(list: Seq<Seq<u8>>) -> bool {
    forall|i: int| 0 < i < list.len() ==> !lex_lt(#[trigger] list[i], list[i - 1])
}

/// `written` is the byte-sorted copy of `planned`: ascending, with each
/// string as many times, so repeats are kept.
pub open spec fn sorted_copy(written: Seq<Seq<u8>>, planned: Seq<Seq<u8>>) -> bool {
    &&& ascending(written)
    &&& forall|item: Seq<u8>| #[trigger] count(written, item) == count(planned, item)
}

/// Whether two optional IDs are the same bytes, or both absent.
pub open spec fn same_option<Kind>(a: Option<Opaque<Kind>>, b: Option<Opaque<Kind>>) -> bool {
    match a {
        Some(a) => match b {
            Some(b) => a.bytes@ == b.bytes@,
            None => false,
        },
        None => b is None,
    }
}

/// The row is the planned grant in the tenant at revision 1, its JSON
/// members as the service compared them.
pub open spec fn written_as_planned(
    row: WrittenGrant,
    tenant_id: TenantId,
    plan: GrantCreatePlan,
    json: JsonEqual,
) -> bool {
    &&& row.id.bytes@ == plan.grant_id.bytes@
    &&& row.tenant_id.bytes@ == tenant_id.bytes@
    &&& row.revision.0 == 1
    &&& row.name.bytes@ == plan.name.bytes@
    &&& row.actor_principal_id.bytes@ == plan.actor_principal_id.bytes@
    &&& same_option(row.target_service_id, plan.target_service_id)
    &&& row.mode == plan.mode
    &&& row.max_ttl == plan.max_ttl
    &&& row.valid_until == plan.valid_until
    &&& row.status == plan.status
    &&& row.activation_state == plan.activation_state
    &&& sorted_copy(views(row.allowed_binding_ids@), views(plan.allowed_binding_ids@))
    &&& sorted_copy(views(row.resource_server_ids@), views(plan.resource_server_ids@))
    &&& json.scopes
    &&& json.default_scopes
    &&& json.resource_constraints
}

/// The refusal after the write, in precedence order, or none.
pub open spec fn finish_refusal(
    reviewed: Reviewed,
    tenant_id: TenantId,
    row: WrittenGrant,
    json: JsonEqual,
    now: Microseconds,
) -> Option<Refusal> {
    if !written_as_planned(row, tenant_id, reviewed.plan, json) {
        Some(Refusal::PlanIntegrity)
    } else if now.0 >= reviewed.expires_at.0 {
        Some(Refusal::Expired)
    } else if reviewed.revision.0 == i64::MAX {
        Some(Refusal::RevisionOverflow)
    } else {
        None
    }
}

/// The approve event of `reviewed` at `now`: by the approver, on the
/// operation, from its revision to the next one.
pub open spec fn is_approve_event(
    record: AuditRecord,
    reviewed: Reviewed,
    now: Microseconds,
) -> bool {
    match record {
        AuditRecord::ApproveEvent { approve_event: event } => {
            &&& event.actor.bytes@ == reviewed.approver.bytes@
            &&& event.operation_id.bytes@ == reviewed.operation_id.bytes@
            &&& event.previous_revision == Some(reviewed.revision)
            &&& event.new_revision.0 == reviewed.revision.0 + 1
            &&& event.at == now
        },
        _ => false,
    }
}

/// The approval operation of `reviewed`: by the approver, linked to the
/// operation, with its digest and expected revision.
pub open spec fn is_approval_operation(record: AuditRecord, reviewed: Reviewed) -> bool {
    match record {
        AuditRecord::ApprovalOperation { approval_operation: operation } => {
            &&& operation.actor.bytes@ == reviewed.approver.bytes@
            &&& operation.approves.bytes@ == reviewed.operation_id.bytes@
            &&& operation.digest.bytes@ == reviewed.digest.bytes@
            &&& operation.expected_revision == reviewed.expected_revision
        },
        _ => false,
    }
}

/// The grant create event of `reviewed` at `now`: by the requester, on the
/// grant, from no revision to revision 1.
pub open spec fn is_grant_create_event(
    record: AuditRecord,
    reviewed: Reviewed,
    now: Microseconds,
) -> bool {
    match record {
        AuditRecord::GrantCreateEvent { grant_create_event: event } => {
            &&& event.actor.bytes@ == reviewed.requester.bytes@
            &&& event.grant_id.bytes@ == reviewed.plan.grant_id.bytes@
            &&& event.previous_revision is None
            &&& event.new_revision.0 == 1
            &&& event.at == now
        },
        _ => false,
    }
}

/// The consumption of the operation of `reviewed` at `now`.
pub open spec fn is_consume_applied(
    record: AuditRecord,
    reviewed: Reviewed,
    now: Microseconds,
) -> bool {
    match record {
        AuditRecord::ConsumeApplied { consume_applied: consume } => {
            &&& consume.operation_id.bytes@ == reviewed.operation_id.bytes@
            &&& consume.at == now
        },
        _ => false,
    }
}

/// `steps` are the four records of the approval of `reviewed` at `now`, in
/// the order they are written: the approve event, the approval operation,
/// the grant create event, the consume; every ID byte for byte, every other
/// field exactly.
pub open spec fn records_approval(
    steps: Seq<AuditRecord>,
    reviewed: Reviewed,
    now: Microseconds,
) -> bool {
    &&& steps.len() == 4
    &&& is_approve_event(steps[0], reviewed, now)
    &&& is_approval_operation(steps[1], reviewed)
    &&& is_grant_create_event(steps[2], reviewed, now)
    &&& is_consume_applied(steps[3], reviewed, now)
}

/// A copy of `id`. (Verus at the pinned commit panics on a call of
/// `Vec::clone` under `-V check-api-safety`.)
fn copy<Kind>(id: &Opaque<Kind>) -> (copy: Opaque<Kind>)
    ensures
        copy.bytes@ == id.bytes@,
{
    Opaque::new(vstd::slice::slice_to_vec(id.bytes.as_slice()))
}

/// Allows the commit exactly when `finish_refusal` is none, with what was
/// reviewed, the tenant, the one time `now` and the records
/// `records_approval` pins; otherwise returns that refusal, and the caller
/// rolls back. The next revision is computed only below `i64::MAX`.
// `vec!` is not among the macros the proof gate allows.
#[allow(clippy::vec_init_then_push)]
pub fn finish_approval(
    staged: StagedChange,
    row: &WrittenGrant,
    json: JsonEqual,
    now: Microseconds,
) -> (intent: Result<CommitIntent, Refusal>)
    ensures
        match intent {
            Ok(intent) => {
                &&& finish_refusal(
                    staged.spec_reviewed(),
                    staged.spec_tenant_id(),
                    *row,
                    json,
                    now,
                ) is None
                &&& intent.spec_reviewed() == staged.spec_reviewed()
                &&& intent.spec_tenant_id() == staged.spec_tenant_id()
                &&& intent.spec_at() == now
                &&& records_approval(intent.spec_steps(), staged.spec_reviewed(), now)
            },
            Err(refusal) => finish_refusal(
                staged.spec_reviewed(),
                staged.spec_tenant_id(),
                *row,
                json,
                now,
            ) == Some(refusal),
        },
{
    let StagedChange { reviewed: kept, tenant_id: tenant } = staged;
    if !check_written(row, &tenant, &kept.plan, &json) {
        return Err(Refusal::PlanIntegrity);
    }
    if now.0 >= kept.expires_at.0 {
        return Err(Refusal::Expired);
    }
    if kept.revision.0 == i64::MAX {
        return Err(Refusal::RevisionOverflow);
    }
    let mut steps: Vec<AuditRecord> = Vec::new();
    steps.push(
        AuditRecord::ApproveEvent {
            approve_event: ApproveEvent {
                actor: copy(&kept.approver),
                operation_id: copy(&kept.operation_id),
                previous_revision: Some(Revision(kept.revision.0)),
                new_revision: Revision(kept.revision.0 + 1),
                at: Microseconds(now.0),
            },
        },
    );
    steps.push(
        AuditRecord::ApprovalOperation {
            approval_operation: ApprovalOperation {
                actor: copy(&kept.approver),
                approves: copy(&kept.operation_id),
                digest: copy(&kept.digest),
                expected_revision: Revision(kept.expected_revision.0),
            },
        },
    );
    steps.push(
        AuditRecord::GrantCreateEvent {
            grant_create_event: GrantCreateEvent {
                actor: copy(&kept.requester),
                grant_id: copy(&kept.plan.grant_id),
                previous_revision: None,
                new_revision: Revision(1),
                at: Microseconds(now.0),
            },
        },
    );
    steps.push(
        AuditRecord::ConsumeApplied {
            consume_applied: ConsumeApplied {
                operation_id: copy(&kept.operation_id),
                at: Microseconds(now.0),
            },
        },
    );
    Ok(CommitIntent { reviewed: kept, tenant_id: tenant, at: now, steps })
}

fn check_written(
    row: &WrittenGrant,
    tenant_id: &TenantId,
    plan: &GrantCreatePlan,
    json: &JsonEqual,
) -> (same: bool)
    ensures
        same == written_as_planned(*row, *tenant_id, *plan, *json),
{
    equal(row.id.bytes.as_slice(), plan.grant_id.bytes.as_slice()) && equal(
        row.tenant_id.bytes.as_slice(),
        tenant_id.bytes.as_slice(),
    ) && row.revision.0 == 1 && equal(row.name.bytes.as_slice(), plan.name.bytes.as_slice())
        && equal(
        row.actor_principal_id.bytes.as_slice(),
        plan.actor_principal_id.bytes.as_slice(),
    ) && check_same_option(&row.target_service_id, &plan.target_service_id) && same_mode(
        &row.mode,
        &plan.mode,
    ) && row.max_ttl == plan.max_ttl && same_time(&row.valid_until, &plan.valid_until)
        && same_status(&row.status, &plan.status) && same_activation(
        &row.activation_state,
        &plan.activation_state,
    ) && check_sorted_copy(
        row.allowed_binding_ids.as_slice(),
        plan.allowed_binding_ids.as_slice(),
    ) && check_sorted_copy(row.resource_server_ids.as_slice(), plan.resource_server_ids.as_slice())
        && json.scopes && json.default_scopes && json.resource_constraints
}

fn check_same_option<Kind>(a: &Option<Opaque<Kind>>, b: &Option<Opaque<Kind>>) -> (same: bool)
    ensures
        same == same_option(*a, *b),
{
    match a {
        Some(a) => match b {
            Some(b) => equal(a.bytes.as_slice(), b.bytes.as_slice()),
            None => false,
        },
        None => b.is_none(),
    }
}

fn same_time(a: &Option<Microseconds>, b: &Option<Microseconds>) -> (same: bool)
    ensures
        same == (*a == *b),
{
    match a {
        Some(a) => match b {
            Some(b) => a.0 == b.0,
            None => false,
        },
        None => b.is_none(),
    }
}

fn same_mode(a: &GrantMode, b: &GrantMode) -> (same: bool)
    ensures
        same == (*a == *b),
{
    match a {
        GrantMode::Direct => matches!(b, GrantMode::Direct),
        GrantMode::Delegation => matches!(b, GrantMode::Delegation),
        GrantMode::Impersonation => matches!(b, GrantMode::Impersonation),
    }
}

fn same_status(a: &Status, b: &Status) -> (same: bool)
    ensures
        same == (*a == *b),
{
    match a {
        Status::Enabled => matches!(b, Status::Enabled),
        Status::Disabled => matches!(b, Status::Disabled),
    }
}

fn same_activation(a: &ActivationState, b: &ActivationState) -> (same: bool)
    ensures
        same == (*a == *b),
{
    match a {
        ActivationState::NotRequired => matches!(b, ActivationState::NotRequired),
        ActivationState::RequiresReapproval => matches!(b, ActivationState::RequiresReapproval),
    }
}

/// "Not after" byte-wise, as the relation `vstd`'s lemmas on sorted
/// sequences take.
spec fn not_after() -> spec_fn(Seq<u8>, Seq<u8>) -> bool {
    |a: Seq<u8>, b: Seq<u8>| !lex_lt(b, a)
}

/// "Not after" is transitive.
proof fn not_after_transitive(a: Seq<u8>, b: Seq<u8>, c: Seq<u8>)
    requires
        !lex_lt(b, a),
        !lex_lt(c, b),
    ensures
        !lex_lt(c, a),
{
    lex_lt_total(b, c);
    if lex_lt(c, a) && lex_lt(b, c) {
        lex_lt_transitive(b, c, a);
    }
}

/// "Not after" is a total order.
proof fn not_after_total()
    ensures
        vstd::relations::total_ordering(not_after()),
{
    let le = not_after();
    assert forall|a: Seq<u8>| #[trigger] le(a, a) by {
        lex_lt_irreflexive(a);
    }
    assert forall|a: Seq<u8>, b: Seq<u8>|
        #[trigger] le(a, b) && #[trigger] le(b, a) implies a == b by {
        lex_lt_total(a, b);
    }
    assert forall|a: Seq<u8>, b: Seq<u8>, c: Seq<u8>|
        #[trigger] le(a, b) && #[trigger] le(b, c) implies le(a, c) by {
        not_after_transitive(a, b, c);
    }
    assert forall|a: Seq<u8>, b: Seq<u8>| #[trigger] le(a, b) || #[trigger] le(b, a) by {
        lex_lt_asymmetric(a, b);
    }
}

/// In an ascending list, no string is before an earlier one.
proof fn ascending_pair(list: Seq<Seq<u8>>, i: int, j: int)
    requires
        ascending(list),
        0 <= i <= j < list.len(),
    ensures
        !lex_lt(list[j], list[i]),
    decreases j - i,
{
    if i == j {
        lex_lt_irreflexive(list[i]);
    } else {
        ascending_pair(list, i, j - 1);
        assert(!lex_lt(list[j], list[j - 1]));
        not_after_transitive(list[i], list[j - 1], list[j]);
    }
}

/// An ascending list is sorted by "not after", as `vstd` states sorted.
proof fn ascending_sorted_by(list: Seq<Seq<u8>>)
    requires
        ascending(list),
    ensures
        vstd::relations::sorted_by(list, not_after()),
{
    let le = not_after();
    assert forall|i: int, j: int| 0 <= i < j < list.len() implies #[trigger] le(list[i], list[j]) by {
        ascending_pair(list, i, j);
    }
}

/// How many times `list` holds `item` is `item`'s count in `list`'s
/// multiset.
proof fn count_in_multiset(list: Seq<Seq<u8>>, item: Seq<u8>)
    ensures
        count(list, item) == list.to_multiset().count(item),
    decreases list.len(),
{
    broadcast use vstd::seq_lib::group_to_multiset_ensures, vstd::multiset::group_multiset_axioms;

    if list.len() > 0 {
        count_in_multiset(list.drop_last(), item);
        assert(list.drop_last().push(list.last()) =~= list);
    }
}

/// Lists that hold each string as many times have the same multiset.
proof fn same_counts(a: Seq<Seq<u8>>, b: Seq<Seq<u8>>)
    requires
        forall|item: Seq<u8>| #[trigger] count(a, item) == count(b, item),
    ensures
        a.to_multiset() == b.to_multiset(),
{
    assert forall|item: Seq<u8>|
        #[trigger] a.to_multiset().count(item) == b.to_multiset().count(item) by {
        count_in_multiset(a, item);
        count_in_multiset(b, item);
        assert(count(a, item) == count(b, item));
    }
    assert(a.to_multiset() =~= b.to_multiset());
}

/// The byte-sorted copy of `planned` is unique: `written`, if it is one,
/// is `sorted`, any ascending list of `planned`'s strings, each as many
/// times.
proof fn sorted_copy_unique(written: Seq<Seq<u8>>, planned: Seq<Seq<u8>>, sorted: Seq<Seq<u8>>)
    requires
        sorted_copy(written, planned),
        ascending(sorted),
        sorted.to_multiset() == planned.to_multiset(),
    ensures
        written == sorted,
{
    same_counts(written, planned);
    not_after_total();
    ascending_sorted_by(written);
    ascending_sorted_by(sorted);
    vstd::seq_lib::lemma_sorted_unique(written, sorted, not_after());
}

/// The strings of a list of byte slices.
spec fn slice_views(list: Seq<&[u8]>) -> Seq<Seq<u8>> {
    Seq::new(list.len(), |i: int| list[i]@)
}

/// The strings of two ascending lists in one ascending list, each as many
/// times as in both together.
fn merge<'a>(left: &[&'a [u8]], right: &[&'a [u8]]) -> (merged: Vec<&'a [u8]>)
    requires
        ascending(slice_views(left@)),
        ascending(slice_views(right@)),
    ensures
        ascending(slice_views(merged@)),
        slice_views(merged@).to_multiset() == slice_views(left@).to_multiset().add(
            slice_views(right@).to_multiset(),
        ),
{
    broadcast use vstd::seq_lib::group_to_multiset_ensures, vstd::multiset::group_multiset_axioms;

    let ghost l = slice_views(left@);
    let ghost r = slice_views(right@);
    let mut merged: Vec<&'a [u8]> = Vec::new();
    let mut i: usize = 0;
    let mut j: usize = 0;
    proof {
        assert(l.take(0) =~= Seq::<Seq<u8>>::empty());
        assert(r.take(0) =~= Seq::<Seq<u8>>::empty());
        assert(slice_views(merged@) =~= Seq::<Seq<u8>>::empty());
        assert(slice_views(merged@).to_multiset() =~= l.take(0).to_multiset().add(
            r.take(0).to_multiset(),
        ));
    }
    while i < left.len() || j < right.len()
        invariant
            i <= left@.len(),
            j <= right@.len(),
            l == slice_views(left@),
            r == slice_views(right@),
            ascending(l),
            ascending(r),
            ascending(slice_views(merged@)),
            slice_views(merged@).to_multiset() == l.take(i as int).to_multiset().add(
                r.take(j as int).to_multiset(),
            ),
            0 < merged@.len() && i < left@.len() ==> !lex_lt(
                l[i as int],
                slice_views(merged@).last(),
            ),
            0 < merged@.len() && j < right@.len() ==> !lex_lt(
                r[j as int],
                slice_views(merged@).last(),
            ),
        decreases left@.len() + right@.len() - i - j,
    {
        let ghost before = slice_views(merged@);
        // The left one first among equal strings.
        let from_left = if i == left.len() {
            false
        } else if j == right.len() {
            true
        } else {
            !matches!(compare(right[j], left[i]), Order::Less)
        };
        if from_left {
            merged.push(left[i]);
            proof {
                assert(slice_views(merged@) =~= before.push(l[i as int]));
                assert(l.take(i + 1) =~= l.take(i as int).push(l[i as int]));
                vstd::seq_lib::to_multiset_build(before, l[i as int]);
                vstd::seq_lib::to_multiset_build(l.take(i as int), l[i as int]);
                assert(slice_views(merged@).to_multiset() =~= l.take(i + 1).to_multiset().add(
                    r.take(j as int).to_multiset(),
                ));
                if i + 1 < l.len() {
                    assert(!lex_lt(l[i + 1], l[i as int]));
                }
                if j < r.len() {
                    lex_lt_irreflexive(l[i as int]);
                    lex_lt_asymmetric(l[i as int], r[j as int]);
                }
            }
            i += 1;
        } else {
            merged.push(right[j]);
            proof {
                assert(slice_views(merged@) =~= before.push(r[j as int]));
                assert(r.take(j + 1) =~= r.take(j as int).push(r[j as int]));
                vstd::seq_lib::to_multiset_build(before, r[j as int]);
                vstd::seq_lib::to_multiset_build(r.take(j as int), r[j as int]);
                assert(slice_views(merged@).to_multiset() =~= l.take(i as int).to_multiset().add(
                    r.take(j + 1).to_multiset(),
                ));
                if j + 1 < r.len() {
                    assert(!lex_lt(r[j + 1], r[j as int]));
                }
                if i < l.len() {
                    lex_lt_asymmetric(r[j as int], l[i as int]);
                }
            }
            j += 1;
        }
    }
    proof {
        assert(l.take(l.len() as int) =~= l);
        assert(r.take(r.len() as int) =~= r);
    }
    merged
}

/// The strings of `list` from `start` to `end` in ascending byte order,
/// each as many times: a merge sort, O(n log n) comparisons.
fn sort_views<'a, Kind>(
    list: &'a [Opaque<Kind>],
    start: usize,
    end: usize,
) -> (sorted: Vec<&'a [u8]>)
    requires
        start <= end <= list@.len(),
    ensures
        ascending(slice_views(sorted@)),
        slice_views(sorted@).to_multiset() == views(
            list@.subrange(start as int, end as int),
        ).to_multiset(),
    decreases end - start,
{
    if end - start <= 1 {
        let mut sorted: Vec<&'a [u8]> = Vec::new();
        if start < end {
            sorted.push(list[start].bytes.as_slice());
        }
        assert(slice_views(sorted@) =~= views(list@.subrange(start as int, end as int)));
        return sorted;
    }
    let middle = start + (end - start) / 2;
    let left = sort_views(list, start, middle);
    let right = sort_views(list, middle, end);
    proof {
        let front = list@.subrange(start as int, middle as int);
        let back = list@.subrange(middle as int, end as int);
        assert(views(list@.subrange(start as int, end as int)) =~= views(front) + views(back));
        vstd::seq_lib::lemma_multiset_commutative(views(front), views(back));
    }
    merge(left.as_slice(), right.as_slice())
}

/// Whether `written` is the byte-sorted copy of `planned`: `planned`
/// sorted (O(n log n) comparisons), then compared with `written` string by
/// string. The sorted copy is unique, so `written` is it exactly when it is
/// equal to the sorted `planned`.
fn check_sorted_copy<Kind>(written: &[Opaque<Kind>], planned: &[Opaque<Kind>]) -> (same: bool)
    ensures
        same == sorted_copy(views(written@), views(planned@)),
{
    let ghost w = views(written@);
    let ghost p = views(planned@);
    if written.len() != planned.len() {
        proof {
            if sorted_copy(w, p) {
                same_counts(w, p);
                vstd::seq_lib::to_multiset_len(w);
                vstd::seq_lib::to_multiset_len(p);
            }
        }
        return false;
    }
    let sorted_planned = sort_views(planned, 0, planned.len());
    let sorted = sorted_planned.as_slice();
    let ghost s = slice_views(sorted@);
    proof {
        assert(planned@.subrange(0, planned@.len() as int) =~= planned@);
        vstd::seq_lib::to_multiset_len(s);
        vstd::seq_lib::to_multiset_len(p);
    }
    let mut at: usize = 0;
    while at < written.len()
        invariant
            at <= written@.len(),
            written@.len() == sorted@.len(),
            w == views(written@),
            p == views(planned@),
            s == slice_views(sorted@),
            ascending(s),
            s.to_multiset() == p.to_multiset(),
            forall|k: int| 0 <= k < at ==> w[k] == s[k],
        decreases written@.len() - at,
    {
        assert(w[at as int] == written@[at as int].bytes@);
        if !equal(written[at].bytes.as_slice(), sorted[at]) {
            proof {
                if sorted_copy(w, p) {
                    sorted_copy_unique(w, p, s);
                }
            }
            return false;
        }
        at += 1;
    }
    proof {
        assert(w =~= s);
        assert forall|item: Seq<u8>| #[trigger] count(w, item) == count(p, item) by {
            count_in_multiset(w, item);
            count_in_multiset(p, item);
        }
    }
    true
}

// ---------------------------------------------------------------------------
// The first row of an ID: the rows sorted by ID once, then a binary search
// ---------------------------------------------------------------------------
/// Row `a` of `keys` goes before row `b`: its ID is before `b`'s byte-wise,
/// or the same ID at an earlier row.
spec fn goes_before(keys: Seq<Seq<u8>>, a: int, b: int) -> bool {
    lex_lt(keys[a], keys[b]) || (keys[a] == keys[b] && a < b)
}

/// Each row of `order` goes before the next one.
spec fn in_order(keys: Seq<Seq<u8>>, order: Seq<usize>) -> bool {
    forall|q: int|
        0 < q < order.len() ==> goes_before(keys, order[q - 1] as int, #[trigger] order[q] as int)
}

/// The rows `start` to `end`.
spec fn span(start: int, end: int) -> Seq<usize> {
    Seq::new((end - start) as nat, |k: int| (start + k) as usize)
}

/// `order` holds the rows `start` to `end` of `keys`, each once, by ID, and
/// the rows of one ID in row order.
spec fn sorted_rows(keys: Seq<Seq<u8>>, order: Seq<usize>, start: int, end: int) -> bool {
    &&& in_order(keys, order)
    &&& order.to_multiset() == span(start, end).to_multiset()
}

/// "Goes before" is transitive.
proof fn goes_before_transitive(keys: Seq<Seq<u8>>, a: int, b: int, c: int)
    requires
        goes_before(keys, a, b),
        goes_before(keys, b, c),
    ensures
        goes_before(keys, a, c),
{
    if lex_lt(keys[a], keys[b]) && lex_lt(keys[b], keys[c]) {
        lex_lt_transitive(keys[a], keys[b], keys[c]);
    }
}

/// Of rows in order, each goes before every later one.
proof fn in_order_pair(keys: Seq<Seq<u8>>, order: Seq<usize>, p: int, q: int)
    requires
        in_order(keys, order),
        0 <= p < q < order.len(),
    ensures
        goes_before(keys, order[p] as int, order[q] as int),
    decreases q - p,
{
    if p + 1 < q {
        in_order_pair(keys, order, p, q - 1);
        goes_before_transitive(keys, order[p] as int, order[q - 1] as int, order[q] as int);
    }
}

/// Each row of `order` is one of the rows `start` to `end`.
proof fn in_span(order: Seq<usize>, start: int, end: int, q: int)
    requires
        0 <= start <= end <= usize::MAX,
        order.to_multiset() == span(start, end).to_multiset(),
        0 <= q < order.len(),
    ensures
        start <= order[q] < end,
{
    broadcast use vstd::seq_lib::group_to_multiset_ensures;

    let rows = span(start, end);
    assert(order.contains(order[q]));
    assert(order.to_multiset().count(order[q]) > 0);
    assert(rows.to_multiset().count(order[q]) > 0);
    assert(rows.contains(order[q]));
    let k = choose|k: int| 0 <= k < rows.len() && rows[k] == order[q];
    assert(rows[k] == (start + k) as usize);
}

/// Each of the rows `start` to `end` is in `order`, at `q`.
proof fn in_span_somewhere(order: Seq<usize>, start: int, end: int, row: int) -> (q: int)
    requires
        0 <= start <= row < end <= usize::MAX,
        order.to_multiset() == span(start, end).to_multiset(),
    ensures
        0 <= q < order.len(),
        order[q] == row,
{
    broadcast use vstd::seq_lib::group_to_multiset_ensures;

    let rows = span(start, end);
    assert(rows[row - start] == row as usize);
    assert(rows.contains(row as usize));
    assert(rows.to_multiset().count(row as usize) > 0);
    assert(order.to_multiset().count(row as usize) > 0);
    assert(order.contains(row as usize));
    choose|q: int| 0 <= q < order.len() && order[q] == row as usize
}

/// The rows of `order` are `keys`'s, as many as `keys` has.
proof fn sorted_rows_bounds(keys: Seq<Seq<u8>>, order: Seq<usize>)
    requires
        order.len() <= usize::MAX,
        sorted_rows(keys, order, 0, keys.len() as int),
    ensures
        order.len() == keys.len(),
        forall|q: int| 0 <= q < order.len() ==> #[trigger] order[q] < keys.len(),
{
    broadcast use vstd::seq_lib::group_to_multiset_ensures;

    assert(order.to_multiset().len() == span(0, keys.len() as int).to_multiset().len());
    assert forall|q: int| 0 <= q < order.len() implies #[trigger] order[q] < keys.len() by {
        in_span(order, 0, keys.len() as int, q);
    }
}

/// Of rows in order, those up to `middle`, whose ID is before `id`, all
/// have an ID before `id`.
proof fn all_before(keys: Seq<Seq<u8>>, order: Seq<usize>, id: Seq<u8>, middle: int)
    requires
        in_order(keys, order),
        0 <= middle < order.len(),
        lex_lt(keys[order[middle] as int], id),
    ensures
        forall|q: int| 0 <= q <= middle ==> lex_lt(keys[#[trigger] order[q] as int], id),
{
    assert forall|q: int| 0 <= q <= middle implies lex_lt(keys[#[trigger] order[q] as int], id) by {
        if q < middle {
            in_order_pair(keys, order, q, middle);
            if keys[order[q] as int] != keys[order[middle] as int] {
                lex_lt_transitive(keys[order[q] as int], keys[order[middle] as int], id);
            }
        }
    }
}

/// Of rows in order, those from `middle` on, whose ID is not before `id`,
/// all have an ID not before `id`.
proof fn none_before(keys: Seq<Seq<u8>>, order: Seq<usize>, id: Seq<u8>, middle: int)
    requires
        in_order(keys, order),
        0 <= middle < order.len(),
        !lex_lt(keys[order[middle] as int], id),
    ensures
        forall|q: int| middle <= q < order.len() ==> !lex_lt(keys[#[trigger] order[q] as int], id),
{
    let at = keys[order[middle] as int];
    assert forall|q: int| middle <= q < order.len() implies !lex_lt(
        keys[#[trigger] order[q] as int],
        id,
    ) by {
        if q > middle {
            in_order_pair(keys, order, middle, q);
            lex_lt_asymmetric(at, keys[order[q] as int]);
            lex_lt_irreflexive(at);
            not_after_transitive(id, at, keys[order[q] as int]);
        }
    }
}

/// Two runs of rows in order as one run in order, each row as many times.
/// Of rows of the same ID, the left run's first: each of its rows is before
/// each of the right run's.
fn merge_rows(keys: &[&[u8]], left: &[usize], right: &[usize]) -> (merged: Vec<usize>)
    requires
        in_order(slice_views(keys@), left@),
        in_order(slice_views(keys@), right@),
        forall|p: int| 0 <= p < left@.len() ==> #[trigger] left@[p] < keys@.len(),
        forall|q: int| 0 <= q < right@.len() ==> #[trigger] right@[q] < keys@.len(),
        forall|p: int, q: int|
            0 <= p < left@.len() && 0 <= q < right@.len() ==> #[trigger] left@[p]
                < #[trigger] right@[q],
    ensures
        in_order(slice_views(keys@), merged@),
        merged@.to_multiset() == left@.to_multiset().add(right@.to_multiset()),
{
    broadcast use vstd::seq_lib::group_to_multiset_ensures, vstd::multiset::group_multiset_axioms;

    let ghost ks = slice_views(keys@);
    let ghost l = left@;
    let ghost r = right@;
    let mut merged: Vec<usize> = Vec::new();
    let mut i: usize = 0;
    let mut j: usize = 0;
    proof {
        assert(l.take(0) =~= Seq::<usize>::empty());
        assert(r.take(0) =~= Seq::<usize>::empty());
        assert(merged@.to_multiset() =~= l.take(0).to_multiset().add(r.take(0).to_multiset()));
    }
    while i < left.len() || j < right.len()
        invariant
            i <= l.len(),
            j <= r.len(),
            ks == slice_views(keys@),
            l == left@,
            r == right@,
            in_order(ks, l),
            in_order(ks, r),
            forall|p: int| 0 <= p < l.len() ==> #[trigger] l[p] < keys@.len(),
            forall|q: int| 0 <= q < r.len() ==> #[trigger] r[q] < keys@.len(),
            forall|p: int, q: int|
                0 <= p < l.len() && 0 <= q < r.len() ==> #[trigger] l[p] < #[trigger] r[q],
            in_order(ks, merged@),
            merged@.to_multiset() == l.take(i as int).to_multiset().add(
                r.take(j as int).to_multiset(),
            ),
            0 < merged@.len() && i < l.len() ==> goes_before(
                ks,
                merged@.last() as int,
                l[i as int] as int,
            ),
            0 < merged@.len() && j < r.len() ==> goes_before(
                ks,
                merged@.last() as int,
                r[j as int] as int,
            ),
        decreases l.len() + r.len() - i - j,
    {
        let ghost before = merged@;
        // The left one first among rows of the same ID.
        let from_left = if i == left.len() {
            false
        } else if j == right.len() {
            true
        } else {
            !matches!(compare(keys[right[j]], keys[left[i]]), Order::Less)
        };
        if from_left {
            merged.push(left[i]);
            proof {
                assert(merged@ =~= before.push(l[i as int]));
                assert(l.take(i + 1) =~= l.take(i as int).push(l[i as int]));
                vstd::seq_lib::to_multiset_build(before, l[i as int]);
                vstd::seq_lib::to_multiset_build(l.take(i as int), l[i as int]);
                assert(merged@.to_multiset() =~= l.take(i + 1).to_multiset().add(
                    r.take(j as int).to_multiset(),
                ));
                if i + 1 < l.len() {
                    assert(goes_before(ks, l[i as int] as int, l[i + 1] as int));
                }
                if j < r.len() {
                    assert(l[i as int] < r[j as int]);
                    assert(ks[l[i as int] as int] == keys@[l[i as int] as int]@);
                    assert(ks[r[j as int] as int] == keys@[r[j as int] as int]@);
                }
            }
            i += 1;
        } else {
            merged.push(right[j]);
            proof {
                assert(merged@ =~= before.push(r[j as int]));
                assert(r.take(j + 1) =~= r.take(j as int).push(r[j as int]));
                vstd::seq_lib::to_multiset_build(before, r[j as int]);
                vstd::seq_lib::to_multiset_build(r.take(j as int), r[j as int]);
                assert(merged@.to_multiset() =~= l.take(i as int).to_multiset().add(
                    r.take(j + 1).to_multiset(),
                ));
                if j + 1 < r.len() {
                    assert(goes_before(ks, r[j as int] as int, r[j + 1] as int));
                }
                if i < l.len() {
                    assert(ks[l[i as int] as int] == keys@[l[i as int] as int]@);
                    assert(ks[r[j as int] as int] == keys@[r[j as int] as int]@);
                }
            }
            j += 1;
        }
    }
    proof {
        assert(l.take(l.len() as int) =~= l);
        assert(r.take(r.len() as int) =~= r);
    }
    merged
}

/// The rows `start` to `end` of `keys` as [`sorted_rows`] orders them: a
/// merge sort, O(n log n) comparisons.
fn sort_rows(keys: &[&[u8]], start: usize, end: usize) -> (order: Vec<usize>)
    requires
        start <= end <= keys@.len(),
    ensures
        sorted_rows(slice_views(keys@), order@, start as int, end as int),
    decreases end - start,
{
    if end - start <= 1 {
        let mut order: Vec<usize> = Vec::new();
        if start < end {
            order.push(start);
        }
        assert(order@ =~= span(start as int, end as int));
        return order;
    }
    let middle = start + (end - start) / 2;
    let left = sort_rows(keys, start, middle);
    let right = sort_rows(keys, middle, end);
    proof {
        assert forall|p: int| 0 <= p < left@.len() implies #[trigger] left@[p] < middle by {
            in_span(left@, start as int, middle as int, p);
        }
        assert forall|q: int| 0 <= q < right@.len() implies middle <= #[trigger] right@[q] < end by {
            in_span(right@, middle as int, end as int, q);
        }
        let front = span(start as int, middle as int);
        let back = span(middle as int, end as int);
        assert(span(start as int, end as int) =~= front + back);
        vstd::seq_lib::lemma_multiset_commutative(front, back);
    }
    merge_rows(keys, left.as_slice(), right.as_slice())
}

/// Where a binary search for `id` in `order` ends, at `low`: if a row of
/// `keys` is of `id`, the row at `low` is, and it is the first such row.
proof fn lower_bound(keys: Seq<Seq<u8>>, order: Seq<usize>, id: Seq<u8>, low: int)
    requires
        keys.len() <= usize::MAX,
        sorted_rows(keys, order, 0, keys.len() as int),
        0 <= low <= order.len(),
        forall|q: int| 0 <= q < low ==> lex_lt(keys[#[trigger] order[q] as int], id),
        forall|q: int| low <= q < order.len() ==> !lex_lt(keys[#[trigger] order[q] as int], id),
    ensures
        forall|row: int|
            0 <= row < keys.len() && #[trigger] keys[row] == id ==> {
                &&& low < order.len()
                &&& keys[order[low] as int] == id
                &&& order[low] <= row
            },
{
    lex_lt_irreflexive(id);
    assert forall|row: int| 0 <= row < keys.len() && #[trigger] keys[row] == id implies {
        &&& low < order.len()
        &&& keys[order[low] as int] == id
        &&& order[low] <= row
    } by {
        let q = in_span_somewhere(order, 0, keys.len() as int, row);
        if q > low {
            in_order_pair(keys, order, low, q);
        }
    }
}

/// The first row of `keys` whose ID is `id`, or `None`: a binary search of
/// `order`, O(log n) comparisons.
fn find_first(keys: &[&[u8]], order: &[usize], id: &[u8]) -> (found: Option<usize>)
    requires
        sorted_rows(slice_views(keys@), order@, 0, keys@.len() as int),
    ensures
        match found {
            Some(row) => {
                &&& row < keys@.len()
                &&& keys@[row as int]@ == id@
                &&& forall|k: int| 0 <= k < row ==> (#[trigger] keys@[k])@ != id@
            },
            None => forall|k: int| 0 <= k < keys@.len() ==> (#[trigger] keys@[k])@ != id@,
        },
{
    let ghost ks = slice_views(keys@);
    let mut low: usize = 0;
    let mut high: usize = order.len();
    proof {
        sorted_rows_bounds(ks, order@);
    }
    while low < high
        invariant
            low <= high <= order@.len(),
            ks == slice_views(keys@),
            order@.len() == keys@.len(),
            forall|q: int| 0 <= q < order@.len() ==> #[trigger] order@[q] < keys@.len(),
            sorted_rows(ks, order@, 0, keys@.len() as int),
            forall|q: int| 0 <= q < low ==> lex_lt(ks[#[trigger] order@[q] as int], id@),
            forall|q: int| high <= q < order@.len() ==> !lex_lt(ks[#[trigger] order@[q] as int], id@),
        decreases high - low,
    {
        let middle = low + (high - low) / 2;
        let row = order[middle];
        assert(ks[row as int] == keys@[row as int]@);
        if matches!(compare(keys[row], id), Order::Less) {
            proof {
                all_before(ks, order@, id@, middle as int);
            }
            low = middle + 1;
        } else {
            proof {
                lex_lt_asymmetric(id@, ks[row as int]);
                lex_lt_irreflexive(id@);
                none_before(ks, order@, id@, middle as int);
            }
            high = middle;
        }
    }
    proof {
        lower_bound(ks, order@, id@, low as int);
        assert forall|k: int| 0 <= k < keys@.len() && (#[trigger] keys@[k])@ == id@ implies {
            &&& low < order@.len()
            &&& ks[order@[low as int] as int] == id@
            &&& order@[low as int] <= k
        } by {
            assert(ks[k] == keys@[k]@);
        }
    }
    if low == order.len() {
        return None;
    }
    let row = order[low];
    assert(ks[row as int] == keys@[row as int]@);
    if !equal(keys[row], id) {
        return None;
    }
    Some(row)
}

} // verus!
