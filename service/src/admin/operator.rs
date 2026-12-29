//! The audited, authorized writes of operators, their mTLS credentials and
//! their role bindings (S5b; T13.1 to T13.3; design section 7.2;
//! identity-registry section 5.2; public-api section 7.1, the
//! `/admin/v1/operators` and `/admin/v1/operator-roles` rows):
//! [`enroll_operator`], [`add_operator_credential`], [`disable_operator`],
//! [`revoke_operator_credential`], [`create_role_binding`],
//! [`enable_role_binding`] and [`disable_role_binding`]. See the
//! [module docs](super) for the steps they share with the other writes
//! (isolation, the locked authorization, IDs from the generator, the
//! savepoint, the errors); this module's own rules are below. The routes
//! that call them are S5d ([`crate::admin_http`], "Operators and role
//! bindings"). The pending forms of the gated writes and their approval are
//! S5c (see "Pending operations").
//!
//! # Who
//!
//! Every write is an instance write of instance `security_admin`
//! (public-api section 7.1; identity-registry section 1): the operator
//! tables are instance authority, a tenant role binding included, so a
//! tenant `trust_admin` cannot grant a role in its own tenant, and every
//! other operator is the one [`AdminWriteError::Unauthorized`], before any
//! read of the target.
//!
//! # What is gated
//!
//! While `widening_second_approver` is on, every operator role grant and
//! every operator credential enrollment through the online admin API is
//! gated (the user, 2026-11-27, tasks section 13), and by D3's widening rule
//! so are re-enabling a disabled role binding and a credential rotation;
//! a narrowing is never gated (the user, 2026-12-04, relayed by the lead):
//!
//! | Write | Class | Event outcome when applied |
//! | ----- | ----- | -------------------------- |
//! | [`enroll_operator`] (identity and first credential, one write) | gated | the gate's |
//! | [`add_operator_credential`] (a rotation) | gated | the gate's |
//! | [`create_role_binding`] | gated | the gate's |
//! | [`enable_role_binding`] (a re-enable, also of an enabled binding) | gated | the gate's |
//! | [`disable_operator`] | narrowing, never gated | `success` |
//! | [`revoke_operator_credential`] | narrowing, never gated | `success` |
//! | [`disable_role_binding`] | narrowing, never gated | `success` |
//!
//! A gated write takes the gate's request steps 3 and 4 after the
//! authorization, as an egress entry create or enable does (see "Egress
//! allowlist" in the module docs): without `acknowledge_widening`,
//! [`AdminWriteError::WideningNotAcknowledged`]; the policy row `FOR SHARE`,
//! none being [`AdminWriteError::PolicyUnavailable`]; then the mode table:
//! the toggle off applies the write with outcome `success_widening`; on,
//! under `single_actor_mode`, with `success_single_actor` (the requester
//! always holds instance `security_admin`, Q4); otherwise the write is a
//! pending instance operation (the lead's S5 ruling R9; see "Pending
//! operations"): [`Gated::Pending`], with no operator row written and no
//! domain event. The request's own checks (the key, the operator, the
//! tenant, the scope, the revision) run after the gate either way, before
//! an operation exists. They are not every refusal of the direct write: a
//! key already registered and a binding that already exists are the
//! database's unique constraints, which only the registry write meets, so
//! such a request goes pending and its approval is refused with
//! [`RegistryError::AlreadyExists`] (naming
//! `admin_credential_public_identity_key` or
//! `admin_role_binding_admin_id_role_tenant_id_key`); the operation stays
//! pending until it is cancelled, rejected or expires. The request reads
//! neither for uniqueness. An operator identity without a credential, which
//! the same ruling gates, has no write here: an enrollment creates the identity and its
//! first credential together (R3).
//!
//! # Pending operations
//!
//! Each gated write has its operation kind (S5c), an instance operation
//! (`tenant_id` null, a tenant binding's included: the binding's tenant is
//! in the plan) whose requester is an instance `security_admin` (the
//! requester role of [`OperationKind`]):
//!
//! | Write | Kind | Plan, besides `requester_credential_id` | `expected_revision` |
//! | ----- | ---- | --------------------------------------- | ------------------- |
//! | [`enroll_operator`] | `operator_enroll` | `admin_id`, `credential_id`, `credential_event_id`, `public_key_der`, `trust_anchor_ref`, `created_at_us` | 0 |
//! | [`add_operator_credential`] | `operator_credential_add` | `admin_id`, `credential_id`, `public_key_der`, `trust_anchor_ref` | 0 |
//! | [`create_role_binding`] | `operator_role_binding_create` | `binding_id`, `admin_id`, `role`, `tenant_id` | 0 |
//! | [`enable_role_binding`] | `operator_role_binding_enable` | `binding_id` and the stored `admin_id`, `role`, `tenant_id` | the request's |
//!
//! The IDs of the rows (and of an enrollment's second event, which the
//! approval's three IDs have no room for) are generated at the request and
//! stored in the plan, so the plan is the write: the approval takes no ID
//! of its own for the rows, and what the approver reviews is what is
//! written. The order: the plan's IDs, then the operation's and its
//! `administrative_operation.create` event's. The key is stored as its DER
//! `SubjectPublicKeyInfo` in unpadded base64url, public data; no plan holds
//! a secret (`crate::operation::operator_plan` has the members and their
//! bounds). An enrollment's `created_at_us` is the request's `now`, not the
//! approval's: D28 allows no clock sample before the approval's write. A
//! pending create checks the scope against the role at the request (the
//! `0005` check the direct write leaves to the database), and a pending
//! enable the stored revision. A key already registered or a binding that
//! already exists, whether at the request or only since, is not checked at
//! the request: it is the approval's refusal
//! ([`RegistryError::AlreadyExists`]), and the operation stays pending until
//! it is cancelled, rejected or expires (see "What is gated").
//!
//! The approval ([`crate::operation::approve_operation`], by another
//! instance `security_admin`) runs the direct write's checks again and the
//! same registry writes, in its savepoint: the key's check and its
//! algorithm against the signature algorithm policy, read again (see
//! "Identities and credentials"); the operator
//! (`NotFound`); a tenant binding's tenant `FOR SHARE` (a disabled one is
//! [`AdminWriteError::TenantDisabled`]; the lead, 2026-12-11); an enable's
//! binding, which must still be the plan's operator, role and tenant, at
//! the operation's `expected_revision`. A refusal is the direct write's
//! error in [`ApprovalError::Operator`] and leaves the operation pending
//! (D14). The domain events are the requester's, outcome `success`, at the
//! approval's time; an enrollment's identity event takes the approval's
//! `write_event_id` and its credential event the plan's
//! `credential_event_id`. None of the four writes narrows, so the approval
//! has no last-`security_admin` check to repeat (a pending operation never
//! counts as an instance `security_admin` either). Cancel and reject are
//! the generic ones: the requester cancels, another instance
//! `security_admin` rejects, and neither reads a tenant.
//!
//! [`ApprovalError::Operator`]: crate::operation::ApprovalError::Operator
//!
//! # The last instance `security_admin`
//!
//! A narrowing write that would leave no active instance `security_admin`
//! is [`AdminWriteError::LastSecurityAdmin`] and writes nothing (the user,
//! 2026-12-04: the refusal stands). Active is what the authorization lookup
//! accepts for an instance `security_admin` request: an enabled identity,
//! one of its credentials enabled and unrevoked, and its enabled
//! `security_admin` binding with no tenant (the crate-private
//! `registry::lock_active_security_admin`), and only a credential whose key
//! algorithm the signature algorithm policy does not mark `blocked`, since
//! an operator on a blocked key cannot sign in (slice 4; the lead's ruling,
//! 2026-12-28): a write that would leave only operators on blocked keys is
//! refused too. Before the write, the write reads the policy row without a
//! lock (a policy that cannot be read, or no row, is
//! [`AdminWriteError::PolicyUnavailable`] before the write) and whether a
//! usable `security_admin` exists. When none does (every one is on a
//! blocked key already, as a policy blocked at start can leave it), the
//! write cannot remove the last one and the check passes, so an unrelated
//! write, or one that narrows an operator already unusable, is not
//! refused. Online the requester is itself a usable one (the anchored
//! check refuses a blocked key), so only a library caller, or a request
//! whose own key a start blocks between its sign-in and this read, meets
//! that pass. The policy row is not locked: only the startup mirror writes
//! its algorithm policy, and a mirror that blocks a key between this read
//! and the commit leaves the state a mirror alone may leave (blocking the
//! only `security_admin`'s key is allowed; a restore with an allowed key
//! is the way out, and so is a start that moves the key out of `blocked`
//! while an active `security_admin` is left on it, which this pass may
//! remove, leaving the restore alone). The check runs after the write, in
//! its
//! savepoint, and locks the operator it finds `FOR SHARE` until the
//! transaction ends, so two concurrent writes cannot each remove what the
//! other counted on (see the registry's "Active instance `security_admin`";
//! one of a pair that narrow each other's requester can fail with
//! [`RegistryError::Retry`], and its retry then sees the other's commit).
//! It runs for every narrowing write, whichever operator it narrows: a
//! write that does not narrow its requester always passes it. Break-glass
//! recovery (API-152) is the way back from a lockout, which this refusal
//! keeps an online write from causing.
//!
//! # Identities and credentials
//!
//! [`enroll_operator`] creates an enabled identity and its first credential,
//! unrevoked and enabled, in one savepoint, each with its ID from the
//! generator ([`IdKind::AdminIdentity`], then [`IdKind::AdminCredential`]),
//! and appends `admin_identity.create` and then `admin_credential.create`.
//! [`add_operator_credential`] registers another credential of an existing
//! identity, enabled or not (a rotation). R3 said no route exposes it in
//! v1; S5d reverses that and serves it at
//! `POST /admin/v1/operators/{admin}/credentials`, gated as an enrollment
//! (the S5 gate scope covers a credential rotation, and without a route
//! the `operator_credential_add` operation kind would have no producer). Both
//! take the key's DER `SubjectPublicKeyInfo` ([`OperatorKey`]), never an
//! identity string: a key [`crate::identity::canonical_public_identity`]
//! refuses is [`AdminWriteError::PublicKey`], and a `trust_anchor_ref` that
//! fails [`is_valid_trust_anchor_ref`] (its format only, resolved nowhere;
//! R1) is [`AdminWriteError::InvalidTrustAnchorRef`], both before any ID is
//! generated. A key already registered to any credential, revoked or not,
//! is [`RegistryError::AlreadyExists`] naming
//! `admin_credential_public_identity_key`.
//!
//! The key's algorithm is then checked against the deployment's signature
//! algorithm policy (`docs/proposals/signature-algorithm-policy.md`, slice
//! 2; identity-registry §7.3), read from the policy row: a refused one is
//! [`AdminWriteError::AlgorithmRefused`] (400 `invalid_request`), also
//! before any ID, so a pending request is refused before its operation
//! exists. The approval of an `operator_enroll` or
//! `operator_credential_add` reads the policy again, after the operation
//! row, and checks the plan's key: an algorithm refused since the request is
//! the same error in [`ApprovalError::Operator`] (409 `not_approvable`),
//! and the operation stays pending. A flagged algorithm is accepted: the
//! write that registers the credential, applied at once or at the approval,
//! logs a WARN `signature_algorithm.flagged` and appends
//! `admin_credential.use_flagged_algorithm` after its own events (see "Audit
//! events"); a pending request logs the WARN only, with the credential ID
//! its plan holds, and writes no such event. Credentials enrolled before a
//! refusal keep working (U2). Role bindings carry no key and are not
//! checked.
//!
//! The two tables have no revision (OQ-IR-16): [`disable_operator`] and
//! [`revoke_operator_credential`] take none, and change the row only from
//! its one earlier state, `enabled` for an identity and unrevoked for a
//! credential (the registry's status compare-and-sets; the lead,
//! 2026-12-04, R7). A repeated disable or revocation, a replay say, is
//! [`RegistryError::StaleRevision`], with nothing written and no event, as a
//! replayed write of a revisioned row is; the first `revoked_at` stays. A
//! revocation's `revoked_at` is the request's `now`. Neither cascades: an
//! identity's credentials and bindings keep their state, and the lookup
//! already denies them.
//!
//! # Role bindings
//!
//! [`create_role_binding`] creates an enabled binding of an existing
//! identity (a missing one is [`RegistryError::NotFound`], before any ID)
//! at revision 1, with its ID from the generator
//! ([`IdKind::AdminRoleBinding`]). The scope must fit the role, as the
//! `0005` check `admin_role_binding_scope_check` requires: `security_admin`
//! instance only, `trust_admin`, `client_admin` and `provider_admin` tenant
//! only, `auditor` either; a misfit is that check's
//! [`RegistryError::Invariant`]. A second binding of one operator, role and
//! scope, disabled or not, is [`RegistryError::AlreadyExists`] naming
//! `admin_role_binding_admin_id_role_tenant_id_key`: a disabled one is
//! enabled again instead ([`enable_role_binding`]). An enable and a disable
//! set only `status` at the expected revision, the registry's
//! compare-and-set, and advance it, also when the binding already has that
//! status.
//!
//! A tenant-scoped binding is not created or enabled in a disabled tenant
//! (the lead, 2026-12-04, R5; the rule of "Disabled tenants" in the module
//! docs): the tenant row is read `FOR SHARE` after the gate, before any ID,
//! a missing tenant being [`RegistryError::NotFound`] and a disabled one
//! [`AdminWriteError::TenantDisabled`]. A disable checks no tenant. The
//! authorization lookup itself still ignores tenant status.
//!
//! # Audit events
//!
//! One event per row written, last, with the requester as actor
//! (`{"type": "operator", "id": <admin_id>}`) and the row's ID as
//! `object_id`; never the key, its identity or the trust anchor reference,
//! which the event has no member for. Every event is an instance event (no
//! `tenant_id`), a tenant binding's included (inferred: the operator tables
//! are instance authority, as the instance-owned objects of the module docs
//! are). An identity or a credential has no revision, so its events carry
//! none; a binding's carry the expected and the new revision (a create: no
//! previous one, the new row's).
//!
//! | Write | Actions | Revisions |
//! | ----- | ------- | --------- |
//! | [`enroll_operator`] | `admin_identity.create`, then `admin_credential.create` | none |
//! | [`add_operator_credential`] | `admin_credential.create` | none |
//! | [`disable_operator`] | `admin_identity.disable` | none |
//! | [`revoke_operator_credential`] | `admin_credential.disable` (the table's one verb for it) | none |
//! | [`create_role_binding`] | `admin_role_binding.create` | none, then 1 |
//! | [`enable_role_binding`] | `admin_role_binding.enable` | expected, new |
//! | [`disable_role_binding`] | `admin_role_binding.disable` | expected, new |
//!
//! An enrollment or a rotation of a key whose algorithm the signature
//! algorithm policy flags appends one more event, last:
//! `admin_credential.use_flagged_algorithm`, `object_id` the credential,
//! no revisions, outcome `success`, the requester as actor (also at the
//! approval). The shared apply steps build it; applied at once it takes a
//! generated ID, and at the approval the flagged-use event ID of
//! [`approve_operation_with_flagged_event`] (an approval through
//! [`approve_operation`], which has none, of such a key is an encode error
//! and writes nothing).
//!
//! [`approve_operation_with_flagged_event`]: crate::operation::approve_operation_with_flagged_event
//! [`approve_operation`]: crate::operation::approve_operation
//!
//! # Order and locks
//!
//! In the write's savepoint: the isolation check; the requester's operator
//! rows `FOR SHARE` (the `0005` order); for a gated write the policy row
//! `FOR SHARE` (an enrollment or a rotation reads its signature algorithm
//! policy from the row it holds); for a tenant binding create or enable the
//! tenant row `FOR SHARE`; for a narrowing write the policy row's
//! algorithm policy and the usable `security_admin` count, both without a
//! lock; the write, whose creates and binding update take the
//! `recovery_state` row `FOR SHARE` (the registry's "Writes and a
//! restoration") and whose updates lock their row; for a narrowing write
//! the active `security_admin` it finds, `FOR SHARE`; then the audit head,
//! last. A pending request stops after the checks: the operation's
//! `administrative_operation.create` event (the audit head), then the
//! operation row.
//!
//! The approval of an operator kind (`crate::operation` module docs,
//! "Approve", steps 3 to 7): both operators' rows `FOR SHARE`; for an
//! enable, the binding `FOR NO KEY UPDATE` (before the operation row, in
//! the `0005` order of the tables); the operation row
//! `FOR NO KEY UPDATE`; for an enrollment or a rotation the policy row
//! `FOR SHARE`, for its signature algorithm policy (see "Identities and
//! credentials"); for a tenant binding the tenant row `FOR SHARE`;
//! the registry write, as the direct write's (the `recovery_state` row
//! `FOR SHARE`, the foreign keys' `KEY SHARE`); the one clock sample; the
//! audit head, last.
//!
//! That order does not rule out every cycle. Step 3 holds both operators'
//! active `security_admin` bindings `FOR SHARE`, and an enable then asks for
//! its target binding `FOR NO KEY UPDATE`, which may be such a binding (an
//! enable of an enabled binding is gated too). Two approvers that each
//! approve, at once, the enable of the other's `security_admin` binding
//! each hold the share lock the other's update waits for, and PostgreSQL
//! aborts one with `40P01`: [`RegistryError::Retry`] inside
//! [`ApprovalError::Operator`], which fails closed (the savepoint rolls back,
//! the operation stays pending) and which an approve route maps to 503 with
//! `Retry-After`, as every `Retry`; the retry then sees the other's commit.
//! It is not refused up front (the lead's decision on the review of S5c).
//!
//! [`RegistryError::AlreadyExists`]: crate::persistence::registry::RegistryError::AlreadyExists
//! [`RegistryError::Invariant`]: crate::persistence::registry::RegistryError::Invariant
//! [`RegistryError::NotFound`]: crate::persistence::registry::RegistryError::NotFound
//! [`RegistryError::Retry`]: crate::persistence::registry::RegistryError::Retry
//! [`RegistryError::StaleRevision`]: crate::persistence::registry::RegistryError::StaleRevision

use std::{fmt, time::SystemTime};

use sqlx::{Postgres, Transaction};

use super::workload::{check_tenant, security_admin};
use super::{
    AdminRequest, AdminWriteError, Audited, append_applied_event, check_identity_algorithm,
    widening_mode,
};
use crate::algorithm_enforcement::{ADMIN_CREDENTIAL_FLAGGED, warn_flagged};
use crate::algorithm_policy::{AlgorithmState, PolicyKey};
use crate::identity::canonical_public_identity_with_algorithm;
use crate::ids::IdKind;
use crate::operation::operator_plan::{BindingPlan, CredentialAddPlan, EnrollPlan};
use crate::operation::{
    Gated, OUTCOME_SUCCESS, OperationKind, PendingOperation, PendingRequest, Requester, Submission,
    UnstampedEvent, encode_error, insert_pending, microseconds_since_epoch,
};
use crate::persistence::registry::{
    self, AdminCredential, AdminIdentity, AdminRole, AdminRoleBinding, AdminRoleBindingChanges,
    AuditActor, InvariantKind, JsonObject, KeyAlgorithm, NewAdminCredentialKey, NewAdminIdentity,
    NewAdminRoleBinding, RegistryError, Status, is_valid_trust_anchor_ref,
};
use crate::trust::write::{Mode, in_savepoint};

/// The audit actions of these writes (identity-registry IR-059; the names
/// of [`AUDIT_ACTIONS`](crate::persistence::registry::AUDIT_ACTIONS)).
const IDENTITY_CREATE: &str = "admin_identity.create";
const IDENTITY_DISABLE: &str = "admin_identity.disable";
const CREDENTIAL_CREATE: &str = "admin_credential.create";
/// A revocation: `admin_credential` has no other verb for it.
const CREDENTIAL_DISABLE: &str = "admin_credential.disable";
const BINDING_CREATE: &str = "admin_role_binding.create";
const BINDING_ENABLE: &str = "admin_role_binding.enable";
const BINDING_DISABLE: &str = "admin_role_binding.disable";

/// The credential an enrollment or a rotation registers: the operator's
/// mTLS key and the name of its trust anchor. `Debug` leaves both out.
#[derive(Clone, PartialEq, Eq)]
pub struct OperatorKey {
    /// The DER `SubjectPublicKeyInfo` of the key: a valid Ed25519 or ECDSA
    /// P-256 key in its one accepted form
    /// ([`crate::identity::canonical_public_identity`]), from which the
    /// registry derives `public_identity`.
    pub public_key_der: Vec<u8>,
    /// Checked with [`is_valid_trust_anchor_ref`], for its format only.
    pub trust_anchor_ref: String,
}

impl fmt::Debug for OperatorKey {
    /// Leaves out the key and the trust anchor reference.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperatorKey").finish_non_exhaustive()
    }
}

/// The input of [`create_role_binding`]: a binding without its ID and
/// status (created enabled).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleBindingCreate {
    /// The operator identity that holds the role.
    pub admin_id: String,
    pub role: AdminRole,
    /// `None` for the instance scope (`security_admin`, an instance
    /// `auditor`), the tenant for a tenant role or a tenant `auditor`.
    pub tenant_id: Option<String>,
}

/// What [`enroll_operator`] wrote: the identity and its first credential,
/// each with its event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrolled {
    pub identity: Audited<AdminIdentity>,
    pub credential: Audited<AdminCredential>,
}

/// The `0005` check a binding's scope must pass for its role (see "Role
/// bindings").
const SCOPE_CHECK: &str = "admin_role_binding_scope_check";

/// A role binding by ID, `FOR NO KEY UPDATE`: the lock the approve of an
/// enable takes before the operation row (see "Order and locks").
const LOCK_BINDING: &str = "SELECT id, admin_id, role, tenant_id, status, revision \
     FROM admin_role_binding WHERE id = $1 FOR NO KEY UPDATE";

/// One event of a write, without its ID, time and outcome: an instance
/// event with the requester as actor (see "Audit events").
fn operator_event(
    requester: &Requester,
    action: &'static str,
    object_id: &str,
    previous_revision: Option<i64>,
    new_revision: Option<i64>,
) -> UnstampedEvent {
    UnstampedEvent {
        tenant_id: None,
        actor: AuditActor::Operator(requester.admin_id.clone()),
        action,
        object_id: object_id.into(),
        previous_revision,
        new_revision,
    }
}

/// The pending branch of a gated write (S5c; the proposal's request step
/// 8): an instance operation (R9; no `tenant_id`, a tenant binding's
/// included, whose tenant is in the plan), with its ID and its
/// `administrative_operation.create` event's from the generator, in that
/// order, after the IDs the plan holds. The egress create and enable
/// ([`super::egress`]) call it too: their operations are instance ones.
/// So do the grant kinds of [`super::workload`], whose operations are their
/// tenant's (`tenant_id`); every other caller passes `None`.
pub(super) async fn request_pending(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    requester: &Requester,
    (kind, tenant_id): (OperationKind, Option<&str>),
    expected_revision: i64,
    plan: JsonObject,
) -> Result<PendingOperation, AdminWriteError> {
    let operation_id = request.ids.new_id(IdKind::AdministrativeOperation)?;
    let event_id = request.ids.new_id(IdKind::AuditEvent)?;
    let submission = Submission {
        public_identity: request.public_identity,
        acknowledge_widening: true,
        operation_id: &operation_id,
        event_id: &event_id,
        now: request.now,
    };
    let pending = PendingRequest {
        kind,
        tenant_id,
        expected_revision,
        plan,
    };
    insert_pending::<AdminWriteError>(transaction, &submission, requester, pending).await
}

/// After an enrollment's or a rotation's checks: the credential to
/// register, unrevoked and enabled.
fn new_credential(admin_id: &str, credential_id: &str, key: &OperatorKey) -> NewAdminCredentialKey {
    NewAdminCredentialKey {
        id: credential_id.into(),
        admin_id: admin_id.into(),
        public_key_der: key.public_key_der.clone(),
        trust_anchor_ref: key.trust_anchor_ref.clone(),
        status: Status::Enabled,
    }
}

/// The checks of a credential's input, before any ID: the key derives a
/// canonical public identity, and the trust anchor reference has the
/// `0005` format. Returns the key's algorithm, which the signature
/// algorithm policy checks next ([`check_policy`], which runs this).
fn check_key(key: &OperatorKey) -> Result<KeyAlgorithm, AdminWriteError> {
    let (_, algorithm) = canonical_public_identity_with_algorithm(&key.public_key_der)?;
    if is_valid_trust_anchor_ref(&key.trust_anchor_ref) {
        Ok(algorithm)
    } else {
        Err(AdminWriteError::InvalidTrustAnchorRef)
    }
}

/// The surface an operator enrollment or credential add names in its WARN
/// lines.
const CREDENTIAL_SURFACE: &str = "admin_credential.create";

/// A credential key's algorithm and whether the signature algorithm policy
/// flags it ([`check_policy`]).
pub(crate) type KeyPolicy = (KeyAlgorithm, bool);

/// [`check_key`], then the signature algorithm policy's check of its
/// algorithm (`docs/proposals/signature-algorithm-policy.md`, section 5;
/// slice 2; see "Identities and credentials"): a refused one is
/// [`AdminWriteError::AlgorithmRefused`]. At the request after the gate and
/// before any ID; at the approve of an `operator_enroll` or
/// `operator_credential_add` on the plan's key, after the operation row,
/// with the policy row read again `FOR SHARE`, never the request's.
/// Returns the algorithm and whether it is flagged.
pub(crate) async fn check_policy(
    transaction: &mut Transaction<'_, Postgres>,
    key: &OperatorKey,
) -> Result<KeyPolicy, AdminWriteError> {
    let algorithm = check_key(key)?;
    let flagged = check_identity_algorithm(transaction, algorithm, CREDENTIAL_SURFACE).await?;
    Ok((algorithm, flagged))
}

/// Built by the shared apply steps once the credential `credential_id`
/// exists, when its key is flagged: the WARN `signature_algorithm.flagged`
/// and the `admin_credential.use_flagged_algorithm` event, unstamped, with
/// the requester as actor (that proposal's section 4), which the caller
/// appends after the write's events, outcome `success`. `None` otherwise.
fn flagged_use(
    requester: &Requester,
    credential_id: &str,
    (algorithm, flagged): KeyPolicy,
) -> Option<UnstampedEvent> {
    flagged.then(|| {
        warn_flagged(CREDENTIAL_SURFACE, credential_id, algorithm.policy_key());
        operator_event(
            requester,
            ADMIN_CREDENTIAL_FLAGGED,
            credential_id,
            None,
            None,
        )
    })
}

/// A write applied at once: its flagged-use event, if any, after its own
/// events, with a generated ID, outcome `success`.
async fn append_flagged_use(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    flagged: Option<UnstampedEvent>,
) -> Result<(), AdminWriteError> {
    if let Some(event) = flagged {
        append_applied_event(transaction, request, event, OUTCOME_SUCCESS).await?;
    }
    Ok(())
}

/// A pending enrollment or rotation of a flagged key: the WARN only, with
/// the credential ID the plan holds; the event waits for the approval,
/// since no credential exists yet (that proposal's section 4).
fn warn_flagged_pending(credential_id: &str, (algorithm, flagged): KeyPolicy) {
    if flagged {
        warn_flagged(CREDENTIAL_SURFACE, credential_id, algorithm.policy_key());
    }
}

/// What a narrowing write reads before its write for the last-admin check
/// ([`last_admin_check`], then [`require_security_admin_left`]).
struct LastAdminCheck {
    /// The names of the signature algorithm policy's `blocked` keys.
    blocked: Vec<&'static str>,
    /// Whether a usable instance `security_admin` existed before the write.
    usable_before: bool,
}

/// Before a narrowing write: the signature algorithm policy's `blocked`
/// keys, read without a lock (a policy that cannot be read is
/// [`AdminWriteError::PolicyUnavailable`], no policy at all), and whether a
/// usable instance `security_admin` exists, one whose credential's key is
/// not blocked (see the module docs, "The last instance
/// `security_admin`").
async fn last_admin_check(
    transaction: &mut Transaction<'_, Postgres>,
) -> Result<LastAdminCheck, AdminWriteError> {
    let policy = registry::get_available_signature_algorithm_policy(&mut **transaction)
        .await?
        .ok_or(AdminWriteError::PolicyUnavailable)?;
    let blocked: Vec<&'static str> = policy
        .keys_in(AlgorithmState::Blocked)
        .into_iter()
        .map(PolicyKey::name)
        .collect();
    let usable_before =
        registry::usable_security_admin_exists(&mut **transaction, &blocked).await?;
    Ok(LastAdminCheck {
        blocked,
        usable_before,
    })
}

/// After a narrowing write: if a usable instance `security_admin` existed
/// before it, one is left, locked until the transaction ends, the
/// requester's credential looked at first; otherwise
/// [`AdminWriteError::LastSecurityAdmin`]. A write when none was usable
/// before removes no usable one and passes.
async fn require_security_admin_left(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    check: &LastAdminCheck,
) -> Result<(), AdminWriteError> {
    if !check.usable_before
        || registry::lock_active_security_admin(
            transaction,
            &requester.credential_id,
            &check.blocked,
        )
        .await?
    {
        Ok(())
    } else {
        Err(AdminWriteError::LastSecurityAdmin)
    }
}

/// The checks of a rotation after the gate, before any ID, at the request
/// and again at the approve: the operator exists
/// ([`RegistryError::NotFound`]), then [`check_policy`].
pub(crate) async fn check_credential_add(
    transaction: &mut Transaction<'_, Postgres>,
    admin_id: &str,
    key: &OperatorKey,
) -> Result<KeyPolicy, AdminWriteError> {
    registry::get_admin_identity(&mut **transaction, admin_id).await?;
    check_policy(transaction, key).await
}

/// A tenant binding's tenant row `FOR SHARE`, a missing one being
/// [`RegistryError::NotFound`] and a disabled one
/// [`AdminWriteError::TenantDisabled`] (R5); an instance binding (`None`)
/// reads none. At the request after the gate, before any ID; at the
/// approve after both operators' rows and the operation row (the lead
/// ruling of 2026-12-11).
pub(crate) async fn check_binding_tenant(
    transaction: &mut Transaction<'_, Postgres>,
    tenant_id: Option<&str>,
) -> Result<(), AdminWriteError> {
    match tenant_id {
        Some(tenant_id) => check_tenant(transaction, tenant_id, false).await,
        None => Ok(()),
    }
}

/// The checks of a binding create after the gate, before any ID, at the
/// request and again at the approve: the operator exists
/// ([`RegistryError::NotFound`]), then [`check_binding_tenant`].
pub(crate) async fn check_binding_create(
    transaction: &mut Transaction<'_, Postgres>,
    new: &RoleBindingCreate,
) -> Result<(), AdminWriteError> {
    registry::get_admin_identity(&mut **transaction, &new.admin_id).await?;
    check_binding_tenant(transaction, new.tenant_id.as_deref()).await
}

/// The `0005` scope check of a binding (`admin_role_binding_scope_check`),
/// before the database runs it: a pending create checks it at the request,
/// so a misfit is refused before an operation exists, with the error the
/// database gives the direct write.
fn check_scope(new: &RoleBindingCreate) -> Result<(), AdminWriteError> {
    let fits = match new.role {
        AdminRole::SecurityAdmin => new.tenant_id.is_none(),
        AdminRole::TrustAdmin | AdminRole::ClientAdmin | AdminRole::ProviderAdmin => {
            new.tenant_id.is_some()
        }
        AdminRole::Auditor => true,
    };
    if fits {
        Ok(())
    } else {
        Err(RegistryError::Invariant {
            kind: InvariantKind::Check,
            constraint: Some(SCOPE_CHECK),
        }
        .into())
    }
}

/// The role binding `id` `FOR NO KEY UPDATE`, or `None`: the approve of an
/// `operator_role_binding_enable` locks the binding it updates before the
/// operation row (see "Order and locks"), and checks what it found after.
pub(crate) async fn lock_role_binding(
    transaction: &mut Transaction<'_, Postgres>,
    id: &str,
) -> Result<Option<AdminRoleBinding>, AdminWriteError> {
    Ok(sqlx::query_as(LOCK_BINDING)
        .bind(id)
        .fetch_optional(&mut **transaction)
        .await?)
}

/// A time as whole microseconds since the epoch, for a plan.
fn plan_time(time: SystemTime) -> Result<i64, AdminWriteError> {
    microseconds_since_epoch(time).ok_or_else(|| encode_error("the time is outside the time range"))
}

/// The registry writes of an enrollment, after its checks and with its IDs
/// chosen (D26): the identity `admin_id`, enabled, created at
/// `created_at`, and its credential `credential_id` for `key`. No
/// authorization, gate, check or event of its own: [`enroll_operator`] and
/// the approve of an `operator_enroll` run those. Returns both rows and
/// their events, unstamped, in chain order, then the flagged-use event when
/// `key_policy` ([`check_policy`]'s answer) flags the key (see
/// [`flagged_use`]), which follows them.
pub(crate) async fn apply_enroll(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    (admin_id, credential_id): (&str, &str),
    (key, key_policy): (&OperatorKey, KeyPolicy),
    created_at: SystemTime,
) -> Result<EnrollApplied, AdminWriteError> {
    let identity = NewAdminIdentity {
        id: admin_id.into(),
        status: Status::Enabled,
        created_at,
    };
    let identity = registry::create_admin_identity(&mut **transaction, &identity).await?;
    let credential = new_credential(admin_id, credential_id, key);
    let credential = registry::create_admin_credential(&mut **transaction, &credential).await?;
    let events = [
        operator_event(requester, IDENTITY_CREATE, &identity.id, None, None),
        operator_event(requester, CREDENTIAL_CREATE, &credential.id, None, None),
    ];
    let flagged = flagged_use(requester, &credential.id, key_policy);
    Ok((identity, credential, events, flagged))
}

/// What [`apply_enroll`] returns: the identity, the credential, their two
/// events and the optional flagged-use event, all unstamped.
pub(crate) type EnrollApplied = (
    AdminIdentity,
    AdminCredential,
    [UnstampedEvent; 2],
    Option<UnstampedEvent>,
);

/// The registry write of a rotation, after its checks, with its ID chosen
/// (D26), as [`apply_enroll`]: the credential `credential_id` of
/// `admin_id` for `key`, its event, unstamped, and the flagged-use event
/// when `key_policy` flags the key.
pub(crate) async fn apply_credential_add(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    (admin_id, credential_id): (&str, &str),
    (key, key_policy): (&OperatorKey, KeyPolicy),
) -> Result<(AdminCredential, UnstampedEvent, Option<UnstampedEvent>), AdminWriteError> {
    let credential = new_credential(admin_id, credential_id, key);
    let row = registry::create_admin_credential(&mut **transaction, &credential).await?;
    let event = operator_event(requester, CREDENTIAL_CREATE, &row.id, None, None);
    let flagged = flagged_use(requester, &row.id, key_policy);
    Ok((row, event, flagged))
}

/// The registry write of a binding create, after its checks, with its ID
/// `id` chosen (D26), as [`apply_enroll`]: the binding, enabled, at
/// revision 1, and its event, unstamped.
pub(crate) async fn apply_binding_create(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    id: &str,
    new: &RoleBindingCreate,
) -> Result<(AdminRoleBinding, UnstampedEvent), AdminWriteError> {
    let binding = NewAdminRoleBinding {
        id: id.into(),
        admin_id: new.admin_id.clone(),
        role: new.role,
        tenant_id: new.tenant_id.clone(),
        status: Status::Enabled,
    };
    let row = registry::create_admin_role_binding(&mut **transaction, &binding).await?;
    let event = operator_event(requester, BINDING_CREATE, &row.id, None, Some(row.revision));
    Ok((row, event))
}

/// The registry write of a binding enable, after its checks (D26), as
/// [`apply_enroll`]: the status compare-and-set of the binding `id` at
/// `expected_revision`, and its event, unstamped.
pub(crate) async fn apply_binding_enable(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    id: &str,
    expected_revision: i64,
) -> Result<(AdminRoleBinding, UnstampedEvent), AdminWriteError> {
    let changes = AdminRoleBindingChanges {
        status: Status::Enabled,
    };
    let row =
        registry::update_admin_role_binding(&mut **transaction, id, expected_revision, &changes)
            .await?;
    let event = operator_event(
        requester,
        BINDING_ENABLE,
        &row.id,
        Some(expected_revision),
        Some(row.revision),
    );
    Ok((row, event))
}

/// Enrolls an operator: an enabled identity ([`IdKind::AdminIdentity`])
/// and its first credential for `key`, unrevoked and enabled
/// ([`IdKind::AdminCredential`]), in one savepoint, and appends
/// `admin_identity.create`, then `admin_credential.create`. Gated (see the
/// module docs, "What is gated"); then a key or trust anchor reference
/// that fails its check is refused before any ID (see "Identities and
/// credentials"). The new operator holds no role: [`create_role_binding`]
/// grants one. A pending enrollment is an `operator_enroll` operation whose
/// plan holds both IDs, the ID of the credential's event, the key and the
/// request's `now` as the identity's `created_at` (see "Pending
/// operations").
pub async fn enroll_operator(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    key: &OperatorKey,
    acknowledge_widening: bool,
) -> Result<Gated<Enrolled>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let mode = widening_mode(transaction, acknowledge_widening, true).await?;
        let key_policy = check_policy(transaction, key).await?;
        let admin_id = request.ids.new_id(IdKind::AdminIdentity)?;
        let credential_id = request.ids.new_id(IdKind::AdminCredential)?;
        let outcome = match mode {
            Mode::Apply(outcome) => outcome,
            Mode::Pending => {
                warn_flagged_pending(&credential_id, key_policy);
                let plan = EnrollPlan {
                    requester_credential_id: requester.credential_id.clone(),
                    admin_id,
                    credential_id,
                    credential_event_id: request.ids.new_id(IdKind::AuditEvent)?,
                    key: key.clone(),
                    created_at_us: plan_time(request.now)?,
                };
                let kind = OperationKind::OperatorEnroll;
                let plan = plan.to_plan();
                let pending =
                    request_pending(transaction, request, &requester, (kind, None), 0, plan)
                        .await?;
                return Ok(Gated::Pending(pending));
            }
        };
        let ids = (admin_id.as_str(), credential_id.as_str());
        let (identity, credential, [identity_event, credential_event], flagged) =
            apply_enroll(transaction, &requester, ids, (key, key_policy), request.now).await?;
        let identity_event =
            append_applied_event(transaction, request, identity_event, outcome).await?;
        let credential_event =
            append_applied_event(transaction, request, credential_event, outcome).await?;
        append_flagged_use(transaction, request, flagged).await?;
        Ok(Gated::Applied(Enrolled {
            identity: Audited {
                row: identity,
                event: identity_event,
            },
            credential: Audited {
                row: credential,
                event: credential_event,
            },
        }))
    })
    .await
}

/// Registers another credential of the operator `admin_id` for `key`,
/// unrevoked and enabled ([`IdKind::AdminCredential`]): a rotation, and
/// appends `admin_credential.create`. Gated (see the module docs, "What is
/// gated"); then a missing operator is [`RegistryError::NotFound`], and a
/// key or trust anchor reference that fails its check is refused, before
/// any ID. The operator's other credentials are left as they are: a
/// rotation that retires one revokes it ([`revoke_operator_credential`]).
/// A pending rotation is an `operator_credential_add` operation whose plan
/// holds the operator, the credential's ID and the key.
///
/// [`RegistryError::NotFound`]: crate::persistence::registry::RegistryError::NotFound
pub async fn add_operator_credential(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    admin_id: &str,
    key: &OperatorKey,
    acknowledge_widening: bool,
) -> Result<Gated<Audited<AdminCredential>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let mode = widening_mode(transaction, acknowledge_widening, true).await?;
        let key_policy = check_credential_add(transaction, admin_id, key).await?;
        let credential_id = request.ids.new_id(IdKind::AdminCredential)?;
        let outcome = match mode {
            Mode::Apply(outcome) => outcome,
            Mode::Pending => {
                warn_flagged_pending(&credential_id, key_policy);
                let plan = CredentialAddPlan {
                    requester_credential_id: requester.credential_id.clone(),
                    admin_id: admin_id.into(),
                    credential_id,
                    key: key.clone(),
                };
                let kind = OperationKind::OperatorCredentialAdd;
                let plan = plan.to_plan();
                let pending =
                    request_pending(transaction, request, &requester, (kind, None), 0, plan)
                        .await?;
                return Ok(Gated::Pending(pending));
            }
        };
        let ids = (admin_id, credential_id.as_str());
        let (row, event, flagged) =
            apply_credential_add(transaction, &requester, ids, (key, key_policy)).await?;
        let event = append_applied_event(transaction, request, event, outcome).await?;
        append_flagged_use(transaction, request, flagged).await?;
        Ok(Gated::Applied(Audited { row, event }))
    })
    .await
}

/// Disables the operator identity `admin_id`, if it is enabled, and appends
/// `admin_identity.disable`. Never gated. One already disabled is
/// [`RegistryError::StaleRevision`] (see the module docs, "Identities and
/// credentials"), and a write that leaves no active instance
/// `security_admin` [`AdminWriteError::LastSecurityAdmin`], both writing
/// nothing.
///
/// [`RegistryError::StaleRevision`]: crate::persistence::registry::RegistryError::StaleRevision
pub async fn disable_operator(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    admin_id: &str,
) -> Result<Audited<AdminIdentity>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let check = last_admin_check(transaction).await?;
        let row = registry::disable_enabled_admin_identity(&mut **transaction, admin_id).await?;
        require_security_admin_left(transaction, &requester, &check).await?;
        let event = operator_event(&requester, IDENTITY_DISABLE, &row.id, None, None);
        let event = append_applied_event(transaction, request, event, OUTCOME_SUCCESS).await?;
        Ok(Audited { row, event })
    })
    .await
}

/// Revokes the credential `credential_id` at the request's `now`, if it is
/// unrevoked, and appends `admin_credential.disable`. Never gated. One
/// already revoked is [`RegistryError::StaleRevision`] and keeps its first
/// `revoked_at`, and a write that leaves no active instance
/// `security_admin` is [`AdminWriteError::LastSecurityAdmin`], both writing
/// nothing. Revocation is permanent (the registry's "One-way state").
///
/// [`RegistryError::StaleRevision`]: crate::persistence::registry::RegistryError::StaleRevision
pub async fn revoke_operator_credential(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    credential_id: &str,
) -> Result<Audited<AdminCredential>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let check = last_admin_check(transaction).await?;
        let row = registry::revoke_unrevoked_admin_credential(
            &mut **transaction,
            credential_id,
            request.now,
        )
        .await?;
        require_security_admin_left(transaction, &requester, &check).await?;
        let event = operator_event(&requester, CREDENTIAL_DISABLE, &row.id, None, None);
        let event = append_applied_event(transaction, request, event, OUTCOME_SUCCESS).await?;
        Ok(Audited { row, event })
    })
    .await
}

/// Creates an enabled role binding ([`IdKind::AdminRoleBinding`]) at
/// revision 1 and appends `admin_role_binding.create`. Gated (see the
/// module docs, "What is gated"); then a missing operator is
/// [`RegistryError::NotFound`], and for a tenant binding a missing tenant
/// is [`RegistryError::NotFound`] and a disabled one
/// [`AdminWriteError::TenantDisabled`], all before any ID. A scope that
/// does not fit the role, and a binding the operator already holds, are the
/// registry's errors (see "Role bindings"). A pending create is an
/// `operator_role_binding_create` operation whose plan holds the binding's
/// ID, operator, role and tenant; a scope that does not fit the role is
/// refused at the request, before any ID, with the registry's error.
///
/// [`RegistryError::NotFound`]: crate::persistence::registry::RegistryError::NotFound
pub async fn create_role_binding(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    new: &RoleBindingCreate,
    acknowledge_widening: bool,
) -> Result<Gated<Audited<AdminRoleBinding>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let mode = widening_mode(transaction, acknowledge_widening, true).await?;
        check_binding_create(transaction, new).await?;
        let outcome = match mode {
            Mode::Apply(outcome) => outcome,
            Mode::Pending => {
                check_scope(new)?;
                let plan = BindingPlan {
                    requester_credential_id: requester.credential_id.clone(),
                    binding_id: request.ids.new_id(IdKind::AdminRoleBinding)?,
                    binding: new.clone(),
                };
                let kind = OperationKind::OperatorRoleBindingCreate;
                let plan = plan.to_plan();
                let pending =
                    request_pending(transaction, request, &requester, (kind, None), 0, plan)
                        .await?;
                return Ok(Gated::Pending(pending));
            }
        };
        let id = request.ids.new_id(IdKind::AdminRoleBinding)?;
        let (row, event) = apply_binding_create(transaction, &requester, &id, new).await?;
        let event = append_applied_event(transaction, request, event, outcome).await?;
        Ok(Gated::Applied(Audited { row, event }))
    })
    .await
}

/// Enables the role binding `id` at `expected_revision`, a disabled
/// binding's re-enable, and appends `admin_role_binding.enable`, also when
/// it is already enabled. Gated (see the module docs, "What is gated");
/// then a missing binding is [`RegistryError::NotFound`], a tenant binding
/// of a disabled tenant [`AdminWriteError::TenantDisabled`], and another
/// revision [`RegistryError::StaleRevision`]. A pending enable is an
/// `operator_role_binding_enable` operation at `expected_revision` whose
/// plan holds the binding and its stored operator, role and tenant; one at
/// a revision other than the stored one is [`RegistryError::StaleRevision`]
/// at the request.
///
/// [`RegistryError::NotFound`]: crate::persistence::registry::RegistryError::NotFound
/// [`RegistryError::StaleRevision`]: crate::persistence::registry::RegistryError::StaleRevision
pub async fn enable_role_binding(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    id: &str,
    expected_revision: i64,
    acknowledge_widening: bool,
) -> Result<Gated<Audited<AdminRoleBinding>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let mode = widening_mode(transaction, acknowledge_widening, true).await?;
        // A binding's tenant is immutable, so the row read without a lock
        // names the tenant the compare-and-set below writes in.
        let stored = registry::get_admin_role_binding(&mut **transaction, id).await?;
        check_binding_tenant(transaction, stored.tenant_id.as_deref()).await?;
        let outcome = match mode {
            Mode::Apply(outcome) => outcome,
            Mode::Pending => {
                if stored.revision != expected_revision {
                    return Err(RegistryError::StaleRevision.into());
                }
                let plan = BindingPlan {
                    requester_credential_id: requester.credential_id.clone(),
                    binding_id: stored.id,
                    binding: RoleBindingCreate {
                        admin_id: stored.admin_id,
                        role: stored.role,
                        tenant_id: stored.tenant_id,
                    },
                };
                let kind = OperationKind::OperatorRoleBindingEnable;
                let plan = plan.to_plan();
                let pending = request_pending(
                    transaction,
                    request,
                    &requester,
                    (kind, None),
                    expected_revision,
                    plan,
                )
                .await?;
                return Ok(Gated::Pending(pending));
            }
        };
        let (row, event) =
            apply_binding_enable(transaction, &requester, id, expected_revision).await?;
        let event = append_applied_event(transaction, request, event, outcome).await?;
        Ok(Gated::Applied(Audited { row, event }))
    })
    .await
}

/// Disables the role binding `id` at `expected_revision` and appends
/// `admin_role_binding.disable`, also when it is already disabled. Never
/// gated, in any tenant status. A missing binding is
/// [`RegistryError::NotFound`], another revision
/// [`RegistryError::StaleRevision`], and a write that leaves no active
/// instance `security_admin` [`AdminWriteError::LastSecurityAdmin`], each
/// writing nothing.
///
/// [`RegistryError::NotFound`]: crate::persistence::registry::RegistryError::NotFound
/// [`RegistryError::StaleRevision`]: crate::persistence::registry::RegistryError::StaleRevision
pub async fn disable_role_binding(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    id: &str,
    expected_revision: i64,
) -> Result<Audited<AdminRoleBinding>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let check = last_admin_check(transaction).await?;
        let changes = AdminRoleBindingChanges {
            status: Status::Disabled,
        };
        let row = registry::update_admin_role_binding(
            &mut **transaction,
            id,
            expected_revision,
            &changes,
        )
        .await?;
        require_security_admin_left(transaction, &requester, &check).await?;
        let event = operator_event(
            &requester,
            BINDING_DISABLE,
            &row.id,
            Some(expected_revision),
            Some(row.revision),
        );
        let event = append_applied_event(transaction, request, event, OUTCOME_SUCCESS).await?;
        Ok(Audited { row, event })
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::registry::is_audit_action;

    #[test]
    fn every_action_is_in_the_table() {
        for action in [
            IDENTITY_CREATE,
            IDENTITY_DISABLE,
            CREDENTIAL_CREATE,
            CREDENTIAL_DISABLE,
            BINDING_CREATE,
            BINDING_ENABLE,
            BINDING_DISABLE,
        ] {
            assert!(is_audit_action(action), "{action}");
        }
    }

    #[test]
    fn a_key_prints_neither_the_key_nor_the_anchor() {
        let key = OperatorKey {
            public_key_der: vec![0x30, 0x2a],
            trust_anchor_ref: "anchor-marker".into(),
        };
        let text = format!("{key:?}");
        assert_eq!(text, "OperatorKey { .. }");
    }

    /// A key the derivation refuses is `PublicKey`, and an anchor the
    /// format refuses `InvalidTrustAnchorRef`, the key checked first.
    #[test]
    fn a_credential_input_is_checked_key_first() {
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        let public = ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]).verifying_key();
        spki.extend(public.to_bytes());
        let key = |der: &[u8], anchor: &str| OperatorKey {
            public_key_der: der.to_vec(),
            trust_anchor_ref: anchor.into(),
        };
        assert!(check_key(&key(&spki, "deployment/operator-ca")).is_ok());
        assert!(matches!(
            check_key(&key(&spki, "a b")),
            Err(AdminWriteError::InvalidTrustAnchorRef)
        ));
        assert!(matches!(
            check_key(&key(&spki, "")),
            Err(AdminWriteError::InvalidTrustAnchorRef)
        ));
        assert!(matches!(
            check_key(&key(&[], "a b")),
            Err(AdminWriteError::PublicKey(_))
        ));
    }
}
