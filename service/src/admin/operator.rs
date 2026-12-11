//! The audited, authorized writes of operators, their mTLS credentials and
//! their role bindings (S5b; T13.1 to T13.3; design section 7.2;
//! identity-registry section 5.2; public-api section 7.1, the
//! `/admin/v1/operators` and `/admin/v1/operator-roles` rows):
//! [`enroll_operator`], [`add_operator_credential`], [`disable_operator`],
//! [`revoke_operator_credential`], [`create_role_binding`],
//! [`enable_role_binding`] and [`disable_role_binding`]. See the
//! [module docs](super) for the steps they share with the other writes
//! (isolation, the locked authorization, IDs from the generator, the
//! savepoint, the errors); this module's own rules are below. Library-level
//! only: no route calls them yet (S5d).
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
//! always holds instance `security_admin`, Q4); otherwise the write would be
//! a pending instance operation (the lead's S5 ruling R9), and no operation
//! kind of these writes exists before S5c, so it is
//! [`AdminWriteError::SecondApproverRequired`], before any other check of
//! the request: nothing written, no ID taken. An operator identity without
//! a credential, which the same ruling gates, has no write here: an
//! enrollment creates the identity and its first credential together (R3).
//!
//! # The last instance `security_admin`
//!
//! A narrowing write that would leave no active instance `security_admin`
//! is [`AdminWriteError::LastSecurityAdmin`] and writes nothing (the user,
//! 2026-12-04: the refusal stands). Active is what the authorization lookup
//! accepts for an instance `security_admin` request: an enabled identity,
//! one of its credentials enabled and unrevoked, and its enabled
//! `security_admin` binding with no tenant (the crate-private
//! `registry::lock_active_security_admin`). The check runs after the write, in its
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
//! identity, enabled or not (a rotation; R3: no route exposes it in v1). Both
//! take the key's DER `SubjectPublicKeyInfo` ([`OperatorKey`]), never an
//! identity string: a key [`crate::identity::canonical_public_identity`]
//! refuses is [`AdminWriteError::PublicKey`], and a `trust_anchor_ref` that
//! fails [`is_valid_trust_anchor_ref`] (its format only, resolved nowhere;
//! R1) is [`AdminWriteError::InvalidTrustAnchorRef`], both before any ID is
//! generated. A key already registered to any credential, revoked or not,
//! is [`RegistryError::AlreadyExists`] naming
//! `admin_credential_public_identity_key`.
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
//! # Order and locks
//!
//! In the write's savepoint: the isolation check; the requester's operator
//! rows `FOR SHARE` (the `0005` order); for a gated write the policy row
//! `FOR SHARE`; for a tenant binding create or enable the tenant row
//! `FOR SHARE`; the write, whose creates and binding update take the
//! `recovery_state` row `FOR SHARE` (the registry's "Writes and a
//! restoration") and whose updates lock their row; for a narrowing write
//! the active `security_admin` it finds, `FOR SHARE`; then the audit head,
//! last.
//!
//! [`RegistryError::AlreadyExists`]: crate::persistence::registry::RegistryError::AlreadyExists
//! [`RegistryError::Invariant`]: crate::persistence::registry::RegistryError::Invariant
//! [`RegistryError::NotFound`]: crate::persistence::registry::RegistryError::NotFound
//! [`RegistryError::Retry`]: crate::persistence::registry::RegistryError::Retry
//! [`RegistryError::StaleRevision`]: crate::persistence::registry::RegistryError::StaleRevision

use std::fmt;

use sqlx::{Postgres, Transaction};

use super::workload::{check_tenant, security_admin};
use super::{AdminRequest, AdminWriteError, Audited, check_identity_algorithm, widening_outcome};
use crate::algorithm_enforcement::{ADMIN_CREDENTIAL_FLAGGED, warn_flagged};
use crate::identity::canonical_public_identity_with_algorithm;
use crate::ids::IdKind;
use crate::operation::{OUTCOME_SUCCESS, Requester};
use crate::persistence::registry::{
    self, AdminCredential, AdminIdentity, AdminRole, AdminRoleBinding, AdminRoleBindingChanges,
    AuditActor, AuditEvent, KeyAlgorithm, NewAdminCredentialKey, NewAdminIdentity,
    NewAdminRoleBinding, NewAuditEvent, Status, append_audit_event, is_valid_trust_anchor_ref,
};
use crate::trust::write::in_savepoint;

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

/// What one write's audit event records besides the request's time, the
/// requester and the generated ID.
struct Change<'a> {
    action: &'static str,
    object_id: &'a str,
    previous_revision: Option<i64>,
    new_revision: Option<i64>,
    /// `success`, or for a gated write the gate's outcome.
    outcome: &'static str,
}

/// The last step: the write's event, an instance event with a generated ID.
async fn append_operator_event(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    requester: &Requester,
    change: Change<'_>,
) -> Result<AuditEvent, AdminWriteError> {
    let event = NewAuditEvent {
        id: request.ids.new_id(IdKind::AuditEvent)?,
        tenant_id: None,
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

/// The checks of a credential's input, before any ID: the key derives a
/// canonical public identity, and the trust anchor reference has the
/// `0005` format. Returns the key's algorithm, which the signature
/// algorithm policy checks next ([`check_policy`]).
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

/// [`check_key`], then the signature algorithm policy's check of its
/// algorithm, before any ID (`docs/proposals/signature-algorithm-policy.md`,
/// section 5; slice 2): a refused one is
/// [`AdminWriteError::AlgorithmRefused`]. Returns the algorithm and
/// whether it is flagged.
async fn check_policy(
    transaction: &mut Transaction<'_, Postgres>,
    key: &OperatorKey,
) -> Result<(KeyAlgorithm, bool), AdminWriteError> {
    let algorithm = check_key(key)?;
    let flagged = check_identity_algorithm(transaction, algorithm, CREDENTIAL_SURFACE).await?;
    Ok((algorithm, flagged))
}

/// After the credential's own event, when its key is flagged: the WARN
/// `signature_algorithm.flagged` and the `admin_credential.use_flagged_algorithm`
/// event, outcome `success` (that proposal's section 4).
async fn append_flagged_use(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    requester: &Requester,
    credential_id: &str,
    (algorithm, flagged): (KeyAlgorithm, bool),
) -> Result<(), AdminWriteError> {
    if !flagged {
        return Ok(());
    }
    warn_flagged(CREDENTIAL_SURFACE, credential_id, algorithm.policy_key());
    let change = Change {
        action: ADMIN_CREDENTIAL_FLAGGED,
        object_id: credential_id,
        previous_revision: None,
        new_revision: None,
        outcome: OUTCOME_SUCCESS,
    };
    append_operator_event(transaction, request, requester, change).await?;
    Ok(())
}

/// After a narrowing write: an active instance `security_admin` is left,
/// locked until the transaction ends, the requester's credential looked at
/// first; otherwise [`AdminWriteError::LastSecurityAdmin`].
async fn require_security_admin_left(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
) -> Result<(), AdminWriteError> {
    if registry::lock_active_security_admin(transaction, &requester.credential_id).await? {
        Ok(())
    } else {
        Err(AdminWriteError::LastSecurityAdmin)
    }
}

/// Enrolls an operator: an enabled identity ([`IdKind::AdminIdentity`])
/// and its first credential for `key`, unrevoked and enabled
/// ([`IdKind::AdminCredential`]), in one savepoint, and appends
/// `admin_identity.create`, then `admin_credential.create`. Gated (see the
/// module docs, "What is gated"); then a key or trust anchor reference
/// that fails its check is refused before any ID (see "Identities and
/// credentials"). The new operator holds no role: [`create_role_binding`]
/// grants one.
pub async fn enroll_operator(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    key: &OperatorKey,
    acknowledge_widening: bool,
) -> Result<Enrolled, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let outcome = widening_outcome(transaction, acknowledge_widening, true).await?;
        let algorithm = check_policy(transaction, key).await?;
        let identity = NewAdminIdentity {
            id: request.ids.new_id(IdKind::AdminIdentity)?,
            status: Status::Enabled,
            created_at: request.now,
        };
        let credential_id = request.ids.new_id(IdKind::AdminCredential)?;
        let identity = registry::create_admin_identity(&mut **transaction, &identity).await?;
        let credential = NewAdminCredentialKey {
            id: credential_id,
            admin_id: identity.id.clone(),
            public_key_der: key.public_key_der.clone(),
            trust_anchor_ref: key.trust_anchor_ref.clone(),
            status: Status::Enabled,
        };
        let credential = registry::create_admin_credential(&mut **transaction, &credential).await?;
        let change = Change {
            action: IDENTITY_CREATE,
            object_id: &identity.id,
            previous_revision: None,
            new_revision: None,
            outcome,
        };
        let identity_event =
            append_operator_event(transaction, request, &requester, change).await?;
        let change = Change {
            action: CREDENTIAL_CREATE,
            object_id: &credential.id,
            previous_revision: None,
            new_revision: None,
            outcome,
        };
        let credential_event =
            append_operator_event(transaction, request, &requester, change).await?;
        append_flagged_use(transaction, request, &requester, &credential.id, algorithm).await?;
        Ok(Enrolled {
            identity: Audited {
                row: identity,
                event: identity_event,
            },
            credential: Audited {
                row: credential,
                event: credential_event,
            },
        })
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
///
/// [`RegistryError::NotFound`]: crate::persistence::registry::RegistryError::NotFound
pub async fn add_operator_credential(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    admin_id: &str,
    key: &OperatorKey,
    acknowledge_widening: bool,
) -> Result<Audited<AdminCredential>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let outcome = widening_outcome(transaction, acknowledge_widening, true).await?;
        registry::get_admin_identity(&mut **transaction, admin_id).await?;
        let algorithm = check_policy(transaction, key).await?;
        let credential = NewAdminCredentialKey {
            id: request.ids.new_id(IdKind::AdminCredential)?,
            admin_id: admin_id.into(),
            public_key_der: key.public_key_der.clone(),
            trust_anchor_ref: key.trust_anchor_ref.clone(),
            status: Status::Enabled,
        };
        let row = registry::create_admin_credential(&mut **transaction, &credential).await?;
        let change = Change {
            action: CREDENTIAL_CREATE,
            object_id: &row.id,
            previous_revision: None,
            new_revision: None,
            outcome,
        };
        let event = append_operator_event(transaction, request, &requester, change).await?;
        append_flagged_use(transaction, request, &requester, &row.id, algorithm).await?;
        Ok(Audited { row, event })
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
        let row = registry::disable_enabled_admin_identity(&mut **transaction, admin_id).await?;
        require_security_admin_left(transaction, &requester).await?;
        let change = Change {
            action: IDENTITY_DISABLE,
            object_id: &row.id,
            previous_revision: None,
            new_revision: None,
            outcome: OUTCOME_SUCCESS,
        };
        let event = append_operator_event(transaction, request, &requester, change).await?;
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
        let row = registry::revoke_unrevoked_admin_credential(
            &mut **transaction,
            credential_id,
            request.now,
        )
        .await?;
        require_security_admin_left(transaction, &requester).await?;
        let change = Change {
            action: CREDENTIAL_DISABLE,
            object_id: &row.id,
            previous_revision: None,
            new_revision: None,
            outcome: OUTCOME_SUCCESS,
        };
        let event = append_operator_event(transaction, request, &requester, change).await?;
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
/// registry's errors (see "Role bindings").
///
/// [`RegistryError::NotFound`]: crate::persistence::registry::RegistryError::NotFound
pub async fn create_role_binding(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    new: &RoleBindingCreate,
    acknowledge_widening: bool,
) -> Result<Audited<AdminRoleBinding>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let outcome = widening_outcome(transaction, acknowledge_widening, true).await?;
        registry::get_admin_identity(&mut **transaction, &new.admin_id).await?;
        if let Some(tenant_id) = &new.tenant_id {
            check_tenant(transaction, tenant_id, false).await?;
        }
        let binding = NewAdminRoleBinding {
            id: request.ids.new_id(IdKind::AdminRoleBinding)?,
            admin_id: new.admin_id.clone(),
            role: new.role,
            tenant_id: new.tenant_id.clone(),
            status: Status::Enabled,
        };
        let row = registry::create_admin_role_binding(&mut **transaction, &binding).await?;
        let change = Change {
            action: BINDING_CREATE,
            object_id: &row.id,
            previous_revision: None,
            new_revision: Some(row.revision),
            outcome,
        };
        let event = append_operator_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
    })
    .await
}

/// Enables the role binding `id` at `expected_revision`, a disabled
/// binding's re-enable, and appends `admin_role_binding.enable`, also when
/// it is already enabled. Gated (see the module docs, "What is gated");
/// then a missing binding is [`RegistryError::NotFound`], a tenant binding
/// of a disabled tenant [`AdminWriteError::TenantDisabled`], and another
/// revision [`RegistryError::StaleRevision`].
///
/// [`RegistryError::NotFound`]: crate::persistence::registry::RegistryError::NotFound
/// [`RegistryError::StaleRevision`]: crate::persistence::registry::RegistryError::StaleRevision
pub async fn enable_role_binding(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    id: &str,
    expected_revision: i64,
    acknowledge_widening: bool,
) -> Result<Audited<AdminRoleBinding>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let outcome = widening_outcome(transaction, acknowledge_widening, true).await?;
        // A binding's tenant is immutable, so the row read without a lock
        // names the tenant the compare-and-set below writes in.
        let stored = registry::get_admin_role_binding(&mut **transaction, id).await?;
        if let Some(tenant_id) = &stored.tenant_id {
            check_tenant(transaction, tenant_id, false).await?;
        }
        let changes = AdminRoleBindingChanges {
            status: Status::Enabled,
        };
        let row = registry::update_admin_role_binding(
            &mut **transaction,
            id,
            expected_revision,
            &changes,
        )
        .await?;
        let change = Change {
            action: BINDING_ENABLE,
            object_id: &row.id,
            previous_revision: Some(expected_revision),
            new_revision: Some(row.revision),
            outcome,
        };
        let event = append_operator_event(transaction, request, &requester, change).await?;
        Ok(Audited { row, event })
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
        require_security_admin_left(transaction, &requester).await?;
        let change = Change {
            action: BINDING_DISABLE,
            object_id: &row.id,
            previous_revision: Some(expected_revision),
            new_revision: Some(row.revision),
            outcome: OUTCOME_SUCCESS,
        };
        let event = append_operator_event(transaction, request, &requester, change).await?;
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
