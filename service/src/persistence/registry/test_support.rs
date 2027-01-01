//! The bare registry writers that a normal build keeps crate-private, for
//! tests only.
//!
//! [`create_trust_keyset_version`], [`update_trust_keyset_version`],
//! [`create_trust_source`] and [`update_trust_source`] write a keyset
//! version or a trust source with no authorization, no second-approver
//! gate, no audit event and, for a keyset version, no JWK rule and no
//! overlap check: only the database's checks apply. So they are
//! crate-private (`pub(crate)`; second-approver proposal, PR 9), and within
//! the crate only [`crate::trust::keyset`] and [`crate::trust::source`]
//! call them, from the steps that authorize, gate and audit the write.
//!
//! The operator writers [`create_admin_identity`],
//! [`create_admin_credential`] (the registry's `insert_admin_credential`,
//! which stores an identity string as given),
//! [`create_admin_credential_from_key`] (the registry's
//! `create_admin_credential`, which derives the identity from a DER key),
//! [`create_admin_role_binding`] and
//! [`update_admin_role_binding`] enroll an operator, `security_admin`
//! included, or re-enable a role binding, with no authorization and no
//! audit event; [`append_audit_event`] appends a well-chained event of the
//! caller's choosing; and [`insert_administrative_operation`],
//! [`consume_administrative_operation`] and
//! [`revoke_administrative_operation`] write the second-approver gate's own
//! operation rows unchecked. So they are crate-private too (PR 10): the
//! operator creates and `update_admin_role_binding` are `pub(crate)` since
//! S5b, called by `bootstrap_instance` and `restore_operator` (the creates)
//! and by the audited, authorized writes of [`crate::admin::operator`],
//! which also call the status compare-and-sets
//! [`disable_enabled_admin_identity`] and
//! [`revoke_unrevoked_admin_credential`]; `insert_admin_credential` stays
//! visible only within the registry (`pub(super)`); and the audit append
//! and the operation-row writers are `pub(crate)`, called by the audited
//! writes of the registry, [`crate::trust`] and [`crate::operation`].
//! [`disable_admin_identity`] and [`revoke_admin_credential`], which only
//! narrow but authorize no one and write no audit event either, are visible
//! only within the registry (`pub(super)`) and nothing in the crate calls
//! them, so they carry the `expect(dead_code)` of the writers below that
//! nothing calls: the audited, authorized writes
//! [`crate::admin::operator::disable_operator`] and
//! [`crate::admin::operator::revoke_operator_credential`] replace them
//! (R8), and tests reach them only here. Making the operator creates
//! crate-private does not by itself keep another crate from enrolling a
//! `security_admin`: `bootstrap_instance` stays public (the proposal,
//! "Still open"), before the instance is bootstrapped. `restore_operator`
//! stays public too but verifies the recovery key's signature itself
//! before it enrolls anyone, and `issue_recovery_challenge` enrolls no one
//! (`docs/proposals/recovery-verified-response.md`).
//!
//! The checker writers [`create_resource_server_checker`],
//! [`update_resource_server_checker`],
//! [`add_resource_server_checker_tenant`] and
//! [`remove_resource_server_checker_tenant`], the action writers
//! [`create_resource_action`] and [`update_resource_action`], the resource
//! server writers [`create_resource_server`] and [`update_resource_server`],
//! the assignment writers [`create_audience_tenant_assignment`] and
//! [`update_audience_tenant_assignment`], and [`create_tenant`],
//! [`update_tenant`], [`create_principal`] and [`update_principal`] create
//! an audience, admit a tenant to an audience or a checker, define what an
//! action requires, or create, rename or re-enable a tenant or a principal,
//! with no authorization and no audit event. So they are crate-private too
//! (the survey under "Still open after PRs 7, 9 and 10" of the same
//! proposal, and its follow-up): `pub(crate)`, because the audited,
//! authorized writes of [`crate::admin`] call them, and nothing else in the
//! crate does (inferred: the narrowest visibility that caller allows).
//! [`create_egress_allowlist_entry`] and [`update_egress_allowlist_entry`]
//! add, re-enable or disable an instance egress destination with no
//! authorization, no destination syntax check and no audit event, so they
//! are `pub(crate)` for the same reason: the audited, authorized writes of
//! [`crate::admin::egress`] call them, and nothing else in the crate does.
//! So are the service identity writers [`create_service_identity`],
//! [`update_service_identity`], [`add_service_identity_resource_server`]
//! and [`remove_service_identity_resource_server`] and the grant writers
//! [`create_service_grant`], [`update_service_grant`],
//! [`delete_service_grant`], [`add_service_grant_binding`],
//! [`remove_service_grant_binding`], [`add_service_grant_resource_server`]
//! and [`remove_service_grant_resource_server`] (the list writers since
//! S3c-2), and the principal binding writers [`create_principal_binding`],
//! [`update_principal_binding`] and [`delete_principal_binding`] (S3c-1):
//! the audited, authorized (and, for a grant or binding write that widens,
//! gated) writes of [`crate::admin::workload`] call them, and nothing else
//! in the crate does.
//!
//! The remaining writers of the trust keyset table
//! ([`create_trust_keyset`] and [`update_trust_keyset`] below) write those
//! rows, a re-enable included, with no authorization and no audit event.
//! They are `pub(crate)`: the audited, authorized and gated keyset writes of
//! [`crate::trust::keyset_parent`] and the approval of their pending
//! operations in [`crate::operation`] call them, and nothing else in the
//! crate does; the scenario tests under `tests/security` reach them here
//! too (the follow-up of the same survey).
//! [`consume_assertion`](super::consume_assertion) and
//! [`consume_assertion_set`](super::consume_assertion_set) stay public: they
//! only insert replay records.
//!
//! The integration tests under `service/tests` and the scenario tests of
//! `skyoauth-scenarios` (`tests/`) are crates of their own and use these
//! writers to set up rows and to test the registry floor itself, so this
//! module, compiled only with the `test-support` feature, exposes each
//! through a wrapper of the same name and signature (a crate-private
//! function cannot be re-exported). The feature is off in a normal build;
//! this package's dev-dependency on itself and the scenario package's
//! dev-dependency on this package turn it on for test targets only
//! (inferred: the mechanism, as in `trust::test_support`; the proposal's
//! "PR 9 as implemented" and "PR 10 as implemented"). Nothing outside tests
//! may enable it, and no endpoint may call this module: an endpoint calls
//! the gated `submit_*` writes of [`crate::trust::keyset`] and
//! [`crate::trust::source`], and the approval of [`crate::operation`].
//!
//! Besides the writers, it exposes the text of two read statements of the
//! start, [`LATEST_CHANGE_ALGORITHMS`] and [`COUNT_KEYSET_VERSIONS_PAGE`],
//! so tests can check the plan of one and what the other fetches.

use std::time::SystemTime;

use sqlx::{PgExecutor, PgPool, Postgres, Transaction};

use crate::ids::IdGenerator;

use super::{
    AdminCredential, AdminIdentity, AdminRoleBinding, AdminRoleBindingChanges,
    AdministrativeOperation, AudienceTenantAssignment, AudienceTenantAssignmentChanges, AuditEvent,
    EgressAllowlistEntry, KeyAlgorithm, NewAdminCredential, NewAdminCredentialKey,
    NewAdminIdentity, NewAdminRoleBinding, NewAdministrativeOperation, NewAudienceTenantAssignment,
    NewAuditEvent, NewEgressAllowlistEntry, NewPrincipal, NewPrincipalBinding, NewResourceAction,
    NewResourceServer, NewResourceServerChecker, NewServiceGrant, NewServiceIdentity, NewTenant,
    NewTrustKeyset, NewTrustKeysetVersion, NewTrustSource, Principal, PrincipalBinding,
    PrincipalBindingChanges, PrincipalPatch, RegistryError, ResourceAction, ResourceActionChanges,
    ResourceServer, ResourceServerChanges, ResourceServerChecker, ResourceServerCheckerChanges,
    SealError, ServiceGrant, ServiceGrantChanges, ServiceIdentity, ServiceIdentityChanges, Status,
    Tenant, TenantPatch, TrustKeyset, TrustKeysetChanges, TrustKeysetVersion, TrustSource,
    TrustSourceChanges, audience, events, grant, instance, issuance_seal, mirror, operation,
    operator, tenant, trust,
};

/// The `pub(crate)` registry `create_trust_keyset_version`: the unchecked
/// keyset version create. Tests only.
pub async fn create_trust_keyset_version<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewTrustKeysetVersion,
) -> Result<TrustKeysetVersion, RegistryError> {
    trust::create_trust_keyset_version(executor, new).await
}

/// The `pub(crate)` registry `update_trust_keyset_version`: the unchecked
/// keyset version status change. Tests only.
pub async fn update_trust_keyset_version<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    status: Status,
) -> Result<TrustKeysetVersion, RegistryError> {
    trust::update_trust_keyset_version(executor, tenant_id, id, expected_revision, status).await
}

/// The `pub(crate)` registry `create_trust_source`: the unchecked trust
/// source create. Tests only.
pub async fn create_trust_source<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewTrustSource,
) -> Result<TrustSource, RegistryError> {
    trust::create_trust_source(executor, new).await
}

/// The `pub(crate)` registry `update_trust_source`: the unchecked trust
/// source update. Tests only.
pub async fn update_trust_source<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    changes: &TrustSourceChanges,
) -> Result<TrustSource, RegistryError> {
    let bounds = trust::StoredBounds::Replace;
    trust::update_trust_source(executor, tenant_id, id, expected_revision, changes, bounds).await
}

/// The registry's `create_admin_identity` (`pub(crate)`): an operator
/// identity, unauthorized and unaudited. Tests only.
pub async fn create_admin_identity<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewAdminIdentity,
) -> Result<AdminIdentity, RegistryError> {
    operator::create_admin_identity(executor, new).await
}

/// The registry's `insert_admin_credential` (`pub(super)`): an operator
/// credential with `new.public_identity` stored as given, any string the
/// database accepts, unauthorized and unaudited. Tests only. Named after
/// the writer it was before S5, so the tests that set rows up with an
/// identity string keep their call. An identity string has no key, so its
/// `key_algorithm` is recorded as `ed25519`; a test that needs `p256`
/// enrolls a P-256 key with [`create_admin_credential_from_key`].
pub async fn create_admin_credential<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewAdminCredential,
) -> Result<AdminCredential, RegistryError> {
    operator::insert_admin_credential(executor, new, KeyAlgorithm::Ed25519).await
}

/// The registry's `create_admin_credential` (`pub(crate)`): an operator
/// credential whose `public_identity` the writer derives from
/// `new.public_key_der`, its trust anchor checked, unauthorized and
/// unaudited. Tests only.
pub async fn create_admin_credential_from_key<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewAdminCredentialKey,
) -> Result<AdminCredential, RegistryError> {
    operator::create_admin_credential(executor, new).await
}

/// The registry's `create_admin_role_binding` (`pub(crate)`): an operator
/// role binding, `security_admin` included, unauthorized and unaudited.
/// Tests only.
pub async fn create_admin_role_binding<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewAdminRoleBinding,
) -> Result<AdminRoleBinding, RegistryError> {
    operator::create_admin_role_binding(executor, new).await
}

/// The registry's `update_admin_role_binding` (`pub(crate)`, called by
/// `crate::admin::operator`): a role binding's status change, a re-enable
/// included, unauthorized and unaudited. Tests only.
pub async fn update_admin_role_binding<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
    expected_revision: i64,
    changes: &AdminRoleBindingChanges,
) -> Result<AdminRoleBinding, RegistryError> {
    operator::update_admin_role_binding(executor, id, expected_revision, changes).await
}

/// The registry's `disable_enabled_admin_identity` (`pub(crate)`, called by
/// `crate::admin::operator`): an enabled identity disabled, unauthorized and
/// unaudited, with no check that an instance `security_admin` is left.
/// Tests only.
pub async fn disable_enabled_admin_identity<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
) -> Result<AdminIdentity, RegistryError> {
    operator::disable_enabled_admin_identity(executor, id).await
}

/// The registry's `revoke_unrevoked_admin_credential` (`pub(crate)`, called
/// by `crate::admin::operator`): an unrevoked credential revoked,
/// unauthorized and unaudited, with no check that an instance
/// `security_admin` is left. Tests only.
pub async fn revoke_unrevoked_admin_credential<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
    now: SystemTime,
) -> Result<AdminCredential, RegistryError> {
    operator::revoke_unrevoked_admin_credential(executor, id, now).await
}

/// The registry's `disable_admin_identity` (`pub(super)`, no caller in the
/// crate since the lead's S5 ruling R8): an identity disabled,
/// unconditionally, unauthorized and unaudited. Tests only.
pub async fn disable_admin_identity<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
) -> Result<AdminIdentity, RegistryError> {
    operator::disable_admin_identity(executor, id).await
}

/// The registry's `revoke_admin_credential` (`pub(super)`, no caller in the
/// crate, R8): a credential revoked, idempotently, unauthorized and
/// unaudited. Tests only.
pub async fn revoke_admin_credential<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
    now: SystemTime,
) -> Result<AdminCredential, RegistryError> {
    operator::revoke_admin_credential(executor, id, now).await
}

/// The `pub(crate)` registry `append_audit_event`: one chained audit event
/// of the caller's choosing. Tests only.
pub async fn append_audit_event(
    transaction: &mut Transaction<'_, Postgres>,
    event: &NewAuditEvent,
) -> Result<AuditEvent, RegistryError> {
    events::append_audit_event(transaction, event).await
}

/// The `pub(crate)` registry `seal_issuance_records`: one batch of issuance
/// records sealed, as the server's sealing task does it. Tests only.
pub async fn seal_issuance_records(
    pool: &PgPool,
    ids: &dyn IdGenerator,
    at_least: i64,
) -> Result<Option<i64>, SealError> {
    issuance_seal::seal_issuance_records(pool, ids, at_least).await
}

/// The `pub(crate)` registry `insert_administrative_operation`: an
/// operation row, unchecked. Tests only.
pub async fn insert_administrative_operation(
    transaction: &mut Transaction<'_, Postgres>,
    new: &NewAdministrativeOperation,
) -> Result<AdministrativeOperation, RegistryError> {
    operation::insert_administrative_operation(transaction, new).await
}

/// The `pub(crate)` registry `consume_administrative_operation`: an
/// operation consumed, unchecked. Tests only.
pub async fn consume_administrative_operation(
    transaction: &mut Transaction<'_, Postgres>,
    id: &str,
    now: SystemTime,
    outcome: &str,
) -> Result<i64, RegistryError> {
    operation::consume_administrative_operation(transaction, id, now, outcome).await
}

/// The `pub(crate)` registry `revoke_administrative_operation`: an
/// operation revoked, unchecked. Tests only.
pub async fn revoke_administrative_operation(
    transaction: &mut Transaction<'_, Postgres>,
    id: &str,
    revoking_operation_id: &str,
    now: SystemTime,
    outcome: &str,
) -> Result<i64, RegistryError> {
    operation::revoke_administrative_operation(transaction, id, revoking_operation_id, now, outcome)
        .await
}

/// The registry's `create_resource_server_checker` (`pub(crate)`,
/// called by `crate::admin`): a checker, unauthorized and unaudited.
/// Tests only.
pub async fn create_resource_server_checker<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewResourceServerChecker,
) -> Result<ResourceServerChecker, RegistryError> {
    audience::create_resource_server_checker(executor, new).await
}

/// The registry's `update_resource_server_checker` (`pub(crate)`,
/// called by `crate::admin`): a checker's identity or status, a re-enable
/// included, unauthorized and unaudited. Tests only.
pub async fn update_resource_server_checker<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
    expected_revision: i64,
    changes: &ResourceServerCheckerChanges,
) -> Result<ResourceServerChecker, RegistryError> {
    audience::update_resource_server_checker(executor, id, expected_revision, changes).await
}

/// The registry's `add_resource_server_checker_tenant` (`pub(crate)`,
/// called by `crate::admin`): a tenant admitted to a checker,
/// unauthorized and unaudited. Tests only.
pub async fn add_resource_server_checker_tenant<'e>(
    executor: impl PgExecutor<'e>,
    checker_id: &str,
    expected_revision: i64,
    tenant_id: &str,
) -> Result<i64, RegistryError> {
    audience::add_resource_server_checker_tenant(executor, checker_id, expected_revision, tenant_id)
        .await
}

/// The registry's `remove_resource_server_checker_tenant` (`pub(crate)`,
/// called by `crate::admin`): a tenant removed from a checker, unauthorized
/// and unaudited. Tests only.
pub async fn remove_resource_server_checker_tenant<'e>(
    executor: impl PgExecutor<'e>,
    checker_id: &str,
    expected_revision: i64,
    tenant_id: &str,
) -> Result<i64, RegistryError> {
    audience::remove_resource_server_checker_tenant(
        executor,
        checker_id,
        expected_revision,
        tenant_id,
    )
    .await
}

/// The registry's `create_resource_action` (`pub(crate)`, called by
/// `crate::admin`): an action rule, unauthorized and unaudited. Tests only.
pub async fn create_resource_action<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewResourceAction,
) -> Result<ResourceAction, RegistryError> {
    audience::create_resource_action(executor, new).await
}

/// The registry's `update_resource_action` (`pub(crate)`, called by
/// `crate::admin`): an action rule's mutable columns, a re-enable included,
/// unauthorized and unaudited. Tests only.
pub async fn update_resource_action<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
    expected_revision: i64,
    changes: &ResourceActionChanges,
) -> Result<ResourceAction, RegistryError> {
    audience::update_resource_action(executor, id, expected_revision, changes).await
}

/// The registry's `update_tenant` (`pub(crate)`, called by `crate::admin`): a
/// tenant's name or status, a re-enable included, unauthorized and
/// unaudited. Tests only.
pub async fn update_tenant<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
    expected_revision: i64,
    patch: &TenantPatch,
) -> Result<Tenant, RegistryError> {
    tenant::update_tenant(executor, id, expected_revision, patch).await
}

/// The registry's `update_principal` (`pub(crate)`, called by
/// `crate::admin`): a principal's name or status, a re-enable included,
/// unauthorized and unaudited. Tests only.
pub async fn update_principal<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    patch: &PrincipalPatch,
) -> Result<Principal, RegistryError> {
    tenant::update_principal(executor, tenant_id, id, expected_revision, patch).await
}

/// The registry's `create_resource_server` (`pub(crate)`, called by
/// `crate::admin`): a resource server (an audience), unauthorized and
/// unaudited. Tests only.
pub async fn create_resource_server<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewResourceServer,
) -> Result<ResourceServer, RegistryError> {
    audience::create_resource_server(executor, new).await
}

/// The registry's `update_resource_server` (`pub(crate)`, called by
/// `crate::admin`): a resource server's mutable columns, a re-enable
/// included, unauthorized and unaudited. Tests only.
pub async fn update_resource_server<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
    expected_revision: i64,
    changes: &ResourceServerChanges,
) -> Result<ResourceServer, RegistryError> {
    audience::update_resource_server(executor, id, expected_revision, changes).await
}

/// The registry's `create_audience_tenant_assignment` (`pub(crate)`,
/// called by `crate::admin`): a tenant's assignment to an audience,
/// unauthorized and unaudited. Tests only.
pub async fn create_audience_tenant_assignment<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewAudienceTenantAssignment,
) -> Result<AudienceTenantAssignment, RegistryError> {
    audience::create_audience_tenant_assignment(executor, new).await
}

/// The registry's `update_audience_tenant_assignment` (`pub(crate)`,
/// called by `crate::admin`): an assignment's mutable columns, a re-enable
/// included, unauthorized and unaudited. Tests only.
pub async fn update_audience_tenant_assignment<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
    expected_revision: i64,
    changes: &AudienceTenantAssignmentChanges,
) -> Result<AudienceTenantAssignment, RegistryError> {
    audience::update_audience_tenant_assignment(executor, id, expected_revision, changes).await
}

/// The registry's `create_principal_binding` (`pub(crate)`, called only by
/// `crate::admin`): a principal binding, the claims of a trust source that
/// map to a workload principal, unauthorized, ungated and unaudited. Tests
/// only.
pub async fn create_principal_binding<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewPrincipalBinding,
) -> Result<PrincipalBinding, RegistryError> {
    grant::create_principal_binding(executor, new).await
}

/// The registry's `update_principal_binding` (`pub(crate)`, called only by
/// `crate::admin`): a binding's mutable columns, a re-enable included,
/// unauthorized, ungated and unaudited. Tests only.
pub async fn update_principal_binding<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    changes: &PrincipalBindingChanges,
) -> Result<PrincipalBinding, RegistryError> {
    grant::update_principal_binding(executor, tenant_id, id, expected_revision, changes).await
}

/// The registry's `delete_principal_binding` (`pub(crate)`, called only by
/// `crate::admin`): a disabled binding hard-deleted, unauthorized, ungated,
/// unaudited and without the service's reference check. Tests only.
pub async fn delete_principal_binding<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
) -> Result<(), RegistryError> {
    grant::delete_principal_binding(executor, tenant_id, id, expected_revision).await
}

/// The registry's `create_service_identity` (`pub(crate)`, called only by
/// `crate::admin`): a service identity with its audiences, unauthorized and
/// unaudited. Tests only.
pub async fn create_service_identity<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewServiceIdentity,
) -> Result<ServiceIdentity, RegistryError> {
    grant::create_service_identity(executor, new).await
}

/// The registry's `update_service_identity` (`pub(crate)`, called only by
/// `crate::admin`): a service identity's mutable columns, a re-enable
/// included, unauthorized and unaudited. Tests only.
pub async fn update_service_identity<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    changes: &ServiceIdentityChanges,
) -> Result<ServiceIdentity, RegistryError> {
    grant::update_service_identity(executor, tenant_id, id, expected_revision, changes).await
}

/// The registry's `add_service_identity_resource_server` (`pub(crate)`,
/// called only by `crate::admin`): an audience added to a service identity,
/// unauthorized and unaudited. Tests only.
pub async fn add_service_identity_resource_server<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    service_id: &str,
    expected_revision: i64,
    resource_server_id: &str,
) -> Result<i64, RegistryError> {
    grant::add_service_identity_resource_server(
        executor,
        tenant_id,
        service_id,
        expected_revision,
        resource_server_id,
    )
    .await
}

/// The registry's `remove_service_identity_resource_server` (`pub(crate)`,
/// called only by `crate::admin`): an audience removed from a service
/// identity, unauthorized and unaudited. Tests only.
pub async fn remove_service_identity_resource_server<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    service_id: &str,
    expected_revision: i64,
    resource_server_id: &str,
) -> Result<i64, RegistryError> {
    grant::remove_service_identity_resource_server(
        executor,
        tenant_id,
        service_id,
        expected_revision,
        resource_server_id,
    )
    .await
}

/// The registry's `create_service_grant` (`pub(crate)`, called only by
/// `crate::admin`): a service grant with its bindings and audiences,
/// unauthorized, ungated and unaudited. Tests only.
pub async fn create_service_grant<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewServiceGrant,
) -> Result<ServiceGrant, RegistryError> {
    grant::create_service_grant(executor, new).await
}

/// The registry's `update_service_grant` (`pub(crate)`, called only by
/// `crate::admin`): a grant's mutable columns, a re-enable included,
/// unauthorized, ungated and unaudited. Tests only.
pub async fn update_service_grant<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    changes: &ServiceGrantChanges,
) -> Result<ServiceGrant, RegistryError> {
    grant::update_service_grant(executor, tenant_id, id, expected_revision, changes).await
}

/// The registry's `delete_service_grant` (`pub(crate)`, called only by
/// `crate::admin`): a disabled grant hard-deleted with its list rows,
/// unauthorized, ungated and unaudited. Tests only.
pub async fn delete_service_grant<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
) -> Result<(), RegistryError> {
    grant::delete_service_grant(executor, tenant_id, id, expected_revision).await
}

/// The registry's `add_service_grant_binding` (`pub(crate)`, called only
/// by `crate::admin`): a binding added to a grant, unauthorized, ungated
/// and unaudited. Tests only.
pub async fn add_service_grant_binding<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    grant_id: &str,
    expected_revision: i64,
    binding_id: &str,
) -> Result<i64, RegistryError> {
    grant::add_service_grant_binding(executor, tenant_id, grant_id, expected_revision, binding_id)
        .await
}

/// The registry's `remove_service_grant_binding` (`pub(crate)`, called
/// only by `crate::admin`): a binding removed from a grant, unauthorized
/// and unaudited. Tests only.
pub async fn remove_service_grant_binding<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    grant_id: &str,
    expected_revision: i64,
    binding_id: &str,
) -> Result<i64, RegistryError> {
    grant::remove_service_grant_binding(
        executor,
        tenant_id,
        grant_id,
        expected_revision,
        binding_id,
    )
    .await
}

/// The registry's `add_service_grant_resource_server` (`pub(crate)`,
/// called only by `crate::admin`): an audience added to a grant,
/// unauthorized, ungated and unaudited. Tests only.
pub async fn add_service_grant_resource_server<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    grant_id: &str,
    expected_revision: i64,
    resource_server_id: &str,
) -> Result<i64, RegistryError> {
    grant::add_service_grant_resource_server(
        executor,
        tenant_id,
        grant_id,
        expected_revision,
        resource_server_id,
    )
    .await
}

/// The registry's `remove_service_grant_resource_server` (`pub(crate)`,
/// called only by `crate::admin`): an audience removed from a grant,
/// unauthorized and unaudited. Tests only.
pub async fn remove_service_grant_resource_server<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    grant_id: &str,
    expected_revision: i64,
    resource_server_id: &str,
) -> Result<i64, RegistryError> {
    grant::remove_service_grant_resource_server(
        executor,
        tenant_id,
        grant_id,
        expected_revision,
        resource_server_id,
    )
    .await
}

/// The registry's `create_tenant` (`pub(crate)`, called by `crate::admin`):
/// a tenant with its secret namespace, unauthorized and unaudited. Tests
/// only.
pub async fn create_tenant<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewTenant,
) -> Result<Tenant, RegistryError> {
    tenant::create_tenant(executor, new).await
}

/// The registry's `create_principal` (`pub(crate)`, called by
/// `crate::admin`): a principal of a tenant, unauthorized and unaudited.
/// Tests only.
pub async fn create_principal<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewPrincipal,
) -> Result<Principal, RegistryError> {
    tenant::create_principal(executor, new).await
}

/// The registry's `create_trust_keyset` (`pub(crate)`, called by
/// `crate::trust::keyset_parent` and the approval of its pending creates):
/// a trust keyset, unauthorized and unaudited. Tests only.
pub async fn create_trust_keyset<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewTrustKeyset,
) -> Result<TrustKeyset, RegistryError> {
    trust::create_trust_keyset(executor, new).await
}

/// The registry's `update_trust_keyset` (`pub(crate)`, called by
/// `crate::trust::keyset_parent` and the approval of its pending
/// re-enables): a keyset's name or status, a re-enable included,
/// unauthorized and unaudited. Tests only.
pub async fn update_trust_keyset<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    changes: &TrustKeysetChanges,
) -> Result<TrustKeyset, RegistryError> {
    trust::update_trust_keyset(executor, tenant_id, id, expected_revision, changes).await
}

/// The registry's `create_egress_allowlist_entry` (`pub(crate)`, called by
/// `crate::admin::egress`): an egress allowlist entry, enabled or not, with
/// no destination syntax check, unauthorized and unaudited. Tests only.
pub async fn create_egress_allowlist_entry<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewEgressAllowlistEntry,
) -> Result<EgressAllowlistEntry, RegistryError> {
    instance::create_egress_allowlist_entry(executor, new).await
}

/// The registry's `update_egress_allowlist_entry` (`pub(crate)`, called by
/// `crate::admin::egress`): an entry's status, a re-enable included,
/// unauthorized and unaudited. Tests only.
pub async fn update_egress_allowlist_entry<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
    expected_revision: i64,
    status: Status,
) -> Result<EgressAllowlistEntry, RegistryError> {
    instance::update_egress_allowlist_entry(executor, id, expected_revision, status).await
}

/// The policy mirror's steps (`mirror::sync_in`, `pub(crate)`) in the
/// caller's transaction, with `instance_id` for a row it inserts, so a test
/// can hold the transaction open or fix the ID. Tests only.
pub async fn mirror_sync_in(
    transaction: &mut Transaction<'_, Postgres>,
    deployment: &mirror::Deployment,
    ids: &dyn crate::ids::IdGenerator,
    now: SystemTime,
    instance_id: &str,
) -> Result<mirror::MirrorOutcome, mirror::MirrorError> {
    mirror_sync_in_with_algorithms(
        transaction,
        deployment,
        &mirror::ConfiguredAlgorithms::default(),
        ids,
        now,
        instance_id,
    )
    .await
    .map(|outcome| outcome.mirror)
}

/// [`mirror_sync_in`] with a configured signature algorithm policy and
/// widening acknowledgement. Tests only.
pub async fn mirror_sync_in_with_algorithms(
    transaction: &mut Transaction<'_, Postgres>,
    deployment: &mirror::Deployment,
    algorithms: &mirror::ConfiguredAlgorithms,
    ids: &dyn crate::ids::IdGenerator,
    now: SystemTime,
    instance_id: &str,
) -> Result<mirror::SyncOutcome, mirror::MirrorError> {
    let instance_id = instance_id.to_owned();
    mirror::sync_in(transaction, deployment, algorithms, ids, now, move || {
        Ok(instance_id)
    })
    .await
}

/// The policy mirror's `record_validation` (`pub(crate)`, called by the
/// audit sink's task): a validation result written for a digest, with no
/// validation behind it. Tests only.
pub async fn record_validation(
    pool: &sqlx::PgPool,
    digest: &[u8; 32],
    validation: mirror::Validation,
    ids: &dyn crate::ids::IdGenerator,
    now: SystemTime,
) -> Result<mirror::Recorded, mirror::MirrorError> {
    mirror::record_validation(
        pool,
        digest,
        validation,
        ids,
        now,
        std::time::Duration::from_secs(30),
    )
    .await
}

/// The statement of the policy mirror's W1 lookup of the instance's
/// latest `change_algorithms` event (`$1` the action, `$2` the
/// `instance_id`), so a test can read its plan. Tests only.
pub const LATEST_CHANGE_ALGORITHMS: &str = mirror::LATEST_CHANGE_ALGORITHMS;

/// The page statement of
/// [`count_keyset_versions_by_policy_key`](super::count_keyset_versions_by_policy_key)
/// (`$1` the ID to read after or `NULL`, `$2` the page size; the largest
/// set it fetches, [`crate::jwk::MAX_STORED_BYTES`], is a literal of the
/// statement), so a test can see which sets the count fetches, at the
/// bound the count uses. Tests only.
pub const COUNT_KEYSET_VERSIONS_PAGE: &str = trust::COUNT_PAGE_ROWS;

/// [`record_validation`] in the caller's transaction (`pub(crate)`
/// `mirror::record_validation_in`). Tests only.
pub async fn record_validation_in(
    transaction: &mut Transaction<'_, Postgres>,
    digest: &[u8; 32],
    validation: mirror::Validation,
    ids: &dyn crate::ids::IdGenerator,
    now: SystemTime,
) -> Result<mirror::Recorded, mirror::MirrorError> {
    mirror::record_validation_in(transaction, digest, validation, ids, now).await
}
