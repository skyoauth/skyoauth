//! The service grant kinds of the second-approver flow on a real database:
//! `service_grant_create`, `service_grant_update` and
//! `service_grant_delete`, the pending forms of the gated grant writes of
//! `skyoauth_service::admin::workload` (S3c-3a of
//! `docs/proposals/workload-admin-routes.md`, "The pending path"). The
//! requester is the tenant's `trust_admin`; the approver another instance
//! `security_admin`, on the tenant path. Covered: the request, which writes
//! the operation and its event and no grant, and whose plan shows the
//! approver what it approves; the approval, which applies exactly the plan
//! with its events and consumes the operation; the stale plans (a stored
//! object moved since the request, 409 `not_approvable`) against a stored
//! object unequal at its revision (`PlanIntegrity`); a tenant disabled at
//! the approve (409 `tenant_disabled`, still pending); a delete whose grant
//! was enabled since; the refused approvers; cancel and reject;
//! `resource_constraints` as text in the plan (a fraction refused before
//! anything is written, as every member that is not a list of strings),
//! and their depth at the plan reader's limit (128 levels refused before
//! anything is written, and 127 too, by the constraint value check); a
//! delegation whose target's stored `max_resource_constraints`
//! cannot be decoded; the policy's arms (the gate off,
//! `single_actor_mode`); a pending request refused in a disabled tenant,
//! and a pending create refused by its own reads (a binding of another
//! actor, a disabled assignment), each queuing nothing; a pending create's
//! hold on the bindings it names; and the lock order through the real request and approve: the tenant
//! row `FOR SHARE` once, before the domain rows, so that a request, an
//! approve, a binding delete and a tenant status write wait for each other
//! and never deadlock. Last, the size bound of an operation (S3c-3b, the
//! check of every kind's pending request, tested here on the grant kinds,
//! whose plans are the largest): a create, an update and a delete queued at
//! exactly the limit and refused one byte over, a plan refused for its
//! escaping alone, the applied path unbounded, and a grant at every bound
//! its members have, read and answered through the admin router within the
//! client's 1 MiB caps.
//!
//! Every helper here commits the outer transaction even when the call
//! returned an error, so each refusal also shows that the call's savepoint
//! left nothing behind.
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` (see
//! `common/mod.rs`); each creates and drops its own database. They are
//! registry tests, not conformance scenarios.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::{
    collections::BTreeMap,
    fmt::Debug,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use common::TestDb;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use skyoauth_service::{
    admin::{self, AdminRequest, AdminWriteError, Audited, GrantCreate},
    admin_http::{
        AdminHttpError, AdminState, admin_router, from_admin_write, from_approval,
        test_support::with_admin_peer,
    },
    ids::{IdGenerator, test_support::SequentialIds},
    jwk::{Algorithm, DEFAULT_ALLOWED_ALGORITHMS},
    operation::{
        Applied, ApprovalEcho, ApprovalError, ApprovalIds, ApprovalScope, Clock, DigestEnvelope,
        Gated, MAX_OPERATION_BYTES, OPERATION_ANSWER_MARGIN, OperationKind, PendingOperation,
        PreparedApproval, RevokeIds, approve_operation, cancel_operation, prepare_approval,
        reject_operation,
    },
    persistence::{
        self, PgPool,
        registry::{
            self, ActivationState, AdminRole, AdministrativeOperation, AssertionProfile,
            AuditActor, BindingProfile, BootstrapRequest, ChainVerdict, GrantMode, JsonObject,
            NewAdminCredential, NewAdminIdentity, NewAdminRoleBinding, NewAudienceTenantAssignment,
            NewPrincipal, NewPrincipalBinding, NewResourceServer, NewServiceGrant,
            NewServiceIdentity, NewTenant, NewTrustSource, PrincipalKind, Profile, RegistryError,
            ReplayMode, ServiceGrant, ServiceGrantChanges, Status, TrustSourceKind,
            bootstrap_instance, lock_administrative_operation, verify_audit_chain,
        },
    },
};
use sqlx::{AssertSqlSafe, Connection, PgConnection, Postgres, Transaction, types::Json};
use tokio::task::JoinHandle;
use tower::ServiceExt;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
/// [`skyoauth_service::operation::PENDING_OPERATION_TTL`] in microseconds.
const DAY: u64 = 86_400_000_000;
const TENANT_A: ApprovalScope<'static> = ApprovalScope::Tenant("ten_a");
const ALLOWED: &[Algorithm] = DEFAULT_ALLOWED_ALGORITHMS;
const SEC: AdminRole = AdminRole::SecurityAdmin;
const TRUST: AdminRole = AdminRole::TrustAdmin;

/// `adm_trust_a`, the `trust_admin` of `ten_a`: the requester.
const KEY_TRUST_A: &str = "key_trust_a";
/// `adm_both_a`, the `trust_admin` of `ten_a` who also holds instance
/// `security_admin`, which `single_actor_mode` asks for.
const KEY_BOTH_A: &str = "key_both_a";
/// `adm_sec2`, an instance `security_admin`: the approver.
const KEY_SEC2: &str = "key_sec2";
/// `adm_aud`, an instance `auditor`.
const KEY_AUD: &str = "key_aud";

/// The `0011` egress entry the trust source needs.
const DISCOVERY: &str =
    "https://token.actions.githubusercontent.com/.well-known/openid-configuration";

/// `micros` after `T0`, with sub-microsecond digits, so a write truncates
/// it.
fn at(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0 + micros) + Duration::from_nanos(789)
}

/// [`at`] as stored: truncated to the microsecond.
fn stored(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0 + micros)
}

fn micros(micros: u64) -> i64 {
    i64::try_from(T0 + micros).unwrap()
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

/// A clock that always answers the same time.
struct Fixed(SystemTime);

impl Clock for Fixed {
    fn now(&self) -> SystemTime {
        self.0
    }
}

async fn migrated() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    (db, pool)
}

/// The operator `admin`, enabled, with the credential `crd_<admin>` of
/// `key` and one enabled binding `rb_<admin>_<n>` per entry of `roles`.
async fn operator(pool: &PgPool, admin: &str, key: &str, roles: &[(AdminRole, Option<&str>)]) {
    registry::test_support::create_admin_identity(
        pool,
        &NewAdminIdentity {
            id: admin.into(),
            status: Status::Enabled,
            created_at: at(0),
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_credential(
        pool,
        &NewAdminCredential {
            id: format!("crd_{admin}"),
            admin_id: admin.into(),
            public_identity: key.into(),
            trust_anchor_ref: "deployment/operator-ca".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    for (index, &(role, tenant_id)) in roles.iter().enumerate() {
        registry::test_support::create_admin_role_binding(
            pool,
            &NewAdminRoleBinding {
                id: format!("rb_{admin}_{index}"),
                admin_id: admin.into(),
                role,
                tenant_id: tenant_id.map(Into::into),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
}

fn github_claims(environment: &str) -> BTreeMap<String, String> {
    [
        ("repository_owner_id", "123456"),
        ("repository_id", "456789"),
        ("event_name", "push"),
        ("ref", "refs/heads/main"),
        ("environment", environment),
        (
            "workflow_ref",
            "acme/platform/.github/workflows/deploy.yml@refs/heads/main",
        ),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_string(), value.to_string()))
    .collect()
}

/// A direct grant `id` of `wld_1` in `ten_a`, binding `bnd_1`, audience
/// `rs_1`.
fn seed_grant(id: &str, status: Status) -> NewServiceGrant {
    NewServiceGrant {
        id: id.into(),
        tenant_id: "ten_a".into(),
        name: format!("grant-{id}"),
        actor_principal_id: "wld_1".into(),
        target_service_id: None,
        mode: GrantMode::Direct,
        scopes: strings(&["read"]),
        default_scopes: Some(strings(&["read"])),
        resource_constraints: object(json!({"version": ["1"]})),
        max_ttl: 300,
        valid_until: Some(stored(1_000_000)),
        status,
        activation_state: ActivationState::NotRequired,
        allowed_binding_ids: strings(&["bnd_1"]),
        resource_server_ids: strings(&["rs_1"]),
    }
}

async fn create_grant(pool: &PgPool, grant: &NewServiceGrant) {
    registry::test_support::create_service_grant(pool, grant)
        .await
        .unwrap();
}

/// A bootstrapped instance and the tenant `ten_a` with: the workload
/// `wld_1`; the resource servers `rs_1` and `rs_3`, each assigned; the
/// source `src_a`; the bindings `bnd_1` (enabled) and `bnd_off` (disabled)
/// of `wld_1`; the service `svc_1` (principal and identity, audience
/// `rs_1`); the enabled grant `grt_1` and the disabled grants `grt_off`
/// and `grt_off2`, each at revision 1. The operators `adm_trust_a`
/// ([`KEY_TRUST_A`]), `adm_both_a` ([`KEY_BOTH_A`]), `adm_sec2`
/// ([`KEY_SEC2`]) and `adm_aud` ([`KEY_AUD`]).
///
/// The gate is on and `single_actor_mode` off: every widening grant write
/// is pending.
async fn seeded() -> (TestDb, PgPool) {
    let (db, pool) = migrated().await;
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
            recovery_public_key: &SigningKey::from_bytes(&[0x51; 32])
                .verifying_key()
                .to_bytes(),
            audit_event_id: "aud_bootstrap",
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    registry::test_support::create_tenant(
        &pool,
        &NewTenant {
            id: "ten_a".into(),
            name: "Tenant ten_a".into(),
            secret_namespace: "ns_ten_a".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    for (id, kind) in [
        ("wld_1", PrincipalKind::Workload),
        ("svc_1", PrincipalKind::Service),
    ] {
        registry::test_support::create_principal(
            &pool,
            &NewPrincipal {
                id: id.into(),
                tenant_id: "ten_a".into(),
                kind,
                name: format!("principal-{id}"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for (rs, assignment) in [("rs_1", "ata_1"), ("rs_3", "ata_3")] {
        registry::test_support::create_resource_server(
            &pool,
            &NewResourceServer {
                id: rs.into(),
                audience: format!("{rs}-api"),
                name: format!("Server {rs}"),
                allowed_profiles: vec![Profile::Wif],
                scopes: strings(&["read", "deploy:write"]),
                constraint_versions: vec![],
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
        registry::test_support::create_audience_tenant_assignment(
            &pool,
            &NewAudienceTenantAssignment {
                id: assignment.into(),
                resource_server_id: rs.into(),
                tenant_id: "ten_a".into(),
                allowed_profiles: vec![Profile::Wif],
                allowed_scopes: strings(&["read"]),
                constraint_versions: vec![],
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO egress_allowlist_entry (id, purpose, exact_destination, status) \
         VALUES ('egr_gh', 'oidc_discovery', $1, 'enabled')",
    )
    .bind(DISCOVERY)
    .execute(&pool)
    .await
    .unwrap();
    registry::test_support::create_trust_source(
        &pool,
        &NewTrustSource {
            id: "src_a".into(),
            tenant_id: "ten_a".into(),
            name: "github".into(),
            kind: TrustSourceKind::OidcDiscovery,
            exact_issuer: "https://token.actions.githubusercontent.com".into(),
            discovery_url: Some(DISCOVERY.into()),
            jwks_keyset_id: None,
            cluster_id: None,
            token_review_endpoint: None,
            ca_bundle_ref: None,
            ca_fingerprint: None,
            reviewer_credential_ref: None,
            review_timeout_ms: None,
            audiences: strings(&["https://identity.example.com"]),
            algorithms: Some(strings(&["RS256"])),
            proof_bounds: JsonObject::new(),
            assertion_profile: AssertionProfile::OnDemandJwt,
            stale_revocation_acknowledged: None,
            replay_mode: ReplayMode::SingleUse,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    for (binding, environment, status) in [
        ("bnd_1", "production", Status::Enabled),
        ("bnd_off", "staging", Status::Disabled),
    ] {
        registry::test_support::create_principal_binding(
            &pool,
            &NewPrincipalBinding {
                id: binding.into(),
                tenant_id: "ten_a".into(),
                name: format!("binding-{binding}"),
                trust_source_id: "src_a".into(),
                profile: BindingProfile::GithubProduction,
                claim_match_policy: github_claims(environment),
                workload_principal_id: "wld_1".into(),
                status,
            },
        )
        .await
        .unwrap();
    }
    registry::test_support::create_service_identity(
        &pool,
        &NewServiceIdentity {
            id: "svc_1".into(),
            tenant_id: "ten_a".into(),
            name: "service-svc_1".into(),
            max_scopes: strings(&["read"]),
            max_resource_constraints: object(json!({"version": ["1"]})),
            resource_server_ids: strings(&["rs_1"]),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    create_grant(&pool, &seed_grant("grt_1", Status::Enabled)).await;
    create_grant(&pool, &seed_grant("grt_off", Status::Disabled)).await;
    create_grant(&pool, &seed_grant("grt_off2", Status::Disabled)).await;
    let ten_a = Some("ten_a");
    operator(&pool, "adm_trust_a", KEY_TRUST_A, &[(TRUST, ten_a)]).await;
    operator(
        &pool,
        "adm_both_a",
        KEY_BOTH_A,
        &[(TRUST, ten_a), (SEC, None)],
    )
    .await;
    operator(&pool, "adm_sec2", KEY_SEC2, &[(SEC, None)]).await;
    operator(&pool, "adm_aud", KEY_AUD, &[(AdminRole::Auditor, None)]).await;
    set_policy(&pool, true, false).await;
    (db, pool)
}

/// Sets the policy row's flags in SQL: `widening_second_approver` as an
/// operator write with a revision bump, then `single_actor_mode` as the
/// startup mirror would, only when it differs and without a bump.
async fn set_policy(pool: &PgPool, widening_second_approver: bool, single_actor_mode: bool) {
    sqlx::query(
        "UPDATE instance_security_policy SET widening_second_approver = $1, \
         revision = revision + 1",
    )
    .bind(widening_second_approver)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE instance_security_policy SET single_actor_mode = $1 \
         WHERE single_actor_mode IS DISTINCT FROM $1",
    )
    .bind(single_actor_mode)
    .execute(pool)
    .await
    .unwrap();
}

/// The tenant status write of `ten_a`, as the tenant writes do.
const TENANT_STATUS: &str =
    "UPDATE tenant SET status = $1, revision = revision + 1 WHERE id = 'ten_a'";

async fn set_tenant(pool: &PgPool, status: Status) {
    sqlx::query(TENANT_STATUS)
        .bind(status.as_str())
        .execute(pool)
        .await
        .unwrap();
}

/// Moves the row `id` of `table` to its next revision with `set`, as a
/// write of the registry would.
async fn moved(pool: &PgPool, table: &str, id: &str, set: &str) {
    let done = sqlx::query(AssertSqlSafe(format!(
        "UPDATE {table} SET {set}, revision = revision + 1 WHERE id = $1"
    )))
    .bind(id)
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(done.rows_affected(), 1, "{table} {id}");
}

/// Changes the row `id` of `table` with `set` at its revision, past the
/// revision trigger `<table>_revision`: a stored object unequal to the
/// plan's at the plan's revision, which no write of the service leaves.
async fn tampered(pool: &PgPool, table: &str, id: &str, set: &str) {
    let mut transaction = pool.begin().await.unwrap();
    for statement in [
        format!("ALTER TABLE {table} DISABLE TRIGGER {table}_revision"),
        format!("UPDATE {table} SET {set} WHERE id = $1"),
        format!("ALTER TABLE {table} ENABLE ALWAYS TRIGGER {table}_revision"),
    ] {
        let update = statement.starts_with("UPDATE");
        let query = sqlx::query(AssertSqlSafe(statement));
        let query = if update { query.bind(id) } else { query };
        let done = query.execute(&mut *transaction).await.unwrap();
        if update {
            assert_eq!(done.rows_affected(), 1, "{table} {id}");
        }
    }
    transaction.commit().await.unwrap();
}

#[track_caller]
fn refused<T: Debug, E: Debug>(result: Result<T, E>, expected: &str) {
    match result {
        Ok(value) => panic!("expected {expected}, got Ok({value:?})"),
        Err(err) => assert_eq!(format!("{err:?}"), expected),
    }
}

/// A gated grant write and its input.
#[derive(Debug, Clone)]
enum Write {
    Create(GrantCreate),
    /// The grant, at its current revision, with these changes.
    Update(&'static str, ServiceGrantChanges),
    /// The grant, at its current revision.
    Delete(&'static str),
}

impl Write {
    fn kind(&self) -> OperationKind {
        match self {
            Self::Create(_) => OperationKind::ServiceGrantCreate,
            Self::Update(..) => OperationKind::ServiceGrantUpdate,
            Self::Delete(_) => OperationKind::ServiceGrantDelete,
        }
    }
}

/// A direct, enabled grant `name` of `wld_1`, binding `bnd_1`, audience
/// `rs_1`.
fn direct(name: &str) -> GrantCreate {
    GrantCreate {
        name: name.into(),
        actor_principal_id: "wld_1".into(),
        target_service_id: None,
        mode: GrantMode::Direct,
        scopes: strings(&["read"]),
        default_scopes: Some(strings(&["read"])),
        resource_constraints: object(json!({"version": ["1"]})),
        max_ttl: 300,
        valid_until: Some(stored(2_000_000)),
        status: Status::Enabled,
        activation_state: ActivationState::NotRequired,
        allowed_binding_ids: strings(&["bnd_1"]),
        resource_server_ids: strings(&["rs_1"]),
    }
}

/// [`direct`] as a delegation on `svc_1`: its plan carries the service
/// principal.
fn delegation(name: &str) -> GrantCreate {
    GrantCreate {
        target_service_id: Some("svc_1".into()),
        mode: GrantMode::Delegation,
        ..direct(name)
    }
}

/// The stored grant's mutable members, as an update that changes nothing.
fn changes(grant: &ServiceGrant) -> ServiceGrantChanges {
    ServiceGrantChanges {
        name: grant.name.clone(),
        scopes: grant.scopes.clone(),
        default_scopes: grant.default_scopes.clone(),
        resource_constraints: grant.resource_constraints.clone(),
        max_ttl: grant.max_ttl,
        valid_until: grant.valid_until,
        status: grant.status,
        activation_state: grant.activation_state,
    }
}

/// The grant `id` of `ten_a`, or none.
async fn grant(pool: &PgPool, id: &str) -> Option<ServiceGrant> {
    match registry::get_service_grant(pool, "ten_a", id).await {
        Ok(row) => Some(row),
        Err(RegistryError::NotFound) => None,
        Err(err) => panic!("{id}: {err:?}"),
    }
}

/// The update of `id` setting `max_ttl`, from its stored members.
async fn ttl_update(pool: &PgPool, id: &'static str, max_ttl: i32) -> Write {
    let stored = grant(pool, id).await.unwrap();
    Write::Update(
        id,
        ServiceGrantChanges {
            max_ttl,
            ..changes(&stored)
        },
    )
}

/// `write` by `key` in `transaction` at `at(5)`, with `acknowledge`, at
/// `expected` (the stored revision of an update or delete).
async fn submit_in(
    transaction: &mut Transaction<'_, Postgres>,
    key: &str,
    ids: &dyn IdGenerator,
    write: &Write,
    expected: i64,
    acknowledge: bool,
) -> Result<Gated<Audited<ServiceGrant>>, AdminWriteError> {
    let request = AdminRequest {
        public_identity: key,
        ids,
        now: at(5),
    };
    match write {
        Write::Create(new) => {
            admin::create_service_grant(transaction, &request, "ten_a", new, acknowledge).await
        }
        Write::Update(id, changes) => {
            let target = ("ten_a", *id, expected);
            admin::update_service_grant(transaction, &request, target, changes, acknowledge).await
        }
        Write::Delete(id) => {
            let target = ("ten_a", *id, expected);
            admin::delete_service_grant(transaction, &request, target, acknowledge).await
        }
    }
}

/// The revision `write` expects: 0 for a create, else the stored one.
async fn expected_revision(pool: &PgPool, write: &Write) -> i64 {
    match write {
        Write::Create(_) => 0,
        Write::Update(id, _) | Write::Delete(id) => grant(pool, id).await.unwrap().revision,
    }
}

/// [`submit_in`] at the stored revision, in a transaction committed
/// either way.
async fn submit(
    pool: &PgPool,
    key: &str,
    ids: &dyn IdGenerator,
    write: &Write,
    acknowledge: bool,
) -> Result<Gated<Audited<ServiceGrant>>, AdminWriteError> {
    let expected = expected_revision(pool, write).await;
    let mut transaction = pool.begin().await.unwrap();
    let result = submit_in(&mut transaction, key, ids, write, expected, acknowledge).await;
    transaction.commit().await.unwrap();
    result
}

/// [`submit`] by [`KEY_TRUST_A`], acknowledged, which must be pending.
async fn pending(pool: &PgPool, ids: &dyn IdGenerator, write: &Write) -> PendingOperation {
    match submit(pool, KEY_TRUST_A, ids, write, true).await {
        Ok(Gated::Pending(pending)) => {
            assert_eq!(pending.kind, write.kind());
            pending
        }
        other => panic!("{write:?} not pending: {other:?}"),
    }
}

fn echo(pending: &PendingOperation) -> ApprovalEcho {
    ApprovalEcho {
        request_digest: pending.request_digest,
        expected_revision: pending.expected_revision,
    }
}

/// [`prepare_approval`] on the tenant path at `at(6)`.
async fn prepare(pool: &PgPool, key: &str, op: &str) -> Result<PreparedApproval, ApprovalError> {
    prepare_approval(pool, key, TENANT_A, op, ALLOWED, at(6)).await
}

/// The IDs of `key`'s approval of `op`.
fn approval_ids(op: &str, key: &str) -> (String, String, String) {
    (
        format!("appr_{op}_{key}"),
        format!("evt_appr_{op}_{key}"),
        format!("evt_write_{op}_{key}"),
    )
}

async fn approve_in(
    transaction: &mut Transaction<'_, Postgres>,
    key: &str,
    prepared: &PreparedApproval,
    echo: &ApprovalEcho,
    now: u64,
) -> Result<Applied, ApprovalError> {
    let (approve_operation_id, approve_event_id, write_event_id) =
        approval_ids(prepared.operation_id(), key);
    approve_operation(
        transaction,
        key,
        TENANT_A,
        prepared,
        echo,
        &ApprovalIds {
            approve_operation_id: &approve_operation_id,
            approve_event_id: &approve_event_id,
            write_event_id: &write_event_id,
        },
        &Fixed(at(now)),
    )
    .await
}

/// [`approve_in`] at `at(now)`, in a transaction committed either way.
async fn approve(
    pool: &PgPool,
    key: &str,
    prepared: &PreparedApproval,
    echo: &ApprovalEcho,
    now: u64,
) -> Result<Applied, ApprovalError> {
    let mut transaction = pool.begin().await.unwrap();
    let result = approve_in(&mut transaction, key, prepared, echo, now).await;
    transaction.commit().await.unwrap();
    result
}

/// Prepares and approves `pending` by [`KEY_SEC2`] at `at(10)`.
async fn prepare_and_approve(
    pool: &PgPool,
    pending: &PendingOperation,
) -> Result<Applied, ApprovalError> {
    let prepared = prepare(pool, KEY_SEC2, &pending.id).await?;
    approve(pool, KEY_SEC2, &prepared, &echo(pending), 10).await
}

/// The grant an approval applied.
#[track_caller]
fn applied_grant(result: Result<Applied, ApprovalError>) -> ServiceGrant {
    match result {
        Ok(Applied::ServiceGrant(row)) => row,
        other => panic!("not a service grant: {other:?}"),
    }
}

/// A cancel (`cancel`) or a reject of `op` by `key` at `at(7)`, committed
/// either way.
async fn revoke(pool: &PgPool, cancel: bool, key: &str, op: &str) -> Result<(), ApprovalError> {
    let name = if cancel { "cancel" } else { "reject" };
    let revoking_operation_id = format!("{name}_{op}_{key}");
    let event_id = format!("evt_{name}_{op}_{key}");
    let ids = RevokeIds {
        revoking_operation_id: &revoking_operation_id,
        event_id: &event_id,
    };
    let mut transaction = pool.begin().await.unwrap();
    let result = if cancel {
        cancel_operation(&mut transaction, key, TENANT_A, op, &ids, at(7)).await
    } else {
        reject_operation(&mut transaction, key, TENANT_A, op, &ids, at(7)).await
    };
    transaction.commit().await.unwrap();
    result
}

/// The operation `id`, read under its lock in a transaction rolled back.
async fn operation(pool: &PgPool, id: &str) -> AdministrativeOperation {
    let mut transaction = pool.begin().await.unwrap();
    let row = lock_administrative_operation(&mut transaction, id)
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("no operation {id}"));
    transaction.rollback().await.unwrap();
    row
}

/// Asserts that `op` is still pending: open, unconsumed, at revision 1.
async fn assert_pending(pool: &PgPool, op: &str) {
    let row = operation(pool, op).await;
    assert_eq!(
        (
            row.outcome.as_str(),
            row.consumed_at,
            row.revoked_at,
            row.revision
        ),
        ("pending", None, None, 1),
        "{op}"
    );
}

/// An audit event as stored: ID, tenant, actor, action, object, revisions,
/// outcome and microseconds since the epoch.
type Event = (
    String,
    Option<String>,
    String,
    String,
    String,
    Option<i64>,
    Option<i64>,
    String,
    i64,
);

/// An event of `ten_a` by the operator `actor`, outcome `success`.
fn event(
    id: &str,
    actor: &str,
    action: &str,
    object_id: &str,
    revisions: (Option<i64>, Option<i64>),
    at: u64,
) -> Event {
    (
        id.into(),
        Some("ten_a".into()),
        AuditActor::Operator(actor.into()).canonical_json(),
        action.into(),
        object_id.into(),
        revisions.0,
        revisions.1,
        "success".into(),
        micros(at),
    )
}

/// The events after the bootstrap event, in sequence order.
async fn events(pool: &PgPool) -> Vec<Event> {
    sqlx::query_as(
        "SELECT id, tenant_id, actor, action, object_id, previous_revision, new_revision, \
         outcome, (extract(epoch FROM timestamp) * 1000000)::bigint \
         FROM audit_event WHERE id <> 'aud_bootstrap' ORDER BY sequence",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The action and outcome of the last event.
async fn last_event(pool: &PgPool) -> (String, String) {
    sqlx::query_as("SELECT action, outcome FROM audit_event ORDER BY sequence DESC LIMIT 1")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn assert_chain_intact(pool: &PgPool) {
    let mut connection = pool.acquire().await.unwrap();
    let verdict = verify_audit_chain(&mut connection).await.unwrap();
    assert!(
        matches!(verdict, ChainVerdict::Intact { .. }),
        "{verdict:?}"
    );
}

/// Every row a grant write, a binding write or an operation call may
/// write, or a grant plan carries, as text.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for table in [
        "instance_security_policy",
        "administrative_operation",
        "audit_event",
        "audit_chain_head",
        "tenant",
        "principal",
        "principal_binding",
        "resource_server",
        "audience_tenant_assignment",
        "service_identity",
        "service_grant",
        "service_grant_binding",
        "service_grant_resource_server",
    ] {
        let texts: Vec<String> = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT to_jsonb(t)::text FROM {table} AS t ORDER BY to_jsonb(t)::text"
        )))
        .fetch_all(pool)
        .await
        .unwrap();
        rows.extend(texts.into_iter().map(|text| format!("{table} {text}")));
    }
    rows
}

/// The grant rows and their list rows only.
async fn grant_rows(pool: &PgPool) -> Vec<String> {
    snapshot(pool)
        .await
        .into_iter()
        .filter(|row| row.starts_with("service_grant"))
        .collect()
}

/// The wire status and code of an error.
fn wire(err: &AdminHttpError) -> (u16, &'static str) {
    (err.status().as_u16(), err.code().as_str())
}

/// Approves each prepared operation and expects `expected` (the error's
/// `Debug`) answered with `status` and `code` on the wire; nothing is
/// written and each stays pending.
async fn assert_refused_and_pending(
    pool: &PgPool,
    cases: &[(&PendingOperation, &PreparedApproval)],
    expected: &str,
    (status, code): (u16, &str),
) {
    let before = snapshot(pool).await;
    for (pending, prepared) in cases {
        let result = approve(pool, KEY_SEC2, prepared, &echo(pending), 10).await;
        let err = result.as_ref().unwrap_err();
        assert_eq!(wire(&from_approval(err)), (status, code), "{}", pending.id);
        refused(result, expected);
        assert_pending(pool, &pending.id).await;
    }
    assert_eq!(snapshot(pool).await, before);
}

/// A pending create (direct and delegation), update and delete are tenant
/// operations of the requester whose plans show what the approver
/// approves: the create's grant ID and members with the stored bindings,
/// resource servers and service principal at their revisions (free-form
/// JSON as compact text, `valid_until` in microseconds); the update's new
/// members with `changed` and `prior`; the delete's stored grant. The
/// request writes its operation and its `administrative_operation.create`
/// event, under the digest of the tenant envelope, and no grant. Another
/// instance `security_admin` approves each on the tenant path, which
/// writes exactly the plan with the approve event and the domain event of
/// the requester, and consumes the operation; a second approval finds it
/// consumed.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn another_security_admin_applies_each_grant_plan() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(1);
    let grants = grant_rows(&pool).await;
    let writes = [
        Write::Create(direct("grant-new")),
        Write::Create(delegation("grant-delegated")),
        ttl_update(&pool, "grt_1", 120).await,
        Write::Delete("grt_off"),
    ];
    let mut expected_events = Vec::new();
    let mut operations = Vec::new();
    for write in &writes {
        let expected_revision = expected_revision(&pool, write).await;
        let pending = pending(&pool, &ids, write).await;
        assert_eq!(pending.expected_revision, expected_revision);
        assert_eq!(pending.expires_at, stored(5 + DAY));
        let row = operation(&pool, &pending.id).await;
        let kind = write.kind().as_str();
        assert_eq!(
            (
                row.tenant_id.as_deref(),
                row.actor_id.as_str(),
                row.kind.as_str(),
                row.expected_revision,
                row.outcome.as_str(),
            ),
            (
                Some("ten_a"),
                "adm_trust_a",
                kind,
                expected_revision,
                "pending"
            )
        );
        let plan = &row.immutable_plan;
        assert_eq!(plan["requester_credential_id"], json!("crd_adm_trust_a"));
        match write {
            Write::Create(new) => {
                assert_eq!(plan["name"], json!(new.name));
                assert_eq!(plan["allowed_binding_ids"], json!(["bnd_1"]));
                assert_eq!(plan["resource_constraints"], json!(r#"{"version":["1"]}"#));
                assert_eq!(plan["valid_until"], json!(micros(2_000_000)));
                assert_eq!(plan["bindings"][0]["id"], json!("bnd_1"));
                assert_eq!(plan["bindings"][0]["revision"], json!(1));
                assert_eq!(
                    plan["bindings"][0]["claim_match_policy"]["environment"],
                    json!("production")
                );
                assert_eq!(plan["resource_servers"][0]["id"], json!("rs_1"));
                assert_eq!(plan["resource_servers"][0]["revision"], json!(1));
                let principal = match new.mode {
                    GrantMode::Delegation => json!("svc_1"),
                    _ => Value::Null,
                };
                let service = &plan["service_principal"];
                assert_eq!(service.get("id").cloned().unwrap_or(Value::Null), principal);
                if !service.is_null() {
                    assert_eq!(service["kind"], json!("service"));
                    assert_eq!(service["revision"], json!(1));
                }
            }
            Write::Update(id, _) => {
                assert_eq!(plan["grant_id"], json!(id));
                assert_eq!(plan["max_ttl"], json!(120));
                assert_eq!(plan["changed"], json!(["max_ttl"]));
                assert_eq!(plan["prior"], json!({"max_ttl": 300}));
            }
            Write::Delete(id) => {
                assert_eq!(plan["grant_id"], json!(id));
                let stored = &plan["grant"];
                assert_eq!(
                    (&stored["id"], &stored["status"], &stored["revision"]),
                    (&json!(id), &json!("disabled"), &json!(1))
                );
                assert_eq!(stored["allowed_binding_ids"], json!(["bnd_1"]));
                assert_eq!(
                    stored["resource_constraints"],
                    json!(r#"{"version":["1"]}"#)
                );
            }
        }
        let digest = DigestEnvelope {
            id: &pending.id,
            tenant_id: Some("ten_a"),
            actor_id: "adm_trust_a",
            kind,
            expected_revision,
            expires_at_us: micros(5 + DAY),
            plan,
        }
        .digest()
        .unwrap();
        assert_eq!(pending.request_digest, digest);
        expected_events.push(event(
            &row.audit_id,
            "adm_trust_a",
            "administrative_operation.create",
            &pending.id,
            (None, Some(1)),
            5,
        ));
        operations.push((write, pending, row.immutable_plan));
    }
    assert_eq!(grant_rows(&pool).await, grants);
    assert_eq!(events(&pool).await, expected_events);

    for (write, pending, plan) in &operations {
        let row = applied_grant(prepare_and_approve(&pool, pending).await);
        let (action, object_id, revisions) = match write {
            Write::Create(new) => {
                let id = plan["grant_id"].as_str().unwrap();
                assert_eq!(
                    (
                        row.id.as_str(),
                        row.name.as_str(),
                        row.mode,
                        row.target_service_id.as_deref(),
                        row.status,
                        row.revision,
                        row.valid_until,
                    ),
                    (
                        id,
                        new.name.as_str(),
                        new.mode,
                        new.target_service_id.as_deref(),
                        Status::Enabled,
                        1,
                        Some(stored(2_000_000)),
                    )
                );
                assert_eq!(grant(&pool, id).await, Some(row.clone()));
                ("service_grant.create", id.to_owned(), (None, Some(1)))
            }
            Write::Update(id, _) => {
                assert_eq!((row.max_ttl, row.revision), (120, 2));
                assert_eq!(grant(&pool, id).await, Some(row.clone()));
                ("service_grant.update", id.to_string(), (Some(1), Some(2)))
            }
            Write::Delete(id) => {
                assert_eq!((row.id.as_str(), row.revision), (*id, 1));
                assert_eq!(grant(&pool, id).await, None);
                ("service_grant.delete", id.to_string(), (Some(1), None))
            }
        };
        let (approve_id, approve_event_id, write_event_id) = approval_ids(&pending.id, KEY_SEC2);
        expected_events.push(event(
            &approve_event_id,
            "adm_sec2",
            "administrative_operation.approve",
            &pending.id,
            (Some(1), Some(2)),
            10,
        ));
        expected_events.push(event(
            &write_event_id,
            "adm_trust_a",
            action,
            &object_id,
            revisions,
            10,
        ));
        let consumed = operation(&pool, &pending.id).await;
        assert_eq!(
            (
                consumed.outcome.as_str(),
                consumed.consumed_at,
                consumed.revision
            ),
            ("applied", Some(stored(10)), 2)
        );
        let approval = operation(&pool, &approve_id).await;
        assert_eq!(
            (
                approval.kind.as_str(),
                approval.actor_id.as_str(),
                approval.approves_operation_id.as_deref(),
                approval.tenant_id.as_deref(),
            ),
            (
                "approve",
                "adm_sec2",
                Some(pending.id.as_str()),
                Some("ten_a")
            )
        );
    }
    assert_eq!(events(&pool).await, expected_events);

    // Applied once.
    let before = snapshot(&pool).await;
    for (_, pending, _) in &operations {
        refused(
            prepare_and_approve(&pool, pending).await,
            "NotApprovable(Consumed)",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A plan whose stored object moved since the request is refused at the
/// approval with the write's `StaleRevision` inside `Grant`, 409
/// `not_approvable` (the approver cannot fix it): a create whose binding,
/// resource server or service principal moved, an update whose grant
/// moved, a delete whose grant was enabled since, and a delete or update
/// whose grant is gone (`NotFound`). Nothing is written and each stays
/// pending, so the requester may still cancel it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_plan_whose_stored_object_moved_is_not_approvable() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(2);
    // Each create shares no stored object with the one moved for another:
    // `bnd_1` and `rs_3`; `bnd_off` and `rs_1`; `bnd_off`, `rs_3` and
    // `svc_1`.
    let with = |new: GrantCreate, binding: &str, server: &str| {
        Write::Create(GrantCreate {
            allowed_binding_ids: strings(&[binding]),
            resource_server_ids: strings(&[server]),
            ..new
        })
    };
    let binding = with(direct("grant-b"), "bnd_1", "rs_3");
    let binding = pending(&pool, &ids, &binding).await;
    let server = with(direct("grant-s"), "bnd_off", "rs_1");
    let server = pending(&pool, &ids, &server).await;
    let principal = with(delegation("grant-p"), "bnd_off", "rs_3");
    let principal = pending(&pool, &ids, &principal).await;
    let update = pending(&pool, &ids, &ttl_update(&pool, "grt_1", 120).await).await;
    let delete = pending(&pool, &ids, &Write::Delete("grt_off")).await;
    let gone_update = pending(&pool, &ids, &ttl_update(&pool, "grt_off2", 120).await).await;
    let gone_delete = pending(&pool, &ids, &Write::Delete("grt_off2")).await;
    let all = [
        &binding,
        &server,
        &principal,
        &update,
        &delete,
        &gone_update,
        &gone_delete,
    ];
    let mut prepared = Vec::new();
    for pending in all {
        prepared.push(prepare(&pool, KEY_SEC2, &pending.id).await.unwrap());
    }

    // Each refused for its own moved object: the binding's, the server's
    // and the principal's create, the update's grant, and the delete's
    // grant enabled since.
    let stale = "Grant(Registry(StaleRevision))";
    for (table, id, set, case) in [
        (
            "principal_binding",
            "bnd_1",
            "name = 'binding-moved'",
            (&binding, &prepared[0]),
        ),
        (
            "resource_server",
            "rs_1",
            "name = 'Server moved'",
            (&server, &prepared[1]),
        ),
        (
            "principal",
            "svc_1",
            "name = 'principal-moved'",
            (&principal, &prepared[2]),
        ),
        (
            "service_grant",
            "grt_1",
            "name = 'grant-moved'",
            (&update, &prepared[3]),
        ),
        (
            "service_grant",
            "grt_off",
            "status = 'enabled'",
            (&delete, &prepared[4]),
        ),
    ] {
        moved(&pool, table, id, set).await;
        assert_refused_and_pending(&pool, &[case], stale, (409, "not_approvable")).await;
    }
    // The grant deleted since, directly with the gate off.
    set_policy(&pool, false, false).await;
    let deleted = submit(&pool, KEY_TRUST_A, &ids, &Write::Delete("grt_off2"), true).await;
    assert!(matches!(deleted, Ok(Gated::Applied(_))), "{deleted:?}");
    let gone = "Grant(Registry(NotFound))";
    assert_refused_and_pending(
        &pool,
        &[(&gone_update, &prepared[5]), (&gone_delete, &prepared[6])],
        gone,
        (409, "not_approvable"),
    )
    .await;

    // The requester may still cancel each.
    for pending in all {
        revoke(&pool, true, KEY_TRUST_A, &pending.id).await.unwrap();
        assert_eq!(operation(&pool, &pending.id).await.outcome, "cancelled");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A stored object unequal to the plan's at the plan's revision (which no
/// write of the service leaves: each moves the revision) is
/// `PlanIntegrity`, 500 `server_error`, never applied: a create's binding,
/// resource server or service principal; an update's grant whose members
/// the plan's changes change, or their stored values, are not the plan's
/// `changed` and `prior`; a delete's grant. Nothing is written and each
/// stays pending; with each object as it was, each applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_stored_object_unequal_at_its_revision_is_plan_integrity() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(3);
    let create = pending(&pool, &ids, &Write::Create(delegation("grant-c"))).await;
    let update = pending(&pool, &ids, &ttl_update(&pool, "grt_1", 120).await).await;
    let delete = pending(&pool, &ids, &Write::Delete("grt_off")).await;
    let prepared_create = prepare(&pool, KEY_SEC2, &create.id).await.unwrap();
    let prepared_update = prepare(&pool, KEY_SEC2, &update.id).await.unwrap();
    let prepared_delete = prepare(&pool, KEY_SEC2, &delete.id).await.unwrap();
    for (table, id, tamper, restore, case) in [
        (
            "principal_binding",
            "bnd_1",
            "name = 'binding-tampered'",
            "name = 'binding-bnd_1'",
            (&create, &prepared_create),
        ),
        (
            "resource_server",
            "rs_1",
            "name = 'Server tampered'",
            "name = 'Server rs_1'",
            (&create, &prepared_create),
        ),
        (
            "principal",
            "svc_1",
            "name = 'principal-tampered'",
            "name = 'principal-svc_1'",
            (&create, &prepared_create),
        ),
        // A member the plan does not change: `changed` differs.
        (
            "service_grant",
            "grt_1",
            "name = 'grant-tampered'",
            "name = 'grant-grt_1'",
            (&update, &prepared_update),
        ),
        // The member the plan changes: `prior` differs.
        (
            "service_grant",
            "grt_1",
            "max_ttl = 200",
            "max_ttl = 300",
            (&update, &prepared_update),
        ),
        (
            "service_grant",
            "grt_off",
            "name = 'grant-tampered'",
            "name = 'grant-grt_off'",
            (&delete, &prepared_delete),
        ),
    ] {
        tampered(&pool, table, id, tamper).await;
        assert_refused_and_pending(&pool, &[case], "PlanIntegrity", (500, "server_error")).await;
        tampered(&pool, table, id, restore).await;
    }
    for (pending, prepared) in [
        (&create, &prepared_create),
        (&update, &prepared_update),
        (&delete, &prepared_delete),
    ] {
        applied_grant(approve(&pool, KEY_SEC2, prepared, &echo(pending), 10).await);
        assert_eq!(operation(&pool, &pending.id).await.outcome, "applied");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Writes `plan` over the stored plan of the tenant operation `id` with
/// its own digest, past the immutability guard (the digest is that of the
/// tenant envelope); returns the echo an approver of it sends.
async fn rewrite_plan(pool: &PgPool, id: &str, plan: JsonObject) -> ApprovalEcho {
    let row = operation(pool, id).await;
    let expires_at = row.expires_at.unwrap().duration_since(UNIX_EPOCH).unwrap();
    let digest = DigestEnvelope {
        id,
        tenant_id: row.tenant_id.as_deref(),
        actor_id: &row.actor_id,
        kind: &row.kind,
        expected_revision: row.expected_revision,
        expires_at_us: i64::try_from(expires_at.as_micros()).unwrap(),
        plan: &plan,
    }
    .digest()
    .unwrap();
    let mut transaction = pool.begin().await.unwrap();
    for statement in [
        "ALTER TABLE administrative_operation DISABLE TRIGGER administrative_operation_immutable",
        "UPDATE administrative_operation SET immutable_plan = $2, request_digest = $3, \
         revision = revision + 1 WHERE id = $1",
        "ALTER TABLE administrative_operation \
         ENABLE ALWAYS TRIGGER administrative_operation_immutable",
    ] {
        let query = sqlx::query(statement);
        let query = if statement.starts_with("UPDATE") {
            query
                .bind(id)
                .bind(Json(plan.clone()))
                .bind(digest.as_bytes().to_vec())
        } else {
            query
        };
        query.execute(&mut *transaction).await.unwrap();
    }
    transaction.commit().await.unwrap();
    ApprovalEcho {
        request_digest: digest,
        expected_revision: row.expected_revision,
    }
}

/// A delete whose grant is enabled at the approve is refused, 409
/// `not_approvable`: enabled by a write (the revision moved:
/// `StaleRevision`, see above), or, under a plan that shows it enabled at
/// its revision (which no request writes), by the delete's own guard on the
/// locked row (the registry's `Guard`). Nothing is written and it stays
/// pending.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_delete_whose_grant_is_enabled_at_the_approve_is_not_approvable() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(4);
    let delete = pending(&pool, &ids, &Write::Delete("grt_off")).await;
    let mut plan = operation(&pool, &delete.id).await.immutable_plan;
    plan["grant"]["status"] = json!("enabled");
    tampered(&pool, "service_grant", "grt_off", "status = 'enabled'").await;
    let echoed = rewrite_plan(&pool, &delete.id, plan).await;
    let prepared = prepare(&pool, KEY_SEC2, &delete.id).await.unwrap();
    let before = snapshot(&pool).await;
    let result = approve(&pool, KEY_SEC2, &prepared, &echoed, 10).await;
    assert_eq!(
        wire(&from_approval(result.as_ref().unwrap_err())),
        (409, "not_approvable")
    );
    refused(result, "Grant(Registry(Guard))");
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(operation(&pool, &delete.id).await.outcome, "pending");
    assert!(grant(&pool, "grt_off").await.is_some());
    db.drop([pool]).await;
}

/// A create and an update queued before the constraint value check, their
/// plans holding a constraint value that is not a list of strings (written
/// here with their own digests, as a request before the check queued
/// them): the approve checks the value again before the write and refuses
/// it, 409 `not_approvable`, nothing written and each still pending. The
/// same operations, their
/// plans holding lists of strings again, apply: nothing else refused them.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_plan_with_a_constraint_value_not_a_list_of_strings_is_not_approved() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(60);
    let stored_grant = grant(&pool, "grt_1").await.unwrap();
    let create = pending(&pool, &ids, &Write::Create(direct("grant-legacy"))).await;
    let update = pending(
        &pool,
        &ids,
        &Write::Update(
            "grt_1",
            ServiceGrantChanges {
                resource_constraints: object(json!({"version": ["2"]})),
                ..changes(&stored_grant)
            },
        ),
    )
    .await;
    for (pending, bad, good) in [
        (&create, r#"{"version":1}"#, r#"{"version":["1"]}"#),
        (&update, r#"{"version":2}"#, r#"{"version":["2"]}"#),
    ] {
        let mut plan = operation(&pool, &pending.id).await.immutable_plan;
        assert_eq!(plan["resource_constraints"], json!(good));
        plan["resource_constraints"] = json!(bad);
        let echoed = rewrite_plan(&pool, &pending.id, plan.clone()).await;
        let prepared = prepare(&pool, KEY_SEC2, &pending.id).await.unwrap();
        let before = snapshot(&pool).await;
        let result = approve(&pool, KEY_SEC2, &prepared, &echoed, 10).await;
        assert_eq!(
            wire(&from_approval(result.as_ref().unwrap_err())),
            (409, "not_approvable"),
            "{bad}"
        );
        refused(
            result,
            "Grant(Registry(Invariant { kind: Check, constraint: None }))",
        );
        assert_eq!(snapshot(&pool).await, before, "{bad}");
        assert_eq!(operation(&pool, &pending.id).await.outcome, "pending");

        plan["resource_constraints"] = json!(good);
        let echoed = rewrite_plan(&pool, &pending.id, plan).await;
        let prepared = prepare(&pool, KEY_SEC2, &pending.id).await.unwrap();
        let row = applied_grant(approve(&pool, KEY_SEC2, &prepared, &echoed, 10).await);
        let good: Value = serde_json::from_str(good).unwrap();
        assert_eq!(Value::Object(row.resource_constraints), good);
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A grant stored with a constraint value that is not a list of strings
/// (before the check; seeded through the registry's writer) is repaired
/// with the gate on: the update giving lists of strings goes pending, its
/// plan's `prior` the stored value, and its approve applies it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_stored_constraint_value_not_a_list_of_strings_is_repaired_through_the_approve() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(61);
    let stored = registry::test_support::update_service_grant(
        &pool,
        "ten_a",
        "grt_1",
        1,
        &ServiceGrantChanges {
            resource_constraints: object(json!({"version": 1})),
            ..changes(&grant(&pool, "grt_1").await.unwrap())
        },
    )
    .await
    .unwrap();
    let repaired = object(json!({"version": ["1"]}));
    let repair = Write::Update(
        "grt_1",
        ServiceGrantChanges {
            resource_constraints: repaired.clone(),
            ..changes(&stored)
        },
    );
    let queued = pending(&pool, &ids, &repair).await;
    let plan = operation(&pool, &queued.id).await.immutable_plan;
    assert_eq!(
        plan["prior"],
        json!({"resource_constraints": r#"{"version":1}"#})
    );
    let row = applied_grant(prepare_and_approve(&pool, &queued).await);
    assert_eq!((row.resource_constraints, row.revision), (repaired, 3));
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A grant that a policy snapshot names since the request has issued: the
/// delete's approve is refused, 409 `not_approvable` (the registry's
/// `Guard`), nothing is written and it stays pending.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_delete_whose_grant_issued_since_the_request_is_not_approvable() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(4);
    let delete = pending(&pool, &ids, &Write::Delete("grt_off")).await;
    sqlx::query(
        "INSERT INTO policy_revision (id, tenant_id, profile, resource_server_id, \
         dependency_revisions, selected_binding_id, grant_id, effective_scopes, \
         effective_constraints, snapshot_digest) \
         SELECT 'pr_1', tenant_id, 'wif', resource_server_id, '[{}]', \
         (SELECT binding_id FROM service_grant_binding WHERE grant_id = 'grt_off' LIMIT 1), \
         'grt_off', '[\"read\"]', '{}', decode(repeat('01', 32), 'hex') \
         FROM service_grant_resource_server WHERE grant_id = 'grt_off' LIMIT 1",
    )
    .execute(&pool)
    .await
    .map(|done| assert_eq!(done.rows_affected(), 1))
    .unwrap();
    let prepared = prepare(&pool, KEY_SEC2, &delete.id).await.unwrap();
    let before = snapshot(&pool).await;
    let result = approve(&pool, KEY_SEC2, &prepared, &echo(&delete), 10).await;
    assert_eq!(
        wire(&from_approval(result.as_ref().unwrap_err())),
        (409, "not_approvable")
    );
    refused(result, "Grant(Registry(Guard))");
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(operation(&pool, &delete.id).await.outcome, "pending");
    assert!(grant(&pool, "grt_off").await.is_some());
    db.drop([pool]).await;
}

/// A tenant disabled since the request is refused at the approve of each
/// kind, `TenantDisabled` inside `Grant`, 409 `tenant_disabled`, after the
/// operation row and before any domain row; nothing is written and each
/// stays pending. Enabled again, each applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_tenant_disabled_at_the_approve_leaves_each_kind_pending() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(5);
    let mut operations = Vec::new();
    for write in [
        Write::Create(direct("grant-t")),
        ttl_update(&pool, "grt_1", 120).await,
        Write::Delete("grt_off"),
    ] {
        let pending = pending(&pool, &ids, &write).await;
        let prepared = prepare(&pool, KEY_SEC2, &pending.id).await.unwrap();
        operations.push((pending, prepared));
    }
    set_tenant(&pool, Status::Disabled).await;
    let cases: Vec<_> = operations.iter().map(|(op, prep)| (op, prep)).collect();
    assert_refused_and_pending(
        &pool,
        &cases,
        "Grant(TenantDisabled)",
        (409, "tenant_disabled"),
    )
    .await;
    set_tenant(&pool, Status::Enabled).await;
    for (pending, prepared) in &operations {
        applied_grant(approve(&pool, KEY_SEC2, prepared, &echo(pending), 10).await);
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Only another enabled instance `security_admin` approves on the tenant
/// path: the requester itself is `SelfApproval` (a requester who also
/// holds instance `security_admin` included); the tenant `trust_admin`
/// and an instance `auditor` are `Unauthorized`; the instance path never
/// finds a tenant operation. The requester cancels, not the approver nor
/// another `trust_admin` of the tenant (`NotFound`: it learns nothing of
/// the operation); a distinct `security_admin` rejects, not the requester;
/// a cancelled or
/// rejected operation is not approvable, and nothing of the write exists.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_approver_is_another_security_admin_and_the_requester_cancels() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(6);
    let grants = grant_rows(&pool).await;
    let both = match submit(
        &pool,
        KEY_BOTH_A,
        &ids,
        &Write::Create(direct("grant-both")),
        true,
    )
    .await
    {
        Ok(Gated::Pending(pending)) => pending,
        other => panic!("not pending: {other:?}"),
    };
    let before = snapshot(&pool).await;
    for (key, expected) in [
        (KEY_BOTH_A, "SelfApproval"),
        (KEY_TRUST_A, "Unauthorized"),
        (KEY_AUD, "Unauthorized"),
    ] {
        refused(prepare(&pool, key, &both.id).await, expected);
    }
    refused(
        prepare_approval(
            &pool,
            KEY_SEC2,
            ApprovalScope::Instance,
            &both.id,
            ALLOWED,
            at(6),
        )
        .await,
        "NotFound",
    );
    let prepared = prepare(&pool, KEY_SEC2, &both.id).await.unwrap();
    refused(
        approve(&pool, KEY_BOTH_A, &prepared, &echo(&both), 10).await,
        "SelfApproval",
    );
    assert_eq!(snapshot(&pool).await, before);
    assert_pending(&pool, &both.id).await;

    for write in [
        Write::Create(direct("grant-r")),
        ttl_update(&pool, "grt_1", 120).await,
        Write::Delete("grt_off"),
    ] {
        let cancelled = pending(&pool, &ids, &write).await;
        let rejected = pending(&pool, &ids, &write).await;
        let before = snapshot(&pool).await;
        // Another `trust_admin` of the tenant learns nothing of the
        // operation; an operator without the role is refused first.
        for (key, expected) in [
            (KEY_SEC2, "Unauthorized"),
            (KEY_AUD, "Unauthorized"),
            (KEY_BOTH_A, "NotFound"),
        ] {
            refused(revoke(&pool, true, key, &cancelled.id).await, expected);
        }
        refused(
            revoke(&pool, false, KEY_TRUST_A, &rejected.id).await,
            "Unauthorized",
        );
        assert_eq!(snapshot(&pool).await, before);
        let prepared = prepare(&pool, KEY_SEC2, &cancelled.id).await.unwrap();
        revoke(&pool, true, KEY_TRUST_A, &cancelled.id)
            .await
            .unwrap();
        revoke(&pool, false, KEY_SEC2, &rejected.id).await.unwrap();
        assert_eq!(operation(&pool, &cancelled.id).await.outcome, "cancelled");
        assert_eq!(operation(&pool, &rejected.id).await.outcome, "rejected");
        let before = snapshot(&pool).await;
        refused(
            approve(&pool, KEY_SEC2, &prepared, &echo(&cancelled), 10).await,
            "NotApprovable(Revoked)",
        );
        refused(
            prepare_and_approve(&pool, &rejected).await,
            "NotApprovable(Revoked)",
        );
        assert_eq!(snapshot(&pool).await, before, "{write:?}");
    }
    assert_eq!(grant_rows(&pool).await, grants);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// `resource_constraints` are stored in the plan as compact JSON text
/// (its members sorted, its strings escaped), digest, and round-trip: the
/// approved create and update store exactly the requested object. A
/// fraction, which the plan's digest could not take as a number, is no
/// longer a constraint value (every member is a list of strings): the
/// request refuses it before anything is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn resource_constraints_round_trip_as_text() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(7);
    let stored_grant = grant(&pool, "grt_1").await.unwrap();
    let fraction = object(json!({"version": ["1"], "ratio": 0.25}));
    let before = snapshot(&pool).await;
    for write in [
        Write::Create(GrantCreate {
            resource_constraints: fraction.clone(),
            ..direct("grant-fraction")
        }),
        Write::Update(
            "grt_1",
            ServiceGrantChanges {
                resource_constraints: fraction,
                ..changes(&stored_grant)
            },
        ),
    ] {
        refused(
            submit(&pool, KEY_TRUST_A, &ids, &write, true).await,
            "Registry(Invariant { kind: Check, constraint: None })",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    let constraints = object(json!({
        "version": ["1"],
        "ratio": ["0.25"],
        "nested": ["weight \"1.5\"", "a\\b", "\u{1}", "\u{e9}", ""],
        "": [],
    }));
    let create = Write::Create(GrantCreate {
        resource_constraints: constraints.clone(),
        ..direct("grant-text")
    });
    let update = Write::Update(
        "grt_1",
        ServiceGrantChanges {
            resource_constraints: constraints.clone(),
            ..changes(&stored_grant)
        },
    );
    let text = concat!(
        r#"{"":[],"nested":["weight \"1.5\"","a\\b","\u0001","#,
        "\"\u{e9}\",\"\"],",
        r#""ratio":["0.25"],"version":["1"]}"#
    );
    for write in [create, update] {
        let pending = pending(&pool, &ids, &write).await;
        let plan = operation(&pool, &pending.id).await.immutable_plan;
        assert_eq!(plan["resource_constraints"], json!(text), "{write:?}");
        if let Write::Update(..) = write {
            assert_eq!(plan["changed"], json!(["resource_constraints"]));
            assert_eq!(
                plan["prior"],
                json!({"resource_constraints": r#"{"version":["1"]}"#})
            );
        }
        let row = applied_grant(prepare_and_approve(&pool, &pending).await);
        assert_eq!(row.resource_constraints, constraints, "{write:?}");
        let stored = grant(&pool, &row.id).await.unwrap();
        assert_eq!(stored.resource_constraints, constraints, "{write:?}");
    }
    db.drop([pool]).await;
}

/// An object nested `levels` objects deep, itself the first:
/// `{"a": {"a": ... {}}}`, as `admin_jsonb_fallback.rs` counts the depth
/// limit (127 levels read, 128 do not).
fn nested(levels: usize) -> JsonObject {
    let mut value = Value::Object(JsonObject::new());
    for _ in 1..levels {
        value = json!({ "a": value });
    }
    object(value)
}

/// `resource_constraints` at the plan reader's limit (`serde_json`'s
/// recursion limit, which the approve's reader and every strict reader
/// apply). Nested 128 levels, a value no plan could read back: a create and
/// an update are refused before anything is written, pending (the gate on)
/// or applied at once (the gate off), with the registry's check refusal
/// (`Invariant { kind: Check, constraint: None }`, 400 `invalid_request`),
/// so no operation exists whose own plan its approve could not read.
/// Nested 127 levels is refused the same way now, by the constraint value
/// check (a member that is not a list of strings): every constraint value
/// is two levels deep at most, so no value the writes take nears the limit.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn resource_constraints_past_the_plan_readers_limit_are_refused() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(40);
    let stored = grant(&pool, "grt_1").await.unwrap();
    for levels in [128, 127] {
        let deep = nested(levels);
        let writes = [
            Write::Create(GrantCreate {
                resource_constraints: deep.clone(),
                ..direct("grant-z1")
            }),
            Write::Update(
                "grt_1",
                ServiceGrantChanges {
                    resource_constraints: deep,
                    ..changes(&stored)
                },
            ),
        ];
        for widening in [true, false] {
            set_policy(&pool, widening, false).await;
            for write in &writes {
                let before = snapshot(&pool).await;
                let result = submit(&pool, KEY_TRUST_A, &ids, write, true).await;
                let case = format!("{levels} {widening} {:?}", write.kind());
                assert_eq!(
                    wire(&from_admin_write(result.as_ref().unwrap_err())),
                    (400, "invalid_request"),
                    "{case}"
                );
                refused(
                    result,
                    "Registry(Invariant { kind: Check, constraint: None })",
                );
                assert_eq!(snapshot(&pool).await, before, "{case}");
            }
        }
    }
    assert_eq!(operations(&pool).await, 0);
    assert_eq!(grant(&pool, "grt_1").await.unwrap(), stored);
    // A row stored 127 levels deep (through the registry's writer, which
    // does not check the value) still reads back strictly.
    let limit = nested(127);
    let deep = registry::test_support::update_service_grant(
        &pool,
        "ten_a",
        "grt_1",
        stored.revision,
        &ServiceGrantChanges {
            resource_constraints: limit.clone(),
            ..changes(&stored)
        },
    )
    .await
    .unwrap();
    assert_eq!(deep.resource_constraints, limit);
    assert_eq!(grant(&pool, "grt_1").await.unwrap(), deep);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A delegation whose target's stored `max_resource_constraints` no strict
/// reader decodes (nested 200 levels, written outside the service as
/// `admin_jsonb_fallback.rs` writes it): the request checks the target
/// service identity's existence only, and the plan carries the target's
/// service principal, a row with no free-form member, which the approve
/// locks and compares. So the request queues and the approve applies; the
/// stored identity is unchanged and still undecodable.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_delegation_needs_only_its_targets_existence() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(41);
    sqlx::query(
        "UPDATE service_identity SET max_resource_constraints = \
         ('{\"a\": ' || repeat('[', 200) || repeat(']', 200) || '}')::jsonb, \
         revision = revision + 1 WHERE id = 'svc_1'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let undecodable = |result: Result<_, RegistryError>| {
        matches!(
            result,
            Err(RegistryError::Other(sqlx::Error::ColumnDecode { .. }))
        )
    };
    let identity = registry::get_service_identity(&pool, "ten_a", "svc_1").await;
    assert!(undecodable(identity.map(drop)));
    let create = pending(&pool, &ids, &Write::Create(delegation("grant-d1"))).await;
    let applied = applied_grant(prepare_and_approve(&pool, &create).await);
    assert_eq!(
        (applied.mode, applied.target_service_id.as_deref()),
        (GrantMode::Delegation, Some("svc_1"))
    );
    assert_eq!(grant(&pool, &applied.id).await, Some(applied));
    let identity = registry::get_service_identity(&pool, "ten_a", "svc_1").await;
    assert!(undecodable(identity.map(drop)));
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The mode follows the policy row and the requester's roles, for each
/// kind: unacknowledged, `WideningNotAcknowledged` and nothing written;
/// the gate off applies at once with outcome `success_widening`; on, with
/// `single_actor_mode` and a requester who also holds instance
/// `security_admin`, `success_single_actor`; otherwise pending, a
/// single-actor request of a `trust_admin` alone included, which another
/// `security_admin` then approves.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_mode_follows_the_policy_and_the_requesters_roles() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(8);
    let mut n = 0;
    let mut single_actor_pending = Vec::new();
    for (widening, single_actor) in [(false, false), (false, true), (true, false), (true, true)] {
        set_policy(&pool, widening, single_actor).await;
        for key in [KEY_TRUST_A, KEY_BOTH_A] {
            let expected = if !widening {
                Some("success_widening")
            } else if single_actor && key == KEY_BOTH_A {
                Some("success_single_actor")
            } else {
                None
            };
            n += 1;
            let target = format!("grt_d{n}");
            create_grant(&pool, &seed_grant(&target, Status::Disabled)).await;
            let target: &'static str = Box::leak(target.into_boxed_str());
            let writes = [
                Write::Create(direct(&format!("grant-m{n}"))),
                ttl_update(&pool, "grt_1", 100 + n).await,
                Write::Delete(target),
            ];
            for write in writes {
                let case = format!("{widening} {single_actor} {key} {write:?}");
                let before = snapshot(&pool).await;
                refused(
                    submit(&pool, key, &ids, &write, false).await,
                    "WideningNotAcknowledged",
                );
                assert_eq!(snapshot(&pool).await, before, "{case}");
                match (submit(&pool, key, &ids, &write, true).await, expected) {
                    (Ok(Gated::Applied(done)), Some(outcome)) => {
                        assert_eq!(done.event.outcome, outcome, "{case}");
                        assert_eq!(last_event(&pool).await.1, outcome, "{case}");
                    }
                    (Ok(Gated::Pending(pending)), None) => {
                        assert_eq!(pending.kind, write.kind(), "{case}");
                        assert_pending(&pool, &pending.id).await;
                        if single_actor {
                            single_actor_pending.push(pending);
                        }
                    }
                    (other, _) => panic!("{case}: {other:?}"),
                }
            }
        }
    }
    // Still under `single_actor_mode`: another `security_admin` approves a
    // `trust_admin`'s pending create.
    let create = single_actor_pending
        .iter()
        .find(|pending| pending.kind == OperationKind::ServiceGrantCreate)
        .unwrap();
    applied_grant(prepare_and_approve(&pool, create).await);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The binding delete of [`admin::delete_principal_binding`] by `key` of
/// `id` at revision 1, acknowledged, in `transaction`.
async fn delete_binding_in(
    transaction: &mut Transaction<'_, Postgres>,
    ids: &dyn IdGenerator,
    key: &str,
    id: &str,
) -> Result<(), AdminWriteError> {
    let request = AdminRequest {
        public_identity: key,
        ids,
        now: at(8),
    };
    admin::delete_principal_binding(transaction, &request, ("ten_a", id, 1), true)
        .await
        .map(drop)
}

/// [`delete_binding_in`] by [`KEY_TRUST_A`], in a transaction committed
/// either way.
async fn delete_binding(
    pool: &PgPool,
    ids: &dyn IdGenerator,
    id: &str,
) -> Result<(), AdminWriteError> {
    let mut transaction = pool.begin().await.unwrap();
    let result = delete_binding_in(&mut transaction, ids, KEY_TRUST_A, id).await;
    transaction.commit().await.unwrap();
    result
}

/// A pending create references the bindings its plan names
/// (`allowed_binding_ids`): their delete is refused, the registry's
/// `Guard`, 409 `conflict`, and writes nothing; once the requester cancels
/// it, the delete applies. A binding the create does not name is not
/// held.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_pending_create_holds_the_bindings_it_names() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(9);
    let create = pending(
        &pool,
        &ids,
        &Write::Create(GrantCreate {
            allowed_binding_ids: strings(&["bnd_off"]),
            ..direct("grant-held")
        }),
    )
    .await;
    // The binding delete applied at once: the gate off.
    set_policy(&pool, false, false).await;
    let before = snapshot(&pool).await;
    let result = delete_binding(&pool, &ids, "bnd_off").await;
    assert_eq!(
        wire(&from_admin_write(result.as_ref().unwrap_err())),
        (409, "conflict")
    );
    refused(result, "Registry(Guard)");
    assert_eq!(snapshot(&pool).await, before);
    revoke(&pool, true, KEY_TRUST_A, &create.id).await.unwrap();
    delete_binding(&pool, &ids, "bnd_off").await.unwrap();
    refused(
        registry::get_principal_binding(&pool, "ten_a", "bnd_off").await,
        "NotFound",
    );
    db.drop([pool]).await;
}

/// The number of administrative operations stored.
async fn operations(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM administrative_operation")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A pending request in a disabled tenant: a create, a widening update and
/// a delete, acknowledged with the gate on, are each `TenantDisabled`
/// (409 `tenant_disabled`) and queue nothing: no operation, no event, no
/// grant. The update and the delete read the stored grant before the gate,
/// so the tenant check on their pending path is their own.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_pending_request_in_a_disabled_tenant_queues_nothing() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(30);
    let writes = [
        Write::Create(direct("grant-x1")),
        ttl_update(&pool, "grt_1", 130).await,
        Write::Delete("grt_off"),
    ];
    set_tenant(&pool, Status::Disabled).await;
    let before = snapshot(&pool).await;
    for write in writes {
        let result = submit(&pool, KEY_TRUST_A, &ids, &write, true).await;
        assert_eq!(
            wire(&from_admin_write(result.as_ref().unwrap_err())),
            (409, "tenant_disabled"),
            "{write:?}"
        );
        refused(result, "TenantDisabled");
        assert_eq!(snapshot(&pool).await, before, "{write:?}");
    }
    assert_eq!(operations(&pool).await, 0);
    db.drop([pool]).await;
}

/// The request's own reads of a pending create
/// (`check_grant_references`), which refuse before any operation is queued,
/// each 409 `conflict` with the refusal the insert would give: a binding of
/// another workload principal than the actor
/// (`service_grant_binding_binding_id_fkey`, the composite key of `0004`)
/// and an audience whose assignment is disabled (the `0010` guard's
/// `service_grant_resource_server_assignment_active`). Each writes nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_pending_create_refuses_a_foreign_binding_or_a_disabled_assignment() {
    let (db, pool) = seeded().await;
    registry::test_support::create_principal(
        &pool,
        &NewPrincipal {
            id: "wld_2".into(),
            tenant_id: "ten_a".into(),
            kind: PrincipalKind::Workload,
            name: "principal-wld_2".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_principal_binding(
        &pool,
        &NewPrincipalBinding {
            id: "bnd_w2".into(),
            tenant_id: "ten_a".into(),
            name: "binding-bnd_w2".into(),
            trust_source_id: "src_a".into(),
            profile: BindingProfile::GithubProduction,
            claim_match_policy: github_claims("qa"),
            workload_principal_id: "wld_2".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    moved(
        &pool,
        "audience_tenant_assignment",
        "ata_3",
        "status = 'disabled'",
    )
    .await;
    let ids = SequentialIds::with_seed(31);
    let cases = [
        (
            GrantCreate {
                allowed_binding_ids: strings(&["bnd_1", "bnd_w2"]),
                ..direct("grant-y1")
            },
            "Registry(Invariant { kind: ForeignKey, \
             constraint: Some(\"service_grant_binding_binding_id_fkey\") })",
        ),
        (
            GrantCreate {
                resource_server_ids: strings(&["rs_1", "rs_3"]),
                ..direct("grant-y2")
            },
            "Registry(Invariant { kind: AssignmentActive, \
             constraint: Some(\"service_grant_resource_server_assignment_active\") })",
        ),
    ];
    for (new, expected) in cases {
        let before = snapshot(&pool).await;
        let result = submit(&pool, KEY_TRUST_A, &ids, &Write::Create(new), true).await;
        assert_eq!(
            wire(&from_admin_write(result.as_ref().unwrap_err())),
            (409, "conflict"),
            "{expected}"
        );
        refused(result, expected);
        assert_eq!(snapshot(&pool).await, before, "{expected}");
    }
    assert_eq!(operations(&pool).await, 0);
    db.drop([pool]).await;
}

/// Whether a statement of another transaction that takes `strength` on the
/// row `id` of `table` would wait.
async fn conflicts(pool: &PgPool, table: &str, id: &str, strength: &str) -> bool {
    let mut other = pool.begin().await.unwrap();
    let result = sqlx::query(AssertSqlSafe(format!(
        "SELECT FROM {table} WHERE id = $1 {strength} NOWAIT"
    )))
    .bind(id)
    .execute(&mut *other)
    .await;
    other.rollback().await.unwrap();
    match result {
        Ok(done) => {
            assert_eq!(done.rows_affected(), 1, "{table} {id}");
            false
        }
        Err(err) => {
            let code = err.as_database_error().and_then(|e| e.code());
            assert_eq!(code.as_deref(), Some("55P03"), "{table} {id}: {err}");
            true
        }
    }
}

/// A detached connection and its backend PID.
async fn connection(pool: &PgPool) -> (PgConnection, i32) {
    let mut connection = pool.acquire().await.unwrap().detach();
    let pid = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut connection)
        .await
        .unwrap();
    (connection, pid)
}

/// Waits until the backend `blocked`, which runs `task`, waits for a lock
/// held by `holder`. Fails at once if `task` finished without waiting.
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

/// `write` by `key` on its own connection, acknowledged, at `expected`, in
/// a transaction committed either way: the result's shape (`pending` or
/// `applied`) or the error's `Debug`.
async fn spawn_submit(
    pool: &PgPool,
    seed: u64,
    key: &'static str,
    write: Write,
    expected: i64,
) -> (i32, JoinHandle<Result<&'static str, String>>) {
    let (mut connection, pid) = connection(pool).await;
    let task = tokio::spawn(async move {
        let ids = SequentialIds::with_seed(seed);
        let mut transaction = connection.begin().await.unwrap();
        let result = submit_in(&mut transaction, key, &ids, &write, expected, true).await;
        transaction.commit().await.unwrap();
        connection.close().await.unwrap();
        match result {
            Ok(Gated::Pending(_)) => Ok("pending"),
            Ok(Gated::Applied(_)) => Ok("applied"),
            Err(err) => Err(format!("{err:?}")),
        }
    });
    (pid, task)
}

/// [`delete_binding_in`] by `key` of `id` on its own connection, in a
/// transaction committed either way: `Ok` or the error's `Debug`.
async fn spawn_delete_binding(
    pool: &PgPool,
    seed: u64,
    key: &'static str,
    id: &'static str,
) -> (i32, JoinHandle<Result<(), String>>) {
    let (mut connection, pid) = connection(pool).await;
    let task = tokio::spawn(async move {
        let ids = SequentialIds::with_seed(seed);
        let mut transaction = connection.begin().await.unwrap();
        let result = delete_binding_in(&mut transaction, &ids, key, id).await;
        transaction.commit().await.unwrap();
        connection.close().await.unwrap();
        result.map_err(|err| format!("{err:?}"))
    });
    (pid, task)
}

/// The approval of `pending` by [`KEY_SEC2`], `prepared` before, on its own
/// connection, in a transaction committed either way.
async fn spawn_approve(
    pool: &PgPool,
    pending: &PendingOperation,
    prepared: PreparedApproval,
) -> (i32, JoinHandle<Result<Applied, ApprovalError>>) {
    let echoed = echo(pending);
    let (mut connection, pid) = connection(pool).await;
    let task = tokio::spawn(async move {
        let mut transaction = connection.begin().await.unwrap();
        let result = approve_in(&mut transaction, KEY_SEC2, &prepared, &echoed, 10).await;
        transaction.commit().await.unwrap();
        connection.close().await.unwrap();
        result
    });
    (pid, task)
}

/// The tenant status write of `ten_a` to `status` on its own connection,
/// committed: the tenant's authority key first, as the admin writer takes
/// it, then the row.
async fn spawn_tenant_status(
    pool: &PgPool,
    status: Status,
) -> (i32, JoinHandle<Result<(), String>>) {
    let (mut connection, pid) = connection(pool).await;
    let task = tokio::spawn(async move {
        let mut transaction = connection.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(1397446996, hashtext('ten_a'))")
            .execute(&mut *transaction)
            .await
            .unwrap();
        let result = sqlx::query(TENANT_STATUS)
            .bind(status.as_str())
            .execute(&mut *transaction)
            .await;
        transaction.commit().await.unwrap();
        connection.close().await.unwrap();
        result.map(drop).map_err(|err| format!("{err:?}"))
    });
    (pid, task)
}

/// The lock order of the migrations README ("The order of the gated tenant
/// writes") through the real request and the real binding delete: each
/// takes the tenant row `FOR SHARE` once, then the binding (the request
/// `FOR SHARE`, the delete `FOR UPDATE`), so whichever holds the binding
/// first, the other waits for it holding only the tenant `FOR SHARE`, then
/// proceeds or is refused, and no `40P01` occurs. The request first: the
/// delete waits, then finds the committed operation that names the binding
/// (`Guard`). The delete first: the request waits, then finds the binding
/// gone (its foreign-key refusal). While the later one waits, both hold
/// the tenant row `FOR SHARE` only: a tenant status write would wait, and
/// another `FOR SHARE` does not.
///
/// The policy is the gate with `single_actor_mode`, set before, so that
/// nothing writes the policy row while a write holds it `FOR SHARE`: the
/// `trust_admin`'s create goes pending, and the binding delete of
/// `adm_both_a` (who also holds instance `security_admin`) applies at once.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_pending_create_and_a_binding_delete_wait_instead_of_deadlocking() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, true).await;
    let ids = SequentialIds::with_seed(10);
    let (mut holder, holder_pid) = connection(&pool).await;

    // The request first: the delete waits for the binding, then finds the
    // operation that names it.
    let mut held = holder.begin().await.unwrap();
    let request = submit_in(
        &mut held,
        KEY_TRUST_A,
        &ids,
        &names_off("grant-l1"),
        0,
        true,
    )
    .await;
    let Ok(Gated::Pending(create)) = request else {
        panic!("not pending: {request:?}");
    };
    let (pid, task) = spawn_delete_binding(&pool, 11, KEY_BOTH_A, "bnd_off").await;
    wait_until_blocked(&pool, pid, holder_pid, &task).await;
    assert!(conflicts(&pool, "tenant", "ten_a", "FOR NO KEY UPDATE").await);
    assert!(!conflicts(&pool, "tenant", "ten_a", "FOR SHARE").await);
    held.commit().await.unwrap();
    assert_eq!(joined(task).await, Err("Registry(Guard)".to_owned()));
    assert_pending(&pool, &create.id).await;

    // The delete first (the create cancelled, so nothing references the
    // binding): the request waits for the binding, then finds it gone.
    revoke(&pool, true, KEY_TRUST_A, &create.id).await.unwrap();
    let mut held = holder.begin().await.unwrap();
    delete_binding_in(&mut held, &ids, KEY_BOTH_A, "bnd_off")
        .await
        .unwrap();
    let (pid, task) = spawn_submit(&pool, 12, KEY_TRUST_A, names_off("grant-l2"), 0).await;
    wait_until_blocked(&pool, pid, holder_pid, &task).await;
    assert!(conflicts(&pool, "tenant", "ten_a", "FOR NO KEY UPDATE").await);
    assert!(!conflicts(&pool, "tenant", "ten_a", "FOR SHARE").await);
    held.commit().await.unwrap();
    let refusal = joined(task).await.unwrap_err();
    assert_eq!(
        refusal,
        "Registry(Invariant { kind: ForeignKey, \
         constraint: Some(\"service_grant_binding_binding_id_fkey\") })"
    );
    refused(
        registry::get_principal_binding(&pool, "ten_a", "bnd_off").await,
        "NotFound",
    );
    holder.close().await.unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A create of `name` naming the disabled binding `bnd_off` only.
fn names_off(name: &str) -> Write {
    Write::Create(GrantCreate {
        allowed_binding_ids: strings(&["bnd_off"]),
        ..direct(name)
    })
}

/// The approve in the same order, through the real approve: after the
/// operator and operation rows, the tenant row `FOR SHARE` once, then the
/// domain rows. A held approval of a create holds the tenant `FOR SHARE`
/// (a tenant status write waits, another `FOR SHARE` does not) and its
/// binding and resource server `FOR SHARE`, and a delegation's its target's
/// service principal `FOR SHARE`; a binding delete waits for the
/// binding holding the tenant `FOR SHARE`, a tenant disable waits for the
/// tenant row, and once the approval commits the delete finds the grant's
/// binding row (`Guard`) and the disable applies: no `40P01`. The other way
/// round, an approval of each kind waits for an uncommitted tenant disable
/// holding no domain row (the create's binding, resource server and
/// service principal and the update's and delete's grant are free), then
/// is `TenantDisabled` and stays pending.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_approve_takes_the_tenant_row_before_its_domain_rows() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, true).await;
    let ids = SequentialIds::with_seed(13);
    let (mut holder, holder_pid) = connection(&pool).await;

    // The approval first.
    let create = pending(&pool, &ids, &names_off("grant-a1")).await;
    let prepared = prepare(&pool, KEY_SEC2, &create.id).await.unwrap();
    let mut held = holder.begin().await.unwrap();
    applied_grant(approve_in(&mut held, KEY_SEC2, &prepared, &echo(&create), 10).await);
    assert!(conflicts(&pool, "tenant", "ten_a", "FOR NO KEY UPDATE").await);
    assert!(!conflicts(&pool, "tenant", "ten_a", "FOR SHARE").await);
    // `FOR NO KEY UPDATE`, not `FOR UPDATE`: the insert's foreign-key
    // checks take `FOR KEY SHARE`, which conflicts with `FOR UPDATE` only,
    // so only the approve's own `FOR SHARE` makes this probe wait.
    for (table, id) in [
        ("principal_binding", "bnd_off"),
        ("resource_server", "rs_1"),
    ] {
        assert!(
            conflicts(&pool, table, id, "FOR NO KEY UPDATE").await,
            "{table}"
        );
        assert!(!conflicts(&pool, table, id, "FOR SHARE").await, "{table}");
    }
    let (delete_pid, delete) = spawn_delete_binding(&pool, 14, KEY_BOTH_A, "bnd_off").await;
    wait_until_blocked(&pool, delete_pid, holder_pid, &delete).await;
    let (status_pid, status) = spawn_tenant_status(&pool, Status::Disabled).await;
    wait_until_blocked(&pool, status_pid, holder_pid, &status).await;
    held.commit().await.unwrap();
    assert_eq!(joined(delete).await, Err("Registry(Guard)".to_owned()));
    assert_eq!(joined(status).await, Ok(()));
    assert_eq!(operation(&pool, &create.id).await.outcome, "applied");
    set_tenant(&pool, Status::Enabled).await;

    // A held approval of a delegation also holds its target's service
    // principal `FOR SHARE`, a stored object its plan carries: a principal
    // write (`FOR NO KEY UPDATE`) waits, another `FOR SHARE` does not. The
    // insert's foreign-key checks alone take `FOR KEY SHARE`, which
    // conflicts with neither.
    let create = pending(&pool, &ids, &Write::Create(delegation("grant-a3"))).await;
    let prepared = prepare(&pool, KEY_SEC2, &create.id).await.unwrap();
    let mut held = holder.begin().await.unwrap();
    applied_grant(approve_in(&mut held, KEY_SEC2, &prepared, &echo(&create), 10).await);
    assert!(conflicts(&pool, "principal", "svc_1", "FOR NO KEY UPDATE").await);
    assert!(!conflicts(&pool, "principal", "svc_1", "FOR SHARE").await);
    held.commit().await.unwrap();
    assert_eq!(operation(&pool, &create.id).await.outcome, "applied");

    // The tenant disable first.
    let writes = [
        Write::Create(delegation("grant-a2")),
        ttl_update(&pool, "grt_1", 120).await,
        Write::Delete("grt_off"),
    ];
    for write in writes {
        let pending = pending(&pool, &ids, &write).await;
        let prepared = prepare(&pool, KEY_SEC2, &pending.id).await.unwrap();
        let mut held = holder.begin().await.unwrap();
        sqlx::query(TENANT_STATUS)
            .bind(Status::Disabled.as_str())
            .execute(&mut *held)
            .await
            .unwrap();
        let (pid, task) = spawn_approve(&pool, &pending, prepared).await;
        wait_until_blocked(&pool, pid, holder_pid, &task).await;
        for (table, id) in [
            ("principal_binding", "bnd_1"),
            ("resource_server", "rs_1"),
            ("principal", "svc_1"),
            ("service_grant", "grt_1"),
            ("service_grant", "grt_off"),
        ] {
            assert!(
                !conflicts(&pool, table, id, "FOR UPDATE").await,
                "{write:?} {table}"
            );
        }
        held.commit().await.unwrap();
        refused(joined(task).await, "Grant(TenantDisabled)");
        assert_pending(&pool, &pending.id).await;
        set_tenant(&pool, Status::Enabled).await;
    }
    holder.close().await.unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The tenant-first order of the grant writes applied at once (tasks,
/// "Workload routes: per-PR checklist", item 7): with the gate off, a
/// create, a widening update and a delete each wait for an uncommitted
/// tenant disable at the tenant row, holding no domain row (the create's
/// binding, the update's and the delete's grant are free), then are
/// `TenantDisabled`, writing nothing. A write that locked a domain row
/// before the tenant row would hold it while it waits.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_direct_grant_write_takes_the_tenant_row_before_its_domain_rows() {
    let (db, pool) = seeded().await;
    set_policy(&pool, false, false).await;
    let (mut holder, holder_pid) = connection(&pool).await;
    let writes = [
        Write::Create(direct("grant-t1")),
        ttl_update(&pool, "grt_1", 120).await,
        Write::Delete("grt_off"),
    ];
    let grants = grant_rows(&pool).await;
    for (seed, write) in (20..).zip(writes) {
        let expected = expected_revision(&pool, &write).await;
        let mut held = holder.begin().await.unwrap();
        sqlx::query(TENANT_STATUS)
            .bind(Status::Disabled.as_str())
            .execute(&mut *held)
            .await
            .unwrap();
        let (pid, task) = spawn_submit(&pool, seed, KEY_TRUST_A, write.clone(), expected).await;
        wait_until_blocked(&pool, pid, holder_pid, &task).await;
        for (table, id) in [
            ("principal_binding", "bnd_1"),
            ("resource_server", "rs_1"),
            ("service_grant", "grt_1"),
            ("service_grant", "grt_off"),
        ] {
            assert!(
                !conflicts(&pool, table, id, "FOR UPDATE").await,
                "{write:?} {table}"
            );
        }
        held.commit().await.unwrap();
        let refusal = joined(task).await;
        assert_eq!(refusal, Err("TenantDisabled".to_owned()), "{write:?}");
        assert_eq!(grant_rows(&pool).await, grants, "{write:?}");
        set_tenant(&pool, Status::Enabled).await;
    }
    holder.close().await.unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// The size bound of an operation (tasks, "Workload routes: per-PR
// checklist", item 1): the operation as the operation read renders it, its
// plan a JSON string, is at most `MAX_OPERATION_BYTES` less
// `OPERATION_ANSWER_MARGIN` when it is queued.

/// The largest operation, as the operation read renders it, that a request
/// queues.
const LIMIT: usize = MAX_OPERATION_BYTES - OPERATION_ANSWER_MARGIN;

/// The client's cap on the 2xx body of a single object read, of a list
/// page and of a write (`MAX_OBJECT_BODY_BYTES`, `MAX_PAGE_BODY_BYTES` and
/// `MAX_WRITE_BODY_BYTES` of `operator/src/remote/http.rs`, each 1 MiB;
/// the operator crate does not depend on this one, so the value is
/// repeated here).
const CLIENT_CAP: usize = 1024 * 1024;

/// The 202 answer's members around the operation
/// (`{"result":"pending","operation":...}`).
const ACCEPTED_ENVELOPE: &str = r#"{"result":"pending","operation":}"#;

/// The admin router's clock: after every request here, before any expiry.
struct RouterClock;

impl Clock for RouterClock {
    fn now(&self) -> SystemTime {
        at(10)
    }
}

fn router(pool: &PgPool) -> Router {
    let state = AdminState::new(pool.clone(), Arc::new(RouterClock))
        .with_ids(Arc::new(SequentialIds::with_seed(99)));
    admin_router(state)
}

/// `method uri` with `body` by the peer `key` through the admin router: the
/// status and the body's bytes, unbounded.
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

/// The operation `op` as the tenant operation read serves it to the
/// approver: the body's bytes of its 200.
async fn served(router: &Router, op: &str) -> Vec<u8> {
    let uri = format!("/admin/v1/tenants/ten_a/operations/{op}");
    let (status, body) = http(router, KEY_SEC2, Method::GET, &uri, String::new()).await;
    assert_eq!(status, StatusCode::OK);
    body
}

/// The approve of the served operation `body` by [`KEY_SEC2`] through the
/// admin router, echoing its digest and revision: the status and the
/// answer's bytes.
async fn approved_over_http(router: &Router, body: &[u8]) -> (StatusCode, Vec<u8>) {
    let operation: Value = serde_json::from_slice(body).unwrap();
    let uri = format!(
        "/admin/v1/tenants/ten_a/operations/{}/approve",
        operation["id"].as_str().unwrap()
    );
    let echo = json!({
        "request_digest": operation["request_digest"],
        "expected_revision": operation["expected_revision"],
    });
    http(router, KEY_SEC2, Method::POST, &uri, echo.to_string()).await
}

/// A direct grant create of `name` whose `resource_constraints` holds a
/// list of one string of `pad` `x` characters, each one byte of the
/// rendered operation.
fn padded(name: &str, pad: usize) -> Write {
    Write::Create(GrantCreate {
        resource_constraints: object(json!({"pad": ["x".repeat(pad)]})),
        ..direct(name)
    })
}

/// A refusal of the size check: the registry's check refusal, 400
/// `invalid_request`, nothing written.
async fn refused_by_the_bound(
    pool: &PgPool,
    result: Result<Gated<Audited<ServiceGrant>>, AdminWriteError>,
    before: &[String],
) {
    assert_eq!(
        wire(&from_admin_write(result.as_ref().unwrap_err())),
        (400, "invalid_request")
    );
    refused(
        result,
        "Registry(Invariant { kind: Check, constraint: None })",
    );
    assert_eq!(snapshot(pool).await, before);
}

/// The bound of a grant create (whose plan carries whole bindings and
/// resource servers): a create whose operation renders exactly at the
/// limit is queued and served at that length, within the client's cap with
/// the 202's envelope and on the page of open operations, and its approve
/// answers within the cap; one byte more is refused before anything is
/// written (no operation, no event), with the registry's check
/// refusal, 400 `invalid_request`. A plan whose own text is under the
/// limit but whose rendered operation is over it (each `"` of a string
/// costs eight bytes once escaped in the plan's member, the plan's text and
/// the operation's string) is refused too. The bound is checked only when
/// an operation is queued: the same create one byte over applies at once
/// when no operation is built (the gate off, or `single_actor_mode` with a
/// requester who also holds instance `security_admin`).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_grant_create_at_the_operation_bound_is_queued_and_one_byte_more_is_refused() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(50);
    let router = router(&pool);
    // Every create here has a name of the same length, and every generated
    // ID has one length, so the rendered length moves with the pad alone.
    let probe = pending(&pool, &ids, &padded("grant-s1", 1_000)).await;
    let length = served(&router, &probe.id).await.len();
    revoke(&pool, true, KEY_TRUST_A, &probe.id).await.unwrap();
    let largest = 1_000 + LIMIT - length;

    let at_bound = pending(&pool, &ids, &padded("grant-s2", largest)).await;
    let body = served(&router, &at_bound.id).await;
    assert_eq!(body.len(), LIMIT);
    assert!(ACCEPTED_ENVELOPE.len() + body.len() <= CLIENT_CAP);
    let (status, page) = http(
        &router,
        KEY_SEC2,
        Method::GET,
        "/admin/v1/tenants/ten_a/operations",
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.len() <= CLIENT_CAP, "{}", page.len());
    assert!(String::from_utf8_lossy(&page).contains(&at_bound.id));

    let before = snapshot(&pool).await;
    let result = submit(
        &pool,
        KEY_TRUST_A,
        &ids,
        &padded("grant-s3", largest + 1),
        true,
    )
    .await;
    refused_by_the_bound(&pool, result, &before).await;
    // The escaping counts: the plan's text is well under the limit.
    let constraints = object(json!({"pad": ["\"".repeat(150_000)]}));
    let member = serde_json::to_string(&constraints).unwrap();
    let plan_text = serde_json::to_string(&Value::String(member)).unwrap();
    assert!(plan_text.len() < LIMIT * 3 / 5, "{}", plan_text.len());
    let quoted = Write::Create(GrantCreate {
        resource_constraints: constraints,
        ..direct("grant-s4")
    });
    let result = submit(&pool, KEY_TRUST_A, &ids, &quoted, true).await;
    refused_by_the_bound(&pool, result, &before).await;

    // The approve of the largest create answers within the cap.
    let (status, answer) = approved_over_http(&router, &body).await;
    assert_eq!(status, StatusCode::OK);
    assert!(answer.len() <= CLIENT_CAP, "{}", answer.len());

    // No operation, no bound: applied at once.
    for (widening, single_actor, key, name) in [
        (true, true, KEY_BOTH_A, "grant-s5"),
        (false, false, KEY_TRUST_A, "grant-s6"),
    ] {
        set_policy(&pool, widening, single_actor).await;
        let result = submit(&pool, key, &ids, &padded(name, largest + 1), true).await;
        assert!(matches!(result, Ok(Gated::Applied(_))), "{name}");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Sets the stored `resource_constraints` of the grant `id` to a list of
/// one string of `pad` `x` characters, as a write would (the revision
/// advancing).
async fn set_constraints(pool: &PgPool, id: &str, pad: usize) {
    let constraints = json!({"pad": ["x".repeat(pad)]});
    sqlx::query(
        "UPDATE service_grant SET resource_constraints = $2, revision = revision + 1 \
         WHERE id = $1",
    )
    .bind(id)
    .bind(Json(constraints))
    .execute(pool)
    .await
    .unwrap();
}

/// The bound of a grant update (whose plan carries the new members and
/// `prior`) and of a grant delete (whose plan carries the stored grant):
/// each at the limit is queued and served at that length; one byte more is
/// refused before anything is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_grant_update_and_delete_at_the_operation_bound() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(51);
    let router = router(&pool);
    let stored_grant = grant(&pool, "grt_1").await.unwrap();
    let update = |pad: usize| {
        Write::Update(
            "grt_1",
            ServiceGrantChanges {
                resource_constraints: object(json!({"pad": ["x".repeat(pad)]})),
                ..changes(&stored_grant)
            },
        )
    };
    let probe = pending(&pool, &ids, &update(1_000)).await;
    let length = served(&router, &probe.id).await.len();
    revoke(&pool, true, KEY_TRUST_A, &probe.id).await.unwrap();
    let largest = 1_000 + LIMIT - length;
    let at_bound = pending(&pool, &ids, &update(largest)).await;
    assert_eq!(served(&router, &at_bound.id).await.len(), LIMIT);
    revoke(&pool, true, KEY_TRUST_A, &at_bound.id)
        .await
        .unwrap();
    let before = snapshot(&pool).await;
    let result = submit(&pool, KEY_TRUST_A, &ids, &update(largest + 1), true).await;
    refused_by_the_bound(&pool, result, &before).await;

    set_constraints(&pool, "grt_off", 1_000).await;
    let probe = pending(&pool, &ids, &Write::Delete("grt_off")).await;
    let length = served(&router, &probe.id).await.len();
    revoke(&pool, true, KEY_TRUST_A, &probe.id).await.unwrap();
    let largest = 1_000 + LIMIT - length;
    set_constraints(&pool, "grt_off", largest).await;
    let at_bound = pending(&pool, &ids, &Write::Delete("grt_off")).await;
    assert_eq!(served(&router, &at_bound.id).await.len(), LIMIT);
    revoke(&pool, true, KEY_TRUST_A, &at_bound.id)
        .await
        .unwrap();
    set_constraints(&pool, "grt_off", largest + 1).await;
    let before = snapshot(&pool).await;
    let result = submit(&pool, KEY_TRUST_A, &ids, &Write::Delete("grt_off"), true).await;
    refused_by_the_bound(&pool, result, &before).await;
    db.drop([pool]).await;
}

/// An ID of `prefix` and `n`, 255 bytes long: the column bound.
fn long_id(prefix: &str, n: usize) -> String {
    let width = 255 - prefix.len();
    format!("{prefix}{n:0>width$}")
}

/// A grant at every bound its members have (tasks, "Workload routes:
/// per-PR checklist", item 1): 1,024 bindings and 1,024 resource servers
/// (the library's list bound), every ID at 255 bytes, a name of 2,048
/// bytes, each a `"` (escaped once in an answer, three times in an
/// operation), and `resource_constraints` holding 30,000 `"`, about what a
/// 64 KiB write body can carry. Its delete, whose plan carries the whole
/// stored grant, is queued and served within the limit; an update's
/// approve and the delete's approve answer the whole grant within the
/// client's cap, through the admin router.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_maximal_grant_is_queued_and_answered_under_the_client_caps() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(52);
    let router = router(&pool);
    let id = maximal_grant(&pool).await;

    let delete = pending(&pool, &ids, &Write::Delete(id)).await;
    let body = served(&router, &delete.id).await;
    assert!(body.len() <= LIMIT, "{}", body.len());
    revoke(&pool, true, KEY_TRUST_A, &delete.id).await.unwrap();

    let update = pending(&pool, &ids, &ttl_update(&pool, id, 120).await).await;
    let (status, answer) = approved_over_http(&router, &served(&router, &update.id).await).await;
    assert_eq!(status, StatusCode::OK);
    assert!(answer.len() <= CLIENT_CAP, "{}", answer.len());
    let answer: Value = serde_json::from_slice(&answer).unwrap();
    assert_eq!(
        answer["object"]["allowed_binding_ids"]
            .as_array()
            .unwrap()
            .len(),
        1024
    );

    let delete = pending(&pool, &ids, &Write::Delete(id)).await;
    let body = served(&router, &delete.id).await;
    assert!(body.len() <= LIMIT, "{}", body.len());
    let (status, answer) = approved_over_http(&router, &body).await;
    assert_eq!(status, StatusCode::OK);
    assert!(answer.len() <= CLIENT_CAP, "{}", answer.len());
    assert_eq!(grant(&pool, id).await, None);
    db.drop([pool]).await;
}

/// The bound of a grant update's approve answer, which holds the two lists
/// its plan omits: an update whose answered grant is exactly at the limit
/// is queued and its approve answers it within the client's cap; one byte
/// more is refused before anything is written, though its operation is far
/// under the bound.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_grant_update_whose_answer_passes_the_bound_is_refused() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(53);
    let router = router(&pool);
    let id = maximal_grant(&pool).await;
    let stored = grant(&pool, id).await.unwrap();
    let update = |pad: usize| {
        Write::Update(
            id,
            ServiceGrantChanges {
                resource_constraints: object(json!({"pad": ["x".repeat(pad)]})),
                ..changes(&stored)
            },
        )
    };
    // The bytes of the grant in an approve's answer.
    let approve = async |write: &Write| {
        let queued = pending(&pool, &ids, write).await;
        let operation = served(&router, &queued.id).await;
        assert!(operation.len() <= LIMIT, "{}", operation.len());
        let (status, answer) = approved_over_http(&router, &operation).await;
        assert_eq!(status, StatusCode::OK);
        assert!(answer.len() <= CLIENT_CAP, "{}", answer.len());
        let wrapper = format!(
            r#"{{"result":"applied","operation_id":"{}","object":}}"#,
            queued.id
        );
        answer.len() - wrapper.len()
    };
    // Each approve moves the revision by one, of one digit here, so the
    // answered length moves with the pad alone.
    let probe = approve(&update(1_000)).await;
    let largest = 1_000 + LIMIT - probe;
    assert_eq!(approve(&update(largest)).await, LIMIT);
    let before = snapshot(&pool).await;
    let result = submit(&pool, KEY_TRUST_A, &ids, &update(largest + 1), true).await;
    refused_by_the_bound(&pool, result, &before).await;
    db.drop([pool]).await;
}

/// The bound measures `resource_constraints` as `jsonb` reads them back,
/// not as submitted: 60,000 `1e18` floats are 360,001 bytes of the plan and,
/// read back as 19-digit integers, 1,200,001 of the approve's answer. A
/// create and an update holding them are refused before anything is
/// written, no operation and no audit event, queued or applied at once
/// alike (the grant a direct write answers meets the same bound). A
/// disable-only update of a stored grant over the bound applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_grant_write_whose_constraints_grow_on_read_back_is_refused() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(54);
    let grown = object(json!({"n": vec![1e18_f64; 60_000]}));
    assert!(serde_json::to_string(&grown).unwrap().len() < LIMIT / 2);
    let create = Write::Create(GrantCreate {
        resource_constraints: grown.clone(),
        ..direct("grant-grown")
    });
    let stored = grant(&pool, "grt_1").await.unwrap();
    let update = Write::Update(
        "grt_1",
        ServiceGrantChanges {
            resource_constraints: grown,
            ..changes(&stored)
        },
    );
    // Queued (the gate on), or applied at once (the toggle off, or a
    // single actor who also holds instance `security_admin`): the same
    // bound, on the grant the approve or the write answers.
    for (widening, single_actor, key) in [
        (true, false, KEY_TRUST_A),
        (false, false, KEY_TRUST_A),
        (true, true, KEY_BOTH_A),
    ] {
        set_policy(&pool, widening, single_actor).await;
        for write in [&create, &update] {
            let before = snapshot(&pool).await;
            let result = submit(&pool, key, &ids, write, true).await;
            refused_by_the_bound(&pool, result, &before).await;
        }
    }
    // A disable-only update is the fail-safe write: never measured. The
    // stored grant answered at once over the bound (seeded past the
    // service) is disabled all the same.
    set_constraints(&pool, "grt_1", LIMIT + 1).await;
    set_policy(&pool, true, false).await;
    let stored = grant(&pool, "grt_1").await.unwrap();
    let disable = Write::Update(
        "grt_1",
        ServiceGrantChanges {
            status: Status::Disabled,
            ..changes(&stored)
        },
    );
    let result = submit(&pool, KEY_TRUST_A, &ids, &disable, false).await;
    let Ok(Gated::Applied(done)) = result else {
        panic!("a disable-only update applies: {result:?}");
    };
    assert_eq!(done.row.status, Status::Disabled);
    db.drop([pool]).await;
}

/// A disabled grant with 1,024 bindings and 1,024 resource servers, every
/// ID at its 255-byte bound, a name of 2,048 `"` and constraints of 30,000
/// `"`: its ID.
async fn maximal_grant(pool: &PgPool) -> &'static str {
    let mut bindings = Vec::new();
    let mut servers = Vec::new();
    for n in 0..1024 {
        let binding = long_id("bnd_", n);
        registry::test_support::create_principal_binding(
            pool,
            &NewPrincipalBinding {
                id: binding.clone(),
                tenant_id: "ten_a".into(),
                name: binding.clone(),
                trust_source_id: "src_a".into(),
                profile: BindingProfile::GithubProduction,
                claim_match_policy: github_claims("production"),
                workload_principal_id: "wld_1".into(),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
        let server = long_id("rs_", n);
        registry::test_support::create_resource_server(
            pool,
            &NewResourceServer {
                id: server.clone(),
                audience: format!("aud-{n}"),
                name: server.clone(),
                allowed_profiles: vec![Profile::Wif],
                scopes: strings(&["read"]),
                constraint_versions: vec![],
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
        registry::test_support::create_audience_tenant_assignment(
            pool,
            &NewAudienceTenantAssignment {
                id: long_id("ata_", n),
                resource_server_id: server.clone(),
                tenant_id: "ten_a".into(),
                allowed_profiles: vec![Profile::Wif],
                allowed_scopes: strings(&["read"]),
                constraint_versions: vec![],
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
        bindings.push(binding);
        servers.push(server);
    }
    let id: &'static str = Box::leak(long_id("grt_", 0).into_boxed_str());
    create_grant(
        pool,
        &NewServiceGrant {
            id: id.into(),
            name: "\"".repeat(2048),
            resource_constraints: object(json!({"pad": ["\"".repeat(30_000)]})),
            status: Status::Disabled,
            allowed_binding_ids: bindings,
            resource_server_ids: servers,
            ..seed_grant(id, Status::Disabled)
        },
    )
    .await;
    id
}
