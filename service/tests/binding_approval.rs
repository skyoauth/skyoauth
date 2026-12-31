//! The principal binding kinds of the second-approver flow on a real
//! database: `principal_binding_create`, `principal_binding_update` and
//! `principal_binding_delete`, the pending forms of the gated binding
//! writes of `skyoauth_service::admin::workload` (S3c-3b of
//! `docs/proposals/workload-admin-routes.md`, "The pending path" and "The
//! binding delete"). The requester is the tenant's `trust_admin`; the
//! approver another instance `security_admin`, on the tenant path. Covered:
//! the request, which writes the operation and its event and no binding,
//! and whose plan shows the approver what it approves (a create's stored
//! trust source and workload principal, an update's `changed` and `prior`,
//! a delete's stored binding); the approval, which applies exactly the plan
//! with its events and consumes the operation; the stale plans (a stored
//! object moved since the request, a name taken since, 409
//! `not_approvable`) against a stored object unequal at its revision
//! (`PlanIntegrity`); a tenant disabled at the approve (409
//! `tenant_disabled`, still pending); the refused approvers; cancel and
//! reject; the policy's arms (the gate off, `single_actor_mode`); a
//! disable-only update applied at once and an enable gated; a pending
//! request refused in a disabled tenant, before its own reads and its
//! predicate check, and a pending create refused by its own reads, each
//! queuing nothing; the delete's references (a real pending
//! `service_grant_create` naming the binding, and a real pending
//! `service_grant_binding_add` of it, each at the request and between
//! the request and the approve; the delete's own operation and a pending
//! update or delete of the same binding never count); and the lock order
//! through the real request and approve: the tenant row `FOR SHARE` once,
//! before the domain rows.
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
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use common::TestDb;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use skyoauth_service::{
    admin::{self, AdminRequest, AdminWriteError, Audited, BindingCreate, GrantCreate},
    admin_http::{AdminHttpError, from_admin_write, from_approval},
    ids::{IdGenerator, test_support::SequentialIds},
    jwk::{Algorithm, DEFAULT_ALLOWED_ALGORITHMS},
    operation::{
        Applied, ApprovalEcho, ApprovalError, ApprovalIds, ApprovalScope, Clock, DigestEnvelope,
        Gated, OperationKind, PendingOperation, PreparedApproval, RevokeIds, approve_operation,
        cancel_operation, prepare_approval, reject_operation,
    },
    persistence::{
        self, PgPool,
        registry::{
            self, ActivationState, AdminRole, AdministrativeOperation, AssertionProfile,
            AuditActor, BindingProfile, BootstrapRequest, ChainVerdict, GrantMode, JsonObject,
            NewAdminCredential, NewAdminIdentity, NewAdminRoleBinding, NewAudienceTenantAssignment,
            NewPrincipal, NewPrincipalBinding, NewResourceServer, NewServiceGrant, NewTenant,
            NewTrustSource, PrincipalBinding, PrincipalBindingChanges, PrincipalKind, Profile,
            RegistryError, ReplayMode, Status, TrustSourceKind, bootstrap_instance,
            lock_administrative_operation, verify_audit_chain,
        },
    },
};
use sqlx::{AssertSqlSafe, Connection, PgConnection, Postgres, Transaction};
use tokio::task::JoinHandle;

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

/// The issuers of the sources `src_a` and `src_b`, each with the `0011`
/// egress entry of its discovery document.
const ISSUERS: [(&str, &str); 2] = [
    ("src_a", "https://token.actions.githubusercontent.com"),
    ("src_b", "https://issuer-b.example.com"),
];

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

/// The binding `id` of `wld_1` on `src_a` in `ten_a`, named
/// `binding-<id>`, its policy for `environment`.
async fn seed_binding(pool: &PgPool, id: &str, environment: &str, status: Status) {
    registry::test_support::create_principal_binding(
        pool,
        &NewPrincipalBinding {
            id: id.into(),
            tenant_id: "ten_a".into(),
            name: format!("binding-{id}"),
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

/// A bootstrapped instance and the tenant `ten_a` with: the workload
/// principals `wld_1` and `wld_2` and the service principal `svc_1`; the
/// resource server `rs_1`, assigned; the sources `src_a` and `src_b`; the
/// bindings `bnd_1` (enabled), `bnd_off` and `bnd_off2` (disabled) of
/// `wld_1` on `src_a`, each at revision 1. The operators `adm_trust_a`
/// ([`KEY_TRUST_A`]), `adm_both_a` ([`KEY_BOTH_A`]), `adm_sec2`
/// ([`KEY_SEC2`]) and `adm_aud` ([`KEY_AUD`]).
///
/// The gate is on and `single_actor_mode` off: every widening binding
/// write is pending.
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
        ("wld_2", PrincipalKind::Workload),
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
    registry::test_support::create_resource_server(
        &pool,
        &NewResourceServer {
            id: "rs_1".into(),
            audience: "rs_1-api".into(),
            name: "Server rs_1".into(),
            allowed_profiles: vec![Profile::Wif],
            scopes: strings(&["read"]),
            constraint_versions: vec![],
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_audience_tenant_assignment(
        &pool,
        &NewAudienceTenantAssignment {
            id: "ata_1".into(),
            resource_server_id: "rs_1".into(),
            tenant_id: "ten_a".into(),
            allowed_profiles: vec![Profile::Wif],
            allowed_scopes: strings(&["read"]),
            constraint_versions: vec![],
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    for (n, (id, issuer)) in ISSUERS.into_iter().enumerate() {
        let discovery = format!("{issuer}/.well-known/openid-configuration");
        sqlx::query(
            "INSERT INTO egress_allowlist_entry (id, purpose, exact_destination, status) \
             VALUES ($1, 'oidc_discovery', $2, 'enabled')",
        )
        .bind(format!("egr_{n}"))
        .bind(&discovery)
        .execute(&pool)
        .await
        .unwrap();
        registry::test_support::create_trust_source(
            &pool,
            &NewTrustSource {
                id: id.into(),
                tenant_id: "ten_a".into(),
                name: format!("source-{id}"),
                kind: TrustSourceKind::OidcDiscovery,
                exact_issuer: issuer.into(),
                discovery_url: Some(discovery),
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
    }
    seed_binding(&pool, "bnd_1", "production", Status::Enabled).await;
    seed_binding(&pool, "bnd_off", "staging", Status::Disabled).await;
    seed_binding(&pool, "bnd_off2", "qa", Status::Disabled).await;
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

/// A gated binding write and its input.
#[derive(Debug, Clone)]
enum Write {
    Create(BindingCreate),
    /// The binding, at its current revision, with these changes.
    Update(&'static str, PrincipalBindingChanges),
    /// The binding, at its current revision.
    Delete(&'static str),
}

impl Write {
    fn kind(&self) -> OperationKind {
        match self {
            Self::Create(_) => OperationKind::PrincipalBindingCreate,
            Self::Update(..) => OperationKind::PrincipalBindingUpdate,
            Self::Delete(_) => OperationKind::PrincipalBindingDelete,
        }
    }
}

/// An enabled binding `name` of `wld_1` on `src_a`.
fn create(name: &str) -> BindingCreate {
    BindingCreate {
        name: name.into(),
        trust_source_id: "src_a".into(),
        profile: BindingProfile::GithubProduction,
        claim_match_policy: github_claims("dev"),
        workload_principal_id: "wld_1".into(),
        status: Status::Enabled,
    }
}

/// The stored binding's mutable members, as an update that changes
/// nothing.
fn changes(binding: &PrincipalBinding) -> PrincipalBindingChanges {
    PrincipalBindingChanges {
        name: binding.name.clone(),
        profile: binding.profile,
        claim_match_policy: binding.claim_match_policy.clone(),
        status: binding.status,
    }
}

/// The binding `id` of `ten_a`, or none.
async fn binding(pool: &PgPool, id: &str) -> Option<PrincipalBinding> {
    match registry::get_principal_binding(pool, "ten_a", id).await {
        Ok(row) => Some(row),
        Err(RegistryError::NotFound) => None,
        Err(err) => panic!("{id}: {err:?}"),
    }
}

/// The update of `id` renaming it to `name`, from its stored members.
async fn rename(pool: &PgPool, id: &'static str, name: &str) -> Write {
    let stored = binding(pool, id).await.unwrap();
    Write::Update(
        id,
        PrincipalBindingChanges {
            name: name.into(),
            ..changes(&stored)
        },
    )
}

/// The update of `id` removing `repository_id`, a predicate its profile
/// requires, from its policy.
async fn lacking_predicate(pool: &PgPool, id: &'static str) -> Write {
    let stored = binding(pool, id).await.unwrap();
    let mut changes = changes(&stored);
    assert!(changes.claim_match_policy.remove("repository_id").is_some());
    Write::Update(id, changes)
}

/// The update of `id` setting its status to `status`, from its stored
/// members.
async fn with_status(pool: &PgPool, id: &'static str, status: Status) -> Write {
    let stored = binding(pool, id).await.unwrap();
    Write::Update(
        id,
        PrincipalBindingChanges {
            status,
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
) -> Result<Gated<Audited<PrincipalBinding>>, AdminWriteError> {
    let request = AdminRequest {
        public_identity: key,
        ids,
        now: at(5),
    };
    match write {
        Write::Create(new) => {
            admin::create_principal_binding(transaction, &request, "ten_a", new, acknowledge).await
        }
        Write::Update(id, changes) => {
            let target = ("ten_a", *id, expected);
            admin::update_principal_binding(transaction, &request, target, changes, acknowledge)
                .await
        }
        Write::Delete(id) => {
            let target = ("ten_a", *id, expected);
            admin::delete_principal_binding(transaction, &request, target, acknowledge).await
        }
    }
}

/// The revision `write` expects: 0 for a create, else the stored one.
async fn expected_revision(pool: &PgPool, write: &Write) -> i64 {
    match write {
        Write::Create(_) => 0,
        Write::Update(id, _) | Write::Delete(id) => binding(pool, id).await.unwrap().revision,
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
) -> Result<Gated<Audited<PrincipalBinding>>, AdminWriteError> {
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

/// The binding an approval applied.
#[track_caller]
fn applied_binding(result: Result<Applied, ApprovalError>) -> PrincipalBinding {
    match result {
        Ok(Applied::PrincipalBinding(row)) => row,
        other => panic!("not a principal binding: {other:?}"),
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

/// The number of administrative operations stored.
async fn operations(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM administrative_operation")
        .fetch_one(pool)
        .await
        .unwrap()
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

/// Every row a binding write, a grant write or an operation call may
/// write, or a binding plan carries, as text.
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
        "trust_source",
        "service_grant",
        "service_grant_binding",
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

/// The binding rows only.
async fn binding_rows(pool: &PgPool) -> Vec<String> {
    snapshot(pool)
        .await
        .into_iter()
        .filter(|row| row.starts_with("principal_binding"))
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

/// A pending create, update (a rename), enable and delete are tenant
/// operations of the requester whose plans show what the approver
/// approves: the create's binding ID and members (the claim match policy
/// an object of strings) with the stored trust source (`proof_bounds` as
/// its stored text) and workload principal, each at its revision; an
/// update's new members with `changed` and `prior`; the delete's stored
/// binding. The request writes its operation and its
/// `administrative_operation.create` event, under the digest of the tenant
/// envelope, and no binding. Another instance `security_admin` approves
/// each on the tenant path, which writes exactly the plan with the approve
/// event and the domain event of the requester (`principal_binding.create`,
/// `.update`, `.enable` and `.delete`), and consumes the operation; a
/// second approval finds it consumed.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn another_security_admin_applies_each_binding_plan() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(1);
    let bindings = binding_rows(&pool).await;
    let writes = [
        Write::Create(create("binding-new")),
        rename(&pool, "bnd_1", "binding-renamed").await,
        with_status(&pool, "bnd_off2", Status::Enabled).await,
        Write::Delete("bnd_off"),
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
                assert_eq!(plan.len(), 10);
                assert!(plan["binding_id"].is_string());
                assert_eq!(plan["name"], json!(new.name));
                assert_eq!(
                    (
                        &plan["trust_source_id"],
                        &plan["workload_principal_id"],
                        &plan["profile"],
                        &plan["status"],
                    ),
                    (
                        &json!("src_a"),
                        &json!("wld_1"),
                        &json!("github_production"),
                        &json!("enabled")
                    )
                );
                assert_eq!(plan["claim_match_policy"], json!(github_claims("dev")));
                let source = &plan["trust_source"];
                assert_eq!(
                    (&source["id"], &source["revision"], &source["proof_bounds"]),
                    (&json!("src_a"), &json!(1), &json!("{}"))
                );
                assert_eq!(source["exact_issuer"], json!(ISSUERS[0].1));
                let principal = &plan["workload_principal"];
                assert_eq!(
                    (&principal["id"], &principal["kind"], &principal["revision"]),
                    (&json!("wld_1"), &json!("workload"), &json!(1))
                );
            }
            Write::Update(id, changes) => {
                assert_eq!(plan.len(), 8);
                assert_eq!(plan["binding_id"], json!(id));
                assert_eq!(plan["name"], json!(changes.name));
                assert_eq!(plan["status"], json!(changes.status.as_str()));
                assert_eq!(
                    plan["claim_match_policy"],
                    json!(changes.claim_match_policy)
                );
                if *id == "bnd_1" {
                    assert_eq!(plan["changed"], json!(["name"]));
                    assert_eq!(plan["prior"], json!({"name": "binding-bnd_1"}));
                } else {
                    assert_eq!(plan["changed"], json!(["status"]));
                    assert_eq!(plan["prior"], json!({"status": "disabled"}));
                }
            }
            Write::Delete(id) => {
                assert_eq!(plan.len(), 3);
                assert_eq!(plan["binding_id"], json!(id));
                let stored = &plan["binding"];
                assert_eq!(
                    (&stored["id"], &stored["status"], &stored["revision"]),
                    (&json!(id), &json!("disabled"), &json!(1))
                );
                assert_eq!(
                    stored["claim_match_policy"],
                    json!(github_claims("staging"))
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
    assert_eq!(binding_rows(&pool).await, bindings);
    assert_eq!(events(&pool).await, expected_events);

    for (write, pending, plan) in &operations {
        let row = applied_binding(prepare_and_approve(&pool, pending).await);
        let (action, object_id, revisions) = match write {
            Write::Create(new) => {
                let id = plan["binding_id"].as_str().unwrap();
                assert_eq!(
                    (
                        row.id.as_str(),
                        row.name.as_str(),
                        row.trust_source_id.as_str(),
                        row.workload_principal_id.as_str(),
                        row.status,
                        row.revision,
                    ),
                    (id, new.name.as_str(), "src_a", "wld_1", Status::Enabled, 1)
                );
                assert_eq!(row.claim_match_policy, new.claim_match_policy);
                assert_eq!(binding(&pool, id).await, Some(row.clone()));
                ("principal_binding.create", id.to_owned(), (None, Some(1)))
            }
            Write::Update(id, changes) => {
                assert_eq!(
                    (row.name.as_str(), row.status, row.revision),
                    (changes.name.as_str(), changes.status, 2)
                );
                assert_eq!(binding(&pool, id).await, Some(row.clone()));
                let action = if *id == "bnd_1" {
                    "principal_binding.update"
                } else {
                    "principal_binding.enable"
                };
                (action, id.to_string(), (Some(1), Some(2)))
            }
            Write::Delete(id) => {
                assert_eq!((row.id.as_str(), row.revision), (*id, 1));
                assert_eq!(binding(&pool, id).await, None);
                ("principal_binding.delete", id.to_string(), (Some(1), None))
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

/// ADR-016 item 4: an update's plan pins no source, so the approve checks
/// the fit again. A change to `generic_production` queued while `src_b` was
/// no GitHub source is 409 `not_approvable` once its issuer is GitHub's,
/// writes nothing and stays pending.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_binding_update_that_no_longer_fits_its_source_is_not_approvable() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(3);
    registry::test_support::create_principal_binding(
        &pool,
        &NewPrincipalBinding {
            id: "bnd_b".into(),
            tenant_id: "ten_a".into(),
            name: "binding-bnd_b".into(),
            trust_source_id: "src_b".into(),
            profile: BindingProfile::GithubProduction,
            claim_match_policy: github_claims("production"),
            workload_principal_id: "wld_1".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let stored = binding(&pool, "bnd_b").await.unwrap();
    let write = Write::Update(
        "bnd_b",
        PrincipalBindingChanges {
            profile: BindingProfile::GenericProduction,
            claim_match_policy: [("sub".to_string(), "x".to_string())].into(),
            ..changes(&stored)
        },
    );
    let pending = pending(&pool, &ids, &write).await;
    let prepared = prepare(&pool, KEY_SEC2, &pending.id).await.unwrap();
    moved(
        &pool,
        "trust_source",
        "src_b",
        "exact_issuer = 'https://token.actions.githubusercontent.com/b'",
    )
    .await;
    assert_refused_and_pending(
        &pool,
        &[(&pending, &prepared)],
        "Binding(Registry(TemplateMisfit))",
        (409, "not_approvable"),
    )
    .await;
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A plan the stored state refuses since the request is refused at the
/// approval inside `Binding`, 409 `not_approvable` (the approver cannot fix
/// it): a create whose workload principal moved or whose trust source was
/// disabled (`StaleRevision`), an update whose binding moved, a delete
/// whose binding was enabled since (its revision moved), a delete or update
/// whose binding is gone (`NotFound`), and a create whose name was taken
/// since (`AlreadyExists`: a pending create checks no unique name). Nothing
/// is written and each stays pending, so the requester may still cancel
/// it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_plan_whose_stored_object_moved_is_not_approvable() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(2);
    // The two creates share no stored object: `wld_1` and `src_a`, `wld_2`
    // and `src_b`.
    let principal = pending(&pool, &ids, &Write::Create(create("binding-p"))).await;
    let source = Write::Create(BindingCreate {
        trust_source_id: "src_b".into(),
        workload_principal_id: "wld_2".into(),
        ..create("binding-s")
    });
    let source = pending(&pool, &ids, &source).await;
    let update = pending(&pool, &ids, &rename(&pool, "bnd_1", "binding-u").await).await;
    let delete = pending(&pool, &ids, &Write::Delete("bnd_off")).await;
    let gone_update = rename(&pool, "bnd_off2", "binding-g").await;
    let gone_update = pending(&pool, &ids, &gone_update).await;
    let gone_delete = pending(&pool, &ids, &Write::Delete("bnd_off2")).await;
    let taken = Write::Create(BindingCreate {
        trust_source_id: "src_b".into(),
        workload_principal_id: "wld_2".into(),
        ..create("binding-taken")
    });
    let taken_pending = pending(&pool, &ids, &taken).await;
    let all = [
        &principal,
        &source,
        &update,
        &delete,
        &gone_update,
        &gone_delete,
        &taken_pending,
    ];
    let mut prepared = Vec::new();
    for pending in all {
        prepared.push(prepare(&pool, KEY_SEC2, &pending.id).await.unwrap());
    }

    let stale = "Binding(Registry(StaleRevision))";
    for (table, id, set, case) in [
        (
            "principal",
            "wld_1",
            "name = 'principal-moved'",
            (&principal, &prepared[0]),
        ),
        (
            "trust_source",
            "src_b",
            "status = 'disabled'",
            (&source, &prepared[1]),
        ),
        (
            "principal_binding",
            "bnd_1",
            "name = 'binding-moved'",
            (&update, &prepared[2]),
        ),
        (
            "principal_binding",
            "bnd_off",
            "status = 'enabled'",
            (&delete, &prepared[3]),
        ),
    ] {
        moved(&pool, table, id, set).await;
        assert_refused_and_pending(&pool, &[case], stale, (409, "not_approvable")).await;
    }
    // The binding deleted since, and the name taken since, directly with
    // the gate off.
    set_policy(&pool, false, false).await;
    let deleted = submit(&pool, KEY_TRUST_A, &ids, &Write::Delete("bnd_off2"), true).await;
    assert!(matches!(deleted, Ok(Gated::Applied(_))), "{deleted:?}");
    let gone = "Binding(Registry(NotFound))";
    assert_refused_and_pending(
        &pool,
        &[(&gone_update, &prepared[4]), (&gone_delete, &prepared[5])],
        gone,
        (409, "not_approvable"),
    )
    .await;
    // `src_b` enabled again, so only the name refuses the create.
    moved(&pool, "trust_source", "src_b", "status = 'enabled'").await;
    let taken_now = Write::Create(BindingCreate {
        trust_source_id: "src_a".into(),
        workload_principal_id: "wld_1".into(),
        ..create("binding-taken")
    });
    let applied = submit(&pool, KEY_TRUST_A, &ids, &taken_now, true).await;
    assert!(matches!(applied, Ok(Gated::Applied(_))), "{applied:?}");
    set_policy(&pool, true, false).await;
    // `src_b` moved twice since the request: the create is stale first. A
    // fresh one, requested after `src_b`'s last write, meets the name.
    assert_refused_and_pending(
        &pool,
        &[(&taken_pending, &prepared[6])],
        stale,
        (409, "not_approvable"),
    )
    .await;
    let fresh = pending(&pool, &ids, &taken).await;
    let fresh_prepared = prepare(&pool, KEY_SEC2, &fresh.id).await.unwrap();
    assert_refused_and_pending(
        &pool,
        &[(&fresh, &fresh_prepared)],
        "Binding(Registry(AlreadyExists { constraint: \
         \"principal_binding_tenant_id_name_key\" }))",
        (409, "not_approvable"),
    )
    .await;

    // The requester may still cancel each.
    for pending in all.into_iter().chain([&fresh]) {
        revoke(&pool, true, KEY_TRUST_A, &pending.id).await.unwrap();
        assert_eq!(operation(&pool, &pending.id).await.outcome, "cancelled");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A stored object unequal to the plan's at the plan's revision (which no
/// write of the service leaves: each moves the revision) is
/// `PlanIntegrity`, 500 `server_error`, never applied: a create's workload
/// principal or trust source; an update's binding whose members the plan's
/// changes change, or their stored values, are not the plan's `changed`
/// and `prior`; a delete's binding. Nothing is written and each stays
/// pending; with each object as it was, each applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_stored_object_unequal_at_its_revision_is_plan_integrity() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(3);
    let create = pending(&pool, &ids, &Write::Create(create("binding-c"))).await;
    let update = pending(&pool, &ids, &rename(&pool, "bnd_1", "binding-u").await).await;
    let delete = pending(&pool, &ids, &Write::Delete("bnd_off")).await;
    let prepared_create = prepare(&pool, KEY_SEC2, &create.id).await.unwrap();
    let prepared_update = prepare(&pool, KEY_SEC2, &update.id).await.unwrap();
    let prepared_delete = prepare(&pool, KEY_SEC2, &delete.id).await.unwrap();
    for (table, id, tamper, restore, case) in [
        (
            "principal",
            "wld_1",
            "name = 'principal-tampered'",
            "name = 'principal-wld_1'",
            (&create, &prepared_create),
        ),
        (
            "trust_source",
            "src_a",
            "name = 'source-tampered'",
            "name = 'source-src_a'",
            (&create, &prepared_create),
        ),
        // A member the plan does not change: `changed` differs.
        (
            "principal_binding",
            "bnd_1",
            "status = 'disabled'",
            "status = 'enabled'",
            (&update, &prepared_update),
        ),
        // The member the plan changes: `prior` differs.
        (
            "principal_binding",
            "bnd_1",
            "name = 'binding-tampered'",
            "name = 'binding-bnd_1'",
            (&update, &prepared_update),
        ),
        (
            "principal_binding",
            "bnd_off",
            "claim_match_policy = claim_match_policy || '{\"environment\": \"tampered\"}'",
            "claim_match_policy = claim_match_policy || '{\"environment\": \"staging\"}'",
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
        applied_binding(approve(&pool, KEY_SEC2, prepared, &echo(pending), 10).await);
        assert_eq!(operation(&pool, &pending.id).await.outcome, "applied");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A source whose stored `proof_bounds` holds a fraction (which the plan's
/// digest could not take as a number): the create's plan carries it as the
/// stored `jsonb` text, the approve reads the same text under its lock and
/// applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_fraction_in_the_sources_proof_bounds_is_carried_as_text() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(4);
    moved(
        &pool,
        "trust_source",
        "src_a",
        "proof_bounds = '{\"ratio\": 0.25}'",
    )
    .await;
    let create = pending(&pool, &ids, &Write::Create(create("binding-f"))).await;
    let plan = operation(&pool, &create.id).await.immutable_plan;
    assert_eq!(
        (
            &plan["trust_source"]["proof_bounds"],
            &plan["trust_source"]["revision"]
        ),
        (&json!("{\"ratio\": 0.25}"), &json!(2))
    );
    let row = applied_binding(prepare_and_approve(&pool, &create).await);
    assert_eq!(row.trust_source_id, "src_a");
    db.drop([pool]).await;
}

/// A tenant disabled since the request is refused at the approve of each
/// kind, `TenantDisabled` inside `Binding`, 409 `tenant_disabled`, after
/// the operation row and before any domain row; nothing is written and
/// each stays pending. Enabled again, each applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_tenant_disabled_at_the_approve_leaves_each_kind_pending() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(5);
    let mut operations = Vec::new();
    for write in [
        Write::Create(create("binding-t")),
        rename(&pool, "bnd_1", "binding-t2").await,
        Write::Delete("bnd_off"),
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
        "Binding(TenantDisabled)",
        (409, "tenant_disabled"),
    )
    .await;
    set_tenant(&pool, Status::Enabled).await;
    for (pending, prepared) in &operations {
        applied_binding(approve(&pool, KEY_SEC2, prepared, &echo(pending), 10).await);
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Only another enabled instance `security_admin` approves on the tenant
/// path: the requester itself is `SelfApproval` (a requester who also
/// holds instance `security_admin` included); the tenant `trust_admin`
/// and an instance `auditor` are `Unauthorized`; the instance path never
/// finds a tenant operation. The requester cancels, not the approver nor
/// another `trust_admin` of the tenant (`NotFound`); a distinct
/// `security_admin` rejects, not the requester; a cancelled or rejected
/// operation is not approvable, and nothing of the write exists.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_approver_is_another_security_admin_and_the_requester_cancels() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(6);
    let bindings = binding_rows(&pool).await;
    let both = match submit(
        &pool,
        KEY_BOTH_A,
        &ids,
        &Write::Create(create("binding-both")),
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
        Write::Create(create("binding-r")),
        rename(&pool, "bnd_1", "binding-r2").await,
        Write::Delete("bnd_off"),
    ] {
        let cancelled = pending(&pool, &ids, &write).await;
        let rejected = pending(&pool, &ids, &write).await;
        let before = snapshot(&pool).await;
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
    assert_eq!(binding_rows(&pool).await, bindings);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The mode follows the policy row and the requester's roles, for each
/// kind (a create, a rename, an enable and a delete): unacknowledged,
/// `WideningNotAcknowledged` and nothing written; the gate off applies at
/// once with outcome `success_widening`; on, with `single_actor_mode` and
/// a requester who also holds instance `security_admin`,
/// `success_single_actor`; otherwise pending, a single-actor request of a
/// `trust_admin` alone included, which another `security_admin` then
/// approves.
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
            let deleted: &'static str = Box::leak(format!("bnd_d{n}").into_boxed_str());
            let enabled: &'static str = Box::leak(format!("bnd_e{n}").into_boxed_str());
            seed_binding(&pool, deleted, "staging", Status::Disabled).await;
            seed_binding(&pool, enabled, "staging", Status::Disabled).await;
            let writes = [
                Write::Create(create(&format!("binding-m{n}"))),
                rename(&pool, "bnd_1", &format!("binding-m{n}-renamed")).await,
                with_status(&pool, enabled, Status::Enabled).await,
                Write::Delete(deleted),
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
        .find(|pending| pending.kind == OperationKind::PrincipalBindingCreate)
        .unwrap();
    applied_binding(prepare_and_approve(&pool, create).await);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// With the gate on, a disable-only update (the status disabled, the name,
/// profile and policy as stored) applies at once with outcome `success`
/// and the action `principal_binding.disable`, unacknowledged and in a
/// disabled tenant too, and queues nothing; an enable of the same binding
/// is widening: unacknowledged `WideningNotAcknowledged`, acknowledged
/// pending, its plan's `changed` the status alone. An update that disables
/// and changes the policy is not disable-only: pending too.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_disable_only_update_is_direct_and_an_enable_is_gated() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(12);
    set_tenant(&pool, Status::Disabled).await;
    let disable = with_status(&pool, "bnd_1", Status::Disabled).await;
    let done = match submit(&pool, KEY_TRUST_A, &ids, &disable, false).await {
        Ok(Gated::Applied(done)) => done,
        other => panic!("not applied: {other:?}"),
    };
    assert_eq!(
        (
            done.event.action.as_str(),
            done.event.outcome.as_str(),
            done.row.status,
            done.row.revision
        ),
        ("principal_binding.disable", "success", Status::Disabled, 2)
    );
    assert_eq!(operations(&pool).await, 0);
    set_tenant(&pool, Status::Enabled).await;
    let enable = with_status(&pool, "bnd_1", Status::Enabled).await;
    refused(
        submit(&pool, KEY_TRUST_A, &ids, &enable, false).await,
        "WideningNotAcknowledged",
    );
    let op = pending(&pool, &ids, &enable).await;
    let plan = operation(&pool, &op.id).await.immutable_plan;
    assert_eq!(
        (&plan["changed"], &plan["prior"]),
        (&json!(["status"]), &json!({"status": "disabled"}))
    );
    seed_binding(&pool, "bnd_e", "production", Status::Enabled).await;
    let stored = binding(&pool, "bnd_e").await.unwrap();
    let mut policy = stored.claim_match_policy.clone();
    policy.insert("environment".into(), "other".into());
    let disable_and_policy = Write::Update(
        "bnd_e",
        PrincipalBindingChanges {
            status: Status::Disabled,
            claim_match_policy: policy,
            ..changes(&stored)
        },
    );
    let op = pending(&pool, &ids, &disable_and_policy).await;
    let plan = operation(&pool, &op.id).await.immutable_plan;
    assert_eq!(plan["changed"], json!(["claim_match_policy", "status"]));
    let applied = applied_binding(prepare_and_approve(&pool, &op).await);
    assert_eq!(applied.claim_match_policy["environment"], "other");
    assert_eq!(last_event(&pool).await.0, "principal_binding.update");
    db.drop([pool]).await;
}

/// A binding that a policy snapshot names since the delete's request has
/// issued: the approve is refused by its reference check, 409
/// `not_approvable`, nothing is written and it stays pending.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_delete_whose_binding_issued_since_the_request_is_not_approvable() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(90);
    let delete = pending(&pool, &ids, &Write::Delete("bnd_off")).await;
    // The snapshot names `bnd_off`; its grant is one of another binding, so
    // that no grant's binding row names `bnd_off`.
    registry::test_support::create_service_grant(
        &pool,
        &NewServiceGrant {
            id: "grt_other".into(),
            tenant_id: "ten_a".into(),
            name: "grant-other".into(),
            actor_principal_id: "wld_1".into(),
            target_service_id: None,
            mode: GrantMode::Direct,
            scopes: strings(&["read"]),
            default_scopes: None,
            resource_constraints: object(json!({"version": ["1"]})),
            max_ttl: 300,
            valid_until: None,
            status: Status::Disabled,
            activation_state: ActivationState::NotRequired,
            allowed_binding_ids: strings(&["bnd_1"]),
            resource_server_ids: strings(&["rs_1"]),
        },
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO policy_revision (id, tenant_id, profile, resource_server_id, \
         dependency_revisions, selected_binding_id, grant_id, effective_scopes, \
         effective_constraints, snapshot_digest) VALUES ('pr_1', 'ten_a', 'wif', 'rs_1', \
         '[{}]', 'bnd_off', 'grt_other', '[\"read\"]', '{}', decode(repeat('01', 32), 'hex'))",
    )
    .execute(&pool)
    .await
    .unwrap();
    let prepared = prepare(&pool, KEY_SEC2, &delete.id).await.unwrap();
    assert_refused_and_pending(
        &pool,
        &[(&delete, &prepared)],
        "Binding(Registry(Guard))",
        (409, "not_approvable"),
    )
    .await;
    db.drop([pool]).await;
}

/// A disabled, direct grant create of `wld_1` naming the binding `binding`
/// only, audience `rs_1`.
fn grant_naming(name: &str, binding: &str) -> GrantCreate {
    GrantCreate {
        name: name.into(),
        actor_principal_id: "wld_1".into(),
        target_service_id: None,
        mode: GrantMode::Direct,
        scopes: strings(&["read"]),
        default_scopes: Some(strings(&["read"])),
        resource_constraints: object(json!({"version": ["1"]})),
        max_ttl: 300,
        valid_until: None,
        status: Status::Enabled,
        activation_state: ActivationState::NotRequired,
        allowed_binding_ids: strings(&[binding]),
        resource_server_ids: strings(&["rs_1"]),
    }
}

/// A pending `service_grant_create` of `name` naming `binding`, requested
/// by [`KEY_TRUST_A`] through the real grant write, acknowledged.
async fn pending_grant(pool: &PgPool, ids: &dyn IdGenerator, name: &str, binding: &str) -> String {
    let request = AdminRequest {
        public_identity: KEY_TRUST_A,
        ids,
        now: at(5),
    };
    let mut transaction = pool.begin().await.unwrap();
    let result = admin::create_service_grant(
        &mut transaction,
        &request,
        "ten_a",
        &grant_naming(name, binding),
        true,
    )
    .await;
    transaction.commit().await.unwrap();
    match result {
        Ok(Gated::Pending(pending)) => {
            assert_eq!(pending.kind, OperationKind::ServiceGrantCreate);
            pending.id
        }
        other => panic!("grant not pending: {other:?}"),
    }
}

/// The delete's references through real operations
/// (`docs/proposals/workload-admin-routes.md`, "The binding delete"): a
/// pending `service_grant_create` naming the binding refuses the delete's
/// request, the registry's `Guard`, 409 `conflict`, queuing nothing. Once
/// that create is cancelled the delete goes pending; a grant create naming
/// the binding requested after it makes its approve 409 `not_approvable`
/// (`Guard` inside `Binding`), nothing written and the delete still
/// pending; once that create is cancelled too, the approve applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_pending_grant_create_holds_the_binding_against_its_delete() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(9);
    let grant = pending_grant(&pool, &ids, "grant-held", "bnd_off").await;
    let before = snapshot(&pool).await;
    let result = submit(&pool, KEY_TRUST_A, &ids, &Write::Delete("bnd_off"), true).await;
    assert_eq!(
        wire(&from_admin_write(result.as_ref().unwrap_err())),
        (409, "conflict")
    );
    refused(result, "Registry(Guard)");
    assert_eq!(snapshot(&pool).await, before);
    revoke(&pool, true, KEY_TRUST_A, &grant).await.unwrap();

    let delete = pending(&pool, &ids, &Write::Delete("bnd_off")).await;
    let prepared = prepare(&pool, KEY_SEC2, &delete.id).await.unwrap();
    let grant = pending_grant(&pool, &ids, "grant-later", "bnd_off").await;
    assert_refused_and_pending(
        &pool,
        &[(&delete, &prepared)],
        "Binding(Registry(Guard))",
        (409, "not_approvable"),
    )
    .await;
    revoke(&pool, true, KEY_TRUST_A, &grant).await.unwrap();
    let row = applied_binding(approve(&pool, KEY_SEC2, &prepared, &echo(&delete), 10).await);
    assert_eq!(row.id, "bnd_off");
    assert_eq!(binding(&pool, "bnd_off").await, None);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The stored grant `grt_<n>` of `wld_1` in `ten_a` as [`grant_naming`]
/// gives it, written in SQL through the test-support writer: the grant a
/// binding addition adds to.
async fn seed_grant(pool: &PgPool, n: u32, binding: &str) -> String {
    let id = format!("grt_{n}");
    let create = grant_naming(&format!("grant-{n}"), binding);
    let grant = NewServiceGrant {
        id: id.clone(),
        tenant_id: "ten_a".into(),
        name: create.name,
        actor_principal_id: create.actor_principal_id,
        target_service_id: create.target_service_id,
        mode: create.mode,
        scopes: create.scopes,
        default_scopes: create.default_scopes,
        resource_constraints: create.resource_constraints,
        max_ttl: create.max_ttl,
        valid_until: create.valid_until,
        status: create.status,
        activation_state: create.activation_state,
        allowed_binding_ids: create.allowed_binding_ids,
        resource_server_ids: create.resource_server_ids,
    };
    registry::test_support::create_service_grant(pool, &grant)
        .await
        .unwrap();
    id
}

/// A pending `service_grant_binding_add` of `binding` to the grant
/// `grant_id` at its stored revision, requested by [`KEY_TRUST_A`] through
/// the real addition, acknowledged.
async fn pending_binding_add(
    pool: &PgPool,
    ids: &dyn IdGenerator,
    grant_id: &str,
    binding: &str,
) -> String {
    let request = AdminRequest {
        public_identity: KEY_TRUST_A,
        ids,
        now: at(5),
    };
    let revision = registry::get_service_grant(pool, "ten_a", grant_id)
        .await
        .unwrap()
        .revision;
    let mut transaction = pool.begin().await.unwrap();
    let target = ("ten_a", grant_id, revision);
    let result =
        admin::add_service_grant_binding(&mut transaction, &request, target, binding, true).await;
    transaction.commit().await.unwrap();
    match result {
        Ok(Gated::Pending(pending)) => {
            assert_eq!(pending.kind, OperationKind::ServiceGrantBindingAdd);
            pending.id
        }
        other => panic!("binding addition not pending: {other:?}"),
    }
}

/// [`a_pending_grant_create_holds_the_binding_against_its_delete`] with a
/// real pending `service_grant_binding_add` naming the binding (its plan's
/// `binding_id`) in place of the grant create: it refuses the delete's
/// request (`Guard`, 409 `conflict`, nothing queued); once it is
/// cancelled the delete goes pending; an addition of the binding requested
/// after the delete makes the delete's approve 409 `not_approvable`
/// (`Guard` inside `Binding`), nothing written and the delete still
/// pending; once that addition is cancelled too, the approve applies. An
/// addition of another binding is no reference.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_pending_binding_add_holds_the_binding_against_its_delete() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(11);
    let grant = seed_grant(&pool, 1, "bnd_1").await;
    // An addition of another binding names `bnd_off2`, not `bnd_off`.
    pending_binding_add(&pool, &ids, &grant, "bnd_off2").await;
    let add = pending_binding_add(&pool, &ids, &grant, "bnd_off").await;
    let before = snapshot(&pool).await;
    let result = submit(&pool, KEY_TRUST_A, &ids, &Write::Delete("bnd_off"), true).await;
    assert_eq!(
        wire(&from_admin_write(result.as_ref().unwrap_err())),
        (409, "conflict")
    );
    refused(result, "Registry(Guard)");
    assert_eq!(snapshot(&pool).await, before);
    revoke(&pool, true, KEY_TRUST_A, &add).await.unwrap();

    let delete = pending(&pool, &ids, &Write::Delete("bnd_off")).await;
    let prepared = prepare(&pool, KEY_SEC2, &delete.id).await.unwrap();
    let add = pending_binding_add(&pool, &ids, &grant, "bnd_off").await;
    assert_refused_and_pending(
        &pool,
        &[(&delete, &prepared)],
        "Binding(Registry(Guard))",
        (409, "not_approvable"),
    )
    .await;
    revoke(&pool, true, KEY_TRUST_A, &add).await.unwrap();
    let row = applied_binding(approve(&pool, KEY_SEC2, &prepared, &echo(&delete), 10).await);
    assert_eq!(row.id, "bnd_off");
    assert_eq!(binding(&pool, "bnd_off").await, None);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// No binding operation references a binding: a pending update of the
/// binding and a pending delete of it (another request of the same delete)
/// neither refuse the delete's request nor its approve; the approved
/// delete applies, and the other delete and the update are then
/// `NotFound`, 409 `not_approvable`. The delete's own operation is never
/// counted, so its approve applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_deletes_own_operation_and_other_binding_operations_never_reference() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(10);
    let update = pending(&pool, &ids, &rename(&pool, "bnd_off", "binding-x").await).await;
    let first = pending(&pool, &ids, &Write::Delete("bnd_off")).await;
    let second = pending(&pool, &ids, &Write::Delete("bnd_off")).await;
    let prepared_update = prepare(&pool, KEY_SEC2, &update.id).await.unwrap();
    let prepared_second = prepare(&pool, KEY_SEC2, &second.id).await.unwrap();
    applied_binding(prepare_and_approve(&pool, &first).await);
    assert_eq!(binding(&pool, "bnd_off").await, None);
    assert_refused_and_pending(
        &pool,
        &[(&second, &prepared_second), (&update, &prepared_update)],
        "Binding(Registry(NotFound))",
        (409, "not_approvable"),
    )
    .await;
    db.drop([pool]).await;
}

/// A pending request in a disabled tenant: a create, a widening update and
/// a delete, acknowledged with the gate on, are each `TenantDisabled` (409
/// `tenant_disabled`) and queue nothing. The disabled tenant comes first
/// (tasks, "Workload routes: per-PR checklist", item 11): a create naming
/// a missing trust source or workload principal, or whose policy lacks a
/// predicate its profile requires, is `TenantDisabled` too, pending or
/// applied at once. With the tenant enabled, the same creates are refused
/// by the request's own reads (the insert's foreign keys, 409 `conflict`;
/// a service principal is no workload principal) and by the predicate
/// check (400 `invalid_request`), each queuing nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_pending_request_in_a_disabled_tenant_queues_nothing() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(30);
    let mut lacking = create("binding-lacking");
    lacking.claim_match_policy.remove("repository_id");
    let refusals = [
        (
            Write::Create(BindingCreate {
                trust_source_id: "src_missing".into(),
                ..create("binding-x1")
            }),
            "Registry(Invariant { kind: ForeignKey, \
             constraint: Some(\"principal_binding_trust_source_id_fkey\") })",
            (409, "conflict"),
        ),
        (
            Write::Create(BindingCreate {
                workload_principal_id: "wld_missing".into(),
                ..create("binding-x2")
            }),
            "Registry(Invariant { kind: ForeignKey, \
             constraint: Some(\"principal_binding_workload_principal_id_fkey\") })",
            (409, "conflict"),
        ),
        (
            Write::Create(BindingCreate {
                workload_principal_id: "svc_1".into(),
                ..create("binding-x3")
            }),
            "Registry(Invariant { kind: ForeignKey, \
             constraint: Some(\"principal_binding_workload_principal_id_fkey\") })",
            (409, "conflict"),
        ),
        (Write::Create(lacking), "", (400, "invalid_request")),
        // The pending update checks the predicates itself: it calls no
        // registry writer.
        (
            lacking_predicate(&pool, "bnd_1").await,
            "",
            (400, "invalid_request"),
        ),
    ];
    let writes = [
        Write::Create(create("binding-x0")),
        rename(&pool, "bnd_1", "binding-x5").await,
        Write::Delete("bnd_off"),
    ];
    set_tenant(&pool, Status::Disabled).await;
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        let all = writes
            .iter()
            .chain(refusals.iter().map(|(write, ..)| write));
        for write in all {
            let result = submit(&pool, KEY_TRUST_A, &ids, write, true).await;
            assert_eq!(
                wire(&from_admin_write(result.as_ref().unwrap_err())),
                (409, "tenant_disabled"),
                "{gate} {write:?}"
            );
            refused(result, "TenantDisabled");
            assert_eq!(snapshot(&pool).await, before, "{gate} {write:?}");
        }
    }
    assert_eq!(operations(&pool).await, 0);
    set_tenant(&pool, Status::Enabled).await;
    set_policy(&pool, true, false).await;
    for (write, expected, code) in &refusals {
        let before = snapshot(&pool).await;
        let result = submit(&pool, KEY_TRUST_A, &ids, write, true).await;
        assert_eq!(
            wire(&from_admin_write(result.as_ref().unwrap_err())),
            *code,
            "{write:?}"
        );
        if expected.is_empty() {
            let debug = format!("{:?}", result.unwrap_err());
            assert!(debug.starts_with("Registry(RequiredPredicate"), "{debug}");
        } else {
            refused(result, expected);
        }
        assert_eq!(snapshot(&pool).await, before, "{write:?}");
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

/// A grant create of `name` naming `binding`, by [`KEY_TRUST_A`] on its own
/// connection, in a transaction committed either way: the result's shape
/// or the error's `Debug`.
async fn spawn_grant(
    pool: &PgPool,
    seed: u64,
    name: &'static str,
    binding: &'static str,
) -> (i32, JoinHandle<Result<&'static str, String>>) {
    let (mut connection, pid) = connection(pool).await;
    let task = tokio::spawn(async move {
        let ids = SequentialIds::with_seed(seed);
        let request = AdminRequest {
            public_identity: KEY_TRUST_A,
            ids: &ids,
            now: at(5),
        };
        let mut transaction = connection.begin().await.unwrap();
        let new = grant_naming(name, binding);
        let result =
            admin::create_service_grant(&mut transaction, &request, "ten_a", &new, true).await;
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
/// writes") through the real request and the real approve, two
/// connections. A held approval of a binding delete holds the tenant row
/// `FOR SHARE` (a tenant status write waits, another `FOR SHARE` does not)
/// and the binding `FOR UPDATE`: a pending grant create naming the binding
/// waits for it holding the tenant `FOR SHARE` only, and once the approval
/// commits finds it gone (the grant's foreign-key refusal), and the status
/// write applies: no `40P01`. A held approval of a create holds the workload
/// principal and the trust source `FOR SHARE` (a write of either waits,
/// another `FOR SHARE` does not), and an update's its binding alone.
///
/// The other way round, the binding lock comes before the references
/// read: a held grant create request naming the binding (its operation not
/// yet committed, the binding held `FOR SHARE`) makes an approval of the
/// binding's delete wait at the binding, and once the request commits the
/// approval finds its operation (`Guard`, the delete still pending). And an
/// approval of each kind waits for an uncommitted tenant disable holding
/// no domain row (the principal, the source and the bindings are free),
/// then is `TenantDisabled` and stays pending.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_approve_takes_the_tenant_row_before_its_domain_rows() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(13);
    let (mut holder, holder_pid) = connection(&pool).await;

    // The delete's approval first.
    let delete = pending(&pool, &ids, &Write::Delete("bnd_off")).await;
    let prepared = prepare(&pool, KEY_SEC2, &delete.id).await.unwrap();
    let mut held = holder.begin().await.unwrap();
    applied_binding(approve_in(&mut held, KEY_SEC2, &prepared, &echo(&delete), 10).await);
    assert!(conflicts(&pool, "tenant", "ten_a", "FOR NO KEY UPDATE").await);
    assert!(!conflicts(&pool, "tenant", "ten_a", "FOR SHARE").await);
    let (grant_pid, grant) = spawn_grant(&pool, 14, "grant-l1", "bnd_off").await;
    wait_until_blocked(&pool, grant_pid, holder_pid, &grant).await;
    let (status_pid, status) = spawn_tenant_status(&pool, Status::Disabled).await;
    wait_until_blocked(&pool, status_pid, holder_pid, &status).await;
    held.commit().await.unwrap();
    assert_eq!(
        joined(grant).await,
        Err("Registry(Invariant { kind: ForeignKey, \
             constraint: Some(\"service_grant_binding_binding_id_fkey\") })"
            .to_owned())
    );
    assert_eq!(joined(status).await, Ok(()));
    assert_eq!(operation(&pool, &delete.id).await.outcome, "applied");
    set_tenant(&pool, Status::Enabled).await;

    // A held approval of a create holds its stored objects `FOR SHARE`, of
    // an update its binding `FOR NO KEY UPDATE`.
    let created = pending(&pool, &ids, &Write::Create(create("binding-a1"))).await;
    let prepared = prepare(&pool, KEY_SEC2, &created.id).await.unwrap();
    let mut held = holder.begin().await.unwrap();
    applied_binding(approve_in(&mut held, KEY_SEC2, &prepared, &echo(&created), 10).await);
    for (table, id) in [("principal", "wld_1"), ("trust_source", "src_a")] {
        assert!(
            conflicts(&pool, table, id, "FOR NO KEY UPDATE").await,
            "{table}"
        );
        assert!(!conflicts(&pool, table, id, "FOR SHARE").await, "{table}");
    }
    held.commit().await.unwrap();
    // The compare-and-set's own row lock is `FOR UPDATE` whatever it changes
    // (its `SET` names `name`, a key column, and the table has row
    // triggers), so the probe shows only that the approval holds the row.
    let stored = binding(&pool, "bnd_1").await.unwrap();
    let update = Write::Update(
        "bnd_1",
        PrincipalBindingChanges {
            claim_match_policy: github_claims("canary"),
            ..changes(&stored)
        },
    );
    let update = pending(&pool, &ids, &update).await;
    let prepared = prepare(&pool, KEY_SEC2, &update.id).await.unwrap();
    let mut held = holder.begin().await.unwrap();
    applied_binding(approve_in(&mut held, KEY_SEC2, &prepared, &echo(&update), 10).await);
    assert!(conflicts(&pool, "principal_binding", "bnd_1", "FOR SHARE").await);
    assert!(!conflicts(&pool, "principal_binding", "bnd_off2", "FOR UPDATE").await);
    held.commit().await.unwrap();

    // The grant create request first: the delete's approval waits at the
    // binding, then reads the committed reference.
    let delete = pending(&pool, &ids, &Write::Delete("bnd_off2")).await;
    let prepared = prepare(&pool, KEY_SEC2, &delete.id).await.unwrap();
    let mut held = holder.begin().await.unwrap();
    let request = AdminRequest {
        public_identity: KEY_TRUST_A,
        ids: &ids,
        now: at(5),
    };
    let new = grant_naming("grant-l2", "bnd_off2");
    let result = admin::create_service_grant(&mut held, &request, "ten_a", &new, true).await;
    let Ok(Gated::Pending(grant)) = result else {
        panic!("grant not pending: {result:?}");
    };
    let (pid, task) = spawn_approve(&pool, &delete, prepared).await;
    wait_until_blocked(&pool, pid, holder_pid, &task).await;
    held.commit().await.unwrap();
    refused(joined(task).await, "Binding(Registry(Guard))");
    assert_pending(&pool, &delete.id).await;
    revoke(&pool, true, KEY_TRUST_A, &grant.id).await.unwrap();

    // The tenant disable first.
    let writes = [
        Write::Create(create("binding-a3")),
        rename(&pool, "bnd_1", "binding-a4").await,
        Write::Delete("bnd_off2"),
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
            ("principal", "wld_1"),
            ("trust_source", "src_a"),
            ("principal_binding", "bnd_1"),
            ("principal_binding", "bnd_off2"),
        ] {
            assert!(
                !conflicts(&pool, table, id, "FOR UPDATE").await,
                "{write:?} {table}"
            );
        }
        held.commit().await.unwrap();
        refused(joined(task).await, "Binding(TenantDisabled)");
        assert_pending(&pool, &pending.id).await;
        set_tenant(&pool, Status::Enabled).await;
    }
    holder.close().await.unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The tenant-first order of the binding writes, applied at once and
/// pending (tasks, "Workload routes: per-PR checklist", item 7): a create,
/// a widening update and a delete each wait for an uncommitted tenant
/// disable at the tenant row, holding no domain row (the principal, the
/// source and the bindings are free), then are `TenantDisabled`, writing
/// nothing, with the gate off and on. A write that locked a domain row
/// before the tenant row would hold it while it waits.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_binding_write_takes_the_tenant_row_before_its_domain_rows() {
    let (db, pool) = seeded().await;
    let (mut holder, holder_pid) = connection(&pool).await;
    let writes = [
        Write::Create(create("binding-t1")),
        rename(&pool, "bnd_1", "binding-t2").await,
        Write::Delete("bnd_off"),
    ];
    let bindings = binding_rows(&pool).await;
    let mut seed = 20;
    for gate in [false, true] {
        set_policy(&pool, gate, false).await;
        for write in &writes {
            seed += 1;
            let expected = expected_revision(&pool, write).await;
            let mut held = holder.begin().await.unwrap();
            sqlx::query(TENANT_STATUS)
                .bind(Status::Disabled.as_str())
                .execute(&mut *held)
                .await
                .unwrap();
            let (pid, task) = spawn_submit(&pool, seed, KEY_TRUST_A, write.clone(), expected).await;
            wait_until_blocked(&pool, pid, holder_pid, &task).await;
            for (table, id) in [
                ("principal", "wld_1"),
                ("trust_source", "src_a"),
                ("principal_binding", "bnd_1"),
                ("principal_binding", "bnd_off"),
            ] {
                assert!(
                    !conflicts(&pool, table, id, "FOR UPDATE").await,
                    "{gate} {write:?} {table}"
                );
            }
            held.commit().await.unwrap();
            let refusal = joined(task).await;
            assert_eq!(
                refusal,
                Err("TenantDisabled".to_owned()),
                "{gate} {write:?}"
            );
            assert_eq!(binding_rows(&pool).await, bindings, "{gate} {write:?}");
            set_tenant(&pool, Status::Enabled).await;
        }
    }
    assert_eq!(operations(&pool).await, 0);
    holder.close().await.unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}
