//! The grant list additions of the second-approver flow on a real
//! database: `service_grant_binding_add` and `service_grant_audience_add`,
//! the pending forms of `skyoauth_service::admin::add_service_grant_binding`
//! and `add_service_grant_resource_server` (S3c-3a of
//! `docs/proposals/workload-admin-routes.md`, "The pending path"; the
//! removals only narrow and stay direct). The requester is the tenant's
//! `trust_admin`; the approver another instance `security_admin`, on the
//! tenant path. Covered: the request, which writes the operation and its
//! event and no grant, and whose plan carries the stored grant and the
//! stored binding or assignment at their revisions; the approval, which
//! applies exactly the plan with its events and consumes the operation;
//! the stale plans (a stored object moved or gone since the request, 409
//! `not_approvable`) against a stored object unequal at its revision
//! (`PlanIntegrity`); a tenant disabled at the approve (409
//! `tenant_disabled`, still pending); the refused approvers; cancel and
//! reject; the policy's arms (the gate off, `single_actor_mode`); the
//! pending request's refusals, each that of the direct write in the same
//! order (tasks, "Workload routes: per-PR checklist", item 5), queuing
//! nothing; the lock order (item 7): the tenant row `FOR SHARE` once,
//! before the binding, the assignment and the grant, at the request and at
//! the approve; and the size bound of an operation and of the grant its
//! approve answers.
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
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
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
    admin::{self, AdminRequest, AdminWriteError, Audited},
    admin_http::{
        AdminHttpError, AdminState, admin_router, from_admin_write, from_approval,
        test_support::with_admin_peer,
    },
    ids::{IdError, IdGenerator, IdKind, test_support::SequentialIds},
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
            NewPrincipal, NewPrincipalBinding, NewResourceServer, NewServiceGrant, NewTenant,
            NewTrustSource, PrincipalKind, Profile, RegistryError, ReplayMode, ServiceGrant,
            Status, TrustSourceKind, bootstrap_instance, lock_administrative_operation,
            verify_audit_chain,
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

/// The foreign-key refusal of a binding that is not one of the grant's
/// actor in its tenant.
const FK_BINDING: &str = "Registry(Invariant { kind: ForeignKey, \
     constraint: Some(\"service_grant_binding_binding_id_fkey\") })";
/// The foreign-key refusal of an audience not assigned to the tenant.
const FK_ASSIGNMENT: &str = "Registry(Invariant { kind: ForeignKey, \
     constraint: Some(\"service_grant_resource_server_assignment_fkey\") })";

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

fn leak(value: String) -> &'static str {
    Box::leak(value.into_boxed_str())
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
        resource_constraints: object(json!({"version": 1})),
        max_ttl: 300,
        valid_until: Some(stored(1_000_000)),
        status,
        activation_state: ActivationState::NotRequired,
        allowed_binding_ids: strings(&["bnd_1"]),
        resource_server_ids: strings(&["rs_1"]),
    }
}

/// The disabled grant [`seed_grant`] `id`, at revision 1.
async fn create_grant(pool: &PgPool, id: &str) {
    registry::test_support::create_service_grant(pool, &seed_grant(id, Status::Disabled))
        .await
        .unwrap();
}

/// A bootstrapped instance and the tenant `ten_a` with: the workloads
/// `wld_1` and `wld_2`; the resource servers `rs_1` to `rs_5`, each
/// assigned by an enabled `ata_<n>`, `rs_off`, assigned by the disabled
/// `ata_off`, and `rs_none`, not assigned; the source `src_a`; the
/// bindings `bnd_1`, `bnd_2`, `bnd_3` and `bnd_4` (enabled) and `bnd_off`
/// (disabled) of `wld_1`, and `bnd_w2` of `wld_2`; the enabled grant
/// `grt_1` and the disabled grants `grt_off` and `grt_off2`, each with
/// `bnd_1` and `rs_1`, at revision 1. The operators `adm_trust_a`
/// ([`KEY_TRUST_A`]), `adm_both_a` ([`KEY_BOTH_A`]), `adm_sec2`
/// ([`KEY_SEC2`]) and `adm_aud` ([`KEY_AUD`]).
///
/// The gate is on and `single_actor_mode` off: every list addition is
/// pending.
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
    for id in ["wld_1", "wld_2"] {
        registry::test_support::create_principal(
            &pool,
            &NewPrincipal {
                id: id.into(),
                tenant_id: "ten_a".into(),
                kind: PrincipalKind::Workload,
                name: format!("principal-{id}"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    let servers = [
        ("rs_1", Some(("ata_1", Status::Enabled))),
        ("rs_2", Some(("ata_2", Status::Enabled))),
        ("rs_3", Some(("ata_3", Status::Enabled))),
        ("rs_4", Some(("ata_4", Status::Enabled))),
        ("rs_5", Some(("ata_5", Status::Enabled))),
        ("rs_off", Some(("ata_off", Status::Disabled))),
        ("rs_none", None),
    ];
    for (rs, assignment) in servers {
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
        let Some((assignment, status)) = assignment else {
            continue;
        };
        registry::test_support::create_audience_tenant_assignment(
            &pool,
            &NewAudienceTenantAssignment {
                id: assignment.into(),
                resource_server_id: rs.into(),
                tenant_id: "ten_a".into(),
                allowed_profiles: vec![Profile::Wif],
                allowed_scopes: strings(&["read"]),
                constraint_versions: vec![],
                status,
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
    for (binding, actor, environment, status) in [
        ("bnd_1", "wld_1", "production", Status::Enabled),
        ("bnd_2", "wld_1", "env-2", Status::Enabled),
        ("bnd_3", "wld_1", "env-3", Status::Enabled),
        ("bnd_4", "wld_1", "env-4", Status::Enabled),
        ("bnd_off", "wld_1", "staging", Status::Disabled),
        ("bnd_w2", "wld_2", "other", Status::Enabled),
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
                workload_principal_id: actor.into(),
                status,
            },
        )
        .await
        .unwrap();
    }
    registry::test_support::create_service_grant(&pool, &seed_grant("grt_1", Status::Enabled))
        .await
        .unwrap();
    create_grant(&pool, "grt_off").await;
    create_grant(&pool, "grt_off2").await;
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

/// Deletes the row `id` of `table` in SQL, as no write of the service
/// would while an operation names it: disabled at its revision first
/// ([`tampered`]), since the `0006` guard deletes only a disabled binding.
async fn deleted(pool: &PgPool, table: &str, id: &str) {
    tampered(pool, table, id, "status = 'disabled'").await;
    let done = sqlx::query(AssertSqlSafe(format!("DELETE FROM {table} WHERE id = $1")))
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(done.rows_affected(), 1, "{table} {id}");
}

/// Deletes the assignment `id` in SQL past the `0006` trigger
/// `audience_tenant_assignment_no_delete`: an assignment is never deleted,
/// so only a database changed outside the service lacks one a plan
/// carries.
async fn assignment_deleted(pool: &PgPool, id: &str) {
    let mut transaction = pool.begin().await.unwrap();
    for statement in [
        "ALTER TABLE audience_tenant_assignment \
         DISABLE TRIGGER audience_tenant_assignment_no_delete",
        "DELETE FROM audience_tenant_assignment WHERE id = $1",
        "ALTER TABLE audience_tenant_assignment \
         ENABLE ALWAYS TRIGGER audience_tenant_assignment_no_delete",
    ] {
        let delete = statement.starts_with("DELETE");
        let query = sqlx::query(statement);
        let query = if delete { query.bind(id) } else { query };
        let done = query.execute(&mut *transaction).await.unwrap();
        if delete {
            assert_eq!(done.rows_affected(), 1, "{id}");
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

/// A list addition to a grant: the grant and the member it adds.
#[derive(Debug, Clone, Copy)]
enum Add {
    /// The binding addition of the binding to the grant.
    Binding(&'static str, &'static str),
    /// The audience addition of the resource server to the grant.
    Audience(&'static str, &'static str),
}

impl Add {
    fn kind(self) -> OperationKind {
        match self {
            Self::Binding(..) => OperationKind::ServiceGrantBindingAdd,
            Self::Audience(..) => OperationKind::ServiceGrantAudienceAdd,
        }
    }

    fn grant(self) -> &'static str {
        match self {
            Self::Binding(grant, _) | Self::Audience(grant, _) => grant,
        }
    }

    fn member(self) -> &'static str {
        match self {
            Self::Binding(_, member) | Self::Audience(_, member) => member,
        }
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

/// `add` by `key` in `transaction` at `at(5)`, with `acknowledge`, at
/// `expected`.
async fn submit_in(
    transaction: &mut Transaction<'_, Postgres>,
    key: &str,
    ids: &dyn IdGenerator,
    add: Add,
    expected: i64,
    acknowledge: bool,
) -> Result<Gated<Audited<ServiceGrant>>, AdminWriteError> {
    let request = AdminRequest {
        public_identity: key,
        ids,
        now: at(5),
    };
    let target = ("ten_a", add.grant(), expected);
    match add {
        Add::Binding(_, binding) => {
            admin::add_service_grant_binding(transaction, &request, target, binding, acknowledge)
                .await
        }
        Add::Audience(_, server) => {
            admin::add_service_grant_resource_server(
                transaction,
                &request,
                target,
                server,
                acknowledge,
            )
            .await
        }
    }
}

/// The stored revision of `add`'s grant.
async fn expected_revision(pool: &PgPool, add: Add) -> i64 {
    grant(pool, add.grant()).await.unwrap().revision
}

/// [`submit_in`] at the stored revision, in a transaction committed
/// either way.
async fn submit(
    pool: &PgPool,
    key: &str,
    ids: &dyn IdGenerator,
    add: Add,
    acknowledge: bool,
) -> Result<Gated<Audited<ServiceGrant>>, AdminWriteError> {
    let expected = expected_revision(pool, add).await;
    let mut transaction = pool.begin().await.unwrap();
    let result = submit_in(&mut transaction, key, ids, add, expected, acknowledge).await;
    transaction.commit().await.unwrap();
    result
}

/// [`submit`] by [`KEY_TRUST_A`], acknowledged, which must be pending.
async fn pending(pool: &PgPool, ids: &dyn IdGenerator, add: Add) -> PendingOperation {
    match submit(pool, KEY_TRUST_A, ids, add, true).await {
        Ok(Gated::Pending(pending)) => {
            assert_eq!(pending.kind, add.kind());
            pending
        }
        other => panic!("{add:?} not pending: {other:?}"),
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

/// The number of operations.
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

/// Every row a list addition, a binding write or an operation call may
/// write, or a list addition's plan carries, as text.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for table in [
        "instance_security_policy",
        "administrative_operation",
        "audit_event",
        "audit_chain_head",
        "tenant",
        "principal_binding",
        "audience_tenant_assignment",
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

/// A pending binding addition and audience addition are tenant operations
/// of the requester whose plans show what the approver approves: the
/// grant's ID, the member's ID, the stored grant at the operation's
/// expected revision (both lists, `resource_constraints` as compact text)
/// and the stored binding or assignment at its revision. The request
/// writes its operation and its `administrative_operation.create` event,
/// under the digest of the tenant envelope, and no grant. Another instance
/// `security_admin` approves each on the tenant path, which adds exactly
/// the plan's member at the next revision with the approve event and the
/// requester's `service_grant.update`, and consumes the operation; a
/// second approval finds it consumed.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn another_security_admin_applies_each_list_addition() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(1);
    let grants = grant_rows(&pool).await;
    let adds = [
        Add::Binding("grt_off", "bnd_2"),
        Add::Audience("grt_off2", "rs_3"),
    ];
    let mut expected_events = Vec::new();
    let mut queued = Vec::new();
    for add in adds {
        let pending = pending(&pool, &ids, add).await;
        assert_eq!(pending.expected_revision, 1);
        assert_eq!(pending.expires_at, stored(5 + DAY));
        let row = operation(&pool, &pending.id).await;
        let kind = add.kind().as_str();
        assert_eq!(
            (
                row.tenant_id.as_deref(),
                row.actor_id.as_str(),
                row.kind.as_str(),
                row.expected_revision,
                row.outcome.as_str(),
            ),
            (Some("ten_a"), "adm_trust_a", kind, 1, "pending")
        );
        let plan = &row.immutable_plan;
        assert_eq!(plan["requester_credential_id"], json!("crd_adm_trust_a"));
        assert_eq!(plan["grant_id"], json!(add.grant()));
        let stored_grant = &plan["grant"];
        assert_eq!(
            (
                &stored_grant["id"],
                &stored_grant["status"],
                &stored_grant["revision"]
            ),
            (&json!(add.grant()), &json!("disabled"), &json!(1))
        );
        assert_eq!(stored_grant["allowed_binding_ids"], json!(["bnd_1"]));
        assert_eq!(stored_grant["resource_server_ids"], json!(["rs_1"]));
        assert_eq!(
            stored_grant["resource_constraints"],
            json!(r#"{"version":1}"#)
        );
        let names: Vec<&str> = plan.keys().map(String::as_str).collect();
        match add {
            Add::Binding(_, binding) => {
                assert_eq!(
                    names,
                    [
                        "binding",
                        "binding_id",
                        "grant",
                        "grant_id",
                        "requester_credential_id"
                    ]
                );
                assert_eq!(plan["binding_id"], json!(binding));
                let stored_binding = &plan["binding"];
                assert_eq!(
                    (
                        &stored_binding["id"],
                        &stored_binding["workload_principal_id"],
                        &stored_binding["revision"],
                    ),
                    (&json!(binding), &json!("wld_1"), &json!(1))
                );
                assert_eq!(
                    stored_binding["claim_match_policy"]["environment"],
                    json!("env-2")
                );
            }
            Add::Audience(_, server) => {
                assert_eq!(
                    names,
                    [
                        "assignment",
                        "grant",
                        "grant_id",
                        "requester_credential_id",
                        "resource_server_id"
                    ]
                );
                assert_eq!(plan["resource_server_id"], json!(server));
                assert_eq!(
                    plan["assignment"],
                    json!({
                        "id": "ata_3",
                        "resource_server_id": "rs_3",
                        "tenant_id": "ten_a",
                        "allowed_profiles": ["wif"],
                        "allowed_scopes": ["read"],
                        "constraint_versions": "[]",
                        "status": "enabled",
                        "revision": 1,
                    })
                );
            }
        }
        let digest = DigestEnvelope {
            id: &pending.id,
            tenant_id: Some("ten_a"),
            actor_id: "adm_trust_a",
            kind,
            expected_revision: 1,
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
        queued.push((add, pending));
    }
    assert_eq!(grant_rows(&pool).await, grants);
    assert_eq!(events(&pool).await, expected_events);

    for (add, pending) in &queued {
        let row = applied_grant(prepare_and_approve(&pool, pending).await);
        assert_eq!((row.id.as_str(), row.revision), (add.grant(), 2));
        match add {
            Add::Binding(..) => {
                assert_eq!(row.allowed_binding_ids, strings(&["bnd_1", "bnd_2"]));
                assert_eq!(row.resource_server_ids, strings(&["rs_1"]));
            }
            Add::Audience(..) => {
                assert_eq!(row.allowed_binding_ids, strings(&["bnd_1"]));
                assert_eq!(row.resource_server_ids, strings(&["rs_1", "rs_3"]));
            }
        }
        assert_eq!(grant(&pool, add.grant()).await, Some(row.clone()));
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
            "service_grant.update",
            add.grant(),
            (Some(1), Some(2)),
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
    for (_, pending) in &queued {
        refused(
            prepare_and_approve(&pool, pending).await,
            "NotApprovable(Consumed)",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A plan whose stored object moved or is gone since the request is
/// refused at the approve with the write's `StaleRevision` inside `Grant`,
/// 409 `not_approvable`: a binding addition whose binding moved or was
/// deleted (in SQL: the binding delete refuses a binding an open
/// operation names), an audience addition whose assignment was disabled
/// since (its revision moved) or is gone (in SQL past the `0006` guard: an
/// assignment is never deleted), and either addition whose grant moved. Either addition whose grant is gone is the grant's `NotFound`.
/// Nothing is written and each stays pending, so the requester may still
/// cancel it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_list_addition_whose_stored_object_moved_is_not_approvable() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(2);
    for id in [
        "grt_a", "grt_b", "grt_c", "grt_d", "grt_e", "grt_f", "grt_g",
    ] {
        create_grant(&pool, id).await;
    }
    // No two share an object another case moves.
    let adds = [
        Add::Binding("grt_a", "bnd_2"),
        Add::Binding("grt_b", "bnd_3"),
        Add::Binding("grt_c", "bnd_4"),
        Add::Audience("grt_d", "rs_3"),
        Add::Audience("grt_e", "rs_4"),
        Add::Audience("grt_f", "rs_5"),
        Add::Binding("grt_g", "bnd_off"),
        Add::Audience("grt_g", "rs_2"),
    ];
    let mut queued = Vec::new();
    for add in adds {
        let pending = pending(&pool, &ids, add).await;
        let prepared = prepare(&pool, KEY_SEC2, &pending.id).await.unwrap();
        queued.push((pending, prepared));
    }
    let case = |n: usize| (&queued[n].0, &queued[n].1);

    let stale = "Grant(Registry(StaleRevision))";
    let not_approvable = (409, "not_approvable");
    moved(
        &pool,
        "principal_binding",
        "bnd_2",
        "name = 'binding-moved'",
    )
    .await;
    assert_refused_and_pending(&pool, &[case(0)], stale, not_approvable).await;
    deleted(&pool, "principal_binding", "bnd_3").await;
    assert_refused_and_pending(&pool, &[case(1)], stale, not_approvable).await;
    moved(&pool, "service_grant", "grt_c", "name = 'grant-moved'").await;
    assert_refused_and_pending(&pool, &[case(2)], stale, not_approvable).await;
    moved(
        &pool,
        "audience_tenant_assignment",
        "ata_3",
        "status = 'disabled'",
    )
    .await;
    assert_refused_and_pending(&pool, &[case(3)], stale, not_approvable).await;
    assignment_deleted(&pool, "ata_4").await;
    assert_refused_and_pending(&pool, &[case(4)], stale, not_approvable).await;
    moved(&pool, "service_grant", "grt_f", "name = 'grant-moved-f'").await;
    assert_refused_and_pending(&pool, &[case(5)], stale, not_approvable).await;

    // The grant deleted since, directly with the gate off.
    set_policy(&pool, false, false).await;
    let request = AdminRequest {
        public_identity: KEY_TRUST_A,
        ids: &ids,
        now: at(6),
    };
    let mut transaction = pool.begin().await.unwrap();
    let deletion =
        admin::delete_service_grant(&mut transaction, &request, ("ten_a", "grt_g", 1), true).await;
    transaction.commit().await.unwrap();
    assert!(matches!(deletion, Ok(Gated::Applied(_))), "{deletion:?}");
    assert_refused_and_pending(
        &pool,
        &[case(6), case(7)],
        "Grant(Registry(NotFound))",
        not_approvable,
    )
    .await;

    // The requester may still cancel each.
    for (pending, _) in &queued {
        revoke(&pool, true, KEY_TRUST_A, &pending.id).await.unwrap();
        assert_eq!(operation(&pool, &pending.id).await.outcome, "cancelled");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A stored object unequal to the plan's at the plan's revision (which no
/// write of the service leaves: each moves the revision) is
/// `PlanIntegrity`, 500 `server_error`, never applied: a binding
/// addition's binding, an audience addition's assignment (disabled at its
/// revision: the comparison comes before the `0010` guard), and either
/// addition's grant. Nothing is written and each stays pending; with each
/// object as it was, each applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_list_additions_object_unequal_at_its_revision_is_plan_integrity() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(3);
    create_grant(&pool, "grt_a").await;
    create_grant(&pool, "grt_b").await;
    let cases = [
        (
            Add::Binding("grt_off", "bnd_2"),
            ("principal_binding", "bnd_2"),
            ("name = 'binding-tampered'", "name = 'binding-bnd_2'"),
        ),
        (
            Add::Audience("grt_off2", "rs_3"),
            ("audience_tenant_assignment", "ata_3"),
            ("status = 'disabled'", "status = 'enabled'"),
        ),
        (
            Add::Binding("grt_a", "bnd_3"),
            ("service_grant", "grt_a"),
            ("name = 'grant-tampered-a'", "name = 'grant-grt_a'"),
        ),
        (
            Add::Audience("grt_b", "rs_4"),
            ("service_grant", "grt_b"),
            ("name = 'grant-tampered-b'", "name = 'grant-grt_b'"),
        ),
    ];
    let mut queued = Vec::new();
    for (add, ..) in &cases {
        let pending = pending(&pool, &ids, *add).await;
        let prepared = prepare(&pool, KEY_SEC2, &pending.id).await.unwrap();
        queued.push((pending, prepared));
    }
    for ((_, (table, id), (tamper, _)), (pending, prepared)) in cases.iter().zip(&queued) {
        tampered(&pool, table, id, tamper).await;
        assert_refused_and_pending(
            &pool,
            &[(pending, prepared)],
            "PlanIntegrity",
            (500, "server_error"),
        )
        .await;
    }
    for ((add, (table, id), (_, restore)), (pending, prepared)) in cases.iter().zip(&queued) {
        tampered(&pool, table, id, restore).await;
        let row = applied_grant(approve(&pool, KEY_SEC2, prepared, &echo(pending), 10).await);
        assert_eq!((row.id.as_str(), row.revision), (add.grant(), 2));
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A tenant disabled since the request is refused at the approve of each
/// kind, `TenantDisabled` inside `Grant`, 409 `tenant_disabled`; nothing is
/// written and each stays pending. Enabled again, each applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_tenant_disabled_at_the_approve_leaves_each_addition_pending() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(4);
    let mut queued = Vec::new();
    for add in [
        Add::Binding("grt_off", "bnd_2"),
        Add::Audience("grt_off2", "rs_3"),
    ] {
        let pending = pending(&pool, &ids, add).await;
        let prepared = prepare(&pool, KEY_SEC2, &pending.id).await.unwrap();
        queued.push((pending, prepared));
    }
    set_tenant(&pool, Status::Disabled).await;
    let cases: Vec<_> = queued.iter().map(|(op, prep)| (op, prep)).collect();
    assert_refused_and_pending(
        &pool,
        &cases,
        "Grant(TenantDisabled)",
        (409, "tenant_disabled"),
    )
    .await;
    set_tenant(&pool, Status::Enabled).await;
    for (pending, prepared) in &queued {
        applied_grant(approve(&pool, KEY_SEC2, prepared, &echo(pending), 10).await);
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Only another enabled instance `security_admin` approves on the tenant
/// path, for each kind: the requester itself is `SelfApproval` (a
/// requester who also holds instance `security_admin` included); the
/// tenant `trust_admin` and an instance `auditor` are `Unauthorized`; the
/// instance path never finds a tenant operation. The requester cancels, not
/// the approver nor another `trust_admin` of the tenant (`NotFound`); a
/// distinct `security_admin` rejects, not the requester; a cancelled or
/// rejected operation is not approvable, and no member is added.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_approver_is_another_security_admin_and_the_requester_cancels() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(5);
    let grants = grant_rows(&pool).await;
    for add in [
        Add::Binding("grt_off", "bnd_2"),
        Add::Audience("grt_off", "rs_3"),
    ] {
        let both = match submit(&pool, KEY_BOTH_A, &ids, add, true).await {
            Ok(Gated::Pending(pending)) => pending,
            other => panic!("not pending: {other:?}"),
        };
        assert_eq!(both.kind, add.kind());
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
        assert_eq!(snapshot(&pool).await, before, "{add:?}");
        assert_pending(&pool, &both.id).await;

        let cancelled = pending(&pool, &ids, add).await;
        let rejected = pending(&pool, &ids, add).await;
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
        assert_eq!(snapshot(&pool).await, before, "{add:?}");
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
        assert_eq!(snapshot(&pool).await, before, "{add:?}");
    }
    assert_eq!(grant_rows(&pool).await, grants);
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
    let ids = SequentialIds::with_seed(6);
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
            // A grant of its own for each kind, so that the approve of one
            // leaves the other's grant at its plan's revision.
            let (binding_target, audience_target) =
                (leak(format!("grt_m{n}b")), leak(format!("grt_m{n}a")));
            create_grant(&pool, binding_target).await;
            create_grant(&pool, audience_target).await;
            for add in [
                Add::Binding(binding_target, "bnd_2"),
                Add::Audience(audience_target, "rs_3"),
            ] {
                let case = format!("{widening} {single_actor} {key} {add:?}");
                let before = snapshot(&pool).await;
                refused(
                    submit(&pool, key, &ids, add, false).await,
                    "WideningNotAcknowledged",
                );
                assert_eq!(snapshot(&pool).await, before, "{case}");
                match (submit(&pool, key, &ids, add, true).await, expected) {
                    (Ok(Gated::Applied(done)), Some(outcome)) => {
                        assert_eq!(done.event.outcome, outcome, "{case}");
                        assert_eq!(
                            last_event(&pool).await,
                            ("service_grant.update".to_owned(), outcome.to_owned()),
                            "{case}"
                        );
                        let listed = match add {
                            Add::Binding(..) => &done.row.allowed_binding_ids,
                            Add::Audience(..) => &done.row.resource_server_ids,
                        };
                        assert!(listed.iter().any(|id| id == add.member()), "{case}");
                    }
                    (Ok(Gated::Pending(pending)), None) => {
                        assert_eq!(pending.kind, add.kind(), "{case}");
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
    // `trust_admin`'s pending addition of each kind.
    for kind in [
        OperationKind::ServiceGrantBindingAdd,
        OperationKind::ServiceGrantAudienceAdd,
    ] {
        let pending = single_actor_pending
            .iter()
            .find(|pending| pending.kind == kind)
            .unwrap();
        applied_grant(prepare_and_approve(&pool, pending).await);
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A pending request refuses what the direct write refuses, with the same
/// error in the same order (tasks, "Workload routes: per-PR checklist",
/// item 5), and queues nothing (no operation, no event, no list row): an
/// ID over the column's 255 bytes (the `0004` check, 400
/// `invalid_request`), a member already listed (409 `conflict`), a binding
/// of another actor or none, an audience not assigned to the tenant or no
/// resource server at all (the foreign keys, 409 `conflict`), an audience
/// whose assignment is disabled (the `0010` guard, 409 `conflict`). In a
/// disabled tenant each is `TenantDisabled` (409 `tenant_disabled`) first,
/// pending or direct.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_pending_list_addition_is_refused_as_the_direct_write_is() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(7);
    let long = leak("x".repeat(256));
    // The longest IDs the length check passes, in one- and two-byte
    // characters: they reach the foreign key.
    let longest = leak("x".repeat(255));
    let longest_multibyte = leak(format!("{}x", "é".repeat(127)));
    assert_eq!((longest.len(), longest_multibyte.len()), (255, 255));
    let assignment_active = "Registry(Invariant { kind: AssignmentActive, \
         constraint: Some(\"service_grant_resource_server_assignment_active\") })";
    let cases = [
        (
            Add::Binding("grt_1", long),
            "Registry(Invariant { kind: Check, \
             constraint: Some(\"service_grant_binding_binding_id_octet_length_check\") })",
            (400, "invalid_request"),
        ),
        (
            Add::Binding("grt_1", "bnd_1"),
            "Registry(AlreadyExists { constraint: \"service_grant_binding_pkey\" })",
            (409, "conflict"),
        ),
        (
            Add::Binding("grt_1", "bnd_w2"),
            FK_BINDING,
            (409, "conflict"),
        ),
        (
            Add::Binding("grt_1", "bnd_none"),
            FK_BINDING,
            (409, "conflict"),
        ),
        (
            Add::Binding("grt_1", longest),
            FK_BINDING,
            (409, "conflict"),
        ),
        (
            Add::Binding("grt_1", longest_multibyte),
            FK_BINDING,
            (409, "conflict"),
        ),
        (
            Add::Audience("grt_1", longest),
            FK_ASSIGNMENT,
            (409, "conflict"),
        ),
        (
            Add::Audience("grt_1", longest_multibyte),
            FK_ASSIGNMENT,
            (409, "conflict"),
        ),
        (
            Add::Audience("grt_1", long),
            "Registry(Invariant { kind: Check, \
             constraint: Some(\"service_grant_resource_server_server_id_octet_length_check\") })",
            (400, "invalid_request"),
        ),
        (
            Add::Audience("grt_1", "rs_1"),
            "Registry(AlreadyExists { constraint: \"service_grant_resource_server_pkey\" })",
            (409, "conflict"),
        ),
        (
            Add::Audience("grt_1", "rs_none"),
            FK_ASSIGNMENT,
            (409, "conflict"),
        ),
        (
            Add::Audience("grt_1", "rs_missing"),
            FK_ASSIGNMENT,
            (409, "conflict"),
        ),
        (
            Add::Audience("grt_1", "rs_off"),
            assignment_active,
            (409, "conflict"),
        ),
    ];

    // A listed audience is that, whatever its assignment has become.
    set_assignment(&pool, "ata_1", Status::Disabled).await;
    for (widening, path) in [(true, "pending"), (false, "direct")] {
        set_policy(&pool, widening, false).await;
        let before = snapshot(&pool).await;
        let add = Add::Audience("grt_1", "rs_1");
        let result = submit(&pool, KEY_TRUST_A, &ids, add, true).await;
        let err = result.as_ref().unwrap_err();
        assert_eq!(wire(&from_admin_write(err)), (409, "conflict"), "{path}");
        refused(
            result,
            "Registry(AlreadyExists { constraint: \"service_grant_resource_server_pkey\" })",
        );
        assert_eq!(snapshot(&pool).await, before, "{path}");
    }
    set_assignment(&pool, "ata_1", Status::Enabled).await;

    let before = snapshot(&pool).await;
    for (widening, path) in [(true, "pending"), (false, "direct")] {
        set_policy(&pool, widening, false).await;
        for (add, expected, wire_error) in cases {
            let case = format!("{path} {add:?}");
            let before = snapshot(&pool).await;
            let result = submit(&pool, KEY_TRUST_A, &ids, add, true).await;
            let err = result.as_ref().unwrap_err();
            assert_eq!(wire(&from_admin_write(err)), wire_error, "{case}");
            assert_eq!(format!("{err:?}"), expected, "{case}");
            assert_eq!(snapshot(&pool).await, before, "{case}");
        }
    }

    // A disabled tenant first.
    set_tenant(&pool, Status::Disabled).await;
    for (widening, path) in [(true, "pending"), (false, "direct")] {
        set_policy(&pool, widening, false).await;
        for (add, ..) in cases {
            let case = format!("{path} {add:?}");
            let before = snapshot(&pool).await;
            let result = submit(&pool, KEY_TRUST_A, &ids, add, true).await;
            let err = result.as_ref().unwrap_err();
            assert_eq!(
                wire(&from_admin_write(err)),
                (409, "tenant_disabled"),
                "{case}"
            );
            refused(result, "TenantDisabled");
            assert_eq!(snapshot(&pool).await, before, "{case}");
        }
    }
    set_tenant(&pool, Status::Enabled).await;
    set_policy(&pool, true, false).await;
    assert_eq!(operations(&pool).await, 0);
    let after: Vec<String> = snapshot(&pool)
        .await
        .into_iter()
        .filter(|row| !row.starts_with("tenant") && !row.starts_with("instance_security_policy"))
        .collect();
    let expected: Vec<String> = before
        .into_iter()
        .filter(|row| !row.starts_with("tenant") && !row.starts_with("instance_security_policy"))
        .collect();
    assert_eq!(after, expected);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Runs `sql`, fixed test SQL, on `pool` as the owner.
async fn owner_sql(pool: &PgPool, sql: &str) {
    sqlx::raw_sql(AssertSqlSafe(sql.to_string()))
        .execute(pool)
        .await
        .unwrap_or_else(|err| panic!("{sql}: {err}"));
}

/// `count` copies of the row `id` of `table`, the `n`-th (from 1) with each
/// column of `columns` set to its prefix and `n` in four digits, inserted
/// in SQL as the owner (the list-set bound needs 1,024 members).
async fn copies(pool: &PgPool, (table, id): (&str, &str), columns: &[(&str, &str)], count: i32) {
    let changed: Vec<String> = columns
        .iter()
        .map(|(column, prefix)| format!("'{column}', '{prefix}' || lpad(g::text, 4, '0')"))
        .collect();
    let sql = format!(
        "INSERT INTO {table} SELECT (jsonb_populate_record(NULL::{table}, \
         to_jsonb(t) || jsonb_build_object({}))).* \
         FROM {table} AS t, generate_series(1, {count}) AS g WHERE t.id = '{id}'",
        changed.join(", ")
    );
    owner_sql(pool, &sql).await;
}

/// The list-set bound comes before the gate (tasks, "Workload routes:
/// per-PR checklist", item 5): an addition to a full set (1,024 bindings,
/// 1,024 audiences) is `ListSetFull`, 409 `conflict`, unacknowledged
/// (before the 422 of `WideningNotAcknowledged`) or acknowledged, with the
/// gate on or off, in a disabled tenant too, and for a member that is
/// missing (before its foreign key); nothing is queued or written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_addition_to_a_full_set_is_list_set_full_before_the_gate() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(8);
    // `grt_1` lists `bnd_1` and `bx0001` to `bx1023`, and `rs_1` and
    // `rx0001` to `rx1023`: 1,024 each.
    copies(
        &pool,
        ("principal_binding", "bnd_1"),
        &[("id", "bx"), ("name", "binding-bx")],
        1023,
    )
    .await;
    owner_sql(
        &pool,
        "INSERT INTO service_grant_binding (grant_id, binding_id, tenant_id, actor_principal_id) \
         SELECT 'grt_1', id, tenant_id, workload_principal_id FROM principal_binding \
         WHERE id LIKE 'bx%'",
    )
    .await;
    copies(
        &pool,
        ("resource_server", "rs_3"),
        &[("id", "rx"), ("audience", "rx-api-"), ("name", "server-rx")],
        1023,
    )
    .await;
    copies(
        &pool,
        ("audience_tenant_assignment", "ata_3"),
        &[("id", "ax"), ("resource_server_id", "rx")],
        1023,
    )
    .await;
    owner_sql(
        &pool,
        "INSERT INTO service_grant_resource_server (grant_id, tenant_id, resource_server_id) \
         SELECT 'grt_1', 'ten_a', id FROM resource_server WHERE id LIKE 'rx%'",
    )
    .await;
    let full = grant(&pool, "grt_1").await.unwrap();
    assert_eq!(
        (
            full.allowed_binding_ids.len(),
            full.resource_server_ids.len()
        ),
        (1024, 1024)
    );
    let before = snapshot(&pool).await;
    for tenant in [Status::Enabled, Status::Disabled] {
        set_tenant(&pool, tenant).await;
        for widening in [true, false] {
            set_policy(&pool, widening, false).await;
            for add in [
                Add::Binding("grt_1", "bnd_2"),
                Add::Binding("grt_1", "bnd_none"),
                Add::Audience("grt_1", "rs_3"),
                Add::Audience("grt_1", "rs_none"),
            ] {
                for acknowledge in [false, true] {
                    let case = format!("{tenant:?} {widening} {add:?} {acknowledge}");
                    let result = submit(&pool, KEY_TRUST_A, &ids, add, acknowledge).await;
                    let err = result.as_ref().unwrap_err();
                    assert_eq!(wire(&from_admin_write(err)), (409, "conflict"), "{case}");
                    refused(result, "ListSetFull");
                }
            }
        }
    }
    set_tenant(&pool, Status::Enabled).await;
    set_policy(&pool, true, false).await;
    assert_eq!(operations(&pool).await, 0);
    let unchanged = |rows: Vec<String>| -> Vec<String> {
        rows.into_iter()
            .filter(|row| {
                !row.starts_with("tenant") && !row.starts_with("instance_security_policy")
            })
            .collect()
    };
    assert_eq!(unchanged(snapshot(&pool).await), unchanged(before));
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// The lock order (tasks, "Workload routes: per-PR checklist", item 7; the
// migrations README, "The order of the gated tenant writes").

/// Whether a `strength` lock on the row `id` of `table`, taken `NOWAIT` in
/// a transaction rolled back, conflicts with a lock held now.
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

/// `add` by `key` on its own connection, acknowledged, at `expected`, in a
/// transaction committed either way: the result's shape (`pending` or
/// `applied`) or the error's `Debug`.
async fn spawn_submit(
    pool: &PgPool,
    seed: u64,
    key: &'static str,
    add: Add,
    expected: i64,
) -> (i32, JoinHandle<Result<&'static str, String>>) {
    let (mut connection, pid) = connection(pool).await;
    let task = tokio::spawn(async move {
        let ids = SequentialIds::with_seed(seed);
        let mut transaction = connection.begin().await.unwrap();
        let result = submit_in(&mut transaction, key, &ids, add, expected, true).await;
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

/// The domain rows a list addition here may lock: the bindings and
/// assignments added and the grant added to.
const DOMAIN_ROWS: [(&str, &str); 3] = [
    ("principal_binding", "bnd_2"),
    ("audience_tenant_assignment", "ata_4"),
    ("service_grant", "grt_1"),
];

/// The tenant-first order of a list addition's request, pending (the gate
/// on) and applied at once (the gate off), for each kind: each waits for an
/// uncommitted tenant disable at the tenant row, holding no domain row
/// (the binding or assignment it adds and the grant are free), then is
/// `TenantDisabled`, queuing and writing nothing. A request that locked
/// the binding or the assignment before the tenant row would hold it while
/// it waits.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_list_addition_request_takes_the_tenant_row_before_its_domain_rows() {
    let (db, pool) = seeded().await;
    let (mut holder, holder_pid) = connection(&pool).await;
    let grants = grant_rows(&pool).await;
    let mut seed = 20;
    for widening in [true, false] {
        set_policy(&pool, widening, false).await;
        for add in [
            Add::Binding("grt_1", "bnd_2"),
            Add::Audience("grt_1", "rs_4"),
        ] {
            let case = format!("{widening} {add:?}");
            let expected = expected_revision(&pool, add).await;
            let mut held = holder.begin().await.unwrap();
            sqlx::query(TENANT_STATUS)
                .bind(Status::Disabled.as_str())
                .execute(&mut *held)
                .await
                .unwrap();
            seed += 1;
            let (pid, task) = spawn_submit(&pool, seed, KEY_TRUST_A, add, expected).await;
            wait_until_blocked(&pool, pid, holder_pid, &task).await;
            for (table, id) in DOMAIN_ROWS {
                assert!(
                    !conflicts(&pool, table, id, "FOR UPDATE").await,
                    "{case} {table}"
                );
            }
            held.commit().await.unwrap();
            assert_eq!(
                joined(task).await,
                Err("TenantDisabled".to_owned()),
                "{case}"
            );
            assert_eq!(grant_rows(&pool).await, grants, "{case}");
            set_tenant(&pool, Status::Enabled).await;
        }
    }
    assert_eq!(operations(&pool).await, 0);
    holder.close().await.unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The lock order through the real request and the real binding delete:
/// each takes the tenant row `FOR SHARE` once, then the binding (the
/// request `FOR SHARE`, the delete `FOR UPDATE`), so whichever holds the
/// binding first, the other waits for it holding only the tenant
/// `FOR SHARE`, then proceeds or is refused, and no `40P01` occurs. The
/// request first: the delete waits, then finds the committed operation
/// that names the binding (`Guard`). The delete first: the request waits,
/// then finds the binding gone (its foreign-key refusal).
///
/// The policy is the gate with `single_actor_mode`, set before: the
/// `trust_admin`'s addition goes pending, and the binding delete of
/// `adm_both_a` applies at once.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_pending_binding_addition_and_a_binding_delete_wait_instead_of_deadlocking() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, true).await;
    let ids = SequentialIds::with_seed(10);
    let (mut holder, holder_pid) = connection(&pool).await;
    let add = Add::Binding("grt_off", "bnd_off");

    // The request first.
    let mut held = holder.begin().await.unwrap();
    let request = submit_in(&mut held, KEY_TRUST_A, &ids, add, 1, true).await;
    let Ok(Gated::Pending(queued)) = request else {
        panic!("not pending: {request:?}");
    };
    assert!(conflicts(&pool, "principal_binding", "bnd_off", "FOR NO KEY UPDATE").await);
    assert!(!conflicts(&pool, "principal_binding", "bnd_off", "FOR SHARE").await);
    let (pid, task) = spawn_delete_binding(&pool, 11, KEY_BOTH_A, "bnd_off").await;
    wait_until_blocked(&pool, pid, holder_pid, &task).await;
    assert!(conflicts(&pool, "tenant", "ten_a", "FOR NO KEY UPDATE").await);
    assert!(!conflicts(&pool, "tenant", "ten_a", "FOR SHARE").await);
    held.commit().await.unwrap();
    assert_eq!(joined(task).await, Err("Registry(Guard)".to_owned()));
    assert_pending(&pool, &queued.id).await;

    // The delete first (the addition cancelled, so nothing names the
    // binding).
    revoke(&pool, true, KEY_TRUST_A, &queued.id).await.unwrap();
    let mut held = holder.begin().await.unwrap();
    delete_binding_in(&mut held, &ids, KEY_BOTH_A, "bnd_off")
        .await
        .unwrap();
    let (pid, task) = spawn_submit(&pool, 12, KEY_TRUST_A, add, 1).await;
    wait_until_blocked(&pool, pid, holder_pid, &task).await;
    assert!(conflicts(&pool, "tenant", "ten_a", "FOR NO KEY UPDATE").await);
    assert!(!conflicts(&pool, "tenant", "ten_a", "FOR SHARE").await);
    held.commit().await.unwrap();
    assert_eq!(joined(task).await, Err(FK_BINDING.to_owned()));
    refused(
        registry::get_principal_binding(&pool, "ten_a", "bnd_off").await,
        "NotFound",
    );
    holder.close().await.unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The approve in the same order: after the operator and operation rows,
/// the tenant row `FOR SHARE` once, then the binding or assignment
/// `FOR SHARE`, then the grant. A held approval of a binding addition holds
/// the tenant and the binding `FOR SHARE` (a write of either waits, another
/// `FOR SHARE` does not); a binding delete waits for the binding holding
/// the tenant `FOR SHARE`, a tenant disable waits for the tenant row, and
/// once the approval commits the delete finds the grant's binding row
/// (`Guard`) and the disable applies: no `40P01`. A held approval of an
/// audience addition holds its assignment `FOR SHARE`. The other way round,
/// an approval of each kind waits for an uncommitted tenant disable
/// holding no domain row (its binding or assignment and its grant are
/// free), then is `TenantDisabled` and stays pending.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_approve_of_a_list_addition_takes_the_tenant_row_before_its_domain_rows() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, true).await;
    let ids = SequentialIds::with_seed(13);
    let (mut holder, holder_pid) = connection(&pool).await;

    // The approval first.
    let queued = pending(&pool, &ids, Add::Binding("grt_off", "bnd_off")).await;
    let prepared = prepare(&pool, KEY_SEC2, &queued.id).await.unwrap();
    let mut held = holder.begin().await.unwrap();
    applied_grant(approve_in(&mut held, KEY_SEC2, &prepared, &echo(&queued), 10).await);
    // `FOR NO KEY UPDATE`, not `FOR UPDATE`: the list insert's foreign-key
    // check takes `FOR KEY SHARE`, which conflicts with `FOR UPDATE` only,
    // so only the approve's own `FOR SHARE` makes this probe wait.
    for (table, id) in [("tenant", "ten_a"), ("principal_binding", "bnd_off")] {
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
    assert_eq!(operation(&pool, &queued.id).await.outcome, "applied");
    set_tenant(&pool, Status::Enabled).await;

    let queued = pending(&pool, &ids, Add::Audience("grt_off2", "rs_3")).await;
    let prepared = prepare(&pool, KEY_SEC2, &queued.id).await.unwrap();
    let mut held = holder.begin().await.unwrap();
    applied_grant(approve_in(&mut held, KEY_SEC2, &prepared, &echo(&queued), 10).await);
    for (table, id) in [("tenant", "ten_a"), ("audience_tenant_assignment", "ata_3")] {
        assert!(
            conflicts(&pool, table, id, "FOR NO KEY UPDATE").await,
            "{table}"
        );
        assert!(!conflicts(&pool, table, id, "FOR SHARE").await, "{table}");
    }
    held.commit().await.unwrap();
    assert_eq!(operation(&pool, &queued.id).await.outcome, "applied");

    // The tenant disable first.
    for add in [
        Add::Binding("grt_1", "bnd_2"),
        Add::Audience("grt_1", "rs_4"),
    ] {
        let queued = pending(&pool, &ids, add).await;
        let prepared = prepare(&pool, KEY_SEC2, &queued.id).await.unwrap();
        let mut held = holder.begin().await.unwrap();
        sqlx::query(TENANT_STATUS)
            .bind(Status::Disabled.as_str())
            .execute(&mut *held)
            .await
            .unwrap();
        let (pid, task) = spawn_approve(&pool, &queued, prepared).await;
        wait_until_blocked(&pool, pid, holder_pid, &task).await;
        for (table, id) in DOMAIN_ROWS {
            assert!(
                !conflicts(&pool, table, id, "FOR UPDATE").await,
                "{add:?} {table}"
            );
        }
        held.commit().await.unwrap();
        refused(joined(task).await, "Grant(TenantDisabled)");
        assert_pending(&pool, &queued.id).await;
        set_tenant(&pool, Status::Enabled).await;
    }
    holder.close().await.unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// The size bound of an operation (tasks, "Workload routes: per-PR
// checklist", item 1) and of the grant its approve answers.

/// The largest operation, as the operation read renders it, that a request
/// queues, and the largest grant an approve answers.
const LIMIT: usize = MAX_OPERATION_BYTES - OPERATION_ANSWER_MARGIN;

/// The client's cap on the 2xx body of a single object read and of a write
/// (`operator/src/remote/http.rs`, 1 MiB; the operator crate does not
/// depend on this one, so the value is repeated here).
const CLIENT_CAP: usize = 1024 * 1024;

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

/// Sets the stored `resource_constraints` of the grant `id` to a string of
/// `pad` `x` characters, as a write would (the revision advancing).
async fn set_constraints(pool: &PgPool, id: &str, pad: usize) {
    let constraints = json!({"pad": "x".repeat(pad)});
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

/// A refusal of the size check: the registry's check refusal, 400
/// `invalid_request`, nothing written (no operation, no event).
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

/// The IDs of `inner`, counted.
struct CountingIds<'a> {
    inner: &'a SequentialIds,
    calls: AtomicUsize,
}

impl IdGenerator for CountingIds<'_> {
    fn new_id(&self, kind: IdKind) -> Result<String, IdError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.new_id(kind)
    }
}

/// Sets the stored status of the assignment `id`, as a write would.
async fn set_assignment(pool: &PgPool, id: &str, status: Status) {
    sqlx::query(
        "UPDATE audience_tenant_assignment SET status = $2, revision = revision + 1 \
         WHERE id = $1",
    )
    .bind(id)
    .bind(status.as_str())
    .execute(pool)
    .await
    .unwrap();
}

/// A list addition measures the stored `resource_constraints` as the row
/// reads them. SQL can store what no write of the service does: a large
/// number with a fraction, read back as `1e+18`, which `jsonb` would turn
/// into the longer integer. Converted a second time these constraints would
/// pass the limit; as read they do not, and the addition is queued and
/// approved.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_list_addition_measures_the_stored_constraints_as_they_are_read() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(60);
    let router = router(&pool);
    for add in [
        Add::Binding("grt_off", "bnd_off"),
        Add::Audience("grt_off2", "rs_3"),
    ] {
        sqlx::query(
            "UPDATE service_grant SET revision = revision + 1, resource_constraints = \
             (SELECT jsonb_build_object('n', jsonb_agg(1000000000000000000.0::numeric)) \
              FROM generate_series(1, 60000)) WHERE id = $1",
        )
        .bind(add.grant())
        .execute(&pool)
        .await
        .unwrap();
        let queued = pending(&pool, &ids, add).await;
        let body = served(&router, &queued.id).await;
        let (status, answer) = approved_over_http(&router, &body).await;
        assert_eq!(status, StatusCode::OK, "{add:?}");
        assert!(answer.len() < LIMIT, "{}", answer.len());
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The bound of each list addition, whose plan carries the whole stored
/// grant: an addition whose operation renders exactly at the limit is
/// queued and served at that length, and its approve answers the grant
/// with the new member within the client's cap; one byte more is refused
/// before anything is written, no operation and no audit event, with the
/// registry's check refusal, 400 `invalid_request`. So is an addition
/// whose approve would answer a grant over the limit (its
/// `resource_constraints` alone past it): the request measures the grant
/// with the new member at the next revision. For these kinds the operation
/// carries the whole grant, escaped once more as the plan's text, so it is
/// always longer than the answer: the answer's own check is told apart by
/// its refusing before any ID is generated, where the operation's bound is
/// reached after the operation's and the event's. An addition applied at
/// once builds no operation, but the grant it answers meets the same
/// bound: over it, the same refusal, nothing written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_list_addition_at_the_operation_bound_is_queued_and_one_byte_more_is_refused() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(50);
    let router = router(&pool);
    for add in [
        Add::Binding("grt_off", "bnd_off"),
        Add::Audience("grt_off2", "rs_3"),
    ] {
        let id = add.grant();
        // Every revision here has one digit and every generated ID one
        // length, so the rendered length moves with the pad alone.
        set_constraints(&pool, id, 1_000).await;
        let probe = pending(&pool, &ids, add).await;
        let length = served(&router, &probe.id).await.len();
        revoke(&pool, true, KEY_TRUST_A, &probe.id).await.unwrap();
        let largest = 1_000 + LIMIT - length;

        for (pad, generated) in [(largest + 1, 2), (LIMIT + 1, 0)] {
            set_constraints(&pool, id, pad).await;
            let before = snapshot(&pool).await;
            let counting = CountingIds {
                inner: &ids,
                calls: AtomicUsize::new(0),
            };
            let result = submit(&pool, KEY_TRUST_A, &counting, add, true).await;
            refused_by_the_bound(&pool, result, &before).await;
            assert_eq!(counting.calls.load(Ordering::SeqCst), generated, "{add:?}");
        }

        set_constraints(&pool, id, largest).await;
        let at_bound = pending(&pool, &ids, add).await;
        let body = served(&router, &at_bound.id).await;
        assert_eq!(body.len(), LIMIT, "{add:?}");
        let (status, answer) = approved_over_http(&router, &body).await;
        assert_eq!(status, StatusCode::OK, "{add:?}");
        assert!(answer.len() <= CLIENT_CAP, "{}", answer.len());
        let wrapper = format!(
            r#"{{"result":"applied","operation_id":"{}","object":}}"#,
            at_bound.id
        );
        assert!(answer.len() - wrapper.len() < LIMIT, "{}", answer.len());
        let answered: Value = serde_json::from_slice(&answer).unwrap();
        let member = match add {
            Add::Binding(..) => "allowed_binding_ids",
            Add::Audience(..) => "resource_server_ids",
        };
        assert!(
            answered["object"][member]
                .as_array()
                .unwrap()
                .contains(&json!(add.member())),
            "{add:?}"
        );
    }

    // No operation, but the same bound on the grant answered at once (the
    // toggle off, or a single actor who also holds instance
    // `security_admin`): over it, refused, nothing written; under it,
    // applied.
    create_grant(&pool, "grt_big").await;
    set_constraints(&pool, "grt_big", LIMIT + 1).await;
    for (widening, single_actor, key) in [(false, false, KEY_TRUST_A), (true, true, KEY_BOTH_A)] {
        set_policy(&pool, widening, single_actor).await;
        for add in [
            Add::Binding("grt_big", "bnd_2"),
            Add::Audience("grt_big", "rs_3"),
        ] {
            let before = snapshot(&pool).await;
            let result = submit(&pool, key, &ids, add, true).await;
            refused_by_the_bound(&pool, result, &before).await;
        }
    }
    set_constraints(&pool, "grt_big", 1_000).await;
    set_policy(&pool, false, false).await;
    let result = submit(
        &pool,
        KEY_TRUST_A,
        &ids,
        Add::Binding("grt_big", "bnd_2"),
        true,
    )
    .await;
    assert!(matches!(result, Ok(Gated::Applied(_))), "{result:?}");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}
