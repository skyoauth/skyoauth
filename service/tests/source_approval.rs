//! The trust source kinds of the second-approver flow
//! (`docs/proposals/second-approver-gated-writes.md`, PR 5) on a real
//! database: `submit_create_source` and `submit_update_source` through the
//! gate (the class an update takes from its stored row, Q2; the flag, the
//! policy row, the mode and its audit outcome), the pending operation and
//! its plan, the approval that reruns the write under the locks with its
//! one clock sample (D28), the locked plan compared with the prepared one
//! (D24), the egress entries and the `0011` guard, canonical-form
//! destinations, the tenant path's cancel, a restoration between request
//! and approval, races between two connections, and the tenant row: a
//! disabled tenant refuses a widening write and its approve, never a
//! disable-only plan, whose class the locked row holds it to, and a write
//! waits for a tenant disable before it locks an entry or a source.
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
mod log_capture;

use std::{
    fmt::Debug,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use common::TestDb;
use ed25519_dalek::{Signer as _, SigningKey};
use log_capture::Captured;
use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::{AdminHttpError, from_approval, from_source_write},
    algorithm_policy::{AlgorithmPolicy, AlgorithmState, PolicyKey},
    jwk::{Algorithm, DEFAULT_ALLOWED_ALGORITHMS},
    operation::{
        Applied, ApprovalEcho, ApprovalError, ApprovalIds, ApprovalScope, Clock, DigestEnvelope,
        Gated, OperationKind, PendingOperation, PreparedApproval, RevokeIds, Submission,
        approve_operation, approve_operation_with_flagged_event, cancel_operation,
        prepare_approval, reject_operation, submit_widening_toggle,
    },
    persistence::{
        self, PgPool,
        registry::{
            self, AdminRole, AdminRoleBindingChanges, AdministrativeOperation, AssertionProfile,
            AuditActor, BootstrapRequest, ChainVerdict, Consumption, DEFAULT_CHALLENGE_TTL,
            IssueChallenge, JsonObject, NewAdminCredential, NewAdminIdentity, NewAdminRoleBinding,
            NewAdministrativeOperation, NewAuditEvent, NewConsumedAssertion, NewTenant,
            NewTrustKeyset, NewTrustSource, OPERATOR_RESTORATION, RegistryError, ReplayMode,
            RestoreRequest, Restored, SignedRecoveryResponse, Status, TrustSource,
            TrustSourceChanges, TrustSourceKind, bootstrap_instance, get_recovery_state,
            issue_recovery_challenge, lock_administrative_operation, restore_operator,
            test_support::{append_audit_event, insert_administrative_operation},
            verify_audit_chain,
        },
    },
    trust::{
        DisabledSource, SourceAudit, SourceWriteError, submit_create_source,
        submit_create_source_with_flagged_event, submit_disable_source, submit_update_source,
        submit_update_source_with_flagged_event,
        test_support::{create_source, update_source},
    },
};
use sqlx::{AssertSqlSafe, Connection, PgConnection, Postgres, Transaction};
use tokio::task::JoinHandle;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
/// [`skyoauth_service::operation::PENDING_OPERATION_TTL`] in microseconds.
const DAY: u64 = 86_400_000_000;
const CREATE: &str = "trust_source_create";
const UPDATE: &str = "trust_source_update";
const INSTANCE: ApprovalScope<'static> = ApprovalScope::Instance;
const TEN_A: ApprovalScope<'static> = ApprovalScope::Tenant("ten_a");
const TEN_B: ApprovalScope<'static> = ApprovalScope::Tenant("ten_b");
const SEC: AdminRole = AdminRole::SecurityAdmin;
const TRUST: AdminRole = AdminRole::TrustAdmin;
/// The current `allowed` algorithms of every `prepare_approval` here: a
/// source parses no keys.
const ALLOWED: &[Algorithm] = DEFAULT_ALLOWED_ALGORITHMS;

/// An enabled `oidc_discovery` entry.
const DISCOVERY: &str = "https://issuer.example/.well-known/openid-configuration";
/// Another enabled `oidc_discovery` entry.
const DISCOVERY_2: &str = "https://issuer2.example/.well-known/openid-configuration";
/// A destination that no egress entry lists.
const UNLISTED_DISCOVERY: &str = "https://unlisted.example/.well-known/openid-configuration";
/// A disabled `oidc_discovery` entry.
const DISCOVERY_OFF: &str = "https://disabled.example/.well-known/openid-configuration";
/// An enabled `token_review` entry.
const TOKEN_REVIEW: &str = "https://k3s.internal.example:6443/";
/// Not in canonical form (an upper-case host), yet listed exactly by an
/// enabled `oidc_discovery` entry, so only the syntax rules refuse it: the
/// `0011` guard would accept it.
const NON_CANONICAL: &str = "https://ISSUER.example/x";

const DISABLE_ENTRY: &str = "UPDATE egress_allowlist_entry \
     SET status = 'disabled', revision = revision + 1 WHERE id = $1";
const ENABLE_ENTRY: &str = "UPDATE egress_allowlist_entry \
     SET status = 'enabled', revision = revision + 1 WHERE id = $1";

/// `micros` after `T0`, with sub-microsecond digits, so a write truncates
/// it.
fn at(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0 + micros) + Duration::from_nanos(789)
}

/// [`at`] as stored: truncated to the microsecond.
fn stored(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0 + micros)
}

/// The expiry of a request made at `at(0)`.
fn expiry() -> SystemTime {
    stored(DAY)
}

fn micros(micros: u64) -> i64 {
    i64::try_from(T0 + micros).unwrap()
}

fn object(value: Value) -> JsonObject {
    match value {
        Value::Object(map) => map,
        other => panic!("not an object: {other}"),
    }
}

/// A clock the test sets, which counts its samples.
struct TestClock {
    now: Mutex<SystemTime>,
    samples: AtomicUsize,
}

impl TestClock {
    fn new(now: SystemTime) -> Arc<Self> {
        Arc::new(Self {
            now: Mutex::new(now),
            samples: AtomicUsize::new(0),
        })
    }

    fn set(&self, now: SystemTime) {
        *self.now.lock().unwrap() = now;
    }

    fn samples(&self) -> usize {
        self.samples.load(Ordering::SeqCst)
    }
}

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        self.samples.fetch_add(1, Ordering::SeqCst);
        *self.now.lock().unwrap()
    }
}

/// An `oidc_discovery` source of `ten_a` named after its ID, with a proof
/// lifetime bound (IR-153).
fn oidc(id: &str, discovery_url: &str) -> NewTrustSource {
    NewTrustSource {
        id: id.into(),
        tenant_id: "ten_a".into(),
        name: format!("source-{id}"),
        kind: TrustSourceKind::OidcDiscovery,
        exact_issuer: "https://issuer.example".into(),
        discovery_url: Some(discovery_url.into()),
        jwks_keyset_id: None,
        cluster_id: None,
        token_review_endpoint: None,
        ca_bundle_ref: None,
        ca_fingerprint: None,
        reviewer_credential_ref: None,
        review_timeout_ms: None,
        audiences: vec!["https://identity.example.com".into()],
        algorithms: Some(vec!["RS256".into()]),
        proof_bounds: object(json!({"max_lifetime_seconds": 600})),
        assertion_profile: AssertionProfile::OnDemandJwt,
        stale_revocation_acknowledged: None,
        replay_mode: ReplayMode::SingleUse,
        status: Status::Enabled,
    }
}

/// A `kubernetes_token_review` source of `ten_a`, with its own cluster.
fn k8s(id: &str) -> NewTrustSource {
    NewTrustSource {
        kind: TrustSourceKind::KubernetesTokenReview,
        exact_issuer: "https://kubernetes.default.svc".into(),
        discovery_url: None,
        cluster_id: Some(format!("cluster_{id}")),
        token_review_endpoint: Some(TOKEN_REVIEW.into()),
        ca_bundle_ref: Some("ca_k3s".into()),
        ca_fingerprint: Some("sha256:ca".into()),
        reviewer_credential_ref: Some("reviewer_k3s".into()),
        review_timeout_ms: Some(5000),
        algorithms: None,
        proof_bounds: object(json!({})),
        assertion_profile: AssertionProfile::ProjectedServiceAccount,
        replay_mode: ReplayMode::Reusable,
        ..oidc(id, DISCOVERY)
    }
}

/// An `uploaded_jwks` source of `ten_a` on the keyset `ks_1`: no egress
/// destination.
fn uploaded(id: &str) -> NewTrustSource {
    NewTrustSource {
        kind: TrustSourceKind::UploadedJwks,
        discovery_url: None,
        jwks_keyset_id: Some("ks_1".into()),
        algorithms: Some(vec!["ES256".into()]),
        assertion_profile: AssertionProfile::ReusableJwt,
        replay_mode: ReplayMode::Reusable,
        ..oidc(id, DISCOVERY)
    }
}

/// The mutable columns of `source`, unchanged.
fn changes(source: &TrustSource) -> TrustSourceChanges {
    TrustSourceChanges {
        name: source.name.clone(),
        exact_issuer: source.exact_issuer.clone(),
        discovery_url: source.discovery_url.clone(),
        token_review_endpoint: source.token_review_endpoint.clone(),
        ca_bundle_ref: source.ca_bundle_ref.clone(),
        ca_fingerprint: source.ca_fingerprint.clone(),
        reviewer_credential_ref: source.reviewer_credential_ref.clone(),
        review_timeout_ms: source.review_timeout_ms,
        audiences: source.audiences.clone(),
        algorithms: source.algorithms.clone(),
        proof_bounds: source.proof_bounds.clone(),
        assertion_profile: source.assertion_profile,
        stale_revocation_acknowledged: source.stale_revocation_acknowledged,
        replay_mode: source.replay_mode,
        status: source.status,
    }
}

/// `source` renamed: a widening update.
fn renamed(source: &TrustSource, name: &str) -> TrustSourceChanges {
    TrustSourceChanges {
        name: name.into(),
        ..changes(source)
    }
}

/// `source` with only its status set: a disable-only update for
/// `Disabled`, an enable or re-enable for `Enabled`.
fn with_status(source: &TrustSource, status: Status) -> TrustSourceChanges {
    TrustSourceChanges {
        status,
        ..changes(source)
    }
}

async fn migrated() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    (db, pool)
}

async fn operator(
    pool: &PgPool,
    admin: &str,
    key: &str,
    bindings: &[(&str, AdminRole, Option<&str>)],
) {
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
    credential(pool, &format!("crd_{admin}"), admin, key).await;
    for &(id, role, tenant_id) in bindings {
        registry::test_support::create_admin_role_binding(
            pool,
            &NewAdminRoleBinding {
                id: id.into(),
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

async fn credential(pool: &PgPool, id: &str, admin: &str, key: &str) {
    registry::test_support::create_admin_credential(
        pool,
        &NewAdminCredential {
            id: id.into(),
            admin_id: admin.into(),
            public_identity: key.into(),
            trust_anchor_ref: "deployment/operator-ca".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

async fn entry(pool: &PgPool, id: &str, purpose: &str, destination: &str, status: &str) {
    sqlx::query(
        "INSERT INTO egress_allowlist_entry (id, purpose, exact_destination, status) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(purpose)
    .bind(destination)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
}

async fn set_entry(pool: &PgPool, id: &str, enabled: bool) {
    let statement = if enabled { ENABLE_ENTRY } else { DISABLE_ENTRY };
    let done = sqlx::query(statement).bind(id).execute(pool).await.unwrap();
    assert_eq!(done.rows_affected(), 1);
}

/// The tenants `ten_a` (keyset `ks_1`) and `ten_b`; the egress entries
/// `egr_disc` ([`DISCOVERY`]), `egr_disc_2` ([`DISCOVERY_2`]),
/// `egr_disc_off` ([`DISCOVERY_OFF`], disabled), `egr_tr`
/// ([`TOKEN_REVIEW`]) and `egr_bad` ([`NON_CANONICAL`]); and these
/// operators, all enabled, each with a credential `crd_<admin>`:
///
/// - `adm_trust` (`key_trust`), `trust_admin` of `ten_a`: the requester;
/// - `adm_other` (`key_other`), `trust_admin` of `ten_a` too;
/// - `adm_both` (`key_both`), `trust_admin` of `ten_a` and instance
///   `security_admin` (`rb_both_sec`);
/// - `adm_sec1` (`key_sec1`) and `adm_sec2` (`key_sec2`), instance
///   `security_admin`: the approvers;
/// - `adm_tb` (`key_tb`), `trust_admin` of `ten_b`.
///
/// With `bootstrap`, the instance is bootstrapped first (`adm_first`, the
/// policy row at revision 1 with both flags off).
async fn seeded_with(bootstrap: bool) -> (TestDb, PgPool) {
    let (db, pool) = migrated().await;
    if bootstrap {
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
                recovery_public_key: &recovery_key(&RECOVERY_SEED),
                audit_event_id: "aud_bootstrap",
                now: at(0),
            },
        )
        .await
        .unwrap();
        transaction.commit().await.unwrap();
    }
    for (id, ns) in [("ten_a", "ns_a"), ("ten_b", "ns_b")] {
        registry::test_support::create_tenant(
            &pool,
            &NewTenant {
                id: id.into(),
                name: format!("Tenant {id}"),
                secret_namespace: ns.into(),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    registry::test_support::create_trust_keyset(
        &pool,
        &NewTrustKeyset {
            id: "ks_1".into(),
            tenant_id: "ten_a".into(),
            name: "keyset-1".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    for (id, purpose, destination, status) in [
        ("egr_disc", "oidc_discovery", DISCOVERY, "enabled"),
        ("egr_disc_2", "oidc_discovery", DISCOVERY_2, "enabled"),
        ("egr_disc_off", "oidc_discovery", DISCOVERY_OFF, "disabled"),
        ("egr_tr", "token_review", TOKEN_REVIEW, "enabled"),
        ("egr_bad", "oidc_discovery", NON_CANONICAL, "enabled"),
    ] {
        entry(&pool, id, purpose, destination, status).await;
    }
    let ten_a = Some("ten_a");
    operator(
        &pool,
        "adm_trust",
        "key_trust",
        &[("rb_trust", TRUST, ten_a)],
    )
    .await;
    operator(
        &pool,
        "adm_other",
        "key_other",
        &[("rb_other", TRUST, ten_a)],
    )
    .await;
    operator(
        &pool,
        "adm_both",
        "key_both",
        &[("rb_both_trust", TRUST, ten_a), ("rb_both_sec", SEC, None)],
    )
    .await;
    operator(&pool, "adm_sec1", "key_sec1", &[("rb_sec1", SEC, None)]).await;
    operator(&pool, "adm_sec2", "key_sec2", &[("rb_sec2", SEC, None)]).await;
    operator(
        &pool,
        "adm_tb",
        "key_tb",
        &[("rb_tb", TRUST, Some("ten_b"))],
    )
    .await;
    (db, pool)
}

async fn seeded() -> (TestDb, PgPool) {
    seeded_with(true).await
}

/// Sets both flags of the policy row: `widening_second_approver` as an
/// operator write, whose revision advances by 1 even when the value stays,
/// then `single_actor_mode` as the startup mirror would, only when it
/// differs and without a bump (`docs/proposals/mirror-revision-rule.md`).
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

/// The policy row's flags and revision.
async fn policy(pool: &PgPool) -> (bool, bool, i64) {
    sqlx::query_as(
        "SELECT widening_second_approver, single_actor_mode, revision \
         FROM instance_security_policy",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[track_caller]
fn refused<T: Debug, E: Debug>(result: Result<T, E>, expected: &str) {
    match result {
        Ok(value) => panic!("expected {expected}, got Ok({value:?})"),
        Err(err) => assert_eq!(format!("{err:?}"), expected),
    }
}

fn submission<'a>(key: &'a str, op: &'a str, event_id: &'a str, ack: bool) -> Submission<'a> {
    Submission {
        public_identity: key,
        acknowledge_widening: ack,
        operation_id: op,
        event_id,
        now: at(0),
    }
}

type Submitted = Result<Gated<TrustSource>, SourceWriteError>;

/// [`submit_create_source`] of `new` by `key` as the operation `op`
/// (event `evt_<op>`), in a transaction committed either way.
async fn submit_create(
    pool: &PgPool,
    key: &str,
    op: &str,
    ack: bool,
    new: &NewTrustSource,
) -> Submitted {
    let event_id = format!("evt_{op}");
    let mut transaction = pool.begin().await.unwrap();
    let result =
        submit_create_source(&mut transaction, &submission(key, op, &event_id, ack), new).await;
    transaction.commit().await.unwrap();
    result
}

/// [`submit_update_source`] of the `ten_a` source `id` at `revision` to
/// `changes`, as [`submit_create`].
async fn submit_update(
    pool: &PgPool,
    key: &str,
    op: &str,
    ack: bool,
    (id, revision): (&str, i64),
    changes: &TrustSourceChanges,
) -> Submitted {
    let event_id = format!("evt_{op}");
    let mut transaction = pool.begin().await.unwrap();
    let result = submit_update_source(
        &mut transaction,
        &submission(key, op, &event_id, ack),
        "ten_a",
        id,
        revision,
        changes,
    )
    .await;
    transaction.commit().await.unwrap();
    result
}

#[track_caller]
fn pending(result: Submitted) -> PendingOperation {
    match result {
        Ok(Gated::Pending(pending)) => pending,
        other => panic!("not pending: {other:?}"),
    }
}

#[track_caller]
fn applied(result: Submitted) -> TrustSource {
    match result {
        Ok(Gated::Applied(source)) => source,
        other => panic!("not applied: {other:?}"),
    }
}

/// A short disable's result as a [`Submitted`]: the rows here hold
/// renderable `proof_bounds`, so an applied disable carries them rendered.
fn disable_submitted(result: Result<DisabledSource, SourceWriteError>) -> Submitted {
    result.map(|disabled| {
        assert!(disabled.proof_bounds_rendered, "{disabled:?}");
        Gated::Applied(disabled.source)
    })
}

/// An ungated write's audit input.
fn audit(event_id: &str) -> SourceAudit<'_> {
    SourceAudit {
        event_id,
        now: at(0),
    }
}

/// The ungated create of `new` by `adm_trust`, committed.
async fn direct_create(pool: &PgPool, new: &NewTrustSource) -> TrustSource {
    let event_id = format!("evt_direct_{}", new.id);
    let mut transaction = pool.begin().await.unwrap();
    let source = create_source(&mut transaction, "key_trust", new, &audit(&event_id))
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    source
}

/// The ungated update of the `ten_a` source `id` at `revision` by
/// `adm_trust`, in a transaction committed either way.
async fn direct_update(
    pool: &PgPool,
    id: &str,
    revision: i64,
    changes: &TrustSourceChanges,
) -> Result<TrustSource, SourceWriteError> {
    let event_id = format!("evt_direct_{id}_{revision}");
    let mut transaction = pool.begin().await.unwrap();
    let result = update_source(
        &mut transaction,
        "key_trust",
        "ten_a",
        id,
        revision,
        changes,
        &audit(&event_id),
    )
    .await;
    transaction.commit().await.unwrap();
    result
}

fn echo(pending: &PendingOperation) -> ApprovalEcho {
    ApprovalEcho {
        request_digest: pending.request_digest,
        expected_revision: pending.expected_revision,
    }
}

/// [`prepare_approval`] on the `ten_a` path at `at(1)` with [`ALLOWED`].
async fn prepare(pool: &PgPool, key: &str, op: &str) -> Result<PreparedApproval, ApprovalError> {
    prepare_approval(pool, key, TEN_A, op, ALLOWED, at(1)).await
}

async fn approve_in(
    transaction: &mut Transaction<'_, Postgres>,
    key: &str,
    prepared: &PreparedApproval,
    echo: &ApprovalEcho,
    clock: &dyn Clock,
) -> Result<Applied, ApprovalError> {
    let tag = format!("{}_{key}", prepared.operation_id());
    let approve_operation_id = format!("appr_{tag}");
    let approve_event_id = format!("evt_appr_{tag}");
    let write_event_id = format!("evt_write_{tag}");
    approve_operation(
        transaction,
        key,
        TEN_A,
        prepared,
        echo,
        &ApprovalIds {
            approve_operation_id: &approve_operation_id,
            approve_event_id: &approve_event_id,
            write_event_id: &write_event_id,
        },
        clock,
    )
    .await
}

/// [`approve_in`] on the `ten_a` path, in a transaction committed either
/// way.
async fn approve(
    pool: &PgPool,
    key: &str,
    prepared: &PreparedApproval,
    echo: &ApprovalEcho,
    clock: &dyn Clock,
) -> Result<Applied, ApprovalError> {
    let mut transaction = pool.begin().await.unwrap();
    let result = approve_in(&mut transaction, key, prepared, echo, clock).await;
    transaction.commit().await.unwrap();
    result
}

#[track_caller]
fn applied_source(result: Result<Applied, ApprovalError>) -> TrustSource {
    match result {
        Ok(Applied::Source(source)) => source,
        other => panic!("not a trust source: {other:?}"),
    }
}

async fn revoke_in(
    transaction: &mut Transaction<'_, Postgres>,
    cancel: bool,
    key: &str,
    scope: ApprovalScope<'_>,
    op: &str,
) -> Result<(), ApprovalError> {
    let name = if cancel { "cancel" } else { "reject" };
    let revoking_operation_id = format!("{name}_{op}_{key}");
    let event_id = format!("evt_{name}_{op}_{key}");
    let ids = RevokeIds {
        revoking_operation_id: &revoking_operation_id,
        event_id: &event_id,
    };
    if cancel {
        cancel_operation(transaction, key, scope, op, &ids, at(7)).await
    } else {
        reject_operation(transaction, key, scope, op, &ids, at(7)).await
    }
}

async fn revoke(
    pool: &PgPool,
    cancel: bool,
    key: &str,
    scope: ApprovalScope<'_>,
    op: &str,
) -> Result<(), ApprovalError> {
    let mut transaction = pool.begin().await.unwrap();
    let result = revoke_in(&mut transaction, cancel, key, scope, op).await;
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

#[allow(clippy::too_many_arguments)]
fn event(
    id: &str,
    actor: &str,
    action: &str,
    object_id: &str,
    previous_revision: Option<i64>,
    new_revision: Option<i64>,
    outcome: &str,
    at: u64,
) -> Event {
    (
        id.into(),
        Some("ten_a".into()),
        AuditActor::Operator(actor.into()).canonical_json(),
        action.into(),
        object_id.into(),
        previous_revision,
        new_revision,
        outcome.into(),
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

async fn last_event(pool: &PgPool) -> Event {
    events(pool).await.pop().unwrap()
}

async fn assert_chain_intact(pool: &PgPool) {
    let mut connection = pool.acquire().await.unwrap();
    assert!(matches!(
        verify_audit_chain(&mut connection).await.unwrap(),
        ChainVerdict::Intact { .. }
    ));
}

/// Every row a source or operation call may write, as text.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for table in [
        "instance_security_policy",
        "administrative_operation",
        "audit_event",
        "audit_chain_head",
        "trust_source",
        "egress_allowlist_entry",
        "consumed_assertion",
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

/// The `ten_a` source `id`, if any.
async fn source_row(pool: &PgPool, id: &str) -> Option<TrustSource> {
    match registry::get_trust_source(pool, "ten_a", id).await {
        Ok(source) => Some(source),
        Err(RegistryError::NotFound) => None,
        Err(err) => panic!("{err:?}"),
    }
}

/// An optional text as JSON.
fn text(value: Option<&String>) -> Value {
    value.map_or(Value::Null, |text| json!(text))
}

/// The fifteen mutable members as a plan stores them.
fn members(changes: &TrustSourceChanges) -> JsonObject {
    object(json!({
        "name": changes.name,
        "exact_issuer": changes.exact_issuer,
        "discovery_url": text(changes.discovery_url.as_ref()),
        "token_review_endpoint": text(changes.token_review_endpoint.as_ref()),
        "ca_bundle_ref": text(changes.ca_bundle_ref.as_ref()),
        "ca_fingerprint": text(changes.ca_fingerprint.as_ref()),
        "reviewer_credential_ref": text(changes.reviewer_credential_ref.as_ref()),
        "review_timeout_ms": changes.review_timeout_ms,
        "audiences": changes.audiences,
        "algorithms": changes.algorithms,
        "proof_bounds": Value::Object(changes.proof_bounds.clone()).to_string(),
        "assertion_profile": changes.assertion_profile.as_str(),
        "stale_revocation_acknowledged": changes.stale_revocation_acknowledged,
        "replay_mode": changes.replay_mode.as_str(),
        "status": changes.status.as_str(),
    }))
}

/// The plan a create request by `adm_trust` stores for `new`, written out
/// member by member.
fn create_plan(new: &NewTrustSource) -> JsonObject {
    let mut plan = object(json!({
        "requester_credential_id": "crd_adm_trust",
        "id": new.id,
        "tenant_id": new.tenant_id,
        "kind": new.kind.as_str(),
        "jwks_keyset_id": text(new.jwks_keyset_id.as_ref()),
        "cluster_id": text(new.cluster_id.as_ref()),
    }));
    plan.extend(members(&TrustSourceChanges {
        name: new.name.clone(),
        exact_issuer: new.exact_issuer.clone(),
        discovery_url: new.discovery_url.clone(),
        token_review_endpoint: new.token_review_endpoint.clone(),
        ca_bundle_ref: new.ca_bundle_ref.clone(),
        ca_fingerprint: new.ca_fingerprint.clone(),
        reviewer_credential_ref: new.reviewer_credential_ref.clone(),
        review_timeout_ms: new.review_timeout_ms,
        audiences: new.audiences.clone(),
        algorithms: new.algorithms.clone(),
        proof_bounds: new.proof_bounds.clone(),
        assertion_profile: new.assertion_profile,
        stale_revocation_acknowledged: new.stale_revocation_acknowledged,
        replay_mode: new.replay_mode,
        status: new.status,
    }));
    plan
}

/// The plan an update request by `adm_trust` stores for `changes` of the
/// source `id`, with `changed`.
fn update_plan(id: &str, changes: &TrustSourceChanges, changed: &[&str]) -> JsonObject {
    let mut plan = object(json!({
        "requester_credential_id": "crd_adm_trust",
        "source_id": id,
        "changed": changed,
    }));
    plan.extend(members(changes));
    plan
}

/// A pending source operation `id` of `kind` by `adm_trust` in `ten_a`
/// requested at `at(0)`, with `plan` and the digest of `digest_plan` (of
/// `plan` itself when `None`).
fn raw(
    id: &str,
    kind: &str,
    expected_revision: i64,
    plan: JsonObject,
    digest_plan: Option<&JsonObject>,
) -> NewAdministrativeOperation {
    let digest = DigestEnvelope {
        id,
        tenant_id: Some("ten_a"),
        actor_id: "adm_trust",
        kind,
        expected_revision,
        expires_at_us: micros(DAY),
        plan: digest_plan.unwrap_or(&plan),
    }
    .digest()
    .unwrap();
    NewAdministrativeOperation {
        id: id.into(),
        tenant_id: Some("ten_a".into()),
        actor_id: "adm_trust".into(),
        kind: kind.into(),
        request_digest: digest.as_bytes().to_vec(),
        expected_revision,
        immutable_plan: plan,
        expires_at: Some(expiry()),
        approves_operation_id: None,
        outcome: "pending".into(),
        audit_id: format!("evt_{id}"),
    }
}

/// Appends the operation's `administrative_operation.create` event and
/// inserts it, committed; returns its echo.
async fn insert_raw(pool: &PgPool, new: &NewAdministrativeOperation) -> ApprovalEcho {
    let mut transaction = pool.begin().await.unwrap();
    append_audit_event(
        &mut transaction,
        &NewAuditEvent {
            id: new.audit_id.clone(),
            tenant_id: new.tenant_id.clone(),
            timestamp: at(0),
            actor: AuditActor::Operator(new.actor_id.clone()),
            action: "administrative_operation.create".into(),
            object_id: new.id.clone(),
            previous_revision: None,
            new_revision: Some(1),
            outcome: "success".into(),
        },
    )
    .await
    .unwrap();
    insert_administrative_operation(&mut transaction, new)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    ApprovalEcho {
        request_digest: new.request_digest[..].try_into().unwrap(),
        expected_revision: new.expected_revision,
    }
}

/// Rewrites the plan of the operation `id` past the `0005` immutability
/// trigger, then enables the trigger again as the migrations do.
async fn rewrite_plan(pool: &PgPool, id: &str, plan: &JsonObject) {
    sqlx::raw_sql(
        "ALTER TABLE administrative_operation \
         DISABLE TRIGGER administrative_operation_immutable",
    )
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE administrative_operation SET immutable_plan = $2, revision = revision + 1 \
         WHERE id = $1",
    )
    .bind(id)
    .bind(sqlx::types::Json(plan))
    .execute(pool)
    .await
    .unwrap();
    sqlx::raw_sql(
        "ALTER TABLE administrative_operation \
         ENABLE ALWAYS TRIGGER administrative_operation_immutable",
    )
    .execute(pool)
    .await
    .unwrap();
}

/// Whether a `strength` lock of the row of `table` whose `id_column` is
/// `id` conflicts with a lock already held (`NOWAIT`, on another
/// connection).
async fn conflicts(pool: &PgPool, table: &str, id_column: &str, id: &str, strength: &str) -> bool {
    let mut other = pool.begin().await.unwrap();
    let result = sqlx::query(AssertSqlSafe(format!(
        "SELECT FROM {table} WHERE {id_column} = $1 {strength} NOWAIT"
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

async fn backend_pid(connection: &mut PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(connection)
        .await
        .unwrap()
}

/// A detached connection and its backend PID.
async fn connection(pool: &PgPool) -> (PgConnection, i32) {
    let mut connection = pool.acquire().await.unwrap().detach();
    let pid = backend_pid(&mut connection).await;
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

async fn finished<T>(task: JoinHandle<T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .expect("the task never finished")
        .unwrap()
}

/// An approval on its own connection, in a transaction committed either
/// way; returns the backend PID and the task.
async fn spawn_approve(
    pool: &PgPool,
    key: &'static str,
    prepared: PreparedApproval,
    echo: ApprovalEcho,
    clock: Arc<TestClock>,
) -> (i32, JoinHandle<Result<Applied, ApprovalError>>) {
    let (mut connection, pid) = connection(pool).await;
    let task = tokio::spawn(async move {
        let mut transaction = connection.begin().await.unwrap();
        let result = approve_in(&mut transaction, key, &prepared, &echo, &*clock).await;
        transaction.commit().await.unwrap();
        connection.close().await.unwrap();
        result
    });
    (pid, task)
}

/// A gated create of `new` by `key_trust` (acknowledged) on its own
/// connection, in a transaction committed either way.
async fn spawn_submit_create(
    pool: &PgPool,
    op: &'static str,
    new: NewTrustSource,
) -> (i32, JoinHandle<Submitted>) {
    let (mut connection, pid) = connection(pool).await;
    let task = tokio::spawn(async move {
        let event_id = format!("evt_{op}");
        let mut transaction = connection.begin().await.unwrap();
        let result = submit_create_source(
            &mut transaction,
            &submission("key_trust", op, &event_id, true),
            &new,
        )
        .await;
        transaction.commit().await.unwrap();
        connection.close().await.unwrap();
        result
    });
    (pid, task)
}

/// A consumed assertion of `src_1`, the `n`th of the test: its insert takes
/// the source row `FOR KEY SHARE`.
fn consumed(n: u8) -> NewConsumedAssertion {
    NewConsumedAssertion {
        tenant_id: "ten_a".into(),
        trust_source_id: "src_1".into(),
        replay_key_digest: vec![n; 32],
        digest_key_version: "dk_1".into(),
        consumed_at: at(0),
        retain_until: at(600_000_000),
    }
}

/// The replacement operator a restoration enrolls: `adm_new` with
/// `crd_new` (`key_new`) and `rb_new`, an instance `security_admin`.
const RESTORED_KEY: &str = "key_new";

/// A break-glass restoration, committed: the challenge `op_restore` issued
/// at `at(2)` for [`RESTORED_KEY`]'s operator, then restored at `at(3)`.
/// It revokes every operator credential still unrevoked. The returned challenge `M` is signed
/// with the test recovery key [`RECOVERY_SEED`], which bootstrap enrolled;
/// the plan's new key is [`NEW_RECOVERY_SEED`]'s.
async fn restore(pool: &PgPool) -> Restored {
    let state = get_recovery_state(pool).await.unwrap().unwrap();
    let new_key = recovery_key(&NEW_RECOVERY_SEED);
    let plan = object(json!({
        "instance_id": INSTANCE_ID,
        "recovery_key_epoch": state.recovery_key_epoch,
        "admin_id": "adm_new",
        "credential_id": "crd_new",
        "binding_id": "rb_new",
        "public_identity": RESTORED_KEY,
        "trust_anchor_ref": "deployment/operator-ca",
        "new_recovery_public_key": new_key.iter().map(|b| format!("{b:02x}")).collect::<String>(),
    }));
    let mut transaction = pool.begin().await.unwrap();
    let challenge = issue_recovery_challenge(
        &mut transaction,
        &IssueChallenge {
            operation_id: "op_restore",
            kind: OPERATOR_RESTORATION,
            immutable_plan: &plan,
            ttl: DEFAULT_CHALLENGE_TTL,
            now: at(2),
            audit_event_id: "evt_issue_restore",
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    let signature = SigningKey::from_bytes(&RECOVERY_SEED)
        .sign(&challenge.challenge)
        .to_bytes();
    let mut transaction = pool.begin().await.unwrap();
    let restored = restore_operator(
        &mut transaction,
        &SignedRecoveryResponse {
            operation_id: "op_restore",
            signature: &signature,
        },
        &RestoreRequest {
            audit_event_id: "evt_restore",
            rotation_audit_event_id: "evt_rotate",
            now: at(3),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    restored
}

/// The seed of the test recovery key that bootstrap enrolls.
const RECOVERY_SEED: [u8; 32] = [0x51; 32];

/// The seed of the key a restoration rotates to.
const NEW_RECOVERY_SEED: [u8; 32] = [0x52; 32];

/// The Ed25519 public key of `seed`.
fn recovery_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Every trust source write applies as the runtime role of
/// `docs/proposals/runtime-role-split.md` (section 4; PR 2b): a login
/// that inherits the test database's own runtime role, which holds only
/// the grants file's privileges. With the gate off, a create and an update apply at
/// once, and so do the bare trust writers of the tests; with it on, a
/// create and an update are pending (the operation row) until approved
/// (the approve operation, the write, the consumed operation), and a
/// cancel and a reject revoke one. Each locks the egress entry `FOR SHARE`,
/// the source `FOR NO KEY UPDATE` and the policy row, so a grants file
/// entry that lost one of the 15 `UPDATE` columns of `trust_source`, an
/// `UPDATE` column of `administrative_operation` or the column a lock needs
/// fails it with SQLSTATE 42501. The chain then verifies as the runtime
/// role too.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_source_write_applies_as_the_runtime_role() {
    let (mut db, pool) = seeded().await;
    let runtime = db.runtime_pool().await;
    let created = applied(
        submit_create(
            &runtime,
            "key_trust",
            "op_rt_1",
            true,
            &oidc("src_rt_1", DISCOVERY),
        )
        .await,
    );
    let updated = applied(
        submit_update(
            &runtime,
            "key_trust",
            "op_rt_2",
            true,
            (&created.id, created.revision),
            &renamed(&created, "rt-renamed"),
        )
        .await,
    );
    assert_eq!((updated.name.as_str(), updated.revision), ("rt-renamed", 2));
    let direct = direct_create(&runtime, &oidc("src_rt_2", DISCOVERY_2)).await;
    let direct = direct_update(
        &runtime,
        &direct.id,
        direct.revision,
        &renamed(&direct, "rt-direct"),
    )
    .await
    .unwrap();
    assert_eq!(direct.revision, 2);

    set_policy(&pool, true, false).await;
    let clock = TestClock::new(at(10));
    let op = pending(submit_create(&runtime, "key_trust", "op_rt_3", true, &k8s("src_rt_3")).await);
    let prepared = prepare(&runtime, "key_sec1", "op_rt_3").await.unwrap();
    let row = applied_source(approve(&runtime, "key_sec1", &prepared, &echo(&op), &*clock).await);
    assert_eq!(row.id, "src_rt_3");
    let op = pending(
        submit_update(
            &runtime,
            "key_trust",
            "op_rt_4",
            true,
            (&updated.id, updated.revision),
            &renamed(&updated, "rt-approved"),
        )
        .await,
    );
    let prepared = prepare(&runtime, "key_sec2", "op_rt_4").await.unwrap();
    let row = applied_source(approve(&runtime, "key_sec2", &prepared, &echo(&op), &*clock).await);
    assert_eq!((row.name.as_str(), row.revision), ("rt-approved", 3));
    for (cancel, key, op, outcome) in [
        (true, "key_trust", "op_rt_5", "cancelled"),
        (false, "key_sec1", "op_rt_6", "rejected"),
    ] {
        pending(
            submit_create(
                &runtime,
                "key_trust",
                op,
                true,
                &uploaded(&format!("src_{op}")),
            )
            .await,
        );
        revoke(&runtime, cancel, key, TEN_A, op).await.unwrap();
        assert_eq!(operation(&pool, op).await.outcome, outcome);
    }
    assert_eq!(operation(&pool, "op_rt_3").await.outcome, "applied");
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// A break-glass restoration applies as the runtime role (section 4;
/// PR 2b): the challenge issue (an operation row), and the restore, which
/// locks the recovery state and the credentials `FOR NO KEY UPDATE`,
/// consumes the challenge, revokes every credential, rotates the recovery
/// key, enrolls the new operator and marks the challenge restored. A
/// grants file entry that lost an `UPDATE` column of `recovery_state`,
/// `admin_credential` or `administrative_operation` that it sets fails it
/// with SQLSTATE 42501. The chain then verifies as the runtime role too.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_restoration_applies_as_the_runtime_role() {
    let (mut db, pool) = seeded().await;
    let runtime = db.runtime_pool().await;
    let before = get_recovery_state(&pool).await.unwrap().unwrap();
    restore(&runtime).await;
    let after = get_recovery_state(&pool).await.unwrap().unwrap();
    assert_eq!(after.recovery_key_epoch, before.recovery_key_epoch + 1);
    assert_eq!(
        after.recovery_public_key.as_slice(),
        recovery_key(&NEW_RECOVERY_SEED).as_slice()
    );
    let unrevoked: Vec<String> =
        sqlx::query_scalar("SELECT id FROM admin_credential WHERE revoked_at IS NULL ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(unrevoked, ["crd_new"]);
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// A gated create is a pending operation until a distinct
/// `security_admin` approves it: the request writes its
/// `administrative_operation.create` event and the operation, whose plan
/// holds every member of the source (public fields only: secret
/// references, never secrets); no source. The approval writes the approve
/// event, the approve operation in the target's tenant (M31), the source
/// and its event at the one clock sample, and consumes the operation.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_gated_create_is_pending_until_a_second_approver_applies_it() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, false).await;
    let new = oidc("src_1", DISCOVERY);
    let before = snapshot(&pool).await;
    refused(
        submit_create(&pool, "key_trust", "op_1", false, &new).await,
        "WideningNotAcknowledged",
    );
    assert_eq!(snapshot(&pool).await, before);

    let op = pending(submit_create(&pool, "key_trust", "op_1", true, &new).await);
    assert_eq!(op.id, "op_1");
    assert_eq!(op.kind, OperationKind::TrustSourceCreate);
    assert_eq!((op.expected_revision, op.expires_at), (0, expiry()));
    assert_eq!(source_row(&pool, "src_1").await, None);
    let stored_op = operation(&pool, "op_1").await;
    assert_eq!(stored_op.immutable_plan, create_plan(&new));
    assert_eq!(
        stored_op.immutable_plan["proof_bounds"],
        json!(r#"{"max_lifetime_seconds":600}"#)
    );
    assert_eq!(
        (
            stored_op.tenant_id.as_deref(),
            stored_op.actor_id.as_str(),
            stored_op.kind.as_str(),
            stored_op.outcome.as_str(),
        ),
        (Some("ten_a"), "adm_trust", CREATE, "pending")
    );
    let digest = DigestEnvelope {
        id: "op_1",
        tenant_id: Some("ten_a"),
        actor_id: "adm_trust",
        kind: CREATE,
        expected_revision: 0,
        expires_at_us: micros(DAY),
        plan: &stored_op.immutable_plan,
    }
    .digest()
    .unwrap();
    assert_eq!(digest, op.request_digest);
    assert_eq!(stored_op.request_digest, digest.as_bytes());

    // Only an instance `security_admin` other than the requester, on the
    // operation's tenant path.
    for scope in [INSTANCE, TEN_B] {
        refused(
            prepare_approval(&pool, "key_sec1", scope, "op_1", ALLOWED, at(1)).await,
            "NotFound",
        );
    }
    for key in ["key_trust", "key_other"] {
        refused(prepare(&pool, key, "op_1").await, "Unauthorized");
    }
    let prepared = prepare(&pool, "key_sec1", "op_1").await.unwrap();
    assert_eq!(prepared.kind(), OperationKind::TrustSourceCreate);
    let clock = TestClock::new(at(10));
    let row = applied_source(approve(&pool, "key_sec1", &prepared, &echo(&op), &*clock).await);
    assert_eq!(clock.samples(), 1);
    assert_eq!(
        row,
        TrustSource {
            id: new.id.clone(),
            tenant_id: new.tenant_id.clone(),
            name: new.name.clone(),
            kind: new.kind,
            exact_issuer: new.exact_issuer.clone(),
            discovery_url: new.discovery_url.clone(),
            jwks_keyset_id: None,
            cluster_id: None,
            token_review_endpoint: None,
            ca_bundle_ref: None,
            ca_fingerprint: None,
            reviewer_credential_ref: None,
            review_timeout_ms: None,
            audiences: new.audiences.clone(),
            algorithms: new.algorithms.clone(),
            proof_bounds: new.proof_bounds.clone(),
            assertion_profile: new.assertion_profile,
            stale_revocation_acknowledged: None,
            replay_mode: new.replay_mode,
            status: Status::Enabled,
            revision: 1,
        }
    );
    assert_eq!(source_row(&pool, "src_1").await, Some(row));
    assert_eq!(
        events(&pool).await,
        [
            event(
                "evt_op_1",
                "adm_trust",
                "administrative_operation.create",
                "op_1",
                None,
                Some(1),
                "success",
                0
            ),
            event(
                "evt_appr_op_1_key_sec1",
                "adm_sec1",
                "administrative_operation.approve",
                "op_1",
                Some(1),
                Some(2),
                "success",
                10
            ),
            event(
                "evt_write_op_1_key_sec1",
                "adm_trust",
                "trust_source.create",
                "src_1",
                None,
                Some(1),
                "success",
                10
            ),
        ]
    );
    let consumed = operation(&pool, "op_1").await;
    assert_eq!(
        (
            consumed.consumed_at,
            consumed.outcome.as_str(),
            consumed.revision
        ),
        (Some(stored(10)), "applied", 2)
    );
    // The approve operation is in the target's tenant (M31; the 0005 guard
    // requires it of an approval).
    let approval = operation(&pool, "appr_op_1_key_sec1").await;
    assert_eq!(
        (
            approval.tenant_id.as_deref(),
            approval.actor_id.as_str(),
            approval.kind.as_str(),
            approval.approves_operation_id.as_deref(),
            approval.request_digest.as_slice(),
            approval.expected_revision,
            approval.outcome.as_str(),
        ),
        (
            Some("ten_a"),
            "adm_sec1",
            "approve",
            Some("op_1"),
            digest.as_bytes().as_slice(),
            0,
            "success"
        )
    );
    refused(
        prepare(&pool, "key_sec2", "op_1").await,
        "NotApprovable(Consumed)",
    );

    // A TokenReview source: its plan holds the secret references, the
    // cluster and the timeout, never a secret.
    let new = k8s("src_k");
    let op = pending(submit_create(&pool, "key_trust", "op_k", true, &new).await);
    let plan = operation(&pool, "op_k").await.immutable_plan;
    assert_eq!(plan, create_plan(&new));
    assert_eq!(
        (
            &plan["cluster_id"],
            &plan["ca_bundle_ref"],
            &plan["reviewer_credential_ref"],
            &plan["review_timeout_ms"],
        ),
        (
            &json!("cluster_src_k"),
            &json!("ca_k3s"),
            &json!("reviewer_k3s"),
            &json!(5000)
        )
    );
    let prepared = prepare(&pool, "key_sec2", "op_k").await.unwrap();
    let row = applied_source(approve(&pool, "key_sec2", &prepared, &echo(&op), &*clock).await);
    assert_eq!(
        (
            row.cluster_id.as_deref(),
            row.token_review_endpoint.as_deref()
        ),
        (Some("cluster_src_k"), Some(TOKEN_REVIEW))
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A gated update is pending with a plan of the source, its changes and
/// the names of the members they change; its approval runs the update at
/// the operation's expected revision, and the approve operation is in the
/// target's tenant (M31). A direct update of the target meanwhile makes it
/// stale, and nothing is written. An enable of a disabled source, a
/// re-enable, is gated the same way.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_gated_update_and_re_enable_are_pending_until_approved() {
    let (db, pool) = seeded().await;
    let source = direct_create(&pool, &oidc("src_1", DISCOVERY)).await;
    set_policy(&pool, true, false).await;
    let clock = TestClock::new(at(10));

    let mut update = renamed(&source, "renamed");
    update.discovery_url = Some(DISCOVERY_2.into());
    update.proof_bounds = object(json!({"max_lifetime_seconds": 600}));
    let op = pending(submit_update(&pool, "key_trust", "op_1", true, ("src_1", 1), &update).await);
    assert_eq!(
        (op.kind, op.expected_revision),
        (OperationKind::TrustSourceUpdate, 1)
    );
    let stored_op = operation(&pool, "op_1").await;
    // The key order of the proof bounds is no change.
    assert_eq!(
        stored_op.immutable_plan,
        update_plan("src_1", &update, &["discovery_url", "name"])
    );
    assert_eq!(
        (stored_op.kind.as_str(), stored_op.expected_revision),
        (UPDATE, 1)
    );
    assert_eq!(source_row(&pool, "src_1").await.unwrap(), source);
    let prepared = prepare(&pool, "key_sec1", "op_1").await.unwrap();
    assert_eq!(prepared.kind(), OperationKind::TrustSourceUpdate);
    let row = applied_source(approve(&pool, "key_sec1", &prepared, &echo(&op), &*clock).await);
    assert_eq!(
        (
            row.name.as_str(),
            row.discovery_url.as_deref(),
            row.revision
        ),
        ("renamed", Some(DISCOVERY_2), 2)
    );
    assert_eq!(
        last_event(&pool).await,
        event(
            "evt_write_op_1_key_sec1",
            "adm_trust",
            "trust_source.update",
            "src_1",
            Some(1),
            Some(2),
            "success",
            10
        )
    );
    assert_eq!(
        operation(&pool, "appr_op_1_key_sec1")
            .await
            .tenant_id
            .as_deref(),
        Some("ten_a")
    );

    // A re-enable: the source disabled (not widening, applied at once),
    // then enabled through the gate.
    let disabled = applied(
        submit_update(
            &pool,
            "key_trust",
            "op_2",
            false,
            ("src_1", 2),
            &with_status(&row, Status::Disabled),
        )
        .await,
    );
    let enable = with_status(&disabled, Status::Enabled);
    let op = pending(submit_update(&pool, "key_trust", "op_3", true, ("src_1", 3), &enable).await);
    assert_eq!(
        operation(&pool, "op_3").await.immutable_plan,
        update_plan("src_1", &enable, &["status"])
    );
    let prepared = prepare(&pool, "key_sec1", "op_3").await.unwrap();
    let row = applied_source(approve(&pool, "key_sec1", &prepared, &echo(&op), &*clock).await);
    assert_eq!((row.status, row.revision), (Status::Enabled, 4));

    // A direct update of the target meanwhile: the approval is stale.
    let op = pending(
        submit_update(
            &pool,
            "key_trust",
            "op_4",
            true,
            ("src_1", 4),
            &renamed(&row, "again"),
        )
        .await,
    );
    let prepared = prepare(&pool, "key_sec1", "op_4").await.unwrap();
    direct_update(&pool, "src_1", 4, &with_status(&row, Status::Disabled))
        .await
        .unwrap();
    let before = snapshot(&pool).await;
    refused(
        approve(&pool, "key_sec1", &prepared, &echo(&op), &*clock).await,
        "Source(Registry(StaleRevision))",
    );
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(operation(&pool, "op_4").await.outcome, "pending");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The server decides the class of an update from the stored row (Q2): a
/// disable that changes nothing else is not widening and lands at once with
/// outcome `success`, without the acknowledgement, whatever the policy,
/// and writes no operation; a disable of a disabled source with nothing
/// else changed too. A disable that also changes another member, an
/// enable, a re-enable and a write that changes nothing on an enabled
/// source are widening: without the acknowledgement they are
/// `WideningNotAcknowledged`, whatever the caller meant.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_disable_only_update_is_not_widening_and_lands_at_once() {
    let (db, pool) = seeded().await;
    let mut source = direct_create(&pool, &oidc("src_1", DISCOVERY)).await;
    let mut n = 0;
    for (widening, single_actor) in [(true, false), (true, true), (false, false)] {
        set_policy(&pool, widening, single_actor).await;
        for key in ["key_trust", "key_both"] {
            let case = format!("{widening} {single_actor} {key}");
            // Widening, refused without the acknowledgement.
            let mut disable_and_rename = renamed(&source, "renamed");
            disable_and_rename.status = Status::Disabled;
            let mut disable_and_move = with_status(&source, Status::Disabled);
            disable_and_move.discovery_url = Some(DISCOVERY_2.into());
            let before = snapshot(&pool).await;
            for widening_update in [
                disable_and_rename,
                disable_and_move,
                changes(&source),
                TrustSourceChanges {
                    proof_bounds: object(json!({"max_ttl_s": 600.5, "skew": 1.5})),
                    status: Status::Disabled,
                    ..changes(&source)
                },
            ] {
                refused(
                    submit_update(
                        &pool,
                        key,
                        "op_x",
                        false,
                        ("src_1", source.revision),
                        &widening_update,
                    )
                    .await,
                    "WideningNotAcknowledged",
                );
            }
            assert_eq!(snapshot(&pool).await, before, "{case}");
            // The disable lands at once, unacknowledged, outcome `success`.
            n += 1;
            let op = format!("op_{n}");
            let disabled = applied(
                submit_update(
                    &pool,
                    key,
                    &op,
                    false,
                    ("src_1", source.revision),
                    &with_status(&source, Status::Disabled),
                )
                .await,
            );
            assert_eq!(disabled.status, Status::Disabled, "{case}");
            assert_eq!(disabled.revision, source.revision + 1, "{case}");
            let admin = if key == "key_trust" {
                "adm_trust"
            } else {
                "adm_both"
            };
            assert_eq!(
                last_event(&pool).await,
                event(
                    &format!("evt_{op}"),
                    admin,
                    "trust_source.update",
                    "src_1",
                    Some(source.revision),
                    Some(disabled.revision),
                    "success",
                    0
                ),
                "{case}"
            );
            // A disable of the disabled source: disable-only too.
            n += 1;
            let op = format!("op_{n}");
            let again = applied(
                submit_update(
                    &pool,
                    key,
                    &op,
                    false,
                    ("src_1", disabled.revision),
                    &changes(&disabled),
                )
                .await,
            );
            assert_eq!(last_event(&pool).await.7, "success", "{case}");
            // An enable is widening.
            refused(
                submit_update(
                    &pool,
                    key,
                    "op_x",
                    false,
                    ("src_1", again.revision),
                    &with_status(&again, Status::Enabled),
                )
                .await,
                "WideningNotAcknowledged",
            );
            source = direct_update(
                &pool,
                "src_1",
                again.revision,
                &with_status(&again, Status::Enabled),
            )
            .await
            .unwrap();
        }
    }
    let operations: i64 = sqlx::query_scalar("SELECT count(*) FROM administrative_operation")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(operations, 0);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The mode follows the policy row and the requester's roles (section 1),
/// for a create, enabled or disabled, a widening update and a re-enable:
/// `widening_second_approver` off applies it at once with outcome
/// `success_widening` whatever `single_actor_mode` is (D23); on,
/// `single_actor_mode` on and a requester who also holds instance
/// `security_admin` apply it with `success_single_actor` (Q4); otherwise
/// it goes pending and writes no source.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_mode_follows_the_policy_and_the_requesters_roles() {
    let (db, pool) = seeded().await;
    let mut n = 0;
    for (widening, single_actor) in [(false, false), (false, true), (true, false), (true, true)] {
        set_policy(&pool, widening, single_actor).await;
        for key in ["key_trust", "key_both"] {
            let expected = if !widening {
                Some("success_widening")
            } else if single_actor && key == "key_both" {
                Some("success_single_actor")
            } else {
                None
            };
            for kind in ["create_enabled", "create_disabled", "update", "enable"] {
                n += 1;
                let id = format!("src_{n}");
                let op = format!("op_{n}");
                let case = format!("{widening} {single_actor} {key} {kind}");
                let mut new = uploaded(&id);
                let target = match kind {
                    "create_disabled" => {
                        new.status = Status::Disabled;
                        None
                    }
                    "update" => Some(direct_create(&pool, &new).await),
                    "enable" => {
                        new.status = Status::Disabled;
                        Some(direct_create(&pool, &new).await)
                    }
                    _ => None,
                };
                let result = |ack| {
                    let (pool, op, new, target) = (&pool, &op, &new, &target);
                    async move {
                        match target {
                            None => submit_create(pool, key, op, ack, new).await,
                            Some(source) => {
                                let update = if source.status == Status::Disabled {
                                    with_status(source, Status::Enabled)
                                } else {
                                    renamed(source, "renamed-source")
                                };
                                let target = (source.id.as_str(), 1);
                                submit_update(pool, key, op, ack, target, &update).await
                            }
                        }
                    }
                };
                let before = snapshot(&pool).await;
                refused(result(false).await, "WideningNotAcknowledged");
                assert_eq!(snapshot(&pool).await, before, "{case}");
                let outcome = result(true).await;
                match expected {
                    Some(expected) => {
                        let row = applied(outcome);
                        assert_eq!(row.id, id, "{case}");
                        let last = last_event(&pool).await;
                        // The request's event at the request's `now`.
                        assert_eq!(
                            (last.0.as_str(), last.7.as_str(), last.8),
                            (format!("evt_{op}").as_str(), expected, micros(0)),
                            "{case}"
                        );
                    }
                    None => {
                        let pending = pending(outcome);
                        assert_eq!(pending.id, op, "{case}");
                        assert_eq!(last_event(&pool).await.7, "success", "{case}");
                        assert_eq!(source_row(&pool, &id).await, target, "{case}");
                    }
                }
                // Every renamed source frees the name.
                if let Some(row) = source_row(&pool, &id).await
                    && row.name == "renamed-source"
                {
                    let back = renamed(&row, &format!("source-{id}"));
                    direct_update(&pool, &id, row.revision, &back)
                        .await
                        .unwrap();
                }
            }
        }
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Only a `trust_admin` of the source's tenant requests: an instance
/// `security_admin` without that role is refused, with `single_actor_mode`
/// on too, and learns nothing of the source, not even whether it exists;
/// the requester's identity and credential must be enabled and unrevoked.
/// While a request runs, its operator rows (the instance binding included),
/// the policy row (`FOR SHARE`, a disable-only update included), the
/// source row (`FOR NO KEY UPDATE`) and the entry (`FOR SHARE`) are held.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn only_a_trust_admin_of_the_tenant_requests() {
    let (db, pool) = seeded().await;
    let source = direct_create(&pool, &oidc("src_0", DISCOVERY)).await;
    let new = oidc("src_1", DISCOVERY);
    for (widening, single_actor) in [(true, false), (true, true), (false, false)] {
        set_policy(&pool, widening, single_actor).await;
        let before = snapshot(&pool).await;
        for key in ["key_sec1", "key_tb", "spki-sha256:unknown"] {
            for ack in [true, false] {
                refused(
                    submit_create(&pool, key, "op_x", ack, &new).await,
                    "Unauthorized",
                );
                for (target, update) in [
                    (("src_0", 1), renamed(&source, "x")),
                    (("src_0", 1), with_status(&source, Status::Disabled)),
                    (("src_0", 9), renamed(&source, "x")),
                    (("src_none", 1), renamed(&source, "x")),
                ] {
                    refused(
                        submit_update(&pool, key, "op_x", ack, target, &update).await,
                        "Unauthorized",
                    );
                }
            }
        }
        assert_eq!(snapshot(&pool).await, before);
    }
    set_policy(&pool, true, false).await;
    credential(&pool, "crd_adm_other_b", "adm_other", "key_other_b").await;
    sqlx::query("UPDATE admin_credential SET status = 'disabled' WHERE id = 'crd_adm_other'")
        .execute(&pool)
        .await
        .unwrap();
    registry::test_support::revoke_admin_credential(&pool, "crd_adm_other_b", at(2))
        .await
        .unwrap();
    registry::test_support::disable_admin_identity(&pool, "adm_both")
        .await
        .unwrap();
    let before = snapshot(&pool).await;
    for key in ["key_other", "key_other_b", "key_both"] {
        refused(
            submit_create(&pool, key, "op_x", true, &new).await,
            "Unauthorized",
        );
        refused(
            submit_update(
                &pool,
                key,
                "op_x",
                false,
                ("src_0", 1),
                &with_status(&source, Status::Disabled),
            )
            .await,
            "Unauthorized",
        );
    }
    assert_eq!(snapshot(&pool).await, before);

    // The locks of a pending update, held until its transaction ends.
    let mut moved = renamed(&source, "moved");
    moved.discovery_url = Some(DISCOVERY_2.into());
    for (update, pending) in [
        (moved, true),
        (with_status(&source, Status::Disabled), false),
    ] {
        let mut tx = pool.begin().await.unwrap();
        let held = submit_update_source(
            &mut tx,
            &submission("key_trust", "op_1", "evt_op_1", true),
            "ten_a",
            "src_0",
            1,
            &update,
        )
        .await;
        assert_eq!(matches!(held, Ok(Gated::Pending(_))), pending, "{held:?}");
        for (table, id) in [
            ("admin_identity", "adm_trust"),
            ("admin_credential", "crd_adm_trust"),
            ("admin_role_binding", "rb_trust"),
        ] {
            assert!(
                conflicts(&pool, table, "id", id, "FOR UPDATE").await,
                "{id}"
            );
            assert!(
                !conflicts(&pool, table, "id", id, "FOR SHARE").await,
                "{id}"
            );
        }
        for strength in ["FOR NO KEY UPDATE", "FOR SHARE"] {
            assert_eq!(
                conflicts(
                    &pool,
                    "instance_security_policy",
                    "instance_id",
                    INSTANCE_ID,
                    strength
                )
                .await,
                strength == "FOR NO KEY UPDATE",
                "{strength}"
            );
        }
        // The source row: FOR NO KEY UPDATE while pending (it blocks no
        // reference), FOR UPDATE once the compare-and-set ran.
        assert!(conflicts(&pool, "trust_source", "id", "src_0", "FOR SHARE").await);
        assert_eq!(
            conflicts(&pool, "trust_source", "id", "src_0", "FOR KEY SHARE").await,
            !pending
        );
        // The changed destination's entry, FOR SHARE.
        assert_eq!(
            conflicts(
                &pool,
                "egress_allowlist_entry",
                "id",
                "egr_disc_2",
                "FOR NO KEY UPDATE"
            )
            .await,
            pending
        );
        assert!(
            !conflicts(
                &pool,
                "egress_allowlist_entry",
                "id",
                "egr_disc_2",
                "FOR SHARE"
            )
            .await
        );
        tx.rollback().await.unwrap();
    }
    // A pending create holds its entry FOR SHARE too.
    let mut tx = pool.begin().await.unwrap();
    let held = submit_create_source(
        &mut tx,
        &submission("key_trust", "op_1", "evt_op_1", true),
        &new,
    )
    .await;
    assert!(matches!(held, Ok(Gated::Pending(_))), "{held:?}");
    assert!(
        conflicts(
            &pool,
            "egress_allowlist_entry",
            "id",
            "egr_disc",
            "FOR NO KEY UPDATE"
        )
        .await
    );
    tx.rollback().await.unwrap();
    db.drop([pool]).await;
}

/// The gate's refusals come in the request's order. A create: D27 before
/// any statement (so before the requester), the isolation, the requester,
/// the flag, then the policy row (missing before bootstrap:
/// `PolicyUnavailable`, D18). An update: the requester, the source and its
/// revision, the flag, then the policy row; a disable-only update needs no
/// policy row. Each refusal writes nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_gates_refusals_come_in_order() {
    let (db, pool) = seeded_with(false).await;
    let source = direct_create(&pool, &oidc("src_0", DISCOVERY)).await;
    let new = oidc("src_1", DISCOVERY);
    let before = snapshot(&pool).await;
    let empty_name = NewTrustSource {
        name: String::new(),
        ..new.clone()
    };
    refused(
        submit_create(&pool, "key_sec1", "op_1", false, &empty_name).await,
        "Registry(Invariant { kind: Check, constraint: Some(\"trust_source_name_check\") })",
    );
    refused(
        submit_create(&pool, "key_sec1", "op_1", false, &new).await,
        "Unauthorized",
    );
    refused(
        submit_create(&pool, "key_trust", "op_1", false, &new).await,
        "WideningNotAcknowledged",
    );
    refused(
        submit_create(&pool, "key_trust", "op_1", true, &new).await,
        "PolicyUnavailable",
    );
    let rename = renamed(&source, "renamed");
    refused(
        submit_update(&pool, "key_sec1", "op_1", false, ("src_none", 9), &rename).await,
        "Unauthorized",
    );
    refused(
        submit_update(&pool, "key_trust", "op_1", false, ("src_none", 9), &rename).await,
        "Registry(NotFound)",
    );
    refused(
        submit_update(&pool, "key_trust", "op_1", false, ("src_0", 9), &rename).await,
        "Registry(StaleRevision)",
    );
    refused(
        submit_update(&pool, "key_trust", "op_1", false, ("src_0", 1), &rename).await,
        "WideningNotAcknowledged",
    );
    refused(
        submit_update(&pool, "key_trust", "op_1", true, ("src_0", 1), &rename).await,
        "PolicyUnavailable",
    );
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await
        .unwrap();
    let result = submit_update_source(
        &mut tx,
        &submission("key_sec1", "op_1", "evt_op_1", false),
        "ten_a",
        "src_none",
        9,
        &rename,
    )
    .await;
    refused(result, "UnsupportedIsolation");
    let result = submit_create_source(
        &mut tx,
        &submission("key_sec1", "op_1", "evt_op_1", false),
        &new,
    )
    .await;
    refused(result, "UnsupportedIsolation");
    tx.commit().await.unwrap();
    assert_eq!(snapshot(&pool).await, before);
    // A disable-only update needs no policy row.
    let disabled = applied(
        submit_update(
            &pool,
            "key_trust",
            "op_2",
            false,
            ("src_0", 1),
            &with_status(&source, Status::Disabled),
        )
        .await,
    );
    assert_eq!(disabled.status, Status::Disabled);
    assert_eq!(last_event(&pool).await.7, "success");
    db.drop([pool]).await;
}

/// D27: a request refuses the plainly typed constraints before any
/// statement, as the database refuses them at the direct write, so an
/// unauthorized caller gets the same refusal; nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_request_refuses_the_typed_constraints_as_the_database_does() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, false).await;
    let source = direct_create(&pool, &k8s("src_0")).await;
    type Change = fn(&mut NewTrustSource);
    let cases: [Change; 14] = [
        |n| n.id.clear(),
        |n| n.name.clear(),
        |n| n.exact_issuer.clear(),
        |n| n.cluster_id = Some(String::new()),
        |n| n.ca_bundle_ref = Some(String::new()),
        |n| n.ca_fingerprint = Some(String::new()),
        |n| n.reviewer_credential_ref = Some(String::new()),
        |n| n.review_timeout_ms = Some(0),
        |n| n.audiences.clear(),
        |n| n.audiences.push(String::new()),
        |n| n.stale_revocation_acknowledged = Some(false),
        |n| {
            n.name.clear();
            n.audiences.clear();
        },
        |n| {
            n.name.clear();
            n.audiences.push(String::new());
        },
        |n| {
            n.review_timeout_ms = Some(-1);
            n.stale_revocation_acknowledged = Some(false);
        },
    ];
    let before = snapshot(&pool).await;
    for (index, change) in cases.into_iter().enumerate() {
        let mut new = k8s("src_1");
        change(&mut new);
        let mut tx = pool.begin().await.unwrap();
        let direct = create_source(&mut tx, "key_trust", &new, &audit("evt_d"))
            .await
            .map(|_| ());
        tx.rollback().await.unwrap();
        let expected = format!("{:?}", direct.expect_err("the database refuses it"));
        for key in ["key_trust", "key_sec1"] {
            refused(
                submit_create(&pool, key, "op_x", true, &new).await,
                &expected,
            );
        }
        // The same on an update, where the member is mutable.
        if index != 0 && index != 3 {
            let mut changes = changes(&source);
            let mut as_new = k8s("src_0");
            change(&mut as_new);
            changes.name = as_new.name;
            changes.exact_issuer = as_new.exact_issuer;
            changes.ca_bundle_ref = as_new.ca_bundle_ref;
            changes.ca_fingerprint = as_new.ca_fingerprint;
            changes.reviewer_credential_ref = as_new.reviewer_credential_ref;
            changes.review_timeout_ms = as_new.review_timeout_ms;
            changes.audiences = as_new.audiences;
            changes.stale_revocation_acknowledged = as_new.stale_revocation_acknowledged;
            let direct = direct_update(&pool, "src_0", 1, &changes).await.map(|_| ());
            let expected = format!("{:?}", direct.expect_err("the database refuses it"));
            for key in ["key_trust", "key_sec1"] {
                refused(
                    submit_update(&pool, key, "op_x", true, ("src_0", 1), &changes).await,
                    &expected,
                );
            }
        }
    }
    // An algorithm list on a TokenReview source: the database's own order.
    let mut new = k8s("src_1");
    new.algorithms = Some(Vec::new());
    let mut tx = pool.begin().await.unwrap();
    let direct = create_source(&mut tx, "key_trust", &new, &audit("evt_d")).await;
    tx.rollback().await.unwrap();
    refused(
        submit_create(&pool, "key_trust", "op_x", true, &new).await,
        &format!("{:?}", direct.unwrap_err()),
    );
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// Canonical-form destinations: a destination the syntax rules refuse is
/// refused at the request even when an enabled entry lists exactly its
/// text (which the `0011` guard would accept), before any statement for a
/// create and once the stored row says it changed for an update; and at
/// the approval of a plan that holds one. Nothing is written; no error
/// names the destination.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn destinations_must_be_in_canonical_form() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, false).await;
    let source = direct_create(&pool, &oidc("src_0", DISCOVERY)).await;
    let before = snapshot(&pool).await;
    let invalid = "InvalidDestination { member: \"discovery_url\" }";
    for key in ["key_trust", "key_sec1"] {
        refused(
            submit_create(&pool, key, "op_x", true, &oidc("src_1", NON_CANONICAL)).await,
            invalid,
        );
    }
    let mut moved = changes(&source);
    moved.discovery_url = Some(NON_CANONICAL.into());
    refused(
        submit_update(&pool, "key_trust", "op_x", true, ("src_0", 1), &moved).await,
        invalid,
    );
    // An unauthorized update learns nothing, not even this.
    refused(
        submit_update(&pool, "key_sec1", "op_x", true, ("src_0", 1), &moved).await,
        "Unauthorized",
    );
    assert_eq!(snapshot(&pool).await, before);

    // At the approval: plans the request would never have written.
    let clock = TestClock::new(at(10));
    for (id, kind, expected_revision, plan) in [
        (
            "op_c",
            CREATE,
            0,
            create_plan(&oidc("src_1", NON_CANONICAL)),
        ),
        (
            "op_u",
            UPDATE,
            1,
            update_plan("src_0", &moved, &["discovery_url"]),
        ),
    ] {
        let echo = insert_raw(&pool, &raw(id, kind, expected_revision, plan, None)).await;
        let prepared = prepare(&pool, "key_sec1", id).await.unwrap();
        let before = snapshot(&pool).await;
        let result = approve(&pool, "key_sec1", &prepared, &echo, &*clock).await;
        refused(result, &format!("Source({invalid})"));
        assert_eq!(snapshot(&pool).await, before, "{id}");
    }
    assert_eq!(clock.samples(), 0);
    assert_eq!(source_row(&pool, "src_1").await, None);
    db.drop([pool]).await;
}

/// The refusal of an algorithm name outside the known set: the member,
/// never the name.
const UNKNOWN_ALGORITHM: &str = "AlgorithmName { member: \"algorithms\", reason: Unknown }";

/// The JWS names the service knows (`jwk::KNOWN_ALGORITHMS`; provisional,
/// OQ-TP-3).
const KNOWN_NAMES: [&str; 6] = ["RS256", "PS256", "ES256", "ES384", "ES512", "EdDSA"];

/// `names` as an `algorithms` list.
fn algorithms(names: &[&str]) -> Option<Vec<String>> {
    Some(names.iter().map(|&name| name.into()).collect())
}

/// The status and code of a wire error.
fn wire(err: &AdminHttpError) -> (u16, &'static str) {
    (err.status().as_u16(), err.code().as_str())
}

/// `result` is the refusal of an unknown algorithm name, 400
/// `invalid_request` on the wire: the requester submitted the name.
#[track_caller]
fn refused_unknown<T: Debug>(result: Result<T, SourceWriteError>, case: &str) {
    let err = result.expect_err(case);
    assert_eq!(format!("{err:?}"), UNKNOWN_ALGORITHM, "{case}");
    assert_eq!(
        wire(&from_source_write(&err)),
        (400, "invalid_request"),
        "{case}"
    );
}

/// Algorithm names (slice 0 of
/// `docs/proposals/signature-algorithm-policy.md`, F1; ADR-005 item 8): a
/// create that names an algorithm outside the known JWS names (`none`, a
/// symmetric `HS256`, another spelling of a known name) is refused before
/// any statement, direct or requested, by an authorized requester or not,
/// whatever the mode, naming the member only; nothing is written. Every
/// known name is accepted, alone and together.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_refuses_an_unknown_algorithm_name() {
    let (db, pool) = seeded().await;
    let unknown: [&[&str]; 7] = [
        &["none"],
        &["HS256"],
        &["RS256", "HS256"],
        &["es256"],
        &["EdDSA", "Ed25519"],
        &["RS256 "],
        &["ES256", "None"],
    ];
    for (widening, single_actor) in [(true, false), (true, true), (false, false)] {
        set_policy(&pool, widening, single_actor).await;
        let before = snapshot(&pool).await;
        for names in unknown {
            for template in [oidc("src_1", DISCOVERY), uploaded("src_1")] {
                let new = NewTrustSource {
                    algorithms: algorithms(names),
                    ..template
                };
                let case = format!("{widening} {single_actor} {names:?} {:?}", new.kind);
                let mut tx = pool.begin().await.unwrap();
                let direct = create_source(&mut tx, "key_trust", &new, &audit("evt_d")).await;
                tx.rollback().await.unwrap();
                refused_unknown(direct, &case);
                for key in ["key_trust", "key_both", "key_sec1"] {
                    refused_unknown(submit_create(&pool, key, "op_x", true, &new).await, &case);
                }
            }
        }
        assert_eq!(snapshot(&pool).await, before);
    }
    // The policy is (false, false) now: a create applies at once.
    for (index, name) in KNOWN_NAMES.into_iter().enumerate() {
        let new = NewTrustSource {
            algorithms: algorithms(&[name]),
            ..oidc(&format!("src_k{index}"), DISCOVERY)
        };
        assert_eq!(direct_create(&pool, &new).await.algorithms, new.algorithms);
    }
    let all = NewTrustSource {
        algorithms: algorithms(&KNOWN_NAMES),
        ..uploaded("src_all")
    };
    let created = applied(submit_create(&pool, "key_trust", "op_all", true, &all).await);
    assert_eq!(created.algorithms, all.algorithms);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// An update is checked only for the names it adds to the stored list
/// (F6; the proposal's "Per trust source kind"): an added unknown name is
/// refused once the stored row is read, direct or requested, pending or
/// applied at once, a disable that also adds one included, and nothing is
/// written. A name the stored row already holds is never refused, also an
/// unknown one stored before the check (here by the bare registry
/// writer): a disable-only update, a re-enable and its approval, a rename,
/// an update that adds a known name beside it or reorders the list all
/// apply. A name dropped and then added again is added.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_update_refuses_only_an_added_unknown_algorithm_name() {
    let (db, pool) = seeded().await;
    let source = direct_create(&pool, &oidc("src_1", DISCOVERY)).await;
    assert_eq!(source.algorithms, algorithms(&["RS256"]));
    let legacy = registry::test_support::create_trust_source(
        &pool,
        &NewTrustSource {
            algorithms: algorithms(&["RS256", "none"]),
            ..oidc("src_0", DISCOVERY_2)
        },
    )
    .await
    .unwrap();

    // Added unknown names, on a source that holds only known ones.
    let added: [&[&str]; 5] = [
        &["RS256", "HS256"],
        &["none"],
        &["HS256", "RS256"],
        &["RS256", "rs256"],
        &["RS256", "RS256", "none"],
    ];
    for (widening, single_actor) in [(true, false), (false, false)] {
        set_policy(&pool, widening, single_actor).await;
        let before = snapshot(&pool).await;
        for names in added {
            let mut add = changes(&source);
            add.algorithms = algorithms(names);
            let mut disable_and_add = add.clone();
            disable_and_add.status = Status::Disabled;
            for update in [add, disable_and_add] {
                let case = format!("{widening} {names:?} {:?}", update.status);
                refused_unknown(direct_update(&pool, "src_1", 1, &update).await, &case);
                for key in ["key_trust", "key_both"] {
                    refused_unknown(
                        submit_update(&pool, key, "op_x", true, ("src_1", 1), &update).await,
                        &case,
                    );
                }
            }
        }
        assert_eq!(snapshot(&pool).await, before);
    }

    // The names are checked before any egress entry lock: an update that adds
    // an unknown name and also moves the discovery URL to a destination with
    // no egress entry is the name's 400, not the destination's 409.
    set_policy(&pool, true, false).await;
    let before = snapshot(&pool).await;
    let mut both = changes(&source);
    both.algorithms = algorithms(&["RS256", "none"]);
    both.discovery_url = Some(UNLISTED_DISCOVERY.into());
    refused_unknown(
        direct_update(&pool, "src_1", 1, &both).await,
        "added name and unlisted destination, direct",
    );
    for key in ["key_trust", "key_both"] {
        refused_unknown(
            submit_update(&pool, key, "op_x", true, ("src_1", 1), &both).await,
            "added name and unlisted destination, requested",
        );
    }
    assert_eq!(snapshot(&pool).await, before);

    // An unknown name the stored row holds is echoed, never refused.
    set_policy(&pool, true, false).await;
    let disabled = applied(
        submit_update(
            &pool,
            "key_trust",
            "op_1",
            false,
            ("src_0", legacy.revision),
            &with_status(&legacy, Status::Disabled),
        )
        .await,
    );
    assert_eq!(disabled.status, Status::Disabled);
    assert_eq!(disabled.algorithms, algorithms(&["RS256", "none"]));
    assert_eq!(last_event(&pool).await.7, "success");
    let request = pending(
        submit_update(
            &pool,
            "key_trust",
            "op_2",
            true,
            ("src_0", disabled.revision),
            &with_status(&disabled, Status::Enabled),
        )
        .await,
    );
    let prepared = prepare(&pool, "key_sec1", "op_2").await.unwrap();
    let clock = TestClock::new(at(10));
    let enabled =
        applied_source(approve(&pool, "key_sec1", &prepared, &echo(&request), &*clock).await);
    assert_eq!(enabled.status, Status::Enabled);
    assert_eq!(enabled.algorithms, algorithms(&["RS256", "none"]));
    set_policy(&pool, false, false).await;
    let named = applied(
        submit_update(
            &pool,
            "key_trust",
            "op_3",
            true,
            ("src_0", enabled.revision),
            &renamed(&enabled, "legacy"),
        )
        .await,
    );
    assert_eq!(named.algorithms, algorithms(&["RS256", "none"]));
    let mut known_added = changes(&named);
    known_added.algorithms = algorithms(&["RS256", "none", "ES256"]);
    let known_added = applied(
        submit_update(
            &pool,
            "key_trust",
            "op_4",
            true,
            ("src_0", named.revision),
            &known_added,
        )
        .await,
    );
    let mut reordered = changes(&known_added);
    reordered.algorithms = algorithms(&["none", "ES256", "RS256"]);
    let reordered = direct_update(&pool, "src_0", known_added.revision, &reordered)
        .await
        .unwrap();
    assert_eq!(
        reordered.algorithms,
        algorithms(&["none", "ES256", "RS256"])
    );

    // Beside a stored unknown name, another unknown one is still added.
    let before = snapshot(&pool).await;
    let mut another = changes(&reordered);
    another.algorithms = algorithms(&["none", "ES256", "RS256", "HS256"]);
    refused_unknown(
        direct_update(&pool, "src_0", reordered.revision, &another).await,
        "another",
    );
    refused_unknown(
        submit_update(
            &pool,
            "key_trust",
            "op_x",
            true,
            ("src_0", reordered.revision),
            &another,
        )
        .await,
        "another",
    );
    assert_eq!(snapshot(&pool).await, before);
    // Dropped, then added again: added.
    let mut dropped = changes(&reordered);
    dropped.algorithms = algorithms(&["ES256", "RS256"]);
    let dropped = direct_update(&pool, "src_0", reordered.revision, &dropped)
        .await
        .unwrap();
    let mut again = changes(&dropped);
    again.algorithms = algorithms(&["ES256", "RS256", "none"]);
    refused_unknown(
        direct_update(&pool, "src_0", dropped.revision, &again).await,
        "again",
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// At the approval, a stored plan's names are checked again, a create's
/// all of them and an update's those it adds to the row locked at the
/// operation's revision: a create plan that names an unknown algorithm and
/// an update plan that adds one (plans the request would never have
/// written) are refused, 409 `not_approvable` on the wire (the approver
/// submitted neither), write nothing and leave the operation pending.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_approval_refuses_a_plan_that_adds_an_unknown_algorithm_name() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, false).await;
    let source = direct_create(&pool, &oidc("src_0", DISCOVERY)).await;
    let mut add = changes(&source);
    add.algorithms = algorithms(&["RS256", "HS256"]);
    let create = NewTrustSource {
        algorithms: algorithms(&["none"]),
        ..oidc("src_1", DISCOVERY)
    };
    let clock = TestClock::new(at(10));
    for (id, kind, expected_revision, plan) in [
        ("op_c", CREATE, 0, create_plan(&create)),
        (
            "op_u",
            UPDATE,
            1,
            update_plan("src_0", &add, &["algorithms"]),
        ),
    ] {
        let echo = insert_raw(&pool, &raw(id, kind, expected_revision, plan, None)).await;
        let prepared = prepare(&pool, "key_sec1", id).await.unwrap();
        let before = snapshot(&pool).await;
        let err = approve(&pool, "key_sec1", &prepared, &echo, &*clock)
            .await
            .expect_err(id);
        assert_eq!(
            format!("{err:?}"),
            format!("Source({UNKNOWN_ALGORITHM})"),
            "{id}"
        );
        assert_eq!(wire(&from_approval(&err)), (409, "not_approvable"), "{id}");
        assert_eq!(snapshot(&pool).await, before, "{id}");
        assert_eq!(operation(&pool, id).await.outcome, "pending", "{id}");
    }
    assert_eq!(clock.samples(), 0);
    assert_eq!(source_row(&pool, "src_1").await, None);
    assert_eq!(
        source_row(&pool, "src_0").await.unwrap().algorithms,
        algorithms(&["RS256"])
    );
    db.drop([pool]).await;
}

/// D27's refusal of an empty list element, as the database gives it.
const EMPTY_LIST_ELEMENT: &str =
    "Registry(Invariant { kind: Check, constraint: Some(\"skyoauth_string_list_check\") })";

/// A list with an empty and an unknown name (`["", "none"]`) gets the
/// refusal of whichever check runs first (`trust::source` module docs,
/// "Algorithm names"): a gated create checks the names before D27
/// (`AlgorithmName`), a gated update runs D27 before it reads the stored
/// row (`skyoauth_string_list_check`); both are 400 `invalid_request`.
/// The ungated writers run no D27: the name check refuses the pair, and an
/// empty name alone is left to the statement, which the database refuses.
/// Nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_empty_and_an_unknown_algorithm_name_get_the_first_checks_refusal() {
    let (db, pool) = seeded().await;
    let source = direct_create(&pool, &oidc("src_0", DISCOVERY)).await;
    let before = snapshot(&pool).await;
    let new = NewTrustSource {
        algorithms: algorithms(&["", "none"]),
        ..oidc("src_1", DISCOVERY_2)
    };
    let mut update = changes(&source);
    update.algorithms = algorithms(&["", "none"]);
    for key in ["key_trust", "key_sec1"] {
        refused_unknown(
            submit_create(&pool, key, "op_1", true, &new).await,
            "gated create",
        );
        let err = submit_update(&pool, key, "op_2", true, ("src_0", 1), &update)
            .await
            .expect_err("gated update");
        assert_eq!(format!("{err:?}"), EMPTY_LIST_ELEMENT);
        assert_eq!(wire(&from_source_write(&err)), (400, "invalid_request"));
    }
    let mut tx = pool.begin().await.unwrap();
    let direct = create_source(&mut tx, "key_trust", &new, &audit("evt_d")).await;
    tx.rollback().await.unwrap();
    refused_unknown(direct, "ungated create");
    refused_unknown(
        direct_update(&pool, "src_0", 1, &update).await,
        "ungated update",
    );
    // An empty name alone: the statement's refusal.
    let empty = NewTrustSource {
        algorithms: algorithms(&[""]),
        ..new.clone()
    };
    let mut tx = pool.begin().await.unwrap();
    let direct = create_source(&mut tx, "key_trust", &empty, &audit("evt_d")).await;
    tx.rollback().await.unwrap();
    refused(direct, EMPTY_LIST_ELEMENT);
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The approval reruns the write's egress check under its own locks
/// (`0011`; IR-152): an entry disabled after the request refuses the
/// approval with the service's own error, not the guard's, and writes
/// nothing; an update that leaves the destination unchanged is not checked
/// again, whatever its entry. The approval takes the operation row, then
/// the source row, then the entry: an approval that reaches the entry while
/// a disable holds it waits, already holding the source row; the disable
/// committed refuses it, rolled back lets it apply. Once applied, the
/// approval holds the entry `FOR SHARE` and the source row `FOR UPDATE`
/// until it commits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_approval_rechecks_the_egress_entry_under_its_locks() {
    let (db, pool) = seeded().await;
    let source = direct_create(&pool, &oidc("src_1", DISCOVERY)).await;
    set_policy(&pool, true, false).await;
    let clock = TestClock::new(at(10));

    // At the request, pending or applied: a destination whose entry is
    // disabled, or that no entry lists.
    for (widening, single_actor) in [(true, false), (false, false)] {
        set_policy(&pool, widening, single_actor).await;
        let before = snapshot(&pool).await;
        let mut moved = changes(&source);
        moved.discovery_url = Some(DISCOVERY_OFF.into());
        let refusal = "EgressNotAllowed { member: \"discovery_url\" }";
        refused(
            submit_update(&pool, "key_trust", "op_x", true, ("src_1", 1), &moved).await,
            refusal,
        );
        let mut new = k8s("src_x");
        new.token_review_endpoint = Some("https://unlisted.example/".into());
        refused(
            submit_create(&pool, "key_trust", "op_x", true, &new).await,
            "EgressNotAllowed { member: \"token_review_endpoint\" }",
        );
        refused(
            submit_create(
                &pool,
                "key_trust",
                "op_x",
                true,
                &oidc("src_x", DISCOVERY_OFF),
            )
            .await,
            refusal,
        );
        assert_eq!(snapshot(&pool).await, before);
    }
    set_policy(&pool, true, false).await;

    // A create whose entry is disabled after the request.
    let op = pending(
        submit_create(
            &pool,
            "key_trust",
            "op_c",
            true,
            &oidc("src_2", DISCOVERY_2),
        )
        .await,
    );
    set_entry(&pool, "egr_disc_2", false).await;
    let prepared = prepare(&pool, "key_sec1", "op_c").await.unwrap();
    let before = snapshot(&pool).await;
    refused(
        approve(&pool, "key_sec1", &prepared, &echo(&op), &*clock).await,
        "Source(EgressNotAllowed { member: \"discovery_url\" })",
    );
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(operation(&pool, "op_c").await.outcome, "pending");
    set_entry(&pool, "egr_disc_2", true).await;

    // A rename of a source whose entry is disabled: not checked again.
    let op = pending(
        submit_update(
            &pool,
            "key_trust",
            "op_r",
            true,
            ("src_1", 1),
            &renamed(&source, "renamed"),
        )
        .await,
    );
    set_entry(&pool, "egr_disc", false).await;
    let prepared = prepare(&pool, "key_sec1", "op_r").await.unwrap();
    let source = applied_source(approve(&pool, "key_sec1", &prepared, &echo(&op), &*clock).await);
    assert_eq!(source.discovery_url.as_deref(), Some(DISCOVERY));
    set_entry(&pool, "egr_disc", true).await;

    // A move to DISCOVERY_2 while a disable of its entry is uncommitted.
    let mut moved = changes(&source);
    moved.discovery_url = Some(DISCOVERY_2.into());
    let op = pending(submit_update(&pool, "key_trust", "op_m", true, ("src_1", 2), &moved).await);
    for commit in [true, false] {
        let prepared = prepare(&pool, "key_sec1", "op_m").await.unwrap();
        let (mut holder, holder_pid) = connection(&pool).await;
        let mut held = holder.begin().await.unwrap();
        sqlx::query(DISABLE_ENTRY)
            .bind("egr_disc_2")
            .execute(&mut *held)
            .await
            .unwrap();
        let before = snapshot(&pool).await;
        let (pid, task) =
            spawn_approve(&pool, "key_sec1", prepared, echo(&op), clock.clone()).await;
        wait_until_blocked(&pool, pid, holder_pid, &task).await;
        // Waiting at the entry, it holds the operation and the source row.
        assert!(conflicts(&pool, "administrative_operation", "id", "op_m", "FOR SHARE").await);
        assert!(conflicts(&pool, "trust_source", "id", "src_1", "FOR SHARE").await);
        assert!(!conflicts(&pool, "trust_source", "id", "src_1", "FOR KEY SHARE").await);
        if commit {
            held.commit().await.unwrap();
            holder.close().await.unwrap();
            refused(
                finished(task).await,
                "Source(EgressNotAllowed { member: \"discovery_url\" })",
            );
            assert_eq!(operation(&pool, "op_m").await.outcome, "pending");
            assert_eq!(snapshot(&pool).await.len(), before.len());
            set_entry(&pool, "egr_disc_2", true).await;
        } else {
            held.rollback().await.unwrap();
            holder.close().await.unwrap();
            let row = applied_source(finished(task).await);
            assert_eq!(row.discovery_url.as_deref(), Some(DISCOVERY_2));
        }
    }

    // The locks of an applied approval, held until it commits.
    let current = source_row(&pool, "src_1").await.unwrap();
    let mut back = changes(&current);
    back.discovery_url = Some(DISCOVERY.into());
    let op = pending(submit_update(&pool, "key_trust", "op_b", true, ("src_1", 3), &back).await);
    let prepared = prepare(&pool, "key_sec1", "op_b").await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    applied_source(approve_in(&mut tx, "key_sec1", &prepared, &echo(&op), &*clock).await);
    assert!(
        conflicts(
            &pool,
            "egress_allowlist_entry",
            "id",
            "egr_disc",
            "FOR NO KEY UPDATE"
        )
        .await
    );
    assert!(
        !conflicts(
            &pool,
            "egress_allowlist_entry",
            "id",
            "egr_disc",
            "FOR SHARE"
        )
        .await
    );
    assert!(conflicts(&pool, "trust_source", "id", "src_1", "FOR KEY SHARE").await);
    tx.commit().await.unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The clock is sampled after the registry write, not between the target's
/// lock and the write (D28): the source update's compare-and-set takes the
/// row `FOR UPDATE` and waits behind a token exchange's uncommitted
/// `consumed_assertion` insert (`FOR KEY SHARE`), which the approval's own
/// `FOR NO KEY UPDATE` did not wait for; the clock passes the expiry
/// meanwhile, and the sample after the write refuses the approval, which
/// writes nothing. With the clock left before the expiry, the operation is
/// consumed at the sample taken after the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_clock_is_sampled_after_the_compare_and_set_waits() {
    let (db, pool) = seeded().await;
    let source = direct_create(&pool, &oidc("src_1", DISCOVERY)).await;
    set_policy(&pool, true, false).await;
    let op = pending(
        submit_update(
            &pool,
            "key_trust",
            "op_1",
            true,
            ("src_1", 1),
            &renamed(&source, "renamed"),
        )
        .await,
    );
    let before = snapshot(&pool).await;
    for (n, expired) in [(1, true), (2, false)] {
        let prepared = prepare(&pool, "key_sec1", "op_1").await.unwrap();
        let clock = TestClock::new(at(10));
        let (mut holder, holder_pid) = connection(&pool).await;
        let mut held = holder.begin().await.unwrap();
        let consumption = registry::consume_assertion(&mut *held, &consumed(n))
            .await
            .unwrap();
        assert_eq!(consumption, Consumption::Consumed);
        let (pid, task) =
            spawn_approve(&pool, "key_sec1", prepared, echo(&op), clock.clone()).await;
        wait_until_blocked(&pool, pid, holder_pid, &task).await;
        assert_eq!(clock.samples(), 0, "sampled before the compare-and-set");
        // It waits at the compare-and-set: the target lock is already held.
        assert!(conflicts(&pool, "trust_source", "id", "src_1", "FOR SHARE").await);
        let later = if expired {
            expiry()
        } else {
            expiry() - Duration::from_micros(1)
        };
        clock.set(later);
        held.rollback().await.unwrap();
        let result = finished(task).await;
        holder.close().await.unwrap();
        assert_eq!(clock.samples(), 1);
        if expired {
            refused(result, "NotApprovable(Expired)");
            assert_eq!(snapshot(&pool).await, before);
        } else {
            let row = applied_source(result);
            assert_eq!((row.name.as_str(), row.revision), ("renamed", 2));
            let consumed = operation(&pool, "op_1").await;
            assert_eq!(consumed.consumed_at, Some(later));
            let events = events(&pool).await;
            assert_eq!(events[events.len() - 2].8, micros_of(later));
            assert_eq!(events[events.len() - 1].8, micros_of(later));
        }
    }
    db.drop([pool]).await;
}

fn micros_of(at: SystemTime) -> i64 {
    i64::try_from(at.duration_since(UNIX_EPOCH).unwrap().as_micros()).unwrap()
}

/// Expiry is judged at the one sample after the write: at exactly
/// `expires_at` the approval is refused and writes nothing; one
/// microsecond before, it applies and records that sample.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_approval_is_refused_from_its_expiry_on() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, false).await;
    let op = pending(submit_create(&pool, "key_trust", "op_1", true, &uploaded("src_1")).await);
    let prepared = prepare(&pool, "key_sec1", "op_1").await.unwrap();
    let before = snapshot(&pool).await;
    let clock = TestClock::new(expiry());
    refused(
        approve(&pool, "key_sec1", &prepared, &echo(&op), &*clock).await,
        "NotApprovable(Expired)",
    );
    assert_eq!(clock.samples(), 1);
    assert_eq!(snapshot(&pool).await, before);
    let just_before = expiry() - Duration::from_micros(1);
    clock.set(just_before);
    applied_source(approve(&pool, "key_sec1", &prepared, &echo(&op), &*clock).await);
    assert_eq!(
        operation(&pool, "op_1").await.consumed_at,
        Some(just_before)
    );
    db.drop([pool]).await;
}

/// What the approval writes is what the locked plan holds and what the
/// preparation parsed (D24): a plan that does not recompute to its digest,
/// and a locked plan unequal to the prepared one (the `0005` immutability
/// trigger disabled in between), are `PlanIntegrity`, for both kinds; so
/// are a create plan naming another tenant than its operation's and an
/// update plan whose `changed` is not what its changes change on the
/// stored row. None writes anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_approval_writes_only_the_prepared_and_locked_plan() {
    let (db, pool) = seeded().await;
    let source = direct_create(&pool, &oidc("src_0", DISCOVERY)).await;
    set_policy(&pool, true, false).await;
    let clock = TestClock::new(at(10));
    let rename = renamed(&source, "renamed");
    let disable = with_status(&source, Status::Disabled);
    let good_create = create_plan(&uploaded("src_1"));
    let good_update = update_plan("src_0", &rename, &["name"]);
    let cases = [
        (
            "op_c",
            CREATE,
            0,
            good_create.clone(),
            create_plan(&oidc("src_1", DISCOVERY)),
        ),
        (
            "op_u",
            UPDATE,
            1,
            good_update.clone(),
            update_plan("src_0", &disable, &["status"]),
        ),
    ];
    for (id, kind, revision, good, locked) in cases {
        // A plan that does not recompute to its digest.
        let echo = insert_raw(&pool, &raw(id, kind, revision, good.clone(), Some(&locked))).await;
        let prepared = prepare(&pool, "key_sec1", id).await.unwrap();
        let before = snapshot(&pool).await;
        refused(
            approve(&pool, "key_sec1", &prepared, &echo, &*clock).await,
            "PlanIntegrity",
        );
        assert_eq!(snapshot(&pool).await, before, "{id}");
        // The locked plan changed under the prepared one.
        rewrite_plan(&pool, id, &locked).await;
        let before = snapshot(&pool).await;
        refused(
            approve(&pool, "key_sec1", &prepared, &echo, &*clock).await,
            "PlanIntegrity",
        );
        assert_eq!(snapshot(&pool).await, before, "{id}");
    }
    // A create plan of another tenant, and an update plan whose `changed`
    // is not the stored row's.
    let mut other_tenant = good_create.clone();
    other_tenant.insert("tenant_id".into(), json!("ten_b"));
    let mut wrong_changed = good_update.clone();
    wrong_changed.insert("changed".into(), json!(["exact_issuer", "name"]));
    for (id, kind, revision, plan) in [
        ("op_t", CREATE, 0, other_tenant),
        ("op_w", UPDATE, 1, wrong_changed),
    ] {
        let echo = insert_raw(&pool, &raw(id, kind, revision, plan, None)).await;
        let prepared = prepare(&pool, "key_sec1", id).await.unwrap();
        let before = snapshot(&pool).await;
        refused(
            approve(&pool, "key_sec1", &prepared, &echo, &*clock).await,
            "PlanIntegrity",
        );
        assert_eq!(snapshot(&pool).await, before, "{id}");
    }
    assert_eq!(clock.samples(), 0);
    assert_eq!(source_row(&pool, "src_1").await, None);
    assert_eq!(source_row(&pool, "src_0").await.unwrap(), source);
    // The good plans apply.
    for (id, kind, revision, plan) in [
        ("op_gc", CREATE, 0, good_create),
        ("op_gu", UPDATE, 1, good_update),
    ] {
        let echo = insert_raw(&pool, &raw(id, kind, revision, plan, None)).await;
        let prepared = prepare(&pool, "key_sec1", id).await.unwrap();
        applied_source(approve(&pool, "key_sec1", &prepared, &echo, &*clock).await);
    }
    db.drop([pool]).await;
}

/// A database constraint that only the write checks refuses at the
/// approval (section 3, "the database constraints run only when the row is
/// written"): a source name taken between the request and the approval, by
/// a create and by a rename, is refused with the unique key's
/// `AlreadyExists`; nothing is written and the operation stays pending.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_name_taken_before_the_approval_refuses_it() {
    let (db, pool) = seeded().await;
    let source = direct_create(&pool, &oidc("src_0", DISCOVERY)).await;
    set_policy(&pool, true, false).await;
    let create = pending(submit_create(&pool, "key_trust", "op_c", true, &uploaded("src_1")).await);
    let rename = pending(
        submit_update(
            &pool,
            "key_trust",
            "op_u",
            true,
            ("src_0", 1),
            &renamed(&source, "wanted"),
        )
        .await,
    );
    let taken = |id: &str, name: &str| NewTrustSource {
        name: name.into(),
        ..uploaded(id)
    };
    direct_create(&pool, &taken("src_x", "source-src_1")).await;
    direct_create(&pool, &taken("src_y", "wanted")).await;
    let clock = TestClock::new(at(10));
    for (op, id) in [(&create, "op_c"), (&rename, "op_u")] {
        let prepared = prepare(&pool, "key_sec1", id).await.unwrap();
        let before = snapshot(&pool).await;
        refused(
            approve(&pool, "key_sec1", &prepared, &echo(op), &*clock).await,
            "Source(Registry(AlreadyExists { constraint: \"trust_source_tenant_id_name_key\" }))",
        );
        assert_eq!(snapshot(&pool).await, before, "{id}");
        assert_eq!(operation(&pool, id).await.outcome, "pending");
    }
    assert_eq!(clock.samples(), 0);
    // Applied at once, the same refusal leaves the caller's transaction
    // usable and writes nothing.
    set_policy(&pool, false, false).await;
    let before = snapshot(&pool).await;
    let taken_name = "AlreadyExists { constraint: \"trust_source_tenant_id_name_key\" }";
    refused(
        submit_create(&pool, "key_trust", "op_x", true, &taken("src_z", "wanted")).await,
        &format!("Registry({taken_name})"),
    );
    refused(
        submit_update(
            &pool,
            "key_trust",
            "op_x",
            true,
            ("src_0", 1),
            &renamed(&source, "wanted"),
        )
        .await,
        &format!("Registry({taken_name})"),
    );
    assert_eq!(snapshot(&pool).await, before);
    // In one open transaction: each refusal, a database error after the
    // locks or a refusal of the gate, leaves the caller's transaction
    // usable and releases the locks the call took (its savepoint).
    set_policy(&pool, true, false).await;
    let mut tx = pool.begin().await.unwrap();
    let new = taken("src_z", "wanted");
    for result in [
        submit_create_source(
            &mut tx,
            &submission("key_trust", "op_x", "evt_op_x", false),
            &new,
        )
        .await,
        submit_update_source(
            &mut tx,
            &submission("key_trust", "op_x", "evt_op_x", false),
            "ten_a",
            "src_0",
            1,
            &renamed(&source, "other"),
        )
        .await,
    ] {
        assert!(result.is_err(), "{result:?}");
        let one: i32 = sqlx::query_scalar("SELECT 1")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(one, 1);
        for (table, column, id) in [
            ("instance_security_policy", "instance_id", INSTANCE_ID),
            ("trust_source", "id", "src_0"),
            ("admin_credential", "id", "crd_adm_trust"),
        ] {
            assert!(
                !conflicts(&pool, table, column, id, "FOR UPDATE").await,
                "{table}"
            );
        }
    }
    set_policy(&pool, false, false).await;
    let refusal = submit_update_source(
        &mut tx,
        &submission("key_trust", "op_x", "evt_op_x", true),
        "ten_a",
        "src_0",
        1,
        &renamed(&source, "wanted"),
    )
    .await;
    refused(refusal, &format!("Registry({taken_name})"));
    let one: i32 = sqlx::query_scalar("SELECT 1")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(one, 1);
    for (table, column, id) in [
        ("instance_security_policy", "instance_id", INSTANCE_ID),
        ("trust_source", "id", "src_0"),
        ("admin_credential", "id", "crd_adm_trust"),
    ] {
        assert!(
            !conflicts(&pool, table, column, id, "FOR UPDATE").await,
            "{table}"
        );
    }
    tx.rollback().await.unwrap();
    db.drop([pool]).await;
}

/// The refusal of a `proof_bounds` of another shape (IR-153).
const BOUNDS_REFUSED: &str =
    "Registry(Invariant { kind: Check, constraint: Some(\"trust_source_proof_bounds_check\") })";

/// Proof bounds whose floats need the shortest round-trip parse, stored
/// as a create once wrote them (by raw SQL now: no write takes such bounds,
/// IR-153), survive the request text: a disable whose changes went through
/// JSON text (as a request body does) is still disable-only, applied at
/// once with outcome `success` under the gate. A gated rename echoing them
/// is refused with nothing queued; one that sets conforming bounds names
/// `name` and `proof_bounds` as changed, and its approval recomputes the
/// same list from the stored row and applies it. Each value is stored by
/// `jsonb` in its own decimal spelling (`1.132605069600529e-13` as
/// `0.0000000000001132605069600529`).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn proof_bound_floats_survive_the_plan_and_the_request_text() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, false).await;
    let clock = TestClock::new(at(10));
    let values = [
        1.132605069600529e-13,
        1.979_602_974_600_842_2e21,
        1.436992062783981e-8,
        1.764_183_169_287_183_1e-13,
        0.25,
    ];
    for (n, value) in values.into_iter().enumerate() {
        let id = format!("src_{n}");
        direct_create(&pool, &uploaded(&id)).await;
        sqlx::query(
            "UPDATE trust_source SET proof_bounds = $2::jsonb, revision = revision + 1 \
             WHERE id = $1",
        )
        .bind(&id)
        .bind(json!({ "x": value }).to_string())
        .execute(&pool)
        .await
        .unwrap();
        let row = source_row(&pool, &id).await.unwrap();
        assert_eq!(
            Value::Object(row.proof_bounds.clone()),
            json!({ "x": value })
        );
        // A disable whose changes went through JSON text.
        let text =
            serde_json::to_string(&with_status(&row, Status::Disabled).proof_bounds).unwrap();
        let disable = TrustSourceChanges {
            proof_bounds: serde_json::from_str(&text).unwrap(),
            ..with_status(&row, Status::Disabled)
        };
        let disabled = applied(
            submit_update(
                &pool,
                "key_trust",
                &format!("op_d{n}"),
                false,
                (&id, 2),
                &disable,
            )
            .await,
        );
        assert_eq!(
            (disabled.status, disabled.revision),
            (Status::Disabled, 3),
            "{value}"
        );
        assert_eq!(last_event(&pool).await.7, "success", "{value}");
        // A gated rename: echoing the bounds, refused; setting conforming
        // ones, pending with both members changed, then applied.
        let op = format!("op_{n}");
        let before = snapshot(&pool).await;
        refused(
            submit_update(
                &pool,
                "key_trust",
                &op,
                true,
                (&id, 3),
                &renamed(&disabled, &format!("renamed-{n}")),
            )
            .await,
            BOUNDS_REFUSED,
        );
        assert_eq!(snapshot(&pool).await, before, "{value}");
        let rename = TrustSourceChanges {
            proof_bounds: object(json!({"max_lifetime_seconds": 600})),
            ..renamed(&disabled, &format!("renamed-{n}"))
        };
        let pending =
            pending(submit_update(&pool, "key_trust", &op, true, (&id, 3), &rename).await);
        let plan = operation(&pool, &op).await.immutable_plan;
        assert_eq!(plan["changed"], json!(["name", "proof_bounds"]), "{value}");
        let prepared = prepare(&pool, "key_sec1", &op).await.unwrap();
        let row =
            applied_source(approve(&pool, "key_sec1", &prepared, &echo(&pending), &*clock).await);
        assert_eq!(row.revision, 4, "{value}");
        assert_eq!(row.proof_bounds, rename.proof_bounds, "{value}");
    }
    db.drop([pool]).await;
}

/// [`submit_disable_source`] of the `ten_a` source `id` at `revision`, as
/// [`submit_update`], with `ack` as the submission's acknowledgement.
async fn submit_disable(
    pool: &PgPool,
    op: &str,
    ack: bool,
    (id, revision): (&str, i64),
) -> Submitted {
    let event_id = format!("evt_{op}");
    let mut transaction = pool.begin().await.unwrap();
    let submission = submission("key_trust", op, &event_id, ack);
    let result =
        submit_disable_source(&mut transaction, &submission, ("ten_a", id, revision)).await;
    transaction.commit().await.unwrap();
    disable_submitted(result)
}

/// The short disable is status-only: it reads neither the acknowledgement
/// nor the other members, so on a row whose `proof_bounds` holds a number
/// beyond `f64` precision (written by raw SQL), with the acknowledgement
/// and without, under the gate, with it off and under `single_actor_mode`,
/// it applies at once (the revision one more, outcome `success`, no
/// operation) and the stored bounds keep their bytes; the answer renders
/// them as every read does (rounded). On a row the service wrote, the same
/// call with the acknowledgement is the same disable.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_short_disable_ignores_the_acknowledgement() {
    let (db, pool) = seeded().await;
    direct_create(&pool, &uploaded("src_1")).await;
    sqlx::query(
        "UPDATE trust_source SET proof_bounds = \
         '{\"max_ttl_s\": 600, \"skew\": 1.50000000000000000001}', \
         revision = revision + 1 WHERE id = 'src_1'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let bounds = async || -> String {
        sqlx::query_scalar("SELECT proof_bounds::text FROM trust_source WHERE id = 'src_1'")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let stored_bounds = bounds().await;
    assert!(
        stored_bounds.contains("1.50000000000000000001"),
        "{stored_bounds}"
    );
    let mut revision = 2;
    for (widening, single) in [(true, false), (false, false), (true, true)] {
        set_policy(&pool, widening, single).await;
        for ack in [true, false] {
            let op = format!("op_ack_{revision}");
            let disabled = applied(submit_disable(&pool, &op, ack, ("src_1", revision)).await);
            revision += 1;
            assert_eq!(
                (disabled.status, disabled.revision),
                (Status::Disabled, revision)
            );
            assert_eq!(
                Value::Object(disabled.proof_bounds),
                json!({"max_ttl_s": 600, "skew": 1.5})
            );
            let event = last_event(&pool).await;
            assert_eq!(
                (event.3.as_str(), event.4.as_str(), event.7.as_str()),
                ("trust_source.update", "src_1", "success")
            );
            assert_eq!(bounds().await, stored_bounds);
        }
    }
    let operations: i64 = sqlx::query_scalar("SELECT count(*) FROM administrative_operation")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(operations, 0);
    let source = direct_create(&pool, &uploaded("src_2")).await;
    set_policy(&pool, true, false).await;
    let disabled = applied(submit_disable(&pool, "op_2", true, ("src_2", 1)).await);
    assert_eq!(
        disabled,
        TrustSource {
            status: Status::Disabled,
            revision: 2,
            ..source
        }
    );
    assert_eq!(last_event(&pool).await.7, "success");
    db.drop([pool]).await;
}

/// The short disable's locks, held until its transaction ends: the
/// requester's rows and the policy row and the tenant row `FOR SHARE` (an
/// update of each waits, another `FOR SHARE` does not), and the source row
/// `FOR NO KEY UPDATE` (status-only, it sets no column of a unique key):
/// another writer of the row waits, a foreign-key check's `FOR KEY SHARE`
/// does not, unlike the full replace's `FOR UPDATE`. No egress entry is
/// locked (no destination changes).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_short_disable_holds_its_locks_in_order() {
    let (db, pool) = seeded().await;
    direct_create(&pool, &oidc("src_0", DISCOVERY)).await;
    set_policy(&pool, true, false).await;
    let mut held = pool.begin().await.unwrap();
    let submission = submission("key_trust", "op_held", "evt_held", false);
    let result = submit_disable_source(&mut held, &submission, ("ten_a", "src_0", 1)).await;
    assert_eq!(applied(disable_submitted(result)).status, Status::Disabled);
    for (table, column, id) in [
        ("admin_identity", "id", "adm_trust"),
        ("admin_credential", "id", "crd_adm_trust"),
        ("admin_role_binding", "id", "rb_trust"),
        ("instance_security_policy", "instance_id", INSTANCE_ID),
        ("tenant", "id", "ten_a"),
    ] {
        assert!(
            conflicts(&pool, table, column, id, "FOR NO KEY UPDATE").await,
            "{table}"
        );
        assert!(
            !conflicts(&pool, table, column, id, "FOR SHARE").await,
            "{table}"
        );
    }
    assert!(conflicts(&pool, "trust_source", "id", "src_0", "FOR SHARE").await);
    assert!(!conflicts(&pool, "trust_source", "id", "src_0", "FOR KEY SHARE").await);
    for entry in ["egr_disc", "egr_disc_2"] {
        assert!(
            !conflicts(&pool, "egress_allowlist_entry", "id", entry, "FOR UPDATE").await,
            "{entry}"
        );
    }
    held.rollback().await.unwrap();
    db.drop([pool]).await;
}

/// The short disable waits for an uncommitted write of the tenant row
/// without holding the source row (the tenant row comes first), and for an
/// uncommitted write of the source row, after which it reads the committed
/// revision: `StaleRevision` when that write committed a new one, applied
/// at the expected one when it rolled back.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_short_disable_waits_for_the_tenant_row_and_the_source_row() {
    let (db, pool) = seeded().await;
    direct_create(&pool, &oidc("src_0", DISCOVERY)).await;
    set_policy(&pool, true, false).await;
    let spawn_disable = |mut connection: PgConnection, revision: i64| {
        tokio::spawn(async move {
            let event_id = format!("evt_wait_{revision}");
            let submission = submission("key_trust", "op_wait", &event_id, false);
            let mut transaction = connection.begin().await.unwrap();
            let result =
                submit_disable_source(&mut transaction, &submission, ("ten_a", "src_0", revision))
                    .await;
            transaction.commit().await.unwrap();
            connection.close().await.unwrap();
            disable_submitted(result)
        })
    };

    // The tenant row: the source row stays free while the disable waits.
    let (mut writer, writer_pid) = connection(&pool).await;
    let mut writing = writer.begin().await.unwrap();
    sqlx::query("UPDATE tenant SET revision = revision + 1 WHERE id = 'ten_a'")
        .execute(&mut *writing)
        .await
        .unwrap();
    let (waiting, pid) = connection(&pool).await;
    let task = spawn_disable(waiting, 1);
    wait_until_blocked(&pool, pid, writer_pid, &task).await;
    assert!(!conflicts(&pool, "trust_source", "id", "src_0", "FOR UPDATE").await);
    writing.commit().await.unwrap();
    writer.close().await.unwrap();
    let row = applied(finished(task).await);
    assert_eq!((row.status, row.revision), (Status::Disabled, 2));

    // The source row: a committed revision change makes it stale, a rolled
    // back one leaves it applied at the expected revision.
    for (commit, expected) in [(true, "Registry(StaleRevision)"), (false, "")] {
        let (mut writer, writer_pid) = connection(&pool).await;
        let mut writing = writer.begin().await.unwrap();
        sqlx::query("UPDATE trust_source SET revision = revision + 1 WHERE id = 'src_0'")
            .execute(&mut *writing)
            .await
            .unwrap();
        let revision = source_row(&pool, "src_0").await.unwrap().revision;
        let event_before = last_event(&pool).await;
        let (waiting, pid) = connection(&pool).await;
        let task = spawn_disable(waiting, revision);
        wait_until_blocked(&pool, pid, writer_pid, &task).await;
        if commit {
            writing.commit().await.unwrap();
        } else {
            writing.rollback().await.unwrap();
        }
        writer.close().await.unwrap();
        let result = finished(task).await;
        if commit {
            refused(result, expected);
            assert_eq!(last_event(&pool).await, event_before);
            let row = source_row(&pool, "src_0").await.unwrap();
            assert_eq!((row.status, row.revision), (Status::Disabled, revision + 1));
        } else {
            let row = applied(result);
            assert_eq!(row.revision, revision + 1);
            assert_eq!(last_event(&pool).await.7, "success");
        }
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The class and `changed` compare `proof_bounds` with the database's
/// `jsonb` equality, exact for the stored numbers: on a row whose numbers
/// are beyond `f64` precision (written by raw SQL; the service cannot write
/// them), a disable that echoes the row as read is widening, since the echo
/// rounds them (422 without the acknowledgement; with it, refused for the
/// shape, IR-153, as a gated rename echoing them is, nothing queued), and a
/// gated rename that sets conforming bounds names `proof_bounds` as changed
/// at the request and at the approval alike. Key order and a number's
/// spelling (`600` and `600.0`) are no change, on a row of two members
/// (raw SQL) and on one of the lifetime bound alike.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn proof_bounds_compare_exactly_with_the_stored_jsonb() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, false).await;
    let clock = TestClock::new(at(10));
    direct_create(&pool, &uploaded("src_1")).await;
    sqlx::query(
        "UPDATE trust_source SET proof_bounds = \
         '{\"max_ttl_s\": 18446744073709551617, \"skew\": 0.10000000000000000001}', \
         revision = revision + 1 WHERE id = 'src_1'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let row = source_row(&pool, "src_1").await.unwrap();
    assert_eq!(row.revision, 2);
    let before = snapshot(&pool).await;
    refused(
        submit_update(
            &pool,
            "key_trust",
            "op_x",
            false,
            ("src_1", 2),
            &with_status(&row, Status::Disabled),
        )
        .await,
        "WideningNotAcknowledged",
    );
    for echoed in [
        with_status(&row, Status::Disabled),
        renamed(&row, "renamed"),
    ] {
        refused(
            submit_update(&pool, "key_trust", "op_x", true, ("src_1", 2), &echoed).await,
            BOUNDS_REFUSED,
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    let rename = TrustSourceChanges {
        proof_bounds: object(json!({"max_lifetime_seconds": 600})),
        ..renamed(&row, "renamed")
    };
    let op = pending(submit_update(&pool, "key_trust", "op_1", true, ("src_1", 2), &rename).await);
    assert_eq!(
        operation(&pool, "op_1").await.immutable_plan["changed"],
        json!(["name", "proof_bounds"])
    );
    let prepared = prepare(&pool, "key_sec1", "op_1").await.unwrap();
    let row = applied_source(approve(&pool, "key_sec1", &prepared, &echo(&op), &*clock).await);
    assert_eq!(row.revision, 3);

    // Key order and a number's spelling are no change: a disable-only update.
    let source = direct_create(&pool, &oidc("src_2", DISCOVERY)).await;
    sqlx::query(
        "UPDATE trust_source SET proof_bounds = '{\"max_ttl_s\": 600, \"skew\": 1.5}', \
         revision = revision + 1 WHERE id = 'src_2'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let disable = TrustSourceChanges {
        proof_bounds: object(json!({"skew": 1.5, "max_ttl_s": 600.0})),
        ..with_status(&source, Status::Disabled)
    };
    let disabled =
        applied(submit_update(&pool, "key_trust", "op_2", false, ("src_2", 2), &disable).await);
    assert_eq!(disabled.status, Status::Disabled);
    assert_eq!(last_event(&pool).await.7, "success");
    let source = direct_create(&pool, &oidc("src_3", DISCOVERY)).await;
    let disable = TrustSourceChanges {
        proof_bounds: object(json!({"max_lifetime_seconds": 600.0})),
        ..with_status(&source, Status::Disabled)
    };
    let disabled =
        applied(submit_update(&pool, "key_trust", "op_3", false, ("src_3", 1), &disable).await);
    assert_eq!(disabled.status, Status::Disabled);
    assert_eq!(last_event(&pool).await.7, "success");
    db.drop([pool]).await;
}

/// The preparation authorizes before it reads or parses the plan (D20): a
/// plan that is not its kind's is reported only to an instance
/// `security_admin` on the operation's own path (`PlanIntegrity`); any
/// other caller learns nothing (`Unauthorized`), and the right approver on
/// another path finds nothing (`NotFound`).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_preparation_authorizes_before_it_parses_the_plan() {
    let (db, pool) = seeded().await;
    let source = direct_create(&pool, &oidc("src_0", DISCOVERY)).await;
    let mut bad_create = create_plan(&uploaded("src_1"));
    bad_create.insert("review_timeout_ms".into(), json!("5000"));
    let mut bad_update = update_plan("src_0", &renamed(&source, "x"), &["name"]);
    bad_update.insert("changed".into(), json!(["status", "name"]));
    for (id, kind, revision, plan) in [
        ("op_c", CREATE, 0, bad_create),
        ("op_u", UPDATE, 1, bad_update),
    ] {
        insert_raw(&pool, &raw(id, kind, revision, plan, None)).await;
        let prepare_as = async |key: &str, scope: ApprovalScope<'_>| {
            prepare_approval(&pool, key, scope, id, ALLOWED, at(1)).await
        };
        refused(prepare_as("key_sec1", TEN_A).await, "PlanIntegrity");
        for key in ["key_trust", "key_other", "key_tb", "spki-sha256:unknown"] {
            refused(prepare_as(key, TEN_A).await, "Unauthorized");
        }
        for scope in [INSTANCE, TEN_B] {
            refused(prepare_as("key_sec1", scope).await, "NotFound");
        }
    }
    db.drop([pool]).await;
}

/// A queued plan whose `proof_bounds` has another shape than IR-153's, as
/// one queued before the writes checked it can, is refused at the approve
/// (409 `not_approvable` on the wire), a create's and an update's alike;
/// nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_approval_refuses_a_plan_whose_proof_bounds_have_another_shape() {
    let (db, pool) = seeded().await;
    let source = direct_create(&pool, &oidc("src_0", DISCOVERY)).await;
    set_policy(&pool, true, false).await;
    let bad = object(json!({"max_ttl_s": 600}));
    let mut new = uploaded("src_1");
    new.proof_bounds = bad.clone();
    let mut changes = with_status(&source, Status::Enabled);
    changes.proof_bounds = bad;
    for (id, kind, revision, plan) in [
        ("op_c", CREATE, 0, create_plan(&new)),
        (
            "op_u",
            UPDATE,
            1,
            update_plan("src_0", &changes, &["proof_bounds"]),
        ),
    ] {
        let echo = insert_raw(&pool, &raw(id, kind, revision, plan, None)).await;
        let prepared = prepare(&pool, "key_sec1", id).await.unwrap();
        let before = snapshot(&pool).await;
        let clock = TestClock::new(at(10));
        let result = approve(&pool, "key_sec1", &prepared, &echo, &*clock).await;
        let err = result.expect_err(id);
        assert!(
            matches!(
                &err,
                ApprovalError::Source(SourceWriteError::Registry(
                    RegistryError::Invariant {
                        constraint: Some(constraint),
                        ..
                    }
                )) if *constraint == "trust_source_proof_bounds_check"
            ),
            "{id}: {err:?}"
        );
        assert_eq!(wire(&from_approval(&err)), (409, "not_approvable"), "{id}");
        assert_eq!(snapshot(&pool).await, before, "{id}");
        assert_eq!(operation(&pool, id).await.outcome, "pending", "{id}");
    }
    db.drop([pool]).await;
}

/// The approval compares the stored digest with the one the preparation
/// read, not only with the echo: a digest changed past the `0005`
/// immutability trigger while the operation was prepared, then put back,
/// is still `EchoMismatch`; nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_approval_refuses_a_digest_other_than_the_prepared_one() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, false).await;
    let op = pending(submit_create(&pool, "key_trust", "op_1", true, &uploaded("src_1")).await);
    let mut other = op.request_digest.as_bytes().to_vec();
    other[0] ^= 1;
    let write_digest = async |digest: &[u8]| {
        sqlx::raw_sql(
            "ALTER TABLE administrative_operation \
             DISABLE TRIGGER administrative_operation_immutable",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE administrative_operation SET request_digest = $2, revision = revision + 1 \
             WHERE id = $1",
        )
        .bind("op_1")
        .bind(digest)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::raw_sql(
            "ALTER TABLE administrative_operation \
             ENABLE ALWAYS TRIGGER administrative_operation_immutable",
        )
        .execute(&pool)
        .await
        .unwrap();
    };
    write_digest(&other).await;
    let prepared = prepare(&pool, "key_sec1", "op_1").await.unwrap();
    write_digest(op.request_digest.as_bytes()).await;
    let before = snapshot(&pool).await;
    let clock = TestClock::new(at(10));
    refused(
        approve(&pool, "key_sec1", &prepared, &echo(&op), &*clock).await,
        "EchoMismatch",
    );
    assert_eq!(snapshot(&pool).await, before);
    let prepared = prepare(&pool, "key_sec1", "op_1").await.unwrap();
    applied_source(approve(&pool, "key_sec1", &prepared, &echo(&op), &*clock).await);
    db.drop([pool]).await;
}

/// The approval checks the requester again under the locks (Q5; D21): a
/// requester whose binding was disabled, or whose submitting credential
/// was disabled or revoked, is `RequesterNotAuthorized`, and nothing is
/// written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_requester_must_still_be_a_trust_admin_with_its_credential() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, false).await;
    let mut ops = Vec::new();
    for (n, key) in ["key_trust", "key_other", "key_both"]
        .into_iter()
        .enumerate()
    {
        let op_id = format!("op_{n}");
        let op =
            pending(submit_create(&pool, key, &op_id, true, &uploaded(&format!("src_{n}"))).await);
        let prepared = prepare(&pool, "key_sec1", &op_id).await.unwrap();
        ops.push((op, prepared));
    }
    registry::test_support::update_admin_role_binding(
        &pool,
        "rb_trust",
        1,
        &AdminRoleBindingChanges {
            status: Status::Disabled,
        },
    )
    .await
    .unwrap();
    sqlx::query("UPDATE admin_credential SET status = 'disabled' WHERE id = 'crd_adm_other'")
        .execute(&pool)
        .await
        .unwrap();
    registry::test_support::revoke_admin_credential(&pool, "crd_adm_both", at(2))
        .await
        .unwrap();
    let clock = TestClock::new(at(10));
    let before = snapshot(&pool).await;
    for (op, prepared) in &ops {
        refused(
            approve(&pool, "key_sec1", prepared, &echo(op), &*clock).await,
            "RequesterNotAuthorized",
        );
    }
    assert_eq!(clock.samples(), 0);
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// A break-glass restoration between the request and the approval of a
/// trust source operation revokes every operator credential, the plan's
/// included. The replacement `security_admin` may prepare the operation on
/// its tenant path, but its approval is `RequesterNotAuthorized` (D21),
/// whether prepared before or after the restoration, and writes nothing;
/// an approver from before the restoration is `Unauthorized`. The
/// replacement may still reject it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_restoration_between_the_request_and_the_approval_refuses_it() {
    let (db, pool) = seeded().await;
    let source = direct_create(&pool, &oidc("src_0", DISCOVERY)).await;
    set_policy(&pool, true, false).await;
    let op = pending(
        submit_update(
            &pool,
            "key_trust",
            "op_1",
            true,
            ("src_0", 1),
            &renamed(&source, "renamed"),
        )
        .await,
    );
    let prepared_before = prepare(&pool, "key_sec1", "op_1").await.unwrap();
    let restored = restore(&pool).await;
    for id in ["crd_adm_trust", "crd_adm_sec1"] {
        assert!(
            restored.revoked_credential_ids.iter().any(|c| c == id),
            "{id}"
        );
    }
    refused(prepare(&pool, "key_sec1", "op_1").await, "Unauthorized");
    let prepared_after = prepare(&pool, RESTORED_KEY, "op_1").await.unwrap();
    let clock = TestClock::new(at(10));
    let before = snapshot(&pool).await;
    for prepared in [&prepared_before, &prepared_after] {
        refused(
            approve(&pool, RESTORED_KEY, prepared, &echo(&op), &*clock).await,
            "RequesterNotAuthorized",
        );
        refused(
            approve(&pool, "key_sec1", prepared, &echo(&op), &*clock).await,
            "Unauthorized",
        );
    }
    assert_eq!(clock.samples(), 0);
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(source_row(&pool, "src_0").await.unwrap(), source);
    revoke(&pool, false, RESTORED_KEY, TEN_A, "op_1")
        .await
        .unwrap();
    assert_eq!(operation(&pool, "op_1").await.outcome, "rejected");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// On a tenant path a cancel of a source operation is the requester's:
/// another `trust_admin` of the tenant gets `NotFound`, as for a missing
/// operation; a cancel on another tenant's path is `NotFound` too; the
/// requester cancels, and a `security_admin` other than the requester
/// rejects, its reject operation in the target's tenant. A self-approval
/// or self-reject by a requester who is also a `security_admin` is
/// refused.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_tenant_cancel_of_another_operators_operation_is_not_found() {
    let (db, pool) = seeded().await;
    let source = direct_create(&pool, &oidc("src_0", DISCOVERY)).await;
    set_policy(&pool, true, false).await;
    pending(submit_create(&pool, "key_trust", "op_1", true, &uploaded("src_1")).await);
    pending(
        submit_update(
            &pool,
            "key_trust",
            "op_2",
            true,
            ("src_0", 1),
            &renamed(&source, "renamed"),
        )
        .await,
    );
    pending(submit_create(&pool, "key_both", "op_3", true, &uploaded("src_3")).await);
    let before = snapshot(&pool).await;
    for op in ["op_1", "op_2", "op_none"] {
        refused(
            revoke(&pool, true, "key_other", TEN_A, op).await,
            "NotFound",
        );
        refused(revoke(&pool, true, "key_both", TEN_A, op).await, "NotFound");
    }
    refused(
        revoke(&pool, true, "key_tb", TEN_B, "op_1").await,
        "NotFound",
    );
    refused(
        revoke(&pool, true, "key_trust", TEN_B, "op_1").await,
        "Unauthorized",
    );
    refused(
        revoke(&pool, true, "key_sec1", TEN_A, "op_1").await,
        "Unauthorized",
    );
    refused(
        revoke(&pool, false, "key_sec1", INSTANCE, "op_2").await,
        "NotFound",
    );
    refused(
        revoke(&pool, false, "key_trust", TEN_A, "op_2").await,
        "Unauthorized",
    );
    refused(
        revoke(&pool, false, "key_both", TEN_A, "op_3").await,
        "SelfApproval",
    );
    refused(prepare(&pool, "key_both", "op_3").await, "SelfApproval");
    assert_eq!(snapshot(&pool).await, before);
    revoke(&pool, true, "key_trust", TEN_A, "op_1")
        .await
        .unwrap();
    assert_eq!(operation(&pool, "op_1").await.outcome, "cancelled");
    revoke(&pool, false, "key_sec1", TEN_A, "op_2")
        .await
        .unwrap();
    assert_eq!(operation(&pool, "op_2").await.outcome, "rejected");
    assert_eq!(
        operation(&pool, "reject_op_2_key_sec1")
            .await
            .tenant_id
            .as_deref(),
        Some("ten_a")
    );
    refused(
        prepare(&pool, "key_sec1", "op_1").await,
        "NotApprovable(Revoked)",
    );
    assert_eq!(source_row(&pool, "src_0").await.unwrap(), source);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Two approvals of one operation serialize on its row: the second, once
/// the first commits, reads it consumed; after the first rolls back, it
/// applies. An approval and a cancel race the same way; none ends in
/// `40P01`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn approvals_and_cancels_serialize_on_the_operation() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, false).await;
    let clock = TestClock::new(at(10));
    let mut ops = Vec::new();
    for n in 1..=4 {
        let op_id = format!("op_{n}");
        let new = uploaded(&format!("src_{n}"));
        ops.push(pending(
            submit_create(&pool, "key_trust", &op_id, true, &new).await,
        ));
    }
    for (op, commit) in [(&ops[0], true), (&ops[1], false)] {
        let first = prepare(&pool, "key_sec1", &op.id).await.unwrap();
        let second = prepare(&pool, "key_sec2", &op.id).await.unwrap();
        let (mut holder, holder_pid) = connection(&pool).await;
        let mut held = holder.begin().await.unwrap();
        applied_source(approve_in(&mut held, "key_sec1", &first, &echo(op), &*clock).await);
        let (pid, task) = spawn_approve(&pool, "key_sec2", second, echo(op), clock.clone()).await;
        wait_until_blocked(&pool, pid, holder_pid, &task).await;
        if commit {
            held.commit().await.unwrap();
            refused(finished(task).await, "NotApprovable(Consumed)");
        } else {
            held.rollback().await.unwrap();
            applied_source(finished(task).await);
        }
        holder.close().await.unwrap();
        assert_eq!(operation(&pool, &op.id).await.outcome, "applied");
    }
    let (op_3, op_4) = (&ops[2], &ops[3]);
    let prepared = prepare(&pool, "key_sec1", &op_3.id).await.unwrap();
    let (mut holder, holder_pid) = connection(&pool).await;
    let mut held = holder.begin().await.unwrap();
    revoke_in(&mut held, true, "key_trust", TEN_A, &op_3.id)
        .await
        .unwrap();
    let (pid, task) = spawn_approve(&pool, "key_sec1", prepared, echo(op_3), clock.clone()).await;
    wait_until_blocked(&pool, pid, holder_pid, &task).await;
    held.commit().await.unwrap();
    refused(finished(task).await, "NotApprovable(Revoked)");
    holder.close().await.unwrap();
    assert_eq!(source_row(&pool, "src_3").await, None);

    let prepared = prepare(&pool, "key_sec1", &op_4.id).await.unwrap();
    let (mut holder, holder_pid) = connection(&pool).await;
    let mut held = holder.begin().await.unwrap();
    applied_source(approve_in(&mut held, "key_sec1", &prepared, &echo(op_4), &*clock).await);
    let (mut canceller, pid) = connection(&pool).await;
    let op_4_id = op_4.id.clone();
    let task = tokio::spawn(async move {
        let mut transaction = canceller.begin().await.unwrap();
        let result = revoke_in(&mut transaction, true, "key_trust", TEN_A, &op_4_id).await;
        transaction.commit().await.unwrap();
        canceller.close().await.unwrap();
        result
    });
    wait_until_blocked(&pool, pid, holder_pid, &task).await;
    held.commit().await.unwrap();
    refused(finished(task).await, "NotApprovable(Consumed)");
    holder.close().await.unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// An approval and a direct write of its target serialize on the source
/// row, both orders: a direct update that commits first makes the approval
/// stale (nothing written, the operation stays pending); an approval that
/// commits first makes the direct update stale. None ends in `40P01`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_approval_and_a_direct_write_serialize_on_the_source() {
    let (db, pool) = seeded().await;
    let source = direct_create(&pool, &oidc("src_1", DISCOVERY)).await;
    set_policy(&pool, true, false).await;
    let clock = TestClock::new(at(10));
    let op = pending(
        submit_update(
            &pool,
            "key_trust",
            "op_1",
            true,
            ("src_1", 1),
            &renamed(&source, "renamed"),
        )
        .await,
    );

    // The direct write first.
    let prepared = prepare(&pool, "key_sec1", "op_1").await.unwrap();
    let (mut holder, holder_pid) = connection(&pool).await;
    let mut held = holder.begin().await.unwrap();
    update_source(
        &mut held,
        "key_trust",
        "ten_a",
        "src_1",
        1,
        &with_status(&source, Status::Disabled),
        &audit("evt_d1"),
    )
    .await
    .unwrap();
    let (pid, task) = spawn_approve(&pool, "key_sec1", prepared, echo(&op), clock.clone()).await;
    wait_until_blocked(&pool, pid, holder_pid, &task).await;
    held.commit().await.unwrap();
    holder.close().await.unwrap();
    refused(finished(task).await, "Source(Registry(StaleRevision))");
    assert_eq!(operation(&pool, "op_1").await.outcome, "pending");
    let disabled = source_row(&pool, "src_1").await.unwrap();
    assert_eq!((disabled.status, disabled.revision), (Status::Disabled, 2));

    // The approval first.
    let op = pending(
        submit_update(
            &pool,
            "key_trust",
            "op_2",
            true,
            ("src_1", 2),
            &with_status(&disabled, Status::Enabled),
        )
        .await,
    );
    let prepared = prepare(&pool, "key_sec1", "op_2").await.unwrap();
    let (mut holder, holder_pid) = connection(&pool).await;
    let mut held = holder.begin().await.unwrap();
    applied_source(approve_in(&mut held, "key_sec1", &prepared, &echo(&op), &*clock).await);
    let (mut writer, pid) = connection(&pool).await;
    let changes = renamed(&disabled, "renamed");
    let task = tokio::spawn(async move {
        let mut transaction = writer.begin().await.unwrap();
        let result = update_source(
            &mut transaction,
            "key_trust",
            "ten_a",
            "src_1",
            2,
            &changes,
            &audit("evt_d2"),
        )
        .await;
        transaction.commit().await.unwrap();
        writer.close().await.unwrap();
        result
    });
    wait_until_blocked(&pool, pid, holder_pid, &task).await;
    held.commit().await.unwrap();
    holder.close().await.unwrap();
    refused(finished(task).await, "Registry(StaleRevision)");
    let row = source_row(&pool, "src_1").await.unwrap();
    assert_eq!((row.status, row.revision), (Status::Enabled, 3));
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The policy row on the real path: a source request holds it `FOR SHARE`
/// and a single-actor toggle of `widening_second_approver` needs it
/// `FOR NO KEY UPDATE`, on two connections, both commit orders. A source
/// create that holds it first is applied under the flag it read
/// (`success_widening`); the toggle waits and then applies after it. A
/// toggle that holds it first makes the create wait: committed, the create
/// reads the flag on and goes pending; rolled back, it reads the flag off
/// and is applied. None ends in `40P01`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_source_request_and_a_policy_toggle_serialize_on_the_policy_row() {
    let (db, pool) = seeded().await;

    // The source request first.
    set_policy(&pool, false, true).await;
    let (_, _, revision) = policy(&pool).await;
    let (mut holder, holder_pid) = connection(&pool).await;
    let mut held = holder.begin().await.unwrap();
    let created = submit_create_source(
        &mut held,
        &submission("key_trust", "op_1", "evt_op_1", true),
        &uploaded("src_1"),
    )
    .await;
    assert!(matches!(created, Ok(Gated::Applied(_))), "{created:?}");
    let (mut toggler, pid) = connection(&pool).await;
    let task = tokio::spawn(async move {
        let mut transaction = toggler.begin().await.unwrap();
        let result = submit_widening_toggle(
            &mut transaction,
            &submission("key_sec1", "op_t1", "evt_op_t1", false),
            revision,
            true,
        )
        .await;
        transaction.commit().await.unwrap();
        toggler.close().await.unwrap();
        result
    });
    wait_until_blocked(&pool, pid, holder_pid, &task).await;
    held.commit().await.unwrap();
    holder.close().await.unwrap();
    assert!(matches!(finished(task).await, Ok(Gated::Applied(_))));
    assert_eq!(policy(&pool).await, (true, true, revision + 1));
    let events = events(&pool).await;
    let actions: Vec<(&str, &str)> = events
        .iter()
        .map(|event| (event.3.as_str(), event.7.as_str()))
        .collect();
    assert_eq!(
        actions,
        [
            ("trust_source.create", "success_widening"),
            ("instance_security_policy.update", "success_single_actor"),
        ]
    );

    // The toggle first, committed and then rolled back.
    for (n, commit) in [(2, true), (3, false)] {
        set_policy(&pool, false, true).await;
        let (_, _, revision) = policy(&pool).await;
        let (mut holder, holder_pid) = connection(&pool).await;
        let mut held = holder.begin().await.unwrap();
        let (toggle_op, toggle_event) = (format!("op_t{n}"), format!("evt_op_t{n}"));
        let toggled = submit_widening_toggle(
            &mut held,
            &submission("key_sec1", &toggle_op, &toggle_event, false),
            revision,
            true,
        )
        .await;
        assert!(matches!(toggled, Ok(Gated::Applied(_))), "{toggled:?}");
        let op: &'static str = if n == 2 { "op_2" } else { "op_3" };
        let (pid, task) = spawn_submit_create(&pool, op, uploaded(&format!("src_{n}"))).await;
        wait_until_blocked(&pool, pid, holder_pid, &task).await;
        if commit {
            held.commit().await.unwrap();
            holder.close().await.unwrap();
            let pending = pending(finished(task).await);
            assert_eq!(pending.id, op);
            assert_eq!(source_row(&pool, "src_2").await, None);
        } else {
            held.rollback().await.unwrap();
            holder.close().await.unwrap();
            applied(finished(task).await);
            assert_eq!(last_event(&pool).await.7, "success_widening");
        }
    }

    // An update, disable-only or not, waits for the policy row before it
    // locks its source row.
    let source = direct_create(&pool, &uploaded("src_9")).await;
    let (_, _, revision) = policy(&pool).await;
    let (mut holder, holder_pid) = connection(&pool).await;
    let mut held = holder.begin().await.unwrap();
    let toggled = submit_widening_toggle(
        &mut held,
        // Turning the setting off needs the acknowledgement (the user's
        // ruling, 2026-11-24).
        &submission("key_sec1", "op_t9", "evt_op_t9", true),
        revision,
        false,
    )
    .await;
    assert!(matches!(toggled, Ok(Gated::Applied(_))), "{toggled:?}");
    let (mut updater, pid) = connection(&pool).await;
    let disable = with_status(&source, Status::Disabled);
    let task = tokio::spawn(async move {
        let mut transaction = updater.begin().await.unwrap();
        let result = submit_update_source(
            &mut transaction,
            &submission("key_trust", "op_9", "evt_op_9", false),
            "ten_a",
            "src_9",
            1,
            &disable,
        )
        .await;
        transaction.commit().await.unwrap();
        updater.close().await.unwrap();
        result
    });
    wait_until_blocked(&pool, pid, holder_pid, &task).await;
    assert!(!conflicts(&pool, "trust_source", "id", "src_9", "FOR UPDATE").await);
    held.rollback().await.unwrap();
    holder.close().await.unwrap();
    let row = applied(finished(task).await);
    assert_eq!((row.status, row.revision), (Status::Disabled, 2));
    assert_eq!(last_event(&pool).await.7, "success");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// The signature algorithm policy (`docs/proposals/signature-algorithm-policy.md`,
// slice 2): the names a source create or update adds, at the request and at
// the approval.

/// One expected WARN line of [`Captured::take`] on the trust source
/// `surface` (`create` or `update`).
fn warn(state: &str, surface: &str, object_id: Option<&str>, key: &str) -> log_capture::Warn {
    log_capture::warn(state, &format!("trust_source.{surface}"), object_id, key)
}

/// Sets the row's signature algorithm policy as the startup mirror would,
/// without a revision bump.
async fn set_algorithms(pool: &PgPool, policy: AlgorithmPolicy) {
    sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
        .bind(policy.canonical())
        .execute(pool)
        .await
        .unwrap();
}

/// Every key `allowed` but those of `states`.
fn policy_of(states: &[(PolicyKey, AlgorithmState)]) -> AlgorithmPolicy {
    states
        .iter()
        .fold(AlgorithmPolicy::default(), |policy, &(key, state)| {
            policy.with(key, state)
        })
}

/// An `uploaded_jwks` source naming `algorithms`.
fn naming(id: &str, algorithms: &[&str]) -> NewTrustSource {
    NewTrustSource {
        algorithms: Some(algorithms.iter().map(|name| (*name).into()).collect()),
        ..uploaded(id)
    }
}

/// `source` naming `algorithms`.
fn renaming(source: &TrustSource, algorithms: &[&str]) -> TrustSourceChanges {
    TrustSourceChanges {
        algorithms: Some(algorithms.iter().map(|name| (*name).into()).collect()),
        ..changes(source)
    }
}

/// [`submit_create_source_with_flagged_event`] by `adm_trust`, as
/// [`submit_create`], with the flagged-use event ID `flag_<op>`.
async fn create_flagged(pool: &PgPool, op: &str, new: &NewTrustSource) -> Submitted {
    let (event_id, flag_id) = (format!("evt_{op}"), format!("flag_{op}"));
    let mut transaction = pool.begin().await.unwrap();
    let result = submit_create_source_with_flagged_event(
        &mut transaction,
        &submission("key_trust", op, &event_id, true),
        new,
        Some(&flag_id),
    )
    .await;
    transaction.commit().await.unwrap();
    result
}

/// [`submit_update_source_with_flagged_event`] of the `ten_a` source `id`
/// at `revision`, as [`create_flagged`].
async fn update_flagged(
    pool: &PgPool,
    op: &str,
    (id, revision): (&str, i64),
    changes: &TrustSourceChanges,
) -> Submitted {
    let (event_id, flag_id) = (format!("evt_{op}"), format!("flag_{op}"));
    let mut transaction = pool.begin().await.unwrap();
    let result = submit_update_source_with_flagged_event(
        &mut transaction,
        &submission("key_trust", op, &event_id, true),
        ("ten_a", id, revision),
        changes,
        Some(&flag_id),
    )
    .await;
    transaction.commit().await.unwrap();
    result
}

/// [`approve`] by `key_sec1` through
/// [`approve_operation_with_flagged_event`], with the flagged-use event ID
/// `flag_<op>_key_sec1`.
async fn approve_flagged(
    pool: &PgPool,
    prepared: &PreparedApproval,
    echo: &ApprovalEcho,
    clock: &dyn Clock,
) -> Result<Applied, ApprovalError> {
    let tag = format!("{}_key_sec1", prepared.operation_id());
    let (approve_operation_id, approve_event_id, write_event_id, flag_id) = (
        format!("appr_{tag}"),
        format!("evt_appr_{tag}"),
        format!("evt_write_{tag}"),
        format!("flag_{tag}"),
    );
    let mut transaction = pool.begin().await.unwrap();
    let result = approve_operation_with_flagged_event(
        &mut transaction,
        "key_sec1",
        TEN_A,
        prepared,
        echo,
        &ApprovalIds {
            approve_operation_id: &approve_operation_id,
            approve_event_id: &approve_event_id,
            write_event_id: &write_event_id,
        },
        &flag_id,
        clock,
    )
    .await;
    transaction.commit().await.unwrap();
    result
}

const NAME_REFUSED: &str = "AlgorithmName { member: \"algorithms\", reason: Refused }";

/// A source create, or an update, that adds a name every policy key of
/// which the row refuses is refused (400 `invalid_request`), in either
/// mode, writing nothing: an RSA name only when both RSA sizes are refused
/// (section 2), and only an added name, so an update that echoes a stored
/// name the policy now refuses applies, and the source keeps it (U2). Each
/// refusal logs a WARN per refused key of the name.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_source_name_is_refused_only_when_added_and_every_key_is_refused() {
    source_name_refused(AlgorithmState::Refused).await;
}

/// Slice 4: a name every policy key of which is `blocked` is refused
/// exactly as a `refused` one is, and a stored name is kept.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_blocked_source_name_is_refused_as_a_refused_one() {
    source_name_refused(AlgorithmState::Blocked).await;
}

/// [`a_source_name_is_refused_only_when_added_and_every_key_is_refused`],
/// with every refused key in `refusing_state` (`refused` or `blocked`).
async fn source_name_refused(refusing_state: AlgorithmState) {
    let (db, pool) = seeded().await;
    let stored = direct_create(&pool, &naming("src_old", &["RS256", "ES256"])).await;
    let (logs, guard) = Captured::start();
    // One RSA size refused: an RSA name still verifies the other.
    for key in [PolicyKey::Rsa, PolicyKey::Rsa2048] {
        set_algorithms(&pool, policy_of(&[(key, refusing_state)])).await;
        let id = format!("src_{key}");
        applied(create_flagged(&pool, &format!("op_{key}"), &naming(&id, &["PS256"])).await);
    }
    assert_eq!(logs.take(&[]), []);
    set_algorithms(
        &pool,
        policy_of(&[
            (PolicyKey::Rsa, refusing_state),
            (PolicyKey::Rsa2048, refusing_state),
            (PolicyKey::P256, refusing_state),
        ]),
    )
    .await;
    for (widening, n) in [(false, 1), (true, 2)] {
        set_policy(&pool, widening, false).await;
        let before = snapshot(&pool).await;
        for (m, names) in [
            (1, &["RS256"][..]),
            (2, &["EdDSA", "PS256"][..]),
            (3, &["ES256"][..]),
        ] {
            let result =
                create_flagged(&pool, &format!("op_{n}_{m}"), &naming("src_new", names)).await;
            assert_eq!(
                wire(&from_source_write(result.as_ref().unwrap_err())),
                (400, "invalid_request")
            );
            refused(result, NAME_REFUSED);
        }
        // An update adding a refused name.
        refused(
            update_flagged(
                &pool,
                &format!("op_{n}_4"),
                ("src_old", 1),
                &renaming(&stored, &["RS256", "ES256", "PS256"]),
            )
            .await,
            NAME_REFUSED,
        );
        assert_eq!(snapshot(&pool).await, before, "{widening}");
    }
    let refusals = [
        warn("refused", "create", None, "rsa"),
        warn("refused", "create", None, "rsa2048"),
        warn("refused", "create", None, "rsa"),
        warn("refused", "create", None, "rsa2048"),
        warn("refused", "create", None, "p256"),
        warn("refused", "update", None, "rsa"),
        warn("refused", "update", None, "rsa2048"),
    ];
    let both: Vec<_> = refusals.iter().chain(&refusals).cloned().collect();
    assert_eq!(logs.take(&[]), both);
    // The stored names, echoed, and a name removed: applied.
    set_policy(&pool, false, false).await;
    let row = applied(
        update_flagged(
            &pool,
            "op_echo",
            ("src_old", 1),
            &TrustSourceChanges {
                name: "renamed".into(),
                ..renaming(&stored, &["ES256", "RS256"])
            },
        )
        .await,
    );
    assert_eq!(
        row.algorithms,
        Some(vec!["ES256".to_owned(), "RS256".to_owned()])
    );
    let row = applied(
        update_flagged(
            &pool,
            "op_drop",
            ("src_old", 2),
            &renaming(&row, &["RS256"]),
        )
        .await,
    );
    assert_eq!(row.revision, 3);
    assert_eq!(last_event(&pool).await.3, "trust_source.update");
    assert_eq!(logs.take(&[]), []);
    drop(guard);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A name the policy flags is accepted: a direct create, or an update that
/// adds it, appends `trust_source.use_flagged_algorithm` after its own
/// event and logs a WARN per flagged key of the name; an update that only
/// echoes it writes neither; a pending request logs its WARN and the
/// approval appends the event.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_flagged_source_name_is_accepted_with_its_event_and_warn_line() {
    use AlgorithmState::Flagged;
    let (db, pool) = seeded().await;
    let stored = direct_create(&pool, &naming("src_old", &["EdDSA"])).await;
    set_algorithms(
        &pool,
        policy_of(&[(PolicyKey::Rsa2048, Flagged), (PolicyKey::P256, Flagged)]),
    )
    .await;
    let (logs, guard) = Captured::start();
    applied(create_flagged(&pool, "op_1", &naming("src_1", &["RS256", "EdDSA"])).await);
    let row = applied(
        update_flagged(
            &pool,
            "op_2",
            ("src_old", 1),
            &renaming(&stored, &["EdDSA", "ES256"]),
        )
        .await,
    );
    // Echoed: nothing new.
    applied(
        update_flagged(
            &pool,
            "op_3",
            ("src_old", 2),
            &TrustSourceChanges {
                name: "renamed".into(),
                ..changes(&row)
            },
        )
        .await,
    );
    let flag = |id: &str, object: &str, at: u64| {
        event(
            id,
            "adm_trust",
            "trust_source.use_flagged_algorithm",
            object,
            None,
            None,
            "success",
            at,
        )
    };
    let all = events(&pool).await;
    let ids: Vec<&str> = all.iter().map(|e| e.0.as_str()).collect();
    assert_eq!(
        ids,
        [
            "evt_direct_src_old",
            "evt_op_1",
            "flag_op_1",
            "evt_op_2",
            "flag_op_2",
            "evt_op_3"
        ]
    );
    assert_eq!(all[2], flag("flag_op_1", "src_1", 0));
    assert_eq!(all[4], flag("flag_op_2", "src_old", 0));
    assert_eq!(
        logs.take(&[]),
        [
            warn("flagged", "create", Some("src_1"), "rsa2048"),
            warn("flagged", "update", Some("src_old"), "p256"),
        ]
    );
    // Pending: the request logs, the approval appends.
    set_policy(&pool, true, false).await;
    let op = pending(create_flagged(&pool, "op_4", &naming("src_4", &["ES256"])).await);
    assert_eq!(last_event(&pool).await.3, "administrative_operation.create");
    assert_eq!(
        logs.take(&[]),
        [warn("flagged", "create", Some("src_4"), "p256")]
    );
    let prepared = prepare(&pool, "key_sec1", "op_4").await.unwrap();
    let clock = TestClock::new(at(10));
    applied_source(approve_flagged(&pool, &prepared, &echo(&op), &*clock).await);
    let all = events(&pool).await;
    assert_eq!(all[all.len() - 2].0, "evt_write_op_4_key_sec1");
    assert_eq!(all[all.len() - 1], flag("flag_op_4_key_sec1", "src_4", 10));
    assert_eq!(
        logs.take(&[]),
        [warn("flagged", "create", Some("src_4"), "p256")]
    );
    drop(guard);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Asserts that `id` is an audit event ID the production generator made:
/// `evt_` and 26 lowercase Crockford base32 digits.
#[track_caller]
fn assert_generated(id: &str) {
    let body = id.strip_prefix("evt_").unwrap_or_else(|| panic!("{id}"));
    assert_eq!(body.len(), 26, "{id}");
    assert!(
        body.bytes()
            .all(|b| b"0123456789abcdefghjkmnpqrstvwxyz".contains(&b)),
        "{id}"
    );
}

/// The entry points kept with their signature from before slice 2
/// (`submit_create_source`, `submit_update_source`, `approve_operation`)
/// bring no flagged-use event ID: a write that adds a flagged name through
/// them still applies, with its `trust_source.use_flagged_algorithm` event
/// right after the write's, under an ID the production generator made, one
/// per event.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_original_source_entry_points_write_a_flagged_use_with_a_generated_id() {
    let (db, pool) = seeded().await;
    let stored = direct_create(&pool, &naming("src_old", &["EdDSA"])).await;
    set_algorithms(
        &pool,
        policy_of(&[(PolicyKey::P256, AlgorithmState::Flagged)]),
    )
    .await;
    let new = naming("src_1", &["ES256"]);
    applied(submit_create(&pool, "key_trust", "op_1", true, &new).await);
    let added = renaming(&stored, &["EdDSA", "ES256"]);
    applied(submit_update(&pool, "key_trust", "op_2", true, ("src_old", 1), &added).await);
    set_policy(&pool, true, false).await;
    let new = naming("src_3", &["ES256"]);
    let op = pending(submit_create(&pool, "key_trust", "op_3", true, &new).await);
    let prepared = prepare(&pool, "key_sec1", "op_3").await.unwrap();
    let clock = TestClock::new(at(10));
    applied_source(approve(&pool, "key_sec1", &prepared, &echo(&op), &*clock).await);
    assert_eq!(operation(&pool, "op_3").await.outcome, "applied");

    let all = events(&pool).await;
    let flagged = "trust_source.use_flagged_algorithm";
    let pairs: Vec<(&str, &str)> = all
        .windows(2)
        .filter(|pair| pair[1].3 == flagged)
        .map(|pair| (pair[0].0.as_str(), pair[1].4.as_str()))
        .collect();
    assert_eq!(
        pairs,
        [
            ("evt_op_1", "src_1"),
            ("evt_op_2", "src_old"),
            ("evt_write_op_3_key_sec1", "src_3"),
        ]
    );
    let mut ids: Vec<&str> = all
        .iter()
        .filter(|e| e.3 == flagged)
        .map(|e| e.0.as_str())
        .collect();
    for id in &ids {
        assert_generated(id);
    }
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 3, "{ids:?}");
    let last = all.iter().rfind(|e| e.3 == flagged).unwrap();
    assert_eq!(
        last,
        &event(
            &last.0,
            "adm_trust",
            flagged,
            "src_3",
            None,
            None,
            "success",
            10
        )
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A stored signature algorithm policy that is not canonical (its `CHECK`
/// dropped by hand) is no policy at all, as a missing row
/// (`docs/proposals/signature-algorithm-policy.md`, section 2, "Fail
/// closed on a bad value"), never read as the default: a create, a
/// widening update and the approval of a pending create are
/// `PolicyUnavailable`, 503 `auth_unavailable`, and write nothing; a
/// disable-only update, which needs no policy, still applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_unreadable_algorithm_policy_is_unavailable() {
    let (db, pool) = seeded().await;
    let stored = direct_create(&pool, &naming("src_old", &["EdDSA"])).await;
    let other = direct_create(&pool, &naming("src_two", &["EdDSA"])).await;
    set_policy(&pool, true, false).await;
    let new = naming("src_p", &["EdDSA"]);
    let op = pending(submit_create(&pool, "key_trust", "op_p", true, &new).await);
    let prepared = prepare(&pool, "key_sec1", "op_p").await.unwrap();
    set_policy(&pool, false, false).await;
    sqlx::raw_sql(
        "ALTER TABLE instance_security_policy \
         DROP CONSTRAINT instance_security_policy_signature_algorithm_policy_check",
    )
    .execute(&pool)
    .await
    .unwrap();
    let clock = TestClock::new(at(10));
    let rename = renamed(&stored, "renamed");
    for text in ["p256=blocked", ""] {
        sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
            .bind(text)
            .execute(&pool)
            .await
            .unwrap();
        let before = snapshot(&pool).await;
        let new = naming("src_1", &["EdDSA"]);
        for result in [
            submit_create(&pool, "key_trust", "op_1", true, &new).await,
            submit_update(&pool, "key_trust", "op_1", true, ("src_old", 1), &rename).await,
        ] {
            let err = result.as_ref().map(|_| ()).unwrap_err();
            assert_eq!(wire(&from_source_write(err)), (503, "auth_unavailable"));
            refused(result, "PolicyUnavailable");
        }
        let result = approve(&pool, "key_sec1", &prepared, &echo(&op), &*clock).await;
        let err = result.as_ref().map(|_| ()).unwrap_err();
        assert_eq!(wire(&from_approval(err)), (503, "auth_unavailable"));
        refused(result, "PolicyUnavailable");
        assert_eq!(snapshot(&pool).await, before, "{text:?}");
    }
    assert_eq!(operation(&pool, "op_p").await.outcome, "pending");
    let disable = with_status(&other, Status::Disabled);
    let row =
        applied(submit_update(&pool, "key_trust", "op_2", false, ("src_two", 1), &disable).await);
    assert_eq!((row.status, row.revision), (Status::Disabled, 2));
    assert_eq!(last_event(&pool).await.3, "trust_source.update");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The approval reads the policy again under its own lock (L3): a
/// narrowing committed between the preparation and the approval refuses a
/// pending source create and a pending update that adds a name, 409
/// `not_approvable`, writing nothing and leaving both pending; they apply
/// once the policy allows the names again.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_source_approval_reads_the_policy_again() {
    let (db, pool) = seeded().await;
    let stored = direct_create(&pool, &naming("src_old", &["EdDSA"])).await;
    set_policy(&pool, true, false).await;
    let create = pending(create_flagged(&pool, "op_1", &naming("src_1", &["ES256"])).await);
    let update = pending(
        update_flagged(
            &pool,
            "op_2",
            ("src_old", 1),
            &renaming(&stored, &["EdDSA", "ES256"]),
        )
        .await,
    );
    let prepared_create = prepare(&pool, "key_sec1", "op_1").await.unwrap();
    let prepared_update = prepare(&pool, "key_sec1", "op_2").await.unwrap();
    set_algorithms(
        &pool,
        policy_of(&[(PolicyKey::P256, AlgorithmState::Refused)]),
    )
    .await;
    let clock = TestClock::new(at(10));
    let before = snapshot(&pool).await;
    for (prepared, op) in [(&prepared_create, &create), (&prepared_update, &update)] {
        let result = approve_flagged(&pool, prepared, &echo(op), &*clock).await;
        assert_eq!(
            wire(&from_approval(result.as_ref().unwrap_err())),
            (409, "not_approvable")
        );
        refused(result, &format!("Source({NAME_REFUSED})"));
    }
    assert_eq!(snapshot(&pool).await, before);
    for id in ["op_1", "op_2"] {
        assert_eq!(operation(&pool, id).await.outcome, "pending");
    }
    set_algorithms(&pool, AlgorithmPolicy::default()).await;
    applied_source(approve_flagged(&pool, &prepared_create, &echo(&create), &*clock).await);
    let row =
        applied_source(approve_flagged(&pool, &prepared_update, &echo(&update), &*clock).await);
    assert_eq!(
        row.algorithms,
        Some(vec!["EdDSA".to_owned(), "ES256".to_owned()])
    );
    assert_eq!(last_event(&pool).await.3, "trust_source.update");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The result of `task`, once finished, as `Ok(())` or its error's `Debug`.
async fn outcome_of<T, E: Debug>(task: JoinHandle<Result<T, E>>) -> Result<(), String> {
    finished(task)
        .await
        .map(|_| ())
        .map_err(|err| format!("{err:?}"))
}

/// `status` set on the tenant `id` with plain SQL (its revision advanced).
async fn set_tenant(pool: &PgPool, id: &str, status: &str) {
    sqlx::query("UPDATE tenant SET status = $2, revision = revision + 1 WHERE id = $1")
        .bind(id)
        .bind(status)
        .execute(pool)
        .await
        .unwrap();
}

/// The tenant status at the approve of an update decides its read from the
/// plan's own class, before the source row is locked (lead ruling,
/// 2026-12-11), and that decision cannot be fooled: in a disabled tenant a
/// plan that claims to be disable-only (`status` `disabled`, `changed`
/// only `status`; written outside the service, since the request applies
/// such an update at once) skips the tenant only to be held to its class
/// against the row locked at its revision: the row moved since is
/// `StaleRevision` (409 `not_approvable`: the approver cannot fix it; lead
/// ruling, 2026-12-12), and members that are not the
/// row's are `PlanIntegrity`, never applied. A widening plan, a stale one
/// included, a re-enable whose `changed` is only `status`, and a disable
/// that also renames (`status` `disabled`, `changed` naming `name` too)
/// are `TenantDisabled` before the row. Nothing is written and the clock is not
/// sampled. A disable-only plan that holds on the locked row applies in the
/// disabled tenant, without the tenant row (a tenant status write does not
/// wait for it). Enabled again, the stale widening plan is
/// `StaleRevision` and the re-enable applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_disable_only_plan_skips_the_tenant_only_as_the_locked_rows_class() {
    let (db, pool) = seeded().await;
    let source = direct_create(&pool, &oidc("src_0", DISCOVERY)).await;
    let off = direct_create(
        &pool,
        &NewTrustSource {
            status: Status::Disabled,
            ..oidc("src_1", DISCOVERY_2)
        },
    )
    .await;
    set_policy(&pool, true, false).await;
    // At revision 1, before the row moves: a disable-only plan, a rename,
    // and a re-enable of the disabled source.
    let stale_disable = update_plan(
        "src_0",
        &with_status(&source, Status::Disabled),
        &["status"],
    );
    let rename = update_plan("src_0", &renamed(&source, "renamed"), &["name"]);
    let reenable = update_plan("src_1", &with_status(&off, Status::Enabled), &["status"]);
    let mut echoes = Vec::new();
    for (id, plan) in [
        ("op_s", stale_disable),
        ("op_w", rename),
        ("op_e", reenable),
    ] {
        echoes.push(insert_raw(&pool, &raw(id, UPDATE, 1, plan, None)).await);
    }
    let moved = direct_update(&pool, "src_0", 1, &renamed(&source, "moved"))
        .await
        .unwrap();
    assert_eq!(moved.revision, 2);
    // At revision 2: a plan that claims to be disable-only but names the
    // row's earlier members, and a genuine disable-only plan.
    let forged = TrustSourceChanges {
        status: Status::Disabled,
        ..changes(&source)
    };
    let forged = update_plan("src_0", &forged, &["status"]);
    let genuine = update_plan("src_0", &with_status(&moved, Status::Disabled), &["status"]);
    // A disable that also renames: `status` `disabled`, yet widening.
    let disable_and_rename = TrustSourceChanges {
        status: Status::Disabled,
        ..renamed(&moved, "renamed")
    };
    let disable_and_rename = update_plan("src_0", &disable_and_rename, &["name", "status"]);
    for (id, plan) in [
        ("op_f", forged),
        ("op_g", genuine),
        ("op_d", disable_and_rename),
    ] {
        echoes.push(insert_raw(&pool, &raw(id, UPDATE, 2, plan, None)).await);
    }
    let ids = ["op_s", "op_w", "op_e", "op_f", "op_g", "op_d"];
    let mut prepared = Vec::new();
    for id in ids {
        prepared.push(prepare(&pool, "key_sec1", id).await.unwrap());
    }
    set_tenant(&pool, "ten_a", "disabled").await;

    let clock = TestClock::new(at(10));
    let before = snapshot(&pool).await;
    for (index, expected, code) in [
        (0, "Source(Registry(StaleRevision))", "not_approvable"),
        (1, "Source(TenantDisabled)", "tenant_disabled"),
        (2, "Source(TenantDisabled)", "tenant_disabled"),
        (3, "PlanIntegrity", "server_error"),
        (5, "Source(TenantDisabled)", "tenant_disabled"),
    ] {
        let result = approve(&pool, "key_sec1", &prepared[index], &echoes[index], &*clock).await;
        let status = if code == "server_error" { 500 } else { 409 };
        assert_eq!(
            wire(&from_approval(result.as_ref().unwrap_err())),
            (status, code),
            "{}",
            ids[index]
        );
        refused(result, expected);
    }
    assert_eq!(clock.samples(), 0);
    assert_eq!(snapshot(&pool).await, before);
    for id in ids {
        assert_eq!(operation(&pool, id).await.outcome, "pending", "{id}");
    }

    // The disable-only plan that holds on the locked row applies in the
    // disabled tenant, and its approval holds no tenant row lock that a
    // tenant status write would wait for.
    let (mut holder, _) = connection(&pool).await;
    let mut held = holder.begin().await.unwrap();
    let row =
        applied_source(approve_in(&mut held, "key_sec1", &prepared[4], &echoes[4], &*clock).await);
    assert_eq!(
        (row.name.as_str(), row.status, row.revision),
        ("moved", Status::Disabled, 3)
    );
    assert!(!conflicts(&pool, "tenant", "id", "ten_a", "FOR NO KEY UPDATE").await);
    held.commit().await.unwrap();
    holder.close().await.unwrap();
    assert_eq!(operation(&pool, "op_g").await.outcome, "applied");

    // Enabled again: the stale rename is the write's own refusal, and the
    // re-enable applies.
    set_tenant(&pool, "ten_a", "enabled").await;
    refused(
        approve(&pool, "key_sec1", &prepared[1], &echoes[1], &*clock).await,
        "Source(Registry(StaleRevision))",
    );
    let row = applied_source(approve(&pool, "key_sec1", &prepared[2], &echoes[2], &*clock).await);
    assert_eq!(
        (row.id.as_str(), row.status, row.revision),
        ("src_1", Status::Enabled, 2)
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A tenant disable committed while a source request or approval waits for
/// the tenant row is seen by it (`READ COMMITTED`): a create and a
/// widening update, each applied at once (the gate off) and pending (under
/// it), and the approve of a pending create and of a pending update each
/// wait for the uncommitted tenant status write and are then
/// `TenantDisabled`, writing nothing. While each waits it holds no egress
/// entry and no source row: the tenant row comes before both in the lock
/// order. A request or an approval that holds the tenant row `FOR SHARE`
/// makes a tenant status write wait, and another `FOR SHARE` does not.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_source_write_waits_for_a_tenant_disable_and_then_refuses() {
    let (db, pool) = seeded().await;
    let source = direct_create(&pool, &oidc("src_0", DISCOVERY)).await;
    set_policy(&pool, true, false).await;
    let create_op =
        pending(submit_create(&pool, "key_trust", "op_c", true, &oidc("src_1", DISCOVERY)).await);
    let update_op = pending(
        submit_update(
            &pool,
            "key_trust",
            "op_u",
            true,
            ("src_0", 1),
            &renamed(&source, "renamed"),
        )
        .await,
    );
    let prepared_create = prepare(&pool, "key_sec1", "op_c").await.unwrap();

    // Held: a pending request and an approval each keep the tenant row
    // `FOR SHARE` until they commit.
    let (mut holder, _) = connection(&pool).await;
    let mut held = holder.begin().await.unwrap();
    let event_id = "evt_op_h".to_owned();
    pending(
        submit_create_source(
            &mut held,
            &submission("key_trust", "op_h", &event_id, true),
            &oidc("src_2", DISCOVERY),
        )
        .await,
    );
    assert!(conflicts(&pool, "tenant", "id", "ten_a", "FOR NO KEY UPDATE").await);
    assert!(!conflicts(&pool, "tenant", "id", "ten_a", "FOR SHARE").await);
    held.rollback().await.unwrap();
    let mut held = holder.begin().await.unwrap();
    let clock = TestClock::new(at(10));
    applied_source(
        approve_in(
            &mut held,
            "key_sec1",
            &prepared_create,
            &echo(&create_op),
            &*clock,
        )
        .await,
    );
    assert!(conflicts(&pool, "tenant", "id", "ten_a", "FOR NO KEY UPDATE").await);
    assert!(!conflicts(&pool, "tenant", "id", "ten_a", "FOR SHARE").await);
    held.rollback().await.unwrap();
    holder.close().await.unwrap();

    for case in [
        "applied create",
        "applied update",
        "create",
        "update",
        "approve create",
        "approve update",
    ] {
        // The applied cases with the gate off, the others under it.
        set_policy(&pool, !case.starts_with("applied"), false).await;
        let before = snapshot(&pool).await;
        let (mut disabler, disabler_pid) = connection(&pool).await;
        let mut disabling = disabler.begin().await.unwrap();
        sqlx::query(
            "UPDATE tenant SET status = 'disabled', revision = revision + 1 WHERE id = 'ten_a'",
        )
        .execute(&mut *disabling)
        .await
        .unwrap();
        let (pid, task): (i32, JoinHandle<Result<(), String>>) = match case {
            "create" | "applied create" => {
                let (pid, task) =
                    spawn_submit_create(&pool, "op_x", oidc("src_3", DISCOVERY)).await;
                (pid, tokio::spawn(outcome_of(task)))
            }
            "update" | "applied update" => {
                let (mut connection, pid) = connection(&pool).await;
                let changes = renamed(&source, "other");
                let task = tokio::spawn(async move {
                    let mut transaction = connection.begin().await.unwrap();
                    let result = submit_update_source(
                        &mut transaction,
                        &submission("key_trust", "op_y", "evt_op_y", true),
                        "ten_a",
                        "src_0",
                        1,
                        &changes,
                    )
                    .await;
                    transaction.commit().await.unwrap();
                    connection.close().await.unwrap();
                    result.map(|_| ()).map_err(|e| format!("{e:?}"))
                });
                (pid, task)
            }
            approve_case => {
                let (id, op) = if approve_case == "approve create" {
                    ("op_c", &create_op)
                } else {
                    ("op_u", &update_op)
                };
                let prepared = prepare(&pool, "key_sec1", id).await.unwrap();
                let (pid, task) =
                    spawn_approve(&pool, "key_sec1", prepared, echo(op), clock.clone()).await;
                (pid, tokio::spawn(outcome_of(task)))
            }
        };
        wait_until_blocked(&pool, pid, disabler_pid, &task).await;
        // Waiting at the tenant row: no entry and no source row held yet.
        assert!(
            !conflicts(
                &pool,
                "egress_allowlist_entry",
                "id",
                "egr_disc",
                "FOR NO KEY UPDATE"
            )
            .await,
            "{case}"
        );
        assert!(
            !conflicts(&pool, "trust_source", "id", "src_0", "FOR NO KEY UPDATE").await,
            "{case}"
        );
        disabling.commit().await.unwrap();
        disabler.close().await.unwrap();
        let result = finished(task).await;
        let expected = if case.starts_with("approve") {
            "Source(TenantDisabled)"
        } else {
            "TenantDisabled"
        };
        assert_eq!(result, Err(expected.to_owned()), "{case}");
        assert_eq!(snapshot(&pool).await, before, "{case}");
        set_tenant(&pool, "ten_a", "enabled").await;
    }
    // Only the held approval above sampled the clock, and rolled back.
    assert_eq!(clock.samples(), 1);
    for id in ["op_c", "op_u"] {
        assert_eq!(operation(&pool, id).await.outcome, "pending", "{id}");
    }
    assert_eq!(source_row(&pool, "src_0").await.unwrap(), source);
    db.drop([pool]).await;
}

/// A disable-only update, the short disable and the full replace alike,
/// reads the tenant row `FOR SHARE` as a widening one does (deliberate,
/// lead ruling 2026-12-11: one lock order whatever the class), and is never
/// refused for it: held, each makes a tenant status write wait (a
/// `FOR NO KEY UPDATE` conflicts) and another `FOR SHARE` does not; and
/// each waits for an uncommitted tenant disable, then applies in the
/// disabled tenant (the revision one more, outcome `success`).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_disable_only_update_waits_for_the_tenant_row_and_then_applies() {
    let (db, pool) = seeded().await;
    let short = direct_create(&pool, &oidc("src_0", DISCOVERY)).await;
    let full = direct_create(&pool, &oidc("src_1", DISCOVERY_2)).await;
    set_policy(&pool, true, false).await;

    // Held: each disable-only update keeps the tenant row `FOR SHARE`.
    let (mut holder, _) = connection(&pool).await;
    for case in ["short", "full"] {
        let mut held = holder.begin().await.unwrap();
        let event_id = format!("evt_held_{case}");
        let submission = submission("key_trust", "op_held", &event_id, false);
        let result = if case == "short" {
            disable_submitted(
                submit_disable_source(&mut held, &submission, ("ten_a", "src_0", 1)).await,
            )
        } else {
            let changes = with_status(&full, Status::Disabled);
            submit_update_source(&mut held, &submission, "ten_a", "src_1", 1, &changes).await
        };
        assert_eq!(applied(result).status, Status::Disabled, "{case}");
        assert!(
            conflicts(&pool, "tenant", "id", "ten_a", "FOR NO KEY UPDATE").await,
            "{case}"
        );
        assert!(
            !conflicts(&pool, "tenant", "id", "ten_a", "FOR SHARE").await,
            "{case}"
        );
        held.rollback().await.unwrap();
    }
    holder.close().await.unwrap();

    // Waiting: an uncommitted tenant disable holds each back, and each then
    // applies in the disabled tenant.
    for (case, id) in [("short", "src_0"), ("full", "src_1")] {
        let (mut disabler, disabler_pid) = connection(&pool).await;
        let mut disabling = disabler.begin().await.unwrap();
        sqlx::query(
            "UPDATE tenant SET status = 'disabled', revision = revision + 1 WHERE id = 'ten_a'",
        )
        .execute(&mut *disabling)
        .await
        .unwrap();
        let (mut connection, pid) = connection(&pool).await;
        let changes = with_status(&full, Status::Disabled);
        let task = tokio::spawn(async move {
            let event_id = format!("evt_op_{case}");
            let op = format!("op_{case}");
            let submission = submission("key_trust", &op, &event_id, false);
            let mut transaction = connection.begin().await.unwrap();
            let result = if case == "short" {
                disable_submitted(
                    submit_disable_source(&mut transaction, &submission, ("ten_a", "src_0", 1))
                        .await,
                )
            } else {
                submit_update_source(&mut transaction, &submission, "ten_a", "src_1", 1, &changes)
                    .await
            };
            transaction.commit().await.unwrap();
            connection.close().await.unwrap();
            result
        });
        wait_until_blocked(&pool, pid, disabler_pid, &task).await;
        disabling.commit().await.unwrap();
        disabler.close().await.unwrap();
        let row = applied(finished(task).await);
        assert_eq!(
            (row.id.as_str(), row.status, row.revision),
            (id, Status::Disabled, 2),
            "{case}"
        );
        let event = last_event(&pool).await;
        assert_eq!(
            (event.3.as_str(), event.4.as_str(), event.7.as_str()),
            ("trust_source.update", id, "success"),
            "{case}"
        );
        set_tenant(&pool, "ten_a", "enabled").await;
    }
    let stored = source_row(&pool, "src_0").await.unwrap();
    assert_eq!(
        stored,
        TrustSource {
            status: Status::Disabled,
            revision: 2,
            ..short
        }
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A cancel and a reject of a pending source operation read no tenant row
/// (both narrow): held, neither conflicts with a tenant status write
/// (`FOR NO KEY UPDATE` on the tenant row is free; the append's
/// `FOR KEY SHARE` does not conflict with it), while each holds its
/// operation row. Both apply in a disabled tenant.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_cancel_and_a_reject_read_no_tenant_row() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, false).await;
    pending(submit_create(&pool, "key_trust", "op_c", true, &oidc("src_c", DISCOVERY)).await);
    pending(submit_create(&pool, "key_trust", "op_r", true, &oidc("src_r", DISCOVERY)).await);
    set_tenant(&pool, "ten_a", "disabled").await;

    let (mut holder, _) = connection(&pool).await;
    for (cancel, key, op, expected) in [
        (true, "key_trust", "op_c", "cancelled"),
        (false, "key_sec1", "op_r", "rejected"),
    ] {
        let mut held = holder.begin().await.unwrap();
        revoke_in(&mut held, cancel, key, TEN_A, op).await.unwrap();
        // The probe sees the held transaction's locks: its operation row.
        assert!(
            conflicts(
                &pool,
                "administrative_operation",
                "id",
                op,
                "FOR NO KEY UPDATE"
            )
            .await,
            "{op}"
        );
        assert!(
            !conflicts(&pool, "tenant", "id", "ten_a", "FOR NO KEY UPDATE").await,
            "{op}"
        );
        held.commit().await.unwrap();
        assert_eq!(operation(&pool, op).await.outcome, expected);
    }
    holder.close().await.unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The constraint a refusal names when it is a `CHECK`'s or the string-list
/// domain's ([`RegistryError::Invariant`] of kind `Check`); any other
/// refusal fails the test, so that it never counts as an acceptance.
#[track_caller]
fn check_named(err: &RegistryError) -> Option<String> {
    match err {
        RegistryError::Invariant {
            kind: registry::InvariantKind::Check,
            constraint: Some(constraint),
        } => Some((*constraint).to_owned()),
        other => panic!("a refusal that is no check: {other:?}"),
    }
}

/// The check the gated create of `new` (the gate on, acknowledged) is
/// refused with, if any, rolled back.
async fn create_refusal(pool: &PgPool, new: &NewTrustSource) -> Option<String> {
    let mut transaction = pool.begin().await.unwrap();
    let submitted = submission("key_trust", "op_v", "evt_op_v", true);
    let result = submit_create_source(&mut transaction, &submitted, new).await;
    transaction.rollback().await.unwrap();
    match result {
        Ok(_) => None,
        Err(SourceWriteError::Registry(err)) => check_named(&err),
        Err(other) => panic!("{new:?}: {other:?}"),
    }
}

/// The check the database refuses the insert of `new` with (the bare
/// registry writer), if any, rolled back.
async fn insert_refusal(pool: &PgPool, new: &NewTrustSource) -> Option<String> {
    let mut transaction = pool.begin().await.unwrap();
    let result = registry::test_support::create_trust_source(&mut *transaction, new).await;
    transaction.rollback().await.unwrap();
    result.err().as_ref().and_then(check_named)
}

/// The check the gated update of `source` to `changes` (the gate on,
/// acknowledged) is refused with, if any, rolled back.
async fn update_refusal(
    pool: &PgPool,
    source: &TrustSource,
    changes: &TrustSourceChanges,
) -> Option<String> {
    let mut transaction = pool.begin().await.unwrap();
    let submitted = submission("key_trust", "op_v", "evt_op_v", true);
    let target = ("ten_a", source.id.as_str(), source.revision);
    let result = submit_update_source(
        &mut transaction,
        &submitted,
        target.0,
        target.1,
        target.2,
        changes,
    )
    .await;
    transaction.rollback().await.unwrap();
    match result {
        Ok(_) => None,
        Err(SourceWriteError::Registry(err)) => check_named(&err),
        Err(other) => panic!("{changes:?}: {other:?}"),
    }
}

/// The check the database refuses the update of `source` to `changes`
/// with (the bare registry writer), if any, rolled back.
async fn compare_and_set_refusal(
    pool: &PgPool,
    source: &TrustSource,
    changes: &TrustSourceChanges,
) -> Option<String> {
    let mut transaction = pool.begin().await.unwrap();
    let result = registry::test_support::update_trust_source(
        &mut *transaction,
        "ten_a",
        &source.id,
        source.revision,
        changes,
    )
    .await;
    transaction.rollback().await.unwrap();
    result.err().as_ref().and_then(check_named)
}

/// D27's plainly typed checks, which a request runs before any statement,
/// so before the others.
const TYPED_CHECKS: [&str; 11] = [
    "trust_source_algorithms_check",
    "trust_source_audiences_check",
    "trust_source_ca_bundle_ref_check",
    "trust_source_ca_fingerprint_check",
    "trust_source_cluster_id_check",
    "trust_source_exact_issuer_check",
    "trust_source_id_check",
    "trust_source_name_check",
    "trust_source_review_timeout_ms_check",
    "trust_source_reviewer_credential_ref_check",
    "trust_source_stale_revocation_acknowledged_check",
];

/// Asserts that a request's refusal agrees with the database's: the same
/// constraint, or, where a typed check and another both refuse, the typed
/// one for the request (refused before any statement) and for the database
/// the other, which sorts first. Whether the two differ.
#[track_caller]
fn assert_agrees(request: Option<&str>, database: Option<&str>, what: &str) -> bool {
    if request == database {
        return false;
    }
    let (Some(request), Some(database)) = (request, database) else {
        panic!("{what}: the request {request:?}, the database {database:?}");
    };
    assert!(
        TYPED_CHECKS.contains(&request) && !TYPED_CHECKS.contains(&database) && database < request,
        "{what}: the request {request}, the database {database}"
    );
    true
}

/// Values of a free-text member: a space, a C1 control, one byte over the
/// bound, both, the bound itself, empty, and one the checks accept.
fn text_values() -> Vec<String> {
    let long = "a".repeat(2049);
    vec![
        "a b".into(),
        "a\u{85}b".into(),
        long.clone(),
        format!("{long} "),
        "a".repeat(2048),
        String::new(),
        "a\u{a0}b".into(),
        // The bound is in bytes: 2048 of two-byte characters, then 2050.
        "é".repeat(1024),
        "é".repeat(1025),
    ]
}

/// The mutable members of a source, varied one at a time, then the
/// profile, the replay mode and the stale revocation acknowledgement
/// together: each a variant of `base` through `set`.
fn mutable_variants<T: Clone>(base: &T, set: impl Fn(&mut T, &Variant)) -> Vec<T> {
    let mut variants = Vec::new();
    let mut push = |variant: Variant| {
        let mut value = base.clone();
        set(&mut value, &variant);
        variants.push(value);
    };
    for value in text_values() {
        for member in [
            TextMember::Name,
            TextMember::Issuer,
            TextMember::CaBundle,
            TextMember::CaFingerprint,
            TextMember::Reviewer,
        ] {
            push(Variant::Text(member, value.clone()));
        }
    }
    for member in [
        TextMember::CaBundle,
        TextMember::CaFingerprint,
        TextMember::Reviewer,
    ] {
        push(Variant::Unset(member));
    }
    for value in [None, Some(DISCOVERY.to_owned())] {
        push(Variant::Discovery(value));
    }
    for value in [None, Some(TOKEN_REVIEW.to_owned())] {
        push(Variant::TokenReview(value));
    }
    for value in [None, Some(0), Some(-1), Some(5)] {
        push(Variant::Timeout(value));
    }
    for value in [
        None,
        Some(vec![]),
        Some(vec!["ES256".to_owned()]),
        Some(vec![String::new()]),
    ] {
        push(Variant::Algorithms(value));
    }
    for value in [
        vec![],
        vec![String::new()],
        vec!["a".to_owned(), "b".to_owned()],
    ] {
        push(Variant::Audiences(value));
    }
    for profile in [
        AssertionProfile::OnDemandJwt,
        AssertionProfile::ReusableJwt,
        AssertionProfile::ProjectedServiceAccount,
    ] {
        for replay in [ReplayMode::Reusable, ReplayMode::SingleUse] {
            for stale in [None, Some(true), Some(false)] {
                push(Variant::Shape(profile, replay, stale));
            }
        }
    }
    variants
}

/// A free-text member of a source.
#[derive(Clone, Copy, Debug)]
enum TextMember {
    Name,
    Issuer,
    CaBundle,
    CaFingerprint,
    Reviewer,
}

/// One change of [`mutable_variants`].
#[derive(Debug)]
enum Variant {
    Text(TextMember, String),
    Unset(TextMember),
    Discovery(Option<String>),
    TokenReview(Option<String>),
    Timeout(Option<i32>),
    Algorithms(Option<Vec<String>>),
    Audiences(Vec<String>),
    Shape(AssertionProfile, ReplayMode, Option<bool>),
}

/// The mutable members of a create or an update, as [`Variant`] sets them.
struct Mutable<'a> {
    name: &'a mut String,
    exact_issuer: &'a mut String,
    discovery_url: &'a mut Option<String>,
    token_review_endpoint: &'a mut Option<String>,
    ca_bundle_ref: &'a mut Option<String>,
    ca_fingerprint: &'a mut Option<String>,
    reviewer_credential_ref: &'a mut Option<String>,
    review_timeout_ms: &'a mut Option<i32>,
    audiences: &'a mut Vec<String>,
    algorithms: &'a mut Option<Vec<String>>,
    assertion_profile: &'a mut AssertionProfile,
    stale_revocation_acknowledged: &'a mut Option<bool>,
    replay_mode: &'a mut ReplayMode,
}

impl Mutable<'_> {
    fn apply(self, variant: &Variant) {
        match variant {
            Variant::Text(TextMember::Name, value) => value.clone_into(self.name),
            Variant::Text(TextMember::Issuer, value) => value.clone_into(self.exact_issuer),
            Variant::Text(TextMember::CaBundle, value) => *self.ca_bundle_ref = Some(value.clone()),
            Variant::Text(TextMember::CaFingerprint, value) => {
                *self.ca_fingerprint = Some(value.clone());
            }
            Variant::Text(TextMember::Reviewer, value) => {
                *self.reviewer_credential_ref = Some(value.clone());
            }
            Variant::Unset(TextMember::CaBundle) => *self.ca_bundle_ref = None,
            Variant::Unset(TextMember::CaFingerprint) => *self.ca_fingerprint = None,
            Variant::Unset(_) => *self.reviewer_credential_ref = None,
            Variant::Discovery(value) => value.clone_into(self.discovery_url),
            Variant::TokenReview(value) => value.clone_into(self.token_review_endpoint),
            Variant::Timeout(value) => *self.review_timeout_ms = *value,
            Variant::Algorithms(value) => value.clone_into(self.algorithms),
            Variant::Audiences(value) => value.clone_into(self.audiences),
            Variant::Shape(profile, replay, stale) => {
                *self.assertion_profile = *profile;
                *self.replay_mode = *replay;
                *self.stale_revocation_acknowledged = *stale;
            }
        }
    }
}

fn set_new(new: &mut NewTrustSource, variant: &Variant) {
    Mutable {
        name: &mut new.name,
        exact_issuer: &mut new.exact_issuer,
        discovery_url: &mut new.discovery_url,
        token_review_endpoint: &mut new.token_review_endpoint,
        ca_bundle_ref: &mut new.ca_bundle_ref,
        ca_fingerprint: &mut new.ca_fingerprint,
        reviewer_credential_ref: &mut new.reviewer_credential_ref,
        review_timeout_ms: &mut new.review_timeout_ms,
        audiences: &mut new.audiences,
        algorithms: &mut new.algorithms,
        assertion_profile: &mut new.assertion_profile,
        stale_revocation_acknowledged: &mut new.stale_revocation_acknowledged,
        replay_mode: &mut new.replay_mode,
    }
    .apply(variant);
}

fn set_changes(changes: &mut TrustSourceChanges, variant: &Variant) {
    Mutable {
        name: &mut changes.name,
        exact_issuer: &mut changes.exact_issuer,
        discovery_url: &mut changes.discovery_url,
        token_review_endpoint: &mut changes.token_review_endpoint,
        ca_bundle_ref: &mut changes.ca_bundle_ref,
        ca_fingerprint: &mut changes.ca_fingerprint,
        reviewer_credential_ref: &mut changes.reviewer_credential_ref,
        review_timeout_ms: &mut changes.review_timeout_ms,
        audiences: &mut changes.audiences,
        algorithms: &mut changes.algorithms,
        assertion_profile: &mut changes.assertion_profile,
        stale_revocation_acknowledged: &mut changes.stale_revocation_acknowledged,
        replay_mode: &mut changes.replay_mode,
    }
    .apply(variant);
}

/// The checks a gated request runs on the caller's own values before it
/// queues a write (lead ruling, 2026-12-24) agree with the database's: for
/// each kind of source, every mutable member varied (the free-text members
/// with a space, a C1 control, over 2048 bytes, empty; a member of another
/// kind set or one of the kind unset; the lists; every profile, replay
/// mode and stale revocation acknowledgement together), and a create's IDs
/// over 255 bytes, the gated create and update (the gate on) are refused
/// with a `CHECK` exactly when the bare registry writer's statement is,
/// naming the same constraint, so the order by name holds where several
/// refuse (where one of D27's typed checks and another both refuse, the
/// request names the typed one, which it runs before any statement).
/// Then every character from U+0001 to U+00A0 (U+0000 is not `text`) in
/// each free-text member: refused exactly when `[[:space:][:cntrl:]]`
/// under `"C"` matches it, by the request and the insert alike. Nothing is
/// written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_value_checks_agree_with_the_database() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, false).await;
    let bases = [oidc("src_v", DISCOVERY), k8s("src_v"), uploaded("src_v")];
    let before = snapshot(&pool).await;
    let (mut refusals, mut both) = (0, 0);
    for base in &bases {
        let mut creates = mutable_variants(base, set_new);
        for id in ["a".repeat(256), "a".repeat(255), String::new()] {
            creates.push(NewTrustSource { id, ..base.clone() });
        }
        for cluster in [None, Some(String::new()), Some("c".repeat(256))] {
            creates.push(NewTrustSource {
                cluster_id: cluster,
                ..base.clone()
            });
        }
        for keyset in [None, Some("ks_1".to_owned()), Some("k".repeat(256))] {
            creates.push(NewTrustSource {
                jwks_keyset_id: keyset,
                ..base.clone()
            });
        }
        let mut accepted = 0;
        for new in &creates {
            let database = insert_refusal(&pool, new).await;
            refusals += usize::from(database.is_some());
            accepted += usize::from(database.is_none());
            let request = create_refusal(&pool, new).await;
            let what = format!("{new:?}");
            both += usize::from(assert_agrees(
                request.as_deref(),
                database.as_deref(),
                &what,
            ));
        }
        // Each kind accepts some of them.
        assert!(accepted > 10, "{:?} {accepted}", base.kind);
    }
    assert!(refusals > 100 && both < refusals, "{refusals} {both}");
    assert_eq!(snapshot(&pool).await, before);

    // The bounds count bytes, not characters.
    let base = oidc("src_b", DISCOVERY);
    let named = |name: String| NewTrustSource {
        name,
        ..base.clone()
    };
    let new = named("é".repeat(1024));
    assert_eq!(create_refusal(&pool, &new).await, None);
    let new = named("é".repeat(1025));
    assert_eq!(
        create_refusal(&pool, &new).await.as_deref(),
        Some("trust_source_name_octet_length_check")
    );
    let new = NewTrustSource {
        id: "é".repeat(128),
        ..base.clone()
    };
    for refusal in [
        create_refusal(&pool, &new).await,
        insert_refusal(&pool, &new).await,
    ] {
        assert_eq!(
            refusal.as_deref(),
            Some("trust_source_id_octet_length_check")
        );
    }

    let mut stored = Vec::new();
    for new in [oidc("src_o", DISCOVERY), k8s("src_k"), uploaded("src_u")] {
        stored.push(direct_create(&pool, &new).await);
    }
    let before = snapshot(&pool).await;
    let (mut refused, mut both) = (0, 0);
    for source in &stored {
        for update in mutable_variants(&changes(source), set_changes) {
            let database = compare_and_set_refusal(&pool, source, &update).await;
            let request = update_refusal(&pool, source, &update).await;
            refused += usize::from(database.is_some());
            let what = format!("{:?} {update:?}", source.kind);
            both += usize::from(assert_agrees(
                request.as_deref(),
                database.as_deref(),
                &what,
            ));
        }
    }
    assert!(refused > 100 && both < refused, "{refused} {both}");
    assert_eq!(snapshot(&pool).await, before);

    // An update's refusals keep their order: an unknown algorithm name
    // before a member of another kind, as with the gate off.
    let oidc_stored = &stored[0];
    let update = TrustSourceChanges {
        algorithms: Some(vec!["EdDSA".into(), "bogus".into()]),
        review_timeout_ms: Some(5000),
        ..changes(oidc_stored)
    };
    let target = (oidc_stored.id.as_str(), oidc_stored.revision);
    let refused = submit_update(&pool, "key_trust", "op_order", true, target, &update).await;
    assert!(
        matches!(refused, Err(SourceWriteError::AlgorithmName { .. })),
        "{refused:?}"
    );
    assert_eq!(snapshot(&pool).await, before);

    // Every character from U+0001 to U+00A0 in each free-text member.
    let base = k8s("src_c");
    for member in [
        TextMember::Name,
        TextMember::Issuer,
        TextMember::CaBundle,
        TextMember::CaFingerprint,
        TextMember::Reviewer,
    ] {
        let mut refused_count = 0;
        for code in 1..=0xa0_u32 {
            let c = char::from_u32(code).unwrap();
            let mut new = base.clone();
            set_new(&mut new, &Variant::Text(member, format!("a{c}{code}")));
            let database = insert_refusal(&pool, &new).await;
            refused_count += usize::from(database.is_some());
            assert_eq!(
                create_refusal(&pool, &new).await,
                database,
                "{member:?} U+{code:04X}"
            );
        }
        // U+0001 to U+0020, U+007F to U+009F.
        assert_eq!(refused_count, 32 + 33, "{member:?}");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}
