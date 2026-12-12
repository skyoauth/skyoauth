//! The `lock_timeout` and `statement_timeout` of the admin writes (tasks,
//! "S7 router hardening", admin write timeouts) on a real database, driven
//! with `tower::ServiceExt::oneshot` through the tests' fake acceptor
//! (`admin_http::test_support::with_admin_peer`), with a test's bounds
//! (`AdminState::with_write_timeouts`): a `lock_timeout` of 200 ms and a
//! `statement_timeout` of 5 s, or the two the other way round.
//!
//! While a second session holds, uncommitted, a row a write locks (the
//! tenant row's status `UPDATE`, the policy row, the caller's credential
//! row, the keyset row, an operation row `FOR UPDATE`), the trust source
//! short disable, create and update, the keyset version create, the
//! widening toggle, and the approve, cancel and reject each answer 503
//! `auth_unavailable` with `Retry-After: 1`, not before the bound and well
//! before the default `statement_timeout` of 30 s, and write nothing: no
//! operation, event, source, version or policy change, an operation still
//! pending. With the audit chain head held, a write times out after its
//! own statements ran (the source's `UPDATE`, the approve's insert, seen
//! as their table locks while the write waits), and they are rolled back.
//! The approve's `prepare_approval` and the reads, outside the write's
//! transaction, are not delayed; another operator's write is not either. A
//! `FOR SHARE` holder of the tenant and policy rows blocks no write. Once
//! the holder ends, the same requests apply. That the bounds are set for
//! the transaction only, before the credential check, and that a
//! statement past the `statement_timeout` is cut while one past the
//! `lock_timeout` alone is not, are the unit tests' of `admin_http::write`.
//!
//! The operators, tenant, keyset, egress entry and policy row are seeded
//! with plain SQL; every source, version and operation comes from the
//! routes.
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` (see
//! `common/mod.rs`); each creates and drops its own database. They are
//! registry tests, not conformance scenarios.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use common::TestDb;
use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::{AdminState, admin_router, test_support::with_admin_peer},
    ids::test_support::SequentialIds,
    operation::Clock,
    persistence::{
        self, PgPool,
        registry::{ChainVerdict, verify_audit_chain},
    },
};
use sqlx::{Postgres, Transaction};
use tower::ServiceExt;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
/// One hour in microseconds: the server's clock is `T0` plus this.
const HOUR: u64 = 3_600_000_000;

/// `ten_a`'s `trust_admin`.
const KEY_TRUST: &str = "spki-sha256:trust";
/// An instance `security_admin`: the approver and the toggle's caller.
const KEY_SEC: &str = "spki-sha256:sec";

const DISCOVERY: &str = "https://issuer.example/.well-known/openid-configuration";
const SOURCES_A: &str = "/admin/v1/tenants/ten_a/trust-sources";
const VERSIONS_A: &str = "/admin/v1/tenants/ten_a/keysets/ks_1/versions";
const OP_A: &str = "/admin/v1/tenants/ten_a/operations";
const POLICY: &str = "/admin/v1/instance-security-policy";

/// Key A of `admin_http_keysets.rs`, a P-256 public key.
const A_X: &str = "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4";
const A_Y: &str = "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM";

/// The test's `lock_timeout`.
const LOCK: Duration = Duration::from_millis(200);
/// The test's `statement_timeout`, past every wait of a lock.
const STATEMENT: Duration = Duration::from_secs(5);
/// How long a request may take before the test fails instead of hanging:
/// an unbounded wait.
const HANG: Duration = Duration::from_secs(10);

fn micros(micros: u64) -> i64 {
    i64::try_from(T0 + micros).unwrap()
}

/// The server's clock: one hour after `T0`.
struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_micros(T0 + HOUR)
    }
}

/// The state every router of a test derives from, so that they share one
/// ID generator.
fn state(pool: &PgPool) -> AdminState {
    AdminState::new(pool.clone(), Arc::new(FixedClock)).with_ids(Arc::new(SequentialIds::new()))
}

/// The router of `state` with the writes' bounds `lock` and `statement`.
fn bounded(state: &AdminState, lock: Duration, statement: Duration) -> Router {
    admin_router(state.clone().with_write_timeouts(lock, statement))
}

/// The seeded database (plain SQL): the policy row (revision 1, the gate
/// off), the tenant `ten_a` with the keyset `ks_1`, the egress entry of
/// [`DISCOVERY`], and the operators of [`KEY_TRUST`] and [`KEY_SEC`].
async fn seeded() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO instance_security_policy \
           (instance_id, widening_second_approver, single_actor_mode) VALUES ($1, false, false)",
    )
    .bind(INSTANCE_ID)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tenant (id, name, secret_namespace, status) VALUES \
           ('ten_a', 'Tenant A', 'ns_a', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO trust_keyset (id, tenant_id, name, status) VALUES \
           ('ks_1', 'ten_a', 'keyset-1', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO egress_allowlist_entry (id, purpose, exact_destination, status) \
         VALUES ('egr_disc', 'oidc_discovery', $1, 'enabled')",
    )
    .bind(DISCOVERY)
    .execute(&pool)
    .await
    .unwrap();
    for (admin, key, role, tenant) in [
        ("adm_trust", KEY_TRUST, "trust_admin", Some("ten_a")),
        ("adm_sec", KEY_SEC, "security_admin", None),
    ] {
        sqlx::query(
            "INSERT INTO admin_identity (id, status, created_at) \
             VALUES ($1, 'enabled', timestamptz 'epoch' + $2 * interval '1 microsecond')",
        )
        .bind(admin)
        .bind(micros(0))
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO admin_credential \
               (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) \
             VALUES ($1, $2, $3, 'ed25519', 'deployment/operator-ca', 'enabled')",
        )
        .bind(format!("crd_{admin}"))
        .bind(admin)
        .bind(key)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
             VALUES ($1, $2, $3, $4, 'enabled')",
        )
        .bind(format!("rb_{admin}"))
        .bind(admin)
        .bind(role)
        .bind(tenant)
        .execute(&pool)
        .await
        .unwrap();
    }
    (db, pool)
}

/// A response: its status, `Retry-After` and JSON body, and how long it
/// took.
#[derive(Debug)]
struct Answer {
    status: StatusCode,
    retry_after: Option<String>,
    body: Value,
    elapsed: Duration,
}

/// `body` sent by `key` to `method uri`; fails the test when the answer
/// takes longer than [`HANG`].
async fn send(router: &Router, key: &str, method: Method, uri: &str, body: &Value) -> Answer {
    let text = if method == Method::GET {
        String::new()
    } else {
        body.to_string()
    };
    let request = Request::builder()
        .method(&method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(text))
        .unwrap();
    let request = with_admin_peer(request, key);
    let start = Instant::now();
    let response = tokio::time::timeout(HANG, router.clone().oneshot(request))
        .await
        .unwrap_or_else(|_| panic!("{method} {uri} waited past {HANG:?}"))
        .unwrap();
    let elapsed = start.elapsed();
    let status = response.status();
    let retry_after = (response.headers().get(header::RETRY_AFTER))
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    Answer {
        status,
        retry_after,
        body: serde_json::from_slice(&bytes).unwrap(),
        elapsed,
    }
}

async fn post(router: &Router, key: &str, uri: &str, body: &Value) -> Answer {
    send(router, key, Method::POST, uri, body).await
}

async fn patch(router: &Router, key: &str, uri: &str, body: &Value) -> Answer {
    send(router, key, Method::PATCH, uri, body).await
}

async fn get(router: &Router, key: &str, uri: &str) -> Answer {
    send(router, key, Method::GET, uri, &Value::Null).await
}

/// `answer` is the 503 of a timeout: `auth_unavailable` with
/// `Retry-After: 1`, not before `bound` and well before the default
/// `statement_timeout`.
#[track_caller]
fn assert_timed_out(answer: &Answer, bound: Duration) {
    assert_eq!(
        answer.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{:?}",
        answer.body
    );
    assert_eq!(answer.retry_after.as_deref(), Some("1"));
    assert_eq!(answer.body, json!({"error": "auth_unavailable"}));
    assert!(answer.elapsed >= bound, "{:?}", answer.elapsed);
    assert!(
        answer.elapsed < Duration::from_secs(5),
        "{:?}",
        answer.elapsed
    );
}

#[track_caller]
fn assert_status(answer: &Answer, status: StatusCode) {
    assert_eq!(answer.status, status, "{:?}", answer.body);
    assert_eq!(answer.retry_after, None);
}

/// An `oidc_discovery` create body named `name` on [`DISCOVERY`], enabled,
/// acknowledged.
fn oidc(name: &str) -> Value {
    json!({
        "name": name,
        "kind": "oidc_discovery",
        "exact_issuer": "https://issuer.example",
        "discovery_url": DISCOVERY,
        "jwks_keyset_id": null,
        "token_review_endpoint": null,
        "ca_bundle_ref": null,
        "ca_fingerprint": null,
        "reviewer_credential_ref": null,
        "review_timeout_ms": null,
        "audiences": ["https://identity.example.com"],
        "algorithms": ["ES256"],
        "proof_bounds": {"max_ttl_s": 600},
        "assertion_profile": "on_demand_jwt",
        "stale_revocation_acknowledged": null,
        "replay_mode": "single_use",
        "status": "enabled",
        "acknowledge_widening": true,
    })
}

/// The fifteen mutable members of a source, as an update names them.
const MUTABLE: [&str; 15] = [
    "name",
    "exact_issuer",
    "discovery_url",
    "token_review_endpoint",
    "ca_bundle_ref",
    "ca_fingerprint",
    "reviewer_credential_ref",
    "review_timeout_ms",
    "audiences",
    "algorithms",
    "proof_bounds",
    "assertion_profile",
    "stale_revocation_acknowledged",
    "replay_mode",
    "status",
];

/// The full update of `object` (a source as a write answers it) that
/// renames it to `name`, acknowledged, at its revision.
fn renamed(object: &Value, name: &str) -> Value {
    let mut body = json!({"expected_revision": object["revision"], "acknowledge_widening": true});
    for member in MUTABLE {
        body[member] = object[member].clone();
    }
    body["name"] = json!(name);
    body
}

fn short_disable(expected_revision: i64) -> Value {
    json!({"status": "disabled", "expected_revision": expected_revision})
}

fn source_uri(source: &str) -> String {
    format!("{SOURCES_A}/{source}")
}

/// A keyset version create body: key A as `kid`, enabled from `T0`, no
/// expiry, acknowledged.
fn version(kid: &str) -> Value {
    json!({
        "public_jwks": {"keys": [{"kty": "EC", "kid": kid, "crv": "P-256", "x": A_X, "y": A_Y}]},
        "effective_at": micros(0),
        "expires_at": null,
        "status": "enabled",
        "provenance": {"supplied_by": "operator", "via": ["upload"]},
        "acknowledge_widening": true,
    })
}

/// The applied source of `answer` (201 or 200).
#[track_caller]
fn applied(answer: &Answer, status: StatusCode) -> Value {
    assert_status(answer, status);
    assert_eq!(answer.body["result"], "applied");
    answer.body["object"].clone()
}

/// The ID and the approve body of the pending operation of `answer` (202).
#[track_caller]
fn pending(answer: &Answer) -> (String, Value) {
    assert_status(answer, StatusCode::ACCEPTED);
    let operation = &answer.body["operation"];
    assert_eq!(operation["outcome"], "pending");
    let echo = json!({
        "request_digest": operation["request_digest"],
        "expected_revision": operation["expected_revision"],
    });
    (operation["id"].as_str().unwrap().to_owned(), echo)
}

fn operation_uri(id: &str, action: &str) -> String {
    format!("{OP_A}/{id}/{action}")
}

/// What a write could change: the operation rows, the audit events, the
/// trust sources, the keyset versions and the policy and tenant rows.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in [
        "SELECT id || ':' || outcome || ':' || revision FROM administrative_operation ORDER BY id",
        "SELECT id || ':' || action || ':' || outcome FROM audit_event ORDER BY id",
        "SELECT id || ':' || name || ':' || status || ':' || revision \
           FROM trust_source ORDER BY id",
        "SELECT id || ':' || status || ':' || revision FROM trust_keyset_version ORDER BY id",
        "SELECT widening_second_approver || ':' || revision FROM instance_security_policy",
        "SELECT id || ':' || status || ':' || revision FROM tenant ORDER BY id",
    ] {
        let found: Vec<String> = sqlx::query_scalar(statement).fetch_all(pool).await.unwrap();
        rows.push(statement.to_owned());
        rows.extend(found);
    }
    rows
}

async fn assert_chain_intact(pool: &PgPool) {
    let mut connection = pool.acquire().await.unwrap();
    let verdict = verify_audit_chain(&mut connection).await.unwrap();
    assert!(
        matches!(verdict, ChainVerdict::Intact { .. }),
        "{verdict:?}"
    );
}

/// A second session's transaction on `holders` that has run `statements`
/// and holds their locks until it ends.
async fn hold(holders: &PgPool, statements: &[&'static str]) -> Transaction<'static, Postgres> {
    let mut holder = holders.begin().await.unwrap();
    for &statement in statements {
        sqlx::query(statement)
            .execute(&mut *holder)
            .await
            .unwrap_or_else(|err| panic!("{statement}: {err}"));
    }
    holder
}

/// The tenant status write of an incident that never finishes.
const DISABLE_TENANT: &str =
    "UPDATE tenant SET status = 'disabled', revision = revision + 1 WHERE id = 'ten_a'";

/// The widening toggle's body at `expected_revision`.
fn toggle(on: bool, expected_revision: i64) -> Value {
    json!({
        "widening_second_approver": on,
        "expected_revision": expected_revision,
        "acknowledge_widening": true,
    })
}

/// The policy row set to the gate `on`, as `admin_http_sources.rs` sets it.
async fn set_gate(pool: &PgPool, on: bool) {
    sqlx::query(
        "UPDATE instance_security_policy \
         SET widening_second_approver = $1, revision = revision + 1 \
         WHERE widening_second_approver <> $1",
    )
    .bind(on)
    .execute(pool)
    .await
    .unwrap();
}

/// With the tenant row's status `UPDATE` held, the trust source short
/// disable (the incident path), create and full update each wait for the
/// tenant row `FOR SHARE` no longer than the `lock_timeout`: 503 with
/// `Retry-After: 1`, nothing written. With a short `statement_timeout` and
/// a long `lock_timeout` instead, the short disable's wait is the same 503
/// (`57014`). Once the holder rolls back, the same requests apply.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_held_tenant_row_bounds_the_source_writes() {
    let (db, pool) = seeded().await;
    let holders = db.pool().await;
    let state = state(&pool);
    let router = bounded(&state, LOCK, STATEMENT);
    let object = applied(
        &post(&router, KEY_TRUST, SOURCES_A, &oidc("source-1")).await,
        StatusCode::CREATED,
    );
    let id = object["id"].as_str().unwrap().to_owned();
    let before = snapshot(&pool).await;

    let holder = hold(&holders, &[DISABLE_TENANT]).await;
    let refused = [
        (Method::PATCH, source_uri(&id), short_disable(1)),
        (Method::POST, SOURCES_A.to_owned(), oidc("source-2")),
        (Method::PATCH, source_uri(&id), renamed(&object, "renamed")),
    ];
    for (method, uri, body) in &refused {
        let answer = send(&router, KEY_TRUST, method.clone(), uri, body).await;
        assert_timed_out(&answer, LOCK);
    }
    let statement_bound = bounded(&state, STATEMENT, LOCK);
    let answer = patch(
        &statement_bound,
        KEY_TRUST,
        &source_uri(&id),
        &short_disable(1),
    )
    .await;
    assert_timed_out(&answer, LOCK);
    // The read of the source is not delayed.
    assert_status(
        &get(&router, KEY_TRUST, &source_uri(&id)).await,
        StatusCode::OK,
    );
    assert_eq!(snapshot(&pool).await, before);
    holder.rollback().await.unwrap();

    applied(
        &post(&router, KEY_TRUST, SOURCES_A, &oidc("source-2")).await,
        StatusCode::CREATED,
    );
    let object = applied(
        &patch(
            &router,
            KEY_TRUST,
            &source_uri(&id),
            &renamed(&object, "renamed"),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(object["revision"], 2);
    let object = applied(
        &patch(&router, KEY_TRUST, &source_uri(&id), &short_disable(2)).await,
        StatusCode::OK,
    );
    assert_eq!(
        (object["status"].as_str(), object["revision"].as_i64()),
        (Some("disabled"), Some(3))
    );
    assert_chain_intact(&pool).await;
    db.drop([pool, holders]).await;
}

/// With the policy row held `FOR UPDATE`, the widening toggle, the short
/// disable and a create each time out, writing nothing; once the holder
/// commits, the same requests apply.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_held_policy_row_bounds_the_toggle_and_the_source_writes() {
    let (db, pool) = seeded().await;
    let holders = db.pool().await;
    let router = bounded(&state(&pool), LOCK, STATEMENT);
    let object = applied(
        &post(&router, KEY_TRUST, SOURCES_A, &oidc("source-1")).await,
        StatusCode::CREATED,
    );
    let id = object["id"].as_str().unwrap().to_owned();
    let before = snapshot(&pool).await;

    let holder = hold(
        &holders,
        &["SELECT 1 FROM instance_security_policy FOR UPDATE"],
    )
    .await;
    assert_timed_out(
        &patch(&router, KEY_SEC, POLICY, &toggle(true, 1)).await,
        LOCK,
    );
    assert_timed_out(
        &patch(&router, KEY_TRUST, &source_uri(&id), &short_disable(1)).await,
        LOCK,
    );
    assert_timed_out(
        &post(&router, KEY_TRUST, SOURCES_A, &oidc("source-2")).await,
        LOCK,
    );
    assert_status(&get(&router, KEY_SEC, POLICY).await, StatusCode::OK);
    assert_eq!(snapshot(&pool).await, before);
    holder.commit().await.unwrap();

    applied(
        &patch(&router, KEY_TRUST, &source_uri(&id), &short_disable(1)).await,
        StatusCode::OK,
    );
    applied(
        &post(&router, KEY_TRUST, SOURCES_A, &oidc("source-2")).await,
        StatusCode::CREATED,
    );
    // The toggle needs a second approver: pending.
    pending(&patch(&router, KEY_SEC, POLICY, &toggle(true, 1)).await);
    assert_chain_intact(&pool).await;
    db.drop([pool, holders]).await;
}

/// With the caller's credential row held `FOR UPDATE`, its writes wait for
/// their operator rows `FOR SHARE` no longer than the `lock_timeout`, and
/// write nothing; its reads, which lock no row, and another operator's
/// write are not delayed. Once the holder rolls back, the write applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_held_operator_row_bounds_the_operators_writes() {
    let (db, pool) = seeded().await;
    let holders = db.pool().await;
    let router = bounded(&state(&pool), LOCK, STATEMENT);
    let object = applied(
        &post(&router, KEY_TRUST, SOURCES_A, &oidc("source-1")).await,
        StatusCode::CREATED,
    );
    let id = object["id"].as_str().unwrap().to_owned();
    let before = snapshot(&pool).await;

    let holder = hold(
        &holders,
        &["SELECT 1 FROM admin_credential WHERE id = 'crd_adm_trust' FOR UPDATE"],
    )
    .await;
    assert_timed_out(
        &patch(&router, KEY_TRUST, &source_uri(&id), &short_disable(1)).await,
        LOCK,
    );
    assert_timed_out(
        &post(&router, KEY_TRUST, SOURCES_A, &oidc("source-2")).await,
        LOCK,
    );
    assert_timed_out(
        &post(&router, KEY_TRUST, VERSIONS_A, &version("k1")).await,
        LOCK,
    );
    assert_status(&get(&router, KEY_TRUST, SOURCES_A).await, StatusCode::OK);
    assert_eq!(snapshot(&pool).await, before);
    pending(&patch(&router, KEY_SEC, POLICY, &toggle(true, 1)).await);
    holder.rollback().await.unwrap();

    applied(
        &patch(&router, KEY_TRUST, &source_uri(&id), &short_disable(1)).await,
        StatusCode::OK,
    );
    assert_chain_intact(&pool).await;
    db.drop([pool, holders]).await;
}

/// With the keyset row held `FOR UPDATE`, a keyset version create waits for
/// it `FOR NO KEY UPDATE` no longer than the `lock_timeout` and writes no
/// version; the credential check outside the transaction is not delayed.
/// Once the holder commits, the same create applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_held_keyset_row_bounds_the_keyset_version_create() {
    let (db, pool) = seeded().await;
    let holders = db.pool().await;
    let router = bounded(&state(&pool), LOCK, STATEMENT);
    let before = snapshot(&pool).await;
    let holder = hold(
        &holders,
        &["SELECT 1 FROM trust_keyset WHERE id = 'ks_1' FOR UPDATE"],
    )
    .await;
    assert_timed_out(
        &post(&router, KEY_TRUST, VERSIONS_A, &version("k1")).await,
        LOCK,
    );
    assert_status(&get(&router, KEY_TRUST, VERSIONS_A).await, StatusCode::OK);
    assert_eq!(snapshot(&pool).await, before);
    holder.commit().await.unwrap();

    let object = applied(
        &post(&router, KEY_TRUST, VERSIONS_A, &version("k1")).await,
        StatusCode::CREATED,
    );
    assert_eq!(object["status"], "enabled");
    assert_chain_intact(&pool).await;
    db.drop([pool, holders]).await;
}

/// Under the gate: with the tenant row's status `UPDATE` held, the approve
/// of a pending trust source create waits for the tenant row no longer
/// than the `lock_timeout`, and the operation stays pending; its
/// `prepare_approval`, outside the transaction, does not wait for the row
/// (the approve of an unknown operation answers its 404, which it would
/// never do while waiting: no timeout bounds that read), nor does the
/// operation's read. With
/// two operation rows held `FOR UPDATE`, their cancel and reject time out
/// the same way. Once the holders end, the three apply.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_held_lock_bounds_the_approve_cancel_and_reject() {
    let (db, pool) = seeded().await;
    let holders = db.pool().await;
    let router = bounded(&state(&pool), LOCK, STATEMENT);
    set_gate(&pool, true).await;
    let (approved, echo) = pending(&post(&router, KEY_TRUST, SOURCES_A, &oidc("one")).await);
    let (cancelled, _) = pending(&post(&router, KEY_TRUST, SOURCES_A, &oidc("two")).await);
    let (rejected, _) = pending(&post(&router, KEY_TRUST, SOURCES_A, &oidc("three")).await);
    let before = snapshot(&pool).await;

    let tenant = hold(&holders, &[DISABLE_TENANT]).await;
    let mut operations = hold(&holders, &[]).await;
    sqlx::query("SELECT 1 FROM administrative_operation WHERE id = ANY($1) FOR UPDATE")
        .bind(vec![cancelled.clone(), rejected.clone()])
        .execute(&mut *operations)
        .await
        .unwrap();
    let approve = operation_uri(&approved, "approve");
    assert_timed_out(&post(&router, KEY_SEC, &approve, &echo).await, LOCK);
    let unknown = post(
        &router,
        KEY_SEC,
        &operation_uri("oper_unknown", "approve"),
        &echo,
    )
    .await;
    assert_status(&unknown, StatusCode::NOT_FOUND);
    let read = get(&router, KEY_SEC, &format!("{OP_A}/{approved}")).await;
    assert_status(&read, StatusCode::OK);
    assert_eq!(read.body["outcome"], "pending");
    assert_timed_out(
        &post(
            &router,
            KEY_TRUST,
            &operation_uri(&cancelled, "cancel"),
            &json!({}),
        )
        .await,
        LOCK,
    );
    assert_timed_out(
        &post(
            &router,
            KEY_SEC,
            &operation_uri(&rejected, "reject"),
            &json!({}),
        )
        .await,
        LOCK,
    );
    assert_eq!(snapshot(&pool).await, before);
    tenant.rollback().await.unwrap();
    operations.commit().await.unwrap();

    let answer = post(&router, KEY_SEC, &approve, &echo).await;
    assert_status(&answer, StatusCode::OK);
    assert_eq!(answer.body["result"], "applied");
    for (key, id, action, outcome) in [
        (KEY_TRUST, &cancelled, "cancel", "cancelled"),
        (KEY_SEC, &rejected, "reject", "rejected"),
    ] {
        let answer = post(&router, key, &operation_uri(id, action), &json!({})).await;
        assert_status(&answer, StatusCode::OK);
        assert_eq!(answer.body, json!({"id": id, "outcome": outcome}));
    }
    assert_chain_intact(&pool).await;
    db.drop([pool, holders]).await;
}

/// Whether a session of this database other than the caller's holds a
/// `RowExclusiveLock` on `table`: a write that ran an `INSERT` or `UPDATE`
/// on it and has not ended.
async fn written_by_another(pool: &PgPool, table: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM pg_locks l JOIN pg_class c ON c.oid = l.relation \
           WHERE l.database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
             AND c.relname = $1 AND l.mode = 'RowExclusiveLock' AND l.granted \
             AND l.pid <> pg_backend_pid())",
    )
    .bind(table)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The answer of `body` sent by `key` to `POST` or `PATCH` `uri`, and
/// whether, while it was waiting, another session (the write) held a
/// `RowExclusiveLock` on `table`.
async fn sent_while_watching(
    router: &Router,
    pool: &PgPool,
    (key, method, uri, body): (&str, Method, &str, &Value),
    table: &str,
) -> (Answer, bool) {
    let request = send(router, key, method, uri, body);
    tokio::pin!(request);
    let mut seen = false;
    loop {
        tokio::select! {
            answer = &mut request => return (answer, seen),
            () = tokio::time::sleep(Duration::from_millis(5)) => {
                seen = seen || written_by_another(pool, table).await;
            }
        }
    }
}

/// With the audit chain head held `FOR UPDATE`, a write times out at its
/// last step, the event's append, after its own statements ran (the short
/// disable's `UPDATE` of the source, the approve's insert of the source,
/// seen as their locks while the write waits): the transaction is rolled
/// back, so the source keeps its status and revision, no source is
/// created, the operation stays pending and no event is appended. A
/// pending create times out the same way. Once the holder rolls back, the
/// same requests apply.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_timeout_after_the_writes_own_statements_rolls_them_back() {
    let (db, pool) = seeded().await;
    let holders = db.pool().await;
    let state = state(&pool);
    let router = bounded(&state, LOCK, STATEMENT);
    // A longer bound while the test watches the write's locks.
    let watched_bound = Duration::from_secs(1);
    let watched = bounded(&state, watched_bound, STATEMENT);
    let object = applied(
        &post(&router, KEY_TRUST, SOURCES_A, &oidc("source-1")).await,
        StatusCode::CREATED,
    );
    let id = object["id"].as_str().unwrap().to_owned();
    set_gate(&pool, true).await;
    let (operation, echo) = pending(&post(&router, KEY_TRUST, SOURCES_A, &oidc("two")).await);
    let before = snapshot(&pool).await;

    let holder = hold(&holders, &["SELECT 1 FROM audit_chain_head FOR UPDATE"]).await;
    let disable = short_disable(1);
    let (answer, seen) = sent_while_watching(
        &watched,
        &holders,
        (KEY_TRUST, Method::PATCH, &source_uri(&id), &disable),
        "trust_source",
    )
    .await;
    assert_timed_out(&answer, watched_bound);
    assert!(seen, "the short disable's UPDATE ran before the timeout");
    let approve = operation_uri(&operation, "approve");
    let (answer, seen) = sent_while_watching(
        &watched,
        &holders,
        (KEY_SEC, Method::POST, &approve, &echo),
        "trust_source",
    )
    .await;
    assert_timed_out(&answer, watched_bound);
    assert!(seen, "the approve's INSERT ran before the timeout");
    assert_timed_out(
        &post(&router, KEY_TRUST, SOURCES_A, &oidc("three")).await,
        LOCK,
    );
    assert_eq!(snapshot(&pool).await, before);
    holder.rollback().await.unwrap();

    let object = applied(
        &patch(&router, KEY_TRUST, &source_uri(&id), &short_disable(1)).await,
        StatusCode::OK,
    );
    assert_eq!(object["revision"], 2);
    assert_status(
        &post(&router, KEY_SEC, &approve, &echo).await,
        StatusCode::OK,
    );
    pending(&post(&router, KEY_TRUST, SOURCES_A, &oidc("three")).await);
    assert_chain_intact(&pool).await;
    db.drop([pool, holders]).await;
}

/// A `FOR SHARE` holder of the tenant and policy rows blocks no write that
/// reads them `FOR SHARE` (or `FOR KEY SHARE`): the short disable, a
/// create, a full update and a keyset version create apply at once.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_held_for_share_lock_blocks_no_write() {
    let (db, pool) = seeded().await;
    let holders = db.pool().await;
    let router = bounded(&state(&pool), LOCK, STATEMENT);
    let object = applied(
        &post(&router, KEY_TRUST, SOURCES_A, &oidc("source-1")).await,
        StatusCode::CREATED,
    );
    let id = object["id"].as_str().unwrap().to_owned();
    let holder = hold(
        &holders,
        &[
            "SELECT 1 FROM tenant WHERE id = 'ten_a' FOR SHARE",
            "SELECT 1 FROM instance_security_policy FOR SHARE",
        ],
    )
    .await;
    applied(
        &post(&router, KEY_TRUST, SOURCES_A, &oidc("source-2")).await,
        StatusCode::CREATED,
    );
    let object = applied(
        &patch(
            &router,
            KEY_TRUST,
            &source_uri(&id),
            &renamed(&object, "renamed"),
        )
        .await,
        StatusCode::OK,
    );
    applied(
        &patch(&router, KEY_TRUST, &source_uri(&id), &short_disable(2)).await,
        StatusCode::OK,
    );
    assert_eq!(object["revision"], 2);
    applied(
        &post(&router, KEY_TRUST, VERSIONS_A, &version("k1")).await,
        StatusCode::CREATED,
    );
    holder.commit().await.unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool, holders]).await;
}
