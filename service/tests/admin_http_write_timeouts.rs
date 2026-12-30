//! The `lock_timeout` and `statement_timeout` of the admin writes (tasks,
//! "S7 router hardening", admin write timeouts) on a real database, driven
//! with `tower::ServiceExt::oneshot` through the tests' fake acceptor
//! (`admin_http::test_support::with_admin_peer`), with a test's bounds
//! (`AdminState::with_write_timeouts`): a `lock_timeout` of 200 ms and a
//! `statement_timeout` of 5 s, or the two the other way round. Every
//! connection of the tests' pools starts with both session timeouts set to
//! 0 (none), a known baseline whatever the login role's own settings are.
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
//! The approve's approval reads and the reads, outside the write's
//! transaction, are not delayed (they take no row lock); another
//! operator's write is not either. A
//! `FOR SHARE` holder of the tenant and policy rows blocks no write. Once
//! the holder ends, the same requests apply. With the audit chain head held,
//! one valid request of each of the twenty-three write routes
//! (`ADMIN_WRITE_ROUTES`, the test's list checked against it), the operator
//! routes, the egress allowlist routes, the resource server routes, the
//! tenant assignment routes, the keyset create and rename and the keyset
//! version disable among them,
//! times out the same
//! way. That the bounds are set for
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

use aws_lc_rs::{
    encoding::AsDer as _,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _},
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
    admin_http::{
        self, ADMIN_WRITE_ROUTES, AdminState, admin_router, test_support::with_admin_peer,
    },
    ids::test_support::SequentialIds,
    operation::Clock,
    persistence::{
        self, PgPool,
        registry::{ChainVerdict, verify_audit_chain},
    },
};
use sqlx::{Postgres, Transaction, postgres::PgPoolOptions};
use tower::ServiceExt;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
/// One hour in microseconds: the server's clock is `T0` plus this.
const HOUR: u64 = 3_600_000_000;

/// `ten_a`'s `trust_admin`.
const KEY_TRUST: &str = "spki-sha256:trust";
/// An instance `security_admin`: the approver and the toggle's caller.
const KEY_SEC: &str = "spki-sha256:sec";
/// Another instance `security_admin` (`adm_sec2`): the approver of an
/// instance operation [`KEY_SEC`] requested.
const KEY_SEC2: &str = "spki-sha256:sec2";
/// An instance `auditor` (`adm_aud`), with the disabled `auditor` binding
/// of `ten_a` `rb_aud_off` too.
const KEY_AUD: &str = "spki-sha256:aud";

const ANCHOR: &str = "deployment/operator-ca";

/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo` (RFC 8410).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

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

/// A pool of `db`'s database whose every connection starts with no
/// `lock_timeout` and no `statement_timeout` (0): a known baseline, so
/// that a login role or a database with timeouts of its own cannot change
/// the writes' bounds (the minimum rule) nor the holders' waits, and the
/// timing assertions hold. A role's own timeouts are
/// `admin_http_role_timeouts.rs`'s.
async fn pool_without_timeouts(db: &TestDb) -> PgPool {
    PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(10))
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::raw_sql("SET lock_timeout = 0; SET statement_timeout = 0")
                    .execute(conn)
                    .await
                    .map(drop)
            })
        })
        .connect_with(db.connect_options())
        .await
        .unwrap()
}

/// The seeded database (plain SQL): the policy row (revision 1, the gate
/// off), the tenant `ten_a` with the keyset `ks_1`, the egress entry of
/// [`DISCOVERY`], and the operators of [`KEY_TRUST`] and [`KEY_SEC`].
async fn seeded() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = pool_without_timeouts(&db).await;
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
    insert_operator(&pool, "adm_trust", KEY_TRUST, "trust_admin", Some("ten_a")).await;
    insert_operator(&pool, "adm_sec", KEY_SEC, "security_admin", None).await;
    (db, pool)
}

/// Inserts the enabled operator `admin` with the enabled credential
/// `crd_<admin>` of `key` and the enabled binding `rb_<admin>` of `role`
/// (of `tenant`, or the instance's).
async fn insert_operator(pool: &PgPool, admin: &str, key: &str, role: &str, tenant: Option<&str>) {
    sqlx::query(
        "INSERT INTO admin_identity (id, status, created_at) \
         VALUES ($1, 'enabled', timestamptz 'epoch' + $2 * interval '1 microsecond')",
    )
    .bind(admin)
    .bind(micros(0))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO admin_credential \
           (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) \
         VALUES ($1, $2, $3, 'ed25519', $4, 'enabled')",
    )
    .bind(format!("crd_{admin}"))
    .bind(admin)
    .bind(key)
    .bind(ANCHOR)
    .execute(pool)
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
    .execute(pool)
    .await
    .unwrap();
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
        "proof_bounds": {"max_lifetime_seconds": 600},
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

/// The DER `SubjectPublicKeyInfo` of the Ed25519 key of the seed `n`.
fn spki(n: u8) -> Vec<u8> {
    let mut der = ED25519_SPKI_PREFIX.to_vec();
    der.extend_from_slice(&SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes());
    der
}

/// Unpadded base64url (RFC 4648 section 5), as `admin_http_operators.rs`
/// writes it out.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut block = [0u8; 3];
        block[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from(block[0]) << 16 | u32::from(block[1]) << 8 | u32::from(block[2]);
        for index in 0..=chunk.len() {
            let sextet = (bits >> (18 - 6 * index)) & 0x3f;
            text.push(char::from(ALPHABET[sextet as usize]));
        }
    }
    text
}

/// The body of an enrollment or a credential add of [`spki`]`(n)`,
/// acknowledged.
fn key_body(n: u8) -> Value {
    json!({
        "public_key_der": base64url(&spki(n)),
        "trust_anchor_ref": ANCHOR,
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
/// trust sources, the keyset versions, the policy and tenant rows, the
/// egress allowlist entries, the resource servers, the tenant assignments,
/// the resource actions, the checkers with their tenant sets and the
/// operators' identities, credentials and bindings.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in [
        "SELECT id || ':' || status FROM admin_identity ORDER BY id",
        "SELECT id || ':' || admin_id || ':' || public_identity || ':' || status \
           FROM admin_credential ORDER BY id",
        "SELECT id || ':' || admin_id || ':' || role || ':' || coalesce(tenant_id, '-') \
           || ':' || status || ':' || revision FROM admin_role_binding ORDER BY id",
        "SELECT id || ':' || outcome || ':' || revision FROM administrative_operation ORDER BY id",
        "SELECT id || ':' || action || ':' || outcome FROM audit_event ORDER BY id",
        "SELECT id || ':' || name || ':' || status || ':' || revision \
           FROM trust_source ORDER BY id",
        "SELECT id || ':' || status || ':' || revision FROM trust_keyset_version ORDER BY id",
        "SELECT widening_second_approver || ':' || revision FROM instance_security_policy",
        "SELECT id || ':' || status || ':' || revision FROM tenant ORDER BY id",
        "SELECT id || ':' || status || ':' || revision FROM egress_allowlist_entry ORDER BY id",
        "SELECT id || ':' || audience || ':' || status || ':' || revision \
           FROM resource_server ORDER BY id",
        "SELECT id || ':' || resource_server_id || ':' || tenant_id || ':' || status || ':' \
           || revision FROM audience_tenant_assignment ORDER BY id",
        "SELECT id || ':' || resource_server_id || ':' || action_name || ':' || status || ':' \
           || revision FROM resource_action ORDER BY id",
        "SELECT id || ':' || resource_server_id || ':' || public_mtls_identity || ':' \
           || status || ':' || revision FROM resource_server_checker ORDER BY id",
        "SELECT checker_id || ':' || tenant_id FROM resource_server_checker_tenant \
           ORDER BY checker_id, tenant_id",
        "SELECT id || ':' || tenant_id || ':' || kind || ':' || name || ':' || status || ':' \
           || revision FROM principal ORDER BY id",
        "SELECT id || ':' || name || ':' || status || ':' || revision \
           FROM service_identity ORDER BY id",
        "SELECT service_id || ':' || resource_server_id FROM service_identity_resource_server \
           ORDER BY service_id, resource_server_id",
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
    let holders = pool_without_timeouts(&db).await;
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
    let holders = pool_without_timeouts(&db).await;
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
    let holders = pool_without_timeouts(&db).await;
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
    let holders = pool_without_timeouts(&db).await;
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
/// approval reads, in their own read transaction before the write's, do not
/// wait for the row (the approve of an unknown operation answers its 404 at
/// once: those reads take no row lock; a table lock they wait behind is the
/// unit tests' of `admin_http::write`), nor does the operation's read. With
/// two operation rows held `FOR UPDATE`, their cancel and reject time out
/// the same way. Once the holders end, the three apply.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_held_lock_bounds_the_approve_cancel_and_reject() {
    let (db, pool) = seeded().await;
    let holders = pool_without_timeouts(&db).await;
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
    let holders = pool_without_timeouts(&db).await;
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
    let holders = pool_without_timeouts(&db).await;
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

/// Whether `uri` is a path of the route `pattern`: as many segments, each
/// `{...}` of `pattern` any non-empty one, the others the same.
fn is_path_of(pattern: &str, uri: &str) -> bool {
    let pattern: Vec<&str> = pattern.split('/').collect();
    let uri: Vec<&str> = uri.split('/').collect();
    pattern.len() == uri.len()
        && pattern.iter().zip(&uri).all(|(expected, found)| {
            if expected.starts_with('{') {
                !found.is_empty()
            } else {
                expected == found
            }
        })
}

/// One valid request of each write route, in the order of
/// [`ADMIN_WRITE_ROUTES`] (the test's list is checked against it, so a new
/// route without a request fails here), with the audit chain head held
/// `FOR UPDATE`: every write, applied or pending, appends an event last,
/// so each waits for the head no longer than the `lock_timeout` and answers
/// 503 `auth_unavailable` with `Retry-After: 1`, writing nothing (no
/// operation, event, source, version, policy or operator change). That
/// covers the writes drawing no ID (the six operator routes) or one (the
/// keyset version disable) as much as the approve's four. Under the gate,
/// the narrowing writes apply (200) and the widening ones are pending
/// (202); once the holder rolls back, each of the same requests is
/// answered 200, 201 or 202.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_write_route_waits_for_the_audit_head_no_longer_than_the_lock_timeout() {
    let (db, pool) = seeded().await;
    let holders = pool_without_timeouts(&db).await;
    let router = bounded(&state(&pool), LOCK, STATEMENT);
    for (admin, key, role) in [
        ("adm_sec2", KEY_SEC2, "security_admin"),
        ("adm_aud", KEY_AUD, "auditor"),
        ("adm_x1", "spki-sha256:x1", "auditor"),
        ("adm_x2", "spki-sha256:x2", "auditor"),
    ] {
        insert_operator(&pool, admin, key, role, None).await;
    }
    sqlx::query(
        "INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
         VALUES ('rb_aud_off', 'adm_aud', 'auditor', 'ten_a', 'disabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    // A resource server to disable and one to assign `ten_a` to; another,
    // with an assignment of `ten_a` to disable.
    sqlx::query(
        "INSERT INTO resource_server \
           (id, audience, name, allowed_profiles, scopes, constraint_versions, status) \
         VALUES ('rsrv_t', 'https://api-t.example.com', 'api', '[\"wif\"]', '[\"read\"]', \
           '[]', 'enabled'), \
           ('rsrv_u', 'https://api-u.example.com', 'api', '[\"wif\"]', '[\"read\"]', \
           '[]', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audience_tenant_assignment \
           (id, resource_server_id, tenant_id, allowed_profiles, allowed_scopes, \
            constraint_versions, status) \
         VALUES ('ata_u', 'rsrv_u', 'ten_a', '[\"wif\"]', '[\"read\"]', '[]', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    // An action of `rsrv_u` to update (an action has no short form).
    sqlx::query(
        "INSERT INTO resource_action \
           (id, resource_server_id, action_name, required_scopes, accepted_profiles, \
            required_resource_dimensions, live_check_required, status) \
         VALUES ('act_u', 'rsrv_u', 'read', '[\"read\"]', '[\"wif\"]', '[]', false, 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    // Checkers of `rsrv_u`: one to disable, one to give `ten_a`, one to take
    // `ten_a` from (each at revision 1, as each request expects in both
    // passes).
    sqlx::query(
        "INSERT INTO resource_server_checker \
           (id, resource_server_id, public_mtls_identity, key_algorithm, status) \
         VALUES ('chk_u', 'rsrv_u', 'spki-sha256:chk_u', 'ed25519', 'enabled'), \
           ('chk_v', 'rsrv_u', 'spki-sha256:chk_v', 'ed25519', 'enabled'), \
           ('chk_w', 'rsrv_u', 'spki-sha256:chk_w', 'ed25519', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO resource_server_checker_tenant (checker_id, resource_server_id, tenant_id) \
         VALUES ('chk_w', 'rsrv_u', 'ten_a')",
    )
    .execute(&pool)
    .await
    .unwrap();
    // A tenant of its own to disable (at revision 1, as the request expects
    // in both passes), so that `ten_a` stays enabled.
    sqlx::query(
        "INSERT INTO tenant (id, name, secret_namespace, status) \
         VALUES ('ten_t', 'Tenant T', 'ns_t', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    // A workload principal of `ten_a` to disable; a resource server with an
    // assignment of `ten_a` of its own (the one of `rsrv_u` is disabled
    // above); services of `ten_a`: one to disable, one to give `rsrv_v`, one
    // to take `rsrv_v` from; a workload principal and a trust source of
    // `ten_a` for the bindings: one to disable, one (disabled) to delete
    // (each at revision 1, as each request expects in both passes).
    sqlx::raw_sql(
        "INSERT INTO principal (id, tenant_id, kind, name, status) \
           VALUES ('wld_t', 'ten_a', 'workload', 'wld-t', 'enabled'), \
           ('svc_t', 'ten_a', 'service', 'svc-t', 'enabled'), \
           ('svc_u', 'ten_a', 'service', 'svc-u', 'enabled'), \
           ('svc_w', 'ten_a', 'service', 'svc-w', 'enabled'); \
         INSERT INTO resource_server \
           (id, audience, name, allowed_profiles, scopes, constraint_versions, status) \
           VALUES ('rsrv_v', 'https://api-v.example.com', 'api', '[\"wif\"]', '[\"read\"]', \
           '[]', 'enabled'); \
         INSERT INTO audience_tenant_assignment \
           (id, resource_server_id, tenant_id, allowed_profiles, allowed_scopes, \
            constraint_versions, status) \
           VALUES ('ata_v', 'rsrv_v', 'ten_a', '[\"wif\"]', '[\"read\"]', '[]', 'enabled'); \
         INSERT INTO service_identity \
           (id, tenant_id, name, max_scopes, max_resource_constraints, status) \
           VALUES ('svc_t', 'ten_a', 'svc-t', '[]', '{}', 'enabled'), \
           ('svc_u', 'ten_a', 'svc-u', '[]', '{}', 'enabled'), \
           ('svc_w', 'ten_a', 'svc-w', '[]', '{}', 'enabled'); \
         INSERT INTO service_identity_resource_server (service_id, tenant_id, resource_server_id) \
           VALUES ('svc_w', 'ten_a', 'rsrv_v'); \
         INSERT INTO principal (id, tenant_id, kind, name, status) \
           VALUES ('wld_u', 'ten_a', 'workload', 'wld-u', 'enabled'); \
         INSERT INTO trust_keyset (id, tenant_id, name, status) \
           VALUES ('ks_t', 'ten_a', 'keyset-t', 'enabled'); \
         INSERT INTO trust_source (id, tenant_id, name, kind, exact_issuer, jwks_keyset_id, \
           audiences, algorithms, proof_bounds, assertion_profile, replay_mode, status) \
           VALUES ('tsrc_t', 'ten_a', 'source-t', 'uploaded_jwks', 'https://issuer.example', \
           'ks_t', '[\"a\"]', '[\"ES256\"]', '{}', 'reusable_jwt', 'reusable', 'enabled'); \
         INSERT INTO principal_binding (id, tenant_id, name, trust_source_id, profile, \
           claim_match_policy, workload_principal_id, status) \
           VALUES ('bnd_t', 'ten_a', 'bnd-t', 'tsrc_t', 'generic_production', \
           '{\"sub\":\"t\"}', 'wld_u', 'enabled'), \
           ('bnd_u', 'ten_a', 'bnd-u', 'tsrc_t', 'generic_production', \
           '{\"sub\":\"u\"}', 'wld_u', 'disabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    // For the grants: a workload principal of `ten_a` with two bindings of
    // its own, a service of `ten_a`, and grants of that principal: one to
    // disable, one (disabled) to delete, one to give a binding and
    // `rsrv_v`, one to take a binding from and one to take `rsrv_v` from
    // (each at revision 1, as each request expects in both passes, so no
    // two writes share a grant). One statement, so the commit-time check
    // finds a binding on each grant.
    sqlx::raw_sql(
        "INSERT INTO principal (id, tenant_id, kind, name, status) \
           VALUES ('wld_g', 'ten_a', 'workload', 'wld-g', 'enabled'), \
           ('svc_g', 'ten_a', 'service', 'svc-g', 'enabled'); \
         INSERT INTO service_identity \
           (id, tenant_id, name, max_scopes, max_resource_constraints, status) \
           VALUES ('svc_g', 'ten_a', 'svc-g', '[]', '{}', 'enabled'); \
         INSERT INTO principal_binding (id, tenant_id, name, trust_source_id, profile, \
           claim_match_policy, workload_principal_id, status) \
           VALUES ('bnd_g', 'ten_a', 'bnd-g', 'tsrc_t', 'generic_production', \
           '{\"sub\":\"g\"}', 'wld_g', 'enabled'), \
           ('bnd_h', 'ten_a', 'bnd-h', 'tsrc_t', 'generic_production', \
           '{\"sub\":\"h\"}', 'wld_g', 'enabled'); \
         INSERT INTO service_grant (id, tenant_id, name, actor_principal_id, \
           target_service_id, mode, scopes, resource_constraints, max_ttl, status, \
           activation_state) \
           VALUES ('grt_t', 'ten_a', 'grt-t', 'wld_g', NULL, 'direct', '[\"read\"]', '{}', \
           60, 'enabled', 'not_required'), \
           ('grt_u', 'ten_a', 'grt-u', 'wld_g', NULL, 'direct', '[\"read\"]', '{}', \
           60, 'disabled', 'not_required'), \
           ('grt_v', 'ten_a', 'grt-v', 'wld_g', 'svc_g', 'delegation', '[\"read\"]', '{}', \
           60, 'enabled', 'not_required'), \
           ('grt_w', 'ten_a', 'grt-w', 'wld_g', NULL, 'direct', '[\"read\"]', '{}', \
           60, 'enabled', 'not_required'), \
           ('grt_x', 'ten_a', 'grt-x', 'wld_g', NULL, 'direct', '[\"read\"]', '{}', \
           60, 'enabled', 'not_required'); \
         INSERT INTO service_grant_binding (grant_id, binding_id, tenant_id, actor_principal_id) \
           VALUES ('grt_t', 'bnd_g', 'ten_a', 'wld_g'), ('grt_u', 'bnd_g', 'ten_a', 'wld_g'), \
           ('grt_v', 'bnd_g', 'ten_a', 'wld_g'), ('grt_w', 'bnd_g', 'ten_a', 'wld_g'), \
           ('grt_w', 'bnd_h', 'ten_a', 'wld_g'), ('grt_x', 'bnd_g', 'ten_a', 'wld_g'); \
         INSERT INTO service_grant_resource_server (grant_id, tenant_id, resource_server_id) \
           VALUES ('grt_x', 'ten_a', 'rsrv_v')",
    )
    .execute(&pool)
    .await
    .unwrap();
    // The gate off: a source and a keyset version to disable.
    let created = post(&router, KEY_TRUST, SOURCES_A, &oidc("source-1")).await;
    let source = applied(&created, StatusCode::CREATED)["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let created = post(&router, KEY_TRUST, VERSIONS_A, &version("k1")).await;
    let version_id = applied(&created, StatusCode::CREATED)["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // The gate on: the operations to approve, cancel and reject.
    set_gate(&pool, true).await;
    let mut tenant_operations = Vec::new();
    for name in ["one", "two", "three"] {
        let answer = post(&router, KEY_TRUST, SOURCES_A, &oidc(name)).await;
        tenant_operations.push(pending(&answer));
    }
    let mut instance_operations = Vec::new();
    for n in 10..13 {
        let answer = post(&router, KEY_SEC, admin_http::OPERATORS, &key_body(n)).await;
        instance_operations.push(pending(&answer));
    }
    let policy = get(&router, KEY_SEC, POLICY).await;
    assert_status(&policy, StatusCode::OK);
    let policy_revision = policy.body["revision"].as_i64().unwrap();
    let instance =
        |(id, _): &(String, Value), action: &str| format!("/admin/v1/operations/{id}/{action}");
    let tenant = |(id, _): &(String, Value), action: &str| operation_uri(id, action);
    let echo = |(_, echo): &(String, Value)| echo.clone();
    // The issuer key writes: a ready audit sink for the enrollment, and a
    // standby key to disable.
    sqlx::query(
        "UPDATE instance_security_policy SET audit_sink_config_digest = '\\x0102', \
         audit_sink_validated_at = timestamptz '2026-01-01T00:00:00Z'",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO issuer_key_version \
           (kid, algorithm, public_key, signing_key_reference, published_at, activate_after, \
            signing_state, status, revision) VALUES \
           ('isk_t', 'ES256', '\\x01', 'issuer.pem', timestamptz '2026-01-01T00:00:00Z', \
            timestamptz '2026-01-01T01:00:00Z', 'standby', 'enabled', 1)",
    )
    .execute(&pool)
    .await
    .unwrap();
    let issuer_key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();

    let cases: [(Method, &str, &str, String, Value); 51] = [
        (
            Method::POST,
            admin_http::INSTANCE_APPROVE,
            KEY_SEC2,
            instance(&instance_operations[0], "approve"),
            echo(&instance_operations[0]),
        ),
        (
            Method::POST,
            admin_http::INSTANCE_CANCEL,
            KEY_SEC,
            instance(&instance_operations[1], "cancel"),
            json!({}),
        ),
        (
            Method::POST,
            admin_http::INSTANCE_REJECT,
            KEY_SEC2,
            instance(&instance_operations[2], "reject"),
            json!({}),
        ),
        (
            Method::POST,
            admin_http::TENANT_APPROVE,
            KEY_SEC,
            tenant(&tenant_operations[0], "approve"),
            echo(&tenant_operations[0]),
        ),
        (
            Method::POST,
            admin_http::TENANT_CANCEL,
            KEY_TRUST,
            tenant(&tenant_operations[1], "cancel"),
            json!({}),
        ),
        (
            Method::POST,
            admin_http::TENANT_REJECT,
            KEY_SEC,
            tenant(&tenant_operations[2], "reject"),
            json!({}),
        ),
        (
            Method::PATCH,
            admin_http::INSTANCE_SECURITY_POLICY,
            KEY_SEC,
            POLICY.to_owned(),
            toggle(false, policy_revision),
        ),
        (
            Method::POST,
            admin_http::KEYSETS,
            KEY_TRUST,
            "/admin/v1/tenants/ten_a/keysets".to_owned(),
            json!({"name": "keyset-new", "status": "enabled", "acknowledge_widening": true}),
        ),
        (
            // A rename of `ks_1` that keeps it enabled, so the version
            // write below still finds its parent as seeded.
            Method::PATCH,
            admin_http::KEYSET,
            KEY_TRUST,
            "/admin/v1/tenants/ten_a/keysets/ks_1".to_owned(),
            json!({"name": "keyset-1b", "status": "enabled", "expected_revision": 1}),
        ),
        (
            Method::POST,
            admin_http::KEYSET_VERSIONS,
            KEY_TRUST,
            VERSIONS_A.to_owned(),
            version("k1"),
        ),
        (
            Method::PATCH,
            admin_http::KEYSET_VERSION,
            KEY_TRUST,
            format!("{VERSIONS_A}/{version_id}"),
            short_disable(1),
        ),
        (
            Method::POST,
            admin_http::TRUST_SOURCES,
            KEY_TRUST,
            SOURCES_A.to_owned(),
            oidc("four"),
        ),
        (
            Method::PATCH,
            admin_http::TRUST_SOURCE,
            KEY_TRUST,
            source_uri(&source),
            short_disable(1),
        ),
        (
            Method::POST,
            admin_http::OPERATORS,
            KEY_SEC,
            admin_http::OPERATORS.to_owned(),
            key_body(1),
        ),
        (
            Method::PATCH,
            admin_http::OPERATOR,
            KEY_SEC,
            "/admin/v1/operators/adm_x1".to_owned(),
            json!({"status": "disabled"}),
        ),
        (
            Method::POST,
            admin_http::OPERATOR_CREDENTIALS,
            KEY_SEC,
            "/admin/v1/operators/adm_aud/credentials".to_owned(),
            key_body(2),
        ),
        (
            Method::PATCH,
            admin_http::OPERATOR_CREDENTIAL,
            KEY_SEC,
            "/admin/v1/operators/adm_x2/credentials/crd_adm_x2".to_owned(),
            json!({"status": "disabled"}),
        ),
        (
            Method::POST,
            admin_http::OPERATOR_ROLES,
            KEY_SEC,
            admin_http::OPERATOR_ROLES.to_owned(),
            json!({
                "admin_id": "adm_aud", "role": "trust_admin", "tenant_id": "ten_a",
                "acknowledge_widening": true,
            }),
        ),
        (
            Method::PATCH,
            admin_http::OPERATOR_ROLE,
            KEY_SEC,
            "/admin/v1/operator-roles/rb_aud_off".to_owned(),
            json!({"status": "enabled", "expected_revision": 1, "acknowledge_widening": true}),
        ),
        (
            Method::POST,
            admin_http::EGRESS_ALLOWLIST,
            KEY_SEC,
            admin_http::EGRESS_ALLOWLIST.to_owned(),
            json!({
                "purpose": "jwks", "exact_destination": "https://issuer.example/jwks",
                "status": "enabled", "acknowledge_widening": true,
            }),
        ),
        (
            Method::PATCH,
            admin_http::EGRESS_ENTRY,
            KEY_SEC,
            "/admin/v1/egress-allowlist/egr_disc".to_owned(),
            short_disable(1),
        ),
        (
            Method::POST,
            admin_http::RESOURCE_SERVERS,
            KEY_SEC,
            admin_http::RESOURCE_SERVERS.to_owned(),
            json!({
                "audience": "https://api-new.example.com", "name": "api",
                "allowed_profiles": ["wif"], "scopes": ["read"],
                "constraint_versions": [{"version": 1, "dimensions": {}}], "status": "enabled",
            }),
        ),
        (
            Method::PATCH,
            admin_http::RESOURCE_SERVER,
            KEY_SEC,
            "/admin/v1/resource-servers/rsrv_t".to_owned(),
            short_disable(1),
        ),
        (
            Method::POST,
            admin_http::TENANT_ASSIGNMENTS,
            KEY_SEC,
            "/admin/v1/resource-servers/rsrv_t/tenant-assignments".to_owned(),
            json!({
                "tenant_id": "ten_a", "allowed_profiles": ["wif"], "allowed_scopes": ["read"],
                "constraint_versions": [1], "status": "enabled",
            }),
        ),
        (
            Method::PATCH,
            admin_http::TENANT_ASSIGNMENT,
            KEY_SEC,
            "/admin/v1/resource-servers/rsrv_u/tenant-assignments/ata_u".to_owned(),
            short_disable(1),
        ),
        (
            Method::POST,
            admin_http::RESOURCE_ACTIONS,
            KEY_SEC,
            "/admin/v1/resource-servers/rsrv_t/actions".to_owned(),
            json!({
                "action_name": "write", "required_scopes": ["read"],
                "accepted_profiles": ["wif"], "required_resource_dimensions": [],
                "live_check_required": false, "stream_capable": false,
                "max_stream_duration_seconds": null, "max_session_lease_seconds": 15,
                "status": "enabled",
            }),
        ),
        (
            Method::PATCH,
            admin_http::RESOURCE_ACTION,
            KEY_SEC,
            "/admin/v1/resource-servers/rsrv_u/actions/act_u".to_owned(),
            json!({
                "required_scopes": ["read"], "accepted_profiles": ["wif"],
                "required_resource_dimensions": [], "live_check_required": false,
                "stream_capable": false, "max_stream_duration_seconds": null,
                "max_session_lease_seconds": 15, "status": "disabled", "expected_revision": 1,
            }),
        ),
        (
            Method::POST,
            admin_http::CHECKER_IDENTITIES,
            KEY_SEC,
            "/admin/v1/resource-servers/rsrv_t/checker-identities".to_owned(),
            json!({"public_key_der": base64url(&spki(20)), "status": "enabled"}),
        ),
        (
            Method::PATCH,
            admin_http::CHECKER_IDENTITY,
            KEY_SEC,
            "/admin/v1/resource-servers/rsrv_u/checker-identities/chk_u".to_owned(),
            json!({"public_key_der": null, "status": "disabled", "expected_revision": 1}),
        ),
        (
            Method::POST,
            admin_http::CHECKER_TENANTS,
            KEY_SEC,
            "/admin/v1/resource-servers/rsrv_u/checker-identities/chk_v/tenants".to_owned(),
            json!({"tenant_id": "ten_a", "expected_revision": 1}),
        ),
        (
            Method::DELETE,
            admin_http::CHECKER_TENANT,
            KEY_SEC,
            "/admin/v1/resource-servers/rsrv_u/checker-identities/chk_w/tenants/ten_a".to_owned(),
            json!({"expected_revision": 1}),
        ),
        (
            Method::POST,
            admin_http::TENANTS,
            KEY_SEC,
            admin_http::TENANTS.to_owned(),
            json!({"name": "Tenant N", "status": "enabled"}),
        ),
        (
            Method::PATCH,
            admin_http::TENANT,
            KEY_SEC,
            "/admin/v1/tenants/ten_t".to_owned(),
            json!({"status": "disabled", "expected_revision": 1}),
        ),
        (
            Method::POST,
            admin_http::PRINCIPALS,
            KEY_TRUST,
            "/admin/v1/tenants/ten_a/principals".to_owned(),
            json!({"name": "runner", "status": "enabled"}),
        ),
        (
            Method::PATCH,
            admin_http::PRINCIPAL,
            KEY_TRUST,
            "/admin/v1/tenants/ten_a/principals/wld_t".to_owned(),
            json!({"status": "disabled", "expected_revision": 1}),
        ),
        (
            Method::POST,
            admin_http::SERVICES,
            KEY_TRUST,
            "/admin/v1/tenants/ten_a/services".to_owned(),
            json!({
                "name": "svc-new", "max_scopes": ["read"], "max_resource_constraints": {},
                "resource_server_ids": ["rsrv_v"], "status": "enabled",
            }),
        ),
        (
            Method::PATCH,
            admin_http::SERVICE,
            KEY_TRUST,
            "/admin/v1/tenants/ten_a/services/svc_t".to_owned(),
            json!({"status": "disabled", "expected_revision": 1}),
        ),
        (
            Method::POST,
            admin_http::SERVICE_AUDIENCES,
            KEY_TRUST,
            "/admin/v1/tenants/ten_a/services/svc_u/audiences".to_owned(),
            json!({"resource_server_id": "rsrv_v", "expected_revision": 1}),
        ),
        (
            Method::DELETE,
            admin_http::SERVICE_AUDIENCE,
            KEY_TRUST,
            "/admin/v1/tenants/ten_a/services/svc_w/audiences/rsrv_v".to_owned(),
            json!({"expected_revision": 1}),
        ),
        (
            Method::POST,
            admin_http::BINDINGS,
            KEY_TRUST,
            "/admin/v1/tenants/ten_a/bindings".to_owned(),
            json!({
                "name": "bnd-new", "trust_source_id": "tsrc_t",
                "profile": "generic_production", "claim_match_policy": {"sub": "n"},
                "workload_principal_id": "wld_u", "status": "enabled",
                "acknowledge_widening": true,
            }),
        ),
        (
            Method::PATCH,
            admin_http::BINDING,
            KEY_TRUST,
            "/admin/v1/tenants/ten_a/bindings/bnd_t".to_owned(),
            json!({"status": "disabled", "expected_revision": 1}),
        ),
        (
            Method::DELETE,
            admin_http::BINDING,
            KEY_TRUST,
            "/admin/v1/tenants/ten_a/bindings/bnd_u".to_owned(),
            json!({"expected_revision": 1, "acknowledge_widening": true}),
        ),
        (
            Method::POST,
            admin_http::GRANTS,
            KEY_TRUST,
            "/admin/v1/tenants/ten_a/grants".to_owned(),
            json!({
                "name": "grt-new", "actor_principal_id": "wld_g",
                "target_service_id": null, "mode": "direct", "scopes": ["read"],
                "default_scopes": null, "resource_constraints": {}, "max_ttl": 60,
                "valid_until": null, "status": "enabled",
                "activation_state": "not_required", "allowed_binding_ids": ["bnd_g"],
                "resource_server_ids": [], "acknowledge_widening": true,
            }),
        ),
        (
            Method::PATCH,
            admin_http::GRANT,
            KEY_TRUST,
            "/admin/v1/tenants/ten_a/grants/grt_t".to_owned(),
            json!({"status": "disabled", "expected_revision": 1}),
        ),
        (
            Method::DELETE,
            admin_http::GRANT,
            KEY_TRUST,
            "/admin/v1/tenants/ten_a/grants/grt_u".to_owned(),
            json!({"expected_revision": 1, "acknowledge_widening": true}),
        ),
        (
            Method::POST,
            admin_http::GRANT_BINDINGS,
            KEY_TRUST,
            "/admin/v1/tenants/ten_a/grants/grt_v/bindings".to_owned(),
            json!({"binding_id": "bnd_h", "expected_revision": 1, "acknowledge_widening": true}),
        ),
        (
            Method::DELETE,
            admin_http::GRANT_BINDING,
            KEY_TRUST,
            "/admin/v1/tenants/ten_a/grants/grt_w/bindings/bnd_h".to_owned(),
            json!({"expected_revision": 1}),
        ),
        (
            Method::POST,
            admin_http::GRANT_AUDIENCES,
            KEY_TRUST,
            "/admin/v1/tenants/ten_a/grants/grt_v/audiences".to_owned(),
            json!({
                "resource_server_id": "rsrv_v", "expected_revision": 1,
                "acknowledge_widening": true,
            }),
        ),
        (
            Method::DELETE,
            admin_http::GRANT_AUDIENCE,
            KEY_TRUST,
            "/admin/v1/tenants/ten_a/grants/grt_x/audiences/rsrv_v".to_owned(),
            json!({"expected_revision": 1}),
        ),
        (
            Method::POST,
            admin_http::ISSUER_KEYS,
            KEY_SEC,
            "/admin/v1/issuer-keys".to_owned(),
            json!({
                "algorithm": "ES256",
                "public_key_der":
                    base64url(issuer_key.public_key().as_der().unwrap().as_ref()),
                "signing_key_reference": "issuer-2.pem",
            }),
        ),
        (
            Method::PATCH,
            admin_http::ISSUER_KEY,
            KEY_SEC,
            "/admin/v1/issuer-keys/isk_t".to_owned(),
            json!({"status": "disabled", "expected_revision": 1}),
        ),
    ];
    let routes: Vec<(Method, &str)> = (cases.iter())
        .map(|(method, route, ..)| (method.clone(), *route))
        .collect();
    assert_eq!(routes, ADMIN_WRITE_ROUTES.to_vec());
    for (_, route, _, uri, _) in &cases {
        assert!(is_path_of(route, uri), "{uri} is not a path of {route}");
    }
    let before = snapshot(&pool).await;

    let holder = hold(&holders, &["SELECT 1 FROM audit_chain_head FOR UPDATE"]).await;
    for (method, route, key, uri, body) in &cases {
        let answer = send(&router, key, method.clone(), uri, body).await;
        assert_eq!(
            answer.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {route}: {:?}",
            answer.body
        );
        assert_timed_out(&answer, LOCK);
    }
    assert_eq!(snapshot(&pool).await, before);
    holder.rollback().await.unwrap();

    for (method, route, key, uri, body) in &cases {
        let answer = send(&router, key, method.clone(), uri, body).await;
        assert!(
            [StatusCode::OK, StatusCode::CREATED, StatusCode::ACCEPTED].contains(&answer.status),
            "{method} {route}: {} {:?}",
            answer.status,
            answer.body
        );
        assert_eq!(answer.retry_after, None);
    }
    assert_ne!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool, holders]).await;
}
