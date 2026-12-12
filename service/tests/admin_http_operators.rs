//! The operator routes of the admin router (S5d) on a real database, driven
//! with `tower::ServiceExt::oneshot` through the tests' fake acceptor
//! (`admin_http::test_support::with_admin_peer`): the enrollment, credential
//! add, identity disable, credential revocation and role binding create,
//! enable and disable, each applied (the gate off, or `single_actor_mode`)
//! and, for the widening ones, pending under the gate (202) and then
//! approved, cancelled or rejected through the operation routes; the three
//! lists; the single-object reads of an operator, a credential and a role
//! binding (the object the writes answer and the list lists, with the
//! lists' checks in their order); the request checks (400), the acknowledgement (422), the
//! credential and role checks (401, 403), a missing target (404), a replay
//! (409), a disabled tenant (409) and the last instance `security_admin`
//! (409), each refusal writing nothing; the approve's answers for an
//! operator plan the stored state no longer admits (409 `not_approvable`,
//! the operation left pending) and for a deadlock (503 with `Retry-After`,
//! on the approve and on every operator write route); and the audit chain
//! intact after the writes.
//!
//! The operators, tenants and policy row are seeded with plain SQL; every
//! other operator row comes from the routes.
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` (see
//! `common/mod.rs`); each creates and drops its own database. They are
//! registry tests, not conformance scenarios.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::{
    collections::BTreeSet,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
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
    admin_http::{AdminState, admin_router, test_support::with_admin_peer},
    algorithm_policy::{AlgorithmPolicy, AlgorithmState, PolicyKey},
    identity::canonical_public_identity,
    ids::test_support::SequentialIds,
    operation::Clock,
    persistence::{
        self, PgPool,
        registry::{ChainVerdict, verify_audit_chain},
    },
};
use tower::ServiceExt;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
/// One hour in microseconds: the server's clock is `T0` plus this.
const HOUR: u64 = 3_600_000_000;

/// Instance `security_admin`s: the requester (`adm_sec1`) and the
/// approver (`adm_sec2`).
const KEY_SEC1: &str = "spki-sha256:sec1";
const KEY_SEC2: &str = "spki-sha256:sec2";
/// An instance `auditor` (`adm_aud`), with the disabled `auditor` binding
/// of `ten_a` `rb_aud_off` too.
const KEY_AUD: &str = "spki-sha256:aud";
/// `ten_a`'s `trust_admin` (`adm_trust`).
const KEY_TRUST: &str = "spki-sha256:trust";
/// No credential has it.
const KEY_UNKNOWN: &str = "spki-sha256:unknown";
/// The disabled credential of an instance `security_admin` (`adm_off`).
const KEY_OFF: &str = "spki-sha256:off";

const ANCHOR: &str = "deployment/operator-ca";

const OPERATORS: &str = "/admin/v1/operators";
const ROLES: &str = "/admin/v1/operator-roles";
const OPS: &str = "/admin/v1/operations";

/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo` (RFC 8410).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn at(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0 + micros)
}

fn micros(micros: u64) -> i64 {
    i64::try_from(T0 + micros).unwrap()
}

/// The server's clock: one hour after `T0`.
struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        at(HOUR)
    }
}

/// The DER `SubjectPublicKeyInfo` of the Ed25519 key of the seed `n`.
fn spki(n: u8) -> Vec<u8> {
    let mut der = ED25519_SPKI_PREFIX.to_vec();
    der.extend_from_slice(&SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes());
    der
}

/// The registered identity of [`spki`]`(n)`, the key a request presents.
fn identity_of(n: u8) -> String {
    canonical_public_identity(&spki(n)).unwrap()
}

/// Unpadded base64url (RFC 4648 section 5), written out here so the test
/// does not share the decoder it checks.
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

fn binding_body(admin: &str, role: &str, tenant: Option<&str>) -> Value {
    json!({
        "admin_id": admin, "role": role, "tenant_id": tenant, "acknowledge_widening": true,
    })
}

fn binding_status(status: &str, expected_revision: i64, acknowledge: bool) -> Value {
    json!({
        "status": status, "expected_revision": expected_revision,
        "acknowledge_widening": acknowledge,
    })
}

fn disabled() -> Value {
    json!({"status": "disabled"})
}

/// `body` with `name` set to `value`.
fn with(mut body: Value, name: &str, value: Value) -> Value {
    body[name] = value;
    body
}

/// `body` without `name`.
fn without(mut body: Value, name: &str) -> Value {
    body.as_object_mut().unwrap().remove(name);
    body
}

/// The member names of the object `value`.
fn members(value: &Value) -> BTreeSet<String> {
    value.as_object().unwrap().keys().cloned().collect()
}

/// `names` as a set of member names.
fn names(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn router(pool: &PgPool) -> Router {
    let state = AdminState::new(pool.clone(), Arc::new(FixedClock))
        .with_ids(Arc::new(SequentialIds::new()));
    admin_router(state)
}

/// Inserts the enabled operator `admin` with the credential `crd_<admin>`
/// of `key` (`credential_status`) and the enabled binding `binding`.
async fn insert_operator(
    pool: &PgPool,
    (admin, key, credential_status): (&str, &str, &str),
    (binding, role, tenant): (&str, &str, Option<&str>),
) {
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
         VALUES ($1, $2, $3, 'ed25519', $4, $5)",
    )
    .bind(format!("crd_{admin}"))
    .bind(admin)
    .bind(key)
    .bind(ANCHOR)
    .bind(credential_status)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
         VALUES ($1, $2, $3, $4, 'enabled')",
    )
    .bind(binding)
    .bind(admin)
    .bind(role)
    .bind(tenant)
    .execute(pool)
    .await
    .unwrap();
}

/// The seeded database (plain SQL): the policy row (revision 1,
/// `widening_second_approver` on, `single_actor_mode` off), the tenants
/// `ten_a` and `ten_b`, and the operators of the `KEY_*` constants, each
/// with one credential and one binding (`rb_<admin>`).
async fn seeded() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO instance_security_policy \
           (instance_id, widening_second_approver, single_actor_mode) VALUES ($1, true, false)",
    )
    .bind(INSTANCE_ID)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::raw_sql(
        "INSERT INTO tenant (id, name, secret_namespace, status) VALUES \
           ('ten_a', 'Tenant A', 'ns_a', 'enabled'), \
           ('ten_b', 'Tenant B', 'ns_b', 'enabled');",
    )
    .execute(&pool)
    .await
    .unwrap();
    let on = "enabled";
    for (admin, key, credential_status, role, tenant) in [
        ("adm_sec1", KEY_SEC1, on, "security_admin", None),
        ("adm_sec2", KEY_SEC2, on, "security_admin", None),
        ("adm_aud", KEY_AUD, on, "auditor", None),
        ("adm_trust", KEY_TRUST, on, "trust_admin", Some("ten_a")),
        ("adm_off", KEY_OFF, "disabled", "security_admin", None),
    ] {
        let binding = format!("rb_{admin}");
        insert_operator(
            &pool,
            (admin, key, credential_status),
            (&binding, role, tenant),
        )
        .await;
    }
    sqlx::query(
        "INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
         VALUES ('rb_aud_off', 'adm_aud', 'auditor', 'ten_a', 'disabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    (db, pool)
}

/// Sets the gate, as an operator write would (the revision advancing by
/// 1), and `single_actor_mode`, as the startup mirror would (no revision
/// bump), each only when it changes.
async fn set_policy(pool: &PgPool, gate: bool, single_actor: bool) {
    sqlx::query(
        "UPDATE instance_security_policy \
         SET widening_second_approver = $1, revision = revision + 1 \
         WHERE widening_second_approver <> $1",
    )
    .bind(gate)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE instance_security_policy SET single_actor_mode = $1 \
         WHERE single_actor_mode <> $1",
    )
    .bind(single_actor)
    .execute(pool)
    .await
    .unwrap();
}

/// Sets the signature algorithm policy as the startup mirror would: Ed25519
/// refused or not.
async fn refuse_ed25519(pool: &PgPool, refused: bool) {
    let mut policy = AlgorithmPolicy::default();
    if refused {
        policy = policy.with(PolicyKey::Ed25519, AlgorithmState::Refused);
    }
    sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
        .bind(policy.canonical())
        .execute(pool)
        .await
        .unwrap();
}

/// Disables the tenant `id`, as a tenant write would.
async fn disable_tenant(pool: &PgPool, id: &str) {
    sqlx::query("UPDATE tenant SET status = 'disabled', revision = revision + 1 WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
}

/// A response: its status, `Retry-After` and JSON body.
#[derive(Debug)]
struct Answer {
    status: StatusCode,
    retry_after: Option<String>,
    body: Value,
}

/// `body` sent by `key` (no peer when `None`) to `method uri`.
async fn send(router: &Router, key: Option<&str>, method: Method, uri: &str, body: &str) -> Answer {
    let mut request = Request::builder()
        .method(&method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap();
    if let Some(key) = key {
        request = with_admin_peer(request, key);
    }
    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        "no-store",
        "{uri}"
    );
    let status = response.status();
    let retry_after = (response.headers().get(header::RETRY_AFTER))
        .map(|value| value.to_str().unwrap().to_owned());
    // Only a 503 may ask for a retry.
    assert!(status == StatusCode::SERVICE_UNAVAILABLE || retry_after.is_none());
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    Answer {
        status,
        retry_after,
        body: serde_json::from_slice(&bytes).unwrap(),
    }
}

async fn get(router: &Router, key: &str, uri: &str) -> Answer {
    send(router, Some(key), Method::GET, uri, "").await
}

async fn post(router: &Router, key: &str, uri: &str, body: &Value) -> Answer {
    send(router, Some(key), Method::POST, uri, &body.to_string()).await
}

async fn patch(router: &Router, key: &str, uri: &str, body: &Value) -> Answer {
    send(router, Some(key), Method::PATCH, uri, &body.to_string()).await
}

#[track_caller]
fn assert_error(answer: &Answer, status: StatusCode, code: &str) {
    assert_eq!(answer.status, status, "{:?}", answer.body);
    assert_eq!(answer.body, json!({ "error": code }));
}

#[track_caller]
fn assert_status(answer: &Answer, status: StatusCode) {
    assert_eq!(answer.status, status, "{:?}", answer.body);
}

/// The object of an applied write's body, which must be exactly
/// `{"result":"applied","object":...}`.
#[track_caller]
fn applied(answer: &Answer, status: StatusCode) -> Value {
    assert_status(answer, status);
    assert_eq!(members(&answer.body), names(&["result", "object"]));
    assert_eq!(answer.body["result"], "applied");
    answer.body["object"].clone()
}

/// The operation of a pending write's 202 body, which must be exactly
/// `{"result":"pending","operation":...}`: an open instance operation of
/// `adm_sec1` of `kind`, whose plan, served as its canonical text, has
/// exactly the members `plan`.
#[track_caller]
fn pending(answer: &Answer, kind: &str, plan: &[&str]) -> Value {
    assert_status(answer, StatusCode::ACCEPTED);
    assert_eq!(members(&answer.body), names(&["result", "operation"]));
    assert_eq!(answer.body["result"], "pending");
    let operation = answer.body["operation"].clone();
    let expected = names(&[
        "id",
        "tenant_id",
        "actor_id",
        "kind",
        "request_digest",
        "expected_revision",
        "expires_at",
        "plan",
        "outcome",
        "revision",
    ]);
    assert_eq!(members(&operation), expected);
    assert_eq!(operation["tenant_id"], Value::Null);
    assert_eq!(operation["actor_id"], "adm_sec1");
    assert_eq!(operation["kind"], kind);
    assert_eq!(operation["outcome"], "pending");
    assert_eq!(operation["revision"], 1);
    assert_eq!(members(&self::plan(&operation)), names(plan), "{kind}");
    operation
}

const ENROLL_PLAN: [&str; 7] = [
    "requester_credential_id",
    "admin_id",
    "credential_id",
    "credential_event_id",
    "public_key_der",
    "trust_anchor_ref",
    "created_at_us",
];
const ADD_PLAN: [&str; 5] = [
    "requester_credential_id",
    "admin_id",
    "credential_id",
    "public_key_der",
    "trust_anchor_ref",
];
const BINDING_PLAN: [&str; 5] = [
    "requester_credential_id",
    "binding_id",
    "admin_id",
    "role",
    "tenant_id",
];

/// The plan of `operation`, parsed.
fn plan(operation: &Value) -> Value {
    serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap()
}

/// The approve body that echoes `operation`.
fn echo(operation: &Value) -> Value {
    json!({
        "request_digest": operation["request_digest"],
        "expected_revision": operation["expected_revision"],
    })
}

fn op_uri(operation: &Value, action: &str) -> String {
    format!("{OPS}/{}/{action}", operation["id"].as_str().unwrap())
}

async fn approve(router: &Router, key: &str, operation: &Value) -> Answer {
    post(router, key, &op_uri(operation, "approve"), &echo(operation)).await
}

/// The applied object of an approve's 200, which must be exactly
/// `{"result":"applied","operation_id":...,"object":...}`.
#[track_caller]
fn approved(answer: &Answer, operation: &Value) -> Value {
    assert_status(answer, StatusCode::OK);
    assert_eq!(
        members(&answer.body),
        names(&["result", "operation_id", "object"])
    );
    assert_eq!(answer.body["result"], "applied");
    assert_eq!(answer.body["operation_id"], operation["id"]);
    answer.body["object"].clone()
}

/// The outcome of the operation `operation`, read through the route.
async fn outcome(router: &Router, operation: &Value) -> Value {
    let uri = format!("{OPS}/{}", operation["id"].as_str().unwrap());
    let answer = get(router, KEY_SEC2, &uri).await;
    assert_status(&answer, StatusCode::OK);
    answer.body["outcome"].clone()
}

/// The statements of [`snapshot`]: the operations and events, then the
/// operator rows.
const SNAPSHOT: [&str; 5] = [
    "SELECT id || ':' || outcome || ':' || revision FROM administrative_operation ORDER BY id",
    "SELECT id || ':' || action || ':' || outcome FROM audit_event ORDER BY id",
    "SELECT id || ':' || status FROM admin_identity ORDER BY id",
    "SELECT id || ':' || admin_id || ':' || public_identity || ':' || status \
       FROM admin_credential ORDER BY id",
    "SELECT id || ':' || admin_id || ':' || role || ':' || coalesce(tenant_id, '-') \
       || ':' || status || ':' || revision FROM admin_role_binding ORDER BY id",
];

/// Every row the operator routes may write, as text, by the statements of
/// `statements`.
async fn rows(pool: &PgPool, statements: &[&'static str]) -> Vec<String> {
    let mut rows = Vec::new();
    for &statement in statements {
        let found: Vec<String> = sqlx::query_scalar(statement).fetch_all(pool).await.unwrap();
        rows.push(statement.to_owned());
        rows.extend(found);
    }
    rows
}

/// Every row the operator routes may write, as text.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    rows(pool, &SNAPSHOT).await
}

async fn assert_chain_intact(pool: &PgPool) {
    let mut connection = pool.acquire().await.unwrap();
    let verdict = verify_audit_chain(&mut connection).await.unwrap();
    assert!(
        matches!(verdict, ChainVerdict::Intact { .. }),
        "{verdict:?}"
    );
}

async fn binding_revision(pool: &PgPool, id: &str) -> i64 {
    sqlx::query_scalar("SELECT revision FROM admin_role_binding WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The backend process ID of `connection`'s session.
async fn backend(connection: &mut sqlx::PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(connection)
        .await
        .unwrap()
}

/// Waits, at most 30 seconds, until `count` sessions wait for a lock that
/// the session `holder` holds, observed in `pg_blocking_pids`, and returns
/// their backend IDs in order.
async fn until_blocked_by(probe: &PgPool, holder: i32, count: usize) -> Vec<i32> {
    let blocked = "SELECT pid FROM pg_stat_activity \
                   WHERE $1 = ANY(pg_blocking_pids(pid)) ORDER BY pid";
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let pids: Vec<i32> = sqlx::query_scalar(blocked)
            .bind(holder)
            .fetch_all(probe)
            .await
            .unwrap();
        if pids.len() >= count {
            return pids;
        }
        assert!(
            Instant::now() < deadline,
            "fewer than {count} sessions blocked by {holder}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The server's `deadlock_timeout`: how long a session waits for a lock
/// before it runs its one deadlock check.
async fn deadlock_timeout(probe: &PgPool) -> Duration {
    let millis: String =
        sqlx::query_scalar("SELECT setting FROM pg_settings WHERE name = 'deadlock_timeout'")
            .fetch_one(probe)
            .await
            .unwrap();
    Duration::from_millis(millis.parse().unwrap())
}

/// An enrollment: 202 under the gate with an `operator_enroll` plan that
/// holds the key and no other member; read through the operation route;
/// approved by another instance `security_admin` (200, the operator and its
/// credential, whose identity is the key's) and not by the requester (403)
/// or on a tenant path (404); a second approve is `not_approvable`. Applied
/// at once (201) with the gate off and under `single_actor_mode`. The new
/// operator authenticates but holds no role (403).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_enrollment_is_pending_then_approved_or_applied_at_once() {
    let (db, pool) = seeded().await;
    let router = router(&pool);

    let answer = post(&router, KEY_SEC1, OPERATORS, &key_body(1)).await;
    let operation = pending(&answer, "operator_enroll", &ENROLL_PLAN);
    let stored = plan(&operation);
    assert_eq!(stored["public_key_der"], base64url(&spki(1)));
    assert_eq!(stored["trust_anchor_ref"], ANCHOR);
    assert_eq!(stored["requester_credential_id"], "crd_adm_sec1");
    let id = operation["id"].as_str().unwrap();
    let read = get(&router, KEY_SEC2, &format!("{OPS}/{id}")).await;
    assert_status(&read, StatusCode::OK);
    assert_eq!(read.body, operation);
    let listed = get(&router, KEY_SEC2, OPS).await;
    assert_eq!(listed.body["operations"], json!([operation.clone()]));

    // The requester, an auditor and an unknown key approve nothing.
    let before = snapshot(&pool).await;
    for (key, status, code) in [
        (KEY_SEC1, StatusCode::FORBIDDEN, "forbidden"),
        (KEY_AUD, StatusCode::FORBIDDEN, "forbidden"),
        (KEY_UNKNOWN, StatusCode::UNAUTHORIZED, "unauthenticated"),
    ] {
        assert_error(&approve(&router, key, &operation).await, status, code);
    }
    // On a tenant path: an instance `security_admin`'s approve and reject,
    // and the tenant's `trust_admin`'s cancel, find no such operation.
    let tenant = format!("/admin/v1/tenants/ten_a/operations/{id}");
    for (key, action, body) in [
        (KEY_SEC2, "approve", echo(&operation)),
        (KEY_SEC2, "reject", json!({})),
        (KEY_TRUST, "cancel", json!({})),
    ] {
        let answer = post(&router, key, &format!("{tenant}/{action}"), &body).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    let answer = get(&router, KEY_SEC2, &tenant).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    assert_eq!(snapshot(&pool).await, before);

    let object = approved(&approve(&router, KEY_SEC2, &operation).await, &operation);
    let admin_id = stored["admin_id"].as_str().unwrap();
    assert_eq!(
        object,
        json!({
            "operator": {
                "id": admin_id, "status": "enabled", "created_at": stored["created_at_us"],
            },
            "credential": {
                "id": stored["credential_id"], "admin_id": admin_id,
                "public_identity": identity_of(1), "trust_anchor_ref": ANCHOR,
                "status": "enabled", "revoked_at": null,
            },
        })
    );
    let answer = approve(&router, KEY_SEC2, &operation).await;
    assert_error(&answer, StatusCode::CONFLICT, "not_approvable");
    // The new operator authenticates; it holds no role yet.
    let answer = get(&router, &identity_of(1), OPERATORS).await;
    assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");

    for (gate, single_actor, n) in [(false, false, 2), (true, true, 3)] {
        set_policy(&pool, gate, single_actor).await;
        let answer = post(&router, KEY_SEC1, OPERATORS, &key_body(n)).await;
        let object = applied(&answer, StatusCode::CREATED);
        assert_eq!(members(&object), names(&["operator", "credential"]));
        assert_eq!(object["operator"]["status"], "enabled");
        assert_eq!(object["operator"]["created_at"], micros(HOUR));
        assert_eq!(object["credential"]["public_identity"], identity_of(n));
        assert_eq!(object["credential"]["admin_id"], object["operator"]["id"]);
        // The same key again: registered (409), nothing written.
        let before = snapshot(&pool).await;
        let answer = post(&router, KEY_SEC1, OPERATORS, &key_body(n)).await;
        assert_error(&answer, StatusCode::CONFLICT, "conflict");
        assert_eq!(snapshot(&pool).await, before);
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Each refusal of a write route writes nothing: a malformed body (400,
/// from the bytes), a key or a reference the write refuses (400), a key on
/// a refused algorithm (400), no acknowledgement (422), no usable credential
/// (401) and a usable one without the instance `security_admin` role (403),
/// a missing operator, credential, binding or tenant (404).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_refusal_writes_nothing() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let add = "/admin/v1/operators/adm_aud/credentials";
    let instance_auditor = binding_body("adm_aud", "auditor", None);
    let not_spki = json!(base64url(&[5, 0]));
    let padded = format!("{}=", base64url(&spki(1)));
    let key = |member: &str, value: Value| with(key_body(1), member, value);
    let auditor = |member: &str, value: Value| with(instance_auditor.clone(), member, value);
    let bad = [
        // Malformed bodies.
        (OPERATORS, key("public_key_der", json!("MCr7/w"))),
        // A valid key, padded.
        (OPERATORS, key("public_key_der", json!(padded))),
        (OPERATORS, key("public_key_der", json!(null))),
        (OPERATORS, without(key_body(1), "trust_anchor_ref")),
        (OPERATORS, key("admin_id", json!("adm_x"))),
        (OPERATORS, key("public_identity", json!("x"))),
        (OPERATORS, key("acknowledge_widening", json!(1))),
        (add, key("credential_id", json!("crd_x"))),
        (ROLES, binding_body("adm_aud", "root", None)),
        (ROLES, binding_body("adm_aud", "Auditor", None)),
        (ROLES, without(instance_auditor.clone(), "tenant_id")),
        (ROLES, auditor("binding_id", json!("b"))),
        (ROLES, auditor("status", json!("enabled"))),
        // Values the write refuses: not a key, another reference format.
        (OPERATORS, key("public_key_der", not_spki.clone())),
        (OPERATORS, key("trust_anchor_ref", json!("a b"))),
        (add, key("public_key_der", not_spki)),
        (add, key("trust_anchor_ref", json!(""))),
    ];
    let credential = "/admin/v1/operators/adm_aud/credentials/crd_adm_aud";
    let operator = "/admin/v1/operators/adm_aud";
    let binding = "/admin/v1/operator-roles/rb_adm_aud";
    let disable = binding_status("disabled", 1, false);
    let patches = [
        (operator, json!({"status": "enabled"})),
        (operator, disable.clone()),
        (operator, json!({})),
        (credential, json!({"status": "enabled"})),
        (credential, json!({"status": null})),
        (binding, disabled()),
        (binding, json!({"status": "off", "expected_revision": 1})),
        (binding, with(disable, "role", json!("auditor"))),
    ];
    let before = snapshot(&pool).await;
    for (uri, body) in &bad {
        let answer = post(&router, KEY_SEC1, uri, body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for (uri, body) in &patches {
        let answer = patch(&router, KEY_SEC1, uri, body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }

    // No acknowledgement: 422, gate on or off.
    let unacknowledged = [
        (OPERATORS, without(key_body(1), "acknowledge_widening")),
        (add, with(key_body(1), "acknowledge_widening", json!(false))),
        (
            ROLES,
            without(
                binding_body("adm_aud", "trust_admin", Some("ten_a")),
                "acknowledge_widening",
            ),
        ),
    ];
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        for (uri, body) in &unacknowledged {
            let answer = post(&router, KEY_SEC1, uri, body).await;
            let code = "widening_not_acknowledged";
            assert_error(&answer, StatusCode::UNPROCESSABLE_ENTITY, code);
        }
        let enable = binding_status("enabled", 1, false);
        let off = "/admin/v1/operator-roles/rb_aud_off";
        let answer = patch(&router, KEY_SEC1, off, &enable).await;
        let code = "widening_not_acknowledged";
        assert_error(&answer, StatusCode::UNPROCESSABLE_ENTITY, code);
        assert_eq!(snapshot(&pool).await, before);
    }
    set_policy(&pool, true, false).await;

    // The credential and the role, on every write route.
    let writes = [
        (Method::POST, OPERATORS, key_body(1)),
        (Method::POST, add, key_body(1)),
        (Method::PATCH, "/admin/v1/operators/adm_aud", disabled()),
        (Method::PATCH, credential, disabled()),
        // A credential under another operator's path: the caller's
        // authorization first (401, 403), never the path's 404.
        (
            Method::PATCH,
            "/admin/v1/operators/adm_trust/credentials/crd_adm_aud",
            disabled(),
        ),
        (
            Method::POST,
            ROLES,
            binding_body("adm_aud", "trust_admin", Some("ten_a")),
        ),
        (
            Method::PATCH,
            "/admin/v1/operator-roles/rb_adm_aud",
            binding_status("disabled", 1, false),
        ),
        (
            Method::PATCH,
            "/admin/v1/operator-roles/rb_aud_off",
            binding_status("enabled", 1, true),
        ),
    ];
    for (method, uri, body) in &writes {
        let body = body.to_string();
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            let answer = send(&router, key, method.clone(), uri, &body).await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        for key in [KEY_AUD, KEY_TRUST] {
            let answer = send(&router, Some(key), method.clone(), uri, &body).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
    }
    assert_eq!(snapshot(&pool).await, before);

    // A target that does not exist, under the gate and without it.
    let none = "/admin/v1/operator-roles/rb_none";
    let (create, update) = (Method::POST, Method::PATCH);
    let credentials = "/admin/v1/operators/adm_none/credentials";
    let no_credential = "/admin/v1/operators/adm_aud/credentials/crd_none";
    let no_operator = "/admin/v1/operators/adm_none/credentials/crd_adm_aud";
    let other = "/admin/v1/operators/adm_trust/credentials/crd_adm_aud";
    let no_tenant = binding_body("adm_aud", "trust_admin", Some("ten_none"));
    let no_admin = binding_body("adm_none", "auditor", None);
    let missing = [
        (create.clone(), credentials, key_body(1)),
        (update.clone(), "/admin/v1/operators/adm_none", disabled()),
        (update.clone(), no_credential, disabled()),
        (update.clone(), no_operator, disabled()),
        // A credential of another operator: the bytes of a missing one.
        (update.clone(), other, disabled()),
        (create.clone(), ROLES, no_admin),
        (create, ROLES, no_tenant),
        (update.clone(), none, binding_status("disabled", 1, false)),
        (update, none, binding_status("enabled", 1, true)),
    ];
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        for (method, uri, body) in &missing {
            let body = body.to_string();
            let answer = send(&router, Some(KEY_SEC1), method.clone(), uri, &body).await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        }
        assert_eq!(snapshot(&pool).await, before);
    }

    // A refused key algorithm: 400 at the request.
    refuse_ed25519(&pool, true).await;
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        for uri in [OPERATORS, add] {
            let answer = post(&router, KEY_SEC1, uri, &key_body(1)).await;
            assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The credential add (a rotation), the identity disable and the credential
/// revocation: the add pending (202) and approved, or applied (201); the
/// narrowing writes never gated (200), each replay a `stale_revision`, and
/// the last active instance `security_admin` never narrowed away (409
/// `conflict`).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn credentials_and_identities_narrow_and_rotate() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let add = "/admin/v1/operators/adm_aud/credentials";

    let answer = post(&router, KEY_SEC1, add, &key_body(1)).await;
    let operation = pending(&answer, "operator_credential_add", &ADD_PLAN);
    let stored = plan(&operation);
    assert_eq!(stored["admin_id"], "adm_aud");
    let object = approved(&approve(&router, KEY_SEC2, &operation).await, &operation);
    assert_eq!(
        object,
        json!({
            "id": stored["credential_id"], "admin_id": "adm_aud",
            "public_identity": identity_of(1), "trust_anchor_ref": ANCHOR,
            "status": "enabled", "revoked_at": null,
        })
    );
    set_policy(&pool, false, false).await;
    let answer = post(&router, KEY_SEC1, add, &key_body(2)).await;
    let added = applied(&answer, StatusCode::CREATED);
    assert_eq!(added["public_identity"], identity_of(2));
    assert_eq!(added["admin_id"], "adm_aud");
    set_policy(&pool, true, false).await;

    // The list: summaries, by ID, revoked ones included; no identity.
    let listed = get(&router, KEY_SEC1, add).await;
    assert_status(&listed, StatusCode::OK);
    let credentials = listed.body["credentials"].as_array().unwrap();
    assert_eq!(credentials.len(), 3);
    for credential in credentials {
        let expected = names(&["id", "admin_id", "status", "revoked_at"]);
        assert_eq!(members(credential), expected);
    }
    assert_eq!(listed.body["next"], Value::Null);

    // The revocation of the new credential: 200, then a replay is 409.
    let id = added["id"].as_str().unwrap();
    let uri = format!("{add}/{id}");
    let revoked = applied(
        &patch(&router, KEY_SEC1, &uri, &disabled()).await,
        StatusCode::OK,
    );
    assert_eq!(revoked["status"], "disabled");
    assert_eq!(revoked["revoked_at"], micros(HOUR));
    assert_eq!(revoked["public_identity"], identity_of(2));
    let before = snapshot(&pool).await;
    let answer = patch(&router, KEY_SEC1, &uri, &disabled()).await;
    assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
    // The revoked credential under another operator's path: 404, not 409.
    let other = format!("/admin/v1/operators/adm_trust/credentials/{id}");
    let answer = patch(&router, KEY_SEC1, &other, &disabled()).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    assert_eq!(snapshot(&pool).await, before);
    // The revoked key no longer authenticates.
    let answer = get(&router, &identity_of(2), add).await;
    assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");

    // The identity disable: 200, then a replay is 409.
    let operator = "/admin/v1/operators/adm_aud";
    let answer = patch(&router, KEY_SEC1, operator, &disabled()).await;
    assert_eq!(
        applied(&answer, StatusCode::OK),
        json!({"id": "adm_aud", "status": "disabled", "created_at": micros(0)})
    );
    let before = snapshot(&pool).await;
    let answer = patch(&router, KEY_SEC1, operator, &disabled()).await;
    assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
    assert_eq!(snapshot(&pool).await, before);
    let answer = get(&router, KEY_AUD, OPERATORS).await;
    assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");

    // The last active instance `security_admin`: `adm_sec2` disabled,
    // `adm_sec1` can narrow none of its own rows.
    let sec2 = "/admin/v1/operators/adm_sec2";
    applied(
        &patch(&router, KEY_SEC1, sec2, &disabled()).await,
        StatusCode::OK,
    );
    let before = snapshot(&pool).await;
    for (uri, body) in [
        ("/admin/v1/operators/adm_sec1", disabled()),
        (
            "/admin/v1/operators/adm_sec1/credentials/crd_adm_sec1",
            disabled(),
        ),
        (
            "/admin/v1/operator-roles/rb_adm_sec1",
            binding_status("disabled", 1, false),
        ),
    ] {
        let answer = patch(&router, KEY_SEC1, uri, &body).await;
        assert_error(&answer, StatusCode::CONFLICT, "conflict");
    }
    // Under another operator's path the refusal is the bytes of a missing
    // credential.
    let other = "/admin/v1/operators/adm_aud/credentials/crd_adm_sec1";
    let answer = patch(&router, KEY_SEC1, other, &disabled()).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The role binding create and enable, pending and approved, or applied;
/// the disable never gated; a replay, a moved revision, a disabled tenant.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn role_bindings_are_created_enabled_and_disabled() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let off = "/admin/v1/operator-roles/rb_aud_off";

    let body = binding_body("adm_aud", "trust_admin", Some("ten_a"));
    let answer = post(&router, KEY_SEC1, ROLES, &body).await;
    let operation = pending(&answer, "operator_role_binding_create", &BINDING_PLAN);
    let stored = plan(&operation);
    assert_eq!(stored["role"], "trust_admin");
    assert_eq!(stored["tenant_id"], "ten_a");
    let object = approved(&approve(&router, KEY_SEC2, &operation).await, &operation);
    assert_eq!(
        object,
        json!({
            "id": stored["binding_id"], "admin_id": "adm_aud", "role": "trust_admin",
            "tenant_id": "ten_a", "status": "enabled", "revision": 1,
        })
    );

    // The enable of a disabled binding: pending, approved.
    let answer = patch(&router, KEY_SEC1, off, &binding_status("enabled", 1, true)).await;
    let operation = pending(&answer, "operator_role_binding_enable", &BINDING_PLAN);
    assert_eq!(plan(&operation)["binding_id"], "rb_aud_off");
    let object = approved(&approve(&router, KEY_SEC2, &operation).await, &operation);
    assert_eq!(
        object,
        json!({
            "id": "rb_aud_off", "admin_id": "adm_aud", "role": "auditor",
            "tenant_id": "ten_a", "status": "enabled", "revision": 2,
        })
    );

    // The disable: never gated, 200; a moved revision is 409.
    let disable = binding_status("disabled", 2, false);
    let answer = patch(&router, KEY_SEC1, off, &disable).await;
    let object = applied(&answer, StatusCode::OK);
    assert_eq!(object["status"], "disabled");
    assert_eq!(object["revision"], 3);
    let before = snapshot(&pool).await;
    let answer = patch(&router, KEY_SEC1, off, &disable).await;
    assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
    assert_eq!(snapshot(&pool).await, before);

    // The gate off: applied at once; the same binding again is 409.
    set_policy(&pool, false, false).await;
    let body = binding_body("adm_aud", "client_admin", Some("ten_b"));
    let object = applied(
        &post(&router, KEY_SEC1, ROLES, &body).await,
        StatusCode::CREATED,
    );
    assert_eq!(object["role"], "client_admin");
    assert_eq!(object["tenant_id"], "ten_b");
    let before = snapshot(&pool).await;
    let answer = post(&router, KEY_SEC1, ROLES, &body).await;
    assert_error(&answer, StatusCode::CONFLICT, "conflict");
    assert_eq!(snapshot(&pool).await, before);
    let answer = patch(&router, KEY_SEC1, off, &binding_status("enabled", 3, true)).await;
    assert_eq!(applied(&answer, StatusCode::OK)["revision"], 4);

    // A disabled tenant: a create or an enable on it is 409, a disable is
    // allowed.
    disable_tenant(&pool, "ten_a").await;
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        let body = binding_body("adm_aud", "provider_admin", Some("ten_a"));
        let answer = post(&router, KEY_SEC1, ROLES, &body).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
        assert_eq!(snapshot(&pool).await, before);
    }
    let disable = binding_status("disabled", 4, false);
    let answer = patch(&router, KEY_SEC1, off, &disable).await;
    assert_eq!(applied(&answer, StatusCode::OK)["status"], "disabled");
    let before = snapshot(&pool).await;
    let answer = patch(&router, KEY_SEC1, off, &binding_status("enabled", 5, true)).await;
    assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The lists: by ID, paged with `limit` and `after`; an instance
/// `security_admin`'s only (403 otherwise, 401 without a usable
/// credential); a missing operator's credentials are 404.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_lists_page_and_need_an_instance_security_admin() {
    let (db, pool) = seeded().await;
    let router = router(&pool);

    let all = get(&router, KEY_SEC1, OPERATORS).await;
    assert_status(&all, StatusCode::OK);
    let operators = ["adm_aud", "adm_off", "adm_sec1", "adm_sec2", "adm_trust"]
        .map(|id| json!({"id": id, "status": "enabled", "created_at": micros(0)}));
    assert_eq!(all.body, json!({"operators": operators, "next": null}));
    let first = get(&router, KEY_SEC1, &format!("{OPERATORS}?limit=2")).await;
    assert_eq!(first.body["next"], "adm_off");
    assert_eq!(first.body["operators"].as_array().unwrap().len(), 2);
    let uri = format!("{OPERATORS}?limit=2&after=adm_off");
    let second = get(&router, KEY_SEC1, &uri).await;
    assert_eq!(second.body["operators"][0]["id"], "adm_sec1");
    assert_eq!(second.body["next"], "adm_sec2");
    let uri = format!("{OPERATORS}?limit=2&after=adm_sec2");
    let last = get(&router, KEY_SEC1, &uri).await;
    assert_eq!(last.body["operators"].as_array().unwrap().len(), 1);
    assert_eq!(last.body["next"], Value::Null);

    let roles = get(&router, KEY_SEC1, &format!("{ROLES}?limit=3")).await;
    assert_status(&roles, StatusCode::OK);
    assert_eq!(
        roles.body,
        json!({
            "operator_roles": [
                {"id": "rb_adm_aud", "admin_id": "adm_aud", "role": "auditor",
                 "tenant_id": null, "status": "enabled", "revision": 1},
                {"id": "rb_adm_off", "admin_id": "adm_off", "role": "security_admin",
                 "tenant_id": null, "status": "enabled", "revision": 1},
                {"id": "rb_adm_sec1", "admin_id": "adm_sec1", "role": "security_admin",
                 "tenant_id": null, "status": "enabled", "revision": 1},
            ],
            "next": "rb_adm_sec1",
        })
    );

    let trust = "/admin/v1/operators/adm_trust/credentials";
    let credentials = get(&router, KEY_SEC1, trust).await;
    assert_eq!(
        credentials.body,
        json!({
            "credentials": [{
                "id": "crd_adm_trust", "admin_id": "adm_trust", "status": "enabled",
                "revoked_at": null,
            }],
            "next": null,
        })
    );
    let none = "/admin/v1/operators/adm_none/credentials";
    let answer = get(&router, KEY_SEC1, none).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");

    for uri in [OPERATORS, ROLES, trust, none] {
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            let answer = send(&router, key, Method::GET, uri, "").await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        for key in [KEY_AUD, KEY_TRUST] {
            let answer = get(&router, key, uri).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
        for query in ["limit=x", "after=a%00b", "x=1"] {
            let answer = get(&router, KEY_SEC1, &format!("{uri}?{query}")).await;
            assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        }
    }
    db.drop([pool]).await;
}

/// `GET uri` as `key`: 200 and the bare object, whatever the query (one is
/// ignored).
async fn read_one(router: &Router, key: &str, uri: &str) -> Value {
    let answer = get(router, key, uri).await;
    assert_status(&answer, StatusCode::OK);
    for query in ["limit=x", "after=a%00b&x=1"] {
        let again = get(router, key, &format!("{uri}?{query}")).await;
        assert_status(&again, StatusCode::OK);
        assert_eq!(again.body, answer.body, "{uri}?{query}");
    }
    answer.body
}

/// The element of the list `uri` (read in one page by `KEY_SEC1`) under
/// `member` whose ID is `id`.
async fn element(router: &Router, uri: &str, member: &str, id: &Value) -> Value {
    let answer = get(router, KEY_SEC1, &format!("{uri}?limit=500")).await;
    assert_status(&answer, StatusCode::OK);
    let elements = answer.body[member].as_array().unwrap();
    let found: Vec<&Value> = elements.iter().filter(|e| e["id"] == *id).collect();
    assert_eq!(found.len(), 1, "{uri}: {id}");
    found[0].clone()
}

/// The single-object reads answer the bare object the row's writes
/// answered last, each time: the enrollment's operator and credential, a
/// credential add's (applied and approved), a revocation's, a disable's,
/// a binding create's (applied and approved), enable's and disable's. An
/// operator and a binding are exactly the element their list lists; a
/// credential is its add's and revocation's object, of which the list's
/// summary is the other members. No read writes anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_single_reads_answer_the_object_the_writes_and_the_lists_answer() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let summary = names(&["id", "admin_id", "status", "revoked_at"]);
    let credential_members = names(&[
        "id",
        "admin_id",
        "public_identity",
        "trust_anchor_ref",
        "status",
        "revoked_at",
    ]);

    // An enrollment applied at once: its two rows.
    set_policy(&pool, false, false).await;
    let enrolled = applied(
        &post(&router, KEY_SEC1, OPERATORS, &key_body(1)).await,
        StatusCode::CREATED,
    );
    let admin = enrolled["operator"]["id"].as_str().unwrap().to_owned();
    let operator_uri = format!("{OPERATORS}/{admin}");
    let credentials = format!("{operator_uri}/credentials");
    let first = enrolled["credential"]["id"].as_str().unwrap().to_owned();
    let before = snapshot(&pool).await;
    let operator = read_one(&router, KEY_SEC1, &operator_uri).await;
    assert_eq!(operator, enrolled["operator"]);
    assert_eq!(
        element(&router, OPERATORS, "operators", &operator["id"]).await,
        operator
    );
    let credential = read_one(&router, KEY_SEC2, &format!("{credentials}/{first}")).await;
    assert_eq!(credential, enrolled["credential"]);
    assert_eq!(members(&credential), credential_members);
    assert_eq!(snapshot(&pool).await, before);

    // A credential add applied at once, then one approved.
    let added = applied(
        &post(&router, KEY_SEC1, &credentials, &key_body(2)).await,
        StatusCode::CREATED,
    );
    set_policy(&pool, true, false).await;
    let answer = post(&router, KEY_SEC1, &credentials, &key_body(3)).await;
    let operation = pending(&answer, "operator_credential_add", &ADD_PLAN);
    let pending_id = plan(&operation)["credential_id"].clone();
    let pending_uri = format!("{credentials}/{}", pending_id.as_str().unwrap());
    // Not a credential until approved.
    let answer = get(&router, KEY_SEC1, &pending_uri).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    let approved_credential = approved(&approve(&router, KEY_SEC2, &operation).await, &operation);
    for object in [&added, &approved_credential] {
        let id = object["id"].as_str().unwrap();
        let read = read_one(&router, KEY_SEC1, &format!("{credentials}/{id}")).await;
        assert_eq!(&read, object);
        // The list's summary: the same values, without the public identity
        // and the trust anchor reference.
        let listed = element(&router, &credentials, "credentials", &object["id"]).await;
        assert_eq!(members(&listed), summary);
        for name in &summary {
            assert_eq!(listed[name], read[name], "{name}");
        }
    }

    // The revocation's 200 and the disable's 200 replace the earlier ones.
    let id = added["id"].as_str().unwrap();
    let revoked = applied(
        &patch(
            &router,
            KEY_SEC1,
            &format!("{credentials}/{id}"),
            &disabled(),
        )
        .await,
        StatusCode::OK,
    );
    let read = read_one(&router, KEY_SEC1, &format!("{credentials}/{id}")).await;
    assert_eq!(read, revoked);
    assert_eq!(read["status"], "disabled");
    assert_eq!(read["revoked_at"], micros(HOUR));
    let listed = element(&router, &credentials, "credentials", &revoked["id"]).await;
    for name in &summary {
        assert_eq!(listed[name], read[name], "{name}");
    }
    let disabled_operator = applied(
        &patch(&router, KEY_SEC1, &operator_uri, &disabled()).await,
        StatusCode::OK,
    );
    let read = read_one(&router, KEY_SEC1, &operator_uri).await;
    assert_eq!(read, disabled_operator);
    assert_eq!(read["status"], "disabled");
    assert_eq!(
        element(&router, OPERATORS, "operators", &read["id"]).await,
        read
    );

    // A binding create approved, then one applied at once; an enable and
    // a disable.
    let body = binding_body("adm_aud", "trust_admin", Some("ten_a"));
    let operation = pending(
        &post(&router, KEY_SEC1, ROLES, &body).await,
        "operator_role_binding_create",
        &BINDING_PLAN,
    );
    let binding_uri = format!(
        "{ROLES}/{}",
        plan(&operation)["binding_id"].as_str().unwrap()
    );
    let answer = get(&router, KEY_SEC1, &binding_uri).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    let created = approved(&approve(&router, KEY_SEC2, &operation).await, &operation);
    let read = read_one(&router, KEY_SEC1, &binding_uri).await;
    assert_eq!(read, created);
    assert_eq!(
        element(&router, ROLES, "operator_roles", &read["id"]).await,
        read
    );
    set_policy(&pool, false, false).await;
    let body = binding_body("adm_aud", "client_admin", Some("ten_b"));
    let created = applied(
        &post(&router, KEY_SEC1, ROLES, &body).await,
        StatusCode::CREATED,
    );
    let uri = format!("{ROLES}/{}", created["id"].as_str().unwrap());
    assert_eq!(read_one(&router, KEY_SEC2, &uri).await, created);
    let off = format!("{ROLES}/rb_aud_off");
    for (status, revision) in [("enabled", 1), ("disabled", 2)] {
        let body = binding_status(status, revision, true);
        let written = applied(&patch(&router, KEY_SEC1, &off, &body).await, StatusCode::OK);
        let read = read_one(&router, KEY_SEC1, &off).await;
        assert_eq!(read, written);
        assert_eq!(read["status"], status);
        assert_eq!(read["revision"], revision + 1);
        assert_eq!(
            element(&router, ROLES, "operator_roles", &read["id"]).await,
            read
        );
    }
    let before = snapshot(&pool).await;
    for uri in [operator_uri.clone(), format!("{credentials}/{first}"), off] {
        read_one(&router, KEY_SEC1, &uri).await;
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The single-object reads have their lists' checks in their order, with
/// the same bytes: 401 for a peer that authenticates no one (none, an
/// unknown key, a disabled credential), 403 for a usable one without the
/// instance `security_admin` role (an instance `auditor`, a tenant's
/// `trust_admin`), each before any row is read, so the same on a missing
/// row; then 404 for a missing operator, credential or binding, and for a
/// credential under another operator's path, or a missing one's, the bytes
/// of a missing one. The path with a trailing slash, or a segment more, is
/// the router's 404, and a write method other than the `PATCH` the
/// fallback's. A store that cannot be reached is 503. Nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_single_reads_have_the_lists_checks_in_their_order() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    let operator = "/admin/v1/operators/adm_trust";
    let credential = "/admin/v1/operators/adm_trust/credentials/crd_adm_trust";
    let binding = "/admin/v1/operator-roles/rb_adm_trust";
    let missing = [
        "/admin/v1/operators/adm_none",
        "/admin/v1/operators/adm_trust/credentials/crd_none",
        "/admin/v1/operators/adm_none/credentials/crd_adm_trust",
        "/admin/v1/operators/adm_aud/credentials/crd_adm_trust",
        // A binding ID, not a credential's, and the other way round.
        "/admin/v1/operators/adm_trust/credentials/rb_adm_trust",
        "/admin/v1/operator-roles/crd_adm_trust",
        "/admin/v1/operator-roles/rb_none",
        // IDs match byte for byte: no case folding, no padding.
        "/admin/v1/operators/ADM_TRUST",
        "/admin/v1/operators/adm_trust%20",
        "/admin/v1/operators/adm_trust/credentials/CRD_ADM_TRUST",
        "/admin/v1/operators/adm_trust/credentials/crd_adm_trust%20",
        "/admin/v1/operator-roles/RB_ADM_TRUST",
        "/admin/v1/operator-roles/rb_adm_trust%20",
    ];
    assert_eq!(
        read_one(&router, KEY_SEC1, operator).await,
        json!({"id": "adm_trust", "status": "enabled", "created_at": micros(0)})
    );
    assert_eq!(
        read_one(&router, KEY_SEC2, credential).await,
        json!({
            "id": "crd_adm_trust", "admin_id": "adm_trust", "public_identity": KEY_TRUST,
            "trust_anchor_ref": ANCHOR, "status": "enabled", "revoked_at": null,
        })
    );
    assert_eq!(
        read_one(&router, KEY_SEC1, binding).await,
        json!({
            "id": "rb_adm_trust", "admin_id": "adm_trust", "role": "trust_admin",
            "tenant_id": "ten_a", "status": "enabled", "revision": 1,
        })
    );
    // A disabled credential is still read.
    let off = read_one(
        &router,
        KEY_SEC1,
        "/admin/v1/operators/adm_off/credentials/crd_adm_off",
    )
    .await;
    assert_eq!(off["status"], "disabled");
    for uri in missing {
        let answer = get(&router, KEY_SEC1, uri).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    let lists = [
        OPERATORS,
        "/admin/v1/operators/adm_trust/credentials",
        ROLES,
    ];
    for uri in [operator, credential, binding]
        .into_iter()
        .chain(missing)
        .chain(lists)
    {
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            let answer = send(&router, key, Method::GET, uri, "").await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        for key in [KEY_AUD, KEY_TRUST] {
            let answer = get(&router, key, uri).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
    }
    for uri in [operator, credential, binding] {
        for path in [format!("{uri}/"), format!("{uri}/x")] {
            let answer = get(&router, KEY_SEC1, &path).await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
            let answer = send(&router, None, Method::GET, &path, "").await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        for method in [Method::POST, Method::PUT, Method::DELETE] {
            let answer = send(&router, Some(KEY_SEC1), method, uri, "{}").await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        }
    }
    assert_eq!(snapshot(&pool).await, before);

    // The store cannot be reached: 503 without `Retry-After`.
    let closed = db.pool().await;
    let unreachable = crate::router(&closed);
    closed.close().await;
    for uri in [operator, credential, binding] {
        let answer = get(&unreachable, KEY_SEC1, uri).await;
        assert_error(&answer, StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable");
        assert_eq!(answer.retry_after, None);
    }
    db.drop([pool]).await;
}

/// Each operator kind is cancelled by its requester and rejected by
/// another instance `security_admin` through the instance routes; neither
/// writes the target, and a cancelled or rejected operation is not
/// approvable.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn operator_operations_are_cancelled_and_rejected() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let requests = [
        (Method::POST, OPERATORS, key_body(1)),
        (
            Method::POST,
            "/admin/v1/operators/adm_aud/credentials",
            key_body(2),
        ),
        (
            Method::POST,
            ROLES,
            binding_body("adm_aud", "trust_admin", Some("ten_a")),
        ),
        (
            Method::PATCH,
            "/admin/v1/operator-roles/rb_aud_off",
            binding_status("enabled", 1, true),
        ),
    ];
    let mut operations = Vec::new();
    for (method, uri, body) in &requests {
        let body = body.to_string();
        let answer = send(&router, Some(KEY_SEC1), method.clone(), uri, &body).await;
        assert_status(&answer, StatusCode::ACCEPTED);
        operations.push(answer.body["operation"].clone());
    }
    // The operator rows only.
    let before = rows(&pool, &SNAPSHOT[2..]).await;
    for (index, operation) in operations.iter().enumerate() {
        // The requester cancels, another rejects; the other one of the pair
        // may not.
        let (key, wrong, action, revoked) = if index % 2 == 0 {
            (KEY_SEC1, KEY_SEC2, "cancel", "cancelled")
        } else {
            (KEY_SEC2, KEY_SEC1, "reject", "rejected")
        };
        let uri = op_uri(operation, action);
        let answer = post(&router, wrong, &uri, &json!({})).await;
        assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        let answer = post(&router, key, &uri, &json!({})).await;
        assert_status(&answer, StatusCode::OK);
        assert_eq!(
            answer.body,
            json!({"id": operation["id"], "outcome": revoked})
        );
        assert_eq!(outcome(&router, operation).await, revoked);
        let answer = approve(&router, KEY_SEC2, operation).await;
        assert_error(&answer, StatusCode::CONFLICT, "not_approvable");
    }
    assert_eq!(rows(&pool, &SNAPSHOT[2..]).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// An operator plan the stored state no longer admits: the approve is 409
/// `not_approvable`, not the `stale_revision` or `conflict` an approver
/// would read as its own conflict to retry; nothing is written and the
/// operation stays pending, for its requester to cancel or another to
/// reject. A binding disabled since the request (its revision moved), a key
/// registered since, a binding created since; a key whose algorithm the
/// policy refuses since; a tenant disabled since (409 `tenant_disabled`,
/// the operation pending).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_approval_the_stored_state_refuses_is_not_approvable() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let aud = "/admin/v1/operator-roles/rb_adm_aud";
    let answer = patch(&router, KEY_SEC1, aud, &binding_status("enabled", 1, true)).await;
    let enable = pending(&answer, "operator_role_binding_enable", &BINDING_PLAN);
    let answer = post(&router, KEY_SEC1, OPERATORS, &key_body(1)).await;
    let enroll = pending(&answer, "operator_enroll", &ENROLL_PLAN);
    let uri = "/admin/v1/operators/adm_aud/credentials";
    let answer = post(&router, KEY_SEC1, uri, &key_body(1)).await;
    let add = pending(&answer, "operator_credential_add", &ADD_PLAN);
    let in_ten_b = binding_body("adm_aud", "trust_admin", Some("ten_b"));
    let answer = post(&router, KEY_SEC1, ROLES, &in_ten_b).await;
    let create = pending(&answer, "operator_role_binding_create", &BINDING_PLAN);
    let body = binding_body("adm_aud", "trust_admin", Some("ten_a"));
    let answer = post(&router, KEY_SEC1, ROLES, &body).await;
    let in_ten_a = pending(&answer, "operator_role_binding_create", &BINDING_PLAN);
    let uri = "/admin/v1/operators/adm_trust/credentials";
    let answer = post(&router, KEY_SEC1, uri, &key_body(9)).await;
    let refused_key = pending(&answer, "operator_credential_add", &ADD_PLAN);

    // Since the requests: the binding's revision moved (a disable, never
    // gated), the key and the binding written directly with the gate off.
    let disable = binding_status("disabled", 1, false);
    applied(
        &patch(&router, KEY_SEC2, aud, &disable).await,
        StatusCode::OK,
    );
    set_policy(&pool, false, false).await;
    let answer = post(&router, KEY_SEC2, OPERATORS, &key_body(1)).await;
    applied(&answer, StatusCode::CREATED);
    let answer = post(&router, KEY_SEC2, ROLES, &in_ten_b).await;
    applied(&answer, StatusCode::CREATED);
    set_policy(&pool, true, false).await;
    assert_eq!(binding_revision(&pool, "rb_adm_aud").await, 2);

    let before = snapshot(&pool).await;
    for operation in [&enable, &enroll, &add, &create] {
        for _ in 0..2 {
            let answer = approve(&router, KEY_SEC2, operation).await;
            assert_error(&answer, StatusCode::CONFLICT, "not_approvable");
        }
        assert_eq!(outcome(&router, operation).await, "pending");
    }
    assert_eq!(snapshot(&pool).await, before);

    // An algorithm refused since the request: `not_approvable` too.
    refuse_ed25519(&pool, true).await;
    let answer = approve(&router, KEY_SEC2, &refused_key).await;
    assert_error(&answer, StatusCode::CONFLICT, "not_approvable");
    refuse_ed25519(&pool, false).await;

    // A tenant disabled since: `tenant_disabled`, still pending.
    disable_tenant(&pool, "ten_a").await;
    let answer = approve(&router, KEY_SEC2, &in_ten_a).await;
    assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
    assert_eq!(snapshot(&pool).await, before);
    for operation in [&in_ten_a, &refused_key] {
        assert_eq!(outcome(&router, operation).await, "pending");
    }

    // Still pending: cancelled by the requester, rejected by another.
    for operation in [&enable, &enroll, &in_ten_a] {
        let answer = post(&router, KEY_SEC1, &op_uri(operation, "cancel"), &json!({})).await;
        assert_status(&answer, StatusCode::OK);
    }
    for operation in [&add, &create, &refused_key] {
        let answer = post(&router, KEY_SEC2, &op_uri(operation, "reject"), &json!({})).await;
        assert_status(&answer, StatusCode::OK);
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Two approvals that each enable the other approver's `security_admin`
/// binding at once: each holds its own binding `FOR SHARE` and waits for
/// the other's `FOR NO KEY UPDATE`, and PostgreSQL aborts one (`40P01`).
/// That approve is 503 `auth_unavailable` with `Retry-After: 1`, its
/// operation left pending; the other applies; the retry applies too.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_deadlocked_approval_is_503_with_retry_after() {
    let (db, pool) = seeded().await;
    let probe = db.pool().await;
    let router = router(&pool);
    // Two more instance `security_admin`s, whose bindings sort before the
    // requester's (`rb_adm_sec1`).
    let (key_x, key_y) = ("spki-sha256:x", "spki-sha256:y");
    let x = ("adm_x", key_x, "enabled");
    insert_operator(&pool, x, ("rb_0x", "security_admin", None)).await;
    let y = ("adm_y", key_y, "enabled");
    insert_operator(&pool, y, ("rb_0y", "security_admin", None)).await;
    let mut requested = Vec::new();
    for binding in ["rb_0y", "rb_0x"] {
        let uri = format!("{ROLES}/{binding}");
        let answer = patch(&router, KEY_SEC1, &uri, &binding_status("enabled", 1, true)).await;
        requested.push(pending(
            &answer,
            "operator_role_binding_enable",
            &BINDING_PLAN,
        ));
    }
    // `adm_x` approves the enable of `adm_y`'s binding, `adm_y` that of
    // `adm_x`'s.
    let (of_y, of_x) = (requested[0].clone(), requested[1].clone());

    // The requester's binding, which both approvals lock `FOR SHARE` after
    // their own, held until both are observed waiting for it with their own
    // binding locked. Released together, each then asks for the other's
    // binding, and whichever runs its deadlock check once both wait is
    // aborted: the test accepts either, so it relies on no timing.
    let mut hold = pool.begin().await.unwrap();
    let holder = backend(&mut hold).await;
    sqlx::query("SELECT FROM admin_role_binding WHERE id = 'rb_adm_sec1' FOR UPDATE")
        .execute(&mut *hold)
        .await
        .unwrap();
    let spawn = |key: &'static str, operation: Value| {
        let router = router.clone();
        tokio::spawn(async move { approve(&router, key, &operation).await })
    };
    let by_x = spawn(key_x, of_y.clone());
    let by_y = spawn(key_y, of_x.clone());
    until_blocked_by(&probe, holder, 2).await;
    hold.rollback().await.unwrap();
    let by_x = by_x.await.unwrap();
    let by_y = by_y.await.unwrap();

    let (lost, lost_key, lost_operation, won) = if by_x.status == StatusCode::OK {
        (&by_y, key_y, &of_x, &of_y)
    } else {
        (&by_x, key_x, &of_y, &of_x)
    };
    assert_error(lost, StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable");
    assert_eq!(lost.retry_after.as_deref(), Some("1"));
    assert_eq!(outcome(&router, lost_operation).await, "pending");
    assert_eq!(outcome(&router, won).await, "applied");
    let retried = approve(&router, lost_key, lost_operation).await;
    approved(&retried, lost_operation);
    assert_eq!(binding_revision(&pool, "rb_0x").await, 2);
    assert_eq!(binding_revision(&pool, "rb_0y").await, 2);
    assert_chain_intact(&pool).await;
    db.drop([pool, probe]).await;
}

/// Every operator write route, deadlocked (`40P01`), with the write as the
/// one victim whatever the timing. A session (`hold`) holds the audit chain
/// head, which the write appends to last, and asks for the requester's
/// credential, which the write holds `FOR SHARE` from its first step. A
/// second session (`gate`) first holds a row the write locks in between
/// (the policy row of a widening write, the target row of a narrowing
/// one), so the write and then `hold` are observed waiting with no cycle
/// yet; once `hold` has run its one deadlock check (finding none), `gate`
/// lets the write go on to the audit head, which closes the cycle, and the
/// write's own check aborts it. 503 `auth_unavailable` with
/// `Retry-After: 1`, nothing written; the same request then applies (or is
/// pending, under the gate).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_deadlocked_operator_write_is_503_with_retry_after() {
    let (db, pool) = seeded().await;
    let probe = db.pool().await;
    let router = router(&pool);
    let pause = deadlock_timeout(&probe).await * 2 + Duration::from_millis(250);
    let policy = "SELECT FROM instance_security_policy FOR NO KEY UPDATE";
    let trust = "/admin/v1/operators/adm_trust";
    let writes = [
        (
            Method::POST,
            OPERATORS,
            key_body(1),
            policy,
            StatusCode::ACCEPTED,
        ),
        (
            Method::POST,
            "/admin/v1/operators/adm_aud/credentials",
            key_body(2),
            policy,
            StatusCode::ACCEPTED,
        ),
        (
            Method::POST,
            ROLES,
            binding_body("adm_aud", "trust_admin", Some("ten_a")),
            policy,
            StatusCode::ACCEPTED,
        ),
        (
            Method::PATCH,
            "/admin/v1/operator-roles/rb_aud_off",
            binding_status("enabled", 1, true),
            policy,
            StatusCode::ACCEPTED,
        ),
        (
            Method::PATCH,
            "/admin/v1/operator-roles/rb_adm_trust",
            binding_status("disabled", 1, false),
            "SELECT FROM admin_role_binding WHERE id = 'rb_adm_trust' FOR NO KEY UPDATE",
            StatusCode::OK,
        ),
        (
            Method::PATCH,
            "/admin/v1/operators/adm_trust/credentials/crd_adm_trust",
            disabled(),
            "SELECT FROM admin_credential WHERE id = 'crd_adm_trust' FOR NO KEY UPDATE",
            StatusCode::OK,
        ),
        (
            Method::PATCH,
            trust,
            disabled(),
            "SELECT FROM admin_identity WHERE id = 'adm_trust' FOR NO KEY UPDATE",
            StatusCode::OK,
        ),
    ];
    for (method, uri, body, between, status) in writes {
        let body = body.to_string();
        let before = snapshot(&pool).await;
        let mut gate = pool.begin().await.unwrap();
        let gate_pid = backend(&mut gate).await;
        sqlx::query(between).execute(&mut *gate).await.unwrap();
        let mut hold = pool.begin().await.unwrap();
        let hold_pid = backend(&mut hold).await;
        sqlx::query("SELECT FROM audit_chain_head FOR UPDATE")
            .execute(&mut *hold)
            .await
            .unwrap();
        let write = {
            let router = router.clone();
            let (method, body) = (method.clone(), body.clone());
            tokio::spawn(async move { send(&router, Some(KEY_SEC1), method, uri, &body).await })
        };
        // The write holds the credential and waits for `gate`, not `hold`.
        let [write_pid] = until_blocked_by(&probe, gate_pid, 1).await[..] else {
            panic!("{method} {uri}: more than one session waits for the gate");
        };
        let held = tokio::spawn(async move {
            sqlx::query("SELECT FROM admin_credential WHERE id = 'crd_adm_sec1' FOR UPDATE")
                .execute(&mut *hold)
                .await
                .unwrap();
            hold.rollback().await.unwrap();
        });
        let waiting = until_blocked_by(&probe, write_pid, 1).await;
        assert_eq!(waiting, [hold_pid], "{method} {uri}");
        tokio::time::sleep(pause).await;
        gate.rollback().await.unwrap();
        let answer = write.await.unwrap();
        held.await.unwrap();
        assert_error(&answer, StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable");
        assert_eq!(answer.retry_after.as_deref(), Some("1"), "{method} {uri}");
        assert_eq!(snapshot(&pool).await, before, "{method} {uri}");
        let answer = send(&router, Some(KEY_SEC1), method.clone(), uri, &body).await;
        assert_status(&answer, status);
    }
    assert_chain_intact(&pool).await;
    db.drop([pool, probe]).await;
}
