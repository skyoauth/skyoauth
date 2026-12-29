//! The keyset version routes of the admin router (S4-3) on a real database,
//! driven with `tower::ServiceExt::oneshot` through the tests' fake
//! acceptor (`admin_http::test_support::with_admin_peer`): the create, pending
//! under the gate (202) and applied when the gate allows it (201), with the
//! tenant and the keyset from the path; the enable, gated, and the disable,
//! never gated; the acknowledgement (422), an upload the checks refuse and an
//! empty window (400), a moved revision (409), an unknown tenant (403) and an
//! unknown keyset or version, or a version on another keyset's path (404),
//! each refusal writing nothing; a disabled tenant at the request and at
//! the approve (409); and the audit chain intact after the writes. The
//! keyset's versions read (`GET .../versions`): each element the object
//! the create, the enable or disable and the approve answer, enabled and
//! disabled alike, only the path's keyset, paged by ID; each page body, as
//! written, bounded by its 1 MiB budget (its first version whatever its
//! size), numbers beyond the 64-bit integers included, `next` set exactly
//! when a version follows, and no key set read (the runtime role denied
//! the column); the reconciliation
//! of a lost create by `fingerprint`, `effective_at` and `expires_at`
//! (public-api API-162); 401, 403 (another role or tenant, a tenant that
//! does not exist) and 404 (a keyset the tenant does not hold), a disabled
//! tenant still read, and no read writing anything. The single version
//! read (`GET .../versions/{version}`): the object its writes answer and
//! the versions read lists, with that read's checks in its order (401,
//! 403, then 404 for a keyset, then for a version of another keyset or
//! tenant), no key set read either. A version's
//! `fingerprint` is the digest public-api states for clients, recomputed
//! from the upload with an encoder and a projection written in the test.
//!
//! The operators, tenants, keysets and policy row are seeded with plain SQL;
//! every version comes from the routes, but the copies with a `provenance`
//! over the create's body bound, written with plain SQL.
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
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use common::TestDb;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use skyoauth_service::{
    admin_http::{AdminState, DEFAULT_PAGE_SIZE, admin_router, test_support::with_admin_peer},
    ids::test_support::SequentialIds,
    jwk::{DEFAULT_ALLOWED_ALGORITHMS, validate_keyset},
    operation::Clock,
    persistence::{
        self, PgPool,
        registry::{self, ChainVerdict, Page, verify_audit_chain},
    },
};
use sqlx::AssertSqlSafe;
use tower::ServiceExt;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
/// One hour in microseconds: the server's clock is `T0` plus this.
const HOUR: u64 = 3_600_000_000;

/// `ten_a`'s `trust_admin`.
const KEY_TRUST: &str = "spki-sha256:trust";
/// `ten_a`'s `trust_admin` who is also an instance `security_admin`: the
/// one actor of `single_actor_mode`.
const KEY_BOTH: &str = "spki-sha256:both";
/// `ten_b`'s `trust_admin`.
const KEY_TRUST_B: &str = "spki-sha256:trust_b";
/// An instance `security_admin` without a tenant role: the approver.
const KEY_SEC: &str = "spki-sha256:sec";
/// `ten_a`'s `auditor`.
const KEY_AUD: &str = "spki-sha256:aud";
/// No credential has it.
const KEY_UNKNOWN: &str = "spki-sha256:unknown";
/// A disabled credential of `ten_a`'s `trust_admin`.
const KEY_OFF: &str = "spki-sha256:off";

// The RFC 7517 appendix A.1 P-256 key (A) and a second P-256 key (B), as
// `service/tests/trust_keyset_version.rs`, and the RFC 7517 appendix A.1
// RSA modulus.
const A_X: &str = "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4";
const A_Y: &str = "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM";
const A_D: &str = "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE";
const B_X: &str = "60KU-t7I0SkALarT8sfRB5iNa5QkWCUlbefzbW7OlQw";
const B_Y: &str = "AB530pP2cpYhadpS5FNwg9m8w4UgWFlJJkxIxFl_MPk";
const RSA_N: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";

const VERSIONS_A: &str = "/admin/v1/tenants/ten_a/keysets/ks_1/versions";
const OP_A: &str = "/admin/v1/tenants/ten_a/operations";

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

fn router(pool: &PgPool) -> Router {
    let state = AdminState::new(pool.clone(), Arc::new(FixedClock))
        .with_ids(Arc::new(SequentialIds::new()));
    admin_router(state)
}

/// The seeded database (plain SQL): the policy row (revision 1,
/// `widening_second_approver` on, `single_actor_mode` off), the tenants
/// `ten_a` (keysets `ks_1` and `ks_2`) and `ten_b` (keyset `ks_b`), and the
/// operators of the `KEY_*` constants, each with one credential.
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
           ('ten_b', 'Tenant B', 'ns_b', 'enabled'); \
         INSERT INTO trust_keyset (id, tenant_id, name, status) VALUES \
           ('ks_1', 'ten_a', 'keyset-1', 'enabled'), \
           ('ks_2', 'ten_a', 'keyset-2', 'enabled'), \
           ('ks_b', 'ten_b', 'keyset-b', 'enabled');",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (on, a) = ("enabled", Some("ten_a"));
    for (admin, key, credential_status, role, tenant) in [
        ("adm_trust", KEY_TRUST, on, "trust_admin", a),
        ("adm_both", KEY_BOTH, on, "trust_admin", a),
        ("adm_trust_b", KEY_TRUST_B, on, "trust_admin", Some("ten_b")),
        ("adm_sec", KEY_SEC, on, "security_admin", None),
        ("adm_aud", KEY_AUD, on, "auditor", a),
        ("adm_off", KEY_OFF, "disabled", "trust_admin", a),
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
             VALUES ($1, $2, $3, 'ed25519', 'deployment/operator-ca', $4)",
        )
        .bind(format!("crd_{admin}"))
        .bind(admin)
        .bind(key)
        .bind(credential_status)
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
    sqlx::query(
        "INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
         VALUES ('rb_adm_both_sec', 'adm_both', 'security_admin', NULL, 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    (db, pool)
}

/// A response: its status, `Retry-After`, JSON body and the length in
/// bytes of that body as sent.
#[derive(Debug)]
struct Answer {
    status: StatusCode,
    retry_after: Option<String>,
    body: Value,
    body_len: usize,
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
    // A page body of the versions read is at most 1 MiB, or one larger
    // version: room for the 2 MiB one of the budget's tests.
    let bytes = to_bytes(response.into_body(), 8 << 20).await.unwrap();
    Answer {
        status,
        retry_after,
        body: serde_json::from_slice(&bytes).unwrap(),
        body_len: bytes.len(),
    }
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

fn p256(kid: &str, x: &str, y: &str) -> Value {
    json!({"kty": "EC", "kid": kid, "crv": "P-256", "x": x, "y": y})
}

/// A create body: key A as `kid`, from `T0`, no expiry, `status`, with
/// the acknowledgement.
fn create(kid: &str, status: &str) -> Value {
    json!({
        "public_jwks": {"keys": [p256(kid, A_X, A_Y)]},
        "effective_at": micros(0),
        "expires_at": null,
        "status": status,
        "provenance": {"supplied_by": "operator", "via": ["upload"]},
        "acknowledge_widening": true,
    })
}

/// `body` with `name` set to `value` (`Value::Null` is kept as `null`).
fn with(mut body: Value, name: &str, value: Value) -> Value {
    body[name] = value;
    body
}

/// `body` without `name`.
fn without(mut body: Value, name: &str) -> Value {
    body.as_object_mut().unwrap().remove(name);
    body
}

fn version_uri(keyset: &str, version: &str) -> String {
    format!("/admin/v1/tenants/ten_a/keysets/{keyset}/versions/{version}")
}

fn status(status: &str, expected_revision: i64, acknowledge: Option<bool>) -> Value {
    let mut body = json!({"status": status, "expected_revision": expected_revision});
    if let Some(acknowledge) = acknowledge {
        body["acknowledge_widening"] = json!(acknowledge);
    }
    body
}

/// What the writes changed: the operation rows, the audit events and the
/// keyset versions.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in [
        "SELECT id || ':' || outcome || ':' || revision FROM administrative_operation ORDER BY id",
        "SELECT id || ':' || action || ':' || outcome FROM audit_event ORDER BY id",
        "SELECT id || ':' || tenant_id || ':' || keyset_id || ':' || status || ':' || revision \
           FROM trust_keyset_version ORDER BY id",
    ] {
        let found: Vec<String> = sqlx::query_scalar(statement).fetch_all(pool).await.unwrap();
        rows.push(statement.to_owned());
        rows.extend(found);
    }
    rows
}

/// The last audit event: its actor, action, object and outcome.
async fn last_event(pool: &PgPool) -> (String, String, String, String) {
    sqlx::query_as(
        "SELECT actor, action, object_id, outcome FROM audit_event \
         ORDER BY sequence DESC LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn stored(pool: &PgPool, id: &str) -> (String, String, String, i64) {
    sqlx::query_as(
        "SELECT tenant_id, keyset_id, status, revision FROM trust_keyset_version WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn versions(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM trust_keyset_version")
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

/// The policy row set to the two flags: the operator-owned
/// `widening_second_approver` advances the revision, the mirrored
/// `single_actor_mode` keeps it (the row's trigger), so one statement each,
/// and only when the value changes.
async fn set_policy(pool: &PgPool, widening_second_approver: bool, single_actor_mode: bool) {
    sqlx::query(
        "UPDATE instance_security_policy \
         SET widening_second_approver = $1, revision = revision + 1 \
         WHERE widening_second_approver <> $1",
    )
    .bind(widening_second_approver)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE instance_security_policy SET single_actor_mode = $1 \
         WHERE single_actor_mode <> $1",
    )
    .bind(single_actor_mode)
    .execute(pool)
    .await
    .unwrap();
}

/// The members of an applied version's body, in order.
const VERSION_MEMBERS: [&str; 9] = [
    "effective_at",
    "expires_at",
    "fingerprint",
    "id",
    "keyset_id",
    "provenance",
    "revision",
    "status",
    "tenant_id",
];

#[track_caller]
fn assert_version(object: &Value, keyset: &str, status: &str, revision: i64) {
    let members: Vec<&str> = object
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(members, VERSION_MEMBERS);
    assert!(object["id"].as_str().unwrap().starts_with("kver_"));
    assert_eq!(object["tenant_id"], "ten_a");
    assert_eq!(object["keyset_id"], keyset);
    assert_eq!(object["status"], status);
    assert_eq!(object["revision"], revision);
    assert!(object["fingerprint"].is_string());
}

/// Under the gate (`widening_second_approver` on, no single actor), a
/// create is a pending `trust_keyset_version_create` operation (202) of the
/// path's tenant, with no version written; without the acknowledgement it
/// is 422; an instance `security_admin` approves it on the tenant's path,
/// which writes the version the plan names in the path's keyset.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_under_the_gate_is_pending_until_approved() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    for body in [
        without(create("k1", "enabled"), "acknowledge_widening"),
        with(
            create("k1", "enabled"),
            "acknowledge_widening",
            json!(false),
        ),
        without(create("k1", "disabled"), "acknowledge_widening"),
    ] {
        assert_error(
            &post(&router, KEY_TRUST, VERSIONS_A, &body).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
    }
    assert_eq!(snapshot(&pool).await, before);

    let pending = post(&router, KEY_TRUST, VERSIONS_A, &create("k1", "enabled")).await;
    assert_eq!(pending.status, StatusCode::ACCEPTED, "{:?}", pending.body);
    assert_eq!(pending.body["result"], "pending");
    let operation = &pending.body["operation"];
    let members: Vec<&str> = operation
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        members,
        [
            "actor_id",
            "expected_revision",
            "expires_at",
            "id",
            "kind",
            "outcome",
            "plan",
            "request_digest",
            "revision",
            "tenant_id",
        ]
    );
    assert_eq!(operation["tenant_id"], "ten_a");
    assert_eq!(operation["actor_id"], "adm_trust");
    assert_eq!(operation["kind"], "trust_keyset_version_create");
    assert_eq!(operation["expected_revision"], 0);
    assert_eq!(operation["outcome"], "pending");
    let plan: Value = serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap();
    assert_eq!(plan["keyset_id"], "ks_1");
    let version_id = plan["version_id"].as_str().unwrap().to_owned();
    assert!(version_id.starts_with("kver_"), "{version_id}");
    assert_eq!(versions(&pool).await, 0);
    let id = operation["id"].as_str().unwrap().to_owned();
    let (actor, action, object, outcome) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), object.as_str(), outcome.as_str()),
        ("administrative_operation.create", id.as_str(), "success")
    );
    assert!(actor.contains("adm_trust"), "{actor}");
    // The operation read returns the same body.
    let read = send(
        &router,
        Some(KEY_SEC),
        Method::GET,
        &format!("{OP_A}/{id}"),
        "",
    )
    .await;
    assert_eq!(&read.body, operation);

    let echo = json!({
        "request_digest": operation["request_digest"],
        "expected_revision": operation["expected_revision"],
    });
    let approved = post(&router, KEY_SEC, &format!("{OP_A}/{id}/approve"), &echo).await;
    assert_eq!(approved.status, StatusCode::OK, "{:?}", approved.body);
    assert_version(&approved.body["object"], "ks_1", "enabled", 1);
    assert_eq!(approved.body["object"]["id"], version_id.as_str());
    assert_eq!(
        stored(&pool, &version_id).await,
        ("ten_a".into(), "ks_1".into(), "enabled".into(), 1)
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The create applies at once when the gate allows it: 201 with the version
/// (no key set), stored in the path's tenant and keyset, its event's outcome
/// `success_single_actor` (one actor who is also an instance
/// `security_admin`) or `success_widening` (`widening_second_approver`
/// off). Under `single_actor_mode` a requester without `security_admin`
/// still goes pending. A create whose window overlaps an enabled version's
/// with another key for the same `kid` is 409.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_applies_at_once_when_the_gate_allows_it() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, true, true).await;
    let single = post(&router, KEY_BOTH, VERSIONS_A, &create("k1", "enabled")).await;
    assert_eq!(single.status, StatusCode::CREATED, "{:?}", single.body);
    assert_eq!(single.body["result"], "applied");
    let object = &single.body["object"];
    assert_version(object, "ks_1", "enabled", 1);
    assert_eq!(object["effective_at"], micros(0));
    assert_eq!(object["expires_at"], Value::Null);
    assert_eq!(
        object["provenance"],
        json!({"supplied_by": "operator", "via": ["upload"]})
    );
    let id = object["id"].as_str().unwrap().to_owned();
    assert_eq!(
        stored(&pool, &id).await,
        ("ten_a".into(), "ks_1".into(), "enabled".into(), 1)
    );
    let (_, action, object_id, outcome) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), object_id.as_str(), outcome.as_str()),
        (
            "trust_keyset_version.create",
            id.as_str(),
            "success_single_actor"
        )
    );
    let mut body = create("k2", "enabled");
    body["public_jwks"] = json!({"keys": [p256("k2", B_X, B_Y)]});
    let pending = post(&router, KEY_TRUST, VERSIONS_A, &body).await;
    assert_eq!(pending.status, StatusCode::ACCEPTED, "{:?}", pending.body);

    set_policy(&pool, false, false).await;
    let body = with(
        create("k3", "disabled"),
        "expires_at",
        json!(micros(2 * HOUR)),
    );
    let widening = post(
        &router,
        KEY_TRUST,
        "/admin/v1/tenants/ten_a/keysets/ks_2/versions",
        &body,
    )
    .await;
    assert_eq!(widening.status, StatusCode::CREATED, "{:?}", widening.body);
    let object = &widening.body["object"];
    assert_version(object, "ks_2", "disabled", 1);
    assert_eq!(object["expires_at"], micros(2 * HOUR));
    let id = object["id"].as_str().unwrap().to_owned();
    assert_eq!(
        stored(&pool, &id).await,
        ("ten_a".into(), "ks_2".into(), "disabled".into(), 1)
    );
    let (_, action, _, outcome) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), outcome.as_str()),
        ("trust_keyset_version.create", "success_widening")
    );

    // Key B under `k1`, enabled, in a window that intersects the first
    // version's.
    let before = snapshot(&pool).await;
    let mut overlap = create("k1", "enabled");
    overlap["public_jwks"] = json!({"keys": [p256("k1", B_X, B_Y)]});
    assert_error(
        &post(&router, KEY_TRUST, VERSIONS_A, &overlap).await,
        StatusCode::CONFLICT,
        "conflict",
    );
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Every refusal of a create, under the gate and with it off, writes
/// nothing: an upload the checks refuse (a private member, no key, an
/// algorithm outside the interim allowed list, a `kid` twice), a private
/// member in the provenance, an empty or out-of-range window, a tenant or
/// keyset in the body (400); a keyset missing from the path's tenant (404);
/// a tenant the caller holds no `trust_admin` binding on, an unknown tenant
/// included, and a caller without the role (403); a credential that
/// authenticates no one (401).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_refused_create_writes_nothing() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let rsa = |alg: &str| json!({"keys": [{"kty": "RSA", "kid": "r1", "alg": alg, "n": RSA_N, "e": "AQAB"}]});
    let invalid = [
        with(
            create("k1", "enabled"),
            "public_jwks",
            json!({"keys": [{"kty": "EC", "kid": "k1", "crv": "P-256", "x": A_X, "y": A_Y, "d": A_D}]}),
        ),
        with(create("k1", "enabled"), "public_jwks", json!({"keys": []})),
        with(create("k1", "enabled"), "public_jwks", json!({})),
        with(
            create("k1", "enabled"),
            "public_jwks",
            json!({"keys": [p256("k1", A_X, A_Y), p256("k1", B_X, B_Y)]}),
        ),
        // Outside `DEFAULT_ALLOWED_ALGORITHMS`, the interim allowed list.
        with(create("k1", "enabled"), "public_jwks", rsa("RS384")),
        with(create("k1", "enabled"), "public_jwks", rsa("HS256")),
        with(create("k1", "enabled"), "public_jwks", rsa("none")),
        with(
            create("k1", "enabled"),
            "provenance",
            json!({"supplied_by": "operator", "copy": [{"d": A_D}]}),
        ),
        with(create("k1", "enabled"), "expires_at", json!(micros(0))),
        with(create("k1", "enabled"), "expires_at", json!(micros(0) - 1)),
        with(create("k1", "enabled"), "effective_at", json!(i64::MAX)),
        with(create("k1", "enabled"), "effective_at", json!(i64::MIN)),
        with(create("k1", "enabled"), "tenant_id", json!("ten_a")),
        with(create("k1", "enabled"), "keyset_id", json!("ks_1")),
        with(create("k1", "enabled"), "id", json!("kver_mine")),
        with(create("k1", "enabled"), "status", json!("pending")),
        with(create("k1", "enabled"), "status", Value::Null),
        // serde's enum forms of a status, and other non-strings: only the
        // strings parse.
        with(create("k1", "enabled"), "status", json!({"enabled": null})),
        with(
            create("k1", "disabled"),
            "status",
            json!({"disabled": null}),
        ),
        with(create("k1", "enabled"), "status", json!({"enabled": []})),
        with(create("k1", "enabled"), "status", json!({})),
        with(create("k1", "enabled"), "status", json!(1)),
        with(create("k1", "enabled"), "status", json!(true)),
    ];
    let forbidden = [
        (KEY_TRUST, "/admin/v1/tenants/ten_b/keysets/ks_b/versions"),
        (KEY_TRUST, "/admin/v1/tenants/ten_b/keysets/ks_1/versions"),
        (KEY_TRUST, "/admin/v1/tenants/ten_x/keysets/ks_1/versions"),
        (KEY_TRUST_B, VERSIONS_A),
        (KEY_SEC, VERSIONS_A),
        (KEY_AUD, VERSIONS_A),
    ];
    let not_found = [
        "/admin/v1/tenants/ten_a/keysets/ks_b/versions",
        "/admin/v1/tenants/ten_a/keysets/ks_x/versions",
    ];
    for (widening, single) in [(true, false), (false, false), (true, true)] {
        set_policy(&pool, widening, single).await;
        let before = snapshot(&pool).await;
        for body in &invalid {
            for key in [KEY_TRUST, KEY_BOTH] {
                assert_error(
                    &post(&router, key, VERSIONS_A, body).await,
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                );
            }
        }
        for (key, uri) in forbidden {
            assert_error(
                &post(&router, key, uri, &create("k1", "enabled")).await,
                StatusCode::FORBIDDEN,
                "forbidden",
            );
        }
        for uri in not_found {
            assert_error(
                &post(&router, KEY_TRUST, uri, &create("k1", "enabled")).await,
                StatusCode::NOT_FOUND,
                "not_found",
            );
        }
        for key in [Some(KEY_UNKNOWN), Some(KEY_OFF), None] {
            for body in [create("k1", "enabled"), invalid[0].clone()] {
                let answer = send(&router, key, Method::POST, VERSIONS_A, &body.to_string()).await;
                assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
            }
        }
        assert_eq!(snapshot(&pool).await, before, "{widening} {single}");
    }
    // The same create, valid, applies (the gate off): the refusals above
    // were the request's.
    set_policy(&pool, false, false).await;
    let applied = post(&router, KEY_TRUST, VERSIONS_A, &create("k1", "enabled")).await;
    assert_eq!(applied.status, StatusCode::CREATED, "{:?}", applied.body);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The create's body bound is the upload's, 128 KiB on the raw bytes, not
/// the 64 KiB of the other writes: a body of exactly 128 KiB applies (201),
/// one byte more is 400 and writes nothing. The padding is JSON whitespace
/// after the object.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_create_body_is_bounded_at_128_kib_on_the_route() {
    const LIMIT: usize = 128 * 1024;
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    let padded = |length: usize| {
        let mut body = create("k1", "enabled").to_string();
        body.push_str(&" ".repeat(length - body.len()));
        body
    };
    let before = snapshot(&pool).await;
    let over = send(
        &router,
        Some(KEY_TRUST),
        Method::POST,
        VERSIONS_A,
        &padded(LIMIT + 1),
    )
    .await;
    assert_error(&over, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(snapshot(&pool).await, before);
    // Key A twice, so in two keysets.
    for (length, uri) in [
        (64 * 1024 + 1, VERSIONS_A),
        (LIMIT, "/admin/v1/tenants/ten_a/keysets/ks_2/versions"),
    ] {
        let applied = send(&router, Some(KEY_TRUST), Method::POST, uri, &padded(length)).await;
        assert_eq!(
            applied.status,
            StatusCode::CREATED,
            "{length} {:?}",
            applied.body
        );
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The enable is gated and the disable is not: with the gate on, a disable
/// without the acknowledgement applies at once (200, `success`), an enable
/// without it is 422 and with it pending (202, the version unchanged); a
/// moved revision is 409; a version missing from the tenant, or not on the
/// path's keyset, is 404; another tenant and a caller without the role are
/// 403; under `single_actor_mode` the one actor's enable applies (200).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_enable_is_gated_and_the_disable_is_not() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    let first = post(&router, KEY_TRUST, VERSIONS_A, &create("k1", "enabled")).await;
    assert_eq!(first.status, StatusCode::CREATED, "{:?}", first.body);
    let first = first.body["object"]["id"].as_str().unwrap().to_owned();
    let mut body = create("k2", "disabled");
    body["public_jwks"] = json!({"keys": [p256("k2", B_X, B_Y)]});
    let second = post(&router, KEY_TRUST, VERSIONS_A, &body).await;
    assert_eq!(second.status, StatusCode::CREATED, "{:?}", second.body);
    let second = second.body["object"]["id"].as_str().unwrap().to_owned();
    set_policy(&pool, true, false).await;
    let (first_uri, second_uri) = (version_uri("ks_1", &first), version_uri("ks_1", &second));

    let before = snapshot(&pool).await;
    for (key, uri, body, status, code) in [
        (
            KEY_TRUST,
            &second_uri,
            status("enabled", 1, None),
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        ),
        (
            KEY_TRUST,
            &second_uri,
            status("enabled", 1, Some(false)),
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        ),
        (
            KEY_TRUST,
            &first_uri,
            status("disabled", 2, None),
            StatusCode::CONFLICT,
            "stale_revision",
        ),
        (
            KEY_TRUST,
            &second_uri,
            status("enabled", 7, Some(true)),
            StatusCode::CONFLICT,
            "stale_revision",
        ),
        (
            KEY_TRUST,
            &version_uri("ks_1", "kver_missing"),
            status("disabled", 1, None),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            KEY_TRUST,
            &version_uri("ks_1", "kver_missing"),
            status("enabled", 1, Some(true)),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        // Another keyset's path: after the library call authorized the
        // caller, rolled back.
        (
            KEY_TRUST,
            &version_uri("ks_2", &first),
            status("disabled", 1, None),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            KEY_TRUST,
            &version_uri("ks_2", &second),
            status("enabled", 1, Some(true)),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            KEY_TRUST,
            &version_uri("ks_x", &first),
            status("disabled", 1, None),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            KEY_TRUST,
            &format!("/admin/v1/tenants/ten_b/keysets/ks_1/versions/{first}"),
            status("disabled", 1, None),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            KEY_TRUST,
            &format!("/admin/v1/tenants/ten_x/keysets/ks_1/versions/{first}"),
            status("disabled", 1, None),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        // The enable's twins, with the acknowledgement: 403 on another
        // tenant's path and on one that does not exist, as the disable;
        // a check of the path's keyset before the authorization would make
        // the first a 404 (an oracle of what `ten_a` holds).
        (
            KEY_TRUST,
            &format!("/admin/v1/tenants/ten_b/keysets/ks_1/versions/{second}"),
            status("enabled", 1, Some(true)),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            KEY_TRUST,
            &format!("/admin/v1/tenants/ten_x/keysets/ks_1/versions/{second}"),
            status("enabled", 1, Some(true)),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            KEY_TRUST,
            &format!("/admin/v1/tenants/ten_b/keysets/ks_b/versions/{second}"),
            status("enabled", 1, Some(true)),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            KEY_TRUST_B,
            &first_uri,
            status("disabled", 1, None),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            KEY_SEC,
            &second_uri,
            status("enabled", 1, Some(true)),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            KEY_AUD,
            &first_uri,
            status("disabled", 1, None),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            KEY_TRUST,
            &first_uri,
            json!({"status": "disabled", "expected_revision": 1, "expires_at": null}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            &first_uri,
            json!({"status": "retired", "expected_revision": 1}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        // serde's enum forms of a status, and other non-strings, on an
        // enable (acknowledged) and on a disable: only the strings parse.
        (
            KEY_TRUST,
            &second_uri,
            json!({"status": {"enabled": null}, "expected_revision": 1, "acknowledge_widening": true}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            &second_uri,
            json!({"status": {"enabled": []}, "expected_revision": 1, "acknowledge_widening": true}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            &second_uri,
            json!({"status": {}, "expected_revision": 1, "acknowledge_widening": true}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            &second_uri,
            json!({"status": 1, "expected_revision": 1, "acknowledge_widening": true}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            &first_uri,
            json!({"status": {"disabled": null}, "expected_revision": 1}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            &first_uri,
            json!({"status": {"disabled": []}, "expected_revision": 1}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            &first_uri,
            json!({"status": {}, "expected_revision": 1}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            &first_uri,
            json!({"status": false, "expected_revision": 1}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        // Another keyset's path, without the acknowledgement: the gate's
        // 422 comes before the version is read, so the path check never
        // runs (not a 404).
        (
            KEY_TRUST,
            &version_uri("ks_2", &second),
            status("enabled", 1, None),
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        ),
        (
            KEY_UNKNOWN,
            &first_uri,
            status("disabled", 1, None),
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
        ),
        (
            KEY_OFF,
            &second_uri,
            status("enabled", 1, Some(true)),
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
        ),
    ] {
        let answer = patch(&router, key, uri, &body).await;
        assert_eq!(
            (answer.status, &answer.body),
            (status, &json!({ "error": code })),
            "{key} {uri} {body}"
        );
    }
    assert_eq!(snapshot(&pool).await, before);

    // The disable: never gated, no acknowledgement needed.
    let disabled = patch(&router, KEY_TRUST, &first_uri, &status("disabled", 1, None)).await;
    assert_eq!(disabled.status, StatusCode::OK, "{:?}", disabled.body);
    assert_eq!(disabled.body["result"], "applied");
    assert_version(&disabled.body["object"], "ks_1", "disabled", 2);
    assert_eq!(
        stored(&pool, &first).await,
        ("ten_a".into(), "ks_1".into(), "disabled".into(), 2)
    );
    let (_, action, object_id, outcome) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), object_id.as_str(), outcome.as_str()),
        ("trust_keyset_version.disable", first.as_str(), "success")
    );

    // The enable: pending under the gate.
    let pending = patch(
        &router,
        KEY_TRUST,
        &second_uri,
        &status("enabled", 1, Some(true)),
    )
    .await;
    assert_eq!(pending.status, StatusCode::ACCEPTED, "{:?}", pending.body);
    let operation = &pending.body["operation"];
    assert_eq!(operation["kind"], "trust_keyset_version_enable");
    assert_eq!(operation["tenant_id"], "ten_a");
    assert_eq!(operation["expected_revision"], 1);
    let plan: Value = serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap();
    assert_eq!(plan["version_id"], second.as_str());
    assert_eq!(plan["keyset_id"], "ks_1");
    assert_eq!(
        stored(&pool, &second).await,
        ("ten_a".into(), "ks_1".into(), "disabled".into(), 1)
    );

    // Under `single_actor_mode`, the one actor's enable applies at once.
    set_policy(&pool, true, true).await;
    let enabled = patch(
        &router,
        KEY_BOTH,
        &first_uri,
        &status("enabled", 2, Some(true)),
    )
    .await;
    assert_eq!(enabled.status, StatusCode::OK, "{:?}", enabled.body);
    assert_version(&enabled.body["object"], "ks_1", "enabled", 3);
    let (_, action, _, outcome) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), outcome.as_str()),
        ("trust_keyset_version.enable", "success_single_actor")
    );
    // A disable under `single_actor_mode` is the plain `success`.
    let disabled = patch(&router, KEY_TRUST, &first_uri, &status("disabled", 3, None)).await;
    assert_eq!(disabled.status, StatusCode::OK, "{:?}", disabled.body);
    let (_, action, _, outcome) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), outcome.as_str()),
        ("trust_keyset_version.disable", "success")
    );

    // The pending enable, approved on the tenant's path.
    let id = operation["id"].as_str().unwrap();
    let echo = json!({
        "request_digest": operation["request_digest"],
        "expected_revision": operation["expected_revision"],
    });
    let approved = post(&router, KEY_SEC, &format!("{OP_A}/{id}/approve"), &echo).await;
    assert_eq!(approved.status, StatusCode::OK, "{:?}", approved.body);
    assert_version(&approved.body["object"], "ks_1", "enabled", 2);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The ID of the version `body` creates on `uri` (201).
async fn created(router: &Router, uri: &str, body: &Value) -> String {
    let answer = post(router, KEY_TRUST, uri, body).await;
    assert_eq!(answer.status, StatusCode::CREATED, "{:?}", answer.body);
    answer.body["object"]["id"].as_str().unwrap().to_owned()
}

/// `body` sent as `KEY_TRUST` to the version `id` on the path of `wrong`
/// (a keyset of the tenant that does not hold it) is 404, the bytes of a
/// missing version, and to the path of `right` the library's error
/// `status` and `code`; neither writes anything.
async fn on_both_paths(
    (router, pool): (&Router, &PgPool),
    id: &str,
    (wrong, right): (&str, &str),
    body: &Value,
    (status, code): (StatusCode, &str),
) {
    let before = snapshot(pool).await;
    assert_error(
        &patch(router, KEY_TRUST, &version_uri(wrong, id), body).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    assert_error(
        &patch(router, KEY_TRUST, &version_uri(right, id), body).await,
        status,
        code,
    );
    assert_eq!(snapshot(pool).await, before, "{body}");
}

/// A version on another keyset's path of its own tenant is 404 whatever
/// error the library returns after it read the version, as on success: a
/// moved revision (enable and disable), a stored key the signature
/// algorithm policy refuses (an enable applied at once and a pending one),
/// an overlap, the cap of enabled versions, stored keys that do not match
/// their fingerprint and a stored version that breaks the JWK set rules.
/// On the version's own path the same requests answer the library's error
/// (409, 400 `invalid_request` for the refused key, or 500). Nothing is
/// written. The broken rows are written with plain SQL, outside the
/// library, as only such a row can be.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_version_on_another_keysets_path_is_404_after_every_read_error() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let both = (&router, &pool);
    set_policy(&pool, false, false).await;
    let stale = (StatusCode::CONFLICT, "stale_revision");
    let conflict = (StatusCode::CONFLICT, "conflict");
    let server = (StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    let target = created(&router, VERSIONS_A, &create("k1", "disabled")).await;
    let paths = ("ks_2", "ks_1");

    // `StaleRevision`, from the enable and from the disable.
    let enable = status("enabled", 5, Some(true));
    on_both_paths(both, &target, paths, &enable, stale).await;
    on_both_paths(both, &target, paths, &status("disabled", 5, None), stale).await;

    // `Upload`: the target's stored P-256 key, refused by the policy since
    // its create, checked once the keys are parsed; applied at once and
    // pending alike.
    set_algorithms(&pool, P256_REFUSED).await;
    let refused = (StatusCode::BAD_REQUEST, "invalid_request");
    let enable = status("enabled", 1, Some(true));
    on_both_paths(both, &target, paths, &enable, refused).await;
    set_policy(&pool, true, false).await;
    on_both_paths(both, &target, paths, &enable, refused).await;
    set_policy(&pool, false, false).await;
    set_algorithms(&pool, ALL_ALLOWED).await;

    // `Overlap`: key B under `k1`, enabled, in the target's window.
    let mut other = create("k1", "enabled");
    other["public_jwks"] = json!({"keys": [p256("k1", B_X, B_Y)]});
    let other = created(&router, VERSIONS_A, &other).await;
    let enable = status("enabled", 1, Some(true));
    on_both_paths(both, &target, paths, &enable, conflict).await;
    let disabled = patch(
        &router,
        KEY_TRUST,
        &version_uri("ks_1", &other),
        &status("disabled", 1, None),
    )
    .await;
    assert_eq!(disabled.status, StatusCode::OK, "{:?}", disabled.body);

    // `TooManyEnabledVersions`: eight enabled versions of the target's key
    // and `kid` (the same key and `kid` overlap nothing).
    for _ in 0..8 {
        created(&router, VERSIONS_A, &create("k1", "enabled")).await;
    }
    on_both_paths(both, &target, paths, &enable, conflict).await;

    // `StoredFingerprintMismatch`: a disabled version of `ks_2` whose
    // fingerprint is not its keys'.
    sqlx::query(
        "INSERT INTO trust_keyset_version \
           (id, tenant_id, keyset_id, public_jwks, fingerprint, effective_at, expires_at, \
            status, provenance) \
         SELECT 'kver_badfp', tenant_id, 'ks_2', public_jwks, 'sha256:not-these-keys', \
                effective_at, expires_at, 'disabled', provenance \
         FROM trust_keyset_version WHERE id = $1",
    )
    .bind(&target)
    .execute(&pool)
    .await
    .unwrap();
    let paths = ("ks_1", "ks_2");
    on_both_paths(both, "kver_badfp", paths, &enable, server).await;

    // `StoredVersion`: an enabled version of `ks_2` whose keys break the
    // JWK set rules, compared when another version of `ks_2` is enabled.
    let ks_2 = "/admin/v1/tenants/ten_a/keysets/ks_2/versions";
    let fine = created(&router, ks_2, &create("k2", "disabled")).await;
    sqlx::query(
        "INSERT INTO trust_keyset_version \
           (id, tenant_id, keyset_id, public_jwks, fingerprint, effective_at, expires_at, \
            status, provenance) \
         VALUES ('kver_broken', 'ten_a', 'ks_2', '{\"keys\": [{\"kty\": \"EC\"}]}', \
                 'sha256:broken', timestamptz 'epoch', NULL, 'enabled', '{}')",
    )
    .execute(&pool)
    .await
    .unwrap();
    on_both_paths(both, &fine, paths, &enable, server).await;
    db.drop([pool]).await;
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

/// A disabled tenant takes no keyset version create or enable: 409
/// `tenant_disabled` whatever the gate (applied at once, single-actor, or
/// pending), checked after the authorization (another tenant's
/// `trust_admin` and an auditor are still 403, so the status is no
/// oracle) and after the flag (422 first), before the version is read (a
/// version on another keyset's path is the same 409). Nothing is written.
/// A disable still applies (200); once the tenant is enabled again, the
/// same create and enable apply.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_disabled_tenant_takes_no_create_or_enable() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    let target = created(&router, VERSIONS_A, &create("k1", "disabled")).await;
    let mut body = create("k2", "enabled");
    body["public_jwks"] = json!({"keys": [p256("k2", B_X, B_Y)]});
    let live = created(&router, VERSIONS_A, &body).await;
    set_tenant(&pool, "ten_a", "disabled").await;
    let target_uri = version_uri("ks_1", &target);
    // Disabled, so no overlap check compares it once it is written.
    let fresh = create("k3", "disabled");
    let enable = status("enabled", 1, Some(true));
    let disabled = (StatusCode::CONFLICT, "tenant_disabled");

    let before = snapshot(&pool).await;
    // Applied at once, pending, and single-actor (`KEY_BOTH`).
    for (widening, single) in [(false, false), (true, false), (true, true)] {
        set_policy(&pool, widening, single).await;
        for key in [KEY_TRUST, KEY_BOTH] {
            let answer = post(&router, key, VERSIONS_A, &fresh).await;
            assert_error(&answer, disabled.0, disabled.1);
            let answer = post(&router, key, VERSIONS_A, &create("k4", "enabled")).await;
            assert_error(&answer, disabled.0, disabled.1);
            let answer = patch(&router, key, &target_uri, &enable).await;
            assert_error(&answer, disabled.0, disabled.1);
        }
        let answer = patch(&router, KEY_TRUST, &version_uri("ks_2", &target), &enable).await;
        assert_error(&answer, disabled.0, disabled.1);
        for key in [KEY_TRUST_B, KEY_AUD, KEY_SEC] {
            let answer = post(&router, key, VERSIONS_A, &fresh).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
            let answer = patch(&router, key, &target_uri, &enable).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
        let answer = post(
            &router,
            KEY_TRUST,
            VERSIONS_A,
            &without(fresh.clone(), "acknowledge_widening"),
        )
        .await;
        assert_error(
            &answer,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
    }
    assert_eq!(snapshot(&pool).await, before);

    // The disable is allowed in a disabled tenant.
    let answer = patch(
        &router,
        KEY_TRUST,
        &version_uri("ks_1", &live),
        &status("disabled", 1, None),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_version(&answer.body["object"], "ks_1", "disabled", 2);
    let (_, action, object_id, outcome) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), object_id.as_str(), outcome.as_str()),
        ("trust_keyset_version.disable", live.as_str(), "success")
    );

    // Enabled again, the same requests apply.
    set_tenant(&pool, "ten_a", "enabled").await;
    set_policy(&pool, false, false).await;
    created(&router, VERSIONS_A, &fresh).await;
    let answer = patch(&router, KEY_TRUST, &target_uri, &enable).await;
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_version(&answer.body["object"], "ks_1", "enabled", 2);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The ID and the approve body of a pending operation (202).
#[track_caller]
fn pending_operation(answer: &Answer) -> (String, Value) {
    assert_eq!(answer.status, StatusCode::ACCEPTED, "{:?}", answer.body);
    let operation = &answer.body["operation"];
    let echo = json!({
        "request_digest": operation["request_digest"],
        "expected_revision": operation["expected_revision"],
    });
    (operation["id"].as_str().unwrap().to_owned(), echo)
}

/// A pending create or enable requested while its tenant was enabled and
/// approved after it was disabled is 409 `tenant_disabled` (lead ruling,
/// 2026-12-11), after the approval's authorization: the requester, another
/// tenant's `trust_admin`, the tenant's auditor and a requester approving
/// its own operation are 403 first, so the status is no oracle. Nothing is
/// applied and the operation stays pending. A cancel and a reject still
/// revoke such an operation (200). Once the tenant is enabled again, the
/// same approvals apply.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_approve_in_a_disabled_tenant_is_409_and_applies_nothing() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    let target = created(&router, VERSIONS_A, &create("k1", "disabled")).await;
    set_policy(&pool, true, false).await;
    let target_uri = version_uri("ks_1", &target);
    let enable = status("enabled", 1, Some(true));
    let (create_op, create_echo) =
        pending_operation(&post(&router, KEY_TRUST, VERSIONS_A, &create("k1", "enabled")).await);
    let (enable_op, enable_echo) =
        pending_operation(&patch(&router, KEY_TRUST, &target_uri, &enable).await);
    let (own_op, own_echo) =
        pending_operation(&post(&router, KEY_BOTH, VERSIONS_A, &create("k1", "enabled")).await);
    let (cancel_op, _) =
        pending_operation(&post(&router, KEY_TRUST, VERSIONS_A, &create("k1", "enabled")).await);
    set_tenant(&pool, "ten_a", "disabled").await;
    let approve = |id: &str| format!("{OP_A}/{id}/approve");

    let before = snapshot(&pool).await;
    for (id, echo) in [(&create_op, &create_echo), (&enable_op, &enable_echo)] {
        for key in [KEY_TRUST, KEY_TRUST_B, KEY_AUD] {
            let answer = post(&router, key, &approve(id), echo).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
        let answer = post(&router, KEY_SEC, &approve(id), echo).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
    }
    let answer = post(&router, KEY_BOTH, &approve(&own_op), &own_echo).await;
    assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
    let answer = post(&router, KEY_SEC, &approve(&own_op), &own_echo).await;
    assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(versions(&pool).await, 1);
    assert_eq!(stored(&pool, &target).await.2, "disabled");

    // A cancel and a reject narrow: both still apply.
    let cancelled = post(
        &router,
        KEY_TRUST,
        &format!("{OP_A}/{cancel_op}/cancel"),
        &json!({}),
    )
    .await;
    assert_eq!(cancelled.status, StatusCode::OK, "{:?}", cancelled.body);
    assert_eq!(
        cancelled.body,
        json!({"id": cancel_op, "outcome": "cancelled"})
    );
    let rejected = post(
        &router,
        KEY_SEC,
        &format!("{OP_A}/{own_op}/reject"),
        &json!({}),
    )
    .await;
    assert_eq!(rejected.status, StatusCode::OK, "{:?}", rejected.body);
    assert_eq!(rejected.body, json!({"id": own_op, "outcome": "rejected"}));
    assert_eq!(versions(&pool).await, 1);

    // Enabled again, the same approvals apply.
    set_tenant(&pool, "ten_a", "enabled").await;
    let approved = post(&router, KEY_SEC, &approve(&create_op), &create_echo).await;
    assert_eq!(approved.status, StatusCode::OK, "{:?}", approved.body);
    assert_version(&approved.body["object"], "ks_1", "enabled", 1);
    let approved = post(&router, KEY_SEC, &approve(&enable_op), &enable_echo).await;
    assert_eq!(approved.status, StatusCode::OK, "{:?}", approved.body);
    assert_version(&approved.body["object"], "ks_1", "enabled", 2);
    assert_eq!(approved.body["object"]["id"], target.as_str());
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The outcome of the operation `id`.
async fn outcome(pool: &PgPool, id: &str) -> String {
    sqlx::query_scalar("SELECT outcome FROM administrative_operation WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The approve of `operation` with `echo` by `KEY_SEC` is 409
/// `not_approvable`, without `Retry-After`; it writes nothing and the
/// operation stays pending.
async fn not_approvable((router, pool): (&Router, &PgPool), operation: &str, echo: &Value) {
    let before = snapshot(pool).await;
    let approve = format!("{OP_A}/{operation}/approve");
    let answer = post(router, KEY_SEC, &approve, echo).await;
    assert_error(&answer, StatusCode::CONFLICT, "not_approvable");
    assert_eq!(answer.retry_after, None);
    assert_eq!(snapshot(pool).await, before, "{operation}");
    assert_eq!(outcome(pool, operation).await, "pending", "{operation}");
}

/// An approve whose plan the stored state refuses in a way the approver
/// cannot fix is 409 `not_approvable` (lead ruling, 2026-12-12), without
/// `Retry-After`, not the direct write's `conflict` or `stale_revision`: a
/// pending create whose `kid` was taken since the request (an enabled
/// version with another key under it, in its window: an overlap), whose
/// version ID was taken since (a row written with plain SQL, as only such a
/// row can be), or that would now pass the cap of enabled versions, and a
/// pending enable whose version moved since the request. Nothing is
/// applied, each operation stays pending, and its cancel and reject stay
/// allowed. The same conditions on the direct writes answer 409 `conflict`
/// (the overlap, the cap) and `stale_revision` (the enable and the disable
/// at the earlier revision).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_approve_the_stored_state_refuses_is_not_approvable() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let ks_2 = "/admin/v1/tenants/ten_a/keysets/ks_2/versions";
    set_policy(&pool, false, false).await;
    let target = created(&router, ks_2, &create("k1", "disabled")).await;
    let target_uri = version_uri("ks_2", &target);
    let mut key_b = create("k1", "enabled");
    key_b["public_jwks"] = json!({"keys": [p256("k1", B_X, B_Y)]});

    // Under the gate: key B under `k1` (nothing in `ks_1` yet), a disabled
    // create, key A under `k1`, and the enable of `ks_2`'s version at
    // revision 1.
    set_policy(&pool, true, false).await;
    let (overlap_op, overlap_echo) =
        pending_operation(&post(&router, KEY_TRUST, VERSIONS_A, &key_b).await);
    let pending = post(&router, KEY_TRUST, VERSIONS_A, &create("k3", "disabled")).await;
    let plan: Value =
        serde_json::from_str(pending.body["operation"]["plan"].as_str().unwrap()).unwrap();
    let taken_id = plan["version_id"].as_str().unwrap().to_owned();
    let (taken_op, taken_echo) = pending_operation(&pending);
    let (cap_op, cap_echo) =
        pending_operation(&post(&router, KEY_TRUST, VERSIONS_A, &create("k1", "enabled")).await);
    let enable = status("enabled", 1, Some(true));
    let (moved_op, moved_echo) =
        pending_operation(&patch(&router, KEY_TRUST, &target_uri, &enable).await);

    // Since the requests, with the gate off, each refusal in turn; the same
    // condition on the direct write (the gate off) keeps its code. `k1`
    // taken by key A in `ks_1`: the overlap.
    set_policy(&pool, false, false).await;
    let first = created(&router, VERSIONS_A, &create("k1", "enabled")).await;
    not_approvable((&router, &pool), &overlap_op, &overlap_echo).await;
    let before = snapshot(&pool).await;
    assert_error(
        &post(&router, KEY_TRUST, VERSIONS_A, &key_b).await,
        StatusCode::CONFLICT,
        "conflict",
    );
    assert_eq!(snapshot(&pool).await, before);

    // Eight enabled versions of key A under `k1`: the cap.
    for _ in 1..8 {
        created(&router, VERSIONS_A, &create("k1", "enabled")).await;
    }
    not_approvable((&router, &pool), &cap_op, &cap_echo).await;
    let before = snapshot(&pool).await;
    assert_error(
        &post(&router, KEY_TRUST, VERSIONS_A, &create("k1", "enabled")).await,
        StatusCode::CONFLICT,
        "conflict",
    );
    assert_eq!(snapshot(&pool).await, before);

    // The disabled create's version ID taken.
    sqlx::query(
        "INSERT INTO trust_keyset_version \
           (id, tenant_id, keyset_id, public_jwks, fingerprint, effective_at, expires_at, \
            status, provenance) \
         SELECT $1, tenant_id, keyset_id, public_jwks, fingerprint, effective_at, expires_at, \
                'disabled', provenance \
         FROM trust_keyset_version WHERE id = $2",
    )
    .bind(&taken_id)
    .bind(&first)
    .execute(&pool)
    .await
    .unwrap();
    not_approvable((&router, &pool), &taken_op, &taken_echo).await;

    // `ks_2`'s version enabled at once: revision 2.
    let answer = patch(&router, KEY_TRUST, &target_uri, &enable).await;
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_version(&answer.body["object"], "ks_2", "enabled", 2);
    not_approvable((&router, &pool), &moved_op, &moved_echo).await;
    let before = snapshot(&pool).await;
    for body in [enable, status("disabled", 1, None)] {
        assert_error(
            &patch(&router, KEY_TRUST, &target_uri, &body).await,
            StatusCode::CONFLICT,
            "stale_revision",
        );
    }
    assert_eq!(snapshot(&pool).await, before);

    // Each refused operation can still be cancelled or rejected.
    let cancelled = post(
        &router,
        KEY_TRUST,
        &format!("{OP_A}/{overlap_op}/cancel"),
        &json!({}),
    )
    .await;
    assert_eq!(
        (cancelled.status, cancelled.body),
        (
            StatusCode::OK,
            json!({"id": overlap_op, "outcome": "cancelled"})
        )
    );
    let rejected = post(
        &router,
        KEY_SEC,
        &format!("{OP_A}/{moved_op}/reject"),
        &json!({}),
    )
    .await;
    assert_eq!(
        (rejected.status, rejected.body),
        (
            StatusCode::OK,
            json!({"id": moved_op, "outcome": "rejected"})
        )
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Sets the policy row's signature algorithm policy to `text`, without a
/// revision bump (`docs/proposals/signature-algorithm-policy.md`).
async fn set_algorithms(pool: &PgPool, text: &str) {
    sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
        .bind(text)
        .execute(pool)
        .await
        .unwrap();
}

/// The names of a body's members, sorted.
fn members(body: &Value) -> Vec<String> {
    let mut names: Vec<String> = body.as_object().unwrap().keys().cloned().collect();
    names.sort();
    names
}

const P256_FLAGGED: &str =
    "ed25519=allowed,p256=flagged,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";
const P256_REFUSED: &str =
    "ed25519=allowed,p256=refused,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";
const ALL_ALLOWED: &str =
    "ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";

/// A stored signature algorithm policy that is not canonical (its `CHECK`
/// dropped by hand) is no policy at all, as a missing row
/// (`docs/proposals/signature-algorithm-policy.md`, section 2): a create
/// and an enable answer 503 `auth_unavailable` and write nothing, never
/// read as the default, with `Retry-After: 1`; a disable, which reads no
/// policy, answers 200.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_unreadable_algorithm_policy_is_503_on_the_routes() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    let target = created(&router, VERSIONS_A, &create("k1", "disabled")).await;
    let other = created(&router, VERSIONS_A, &create("k2", "enabled")).await;
    sqlx::raw_sql(
        "ALTER TABLE instance_security_policy \
         DROP CONSTRAINT instance_security_policy_signature_algorithm_policy_check",
    )
    .execute(&pool)
    .await
    .unwrap();
    set_algorithms(&pool, "p256=blocked").await;
    let before = snapshot(&pool).await;
    let enable = status("enabled", 1, Some(true));
    for answer in [
        post(&router, KEY_TRUST, VERSIONS_A, &create("k3", "enabled")).await,
        patch(&router, KEY_TRUST, &version_uri("ks_1", &target), &enable).await,
    ] {
        assert_error(&answer, StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable");
        assert_eq!(answer.retry_after.as_deref(), Some("1"));
    }
    assert_eq!(snapshot(&pool).await, before);
    let disable = status("disabled", 1, None);
    let disabled = patch(&router, KEY_TRUST, &version_uri("ks_1", &other), &disable).await;
    assert_eq!(disabled.status, StatusCode::OK, "{:?}", disabled.body);
    db.drop([pool]).await;
}

/// The signature algorithm policy on the routes
/// (`docs/proposals/signature-algorithm-policy.md`, slice 2): a refused
/// key is 400 `invalid_request` and writes nothing; a flagged key applies
/// with a `trust_keyset_version.use_flagged_algorithm` event after the
/// write's, and no member is added to the body; a create pending while
/// the key was flagged and approved after it was refused is 409
/// `not_approvable` and applies nothing, and the same approval applies
/// once the key is flagged again.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_signature_algorithm_policy_applies_on_the_routes() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;

    set_algorithms(&pool, P256_REFUSED).await;
    let before = snapshot(&pool).await;
    assert_error(
        &post(&router, KEY_TRUST, VERSIONS_A, &create("k1", "enabled")).await,
        StatusCode::BAD_REQUEST,
        "invalid_request",
    );
    assert_eq!(snapshot(&pool).await, before);

    set_algorithms(&pool, P256_FLAGGED).await;
    let applied = post(&router, KEY_TRUST, VERSIONS_A, &create("k1", "enabled")).await;
    assert_eq!(applied.status, StatusCode::CREATED, "{:?}", applied.body);
    assert_eq!(members(&applied.body), ["object", "result"]);
    assert_version(&applied.body["object"], "ks_1", "enabled", 1);
    let id = applied.body["object"]["id"].as_str().unwrap().to_owned();
    let (actor, action, object_id, outcome) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), object_id.as_str(), outcome.as_str()),
        (
            "trust_keyset_version.use_flagged_algorithm",
            id.as_str(),
            "success"
        )
    );
    assert_eq!(actor, r#"{"id":"adm_trust","type":"operator"}"#);

    set_policy(&pool, true, false).await;
    let mut body = create("k2", "enabled");
    body["public_jwks"] = json!({"keys": [p256("k2", B_X, B_Y)]});
    let (operation, echo) = pending_operation(&post(&router, KEY_TRUST, VERSIONS_A, &body).await);
    let approve = format!("{OP_A}/{operation}/approve");
    set_algorithms(&pool, P256_REFUSED).await;
    let before = snapshot(&pool).await;
    assert_error(
        &post(&router, KEY_SEC, &approve, &echo).await,
        StatusCode::CONFLICT,
        "not_approvable",
    );
    assert_eq!(snapshot(&pool).await, before);

    set_algorithms(&pool, P256_FLAGGED).await;
    let approved = post(&router, KEY_SEC, &approve, &echo).await;
    assert_eq!(approved.status, StatusCode::OK, "{:?}", approved.body);
    assert_version(&approved.body["object"], "ks_1", "enabled", 1);
    let id = approved.body["object"]["id"].as_str().unwrap().to_owned();
    let (_, action, object_id, _) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), object_id.as_str()),
        ("trust_keyset_version.use_flagged_algorithm", id.as_str())
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// The versions read

/// `GET uri` as `key` (no peer when `None`).
async fn get(router: &Router, key: Option<&str>, uri: &str) -> Answer {
    send(router, key, Method::GET, uri, "").await
}

/// A page of the versions read: 200, exactly `versions` and `next`; its
/// versions and its `next`.
#[track_caller]
fn page(answer: &Answer) -> (Vec<Value>, Value) {
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_eq!(members(&answer.body), ["next", "versions"]);
    let versions = answer.body["versions"].as_array().unwrap().clone();
    (versions, answer.body["next"].clone())
}

/// Every version of the page of `uri` read by `key`, which must be the
/// last (`next` is `null`).
async fn listed(router: &Router, key: &str, uri: &str) -> Vec<Value> {
    let (versions, next) = page(&get(router, Some(key), uri).await);
    assert_eq!(next, Value::Null, "{uri}");
    versions
}

/// The versions read lists every version of the path's keyset, enabled and
/// disabled, by ID, each exactly the object the write that last changed it
/// answered (the create's 201, the disable's 200, the approve's 200), with
/// the same members (no key set); not a version of another keyset of the
/// tenant, of another tenant's keyset or of a pending create. Each keyset,
/// and an empty one, is read by its tenant's `trust_admin`. No read writes
/// anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_versions_read_lists_each_version_as_its_writes_answer_it() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let ks_2 = "/admin/v1/tenants/ten_a/keysets/ks_2/versions";
    let ks_b = "/admin/v1/tenants/ten_b/keysets/ks_b/versions";
    for (key, uri) in [
        (KEY_TRUST, VERSIONS_A),
        (KEY_TRUST, ks_2),
        (KEY_TRUST_B, ks_b),
    ] {
        assert_eq!(listed(&router, key, uri).await, Vec::<Value>::new());
    }

    set_policy(&pool, false, false).await;
    let first = post(&router, KEY_TRUST, VERSIONS_A, &create("k1", "enabled")).await;
    assert_eq!(first.status, StatusCode::CREATED, "{:?}", first.body);
    let mut body = create("k2", "disabled");
    body["public_jwks"] = json!({"keys": [p256("k2", B_X, B_Y)]});
    body["expires_at"] = json!(micros(2 * HOUR));
    let second = post(&router, KEY_TRUST, VERSIONS_A, &body).await;
    assert_eq!(second.status, StatusCode::CREATED, "{:?}", second.body);
    let other = post(&router, KEY_TRUST, ks_2, &create("k1", "enabled")).await;
    assert_eq!(other.status, StatusCode::CREATED, "{:?}", other.body);
    let tenant_b = post(&router, KEY_TRUST_B, ks_b, &create("k1", "enabled")).await;
    assert_eq!(tenant_b.status, StatusCode::CREATED, "{:?}", tenant_b.body);
    // The first version disabled: its 200 replaces its 201.
    let first_id = first.body["object"]["id"].as_str().unwrap().to_owned();
    let disabled = patch(
        &router,
        KEY_TRUST,
        &version_uri("ks_1", &first_id),
        &status("disabled", 1, None),
    )
    .await;
    assert_eq!(disabled.status, StatusCode::OK, "{:?}", disabled.body);

    // A pending create is no version until approved; the approve's object
    // is then listed as it answered it.
    set_policy(&pool, true, false).await;
    let (operation, echo) =
        pending_operation(&post(&router, KEY_TRUST, VERSIONS_A, &create("k1", "enabled")).await);
    assert_eq!(listed(&router, KEY_TRUST, VERSIONS_A).await.len(), 2);
    let approved = post(
        &router,
        KEY_SEC,
        &format!("{OP_A}/{operation}/approve"),
        &echo,
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{:?}", approved.body);

    let before = snapshot(&pool).await;
    let versions = listed(&router, KEY_TRUST, VERSIONS_A).await;
    let written = [
        &disabled.body["object"],
        &second.body["object"],
        &approved.body["object"],
    ];
    assert_eq!(versions.len(), written.len(), "{versions:?}");
    for (version, object) in versions.iter().zip(written) {
        assert_eq!(version, object);
    }
    assert_version(&versions[0], "ks_1", "disabled", 2);
    assert_version(&versions[1], "ks_1", "disabled", 1);
    assert_version(&versions[2], "ks_1", "enabled", 1);
    assert_eq!(versions[1]["expires_at"], micros(2 * HOUR));
    let ids: Vec<&str> = versions.iter().map(|v| v["id"].as_str().unwrap()).collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(ids, sorted);
    for version in &versions {
        let text = version.to_string();
        assert!(!text.contains(A_X) && !text.contains(B_X), "{text}");
    }
    assert_eq!(
        listed(&router, KEY_TRUST, ks_2).await,
        [other.body["object"].clone()]
    );
    assert_eq!(
        listed(&router, KEY_TRUST_B, ks_b).await,
        [tenant_b.body["object"].clone()]
    );
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The versions read pages by ID with the lists' query: `limit` (clamped
/// to `1..=500`) and the cursor `after`, `next` the last ID of the page
/// when a version follows it and `null` otherwise, a full last page
/// included (as the trust sources list and the operation lists); a
/// malformed query is 400, also with a
/// peer that authenticates no one (the request's bytes first).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_versions_read_pages_by_id() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    let mut ids = Vec::new();
    for kid in ["k1", "k2", "k3", "k4", "k5"] {
        ids.push(created(&router, VERSIONS_A, &create(kid, "disabled")).await);
    }
    created(
        &router,
        "/admin/v1/tenants/ten_a/keysets/ks_2/versions",
        &create("k1", "disabled"),
    )
    .await;
    let id_of = |version: &Value| version["id"].as_str().unwrap().to_owned();
    let read = |query: String| {
        let router = router.clone();
        async move { page(&get(&router, Some(KEY_TRUST), &format!("{VERSIONS_A}?{query}")).await) }
    };

    let (all, next) = read(String::new()).await;
    assert_eq!(all.iter().map(id_of).collect::<Vec<_>>(), ids);
    assert_eq!(next, Value::Null);
    // Pages of two, followed by their cursors.
    let mut seen = Vec::new();
    let mut after: Option<String> = None;
    for expected in [&ids[0..2], &ids[2..4], &ids[4..5]] {
        let query = match &after {
            Some(after) => format!("limit=2&after={after}"),
            None => "limit=2".to_owned(),
        };
        let (versions, next) = read(query).await;
        let got: Vec<String> = versions.iter().map(id_of).collect();
        assert_eq!(got, expected);
        if expected.len() == 2 {
            assert_eq!(next, json!(got[1]));
        } else {
            assert_eq!(next, Value::Null);
        }
        seen.extend(got);
        after = next.as_str().map(str::to_owned);
    }
    assert_eq!(seen, ids);
    // A full last page has no `next` (nothing follows it), and the page
    // after it is empty.
    let (versions, next) = read("limit=5".to_owned()).await;
    assert_eq!(versions.len(), 5);
    assert_eq!(next, Value::Null);
    let (versions, next) = read(format!("limit=2&after={}", ids[2])).await;
    assert_eq!(versions.iter().map(id_of).collect::<Vec<_>>(), &ids[3..5]);
    assert_eq!(next, Value::Null);
    let (versions, next) = read(format!("after={}", ids[4])).await;
    assert!(versions.is_empty());
    assert_eq!(next, Value::Null);
    // The cursor need not be a stored ID: it is compared byte-wise.
    let (versions, _) = read(format!("after={}0", ids[1])).await;
    assert_eq!(versions.iter().map(id_of).collect::<Vec<_>>(), &ids[2..]);
    let (versions, _) = read("after=kver_".to_owned()).await;
    assert_eq!(versions.len(), 5);
    let (versions, next) = read("after=zzz".to_owned()).await;
    assert!(versions.is_empty() && next.is_null());
    // `limit` clamps to `1..=500`.
    let (versions, next) = read("limit=0".to_owned()).await;
    assert_eq!(versions.iter().map(id_of).collect::<Vec<_>>(), &ids[0..1]);
    assert_eq!(next, json!(ids[0]));
    for limit in ["500", "501", "4294967295"] {
        let (versions, next) = read(format!("limit={limit}")).await;
        assert_eq!(versions.len(), 5, "{limit}");
        assert_eq!(next, Value::Null, "{limit}");
    }

    let before = snapshot(&pool).await;
    for query in [
        "limit=x",
        "limit=-1",
        "limit=4294967296",
        "limit=1.0",
        "limit=",
        "limit=1&limit=2",
        "after=a&after=b",
        "after=a%00b",
        "cursor=a",
        "status=enabled",
        "limit=1&tenant=ten_b",
    ] {
        let uri = format!("{VERSIONS_A}?{query}");
        for key in [KEY_TRUST, KEY_UNKNOWN, KEY_SEC] {
            assert_error(
                &get(&router, Some(key), &uri).await,
                StatusCode::BAD_REQUEST,
                "invalid_request",
            );
        }
        assert_error(
            &get(&router, None, &uri).await,
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// A client whose create's answer was lost (public-api API-162) finds the
/// version in the versions read alone, by the `fingerprint` of the key set
/// it uploaded, its `effective_at` and its `expires_at`, among versions that
/// share any two of the three, page by page; the version it finds is the
/// one the create wrote, and its `revision` is the one a disable echoes.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_lost_create_is_found_in_the_versions_read() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    let key_set = json!({"keys": [p256("k1", A_X, A_Y)]});
    let other_set = json!({"keys": [p256("k1", B_X, B_Y)]});
    let window = (micros(0), json!(micros(2 * HOUR)));
    let lost = json!({
        "public_jwks": key_set,
        "effective_at": window.0,
        "expires_at": window.1,
        "status": "enabled",
        "provenance": {"supplied_by": "operator"},
        "acknowledge_widening": true,
    });
    // The same key set in other windows, and another key set in the same
    // window: each shares two of the three with the lost create. All
    // disabled, so no overlap check compares them.
    for (jwks, effective_at, expires_at) in [
        (&key_set, json!(micros(HOUR)), window.1.clone()),
        (&key_set, json!(window.0), Value::Null),
        (&other_set, json!(window.0), window.1.clone()),
    ] {
        let mut body = with(lost.clone(), "public_jwks", jwks.clone());
        body["effective_at"] = effective_at;
        body["expires_at"] = expires_at;
        body["status"] = json!("disabled");
        created(&router, VERSIONS_A, &body).await;
    }
    // The create applies; its answer is lost.
    let _ = post(&router, KEY_TRUST, VERSIONS_A, &lost).await;
    assert_eq!(versions(&pool).await, 4);
    let written: String = sqlx::query_scalar(
        "SELECT id FROM trust_keyset_version WHERE keyset_id = 'ks_1' \
         ORDER BY id COLLATE \"C\" DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    // The client: the fingerprint of the set it uploaded, then the read.
    let fingerprint = validate_keyset(&key_set, DEFAULT_ALLOWED_ALGORITHMS)
        .unwrap()
        .fingerprint()
        .as_str()
        .to_owned();
    let mut found = Vec::new();
    let mut after = String::new();
    // One page per version, the last one's `next` `null`: no more.
    for pages in 1.. {
        assert!(pages <= 4, "the pages never end");
        let uri = format!("{VERSIONS_A}?limit=1{after}");
        let (versions, next) = page(&get(&router, Some(KEY_TRUST), &uri).await);
        found.extend(versions.into_iter().filter(|version| {
            version["fingerprint"] == fingerprint.as_str()
                && version["effective_at"] == window.0
                && version["expires_at"] == window.1
        }));
        match next.as_str() {
            Some(next) => after = format!("&after={next}"),
            None => break,
        }
    }
    assert_eq!(found.len(), 1, "{found:?}");
    let version = &found[0];
    assert_eq!(version["id"], written.as_str());
    assert_version(version, "ks_1", "enabled", 1);
    assert_eq!(version["provenance"], json!({"supplied_by": "operator"}));
    // What it found is enough to act on the version.
    let revision = version["revision"].as_i64().unwrap();
    let answer = patch(
        &router,
        KEY_TRUST,
        &version_uri("ks_1", &written),
        &status("disabled", revision, None),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    db.drop([pool]).await;
}

/// The versions read is the tenant's `trust_admin`'s: 401 without a peer
/// and for a peer that names no usable credential; 403 for a usable one
/// without that binding (an instance `security_admin`, the tenant's
/// `auditor`, another tenant's `trust_admin`) and on a tenant that does not
/// exist; 404 for a keyset the path's tenant does not hold (another
/// tenant's included), the bytes of a missing one. A disabled tenant's
/// versions are still read by its `trust_admin` (and still refused to the
/// others). A store that cannot be reached is 503. Nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_versions_read_is_the_tenants_trust_admins() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    created(&router, VERSIONS_A, &create("k1", "enabled")).await;
    let ks_b = post(
        &router,
        KEY_TRUST_B,
        "/admin/v1/tenants/ten_b/keysets/ks_b/versions",
        &create("k1", "enabled"),
    )
    .await;
    assert_eq!(ks_b.status, StatusCode::CREATED, "{:?}", ks_b.body);
    let before = snapshot(&pool).await;

    for tenant_status in ["enabled", "disabled"] {
        set_tenant(&pool, "ten_a", tenant_status).await;
        let before = snapshot(&pool).await;
        assert_eq!(listed(&router, KEY_TRUST, VERSIONS_A).await.len(), 1);
        assert_eq!(listed(&router, KEY_BOTH, VERSIONS_A).await.len(), 1);
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            assert_error(
                &get(&router, key, VERSIONS_A).await,
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
            );
        }
        for key in [KEY_SEC, KEY_AUD, KEY_TRUST_B] {
            assert_error(
                &get(&router, Some(key), VERSIONS_A).await,
                StatusCode::FORBIDDEN,
                "forbidden",
            );
        }
        for (key, uri) in [
            // A tenant that does not exist: no binding names it.
            (KEY_TRUST, "/admin/v1/tenants/ten_x/keysets/ks_1/versions"),
            // Another tenant's path, with a keyset of the caller's tenant.
            (KEY_TRUST, "/admin/v1/tenants/ten_b/keysets/ks_1/versions"),
            (KEY_TRUST_B, "/admin/v1/tenants/ten_a/keysets/ks_b/versions"),
        ] {
            assert_error(
                &get(&router, Some(key), uri).await,
                StatusCode::FORBIDDEN,
                "forbidden",
            );
        }
        for (key, uri) in [
            (
                KEY_TRUST,
                "/admin/v1/tenants/ten_a/keysets/ks_missing/versions",
            ),
            // Another tenant's keyset on the caller's own tenant path.
            (KEY_TRUST, "/admin/v1/tenants/ten_a/keysets/ks_b/versions"),
            (KEY_TRUST_B, "/admin/v1/tenants/ten_b/keysets/ks_1/versions"),
            (KEY_TRUST_B, "/admin/v1/tenants/ten_b/keysets/ks_2/versions"),
        ] {
            assert_error(
                &get(&router, Some(key), uri).await,
                StatusCode::NOT_FOUND,
                "not_found",
            );
        }
        // An unknown key, or one without the binding, learns nothing of the
        // keyset: the same 401 or 403 on a missing one.
        let missing = "/admin/v1/tenants/ten_a/keysets/ks_missing/versions";
        assert_error(
            &get(&router, Some(KEY_UNKNOWN), missing).await,
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
        );
        assert_error(
            &get(&router, Some(KEY_TRUST_B), missing).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
        assert_eq!(snapshot(&pool).await, before);
    }
    assert_eq!(snapshot(&pool).await, before);

    // The store cannot be reached: 503 without `Retry-After`.
    let closed = db.pool().await;
    let unreachable = crate::router(&closed);
    closed.close().await;
    let answer = get(&unreachable, Some(KEY_TRUST), VERSIONS_A).await;
    assert_error(&answer, StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable");
    assert_eq!(answer.retry_after, None);
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// The single version read

/// `GET` of one version by `key`: 200 and its bare object.
#[track_caller]
fn one(answer: &Answer) -> Value {
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_eq!(members(&answer.body), VERSION_MEMBERS);
    answer.body.clone()
}

/// The single version read (`GET .../versions/{version}`) answers the bare
/// version object, exactly the object the write that last changed it
/// answered (the create's 201, the disable's and the enable's 200, the
/// approve's 200) and exactly the element the versions read lists for it,
/// never the key set; a query is ignored. No read writes anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_version_read_answers_the_object_its_writes_and_the_list_answer() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let read = |id: &str| version_uri("ks_1", id);

    set_policy(&pool, false, false).await;
    let first = post(&router, KEY_TRUST, VERSIONS_A, &create("k1", "enabled")).await;
    assert_eq!(first.status, StatusCode::CREATED, "{:?}", first.body);
    let first_id = first.body["object"]["id"].as_str().unwrap().to_owned();
    let answer = get(&router, Some(KEY_TRUST), &read(&first_id)).await;
    assert_eq!(one(&answer), first.body["object"]);
    let mut body = create("k2", "disabled");
    body["public_jwks"] = json!({"keys": [p256("k2", B_X, B_Y)]});
    body["expires_at"] = json!(micros(2 * HOUR));
    let second = post(&router, KEY_TRUST, VERSIONS_A, &body).await;
    assert_eq!(second.status, StatusCode::CREATED, "{:?}", second.body);
    let second_id = second.body["object"]["id"].as_str().unwrap().to_owned();
    let answer = get(&router, Some(KEY_TRUST), &read(&second_id)).await;
    assert_eq!(one(&answer), second.body["object"]);

    // The disable's 200 and the enable's 200 replace the create's 201.
    let disabled = patch(
        &router,
        KEY_TRUST,
        &read(&first_id),
        &status("disabled", 1, None),
    )
    .await;
    assert_eq!(disabled.status, StatusCode::OK, "{:?}", disabled.body);
    let answer = get(&router, Some(KEY_TRUST), &read(&first_id)).await;
    assert_eq!(one(&answer), disabled.body["object"]);
    let enabled = patch(
        &router,
        KEY_TRUST,
        &read(&second_id),
        &status("enabled", 1, Some(true)),
    )
    .await;
    assert_eq!(enabled.status, StatusCode::OK, "{:?}", enabled.body);
    let answer = get(&router, Some(KEY_TRUST), &read(&second_id)).await;
    assert_eq!(one(&answer), enabled.body["object"]);
    assert_eq!(answer.body["status"], "enabled");
    assert_eq!(answer.body["revision"], 2);

    // A pending create is no version (404) until approved; then the
    // approve's object.
    set_policy(&pool, true, false).await;
    let (operation, echo) =
        pending_operation(&post(&router, KEY_TRUST, VERSIONS_A, &create("k1", "enabled")).await);
    let approved = post(
        &router,
        KEY_SEC,
        &format!("{OP_A}/{operation}/approve"),
        &echo,
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{:?}", approved.body);
    let third_id = approved.body["object"]["id"].as_str().unwrap().to_owned();
    let answer = get(&router, Some(KEY_TRUST), &read(&third_id)).await;
    assert_eq!(one(&answer), approved.body["object"]);

    // Each element of the list is the single read's object, and the reads
    // are the writes' last answers; no key set; a query changes nothing.
    let before = snapshot(&pool).await;
    let versions = listed(&router, KEY_TRUST, VERSIONS_A).await;
    assert_eq!(versions.len(), 3);
    let written = [
        (&first_id, &disabled.body["object"]),
        (&second_id, &enabled.body["object"]),
        (&third_id, &approved.body["object"]),
    ];
    for version in &versions {
        let id = version["id"].as_str().unwrap();
        let (_, object) = written.iter().find(|(written, _)| *written == id).unwrap();
        for query in ["", "?limit=x", "?after=a%00b&x=1"] {
            let uri = format!("{}{query}", read(id));
            let answer = get(&router, Some(KEY_TRUST), &uri).await;
            assert_eq!(&one(&answer), version, "{uri}");
            assert_eq!(&answer.body, *object, "{uri}");
            let text = answer.body.to_string();
            assert!(!text.contains(A_X) && !text.contains(B_X), "{text}");
            assert!(
                !text.contains("public_jwks") && !text.contains("\"keys\""),
                "{text}"
            );
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The single version read has the versions read's checks in its order,
/// with the same bytes: 401 for a peer that authenticates no one and 403
/// for a usable one without the tenant's `trust_admin` (an instance
/// `security_admin`, an `auditor`, another tenant's `trust_admin`, on
/// another tenant's path and on a tenant that does not exist), both before
/// any target is read, so the same on a missing version; then 404 for a
/// keyset the tenant does not hold, then 404 for a version its keyset does
/// not hold (another keyset's, another tenant's, a missing one), the same
/// bytes each time. A disabled tenant's version is still read. The path
/// with a trailing slash, or a segment more, is the router's 404, and a
/// write method other than the `PATCH` the fallback's. A store that cannot
/// be reached is 503. Nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_version_read_has_the_versions_reads_checks_in_its_order() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    let v1 = created(&router, VERSIONS_A, &create("k1", "enabled")).await;
    let ks_2 = "/admin/v1/tenants/ten_a/keysets/ks_2/versions";
    let v2 = created(&router, ks_2, &create("k1", "enabled")).await;
    let ks_b = post(
        &router,
        KEY_TRUST_B,
        "/admin/v1/tenants/ten_b/keysets/ks_b/versions",
        &create("k1", "enabled"),
    )
    .await;
    assert_eq!(ks_b.status, StatusCode::CREATED, "{:?}", ks_b.body);
    let vb = ks_b.body["object"]["id"].as_str().unwrap().to_owned();
    let uri = |tenant: &str, keyset: &str, version: &str| {
        format!("/admin/v1/tenants/{tenant}/keysets/{keyset}/versions/{version}")
    };
    let own = uri("ten_a", "ks_1", &v1);
    let missing = uri("ten_a", "ks_1", "kver_missing");
    // IDs match byte for byte: no case folding, no padding.
    let inexact = [
        uri("ten_a", "ks_1", &v1.to_uppercase()),
        uri("ten_a", "ks_1", &format!("{v1}%20")),
        uri("ten_a", "KS_1", &v1),
        uri("ten_a", "ks_1%20", &v1),
    ];
    let before = snapshot(&pool).await;

    for tenant_status in ["enabled", "disabled"] {
        set_tenant(&pool, "ten_a", tenant_status).await;
        let before = snapshot(&pool).await;
        let object = one(&get(&router, Some(KEY_TRUST), &own).await);
        assert_eq!(object["id"], v1.as_str());
        assert_eq!(one(&get(&router, Some(KEY_BOTH), &own).await), object);
        for target in [&own, &missing] {
            // The list's denials, on an existing and on a missing version.
            for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
                for path in [target.as_str(), VERSIONS_A] {
                    assert_error(
                        &get(&router, key, path).await,
                        StatusCode::UNAUTHORIZED,
                        "unauthenticated",
                    );
                }
            }
            for key in [KEY_SEC, KEY_AUD, KEY_TRUST_B] {
                for path in [target.as_str(), VERSIONS_A] {
                    assert_error(
                        &get(&router, Some(key), path).await,
                        StatusCode::FORBIDDEN,
                        "forbidden",
                    );
                }
            }
        }
        for (key, path) in [
            // A tenant that does not exist: no binding names it.
            (KEY_TRUST, uri("ten_x", "ks_1", &v1)),
            // Another tenant's path, with the caller's own version and with
            // that tenant's.
            (KEY_TRUST, uri("ten_b", "ks_1", &v1)),
            (KEY_TRUST, uri("ten_b", "ks_b", &vb)),
            (KEY_TRUST_B, uri("ten_a", "ks_1", &v1)),
            (KEY_TRUST_B, uri("ten_a", "ks_b", &vb)),
        ] {
            assert_error(
                &get(&router, Some(key), &path).await,
                StatusCode::FORBIDDEN,
                "forbidden",
            );
        }
        for (key, path) in [
            (KEY_TRUST, missing.clone()),
            // A keyset the tenant does not hold, with a version or not.
            (KEY_TRUST, uri("ten_a", "ks_missing", &v1)),
            (KEY_TRUST, uri("ten_a", "ks_b", &vb)),
            // Another keyset's version of the tenant, on each path.
            (KEY_TRUST, uri("ten_a", "ks_2", &v1)),
            (KEY_TRUST, uri("ten_a", "ks_1", &v2)),
            // Another tenant's version on the caller's own keyset.
            (KEY_TRUST, uri("ten_a", "ks_1", &vb)),
            (KEY_TRUST_B, uri("ten_b", "ks_b", &v1)),
            (KEY_TRUST_B, uri("ten_b", "ks_1", &v1)),
        ]
        .into_iter()
        .chain(inexact.iter().map(|path| (KEY_TRUST, path.clone())))
        {
            assert_error(
                &get(&router, Some(key), &path).await,
                StatusCode::NOT_FOUND,
                "not_found",
            );
        }
        // The router's own answers: a trailing slash or a segment more is
        // 404 with a peer and 401 without; a method the path does not
        // serve is the fallback's 404.
        for path in [format!("{own}/"), format!("{own}/x")] {
            assert_error(
                &get(&router, Some(KEY_TRUST), &path).await,
                StatusCode::NOT_FOUND,
                "not_found",
            );
            assert_error(
                &get(&router, None, &path).await,
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
            );
        }
        for method in [Method::POST, Method::PUT, Method::DELETE] {
            let answer = send(&router, Some(KEY_TRUST), method, &own, "{}").await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        }
        assert_eq!(snapshot(&pool).await, before);
    }
    assert_eq!(snapshot(&pool).await, before);

    // The store cannot be reached: 503 without `Retry-After`.
    let closed = db.pool().await;
    let unreachable = crate::router(&closed);
    closed.close().await;
    let answer = get(&unreachable, Some(KEY_TRUST), &own).await;
    assert_error(&answer, StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable");
    assert_eq!(answer.retry_after, None);
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// The versions read's provenance budget

/// The page budget (public-api, the keyset versions row): 1 MiB of the
/// page body as written, except a page of one version, listed alone
/// whatever its size; also
/// the bound of what a page fetches, by each version's `provenance` text
/// as PostgreSQL prints it (an estimate).
const BUDGET: usize = 1_048_576;

/// The bytes of a page body besides its versions, the commas between them
/// and its `next`: `{"versions":[`, `],"next":` and `}`.
const ENVELOPE: usize = 23;

const KIB: usize = 1024;

/// A disabled create body (key A as `kid`) whose `provenance` is
/// `{"pad": "x…x"}`, exactly `bytes` bytes of text as PostgreSQL prints it
/// (the pad's length plus 11), which is what the fetch bound counts; the
/// page writes it one byte shorter (no space after the `:`).
fn padded(kid: &str, bytes: usize) -> Value {
    with(
        create(kid, "disabled"),
        "provenance",
        json!({"pad": "x".repeat(bytes - 11)}),
    )
}

/// The `provenance` text length of each version of `ids`, by ID, as the
/// fetch bound counts it (read from the database): an estimate.
async fn provenance_sizes(pool: &PgPool, ids: &[String]) -> Vec<usize> {
    let sizes: Vec<i64> = sqlx::query_scalar(
        "SELECT octet_length(provenance::text)::bigint FROM trust_keyset_version \
         WHERE id = ANY($1) ORDER BY id COLLATE \"C\"",
    )
    .bind(ids)
    .fetch_all(pool)
    .await
    .unwrap();
    sizes
        .into_iter()
        .map(|size| usize::try_from(size).unwrap())
        .collect()
}

/// The IDs of every page of `uri` read by `KEY_TRUST` with `query` (which
/// ends with `&` or is empty), following `next` from the first page until
/// it is `null`; every page but the last has `next`, the ID of its own last
/// version, and is not empty.
async fn walk(router: &Router, uri: &str, query: &str) -> Vec<Vec<String>> {
    (walk_sized(router, uri, query).await.into_iter())
        .map(|(ids, _)| ids)
        .collect()
}

/// As [`walk`], each page with the length in bytes of its body as sent.
async fn walk_sized(router: &Router, uri: &str, query: &str) -> Vec<(Vec<String>, usize)> {
    (walk_versions(router, uri, query).await.into_iter())
        .map(|(versions, len)| {
            let ids = (versions.iter())
                .map(|version| version["id"].as_str().unwrap().to_owned())
                .collect();
            (ids, len)
        })
        .collect()
}

/// As [`walk_sized`], each page with its versions whole.
async fn walk_versions(router: &Router, uri: &str, query: &str) -> Vec<(Vec<Value>, usize)> {
    let mut pages = Vec::new();
    let mut after = String::new();
    loop {
        assert!(pages.len() < 50, "the pages never end");
        let answer = get(router, Some(KEY_TRUST), &format!("{uri}?{query}{after}")).await;
        let (versions, next) = page(&answer);
        let last = (versions.last()).map(|version| version["id"].as_str().unwrap().to_owned());
        pages.push((versions, answer.body_len));
        let Some(next) = next.as_str().map(str::to_owned) else {
            break;
        };
        assert_eq!(Some(&next), last.as_ref(), "{uri}?{query}{after}");
        after = format!("after={next}");
    }
    pages
}

/// Each version of `uri`, by ID, and the length of its object as a page
/// writes it (read one version a page: a version's object as `Value`,
/// written again, is the bytes the server wrote, members in another order).
async fn element_lens(router: &Router, uri: &str) -> (Vec<String>, Vec<usize>) {
    let mut ids = Vec::new();
    let mut lens = Vec::new();
    for (versions, len) in walk_versions(router, uri, "limit=1&").await {
        assert_eq!(versions.len(), 1, "{uri}");
        let written = serde_json::to_string(&versions[0]).unwrap().len();
        // A page of one version: the envelope, the object and `next`.
        let id = versions[0]["id"].as_str().unwrap().to_owned();
        let next = len - ENVELOPE - written;
        assert!(next == "null".len() || next == id.len() + 2, "{uri}: {len}");
        ids.push(id);
        lens.push(written);
    }
    (ids, lens)
}

/// The length of the page body of the versions `ids[start..end]`, each of
/// the length in `lens`, as the server writes it: the envelope, the
/// objects, the commas between them and `next`, the last ID when a version
/// follows (`ids` needs no escape), else `null`.
fn body_len(ids: &[String], lens: &[usize], (start, end): (usize, usize)) -> usize {
    let next = if end < ids.len() {
        ids[end - 1].len() + 2
    } else {
        "null".len()
    };
    ENVELOPE + lens[start..end].iter().sum::<usize>() + (end - start - 1) + next
}

/// The pages of `ids` with `limit`, as the read cuts them: it fetches the
/// leading versions (at most `limit`) whose `estimates` sum to at most the
/// budget, but always the first, then leaves out trailing fetched versions
/// while the body as written ([`body_len`]) passes the budget, but never
/// the first. Also how many pages left out a fetched version.
fn model(
    ids: &[String],
    estimates: &[usize],
    lens: &[usize],
    limit: usize,
) -> (Vec<Vec<String>>, usize) {
    let mut pages = Vec::new();
    let mut trims = 0;
    let mut start = 0;
    while start < ids.len() {
        let mut fetched = 0;
        let mut total = 0;
        for estimate in &estimates[start..] {
            total += estimate;
            if fetched == limit || (fetched > 0 && total > BUDGET) {
                break;
            }
            fetched += 1;
        }
        let mut end = start + fetched;
        while end - start > 1 && body_len(ids, lens, (start, end)) > BUDGET {
            end -= 1;
        }
        trims += usize::from(end < start + fetched);
        pages.push(ids[start..end].to_vec());
        start = end;
    }
    (pages, trims)
}

/// Walks the versions of `uri` (its versions `ids`, by ID) with each of
/// `limits` and checks every page against [`model`]: each page body, as
/// sent, is at most the budget, or holds one version, and is exactly as
/// long as [`body_len`] writes it, the pages are the model's, and the walk
/// lists every version once, by ID. Returns how many pages of the default
/// `limit` left out a fetched version.
async fn check_walks(
    (router, pool): (&Router, &PgPool),
    uri: &str,
    ids: &[String],
    limits: &[usize],
) -> usize {
    let estimates = provenance_sizes(pool, ids).await;
    let (listed, lens) = element_lens(router, uri).await;
    assert_eq!(listed, ids, "{uri}");
    let mut default_trims = 0;
    for &limit in limits {
        let (expected, trims) = model(ids, &estimates, &lens, limit);
        if limit == usize::try_from(DEFAULT_PAGE_SIZE).unwrap() {
            default_trims = trims;
        }
        let pages = walk_sized(router, uri, &format!("limit={limit}&")).await;
        let mut start = 0;
        for (listed, len) in &pages {
            assert!(*len <= BUDGET || listed.len() == 1, "{uri} {limit}: {len}");
            let end = start + listed.len();
            assert_eq!(*len, body_len(ids, &lens, (start, end)), "{uri} {limit}");
            start = end;
        }
        let pages: Vec<Vec<String>> = pages.into_iter().map(|(ids, _)| ids).collect();
        assert_eq!(pages, expected, "{uri} {limit}");
        assert_eq!(pages.concat(), ids, "{uri} {limit}");
    }
    default_trims
}

/// The IDs listed by the page of `uri` with `query`, and its `next`.
async fn page_of(router: &Router, uri: &str, query: &str) -> (Vec<String>, Value, usize) {
    let answer = get(router, Some(KEY_TRUST), &format!("{uri}?{query}")).await;
    let (versions, next) = page(&answer);
    let ids = (versions.iter())
        .map(|version| version["id"].as_str().unwrap().to_owned())
        .collect();
    (ids, next, answer.body_len)
}

/// The pages of `ids`, cut at each of `ends` (exclusive).
fn cut(ids: &[String], ends: &[usize]) -> Vec<Vec<String>> {
    let mut start = 0;
    let mut pages = Vec::new();
    for &end in ends {
        pages.push(ids[start..end].to_vec());
        start = end;
    }
    pages
}

/// The versions read is bounded by its budget: with twelve versions of 100
/// KiB of `provenance` each, the first page holds ten (1000 KiB of
/// `provenance` text, and a body of about as much; an eleventh would pass
/// 1 MiB, by the fetch's estimate and as written), its body at most 1 MiB
/// and exactly as [`body_len`] writes it, and names the tenth as `next`, and
/// following `next` lists every version once, by ID, until a page whose
/// `next` is `null`. `limit` still applies under the budget, a full last
/// page has no `next`, a short page under the budget is the last, and the
/// cursor `after` works on either side of a page the budget cut. Nothing
/// is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_versions_read_pages_within_its_provenance_budget() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    let mut ids = Vec::new();
    for n in 0..12 {
        ids.push(created(&router, VERSIONS_A, &padded(&format!("k{n}"), 100 * KIB)).await);
    }
    assert!(ids.windows(2).all(|pair| pair[0] < pair[1]), "{ids:?}");
    let sizes = provenance_sizes(&pool, &ids).await;
    assert_eq!(sizes, [100 * KIB; 12]);
    let before = snapshot(&pool).await;

    // The budget cuts the default page (limit 100) after ten versions.
    let answer = get(&router, Some(KEY_TRUST), VERSIONS_A).await;
    let (versions, next) = page(&answer);
    let first: Vec<String> = (versions.iter())
        .map(|version| version["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(first, &ids[..10]);
    assert_eq!(next, json!(ids[9]));
    let held: usize = sizes[..10].iter().sum();
    assert!(held <= BUDGET && held + sizes[10] > BUDGET, "{held}");
    let (_, lens) = element_lens(&router, VERSIONS_A).await;
    assert_eq!(answer.body_len, body_len(&ids, &lens, (0, 10)));
    assert!(body_len(&ids, &lens, (0, 11)) > BUDGET);
    assert!(
        answer.body_len > 10 * 100 * KIB && answer.body_len <= BUDGET,
        "{}",
        answer.body_len
    );
    for version in &versions {
        assert_eq!(
            version["provenance"]["pad"].as_str().unwrap().len(),
            100 * KIB - 11
        );
    }

    // Every version once, by ID, in pages the budget or `limit` cut.
    let each: Vec<usize> = (1..=12).collect();
    for (query, ends) in [
        ("", &[10, 12][..]),
        ("limit=11&", &[10, 12][..]),
        ("limit=10&", &[10, 12][..]),
        ("limit=3&", &[3, 6, 9, 12][..]),
        ("limit=4&", &[4, 8, 12][..]),
        ("limit=5&", &[5, 10, 12][..]),
        ("limit=1&", &each[..]),
    ] {
        let pages = walk(&router, VERSIONS_A, query).await;
        assert_eq!(pages, cut(&ids, ends), "{query}");
        let all: Vec<String> = pages.concat();
        assert_eq!(all, ids, "{query}");
    }
    check_walks((&router, &pool), VERSIONS_A, &ids, &[100, 11, 3]).await;

    // The cursor on a page the budget cut, before it and after it.
    for (query, expected, next) in [
        (format!("after={}", ids[9]), &ids[10..], Value::Null),
        (format!("after={}", ids[8]), &ids[9..], Value::Null),
        (format!("after={}", ids[0]), &ids[1..11], json!(ids[10])),
        (format!("after={}&limit=2", ids[9]), &ids[10..], Value::Null),
        (
            format!("after={}&limit=1", ids[9]),
            &ids[10..11],
            json!(ids[10]),
        ),
        (format!("after={}", ids[11]), &[][..], Value::Null),
    ] {
        let uri = format!("{VERSIONS_A}?{query}");
        let (versions, got) = page(&get(&router, Some(KEY_TRUST), &uri).await);
        let listed: Vec<&str> = (versions.iter())
            .map(|version| version["id"].as_str().unwrap())
            .collect();
        assert_eq!(listed, expected, "{query}");
        assert_eq!(got, next, "{query}");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// Nine versions of `uri`, the tenth of 1 KiB, whose first nine make a page
/// body (with the tenth's ID as `next`) of exactly 1 MiB plus `over`
/// bytes: the first of 116 KiB of `provenance`, the next eight sharing the
/// rest. Returns the IDs and each object's length as written.
async fn filled(router: &Router, uri: &str, over: usize) -> (Vec<String>, Vec<usize>) {
    let first = 116 * KIB;
    let id = created(router, uri, &padded("k0", first)).await;
    let (_, lens) = element_lens(router, uri).await;
    // Each object is its `provenance` text as PostgreSQL prints it plus a
    // fixed length (the IDs are of one length).
    let base = lens[0] - first;
    let elements = BUDGET + over - ENVELOPE - 8 - (id.len() + 2);
    let rest = elements - 9 * base - first;
    let mut bytes: Vec<usize> = vec![rest / 8; 8];
    bytes[7] = rest - 7 * (rest / 8);
    bytes.push(KIB);
    for (n, size) in bytes.iter().enumerate() {
        created(router, uri, &padded(&format!("k{}", n + 1), *size)).await;
    }
    let (ids, lens) = element_lens(router, uri).await;
    assert_eq!(ids.len(), 10);
    assert!(ids.iter().all(|other| other.len() == id.len()), "{ids:?}");
    let expected: Vec<usize> = (std::iter::once(&first).chain(&bytes))
        .map(|size| size + base)
        .collect();
    assert_eq!(lens, expected);
    (ids, lens)
}

/// The budget is inclusive, of the page body as written: nine versions
/// whose body (the envelope, the objects, the commas and the ninth's ID as
/// `next`) is exactly 1 MiB share a page, `next` set; one byte more and
/// the page holds eight. In both, the fetch's estimate takes all ten
/// versions (`provenance` alone, under 1 MiB), so the measure of the body
/// cuts the page, and `next` is set by that cut although nothing follows
/// the fetch. A full page with nothing behind it has `next` `null`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_page_holds_exactly_its_budget() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    let at = "/admin/v1/tenants/ten_a/keysets/ks_1/versions";
    let over = "/admin/v1/tenants/ten_a/keysets/ks_2/versions";
    let (ids, lens) = filled(&router, at, 0).await;
    assert_eq!(body_len(&ids, &lens, (0, 9)), BUDGET);
    let (over_ids, over_lens) = filled(&router, over, 1).await;
    assert_eq!(body_len(&over_ids, &over_lens, (0, 9)), BUDGET + 1);
    for each in [&ids, &over_ids] {
        let sizes = provenance_sizes(&pool, each).await;
        assert!(sizes.iter().sum::<usize>() <= BUDGET, "{sizes:?}");
    }

    for query in ["", "limit=9&", "limit=10&", "limit=500&"] {
        let pages = walk_sized(&router, at, query).await;
        let (pages, sent): (Vec<_>, Vec<_>) = pages.into_iter().unzip();
        assert_eq!(pages, cut(&ids, &[9, 10]), "{query}");
        assert_eq!(sent, [BUDGET, body_len(&ids, &lens, (9, 10))], "{query}");
        let pages = walk_sized(&router, over, query).await;
        let (pages, sent): (Vec<_>, Vec<_>) = pages.into_iter().unzip();
        assert_eq!(pages, cut(&over_ids, &[8, 10]), "{query}");
        let expected = [
            body_len(&over_ids, &over_lens, (0, 8)),
            body_len(&over_ids, &over_lens, (8, 10)),
        ];
        assert_eq!(sent, expected, "{query}");
    }
    check_walks((&router, &pool), at, &ids, &[100, 9, 8, 1]).await;
    check_walks((&router, &pool), over, &over_ids, &[100, 9, 8, 1]).await;

    // `next` after the cut is the page's new last ID; with nothing behind
    // a full page, `null`.
    for (uri, query, expected, next) in [
        (at, String::new(), &ids[..9], json!(ids[8])),
        (over, String::new(), &over_ids[..8], json!(over_ids[7])),
        (at, format!("after={}", ids[0]), &ids[1..], Value::Null),
        (
            at,
            format!("after={}&limit=9", ids[0]),
            &ids[1..],
            Value::Null,
        ),
        (
            over,
            format!("after={}", over_ids[0]),
            &over_ids[1..],
            Value::Null,
        ),
        (
            over,
            format!("after={}&limit=8", over_ids[0]),
            &over_ids[1..9],
            json!(over_ids[8]),
        ),
    ] {
        let (listed, got, len) = page_of(&router, uri, &query).await;
        assert_eq!(listed, expected, "{uri}?{query}");
        assert_eq!(got, next, "{uri}?{query}");
        assert!(len <= BUDGET, "{uri}?{query}: {len}");
    }
    db.drop([pool]).await;
}

/// Each page body of the versions read, as sent, is at most 1 MiB: sixteen
/// versions of exactly 64 KiB of `provenance` (1 MiB of `provenance` text
/// alone, so the fetch's estimate takes all sixteen, which on one page
/// would make a body over 1 MiB) are listed fifteen, the measure of the
/// body leaving out the sixteenth, then one, following `next` until it is
/// `null`, every version once, by ID, each with its whole `provenance`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn each_page_body_of_the_versions_read_is_at_most_1_mib() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    let mut ids = Vec::new();
    for n in 0..16 {
        ids.push(created(&router, VERSIONS_A, &padded(&format!("k{n}"), 64 * KIB)).await);
    }
    assert!(ids.windows(2).all(|pair| pair[0] < pair[1]), "{ids:?}");
    let sizes = provenance_sizes(&pool, &ids).await;
    assert_eq!(sizes, [64 * KIB; 16]);
    assert_eq!(sizes.iter().sum::<usize>(), BUDGET);
    let trims = check_walks((&router, &pool), VERSIONS_A, &ids, &[100, 500, 16, 15]).await;
    assert_eq!(trims, 1);

    for query in ["", "limit=16&", "limit=500&"] {
        let mut pages = Vec::new();
        let mut after = String::new();
        loop {
            assert!(pages.len() < 20, "the pages never end");
            let uri = format!("{VERSIONS_A}?{query}{after}");
            let answer = get(&router, Some(KEY_TRUST), &uri).await;
            assert!(answer.body_len <= BUDGET, "{uri}: {}", answer.body_len);
            let (versions, next) = page(&answer);
            let mut listed = Vec::new();
            for version in &versions {
                let pad = version["provenance"]["pad"].as_str().unwrap();
                assert_eq!(pad.len(), 64 * KIB - 11, "{uri}");
                listed.push(version["id"].as_str().unwrap().to_owned());
            }
            pages.push(listed.clone());
            let Some(next) = next.as_str() else {
                assert_eq!(next, Value::Null, "{uri}");
                break;
            };
            assert_eq!(Some(next), listed.last().map(String::as_str), "{uri}");
            after = format!("after={next}");
        }
        assert_eq!(pages, cut(&ids, &[15, 16]), "{query}");
        assert_eq!(pages.concat(), ids, "{query}");
    }
    db.drop([pool]).await;
}

/// A version whose `provenance` alone passes the budget (2 MiB, written
/// with plain SQL: the create's body is bounded at 128 KiB) is listed
/// alone, with `next` while a version follows it and `null` when it is the
/// last; a small version before a large one ends its page there, a short
/// page that is not the last (`next` set). Only the pages of a single large
/// version have a body over 1 MiB.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_version_over_the_provenance_budget_is_listed_alone() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    // The source of the copies' key set and fingerprint, in `ks_2`.
    created(
        &router,
        "/admin/v1/tenants/ten_a/keysets/ks_2/versions",
        &create("k1", "disabled"),
    )
    .await;
    let large = 2 * 1024 * KIB;
    sqlx::query(
        "INSERT INTO trust_keyset_version (id, tenant_id, keyset_id, public_jwks, fingerprint, \
           effective_at, expires_at, status, provenance) \
         SELECT copy.id, tenant_id, 'ks_1', public_jwks, fingerprint, effective_at, \
           expires_at, status, jsonb_build_object('pad', repeat('x', copy.bytes - 11)) \
         FROM trust_keyset_version, \
           (VALUES ('kv_a', $1), ('kv_b', 1024), ('kv_c', 1024), ('kv_d', $1)) \
           AS copy (id, bytes) \
         WHERE keyset_id = 'ks_2'",
    )
    .bind(i32::try_from(large).unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let ids: Vec<String> = ["kv_a", "kv_b", "kv_c", "kv_d"].map(str::to_owned).into();
    let sizes = provenance_sizes(&pool, &ids).await;
    assert_eq!(sizes, [large, 1024, 1024, large]);

    for query in ["", "limit=2&", "limit=500&"] {
        assert_eq!(
            walk(&router, VERSIONS_A, query).await,
            cut(&ids, &[1, 3, 4]),
            "{query}"
        );
    }
    for (query, expected, next) in [
        ("", &ids[..1], json!("kv_a")),
        ("after=kv_a", &ids[1..3], json!("kv_c")),
        ("after=kv_b", &ids[2..3], json!("kv_c")),
        ("after=kv_c", &ids[3..], Value::Null),
    ] {
        let uri = format!("{VERSIONS_A}?{query}");
        let (versions, got) = page(&get(&router, Some(KEY_TRUST), &uri).await);
        let listed: Vec<&str> = (versions.iter())
            .map(|version| version["id"].as_str().unwrap())
            .collect();
        assert_eq!(listed, expected, "{query}");
        assert_eq!(got, next, "{query}");
    }
    let (versions, _) = page(&get(&router, Some(KEY_TRUST), VERSIONS_A).await);
    let pad = versions[0]["provenance"]["pad"].as_str().unwrap();
    assert_eq!(pad.len(), large - 11);
    // Only a page of one version, listed alone whatever its size, has a
    // body over 1 MiB.
    let pages = walk_sized(&router, VERSIONS_A, "").await;
    let lens: Vec<bool> = pages.iter().map(|(_, len)| *len > BUDGET).collect();
    assert_eq!(lens, [true, false, true]);
    check_walks((&router, &pool), VERSIONS_A, &ids, &[100, 2, 1]).await;
    db.drop([pool]).await;
}

/// PostgreSQL's estimate bounds what a page fetches, and so what it holds,
/// even where the bytes would fit more: ten versions whose `provenance` is
/// `{"nums":[1,1,...]}`, 64000 ones (PostgreSQL writes `1, ` where the page
/// writes `1,`, so each estimate is about one and a half times its
/// object), are listed in pages of five, the [`model`]'s, the first with
/// `next` although its body leaves room for three more.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_estimate_bounds_what_a_page_fetches() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    let mut ids = Vec::new();
    for n in 0..10 {
        let body = numbers_create(&format!("k{n}"), "1", 64_000);
        let answer = send(&router, Some(KEY_TRUST), Method::POST, VERSIONS_A, &body).await;
        assert_eq!(answer.status, StatusCode::CREATED, "{:?}", answer.body);
        ids.push(answer.body["object"]["id"].as_str().unwrap().to_owned());
    }
    let trims = check_walks((&router, &pool), VERSIONS_A, &ids, &[100, 500]).await;
    assert_eq!(trims, 0);
    let (_, lens) = element_lens(&router, VERSIONS_A).await;
    let (listed, next, _) = page_of(&router, VERSIONS_A, "").await;
    assert_eq!(listed, &ids[..5]);
    assert_eq!(next, json!(ids[4]));
    // The bytes alone would fit three more.
    assert!(body_len(&ids, &lens, (0, 8)) <= BUDGET);
    db.drop([pool]).await;
}

/// A disabled create body (key A as `kid`) whose `provenance` is
/// `{"nums":[...]}`, `count` times `number` (JSON text), within the
/// create's 128 KiB bound.
fn numbers_create(kid: &str, number: &str, count: usize) -> String {
    let body = with(create(kid, "disabled"), "provenance", json!({"nums": []}));
    let numbers = vec![number; count].join(",");
    let text = body
        .to_string()
        .replacen(r#""nums":[]"#, &format!(r#""nums":[{numbers}]"#), 1);
    assert!(text.len() <= 128 * KIB, "{}", text.len());
    text
}

/// A number the service writes beyond the 64-bit integers reads back
/// longer than PostgreSQL's estimate of it, and each page body, as sent,
/// stays at most 1 MiB: nine versions of 5933 numbers each, all
/// `18446744073709551616` (`u64::MAX` + 1) in `ks_1` and all
/// `-9223372036854775809` (`i64::MIN` - 1) in `ks_2`. The service reads
/// each as an `f64`, so PostgreSQL stores `18446744073709552000` or
/// `-9223372036854776000` (20 bytes, and a space after each comma) and the
/// page writes `1.8446744073709552e+19` or `-9.223372036854776e+18` (22
/// bytes). Eight versions' estimates fit 1 MiB (the fetch takes eight)
/// while their body as written does not, so the first page holds seven,
/// `next` the seventh; every walk is the [`model`]'s, losing and repeating
/// nothing; `next` after a cut is the page's new last ID, also where the
/// fetch reached the last version, and a full page with nothing behind it
/// has `next` `null`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn numbers_beyond_64_bits_keep_each_versions_page_within_1_mib() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    for (keyset, number, written, value) in [
        (
            "ks_1",
            "18446744073709551616",
            "[1.8446744073709552e+19,",
            18_446_744_073_709_551_616.0,
        ),
        (
            "ks_2",
            "-9223372036854775809",
            "[-9.223372036854776e+18,",
            -9_223_372_036_854_775_808.0,
        ),
    ] {
        let uri = format!("/admin/v1/tenants/ten_a/keysets/{keyset}/versions");
        let mut ids = Vec::new();
        for n in 0..9 {
            let body = numbers_create(&format!("k{n}"), number, 5933);
            let answer = send(&router, Some(KEY_TRUST), Method::POST, &uri, &body).await;
            assert_eq!(answer.status, StatusCode::CREATED, "{:?}", answer.body);
            ids.push(answer.body["object"]["id"].as_str().unwrap().to_owned());
        }
        let estimates = provenance_sizes(&pool, &ids).await;
        let (_, lens) = element_lens(&router, &uri).await;
        for (version, _) in walk_versions(&router, &uri, "limit=1&").await {
            let numbers = version[0]["provenance"]["nums"].as_array().unwrap();
            assert_eq!(numbers.len(), 5933);
            assert!(numbers.iter().all(|n| n.as_f64() == Some(value)), "{uri}");
            let text = serde_json::to_string(&version[0]["provenance"]).unwrap();
            assert!(text.starts_with(&format!(r#"{{"nums":{written}"#)), "{uri}");
        }
        for (estimate, len) in estimates.iter().zip(&lens) {
            assert!(*len > estimate + 5000, "{uri}: {estimate} {len}");
        }
        // The estimate fits eight; the body as written does not.
        assert!(
            estimates[..8].iter().sum::<usize>() <= BUDGET,
            "{estimates:?}"
        );
        assert!(body_len(&ids, &lens, (0, 8)) > BUDGET);
        assert!(body_len(&ids, &lens, (0, 7)) <= BUDGET);

        let trims = check_walks((&router, &pool), &uri, &ids, &[100, 500, 8, 7, 3]).await;
        assert!(trims > 0, "{uri}");
        assert_eq!(walk(&router, &uri, "").await, cut(&ids, &[7, 9]), "{uri}");
        for (query, expected, next) in [
            (String::new(), &ids[..7], json!(ids[6])),
            // The fetch reaches the last version (eight, within the
            // estimate); the cut leaves it out, so `next` is set.
            (format!("after={}", ids[0]), &ids[1..8], json!(ids[7])),
            (format!("after={}&limit=7", ids[1]), &ids[2..], Value::Null),
            (format!("after={}", ids[6]), &ids[7..], Value::Null),
        ] {
            let (listed, got, len) = page_of(&router, &uri, &query).await;
            assert_eq!(listed, expected, "{uri}?{query}");
            assert_eq!(got, next, "{uri}?{query}");
            assert!(len <= BUDGET, "{uri}?{query}: {len}");
        }
    }
    db.drop([pool]).await;
}

/// The versions read never reads a key set: with the runtime role's
/// `SELECT` on `trust_keyset_version` narrowed to every column but
/// `public_jwks` (so the database refuses any statement that names it, as
/// the control shows), the read as that role answers exactly what it
/// answers as the owner, page by page, and so does the single version read
/// of each version.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_versions_read_never_reads_a_key_set() {
    let (mut db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    for kid in ["k1", "k2", "k3"] {
        created(&router, VERSIONS_A, &create(kid, "disabled")).await;
    }
    let runtime = db.runtime_pool().await;
    let role = db.runtime_role_name();
    // The name is the test database's: digits, letters and underscores.
    sqlx::raw_sql(AssertSqlSafe(format!(
        "REVOKE SELECT ON trust_keyset_version FROM {role}; \
         GRANT SELECT (id, tenant_id, keyset_id, fingerprint, effective_at, expires_at, status, \
           provenance, revision) ON trust_keyset_version TO {role};"
    )))
    .execute(&pool)
    .await
    .unwrap();
    // The control: naming the key set is refused to the runtime role.
    let refused = sqlx::query("SELECT public_jwks FROM trust_keyset_version")
        .fetch_all(&runtime)
        .await
        .unwrap_err();
    let code = refused.as_database_error().and_then(|err| err.code());
    assert_eq!(code.as_deref(), Some("42501"), "{refused}");
    assert!(
        registry::list_trust_keyset_versions(&runtime, "ten_a", "ks_1", Page::first(10))
            .await
            .is_err()
    );

    let as_runtime = crate::router(&runtime);
    for (query, count) in [("", 3), ("?limit=1", 1), ("?limit=2", 2)] {
        let uri = format!("{VERSIONS_A}{query}");
        let owner = page(&get(&router, Some(KEY_TRUST), &uri).await);
        assert_eq!(owner.0.len(), count, "{query}");
        assert_eq!(page(&get(&as_runtime, Some(KEY_TRUST), &uri).await), owner);
    }
    // The single version read too, and its 404.
    for version in listed(&router, KEY_TRUST, VERSIONS_A).await {
        let uri = version_uri("ks_1", version["id"].as_str().unwrap());
        let answer = get(&as_runtime, Some(KEY_TRUST), &uri).await;
        assert_eq!(one(&answer), version);
    }
    let missing = version_uri("ks_1", "kver_missing");
    let answer = get(&as_runtime, Some(KEY_TRUST), &missing).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    db.drop([pool, runtime]).await;
}

// ---------------------------------------------------------------------------
// The fingerprint a client recomputes

/// The members a key keeps in the projection the fingerprint hashes
/// (public-api, the keyset versions row).
const PROJECTED: [&str; 8] = ["alg", "crv", "e", "kid", "kty", "n", "x", "y"];

/// The projection of `upload` as the contract states it, written here from
/// that text and not with the crate: each key with only the [`PROJECTED`]
/// members it has, in byte order, their values as uploaded; the keys
/// sorted by `kid` in byte order, joined by `,` in `{"keys":[...]}`; no
/// whitespace.
fn documented_projection(upload: &Value) -> String {
    let mut keys: Vec<&serde_json::Map<String, Value>> = upload["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key.as_object().unwrap())
        .collect();
    keys.sort_by(|a, b| {
        let kid = |key: &serde_json::Map<String, Value>| key["kid"].as_str().unwrap().to_owned();
        kid(a).into_bytes().cmp(&kid(b).into_bytes())
    });
    let keys: Vec<String> = keys
        .into_iter()
        .map(|key| {
            let mut names: Vec<&str> = key
                .keys()
                .map(String::as_str)
                .filter(|name| PROJECTED.contains(name))
                .collect();
            names.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            let members: Vec<String> = names
                .into_iter()
                .map(|name| format!(r#""{name}":"{}""#, key[name].as_str().unwrap()))
                .collect();
            format!("{{{}}}", members.join(","))
        })
        .collect();
    format!(r#"{{"keys":[{}]}}"#, keys.join(","))
}

/// Unpadded base64url (RFC 4648 section 5), written here, not the crate's.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0_u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, group[0], group[1], group[2]]);
        // 1, 2 or 3 octets give 2, 3 or 4 characters.
        for index in 0..=chunk.len() {
            let sextet = (bits >> (18 - 6 * index)) & 63;
            text.push(char::from(ALPHABET[usize::try_from(sextet).unwrap()]));
        }
    }
    text
}

/// The fingerprint of [`fingerprint_upload`], computed with Python
/// (`json.dumps` with `sort_keys=True` and `separators=(",", ":")` over the
/// kept members of the keys sorted by `kid`, then `hashlib.sha256` and
/// unpadded `base64.urlsafe_b64encode`), never from this crate.
const DOCUMENTED_FINGERPRINT: &str = "agBjXIp0qzPtHZFkKmrtVkT4XaCtb-Dwg22WPFJmDo4";

/// An upload whose keys are out of `kid` order, one with `alg` and members
/// the projection drops (`use`, `key_ops`), one without `alg`.
fn fingerprint_upload() -> Value {
    json!({"keys": [
        {
            "kty": "RSA", "kid": "r1", "alg": "RS256", "n": RSA_N, "e": "AQAB",
            "use": "sig", "key_ops": ["verify"],
        },
        p256("e1", A_X, A_Y),
    ]})
}

/// A version's `fingerprint`, in the create's answer and in the versions
/// read, is the algorithm public-api states for clients: the unpadded
/// base64url of the SHA-256 of the canonical public projection of the
/// upload, recomputed here from the contract's text alone (and pinned by an
/// independent computation), so a client that lost a create's answer can
/// recompute it from what it uploaded (API-162).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_versions_fingerprint_is_the_documented_digest_of_its_upload() {
    let upload = fingerprint_upload();
    let projection = documented_projection(&upload);
    assert!(
        projection.starts_with(r#"{"keys":[{"crv":"P-256","kid":"e1","kty":"EC","x":""#),
        "{projection}"
    );
    assert_eq!(
        base64url(&Sha256::digest(projection.as_bytes())),
        DOCUMENTED_FINGERPRINT
    );
    // The independent encoder against RFC 4648's vectors (base64url).
    for (bytes, text) in [
        (&b""[..], ""),
        (b"f", "Zg"),
        (b"fo", "Zm8"),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg"),
        (&[0xfb, 0xff][..], "-_8"),
    ] {
        assert_eq!(base64url(bytes), text);
    }

    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    let body = with(create("e1", "enabled"), "public_jwks", upload);
    let created = post(&router, KEY_TRUST, VERSIONS_A, &body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    assert_eq!(
        created.body["object"]["fingerprint"],
        DOCUMENTED_FINGERPRINT
    );
    let versions = listed(&router, KEY_TRUST, VERSIONS_A).await;
    assert_eq!(versions.len(), 1, "{versions:?}");
    assert_eq!(versions[0]["fingerprint"], DOCUMENTED_FINGERPRINT);
    db.drop([pool]).await;
}
