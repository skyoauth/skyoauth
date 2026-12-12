//! The instance security policy's read of the admin router (S4 write router
//! open tasks (a) and (b)) on a real database, driven with
//! `tower::ServiceExt::oneshot` through the tests' fake acceptor
//! (`admin_http::test_support::with_admin_peer`): `GET
//! /admin/v1/instance-security-policy`, the bare policy object of six
//! members, the audit sink's digest in lowercase hex and its validation
//! time in whole microseconds since the Unix epoch, both `null` while unset
//! and never left out. The read
//! answers exactly the object the toggle's 200 and the approve of a toggle
//! answer, and its `revision` is the one a toggle echoes; only an instance
//! `security_admin` reads it (401 for a credential that authenticates no
//! one, then 403 for any other role, a tenant role's included); a query is
//! ignored; a missing row is the toggle's `PolicyUnavailable`, through the
//! same mapping; and no read writes anything or needs a write privilege.
//!
//! The operators, tenant and policy row are seeded with plain SQL, as the
//! owner; so are the audit sink's mirrored columns, which no route writes.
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
use skyoauth_service::{
    admin_http::{
        ADMIN_WRITE_ROUTES, AdminState, INSTANCE_SECURITY_POLICY, POLICY_READ_ROUTES, admin_router,
        test_support::with_admin_peer,
    },
    ids::test_support::SequentialIds,
    operation::Clock,
    persistence::{self, PgPool},
};
use sqlx::AssertSqlSafe;
use tower::ServiceExt;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;

const POLICY: &str = "/admin/v1/instance-security-policy";

/// Instance `security_admin`s: the readers, the toggle's requester and its
/// approver.
const KEY_SEC1: &str = "spki-sha256:sec1";
const KEY_SEC2: &str = "spki-sha256:sec2";
/// `ten_a`'s `trust_admin`.
const KEY_TRUST: &str = "spki-sha256:trust";
/// `ten_a`'s `auditor`.
const KEY_AUD: &str = "spki-sha256:aud";
/// `ten_a`'s `client_admin`.
const KEY_CLIENT: &str = "spki-sha256:client";
/// An instance `auditor`: another instance role.
const KEY_INSTANCE_AUD: &str = "spki-sha256:instance_aud";
/// An instance `security_admin` whose binding is disabled.
const KEY_BINDING_OFF: &str = "spki-sha256:binding_off";
/// A usable credential of an operator with no binding at all.
const KEY_UNBOUND: &str = "spki-sha256:unbound";
/// No credential has it.
const KEY_UNKNOWN: &str = "spki-sha256:unknown";
/// A disabled credential of an instance `security_admin`.
const KEY_OFF: &str = "spki-sha256:off";
/// The enabled credential of a disabled operator, an instance
/// `security_admin`.
const KEY_IDENTITY_OFF: &str = "spki-sha256:identity_off";

/// The keys that authenticate no one, though two of them name an instance
/// `security_admin` binding: 401 before any role is checked.
const UNAUTHENTICATED: [&str; 3] = [KEY_UNKNOWN, KEY_OFF, KEY_IDENTITY_OFF];

/// The usable keys without an enabled instance `security_admin` binding.
const FORBIDDEN: [&str; 6] = [
    KEY_TRUST,
    KEY_AUD,
    KEY_CLIENT,
    KEY_INSTANCE_AUD,
    KEY_BINDING_OFF,
    KEY_UNBOUND,
];

/// The members of the policy object, sorted.
const POLICY_MEMBERS: [&str; 6] = [
    "audit_sink_config_digest",
    "audit_sink_validated_at",
    "instance_id",
    "revision",
    "single_actor_mode",
    "widening_second_approver",
];

/// A stored audit sink digest, 32 bytes, and its lowercase hex.
const DIGEST: [u8; 32] = [
    0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
    0x00, 0x01, 0x0a, 0x0f, 0x10, 0xa0, 0xf0, 0xff, 0x7c, 0x9b, 0xc4, 0x3d, 0x5e, 0x26, 0x81, 0xb2,
];
const DIGEST_HEX: &str = "deadbeefdeadbeefdeadbeefdeadbeef00010a0f10a0f0ff7c9bc43d5e2681b2";

fn micros(micros: u64) -> i64 {
    i64::try_from(T0 + micros).unwrap()
}

/// The server's clock: `T0`.
struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_micros(T0)
    }
}

fn router(pool: &PgPool) -> Router {
    let state = AdminState::new(pool.clone(), Arc::new(FixedClock))
        .with_ids(Arc::new(SequentialIds::new()));
    admin_router(state)
}

/// The seeded database (plain SQL): the policy row when `policy` (revision
/// 1, `widening_second_approver` on, `single_actor_mode` off, no audit
/// sink), the tenant `ten_a`, and the operators of the `KEY_*` constants,
/// each with one credential and at most one binding.
async fn seeded(policy: bool) -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    if policy {
        sqlx::query(
            "INSERT INTO instance_security_policy \
               (instance_id, widening_second_approver, single_actor_mode) VALUES ($1, true, false)",
        )
        .bind(INSTANCE_ID)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO tenant (id, name, secret_namespace, status) \
         VALUES ('ten_a', 'Tenant A', 'ns_a', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (on, off, a) = ("enabled", "disabled", Some("ten_a"));
    let sec = Some(("security_admin", None, on));
    for (admin, key, identity_status, credential_status, binding) in [
        ("adm_sec1", KEY_SEC1, on, on, sec),
        ("adm_sec2", KEY_SEC2, on, on, sec),
        ("adm_trust", KEY_TRUST, on, on, Some(("trust_admin", a, on))),
        ("adm_aud", KEY_AUD, on, on, Some(("auditor", a, on))),
        (
            "adm_client",
            KEY_CLIENT,
            on,
            on,
            Some(("client_admin", a, on)),
        ),
        (
            "adm_iaud",
            KEY_INSTANCE_AUD,
            on,
            on,
            Some(("auditor", None, on)),
        ),
        (
            "adm_boff",
            KEY_BINDING_OFF,
            on,
            on,
            Some(("security_admin", None, off)),
        ),
        ("adm_unbound", KEY_UNBOUND, on, on, None),
        ("adm_off", KEY_OFF, on, off, sec),
        ("adm_ioff", KEY_IDENTITY_OFF, off, on, sec),
    ] {
        sqlx::query(
            "INSERT INTO admin_identity (id, status, created_at) \
             VALUES ($1, $2, timestamptz 'epoch' + $3 * interval '1 microsecond')",
        )
        .bind(admin)
        .bind(identity_status)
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
        if let Some((role, tenant, status)) = binding {
            sqlx::query(
                "INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(format!("rb_{admin}"))
            .bind(admin)
            .bind(role)
            .bind(tenant)
            .bind(status)
            .execute(&pool)
            .await
            .unwrap();
        }
    }
    (db, pool)
}

/// A response: its status, `Retry-After`, the body as sent and as JSON
/// (`null` for a `HEAD`'s empty body).
#[derive(Debug, Clone, PartialEq)]
struct Answer {
    status: StatusCode,
    retry_after: Option<String>,
    text: String,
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
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "application/json",
        "{uri}"
    );
    // No answer names the methods of its path, a 200 or 202 included.
    assert!(
        response.headers().get(header::ALLOW).is_none(),
        "{method} {uri}: an Allow header"
    );
    let status = response.status();
    let retry_after = (response.headers().get(header::RETRY_AFTER))
        .map(|value| value.to_str().unwrap().to_owned());
    // Only a 503 may ask for a retry.
    assert!(status == StatusCode::SERVICE_UNAVAILABLE || retry_after.is_none());
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    let body = if method == Method::HEAD {
        assert_eq!(text, "", "{uri}");
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap()
    };
    Answer {
        status,
        retry_after,
        text,
        body,
    }
}

/// `GET uri` as `key` (no peer when `None`).
async fn get(router: &Router, key: Option<&str>, uri: &str) -> Answer {
    send(router, key, Method::GET, uri, "").await
}

/// The policy as `key` reads it: 200, its six members, the bare object.
async fn read(router: &Router, key: &str) -> Value {
    let answer = get(router, Some(key), POLICY).await;
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_eq!(members(&answer.body), POLICY_MEMBERS);
    answer.body
}

async fn patch(router: &Router, key: &str, body: &Value) -> Answer {
    send(router, Some(key), Method::PATCH, POLICY, &body.to_string()).await
}

async fn post(router: &Router, key: &str, uri: &str, body: &Value) -> Answer {
    send(router, Some(key), Method::POST, uri, &body.to_string()).await
}

#[track_caller]
fn assert_error(answer: &Answer, status: StatusCode, code: &str) {
    assert_eq!(answer.status, status, "{:?}", answer.body);
    assert_eq!(answer.body, json!({ "error": code }));
}

/// The names of an object's members, sorted.
fn members(body: &Value) -> Vec<String> {
    let mut names: Vec<String> = body
        .as_object()
        .expect("an object")
        .keys()
        .cloned()
        .collect();
    names.sort();
    names
}

/// The toggle's body: `widening_second_approver` at the `revision` the
/// read gave, acknowledged.
fn toggle(widening_second_approver: bool, read: &Value) -> Value {
    json!({
        "widening_second_approver": widening_second_approver,
        "expected_revision": read["revision"],
        "acknowledge_widening": true,
    })
}

/// The applied object of a 200 `{"result":"applied",...}`.
fn applied(answer: &Answer) -> Value {
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_eq!(answer.body["result"], "applied");
    answer.body["object"].clone()
}

/// What a write would change: the operation rows, the audit events (the
/// ledger), the policy row (every column) and the bindings.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in [
        "SELECT id || ':' || outcome || ':' || revision FROM administrative_operation ORDER BY id",
        "SELECT id || ':' || action || ':' || outcome || ':' || sequence FROM audit_event \
           ORDER BY id",
        "SELECT row_to_json(instance_security_policy)::text FROM instance_security_policy",
        "SELECT id || ':' || status || ':' || revision FROM admin_role_binding ORDER BY id",
    ] {
        let found: Vec<String> = sqlx::query_scalar(statement).fetch_all(pool).await.unwrap();
        rows.push(statement.to_owned());
        rows.extend(found);
    }
    rows
}

/// The deployment's mirrored columns, set as the owner (they keep the
/// revision): `single_actor_mode`.
async fn set_single_actor_mode(pool: &PgPool, single_actor_mode: bool) {
    sqlx::query(
        "UPDATE instance_security_policy SET single_actor_mode = $1 \
         WHERE single_actor_mode <> $1",
    )
    .bind(single_actor_mode)
    .execute(pool)
    .await
    .unwrap();
}

/// The audit sink's mirrored columns, set as the owner (they keep the
/// revision): the digest's bytes and the validation time, microseconds
/// since the Unix epoch. Only when a value changes, as the row's trigger
/// wants.
async fn set_sink(pool: &PgPool, digest: Option<&[u8]>, validated_at: Option<i64>) {
    sqlx::query(
        "WITH new AS (SELECT $1::bytea AS digest, \
           timestamptz 'epoch' + $2 * interval '1 microsecond' AS validated_at) \
         UPDATE instance_security_policy SET audit_sink_config_digest = new.digest, \
           audit_sink_validated_at = new.validated_at FROM new \
         WHERE (audit_sink_config_digest, audit_sink_validated_at) \
           IS DISTINCT FROM (new.digest, new.validated_at)",
    )
    .bind(digest)
    .bind(validated_at)
    .execute(pool)
    .await
    .unwrap();
}

/// The read of the default policy, the exact bytes: six members, the sink's
/// two `null`, never left out; a query is ignored; the read writes nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_policy_read_is_the_bare_six_member_object() {
    let (db, pool) = seeded(true).await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    let answer = get(&router, Some(KEY_SEC1), POLICY).await;
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_eq!(
        answer.text,
        format!(
            "{{\"instance_id\":\"{INSTANCE_ID}\",\"widening_second_approver\":true,\
             \"single_actor_mode\":false,\"audit_sink_config_digest\":null,\
             \"audit_sink_validated_at\":null,\"revision\":1}}"
        )
    );
    // Present as `null`, not left out.
    let object = answer.body.as_object().unwrap();
    for member in ["audit_sink_config_digest", "audit_sink_validated_at"] {
        assert_eq!(object.get(member), Some(&Value::Null), "{member}");
    }
    assert_eq!(get(&router, Some(KEY_SEC2), POLICY).await, answer);
    // A query is ignored, whatever it holds.
    for query in [
        "?x=1",
        "?",
        "?limit=x",
        "?after=a%00b",
        "?revision=2&revision=3",
        "?instance_id=other",
    ] {
        let uri = format!("{POLICY}{query}");
        assert_eq!(get(&router, Some(KEY_SEC1), &uri).await, answer, "{uri}");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The read, the toggle's 200 and the approve of a toggle answer the one
/// object, member for member, with the sink's members unset and set; the
/// read's `revision` is what the toggle echoes, under the gate (202, then
/// the approve) and under `single_actor_mode` (200). The digest is the
/// stored bytes in lowercase hex (64 characters for a 32-byte digest), the
/// validation time an integer of whole microseconds since the Unix epoch; a
/// digest without a validation time reads with a `null` time.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_read_toggle_and_approve_answer_one_object() {
    let (db, pool) = seeded(true).await;
    let router = router(&pool);

    // Under the gate: the read's revision drives a pending toggle, which
    // another `security_admin` approves; the approve's object is the read.
    let first = read(&router, KEY_SEC1).await;
    let pending = patch(&router, KEY_SEC1, &toggle(false, &first)).await;
    assert_eq!(pending.status, StatusCode::ACCEPTED, "{:?}", pending.body);
    let operation = &pending.body["operation"];
    let approve = format!(
        "/admin/v1/operations/{}/approve",
        operation["id"].as_str().unwrap()
    );
    let echo = json!({
        "request_digest": operation["request_digest"],
        "expected_revision": operation["expected_revision"],
    });
    let approved = applied(&post(&router, KEY_SEC2, &approve, &echo).await);
    let second = read(&router, KEY_SEC1).await;
    assert_eq!(approved, second);
    assert_eq!(
        second,
        json!({
            "instance_id": INSTANCE_ID, "widening_second_approver": false,
            "single_actor_mode": false, "audit_sink_config_digest": null,
            "audit_sink_validated_at": null, "revision": 2,
        })
    );
    // A stale revision, the first read's, is refused.
    let stale = patch(&router, KEY_SEC1, &toggle(true, &first)).await;
    assert_error(&stale, StatusCode::CONFLICT, "stale_revision");

    // Under `single_actor_mode` (a mirrored column: the revision stays).
    set_single_actor_mode(&pool, true).await;
    let third = read(&router, KEY_SEC2).await;
    assert_eq!(third["single_actor_mode"], true);
    assert_eq!(third["revision"], 2);
    let toggled = applied(&patch(&router, KEY_SEC2, &toggle(true, &third)).await);
    assert_eq!(toggled, read(&router, KEY_SEC1).await);
    assert_eq!(toggled["revision"], 3);

    // The sink's members, set as the deployment's mirror sets them.
    let validated_at = micros(5 * 3_600_000_000 + 7);
    set_sink(&pool, Some(&DIGEST), Some(validated_at)).await;
    let sink = read(&router, KEY_SEC1).await;
    assert_eq!(
        sink,
        json!({
            "instance_id": INSTANCE_ID, "widening_second_approver": true,
            "single_actor_mode": true, "audit_sink_config_digest": DIGEST_HEX,
            "audit_sink_validated_at": validated_at, "revision": 3,
        })
    );
    assert!(sink["audit_sink_validated_at"].is_i64());
    let hex = sink["audit_sink_config_digest"].as_str().unwrap();
    assert_eq!(hex.len(), 64);
    assert!(
        hex.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "{hex}"
    );
    let toggled = applied(&patch(&router, KEY_SEC1, &toggle(false, &sink)).await);
    let after = read(&router, KEY_SEC2).await;
    assert_eq!(toggled, after);
    assert_eq!(after["audit_sink_config_digest"], DIGEST_HEX);
    assert_eq!(after["audit_sink_validated_at"], validated_at);
    assert_eq!(after["revision"], 4);

    // A digest not validated yet: the time is `null`, still present; the
    // approve's object carries the digest too.
    set_sink(&pool, Some(&DIGEST[..3]), None).await;
    set_single_actor_mode(&pool, false).await;
    let unvalidated = read(&router, KEY_SEC1).await;
    assert_eq!(unvalidated["audit_sink_config_digest"], "deadbe");
    assert_eq!(unvalidated["audit_sink_validated_at"], Value::Null);
    let pending = patch(&router, KEY_SEC1, &toggle(true, &unvalidated)).await;
    assert_eq!(pending.status, StatusCode::ACCEPTED, "{:?}", pending.body);
    let operation = &pending.body["operation"];
    let approve = format!(
        "/admin/v1/operations/{}/approve",
        operation["id"].as_str().unwrap()
    );
    let echo = json!({
        "request_digest": operation["request_digest"],
        "expected_revision": operation["expected_revision"],
    });
    let approved = applied(&post(&router, KEY_SEC2, &approve, &echo).await);
    assert_eq!(approved, read(&router, KEY_SEC1).await);
    assert_eq!(
        approved,
        json!({
            "instance_id": INSTANCE_ID, "widening_second_approver": true,
            "single_actor_mode": false, "audit_sink_config_digest": "deadbe",
            "audit_sink_validated_at": null, "revision": 5,
        })
    );
    db.drop([pool]).await;
}

/// The column's range check (migration `0007`) keeps every stored
/// validation time within an `i64` of microseconds, so no stored row makes
/// the object's 500 (`RegistryError::UnreadableTimestamp`, the objects'
/// unit tests): the column's two bounds read, from the `GET` and from a
/// toggle's 200 under `single_actor_mode`, as exact integers, and one
/// microsecond past the upper bound is refused by the database.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_columns_bounds_read_as_whole_microseconds() {
    let (db, pool) = seeded(true).await;
    let router = router(&pool);
    set_single_actor_mode(&pool, true).await;
    let set = |at: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "UPDATE instance_security_policy SET audit_sink_config_digest = $1, \
                   audit_sink_validated_at = $2::text::timestamptz",
            )
            .bind(&DIGEST[..])
            .bind(at)
            .execute(&pool)
            .await
        }
    };
    set("294247-01-10 04:00:54.775806+00").await.unwrap();
    let upper = read(&router, KEY_SEC1).await;
    assert_eq!(upper["audit_sink_validated_at"], json!(i64::MAX - 1));
    let toggled = applied(&patch(&router, KEY_SEC1, &toggle(false, &upper)).await);
    assert_eq!(toggled["audit_sink_validated_at"], json!(i64::MAX - 1));
    assert_eq!(toggled, read(&router, KEY_SEC1).await);
    set("4714-11-24 00:00:00+00 BC").await.unwrap();
    assert_eq!(
        read(&router, KEY_SEC1).await["audit_sink_validated_at"],
        json!(-210_866_803_200_000_000_i64)
    );
    let before = snapshot(&pool).await;
    set("294247-01-10 04:00:54.775807+00").await.unwrap_err();
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// Only an instance `security_admin` reads the policy: without a peer, and
/// with a credential that authenticates no one (unknown, disabled, of a
/// disabled operator, though both of these hold the role), 401; with a
/// usable credential without an enabled instance `security_admin` binding
/// (a tenant's `trust_admin`, `auditor` or `client_admin`, an instance
/// `auditor`, a disabled `security_admin` binding, no binding at all),
/// 403, the same bytes each time. There is no 404. A `HEAD` is the
/// router's fallback (401 without a peer, 404 with one). A store that
/// cannot be reached is 503 without `Retry-After`. Nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_policy_read_is_an_instance_security_admins() {
    let (db, pool) = seeded(true).await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    for uri in [POLICY.to_owned(), format!("{POLICY}?x=1")] {
        let unauthenticated = get(&router, None, &uri).await;
        assert_error(
            &unauthenticated,
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
        );
        for key in UNAUTHENTICATED {
            assert_eq!(
                get(&router, Some(key), &uri).await,
                unauthenticated,
                "{key}"
            );
        }
        let forbidden = get(&router, Some(KEY_TRUST), &uri).await;
        assert_error(&forbidden, StatusCode::FORBIDDEN, "forbidden");
        for key in FORBIDDEN {
            assert_eq!(get(&router, Some(key), &uri).await, forbidden, "{key}");
        }
        for key in [KEY_SEC1, KEY_SEC2] {
            assert_eq!(get(&router, Some(key), &uri).await.status, StatusCode::OK);
        }
    }
    let head = send(&router, None, Method::HEAD, POLICY, "").await;
    assert_eq!(head.status, StatusCode::UNAUTHORIZED);
    for key in [KEY_SEC1, KEY_TRUST, KEY_UNKNOWN] {
        let head = send(&router, Some(key), Method::HEAD, POLICY, "").await;
        assert_eq!(head.status, StatusCode::NOT_FOUND, "{key}");
    }
    // A role binding enabled later counts; disabled again, it does not.
    sqlx::query(
        "UPDATE admin_role_binding SET status = 'enabled', revision = revision + 1 \
         WHERE id = 'rb_adm_boff'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        get(&router, Some(KEY_BINDING_OFF), POLICY).await,
        get(&router, Some(KEY_SEC1), POLICY).await
    );
    sqlx::query(
        "UPDATE admin_role_binding SET status = 'disabled', revision = revision + 1 \
         WHERE id = 'rb_adm_boff'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_error(
        &get(&router, Some(KEY_BINDING_OFF), POLICY).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    let after = snapshot(&pool).await;
    // Only the two binding updates above changed a row.
    assert_eq!(before.len(), after.len());
    assert_eq!(before.iter().zip(&after).filter(|(b, a)| b != a).count(), 1);

    // The store cannot be reached: 503 without `Retry-After`.
    let closed = db.pool().await;
    let unreachable = crate::router(&closed);
    closed.close().await;
    let answer = get(&unreachable, Some(KEY_SEC1), POLICY).await;
    assert_error(&answer, StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable");
    assert_eq!(answer.retry_after, None);
    db.drop([pool]).await;
}

/// Before the policy row exists (no bootstrap has inserted it), the read
/// answers what the toggle answers, through the same mapping: the
/// toggle's `PolicyUnavailable`, 503 `auth_unavailable` with
/// `Retry-After: 1`, after the 401 and the 403 (never a 404).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_missing_policy_row_is_the_toggles_policy_unavailable() {
    let (db, pool) = seeded(false).await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    let read = get(&router, Some(KEY_SEC1), POLICY).await;
    assert_error(&read, StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable");
    assert_eq!(read.retry_after.as_deref(), Some("1"));
    let body = json!({"widening_second_approver": true, "expected_revision": 1});
    let toggled = patch(&router, KEY_SEC1, &body).await;
    assert_eq!(toggled, read);
    for key in UNAUTHENTICATED {
        assert_error(
            &get(&router, Some(key), POLICY).await,
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
        );
    }
    for key in FORBIDDEN {
        assert_error(
            &get(&router, Some(key), POLICY).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The read writes nothing and needs no write privilege: with every
/// `INSERT`, `UPDATE`, `DELETE` and `TRUNCATE` of the runtime role revoked
/// (so that the database refuses any write as that role, as the control
/// shows), the read as that role answers exactly what it answers as the
/// owner: the policy (its sink members set and unset), a 403 and a 401.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_policy_read_needs_no_write_privilege() {
    let (mut db, pool) = seeded(true).await;
    let router = router(&pool);
    let runtime = db.runtime_pool().await;
    let role = db.runtime_role_name();
    // The name is the test database's: digits, letters and underscores.
    sqlx::raw_sql(AssertSqlSafe(format!(
        "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA public FROM {role};"
    )))
    .execute(&pool)
    .await
    .unwrap();
    // The control: a write as the runtime role is refused.
    let refused = sqlx::query("UPDATE instance_security_policy SET single_actor_mode = true")
        .execute(&runtime)
        .await
        .unwrap_err();
    let code = refused.as_database_error().and_then(|err| err.code());
    assert_eq!(code.as_deref(), Some("42501"), "{refused}");

    let as_runtime = crate::router(&runtime);
    for sink in [None, Some(micros(1))] {
        set_sink(&pool, sink.map(|_| &DIGEST[..]), sink).await;
        let before = snapshot(&pool).await;
        for key in [KEY_SEC1, KEY_TRUST, KEY_UNKNOWN] {
            let owner = get(&router, Some(key), POLICY).await;
            assert_eq!(get(&as_runtime, Some(key), POLICY).await, owner, "{key}");
        }
        let policy = read(&as_runtime, KEY_SEC2).await;
        let digest = sink.map(|_| DIGEST_HEX);
        assert_eq!(policy["audit_sink_config_digest"], json!(digest));
        assert_eq!(snapshot(&pool).await, before);
    }
    db.drop([pool, runtime]).await;
}

/// The read is served on the toggle's own path, its one route.
#[test]
fn the_read_is_on_the_toggles_path() {
    assert_eq!(POLICY_READ_ROUTES, [INSTANCE_SECURITY_POLICY]);
    assert_eq!(INSTANCE_SECURITY_POLICY, POLICY);
    assert!(
        ADMIN_WRITE_ROUTES
            .iter()
            .any(|(method, route)| *method == Method::PATCH && *route == POLICY)
    );
}
