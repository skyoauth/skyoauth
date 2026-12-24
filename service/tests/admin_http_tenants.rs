//! The tenant routes of the admin router (S10a-5, S10a-6) on a real
//! database, driven with `tower::ServiceExt::oneshot` through the tests'
//! fake acceptor (`admin_http::test_support::with_admin_peer`): the create
//! (201, its ID and `secret_namespace` generated, never a body member;
//! `tenant.create`; a create refused for its role taking neither); the
//! page of tenants
//! (`next` and the 1 MiB page budget included, disabled ones listed) and
//! the read of one (the tenant read class: an instance `security_admin` and
//! every tenant role of the tenant, a binding on a disabled tenant
//! counting; 404 for a tenant that does not exist to an instance
//! `security_admin` only); the full replace and the short disable (200),
//! a rename of a disabled tenant (409 `tenant_disabled`), a stale
//! `expected_revision` (409 `stale_revision`), a missing tenant (404,
//! after the caller's role, before the revision); the policy's two mirrors
//! in every answer (503 without the policy row); a stored creation time no
//! read can render (500); the request checks and the database check (400)
//! and the credential and role checks (401, 403), each refusal writing
//! nothing; and the audit chain intact after the writes.
//!
//! The operators, tenants and policy row are seeded with plain SQL.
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
    admin_http::{AdminState, admin_router, test_support::with_admin_peer},
    ids::{IdKind, test_support::SequentialIds},
    operation::Clock,
    persistence::{
        self, PgPool,
        registry::{AuditActor, ChainVerdict, verify_audit_chain},
    },
};
use tower::ServiceExt;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;

/// An instance `security_admin` (`adm_sec1`).
const KEY_SEC1: &str = "spki-sha256:sec1";
/// An instance `auditor` (`adm_aud`).
const KEY_AUD: &str = "spki-sha256:aud";
/// `ten_a`'s `trust_admin` (`adm_trust`).
const KEY_TRUST: &str = "spki-sha256:trust";
/// `ten_a`'s `client_admin` (`adm_client`).
const KEY_CLIENT: &str = "spki-sha256:client";
/// `ten_a`'s `provider_admin` (`adm_provider`).
const KEY_PROVIDER: &str = "spki-sha256:provider";
/// `ten_a`'s `auditor` (`adm_tenant_aud`).
const KEY_TENANT_AUD: &str = "spki-sha256:tenant-aud";
/// The disabled tenant `ten_b`'s `trust_admin` (`adm_b`).
const KEY_B: &str = "spki-sha256:b";
/// No credential has it.
const KEY_UNKNOWN: &str = "spki-sha256:unknown";
/// The disabled credential of an instance `security_admin` (`adm_off`).
const KEY_OFF: &str = "spki-sha256:off";

/// Every tenant role of `ten_a`.
const TENANT_A_ROLES: [&str; 4] = [KEY_TRUST, KEY_CLIENT, KEY_PROVIDER, KEY_TENANT_AUD];

const ANCHOR: &str = "deployment/operator-ca";

const TENANTS: &str = "/admin/v1/tenants";

/// The server's clock: one hour after `T0`.
struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_micros(T0 + 3_600_000_000)
    }
}

fn router(pool: &PgPool) -> Router {
    let state = AdminState::new(pool.clone(), Arc::new(FixedClock))
        .with_ids(Arc::new(SequentialIds::new()));
    admin_router(state)
}

fn tenant_uri(id: &str) -> String {
    format!("{TENANTS}/{id}")
}

/// The seeded creation time of a tenant: `T0` plus `offset` microseconds.
fn created(offset: u64) -> u64 {
    T0 + offset
}

/// The tenant object `id`, as every route answers it with the seeded
/// policy (`single_actor_mode` off, `widening_second_approver` on).
fn tenant(
    (id, name, secret_namespace): (&str, &str, &str),
    (status, created_at, revision): (&str, u64, i64),
) -> Value {
    json!({
        "id": id, "name": name, "secret_namespace": secret_namespace, "status": status,
        "created_at": created_at, "revision": revision, "single_actor_mode": false,
        "widening_second_approver": true,
    })
}

/// A full replace body at `expected_revision`.
fn update_body(name: &str, status: &str, expected_revision: i64) -> Value {
    json!({ "name": name, "status": status, "expected_revision": expected_revision })
}

/// The short disable at `expected_revision`.
fn short_disable(expected_revision: i64) -> Value {
    json!({ "status": "disabled", "expected_revision": expected_revision })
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

fn members(value: &Value) -> BTreeSet<String> {
    value.as_object().unwrap().keys().cloned().collect()
}

fn names(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

/// Inserts the enabled operator `admin` with the credential `crd_<admin>`
/// of `key` (`credential_status`) and the enabled binding `rb_<admin>` of
/// `role` (of `tenant`, or the instance's).
async fn insert_operator(
    pool: &PgPool,
    (admin, key, credential_status): (&str, &str, &str),
    (role, tenant): (&str, Option<&str>),
) {
    sqlx::query(
        "INSERT INTO admin_identity (id, status, created_at) \
         VALUES ($1, 'enabled', timestamptz 'epoch' + $2 * interval '1 microsecond')",
    )
    .bind(admin)
    .bind(i64::try_from(T0).unwrap())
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
    .bind(format!("rb_{admin}"))
    .bind(admin)
    .bind(role)
    .bind(tenant)
    .execute(pool)
    .await
    .unwrap();
}

/// Inserts the tenant `id` with `name`, `secret_namespace`, `status` and
/// the creation time `created_at` (microseconds), at revision 1.
async fn insert_tenant(
    pool: &PgPool,
    (id, name, secret_namespace): (&str, &str, &str),
    (status, created_at): (&str, u64),
) {
    sqlx::query(
        "INSERT INTO tenant (id, name, secret_namespace, status, created_at) \
         VALUES ($1, $2, $3, $4, timestamptz 'epoch' + $5 * interval '1 microsecond')",
    )
    .bind(id)
    .bind(name)
    .bind(secret_namespace)
    .bind(status)
    .bind(i64::try_from(created_at).unwrap())
    .execute(pool)
    .await
    .unwrap();
}

/// The seeded tenants: `ten_Z` (enabled; byte-wise before the lowercase
/// IDs), `ten_a` (enabled), `ten_b` (disabled) and `ten_c` (enabled), each
/// at revision 1.
const SEEDED: [(&str, &str, &str, &str, u64); 4] = [
    ("ten_Z", "Zed", "ns_Z", "enabled", 4),
    ("ten_a", "Tenant A", "ns_a", "enabled", 1),
    ("ten_b", "Tenant B", "ns_b", "disabled", 2),
    ("ten_c", "Tenant C", "ns_c", "enabled", 3),
];

/// The seeded database (plain SQL): the policy row (`single_actor_mode`
/// off, `widening_second_approver` on), the [`SEEDED`] tenants and the
/// operators of the `KEY_*` constants, each with one credential and one
/// binding.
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
    for (id, name, namespace, status, offset) in SEEDED {
        insert_tenant(&pool, (id, name, namespace), (status, created(offset))).await;
    }
    let on = "enabled";
    for (admin, key, credential_status, role, tenant) in [
        ("adm_sec1", KEY_SEC1, on, "security_admin", None),
        ("adm_aud", KEY_AUD, on, "auditor", None),
        ("adm_trust", KEY_TRUST, on, "trust_admin", Some("ten_a")),
        ("adm_client", KEY_CLIENT, on, "client_admin", Some("ten_a")),
        (
            "adm_provider",
            KEY_PROVIDER,
            on,
            "provider_admin",
            Some("ten_a"),
        ),
        (
            "adm_tenant_aud",
            KEY_TENANT_AUD,
            on,
            "auditor",
            Some("ten_a"),
        ),
        ("adm_b", KEY_B, on, "trust_admin", Some("ten_b")),
        ("adm_off", KEY_OFF, "disabled", "security_admin", None),
    ] {
        insert_operator(&pool, (admin, key, credential_status), (role, tenant)).await;
    }
    (db, pool)
}

/// The seeded tenants, as the routes answer them.
fn seeded_objects() -> Vec<Value> {
    SEEDED
        .iter()
        .map(|(id, name, namespace, status, offset)| {
            tenant((id, name, namespace), (status, created(*offset), 1))
        })
        .collect()
}

/// A response: its status, its `Retry-After`, its body's length and its
/// JSON body.
#[derive(Debug)]
struct Answer {
    status: StatusCode,
    retry_after: Option<String>,
    length: usize,
    body: Value,
}

/// `body` sent by `key` (no peer when `None`) to `method uri` with the
/// `Content-Type` `content_type`.
async fn send_typed(
    router: &Router,
    key: Option<&str>,
    (method, uri): (Method, &str),
    content_type: &str,
    body: &str,
) -> Answer {
    let mut request = Request::builder()
        .method(&method)
        .uri(uri)
        .header(header::CONTENT_TYPE, content_type)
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
    let retry_after = response
        .headers()
        .get(header::RETRY_AFTER)
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = to_bytes(response.into_body(), 8 << 20).await.unwrap();
    Answer {
        status,
        retry_after,
        length: bytes.len(),
        body: serde_json::from_slice(&bytes).unwrap(),
    }
}

async fn send(router: &Router, key: Option<&str>, method: Method, uri: &str, body: &str) -> Answer {
    send_typed(router, key, (method, uri), "application/json", body).await
}

async fn get(router: &Router, key: &str, uri: &str) -> Answer {
    send(router, Some(key), Method::GET, uri, "").await
}

async fn patch(router: &Router, key: &str, uri: &str, body: &Value) -> Answer {
    send(router, Some(key), Method::PATCH, uri, &body.to_string()).await
}

/// A create body.
fn create_body(name: &str, status: &str) -> Value {
    json!({ "name": name, "status": status })
}

/// `body` posted by `key` to the tenant collection.
async fn post(router: &Router, key: &str, body: &Value) -> Answer {
    send(router, Some(key), Method::POST, TENANTS, &body.to_string()).await
}

/// The object of a create's body, which must be 201 and exactly
/// `{"result":"applied","object":...}`.
#[track_caller]
fn created_object(answer: &Answer) -> Value {
    assert_status(answer, StatusCode::CREATED);
    assert_eq!(members(&answer.body), names(&["result", "object"]));
    assert_eq!(answer.body["result"], "applied");
    answer.body["object"].clone()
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
fn applied(answer: &Answer) -> Value {
    assert_status(answer, StatusCode::OK);
    assert_eq!(members(&answer.body), names(&["result", "object"]));
    assert_eq!(answer.body["result"], "applied");
    answer.body["object"].clone()
}

/// Every row a tenant route may write, as text: the events and the
/// tenants.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in [
        "SELECT id || ':' || action || ':' || object_id || ':' || outcome || ':' \
           || coalesce(previous_revision::text, '-') || ':' || new_revision \
         FROM audit_event ORDER BY sequence",
        "SELECT id || ':' || name || ':' || secret_namespace || ':' || status || ':' \
           || created_at::text || ':' || revision FROM tenant ORDER BY id",
    ] {
        let found: Vec<String> = sqlx::query_scalar(statement).fetch_all(pool).await.unwrap();
        rows.push(statement.to_owned());
        rows.extend(found);
    }
    rows
}

/// An audit event's `(action, object_id, previous_revision,
/// new_revision)`.
type Event = (String, String, Option<i64>, Option<i64>);

fn event(action: &str, object_id: &str, previous: Option<i64>, new: i64) -> Event {
    (action.to_owned(), object_id.to_owned(), previous, Some(new))
}

/// Every audit event, in order.
async fn events(pool: &PgPool) -> Vec<Event> {
    sqlx::query_as(
        "SELECT action, object_id, previous_revision, new_revision FROM audit_event \
         ORDER BY sequence",
    )
    .fetch_all(pool)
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

/// `GET uri` as `key`: 200 and the bare object, whatever the query (one
/// is ignored).
async fn read_as(router: &Router, key: &str, uri: &str) -> Value {
    let answer = get(router, key, uri).await;
    assert_status(&answer, StatusCode::OK);
    for query in ["limit=x", "after=a%00b&x=1"] {
        let again = get(router, key, &format!("{uri}?{query}")).await;
        assert_status(&again, StatusCode::OK);
        assert_eq!(again.body, answer.body, "{uri}?{query}");
    }
    answer.body
}

async fn read_one(router: &Router, uri: &str) -> Value {
    read_as(router, KEY_SEC1, uri).await
}

/// The page of `TENANTS?query`, read by `KEY_SEC1`: the IDs it lists, its
/// `next` and its body's length.
async fn page(router: &Router, query: &str) -> (Vec<String>, Value, usize) {
    let answer = get(router, KEY_SEC1, &format!("{TENANTS}?{query}")).await;
    assert_status(&answer, StatusCode::OK);
    assert_eq!(members(&answer.body), names(&["tenants", "next"]));
    let ids = answer.body["tenants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tenant| tenant["id"].as_str().unwrap().to_owned())
        .collect();
    (ids, answer.body["next"].clone(), answer.length)
}

fn ids(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|id| (*id).to_owned()).collect()
}

/// The page by ID byte-wise, disabled ones included, its `next` the last
/// ID exactly when one follows (a full last page has `null`), each element
/// the single read's object; the list is an instance `security_admin`'s
/// only (403 otherwise, an instance `auditor` and every tenant role
/// included; 401 without a usable credential); a bad query is 400. No read
/// writes anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_list_pages_every_tenant() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;

    let objects = seeded_objects();
    let all = get(&router, KEY_SEC1, TENANTS).await;
    assert_status(&all, StatusCode::OK);
    assert_eq!(all.body, json!({"tenants": objects.clone(), "next": null}));
    // The members in the contract's order, as written.
    let first = get(&router, KEY_SEC1, &format!("{TENANTS}?limit=1&after=ten_Z")).await;
    let expected = concat!(
        r#"{"tenants":[{"id":"ten_a","name":"Tenant A","secret_namespace":"ns_a","#,
        r#""status":"enabled","created_at":1790000000123457,"revision":1,"#,
        r#""single_actor_mode":false,"widening_second_approver":true}],"next":"ten_a"}"#
    );
    assert_eq!(first.length, expected.len());
    assert_eq!(first.body, serde_json::from_str::<Value>(expected).unwrap());

    let (listed, next, _) = page(&router, "limit=2").await;
    assert_eq!((listed, next), (ids(&["ten_Z", "ten_a"]), json!("ten_a")));
    let (listed, next, _) = page(&router, "limit=2&after=ten_a").await;
    assert_eq!((listed, next), (ids(&["ten_b", "ten_c"]), Value::Null));
    let (listed, next, _) = page(&router, "limit=4").await;
    assert_eq!((listed.len(), next), (4, Value::Null));
    let (listed, next, _) = page(&router, "after=ten_c").await;
    assert_eq!((listed, next), (Vec::<String>::new(), Value::Null));
    // `after` need not be an ID that exists.
    let (listed, next, _) = page(&router, "limit=1&after=ten_aa").await;
    assert_eq!((listed, next), (ids(&["ten_b"]), json!("ten_b")));
    // A limit of 0 is 1, and one over the most is the most.
    let (listed, next, _) = page(&router, "limit=0").await;
    assert_eq!((listed, next), (ids(&["ten_Z"]), json!("ten_Z")));
    let (listed, next, _) = page(&router, "limit=501").await;
    assert_eq!((listed.len(), next), (4, Value::Null));

    for element in &objects {
        let id = element["id"].as_str().unwrap();
        assert_eq!(&read_one(&router, &tenant_uri(id)).await, element);
    }

    for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
        let answer = send(&router, key, Method::GET, TENANTS, "").await;
        assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    for key in [KEY_AUD, KEY_B].into_iter().chain(TENANT_A_ROLES) {
        let answer = get(&router, key, TENANTS).await;
        assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
    }
    for query in [
        "limit=x",
        "limit=-1",
        "after=a%00b",
        // Not UTF-8 once decoded: never read as the cursor U+FFFD.
        "after=%FF",
        "after=a%C3",
        "%FF=1",
        "x=1",
        "limit=1&limit=2",
    ] {
        let answer = get(&router, KEY_SEC1, &format!("{TENANTS}?{query}")).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    // U+FFFD sent as itself is a cursor like any other: byte-wise after
    // every seeded ID, so its page is empty.
    let (listed, next, _) = page(&router, "after=%EF%BF%BD").await;
    assert_eq!((listed, next), (Vec::<String>::new(), Value::Null));
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The tenant read class: an instance `security_admin` reads every tenant
/// (404 for one that does not exist); each tenant role of `ten_a` reads
/// `ten_a`, and the `trust_admin` of the disabled `ten_b` reads `ten_b`
/// (a binding on a disabled tenant counts); a tenant role of another
/// tenant, an instance `auditor` and a disabled binding are 403, for a
/// tenant that does not exist too (the bindings are looked up before any
/// row is read); a credential that authenticates no one is 401; a NUL in
/// the path is 400. No read writes anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_tenant_read_class_reads_one_tenant() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    let objects = seeded_objects();
    let (a, b) = (tenant_uri("ten_a"), tenant_uri("ten_b"));
    let none = tenant_uri("ten_none");

    for key in TENANT_A_ROLES {
        assert_eq!(read_as(&router, key, &a).await, objects[1], "{key}");
    }
    assert_eq!(read_as(&router, KEY_B, &b).await, objects[2]);
    assert_eq!(read_one(&router, &b).await, objects[2]);
    assert_error(
        &get(&router, KEY_SEC1, &none).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );

    for key in TENANT_A_ROLES {
        for uri in [&b, &tenant_uri("ten_c"), &tenant_uri("ten_Z"), &none] {
            let answer = get(&router, key, uri).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
    }
    for uri in [&a, &tenant_uri("ten_c"), &none] {
        let answer = get(&router, KEY_B, uri).await;
        assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
    }
    for uri in [&a, &b, &none] {
        let answer = get(&router, KEY_AUD, uri).await;
        assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            let answer = send(&router, key, Method::GET, uri, "").await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
    }
    for key in [KEY_SEC1, KEY_TRUST] {
        let answer = get(&router, key, &tenant_uri("ten%00a")).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(snapshot(&pool).await, before);

    // A disabled binding does not count.
    sqlx::query(
        "UPDATE admin_role_binding SET status = 'disabled', revision = revision + 1 \
         WHERE id = 'rb_adm_client'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let answer = get(&router, KEY_CLIENT, &a).await;
    assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
    assert_eq!(read_as(&router, KEY_TRUST, &a).await, objects[1]);
    db.drop([pool]).await;
}

/// Every answer of a tenant carries the policy row's two mirrors as they
/// are now: the list's, the read's and a write's (an update's and a
/// create's); without the policy row, each is 503 `auth_unavailable` with
/// `Retry-After: 1` (never 404), and the write writes nothing (a create's
/// row is rolled back).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_answer_carries_the_policy_mirrors() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = tenant_uri("ten_a");
    // `single_actor_mode` is a mirrored column (the revision kept),
    // `widening_second_approver` the operator's (the revision advanced).
    for statement in [
        "UPDATE instance_security_policy SET single_actor_mode = true",
        "UPDATE instance_security_policy SET widening_second_approver = false, \
           revision = revision + 1",
    ] {
        sqlx::query(statement).execute(&pool).await.unwrap();
    }
    let flipped = |object: &Value| {
        with(
            with(object.clone(), "single_actor_mode", json!(true)),
            "widening_second_approver",
            json!(false),
        )
    };
    let objects = seeded_objects();
    let expected: Vec<Value> = objects.iter().map(flipped).collect();
    let all = get(&router, KEY_SEC1, TENANTS).await;
    assert_eq!(all.body, json!({"tenants": expected, "next": null}));
    assert_eq!(read_one(&router, &a).await, flipped(&objects[1]));
    assert_eq!(read_as(&router, KEY_TRUST, &a).await, flipped(&objects[1]));
    let object = applied(&patch(&router, KEY_SEC1, &a, &short_disable(1)).await);
    let disabled = with(objects[1].clone(), "status", json!("disabled"));
    assert_eq!(object, flipped(&with(disabled, "revision", json!(2))));
    let body = create_body("Tenant D", "enabled");
    let object = created_object(&post(&router, KEY_SEC1, &body).await);
    let created_at = object["created_at"].as_u64().unwrap();
    let ids = (FIRST_ID, "Tenant D", FIRST_NAMESPACE);
    assert_eq!(object, flipped(&tenant(ids, ("enabled", created_at, 1))));

    // No policy row (a state bootstrap never leaves; written by hand).
    sqlx::raw_sql(
        "ALTER TABLE instance_security_policy \
           DISABLE TRIGGER instance_security_policy_no_delete; \
         DELETE FROM instance_security_policy",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = snapshot(&pool).await;
    let enable = update_body("Tenant A", "enabled", 2);
    for answer in [
        get(&router, KEY_SEC1, TENANTS).await,
        get(&router, KEY_SEC1, &format!("{TENANTS}?after=ten_c")).await,
        get(&router, KEY_SEC1, &a).await,
        get(&router, KEY_TRUST, &a).await,
        patch(&router, KEY_SEC1, &a, &short_disable(2)).await,
        patch(&router, KEY_SEC1, &a, &enable).await,
        post(&router, KEY_SEC1, &create_body("Tenant E", "enabled")).await,
    ] {
        assert_error(&answer, StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable");
        assert_eq!(answer.retry_after.as_deref(), Some("1"));
    }
    // The tenant is still read first: a missing one is 404.
    let answer = get(&router, KEY_SEC1, &tenant_uri("ten_none")).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    // So are the role and the tenant of a write: 403, then 404.
    let answer = patch(&router, KEY_AUD, &a, &short_disable(2)).await;
    assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
    let answer = post(&router, KEY_AUD, &create_body("Tenant E", "enabled")).await;
    assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
    let missing = tenant_uri("ten_none");
    let answer = patch(&router, KEY_SEC1, &missing, &short_disable(2)).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// A stored creation time outside the range an `i64` of microseconds holds
/// (written with the `0007` range check dropped) is 500 `server_error` on
/// every route that answers the tenant: its read, every page that holds
/// it, and both writes, which write nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_unreadable_creation_time_is_a_server_error() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    sqlx::raw_sql(
        "ALTER TABLE tenant DROP CONSTRAINT tenant_created_at_range_check; \
         INSERT INTO tenant (id, name, secret_namespace, status, created_at) \
           VALUES ('ten_d', 'Tenant D', 'ns_d', 'enabled', 'infinity')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let d = tenant_uri("ten_d");
    let before = snapshot(&pool).await;
    let disable = update_body("Tenant D", "disabled", 1);
    for answer in [
        get(&router, KEY_SEC1, &d).await,
        get(&router, KEY_SEC1, TENANTS).await,
        get(&router, KEY_SEC1, &format!("{TENANTS}?after=ten_c")).await,
        patch(&router, KEY_SEC1, &d, &short_disable(1)).await,
        patch(&router, KEY_SEC1, &d, &disable).await,
    ] {
        assert_error(&answer, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    }
    // A page without it still answers.
    let (listed, next, _) = page(&router, "limit=4").await;
    assert_eq!((listed.len(), next), (4, json!("ten_c")));
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The full replace writes the name and the status (200, revision + 1,
/// `tenant.update`; `.enable` or `.disable` when only the status changes);
/// in a disabled tenant it applies only with the stored name (an enable, a
/// disable or no change), and a rename is 409 `tenant_disabled`, after the
/// revision (a stale rename is `stale_revision`); the short disable writes
/// `status` and the revision alone (`tenant.disable`), on a disabled tenant
/// too. A stale revision is 409 `stale_revision`; a missing tenant 404,
/// before its revision and its values. The ID, `secret_namespace` and
/// `created_at` never change.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_update_replaces_and_the_short_disable_writes_the_status_alone() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = tenant_uri("ten_a");
    let stored = |name: &str, status: &str, revision: i64| {
        tenant(("ten_a", name, "ns_a"), (status, created(1), revision))
    };

    let body = update_body("Renamed", "enabled", 1);
    let object = applied(&patch(&router, KEY_SEC1, &a, &body).await);
    assert_eq!(object, stored("Renamed", "enabled", 2));
    assert_eq!(read_one(&router, &a).await, object);

    // A status-only full replace: the disable.
    let body = update_body("Renamed", "disabled", 2);
    let object = applied(&patch(&router, KEY_SEC1, &a, &body).await);
    assert_eq!(object, stored("Renamed", "disabled", 3));

    // In the disabled tenant: a rename is refused, enabled or not, and a
    // stale one is `stale_revision`.
    let before = snapshot(&pool).await;
    for status in ["disabled", "enabled"] {
        let answer = patch(&router, KEY_SEC1, &a, &update_body("Other", status, 3)).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
        let answer = patch(&router, KEY_SEC1, &a, &update_body("Other", status, 2)).await;
        assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
    }
    // An empty name is a rename too.
    let answer = patch(&router, KEY_SEC1, &a, &update_body("", "enabled", 3)).await;
    assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
    assert_eq!(snapshot(&pool).await, before);

    // The stored name kept: no change applies (`tenant.update`), then the
    // enable.
    let body = update_body("Renamed", "disabled", 3);
    let object = applied(&patch(&router, KEY_SEC1, &a, &body).await);
    assert_eq!(object, stored("Renamed", "disabled", 4));
    let body = update_body("Renamed", "enabled", 4);
    let object = applied(&patch(&router, KEY_SEC1, &a, &body).await);
    assert_eq!(object, stored("Renamed", "enabled", 5));

    // The short disable: the status and the revision, nothing else; again,
    // on the disabled tenant.
    let object = applied(&patch(&router, KEY_SEC1, &a, &short_disable(5)).await);
    assert_eq!(object, stored("Renamed", "disabled", 6));
    let object = applied(&patch(&router, KEY_SEC1, &a, &short_disable(6)).await);
    assert_eq!(object, stored("Renamed", "disabled", 7));
    assert_eq!(read_one(&router, &a).await, object);
    // The disabled tenant's own roles still read it.
    assert_eq!(read_as(&router, KEY_TRUST, &a).await, object);

    assert_eq!(
        events(&pool).await,
        [
            event("tenant.update", "ten_a", Some(1), 2),
            event("tenant.disable", "ten_a", Some(2), 3),
            event("tenant.update", "ten_a", Some(3), 4),
            event("tenant.enable", "ten_a", Some(4), 5),
            event("tenant.disable", "ten_a", Some(5), 6),
            event("tenant.disable", "ten_a", Some(6), 7),
        ]
    );

    // A moved revision, either way; a missing tenant is 404 whatever its
    // body's revision and values; an empty name is the database's 400.
    let before = snapshot(&pool).await;
    for revision in [6, 8, 1] {
        for body in [
            update_body("Renamed", "disabled", revision),
            short_disable(revision),
        ] {
            let answer = patch(&router, KEY_SEC1, &a, &body).await;
            assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
        }
    }
    let none = tenant_uri("ten_none");
    for body in [
        update_body("x", "enabled", 1),
        short_disable(1),
        update_body("x", "disabled", 9),
        update_body("", "enabled", 1),
    ] {
        let answer = patch(&router, KEY_SEC1, &none, &body).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    let c = tenant_uri("ten_c");
    let answer = patch(&router, KEY_SEC1, &c, &update_body("", "enabled", 1)).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The first tenant ID and the first secret namespace of the router's
/// generator (`SequentialIds` with seed 0).
const FIRST_ID: &str = "ten_00000000000000000000000001";
const FIRST_NAMESPACE: &str = "tns-00000000000000000000000001";

/// Whether `value` is a DNS-1123 label: 1 to 63 characters of
/// `[a-z0-9-]`, beginning and ending with a letter or a digit.
fn is_dns_1123_label(value: &str) -> bool {
    let alphanumeric = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let bytes = value.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes.iter().all(|b| alphanumeric(b) || *b == b'-')
        && bytes.first().is_some_and(alphanumeric)
        && bytes.last().is_some_and(alphanumeric)
}

/// The ID and the namespace are drawn apart, each from its own kind: with
/// the generator's namespace count ahead of its tenant count, their bodies
/// differ.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_draws_the_namespace_apart_from_the_id() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_last_count(IdKind::TenantSecretNamespace, 41);
    let state = AdminState::new(pool.clone(), Arc::new(FixedClock)).with_ids(Arc::new(ids));
    let router = admin_router(state);
    let body = create_body("Tenant D", "enabled");
    let object = created_object(&post(&router, KEY_SEC1, &body).await);
    assert_eq!(object["id"], FIRST_ID);
    assert_eq!(object["secret_namespace"], "tns-0000000000000000000000001a");
    db.drop([pool]).await;
}

/// The create, an instance `security_admin`'s: 201 with the tenant at
/// revision 1, its ID and its `secret_namespace` generated (the namespace
/// `tns-` and 26 lowercase Crockford characters, a DNS-1123 label, from the
/// router's generator), the policy's two mirrors in it, as its read and the
/// list answer it, and `tenant.create`, an instance event. A create refused
/// for its caller's role takes no ID and no namespace (the first create
/// after it gets the generator's first of each); one the database refuses
/// (an empty name, 400) has taken them and writes nothing. A disabled
/// tenant may be created, and two tenants may share a name.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_generates_the_id_and_the_secret_namespace() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    let body = create_body("Tenant D", "enabled");
    for key in [KEY_AUD, KEY_B].into_iter().chain(TENANT_A_ROLES) {
        assert_error(
            &post(&router, key, &body).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
    }
    assert_eq!(snapshot(&pool).await, before);

    let object = created_object(&post(&router, KEY_SEC1, &body).await);
    let created_at = object["created_at"].as_u64().unwrap();
    let expected = tenant(
        (FIRST_ID, "Tenant D", FIRST_NAMESPACE),
        ("enabled", created_at, 1),
    );
    assert_eq!(object, expected);
    let namespace = object["secret_namespace"].as_str().unwrap();
    assert!(is_dns_1123_label(namespace), "{namespace}");
    assert!(!is_dns_1123_label(FIRST_ID));
    assert_eq!(read_one(&router, &tenant_uri(FIRST_ID)).await, object);
    // The generated ID sorts before the seeded ones.
    let (listed, _, _) = page(&router, "").await;
    assert_eq!(listed[0], FIRST_ID);

    // The database refuses an empty name, after the generator.
    let before = snapshot(&pool).await;
    let answer = post(&router, KEY_SEC1, &create_body("", "enabled")).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(snapshot(&pool).await, before);

    // The same name again, disabled: another ID and namespace.
    let body = create_body("Tenant D", "disabled");
    let object = created_object(&post(&router, KEY_SEC1, &body).await);
    let third = ("ten_00000000000000000000000003", "Tenant D");
    let namespace = "tns-00000000000000000000000003";
    let created_at = object["created_at"].as_u64().unwrap();
    let expected = tenant((third.0, third.1, namespace), ("disabled", created_at, 1));
    assert_eq!(object, expected);
    assert_eq!(read_one(&router, &tenant_uri(third.0)).await, object);

    // The same body again is another tenant: no natural key (API-162).
    let object = created_object(&post(&router, KEY_SEC1, &body).await);
    let fourth = "ten_00000000000000000000000004";
    let namespace = "tns-00000000000000000000000004";
    let created_at = object["created_at"].as_u64().unwrap();
    let expected = tenant((fourth, "Tenant D", namespace), ("disabled", created_at, 1));
    assert_eq!(object, expected);

    assert_eq!(
        events(&pool).await,
        [
            event("tenant.create", FIRST_ID, None, 1),
            event("tenant.create", third.0, None, 1),
            event("tenant.create", fourth, None, 1),
        ]
    );
    let instance_events: Vec<(Option<String>, String)> =
        sqlx::query_as("SELECT tenant_id, actor FROM audit_event ORDER BY sequence")
            .fetch_all(&pool)
            .await
            .unwrap();
    let actor = AuditActor::Operator("adm_sec1".into()).canonical_json();
    assert_eq!(instance_events, vec![(None, actor); 3]);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Every refusal writes nothing: the request checks (an unknown, read-only
/// or repeated member, `acknowledge_widening` and the policy's two mirrors
/// included, a missing member, a wrong type, a NUL, another content type,
/// a query, a body over 64 KiB, a NUL in the path: 400), and the
/// credential and the role on every write (401, 403; a tenant role of the
/// tenant and an instance `auditor` included; a missing tenant, a stale
/// revision and a renaming write to a disabled tenant are 403 for a caller
/// without the role, never 404 or 409).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_refusal_writes_nothing() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = tenant_uri("ten_a");
    let update = update_body("Renamed", "enabled", 1);
    let changed = |name: &str, value: Value| with(update.clone(), name, value);
    let mut bad_patches = vec![
        changed("id", json!("ten_a")),
        changed("secret_namespace", json!("ns_a")),
        changed("created_at", json!(1)),
        changed("revision", json!(1)),
        changed("single_actor_mode", json!(false)),
        changed("widening_second_approver", json!(true)),
        changed("acknowledge_widening", json!(true)),
        changed("tenant_id", json!("ten_a")),
        changed("expected_revision", json!("1")),
        changed("expected_revision", json!(null)),
        changed("expected_revision", json!(1.5)),
        changed("name", json!(null)),
        changed("name", json!(1)),
        changed("name", json!("a\u{0}b")),
        changed("status", json!("paused")),
        changed("status", json!("Enabled")),
        changed("status", json!(null)),
        with(short_disable(1), "status", json!("enabled")),
        with(short_disable(1), "status", json!(null)),
        with(short_disable(1), "secret_namespace", json!("ns_a")),
        with(short_disable(1), "acknowledge_widening", json!(false)),
        with(short_disable(1), "single_actor_mode", json!(false)),
        with(short_disable(1), "expected_revision", json!(1.5)),
        json!({"status": "disabled"}),
        json!({"expected_revision": 1}),
        json!({"name": "Renamed", "expected_revision": 1}),
        json!({}),
        json!([short_disable(1)]),
        json!("x"),
    ];
    for name in ["name", "status", "expected_revision"] {
        bad_patches.push(without(update.clone(), name));
    }
    let before = snapshot(&pool).await;
    for body in &bad_patches {
        let answer = patch(&router, KEY_SEC1, &a, body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    // A repeated member, a body over its bound, another content type, a
    // query, a NUL in the path.
    let repeated = r#"{"status":"disabled","status":"disabled","expected_revision":1}"#;
    let oversized = changed("name", json!("n".repeat(64 * 1024))).to_string();
    for body in [repeated.to_owned(), oversized] {
        let answer = send(&router, Some(KEY_SEC1), Method::PATCH, &a, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let body = short_disable(1).to_string();
    for content_type in ["text/plain", "application/merge-patch+json"] {
        let request = (Method::PATCH, a.as_str());
        let answer = send_typed(&router, Some(KEY_SEC1), request, content_type, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for uri in [format!("{a}?x=1"), format!("{a}?"), tenant_uri("ten%00a")] {
        let answer = send(&router, Some(KEY_SEC1), Method::PATCH, &uri, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    // The create's: the ID and `secret_namespace` (generated), whatever
    // their form, and every other member but the two are unknown.
    let create = create_body("Tenant D", "enabled");
    let changed = |name: &str, value: Value| with(create.clone(), name, value);
    let mut bad_creates = vec![
        changed("id", json!("ten_d")),
        changed("id", json!(FIRST_ID)),
        changed("secret_namespace", json!("ns_d")),
        changed("secret_namespace", json!(FIRST_NAMESPACE)),
        changed("secret_namespace", json!(null)),
        changed("created_at", json!(1)),
        changed("revision", json!(1)),
        changed("expected_revision", json!(1)),
        changed("single_actor_mode", json!(false)),
        changed("widening_second_approver", json!(true)),
        changed("acknowledge_widening", json!(true)),
        changed("name", json!(null)),
        changed("name", json!(1)),
        changed("name", json!("a\u{0}b")),
        changed("status", json!("paused")),
        changed("status", json!("Enabled")),
        json!({}),
        json!([create.clone()]),
        json!("x"),
    ];
    for name in ["name", "status"] {
        bad_creates.push(without(create.clone(), name));
    }
    for body in &bad_creates {
        let answer = post(&router, KEY_SEC1, body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let repeated = r#"{"name":"d","name":"d","status":"enabled"}"#.to_owned();
    let oversized = changed("name", json!("n".repeat(64 * 1024))).to_string();
    for body in [repeated, oversized] {
        let answer = send(&router, Some(KEY_SEC1), Method::POST, TENANTS, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let body = create.to_string();
    let request = (Method::POST, TENANTS);
    let answer = send_typed(&router, Some(KEY_SEC1), request, "text/plain", &body).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    for uri in [format!("{TENANTS}?x=1"), format!("{TENANTS}?")] {
        let answer = send(&router, Some(KEY_SEC1), Method::POST, &uri, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(snapshot(&pool).await, before);

    // The credential and the role, on every write; a missing tenant, a
    // stale revision and a renaming write to a disabled tenant are the
    // role's 403 too.
    let b = tenant_uri("ten_b");
    let writes = [
        (a.clone(), update.clone()),
        (a.clone(), short_disable(1)),
        (a.clone(), short_disable(9)),
        (a.clone(), update_body("", "enabled", 1)),
        (b.clone(), update_body("Other", "disabled", 1)),
        (b.clone(), update_body("Tenant B", "enabled", 1)),
        (tenant_uri("ten_none"), short_disable(1)),
        (tenant_uri("ten_none"), update.clone()),
    ];
    for (uri, body) in &writes {
        let body = body.to_string();
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            let answer = send(&router, key, Method::PATCH, uri, &body).await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        for key in [KEY_AUD, KEY_B].into_iter().chain(TENANT_A_ROLES) {
            let answer = send(&router, Some(key), Method::PATCH, uri, &body).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
    }
    // The create's credential and role, an empty name (which the database
    // would refuse) included.
    for body in [create.clone(), create_body("", "disabled")] {
        let body = body.to_string();
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            let answer = send(&router, key, Method::POST, TENANTS, &body).await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        for key in [KEY_AUD, KEY_B].into_iter().chain(TENANT_A_ROLES) {
            let answer = send(&router, Some(key), Method::POST, TENANTS, &body).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
    }
    // No other method is a route: 404 with a peer.
    for (method, uri) in [
        (Method::PUT, TENANTS.to_owned()),
        (Method::DELETE, TENANTS.to_owned()),
        (Method::PATCH, TENANTS.to_owned()),
        (Method::PUT, a.clone()),
        (Method::DELETE, a.clone()),
        (Method::POST, a.clone()),
    ] {
        let answer = send(&router, Some(KEY_SEC1), method, &uri, &body).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The page is cut by its 1 MiB budget, not only by `limit`: with tenants
/// of about 400 KiB each, a page lists two, and `next` is the second's ID;
/// one of over 1 MiB is listed alone; the body of a page of two is at most
/// 1 MiB. (The big ones sort before the seeded ones, which follow them on
/// the last page.)
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_page_is_cut_by_its_byte_budget() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let big = "n".repeat(400 * 1024);
    let huge = "h".repeat(1100 * 1024);
    for (id, name) in [
        ("ten_1", big.as_str()),
        ("ten_2", big.as_str()),
        ("ten_3", big.as_str()),
        ("ten_4", huge.as_str()),
        ("ten_5", "small"),
    ] {
        let namespace = format!("ns_{id}");
        insert_tenant(&pool, (id, name, &namespace), ("enabled", T0)).await;
    }
    let (listed, next, length) = page(&router, "").await;
    assert_eq!((listed, next), (ids(&["ten_1", "ten_2"]), json!("ten_2")));
    assert!(length <= 1_048_576, "{length}");
    let (listed, next, _) = page(&router, "after=ten_2").await;
    assert_eq!((listed, next), (ids(&["ten_3"]), json!("ten_3")));
    let (listed, next, length) = page(&router, "after=ten_3").await;
    assert_eq!((listed, next), (ids(&["ten_4"]), json!("ten_4")));
    assert!(length > 1_048_576, "{length}");
    let (listed, next, _) = page(&router, "after=ten_4").await;
    let last = ids(&["ten_5", "ten_Z", "ten_a", "ten_b", "ten_c"]);
    assert_eq!((listed, next), (last, Value::Null));
    // `limit` still bounds a page the budget would fit.
    let (listed, next, _) = page(&router, "limit=1").await;
    assert_eq!((listed, next), (ids(&["ten_1"]), json!("ten_1")));
    db.drop([pool]).await;
}

/// The bytes the list's probe counts for the tenant `id`: its row as
/// PostgreSQL writes it as a JSON object (its creation time as integer
/// microseconds), and its ID as a JSON string.
async fn estimate(pool: &PgPool, id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT (octet_length(row_to_json(s)::text) \
           + octet_length(to_json(s.id)::text))::bigint \
         FROM (SELECT id, name, secret_namespace, status, \
           (extract(epoch FROM created_at) * 1000000)::bigint AS created_at_us, revision \
           FROM tenant WHERE id = $1) AS s",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The page body is measured as written, not only by the probe's estimate:
/// two tenants whose estimates total exactly 1 MiB are both fetched, their
/// page would be longer (the envelope, the policy's mirrors and `next`), so
/// one is listed, with `next`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_fetched_row_the_written_page_does_not_fit_is_left_out() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let first = 500_000;
    let name = "n".repeat(first);
    insert_tenant(&pool, ("ten_1", &name, "ns_1"), ("enabled", T0)).await;
    // The second row differs from the first only in the digit of its ID
    // and namespace and in its name's length.
    let size = usize::try_from(estimate(&pool, "ten_1").await).unwrap();
    let name = "n".repeat(1_048_576 - size - (size - first));
    insert_tenant(&pool, ("ten_2", &name, "ns_2"), ("enabled", T0)).await;
    let estimates = estimate(&pool, "ten_1").await + estimate(&pool, "ten_2").await;
    assert_eq!(estimates, 1_048_576);

    let both = [
        read_one(&router, &tenant_uri("ten_1")).await,
        read_one(&router, &tenant_uri("ten_2")).await,
    ];
    // The page of the two, as the page builder would write it, has `next`
    // "ten_2": the seeded `ten_Z` follows them byte-wise. The same body
    // with a `null` `next`, which is shorter, is already over the budget.
    let written = json!({"tenants": both, "next": null});
    assert!(written.to_string().len() > 1_048_576);

    let (listed, next, length) = page(&router, "").await;
    assert_eq!((listed, next), (ids(&["ten_1"]), json!("ten_1")));
    assert!(length <= 1_048_576, "{length}");
    db.drop([pool]).await;
}
