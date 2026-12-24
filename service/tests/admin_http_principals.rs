//! The principal routes of the admin router (S10a-7) on a real database,
//! driven with `tower::ServiceExt::oneshot` through the tests' fake acceptor
//! (`admin_http::test_support::with_admin_peer`): the page of a tenant's
//! workload and service principals (`next` and the 1 MiB page budget
//! included, disabled ones listed, a human principal and another tenant's
//! never) and the read of one (404 for a human principal, one of another
//! tenant and a missing one, the same bytes); the create of a workload
//! principal (201, its ID generated, `principal.create`; a taken name 409
//! `conflict`, but a create renamed before the search is replayed as a
//! second principal, so a name only hints at a lost answer's outcome; a
//! disabled tenant 409 `tenant_disabled`); the full replace and the short
//! disable (200), a stale `expected_revision` (409 `stale_revision`), a
//! write in a disabled tenant (only a disable-only one applies); the path's
//! tenant and principal, checked after the caller's role and before the
//! library's refusals (404, writing nothing); the request checks (400) and the
//! credential and role checks (401, 403; every route is the tenant's
//! `trust_admin`'s alone), each refusal writing nothing; and the audit
//! chain intact after the writes. No principal write is gated (D3), so
//! every write applies with the gate on (the seeded policy).
//!
//! The operators, tenants, principals and policy row are seeded with plain
//! SQL.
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
    ids::test_support::SequentialIds,
    operation::Clock,
    persistence::{
        self, PgPool,
        registry::{AuditActor, ChainVerdict, verify_audit_chain},
    },
};
use tower::ServiceExt;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;

/// `ten_a`'s `trust_admin` (`adm_trust`).
const KEY_TRUST: &str = "spki-sha256:trust";
/// `ten_a`'s `client_admin` (`adm_client`).
const KEY_CLIENT: &str = "spki-sha256:client";
/// `ten_a`'s `auditor` (`adm_tenant_aud`).
const KEY_TENANT_AUD: &str = "spki-sha256:tenant-aud";
/// An instance `security_admin` (`adm_sec1`).
const KEY_SEC1: &str = "spki-sha256:sec1";
/// An instance `auditor` (`adm_aud`).
const KEY_AUD: &str = "spki-sha256:aud";
/// The disabled tenant `ten_b`'s `trust_admin` (`adm_b`).
const KEY_B: &str = "spki-sha256:b";
/// `ten_c`'s `trust_admin` (`adm_c`).
const KEY_C: &str = "spki-sha256:c";
/// No credential has it.
const KEY_UNKNOWN: &str = "spki-sha256:unknown";
/// The disabled credential of a `trust_admin` of `ten_a` (`adm_off`).
const KEY_OFF: &str = "spki-sha256:off";

/// Every usable credential without `ten_a`'s `trust_admin`.
const NOT_TRUST_A: [&str; 6] = [KEY_CLIENT, KEY_TENANT_AUD, KEY_SEC1, KEY_AUD, KEY_B, KEY_C];

const ANCHOR: &str = "deployment/operator-ca";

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

fn list_uri(tenant: &str) -> String {
    format!("/admin/v1/tenants/{tenant}/principals")
}

fn item_uri(tenant: &str, id: &str) -> String {
    format!("/admin/v1/tenants/{tenant}/principals/{id}")
}

/// The principal object `id`.
fn principal(
    (id, tenant_id, kind): (&str, &str, &str),
    (name, status): (&str, &str),
    (created_at, revision): (u64, i64),
) -> Value {
    json!({
        "id": id, "tenant_id": tenant_id, "kind": kind, "name": name, "status": status,
        "created_at": created_at, "revision": revision,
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

/// A create body.
fn create_body(name: &str, status: &str) -> Value {
    json!({ "name": name, "status": status })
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

/// Inserts the principal `id` of `tenant` of `kind` with `name` and
/// `status`, created at `T0` plus `offset` microseconds, at revision 1.
async fn insert_principal(
    pool: &PgPool,
    (id, tenant, kind): (&str, &str, &str),
    (name, status): (&str, &str),
    offset: u64,
) {
    sqlx::query(
        "INSERT INTO principal (id, tenant_id, kind, name, status, created_at) \
         VALUES ($1, $2, $3, $4, $5, timestamptz 'epoch' + $6 * interval '1 microsecond')",
    )
    .bind(id)
    .bind(tenant)
    .bind(kind)
    .bind(name)
    .bind(status)
    .bind(i64::try_from(T0 + offset).unwrap())
    .execute(pool)
    .await
    .unwrap();
}

/// A seeded principal: `((id, tenant, kind), (name, status), offset)`.
type Seeded = (
    (&'static str, &'static str, &'static str),
    (&'static str, &'static str),
    u64,
);

/// The seeded workload and service principals of `ten_a`, by ID: `svc_a`
/// (a service principal), `wld_Z` (byte-wise before the lowercase IDs),
/// `wld_a` and `wld_b` (disabled).
const SEEDED_A: [Seeded; 4] = [
    (("svc_a", "ten_a", "service"), ("billing", "enabled"), 1),
    (("wld_Z", "ten_a", "workload"), ("zed", "enabled"), 2),
    (("wld_a", "ten_a", "workload"), ("deployer", "enabled"), 3),
    (("wld_b", "ten_a", "workload"), ("builder", "disabled"), 4),
];

/// The other seeded principals: two human principals of `ten_a` (`hum_a`
/// before every listed ID, `wld_ah` between two), `wld_bb` of the disabled
/// `ten_b` and `wld_c` of `ten_c` (the name of `ten_a`'s `wld_a`).
const SEEDED_OTHERS: [Seeded; 4] = [
    (("hum_a", "ten_a", "human"), ("alice", "enabled"), 5),
    (("wld_ah", "ten_a", "human"), ("harry", "enabled"), 6),
    (("wld_bb", "ten_b", "workload"), ("old", "disabled"), 7),
    (("wld_c", "ten_c", "workload"), ("deployer", "enabled"), 8),
];

/// The seeded database (plain SQL): the policy row (the gate on), the
/// tenants `ten_a` and `ten_c` (enabled) and `ten_b` (disabled), the
/// [`SEEDED_A`] and [`SEEDED_OTHERS`] principals, and the operators of the
/// `KEY_*` constants, each with one credential and one binding.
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
    for (id, status) in [
        ("ten_a", "enabled"),
        ("ten_b", "disabled"),
        ("ten_c", "enabled"),
    ] {
        sqlx::query(
            "INSERT INTO tenant (id, name, secret_namespace, status) \
             VALUES ($1, $1, 'ns_' || $1, $2)",
        )
        .bind(id)
        .bind(status)
        .execute(&pool)
        .await
        .unwrap();
    }
    for (row, values, offset) in SEEDED_A.into_iter().chain(SEEDED_OTHERS) {
        insert_principal(&pool, row, values, offset).await;
    }
    let on = "enabled";
    for (admin, key, credential_status, role, tenant) in [
        ("adm_trust", KEY_TRUST, on, "trust_admin", Some("ten_a")),
        ("adm_client", KEY_CLIENT, on, "client_admin", Some("ten_a")),
        (
            "adm_tenant_aud",
            KEY_TENANT_AUD,
            on,
            "auditor",
            Some("ten_a"),
        ),
        ("adm_sec1", KEY_SEC1, on, "security_admin", None),
        ("adm_aud", KEY_AUD, on, "auditor", None),
        ("adm_b", KEY_B, on, "trust_admin", Some("ten_b")),
        ("adm_c", KEY_C, on, "trust_admin", Some("ten_c")),
        ("adm_off", KEY_OFF, "disabled", "trust_admin", Some("ten_a")),
    ] {
        insert_operator(&pool, (admin, key, credential_status), (role, tenant)).await;
    }
    (db, pool)
}

/// The object of a seeded principal at revision 1.
fn seeded_object(((id, tenant, kind), (name, status), offset): Seeded) -> Value {
    principal((id, tenant, kind), (name, status), (T0 + offset, 1))
}

/// The seeded principals of `ten_a` as the routes answer them, by ID.
fn seeded_objects() -> Vec<Value> {
    SEEDED_A.into_iter().map(seeded_object).collect()
}

/// A response: its status, its body's length and its JSON body.
#[derive(Debug)]
struct Answer {
    status: StatusCode,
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
    let bytes = to_bytes(response.into_body(), 8 << 20).await.unwrap();
    Answer {
        status,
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

/// The object of an applied write's body, which must be `status` and
/// exactly `{"result":"applied","object":...}`.
#[track_caller]
fn applied(answer: &Answer, status: StatusCode) -> Value {
    assert_status(answer, status);
    assert_eq!(members(&answer.body), names(&["result", "object"]));
    assert_eq!(answer.body["result"], "applied");
    answer.body["object"].clone()
}

/// Every row a principal route may write, as text: the events and the
/// principals.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in [
        "SELECT id || ':' || action || ':' || object_id || ':' || outcome || ':' \
           || coalesce(previous_revision::text, '-') || ':' || new_revision \
         FROM audit_event ORDER BY sequence",
        "SELECT id || ':' || tenant_id || ':' || kind || ':' || name || ':' || status || ':' \
           || created_at::text || ':' || revision FROM principal ORDER BY id",
    ] {
        let found: Vec<String> = sqlx::query_scalar(statement).fetch_all(pool).await.unwrap();
        rows.push(statement.to_owned());
        rows.extend(found);
    }
    rows
}

/// An audit event's `(action, tenant_id, object_id, previous_revision,
/// new_revision)`.
type Event = (String, Option<String>, String, Option<i64>, Option<i64>);

fn event(action: &str, object_id: &str, previous: Option<i64>, new: i64) -> Event {
    (
        action.to_owned(),
        Some("ten_a".to_owned()),
        object_id.to_owned(),
        previous,
        Some(new),
    )
}

/// Every audit event, in order.
async fn events(pool: &PgPool) -> Vec<Event> {
    sqlx::query_as(
        "SELECT action, tenant_id, object_id, previous_revision, new_revision \
         FROM audit_event ORDER BY sequence",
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
    read_as(router, KEY_TRUST, uri).await
}

/// The page of `ten_a`'s principals with `query`, read by `KEY_TRUST`: the
/// IDs it lists, its `next` and its body's length.
async fn page(router: &Router, query: &str) -> (Vec<String>, Value, usize) {
    let answer = get(router, KEY_TRUST, &format!("{}?{query}", list_uri("ten_a"))).await;
    assert_status(&answer, StatusCode::OK);
    assert_eq!(members(&answer.body), names(&["principals", "next"]));
    let ids = answer.body["principals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|principal| principal["id"].as_str().unwrap().to_owned())
        .collect();
    (ids, answer.body["next"].clone(), answer.length)
}

fn ids(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|id| (*id).to_owned()).collect()
}

/// The page by ID byte-wise, disabled ones and service principals included,
/// a human principal and another tenant's never; its `next` the last ID
/// exactly when one follows (a full last page has `null`); each element the
/// single read's object. The list is the tenant's `trust_admin`'s only
/// (403 otherwise: its other tenant roles, another tenant's
/// `trust_admin`, an instance `security_admin` and `auditor`; 401 without
/// a usable credential); a disabled tenant's `trust_admin` lists its
/// principals; a tenant that does not exist is 403 (no binding names it); a
/// bad query is 400. No read writes anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_list_pages_a_tenants_workload_and_service_principals() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    let a = list_uri("ten_a");

    let objects = seeded_objects();
    let all = get(&router, KEY_TRUST, &a).await;
    assert_status(&all, StatusCode::OK);
    assert_eq!(
        all.body,
        json!({"principals": objects.clone(), "next": null})
    );
    // The members in the contract's order, as written.
    let first = get(&router, KEY_TRUST, &format!("{a}?limit=1&after=svc_a")).await;
    let expected = concat!(
        r#"{"principals":[{"id":"wld_Z","tenant_id":"ten_a","kind":"workload","#,
        r#""name":"zed","status":"enabled","created_at":1790000000123458,"revision":1}],"#,
        r#""next":"wld_Z"}"#
    );
    assert_eq!(first.length, expected.len());
    assert_eq!(first.body, serde_json::from_str::<Value>(expected).unwrap());

    let (listed, next, _) = page(&router, "limit=2").await;
    assert_eq!((listed, next), (ids(&["svc_a", "wld_Z"]), json!("wld_Z")));
    // The human principal `wld_ah` between `wld_a` and `wld_b` is skipped.
    let (listed, next, _) = page(&router, "limit=1&after=wld_a").await;
    assert_eq!((listed, next), (ids(&["wld_b"]), Value::Null));
    let (listed, next, _) = page(&router, "limit=2&after=wld_Z").await;
    assert_eq!((listed, next), (ids(&["wld_a", "wld_b"]), Value::Null));
    let (listed, next, _) = page(&router, "limit=4").await;
    assert_eq!((listed.len(), next), (4, Value::Null));
    let (listed, next, _) = page(&router, "after=wld_b").await;
    assert_eq!((listed, next), (Vec::<String>::new(), Value::Null));
    // `after` need not be an ID that exists.
    let (listed, next, _) = page(&router, "limit=1&after=wld_ZZ").await;
    assert_eq!((listed, next), (ids(&["wld_a"]), json!("wld_a")));
    // A limit of 0 is 1, and one over the most is the most.
    let (listed, next, _) = page(&router, "limit=0").await;
    assert_eq!((listed, next), (ids(&["svc_a"]), json!("svc_a")));
    let (listed, next, _) = page(&router, "limit=501").await;
    assert_eq!((listed.len(), next), (4, Value::Null));

    for element in &objects {
        let id = element["id"].as_str().unwrap();
        assert_eq!(&read_one(&router, &item_uri("ten_a", id)).await, element);
    }
    // The disabled tenant's own `trust_admin` lists its principals, and
    // another tenant's lists only its own.
    let b = get(&router, KEY_B, &list_uri("ten_b")).await;
    let bb = seeded_object(SEEDED_OTHERS[2]);
    assert_eq!(b.body, json!({"principals": [bb], "next": null}));
    let c = get(&router, KEY_C, &list_uri("ten_c")).await;
    let wld_c = seeded_object(SEEDED_OTHERS[3]);
    assert_eq!(c.body, json!({"principals": [wld_c], "next": null}));

    for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
        let answer = send(&router, key, Method::GET, &a, "").await;
        assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    for key in NOT_TRUST_A {
        let answer = get(&router, key, &a).await;
        assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
    }
    let answer = get(&router, KEY_TRUST, &list_uri("ten_none")).await;
    assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
    for query in [
        "limit=x",
        "limit=-1",
        "after=a%00b",
        "after=%FF",
        "after=a%C3",
        "%FF=1",
        "x=1",
        "limit=1&limit=2",
    ] {
        let answer = get(&router, KEY_TRUST, &format!("{a}?{query}")).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let answer = get(&router, KEY_TRUST, &list_uri("ten%00a")).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The single read answers the workload or service principal; a human
/// principal, one of another tenant and a missing one are each 404, the
/// same bytes, to the tenant's `trust_admin`; every other caller is 403
/// for each (the role is looked up before any row is read), 401 without a
/// usable credential; a NUL in the path is 400. No read writes anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_single_read_answers_one_principal_and_404_otherwise() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    let objects = seeded_objects();
    assert_eq!(
        read_one(&router, &item_uri("ten_a", "svc_a")).await,
        objects[0]
    );
    let bb = seeded_object(SEEDED_OTHERS[2]);
    assert_eq!(
        read_as(&router, KEY_B, &item_uri("ten_b", "wld_bb")).await,
        bb
    );
    let hidden = ["hum_a", "wld_ah", "wld_c", "wld_bb", "wld_none"];
    let mut bodies = BTreeSet::new();
    for id in hidden {
        let answer = get(&router, KEY_TRUST, &item_uri("ten_a", id)).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        bodies.insert(answer.length);
    }
    assert_eq!(bodies.len(), 1);
    // `ten_c`'s own principal, under `ten_c`'s path, by `ten_c`'s role.
    let wld_c = seeded_object(SEEDED_OTHERS[3]);
    assert_eq!(
        read_as(&router, KEY_C, &item_uri("ten_c", "wld_c")).await,
        wld_c
    );
    for id in ["wld_a", "hum_a", "wld_none", "wld_c"] {
        let uri = item_uri("ten_a", id);
        for key in NOT_TRUST_A {
            let answer = get(&router, key, &uri).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            let answer = send(&router, key, Method::GET, &uri, "").await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
    }
    for uri in [item_uri("ten_a", "wld%00a"), item_uri("ten%00a", "wld_a")] {
        let answer = get(&router, KEY_TRUST, &uri).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The first workload principal ID of the router's generator
/// (`SequentialIds` with seed 0).
const FIRST_ID: &str = "wld_00000000000000000000000001";

/// The create, the tenant's `trust_admin`'s: 201 with a workload principal
/// at revision 1, its ID generated, as its read and the list answer it, and
/// `principal.create` in the tenant. A create refused for its caller's role
/// takes no ID. A taken name (of a workload principal of the tenant) is 409
/// `conflict` and writes nothing (but a name is only a hint to reconcile a
/// lost answer by: [`a_renamed_create_is_replayed_as_a_second_principal`]);
/// a service principal's name, or another tenant's, is free. A disabled principal may be created;
/// a disabled tenant refuses any create (409 `tenant_disabled`); the
/// database refuses an empty name and a control character (400).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_makes_a_workload_principal() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = list_uri("ten_a");
    let before = snapshot(&pool).await;
    let body = create_body("runner", "enabled");
    for key in NOT_TRUST_A {
        assert_error(
            &post(&router, key, &a, &body).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
    }
    for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
        let answer = send(&router, key, Method::POST, &a, &body.to_string()).await;
        assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    assert_eq!(snapshot(&pool).await, before);

    let object = applied(
        &post(&router, KEY_TRUST, &a, &body).await,
        StatusCode::CREATED,
    );
    let created_at = object["created_at"].as_u64().unwrap();
    let expected = principal(
        (FIRST_ID, "ten_a", "workload"),
        ("runner", "enabled"),
        (created_at, 1),
    );
    assert_eq!(object, expected);
    assert_eq!(
        read_one(&router, &item_uri("ten_a", FIRST_ID)).await,
        object
    );
    let (listed, _, _) = page(&router, "").await;
    assert!(listed.contains(&FIRST_ID.to_owned()), "{listed:?}");

    // The same body again: the name is taken, whatever the status.
    let before = snapshot(&pool).await;
    for status in ["enabled", "disabled"] {
        let answer = post(&router, KEY_TRUST, &a, &create_body("runner", status)).await;
        assert_error(&answer, StatusCode::CONFLICT, "conflict");
    }
    // A seeded workload principal's name, a disabled one's included.
    for name in ["deployer", "builder"] {
        let answer = post(&router, KEY_TRUST, &a, &create_body(name, "enabled")).await;
        assert_error(&answer, StatusCode::CONFLICT, "conflict");
    }
    // The database's checks: an empty name, a control character, a name
    // over 2,048 bytes.
    for name in ["", "a\u{1}b", "a\u{7f}b", &"n".repeat(2049)] {
        let answer = post(&router, KEY_TRUST, &a, &create_body(name, "enabled")).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    // The disabled tenant refuses any create, a disabled one included.
    for status in ["enabled", "disabled"] {
        let body = create_body("fresh", status);
        let answer = post(&router, KEY_B, &list_uri("ten_b"), &body).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
    }
    assert_eq!(snapshot(&pool).await, before);

    // A service principal's name and another tenant's are free; a disabled
    // principal may be created; a name may hold a space.
    let mut created = Vec::new();
    for (key, tenant, name, status) in [
        (KEY_TRUST, "ten_a", "billing", "disabled"),
        (KEY_C, "ten_c", "runner", "enabled"),
        (KEY_TRUST, "ten_a", "night runner", "enabled"),
    ] {
        let object = applied(
            &post(&router, key, &list_uri(tenant), &create_body(name, status)).await,
            StatusCode::CREATED,
        );
        assert_eq!(
            (&object["kind"], &object["name"], &object["status"]),
            (&json!("workload"), &json!(name), &json!(status))
        );
        created.push((tenant, object["id"].as_str().unwrap().to_owned()));
    }
    // Each refused create after the first took an ID (the generator's
    // count is per kind): the taken names (four) and the database's
    // refusals (four); the role's and the disabled tenant's did not.
    let numbered: Vec<String> = created.iter().map(|(_, id)| id.clone()).collect();
    assert_eq!(
        numbered,
        [
            "wld_0000000000000000000000000a",
            "wld_0000000000000000000000000b",
            "wld_0000000000000000000000000c",
        ]
    );

    let found: Vec<Event> = events(&pool).await;
    let mut expected = vec![event("principal.create", FIRST_ID, None, 1)];
    for (tenant, id) in &created {
        let mut found = event("principal.create", id, None, 1);
        found.1 = Some((*tenant).to_owned());
        expected.push(found);
    }
    assert_eq!(found, expected);
    let actors: Vec<String> = sqlx::query_scalar("SELECT actor FROM audit_event ORDER BY sequence")
        .fetch_all(&pool)
        .await
        .unwrap();
    let trust = AuditActor::Operator("adm_trust".into()).canonical_json();
    let c = AuditActor::Operator("adm_c".into()).canonical_json();
    assert_eq!(actors, [trust.clone(), trust.clone(), c, trust]);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Why a name only hints at a lost create's outcome (public-api API-162):
/// a create applies, its answer is lost, and the principal is renamed
/// before the client searches; the search by the name finds nothing, and a
/// replay of the same create is a second principal under a new ID, not a
/// 409. So the client does not retry on an empty search; an operator
/// reconciles.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_renamed_create_is_replayed_as_a_second_principal() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = list_uri("ten_a");
    let body = create_body("runner", "enabled");
    let first = applied(
        &post(&router, KEY_TRUST, &a, &body).await,
        StatusCode::CREATED,
    );
    assert_eq!(first["id"], FIRST_ID);
    let renamed = applied(
        &patch(
            &router,
            KEY_TRUST,
            &item_uri("ten_a", FIRST_ID),
            &update_body("runner-2", "enabled", 1),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(renamed["name"], "runner-2");

    // The search by name: every page of the list, none named `runner`.
    let all = get(&router, KEY_TRUST, &a).await;
    assert_status(&all, StatusCode::OK);
    assert_eq!(all.body["next"], Value::Null);
    let named = |name: &str| -> Vec<String> {
        all.body["principals"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|principal| principal["kind"] == "workload" && principal["name"] == name)
            .map(|principal| principal["id"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(named("runner"), Vec::<String>::new());
    assert_eq!(named("runner-2"), [FIRST_ID]);

    // The replay: 201, a second workload principal.
    let second = applied(
        &post(&router, KEY_TRUST, &a, &body).await,
        StatusCode::CREATED,
    );
    let second_id = second["id"].as_str().unwrap().to_owned();
    assert_ne!(second_id, FIRST_ID);
    assert_eq!(
        (&second["kind"], &second["name"]),
        (&json!("workload"), &json!("runner"))
    );
    assert_eq!(
        read_one(&router, &item_uri("ten_a", FIRST_ID)).await["name"],
        "runner-2"
    );
    assert_eq!(
        events(&pool).await,
        [
            event("principal.create", FIRST_ID, None, 1),
            event("principal.update", FIRST_ID, Some(1), 2),
            event("principal.create", &second_id, None, 1),
        ]
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The full replace writes the name and the status (200, revision + 1,
/// `principal.update`; `.enable` or `.disable` when only the status
/// changes), of a workload principal and of a service principal alike; the
/// short disable writes `status` and the revision alone
/// (`principal.disable`), on a disabled principal too. In a disabled tenant
/// only a disable-only write applies (the short disable, or the stored name
/// with `"disabled"`); a rename or an enable is 409 `tenant_disabled`,
/// after the revision. A taken name is 409 `conflict`; a stale revision 409
/// `stale_revision`; a human principal, another tenant's and a missing one
/// 404, before the revision and the values. The ID, tenant, kind and
/// creation time never change.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_update_replaces_and_the_short_disable_writes_the_status_alone() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = item_uri("ten_a", "wld_a");
    let stored = |name: &str, status: &str, revision: i64| {
        principal(
            ("wld_a", "ten_a", "workload"),
            (name, status),
            (T0 + 3, revision),
        )
    };

    let body = update_body("deployer-2", "enabled", 1);
    let object = applied(&patch(&router, KEY_TRUST, &a, &body).await, StatusCode::OK);
    assert_eq!(object, stored("deployer-2", "enabled", 2));
    assert_eq!(read_one(&router, &a).await, object);
    // A status-only full replace: the disable, then the enable.
    let body = update_body("deployer-2", "disabled", 2);
    let object = applied(&patch(&router, KEY_TRUST, &a, &body).await, StatusCode::OK);
    assert_eq!(object, stored("deployer-2", "disabled", 3));
    let body = update_body("deployer-2", "enabled", 3);
    let object = applied(&patch(&router, KEY_TRUST, &a, &body).await, StatusCode::OK);
    assert_eq!(object, stored("deployer-2", "enabled", 4));
    // No change at all: `principal.update`.
    let body = update_body("deployer-2", "enabled", 4);
    let object = applied(&patch(&router, KEY_TRUST, &a, &body).await, StatusCode::OK);
    assert_eq!(object, stored("deployer-2", "enabled", 5));
    // The short disable, twice.
    let object = applied(
        &patch(&router, KEY_TRUST, &a, &short_disable(5)).await,
        StatusCode::OK,
    );
    assert_eq!(object, stored("deployer-2", "disabled", 6));
    let object = applied(
        &patch(&router, KEY_TRUST, &a, &short_disable(6)).await,
        StatusCode::OK,
    );
    assert_eq!(object, stored("deployer-2", "disabled", 7));

    // A service principal: renamed, then disabled.
    let svc = item_uri("ten_a", "svc_a");
    let body = update_body("billing-2", "enabled", 1);
    let object = applied(
        &patch(&router, KEY_TRUST, &svc, &body).await,
        StatusCode::OK,
    );
    let renamed = principal(
        ("svc_a", "ten_a", "service"),
        ("billing-2", "enabled"),
        (T0 + 1, 2),
    );
    assert_eq!(object, renamed);
    let object = applied(
        &patch(&router, KEY_TRUST, &svc, &short_disable(2)).await,
        StatusCode::OK,
    );
    let disabled = with(
        with(renamed, "status", json!("disabled")),
        "revision",
        json!(3),
    );
    assert_eq!(object, disabled);

    // In the disabled tenant: a disable-only write applies; a rename or an
    // enable is refused after the revision.
    let bb = item_uri("ten_b", "wld_bb");
    let before = snapshot(&pool).await;
    for body in [
        update_body("other", "disabled", 1),
        update_body("old", "enabled", 1),
        update_body("other", "enabled", 1),
    ] {
        let answer = patch(&router, KEY_B, &bb, &body).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
        let stale = with(body, "expected_revision", json!(2));
        let answer = patch(&router, KEY_B, &bb, &stale).await;
        assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
    }
    assert_eq!(snapshot(&pool).await, before);
    let object = applied(
        &patch(&router, KEY_B, &bb, &update_body("old", "disabled", 1)).await,
        StatusCode::OK,
    );
    let mut expected = with(seeded_object(SEEDED_OTHERS[2]), "revision", json!(2));
    assert_eq!(object, expected);
    let object = applied(
        &patch(&router, KEY_B, &bb, &short_disable(2)).await,
        StatusCode::OK,
    );
    expected["revision"] = json!(3);
    assert_eq!(object, expected);

    let mut ten_b = Vec::new();
    for (action, previous) in [("principal.update", 1), ("principal.disable", 2)] {
        let mut found = event(action, "wld_bb", Some(previous), previous + 1);
        found.1 = Some("ten_b".to_owned());
        ten_b.push(found);
    }
    let mut expected = vec![
        event("principal.update", "wld_a", Some(1), 2),
        event("principal.disable", "wld_a", Some(2), 3),
        event("principal.enable", "wld_a", Some(3), 4),
        event("principal.update", "wld_a", Some(4), 5),
        event("principal.disable", "wld_a", Some(5), 6),
        event("principal.disable", "wld_a", Some(6), 7),
        event("principal.update", "svc_a", Some(1), 2),
        event("principal.disable", "svc_a", Some(2), 3),
    ];
    expected.extend(ten_b);
    assert_eq!(events(&pool).await, expected);

    // A taken name; a moved revision, either way; the hidden principals
    // are 404 whatever their body's revision and values.
    let before = snapshot(&pool).await;
    let answer = patch(
        &router,
        KEY_TRUST,
        &a,
        &update_body("builder", "disabled", 7),
    )
    .await;
    assert_error(&answer, StatusCode::CONFLICT, "conflict");
    for revision in [6, 8, 1] {
        for body in [
            update_body("deployer-2", "disabled", revision),
            short_disable(revision),
        ] {
            let answer = patch(&router, KEY_TRUST, &a, &body).await;
            assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
        }
    }
    for id in ["hum_a", "wld_ah", "wld_c", "wld_bb", "wld_none"] {
        for body in [
            update_body("x", "enabled", 1),
            short_disable(1),
            update_body("x", "disabled", 9),
            update_body("", "enabled", 1),
            update_body("builder", "enabled", 1),
        ] {
            let answer = patch(&router, KEY_TRUST, &item_uri("ten_a", id), &body).await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        }
    }
    let answer = patch(&router, KEY_TRUST, &a, &update_body("", "disabled", 7)).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Every refusal writes nothing: the request checks (an unknown or
/// read-only member, `acknowledge_widening`, `tenant_id` and `kind`
/// included, a repeated member, a missing member, a wrong type, a NUL,
/// another content type, a query, a body over 64 KiB, a NUL in the path:
/// 400), and the credential and the role on every write (401, 403; a
/// missing, human or other tenant's principal, a missing tenant, a stale
/// revision and a write a disabled tenant refuses are 403 for a caller
/// without the role, never 404 or 409). No other method is a route.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_refusal_writes_nothing() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = item_uri("ten_a", "wld_a");
    let collection = list_uri("ten_a");
    let update = update_body("renamed", "enabled", 1);
    let changed = |name: &str, value: Value| with(update.clone(), name, value);
    let mut bad_patches = vec![
        changed("id", json!("wld_a")),
        changed("tenant_id", json!("ten_a")),
        changed("kind", json!("workload")),
        changed("created_at", json!(1)),
        changed("revision", json!(1)),
        changed("acknowledge_widening", json!(true)),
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
        with(short_disable(1), "kind", json!("workload")),
        with(short_disable(1), "acknowledge_widening", json!(false)),
        with(short_disable(1), "expected_revision", json!(1.5)),
        json!({"status": "disabled"}),
        json!({"expected_revision": 1}),
        json!({"name": "renamed", "expected_revision": 1}),
        json!({}),
        json!([short_disable(1)]),
        json!("x"),
    ];
    for name in ["name", "status", "expected_revision"] {
        bad_patches.push(without(update.clone(), name));
    }
    let before = snapshot(&pool).await;
    for body in &bad_patches {
        let answer = patch(&router, KEY_TRUST, &a, body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let repeated = r#"{"status":"disabled","status":"disabled","expected_revision":1}"#;
    let oversized = changed("name", json!("n".repeat(64 * 1024))).to_string();
    for body in [repeated.to_owned(), oversized] {
        let answer = send(&router, Some(KEY_TRUST), Method::PATCH, &a, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let body = short_disable(1).to_string();
    for content_type in ["text/plain", "application/merge-patch+json"] {
        let request = (Method::PATCH, a.as_str());
        let answer = send_typed(&router, Some(KEY_TRUST), request, content_type, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for uri in [
        format!("{a}?x=1"),
        format!("{a}?"),
        item_uri("ten_a", "wld%00a"),
        item_uri("ten%00a", "wld_a"),
    ] {
        let answer = send(&router, Some(KEY_TRUST), Method::PATCH, &uri, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let create = create_body("runner", "enabled");
    let changed = |name: &str, value: Value| with(create.clone(), name, value);
    let mut bad_creates = vec![
        changed("id", json!("wld_x")),
        changed("tenant_id", json!("ten_a")),
        changed("kind", json!("workload")),
        changed("kind", json!("service")),
        changed("created_at", json!(1)),
        changed("revision", json!(1)),
        changed("expected_revision", json!(1)),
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
        let answer = post(&router, KEY_TRUST, &collection, body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let repeated = r#"{"name":"d","name":"d","status":"enabled"}"#.to_owned();
    let oversized = changed("name", json!("n".repeat(64 * 1024))).to_string();
    for body in [repeated, oversized] {
        let answer = send(&router, Some(KEY_TRUST), Method::POST, &collection, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let body = create.to_string();
    let request = (Method::POST, collection.as_str());
    let answer = send_typed(&router, Some(KEY_TRUST), request, "text/plain", &body).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    for uri in [
        format!("{collection}?x=1"),
        format!("{collection}?"),
        list_uri("ten%00a"),
    ] {
        let answer = send(&router, Some(KEY_TRUST), Method::POST, &uri, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(snapshot(&pool).await, before);

    // The credential and the role, on every write.
    let writes = [
        (a.clone(), update.clone()),
        (a.clone(), short_disable(1)),
        (a.clone(), short_disable(9)),
        (a.clone(), update_body("builder", "enabled", 1)),
        (item_uri("ten_a", "hum_a"), short_disable(1)),
        (item_uri("ten_a", "wld_c"), short_disable(1)),
        (item_uri("ten_a", "wld_none"), update.clone()),
        (item_uri("ten_none", "wld_a"), short_disable(1)),
    ];
    for (uri, body) in &writes {
        let body = body.to_string();
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            let answer = send(&router, key, Method::PATCH, uri, &body).await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        for key in NOT_TRUST_A {
            let answer = send(&router, Some(key), Method::PATCH, uri, &body).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
    }
    // The disabled tenant's write, by a role of another tenant.
    let bb = item_uri("ten_b", "wld_bb");
    for key in [KEY_TRUST, KEY_C, KEY_SEC1] {
        let answer = patch(&router, key, &bb, &update_body("other", "enabled", 1)).await;
        assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
    }
    for (uri, body) in [
        (collection.clone(), create.clone()),
        (collection.clone(), create_body("deployer", "enabled")),
        (list_uri("ten_b"), create.clone()),
        (list_uri("ten_none"), create.clone()),
    ] {
        let body = body.to_string();
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            let answer = send(&router, key, Method::POST, &uri, &body).await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        for key in [KEY_CLIENT, KEY_TENANT_AUD, KEY_SEC1, KEY_AUD, KEY_C] {
            let answer = send(&router, Some(key), Method::POST, &uri, &body).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
    }
    // No other method is a route: 404 with a peer.
    for (method, uri) in [
        (Method::PUT, collection.clone()),
        (Method::DELETE, collection.clone()),
        (Method::PATCH, collection.clone()),
        (Method::PUT, a.clone()),
        (Method::DELETE, a.clone()),
        (Method::POST, a.clone()),
    ] {
        let answer = send(&router, Some(KEY_TRUST), method, &uri, &body).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A principal whose tenant is not there, written past the foreign keys
/// with a `trust_admin` binding on that tenant (a replica-mode session or a
/// restore can leave one), is 404 on the list, the single read and the
/// update, whatever its revision, and the create under that tenant's path
/// is 404 too; nothing is written: the checks join the tenant.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_principal_of_a_missing_tenant_is_404() {
    let (db, pool) = seeded().await;
    sqlx::raw_sql(
        "ALTER TABLE principal DROP CONSTRAINT principal_tenant_id_fkey; \
         ALTER TABLE admin_role_binding DROP CONSTRAINT admin_role_binding_tenant_id_fkey; \
         INSERT INTO principal (id, tenant_id, kind, name, status) \
           VALUES ('wld_orphan', 'ten_gone', 'workload', 'orphan', 'enabled'); \
         INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
           VALUES ('rb_gone', 'adm_trust', 'trust_admin', 'ten_gone', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = snapshot(&pool).await;
    let router = router(&pool);
    let uri = item_uri("ten_gone", "wld_orphan");
    for uri in [uri.clone(), list_uri("ten_gone")] {
        let answer = get(&router, KEY_TRUST, &uri).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    for body in [
        update_body("orphan", "disabled", 1),
        update_body("orphan", "enabled", 9),
        short_disable(1),
        short_disable(9),
    ] {
        let answer = patch(&router, KEY_TRUST, &uri, &body).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    let body = create_body("fresh", "enabled");
    let answer = post(&router, KEY_TRUST, &list_uri("ten_gone"), &body).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// Inserts `count` workload principals `wld_p<six digits>` of `ten_a`,
/// each with a name of `length` bytes, all `"` (two bytes each as
/// written) but for its six digits.
async fn bulk_principals(pool: &PgPool, count: i64, length: i32) {
    sqlx::query(
        "INSERT INTO principal (id, tenant_id, kind, name, status) \
         SELECT 'wld_p' || lpad(i::text, 6, '0'), 'ten_a', 'workload', \
           repeat('\"', $2 - 6) || lpad(i::text, 6, '0'), 'enabled' \
         FROM generate_series(1, $1) AS i",
    )
    .bind(count)
    .bind(length)
    .execute(pool)
    .await
    .unwrap();
}

/// The page is cut by its 1 MiB budget, not only by `limit`: with 400
/// principals of the longest name (2,048 bytes, about 4 KiB written), a
/// page of `limit=500` lists fewer than 400, `next` its last ID, its body
/// at most 1 MiB; the pages that follow list the rest, each at most 1 MiB.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_page_is_cut_by_its_byte_budget() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    bulk_principals(&pool, 400, 2048).await;
    let (first, next, length) = page(&router, "limit=500&after=wld_b").await;
    assert!(first.len() > 200 && first.len() < 400, "{}", first.len());
    assert_eq!(next, json!(first.last().unwrap()));
    assert!(length <= 1_048_576, "{length}");
    let mut all = first;
    let mut after = next.as_str().unwrap().to_owned();
    loop {
        let (listed, next, length) = page(&router, &format!("limit=500&after={after}")).await;
        assert!(length <= 1_048_576, "{length}");
        all.extend(listed);
        match next {
            Value::Null => break,
            next => after = next.as_str().unwrap().to_owned(),
        }
    }
    let expected: Vec<String> = (1..=400).map(|i| format!("wld_p{i:06}")).collect();
    assert_eq!(all, expected);
    // `limit` still bounds a page the budget would fit.
    let (listed, next, _) = page(&router, "limit=2").await;
    assert_eq!((listed, next), (ids(&["svc_a", "wld_Z"]), json!("wld_Z")));
    db.drop([pool]).await;
}

/// The bytes the list's probe counts for the principal `id`: its row as
/// PostgreSQL writes it as a JSON object (its creation time as integer
/// microseconds), and its ID as a JSON string.
async fn estimate(pool: &PgPool, id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT (octet_length(row_to_json(s)::text) \
           + octet_length(to_json(s.id)::text))::bigint \
         FROM (SELECT id, tenant_id, kind, name, status, \
           (extract(epoch FROM created_at) * 1000000)::bigint AS created_at_us, revision \
           FROM principal WHERE id = $1) AS s",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The page body is measured as written, not only by the probe's estimate:
/// two principals whose estimates total exactly 1 MiB are both fetched,
/// their page would be longer (the envelope and `next`), so one is listed,
/// with `next`. No row the schema admits is that long (a name is at most
/// 2,048 bytes and unique in its tenant and kind), so the two are written
/// past the name's length check and its unique key.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_fetched_row_the_written_page_does_not_fit_is_left_out() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    sqlx::raw_sql(
        "ALTER TABLE principal DROP CONSTRAINT principal_name_octet_length_check, \
           DROP CONSTRAINT principal_tenant_id_kind_name_key",
    )
    .execute(&pool)
    .await
    .unwrap();
    let first = 500_000;
    insert_principal(
        &pool,
        ("wld_1", "ten_a", "workload"),
        (&"n".repeat(first), "enabled"),
        0,
    )
    .await;
    // The second row differs from the first only in the digit of its ID
    // and in its name's length.
    let size = usize::try_from(estimate(&pool, "wld_1").await).unwrap();
    let name = "n".repeat(1_048_576 - size - (size - first));
    insert_principal(&pool, ("wld_2", "ten_a", "workload"), (&name, "enabled"), 0).await;
    let estimates = estimate(&pool, "wld_1").await + estimate(&pool, "wld_2").await;
    assert_eq!(estimates, 1_048_576);

    let both = [
        read_one(&router, &item_uri("ten_a", "wld_1")).await,
        read_one(&router, &item_uri("ten_a", "wld_2")).await,
    ];
    // The page of the two, as the page builder would write it, has `next`
    // "wld_2": the seeded `wld_Z` follows them byte-wise. The same body
    // with a `null` `next`, which is shorter, is already over the budget.
    let written = json!({"principals": both, "next": null});
    assert!(written.to_string().len() > 1_048_576);

    let (listed, next, length) = page(&router, "after=svc_a").await;
    assert_eq!((listed, next), (ids(&["wld_1"]), json!("wld_1")));
    assert!(length <= 1_048_576, "{length}");
    db.drop([pool]).await;
}
