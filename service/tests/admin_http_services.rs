//! The service identity routes of the admin router (S10a-7) on a real
//! database, driven with `tower::ServiceExt::oneshot` through the tests'
//! fake acceptor (`admin_http::test_support::with_admin_peer`): the page
//! of a tenant's service identities (`next` and the 1 MiB page budget
//! included, disabled ones listed, another tenant's never, a stored
//! `max_resource_constraints` no read can render answered `null`) and the
//! read of one (404 for one of another tenant, a workload principal's ID
//! and a missing one, the same bytes); the create of a service principal
//! with its service identity (201, one generated ID for both,
//! `principal.create` then `service_identity.create`; a taken name 409
//! `conflict`, but a create whose two names were changed before the search
//! is replayed as a second service, so a name only hints at a lost answer's
//! outcome; an audience not
//! assigned, or by a disabled assignment, 409 `conflict`; more than 1,024
//! audiences 400; a disabled tenant 409 `tenant_disabled`); the full
//! replace and the short disable (200), a stale `expected_revision` (409
//! `stale_revision`), a write in a disabled tenant (only a disable-only one
//! applies); the audience addition and removal, one at a time, with their
//! refusals (404 not listed, 409 `conflict` for one listed, not assigned
//! or a full set, 409 `tenant_disabled` for an addition); the path's tenant
//! and service identity, checked after the caller's role and before the
//! library's refusals (404, writing nothing); the request checks (400) and
//! the credential and role checks (401, 403; every route is the tenant's
//! `trust_admin`'s alone), each refusal writing nothing; and the audit
//! chain intact after the writes. No service identity write is gated (D3's
//! open group), so every write applies with the gate on (the seeded
//! policy).
//!
//! The operators, tenants, resource servers, assignments, principals,
//! service identities and policy row are seeded with plain SQL.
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
        registry::{ChainVerdict, verify_audit_chain},
    },
};
use tower::ServiceExt;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;

/// `ten_a`'s `trust_admin` (`adm_trust`).
const KEY_TRUST: &str = "spki-sha256:trust";
/// `ten_a`'s `client_admin` (`adm_client`).
const KEY_CLIENT: &str = "spki-sha256:client";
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
const NOT_TRUST_A: [&str; 5] = [KEY_CLIENT, KEY_SEC1, KEY_AUD, KEY_B, KEY_C];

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
    format!("/admin/v1/tenants/{tenant}/services")
}

fn item_uri(tenant: &str, id: &str) -> String {
    format!("/admin/v1/tenants/{tenant}/services/{id}")
}

fn audiences_uri(tenant: &str, id: &str) -> String {
    format!("/admin/v1/tenants/{tenant}/services/{id}/audiences")
}

fn audience_uri(tenant: &str, id: &str, rs: &str) -> String {
    format!("/admin/v1/tenants/{tenant}/services/{id}/audiences/{rs}")
}

/// A `max_resource_constraints` text nested deeper than `serde_json`'s
/// recursion limit: a valid `jsonb` object, but no read can render it.
fn too_deep() -> String {
    format!(r#"{{"k":{}{}}}"#, "[".repeat(200), "]".repeat(200))
}

/// The service identity object `id`.
fn service(
    (id, tenant_id, name): (&str, &str, &str),
    (max_scopes, max_resource_constraints, resource_server_ids): (Value, Value, &[&str]),
    (status, revision): (&str, i64),
) -> Value {
    json!({
        "id": id, "tenant_id": tenant_id, "name": name, "max_scopes": max_scopes,
        "max_resource_constraints": max_resource_constraints,
        "resource_server_ids": resource_server_ids, "status": status, "revision": revision,
    })
}

/// A create body.
fn create_body(name: &str, resource_server_ids: &[&str], status: &str) -> Value {
    json!({
        "name": name, "max_scopes": ["read"], "max_resource_constraints": {"region": ["eu"]},
        "resource_server_ids": resource_server_ids, "status": status,
    })
}

/// A full replace body at `expected_revision`.
fn update_body(
    name: &str,
    (max_scopes, max_resource_constraints): (Value, Value),
    status: &str,
    expected_revision: i64,
) -> Value {
    json!({
        "name": name, "max_scopes": max_scopes,
        "max_resource_constraints": max_resource_constraints, "status": status,
        "expected_revision": expected_revision,
    })
}

/// The short disable at `expected_revision`.
fn short_disable(expected_revision: i64) -> Value {
    json!({ "status": "disabled", "expected_revision": expected_revision })
}

/// An audience addition body.
fn audience_body(rs: &str, expected_revision: i64) -> Value {
    json!({ "resource_server_id": rs, "expected_revision": expected_revision })
}

/// An audience removal body.
fn remove_body(expected_revision: i64) -> Value {
    json!({ "expected_revision": expected_revision })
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

/// Inserts the enabled resource server `id`.
async fn insert_server(pool: &PgPool, id: &str) {
    sqlx::query(
        "INSERT INTO resource_server \
           (id, audience, name, allowed_profiles, scopes, constraint_versions, status) \
         VALUES ($1, 'https://' || $1 || '.example', $1, '[\"wif\"]', '[\"read\"]', '[]', \
           'enabled')",
    )
    .bind(id)
    .execute(pool)
    .await
    .unwrap();
}

/// Inserts the assignment `id` of `tenant` to `rs` (`status`).
async fn insert_assignment(pool: &PgPool, (id, rs, tenant): (&str, &str, &str), status: &str) {
    sqlx::query(
        "INSERT INTO audience_tenant_assignment \
           (id, resource_server_id, tenant_id, allowed_profiles, allowed_scopes, \
            constraint_versions, status) \
         VALUES ($1, $2, $3, '[\"wif\"]', '[\"read\"]', '[]', $4)",
    )
    .bind(id)
    .bind(rs)
    .bind(tenant)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
}

/// A seeded service: `((id, tenant, name), (max_scopes,
/// max_resource_constraints as text), audiences, status)`.
type Seeded = (
    (&'static str, &'static str, &'static str),
    (&'static str, &'static str),
    &'static [&'static str],
    &'static str,
);

/// Inserts the service principal `id` and its service identity, at
/// revision 1, with its audiences.
async fn insert_service(
    pool: &PgPool,
    (id, tenant, name): (&str, &str, &str),
    (max_scopes, max_resource_constraints): (&str, &str),
    audiences: &[&str],
    status: &str,
) {
    sqlx::query(
        "INSERT INTO principal (id, tenant_id, kind, name, status) \
         VALUES ($1, $2, 'service', $3, $4)",
    )
    .bind(id)
    .bind(tenant)
    .bind(name)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO service_identity \
           (id, tenant_id, name, max_scopes, max_resource_constraints, status) \
         VALUES ($1, $2, $3, $4::jsonb, $5::jsonb, $6)",
    )
    .bind(id)
    .bind(tenant)
    .bind(name)
    .bind(max_scopes)
    .bind(max_resource_constraints)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
    for rs in audiences {
        sqlx::query(
            "INSERT INTO service_identity_resource_server \
               (service_id, tenant_id, resource_server_id) VALUES ($1, $2, $3)",
        )
        .bind(id)
        .bind(tenant)
        .bind(rs)
        .execute(pool)
        .await
        .unwrap();
    }
}

/// The seeded service identities of `ten_a`, by ID: `svc_Z` (byte-wise
/// before the lowercase IDs, no audience), `svc_a` (two audiences),
/// `svc_b` (disabled) and `svc_x` (a `max_resource_constraints` no read
/// renders, one audience).
const SEEDED_A: [Seeded; 4] = [
    (
        ("svc_Z", "ten_a", "zed"),
        (r#"["read"]"#, "{}"),
        &[],
        "enabled",
    ),
    (
        ("svc_a", "ten_a", "billing"),
        (r#"["read", "write"]"#, r#"{"region": ["eu"]}"#),
        &["rsrv_a", "rsrv_b"],
        "enabled",
    ),
    (("svc_b", "ten_a", "batch"), ("[]", "{}"), &[], "disabled"),
    (
        ("svc_x", "ten_a", "deep"),
        ("[]", ""),
        &["rsrv_a"],
        "enabled",
    ),
];

/// The other seeded service identities: `svc_bb` of the disabled `ten_b`
/// (disabled, one audience) and `svc_c` of `ten_c` (the name of `ten_a`'s
/// `svc_a`).
const SEEDED_OTHERS: [Seeded; 2] = [
    (
        ("svc_bb", "ten_b", "old"),
        (r#"["read"]"#, "{}"),
        &["rsrv_a"],
        "disabled",
    ),
    (
        ("svc_c", "ten_c", "billing"),
        (r#"["read"]"#, "{}"),
        &[],
        "enabled",
    ),
];

/// The seeded database (plain SQL): the policy row (the gate on); the
/// tenants `ten_a` and `ten_c` (enabled) and `ten_b` (disabled); the
/// resource servers `rsrv_a`, `rsrv_b` and `rsrv_c`; the assignments of
/// `ten_a` to `rsrv_a` and `rsrv_b`, a disabled one to `rsrv_c`, and of
/// `ten_b` and `ten_c` to `rsrv_a`; the workload principal `wld_a` of
/// `ten_a` (named `deployer`); the [`SEEDED_A`] and [`SEEDED_OTHERS`]
/// services; and the operators of the `KEY_*` constants, each with one
/// credential and one binding.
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
        ("ten_b", "enabled"),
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
    for id in ["rsrv_a", "rsrv_b", "rsrv_c"] {
        insert_server(&pool, id).await;
    }
    for (row, status) in [
        (("ata_a_a", "rsrv_a", "ten_a"), "enabled"),
        (("ata_b_a", "rsrv_b", "ten_a"), "enabled"),
        (("ata_c_a", "rsrv_c", "ten_a"), "disabled"),
        (("ata_a_b", "rsrv_a", "ten_b"), "enabled"),
        (("ata_a_c", "rsrv_a", "ten_c"), "enabled"),
    ] {
        insert_assignment(&pool, row, status).await;
    }
    sqlx::query(
        "INSERT INTO principal (id, tenant_id, kind, name, status) \
         VALUES ('wld_a', 'ten_a', 'workload', 'deployer', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    for (row, (scopes, constraints), audiences, status) in SEEDED_A.into_iter().chain(SEEDED_OTHERS)
    {
        let deep = too_deep();
        let constraints = if constraints.is_empty() {
            deep.as_str()
        } else {
            constraints
        };
        insert_service(&pool, row, (scopes, constraints), audiences, status).await;
    }
    // `ten_b` is disabled after its rows.
    sqlx::query(
        "UPDATE tenant SET status = 'disabled', revision = revision + 1 WHERE id = 'ten_b'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let on = "enabled";
    for (admin, key, credential_status, role, tenant) in [
        ("adm_trust", KEY_TRUST, on, "trust_admin", Some("ten_a")),
        ("adm_client", KEY_CLIENT, on, "client_admin", Some("ten_a")),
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

/// The object of a seeded service at revision 1 (`null` for a
/// `max_resource_constraints` no read renders).
fn seeded_object(((id, tenant, name), (scopes, constraints), audiences, status): Seeded) -> Value {
    let constraints = if constraints.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(constraints).unwrap()
    };
    service(
        (id, tenant, name),
        (
            serde_json::from_str(scopes).unwrap(),
            constraints,
            audiences,
        ),
        (status, 1),
    )
}

/// The seeded services of `ten_a` as the routes answer them, by ID.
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

async fn delete(router: &Router, key: &str, uri: &str, body: &Value) -> Answer {
    send(router, Some(key), Method::DELETE, uri, &body.to_string()).await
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

/// Every row a service route may write, as text: the events, the
/// principals, the service identities and their audiences.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in [
        "SELECT id || ':' || action || ':' || object_id || ':' || outcome || ':' \
           || coalesce(previous_revision::text, '-') || ':' || new_revision \
         FROM audit_event ORDER BY sequence",
        "SELECT id || ':' || tenant_id || ':' || kind || ':' || name || ':' || status || ':' \
           || revision FROM principal ORDER BY id",
        "SELECT id || ':' || tenant_id || ':' || name || ':' || max_scopes::text || ':' \
           || md5(max_resource_constraints::text) || ':' || status || ':' || revision \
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

/// An audit event's `(action, tenant_id, object_id, previous_revision,
/// new_revision)`.
type Event = (String, Option<String>, String, Option<i64>, Option<i64>);

fn event(
    action: &str,
    (tenant, object_id): (&str, &str),
    previous: Option<i64>,
    new: i64,
) -> Event {
    (
        action.to_owned(),
        Some(tenant.to_owned()),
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

/// The page of `ten_a`'s services with `query`, read by `KEY_TRUST`: the
/// IDs it lists, its `next` and its body's length.
async fn page(router: &Router, query: &str) -> (Vec<String>, Value, usize) {
    let answer = get(router, KEY_TRUST, &format!("{}?{query}", list_uri("ten_a"))).await;
    assert_status(&answer, StatusCode::OK);
    assert_eq!(members(&answer.body), names(&["services", "next"]));
    let ids = answer.body["services"]
        .as_array()
        .unwrap()
        .iter()
        .map(|service| service["id"].as_str().unwrap().to_owned())
        .collect();
    (ids, answer.body["next"].clone(), answer.length)
}

fn ids(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|id| (*id).to_owned()).collect()
}

/// The page by ID byte-wise, disabled ones included, another tenant's
/// never, a stored `max_resource_constraints` no read renders as `null`
/// (that identity alone); its `next` the last ID exactly when one follows;
/// each element the single read's object. The list is the tenant's
/// `trust_admin`'s only (403 otherwise; 401 without a usable credential); a
/// disabled tenant's `trust_admin` lists its services; a tenant that does
/// not exist is 403; a bad query is 400. No read writes anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_list_pages_a_tenants_service_identities() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    let a = list_uri("ten_a");

    let objects = seeded_objects();
    let all = get(&router, KEY_TRUST, &a).await;
    assert_status(&all, StatusCode::OK);
    assert_eq!(all.body, json!({"services": objects.clone(), "next": null}));
    // The members in the contract's order, as written.
    let first = get(&router, KEY_TRUST, &format!("{a}?limit=1&after=svc_Z")).await;
    let expected = concat!(
        r#"{"services":[{"id":"svc_a","tenant_id":"ten_a","name":"billing","#,
        r#""max_scopes":["read","write"],"max_resource_constraints":{"region":["eu"]},"#,
        r#""resource_server_ids":["rsrv_a","rsrv_b"],"status":"enabled","revision":1}],"#,
        r#""next":"svc_a"}"#
    );
    assert_eq!(first.length, expected.len());
    assert_eq!(first.body, serde_json::from_str::<Value>(expected).unwrap());

    let (listed, next, _) = page(&router, "limit=2").await;
    assert_eq!((listed, next), (ids(&["svc_Z", "svc_a"]), json!("svc_a")));
    let (listed, next, _) = page(&router, "limit=2&after=svc_a").await;
    assert_eq!((listed, next), (ids(&["svc_b", "svc_x"]), Value::Null));
    let (listed, next, _) = page(&router, "after=svc_x").await;
    assert_eq!((listed, next), (Vec::<String>::new(), Value::Null));
    let (listed, next, _) = page(&router, "limit=1&after=svc_ZZ").await;
    assert_eq!((listed, next), (ids(&["svc_a"]), json!("svc_a")));
    let (listed, next, _) = page(&router, "limit=0").await;
    assert_eq!((listed, next), (ids(&["svc_Z"]), json!("svc_Z")));
    let (listed, next, _) = page(&router, "limit=501").await;
    assert_eq!((listed.len(), next), (4, Value::Null));

    for element in &objects {
        let id = element["id"].as_str().unwrap();
        assert_eq!(&read_one(&router, &item_uri("ten_a", id)).await, element);
    }
    let b = get(&router, KEY_B, &list_uri("ten_b")).await;
    let bb = seeded_object(SEEDED_OTHERS[0]);
    assert_eq!(b.body, json!({"services": [bb], "next": null}));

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
        "%FF=1",
        "x=1",
        "limit=1&limit=2",
    ] {
        let answer = get(&router, KEY_TRUST, &format!("{a}?{query}")).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The single read answers the service identity; one of another tenant, a
/// workload principal's ID and a missing one are each 404 to the tenant's
/// `trust_admin`; every other caller is 403 for each, 401 without a usable
/// credential; a NUL in the path is 400. No read writes anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_single_read_answers_one_service_and_404_otherwise() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    let c = seeded_object(SEEDED_OTHERS[1]);
    assert_eq!(
        read_as(&router, KEY_C, &item_uri("ten_c", "svc_c")).await,
        c
    );
    for id in ["svc_c", "svc_bb", "wld_a", "svc_none"] {
        let answer = get(&router, KEY_TRUST, &item_uri("ten_a", id)).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    for id in ["svc_a", "svc_c", "svc_none"] {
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
    for uri in [item_uri("ten_a", "svc%00a"), item_uri("ten%00a", "svc_a")] {
        let answer = get(&router, KEY_TRUST, &uri).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The first service principal ID of the router's generator
/// (`SequentialIds` with seed 0).
const FIRST_ID: &str = "svc_00000000000000000000000001";

/// The create, the tenant's `trust_admin`'s: 201 with the service identity
/// at revision 1, its audiences sorted, its ID generated and its service
/// principal's (read at `.../principals/{id}`, of the same name and
/// status), and `principal.create` then `service_identity.create` in the
/// tenant. A taken name (another service's) is 409 `conflict` and writes
/// nothing (but a name is only a hint to reconcile a lost answer by:
/// [`a_renamed_create_is_replayed_as_a_second_service`]); a workload
/// principal's name and another tenant's are free. An audience not assigned to the tenant, or by a disabled
/// assignment, is 409 `conflict`; more than 1,024 audiences are 400, before
/// the tenant's status; a disabled tenant refuses any other create (409
/// `tenant_disabled`); the database refuses a name with a space and a bad
/// scope (400).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_makes_a_service_principal_and_its_identity() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = list_uri("ten_a");
    let before = snapshot(&pool).await;
    let body = create_body("payments", &["rsrv_b", "rsrv_a"], "enabled");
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
    let expected = service(
        (FIRST_ID, "ten_a", "payments"),
        (
            json!(["read"]),
            json!({"region": ["eu"]}),
            &["rsrv_a", "rsrv_b"],
        ),
        ("enabled", 1),
    );
    assert_eq!(object, expected);
    assert_eq!(
        read_one(&router, &item_uri("ten_a", FIRST_ID)).await,
        object
    );
    let principal = read_one(
        &router,
        &format!("/admin/v1/tenants/ten_a/principals/{FIRST_ID}"),
    )
    .await;
    assert_eq!(
        (
            &principal["kind"],
            &principal["name"],
            &principal["status"],
            &principal["revision"]
        ),
        (
            &json!("service"),
            &json!("payments"),
            &json!("enabled"),
            &json!(1)
        )
    );
    let (listed, _, _) = page(&router, "").await;
    assert_eq!(listed[0], FIRST_ID);

    let before = snapshot(&pool).await;
    // A taken name: the new service's, a seeded one's (a disabled one's
    // too), whatever the rest of the body.
    for name in ["payments", "billing", "batch"] {
        let answer = post(&router, KEY_TRUST, &a, &create_body(name, &[], "disabled")).await;
        assert_error(&answer, StatusCode::CONFLICT, "conflict");
    }
    // An audience not assigned, or by a disabled assignment.
    for audiences in [&["rsrv_none"][..], &["rsrv_a", "rsrv_c"][..]] {
        let answer = post(
            &router,
            KEY_TRUST,
            &a,
            &create_body("fresh", audiences, "enabled"),
        )
        .await;
        assert_error(&answer, StatusCode::CONFLICT, "conflict");
    }
    // The database's checks: an empty name, a space, a bad scope.
    for body in [
        create_body("", &[], "enabled"),
        create_body("two words", &[], "enabled"),
        with(
            create_body("fresh", &[], "enabled"),
            "max_scopes",
            json!(["a b"]),
        ),
    ] {
        let answer = post(&router, KEY_TRUST, &a, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    // Over the list-set bound: 400, in the disabled tenant too.
    let many: Vec<String> = (0..1025).map(|i| format!("rsrv_{i}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let answer = post(
        &router,
        KEY_TRUST,
        &a,
        &create_body("fresh", &many, "enabled"),
    )
    .await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    let b = list_uri("ten_b");
    let answer = post(&router, KEY_B, &b, &create_body("fresh", &many, "enabled")).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    for status in ["enabled", "disabled"] {
        let answer = post(&router, KEY_B, &b, &create_body("fresh", &[], status)).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
    }
    // `rsrv_b` is assigned to `ten_a` only: 409 for `ten_c`, on a create and
    // on an addition to its service.
    let c = list_uri("ten_c");
    let body = create_body("fresh", &["rsrv_b"], "enabled");
    let answer = post(&router, KEY_C, &c, &body).await;
    assert_error(&answer, StatusCode::CONFLICT, "conflict");
    let adds = audiences_uri("ten_c", "svc_c");
    let answer = post(&router, KEY_C, &adds, &audience_body("rsrv_b", 1)).await;
    assert_error(&answer, StatusCode::CONFLICT, "conflict");
    assert_eq!(snapshot(&pool).await, before);

    // A workload principal's name and another tenant's are free.
    let mut created = Vec::new();
    for (key, tenant, name) in [
        (KEY_TRUST, "ten_a", "deployer"),
        (KEY_C, "ten_c", "payments"),
    ] {
        let object = applied(
            &post(
                &router,
                key,
                &list_uri(tenant),
                &create_body(name, &[], "disabled"),
            )
            .await,
            StatusCode::CREATED,
        );
        assert_eq!(
            (&object["name"], &object["status"]),
            (&json!(name), &json!("disabled"))
        );
        created.push((tenant, object["id"].as_str().unwrap().to_owned()));
    }

    let mut expected = vec![
        event("principal.create", ("ten_a", FIRST_ID), None, 1),
        event("service_identity.create", ("ten_a", FIRST_ID), None, 1),
    ];
    for (tenant, id) in &created {
        let object = (*tenant, id.as_str());
        expected.push(event("principal.create", object, None, 1));
        expected.push(event("service_identity.create", object, None, 1));
    }
    assert_eq!(events(&pool).await, expected);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Why a name only hints at a lost create's outcome (public-api API-162):
/// a create applies, its answer is lost, and the identity is renamed before
/// the client searches. The search of the services by the name finds
/// nothing, yet a replay is 409 `conflict`: the service principal, which
/// the identity's rename leaves alone, still has the name. Once the
/// principal is renamed too (its own `PATCH`), the replay is a second
/// service under a new ID. So the client does not retry on an empty search;
/// an operator reconciles.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_renamed_create_is_replayed_as_a_second_service() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = list_uri("ten_a");
    let body = create_body("ledger", &["rsrv_a"], "enabled");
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
            &update_body(
                "ledger-2",
                (json!(["read"]), json!({"region": ["eu"]})),
                "enabled",
                1,
            ),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(renamed["name"], "ledger-2");

    // The search by name: every page of the list, none named `ledger`.
    let named = async |name: &str| -> Vec<String> {
        let all = get(&router, KEY_TRUST, &a).await;
        assert_status(&all, StatusCode::OK);
        assert_eq!(all.body["next"], Value::Null);
        all.body["services"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|service| service["name"] == name)
            .map(|service| service["id"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(named("ledger").await, Vec::<String>::new());
    assert_eq!(named("ledger-2").await, [FIRST_ID]);

    // The replay meets the principal's name.
    let before = snapshot(&pool).await;
    let answer = post(&router, KEY_TRUST, &a, &body).await;
    assert_error(&answer, StatusCode::CONFLICT, "conflict");
    assert_eq!(snapshot(&pool).await, before);

    // The principal renamed too: the replay is a second service.
    let principal_uri = format!("/admin/v1/tenants/ten_a/principals/{FIRST_ID}");
    let body_of_principal =
        json!({"name": "ledger-2", "status": "enabled", "expected_revision": 1});
    applied(
        &patch(&router, KEY_TRUST, &principal_uri, &body_of_principal).await,
        StatusCode::OK,
    );
    let second = applied(
        &post(&router, KEY_TRUST, &a, &body).await,
        StatusCode::CREATED,
    );
    let second_id = second["id"].as_str().unwrap().to_owned();
    assert_ne!(second_id, FIRST_ID);
    assert_eq!(named("ledger").await, [second_id.as_str()]);
    assert_eq!(named("ledger-2").await, [FIRST_ID]);
    assert_eq!(
        events(&pool).await,
        [
            event("principal.create", ("ten_a", FIRST_ID), None, 1),
            event("service_identity.create", ("ten_a", FIRST_ID), None, 1),
            event("service_identity.update", ("ten_a", FIRST_ID), Some(1), 2),
            event("principal.update", ("ten_a", FIRST_ID), Some(1), 2),
            event("principal.create", ("ten_a", &second_id), None, 1),
            event("service_identity.create", ("ten_a", &second_id), None, 1),
        ]
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The full replace writes the name, the two ceilings and the status (200,
/// revision + 1, `service_identity.update`; `.enable` or `.disable` when
/// only the status changes), its audiences and its principal unchanged; a
/// disabled identity is enabled by a full replace that changes its name and
/// both ceilings at once (`.update`), so none of its values strands it; the
/// short disable writes `status` and the revision alone
/// (`service_identity.disable`), and answers a `max_resource_constraints`
/// it cannot render as `null`, keeping it; a full replace of that identity
/// is 500 and writes nothing, at a stale revision too (its strict read
/// comes before the revision check, where the short disable's stale
/// revision is 409 `stale_revision`). In a disabled tenant only a disable-only
/// write applies; any other is 409 `tenant_disabled`, after the revision. A
/// taken name is 409 `conflict`; a stale revision 409 `stale_revision`;
/// another tenant's identity, a workload principal's ID and a missing one
/// 404, before the revision and the values.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_update_replaces_and_the_short_disable_writes_the_status_alone() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = item_uri("ten_a", "svc_a");
    let audiences = ["rsrv_a", "rsrv_b"];
    let stored = |name: &str, ceilings: (Value, Value), status: &str, revision: i64| {
        service(
            ("svc_a", "ten_a", name),
            (ceilings.0, ceilings.1, &audiences),
            (status, revision),
        )
    };
    let wider = || {
        (
            json!(["read", "write", "admin"]),
            json!({"region": ["us"], "tier": ["2"]}),
        )
    };

    let body = update_body("billing-2", wider(), "enabled", 1);
    let object = applied(&patch(&router, KEY_TRUST, &a, &body).await, StatusCode::OK);
    assert_eq!(object, stored("billing-2", wider(), "enabled", 2));
    assert_eq!(read_one(&router, &a).await, object);
    // The principal keeps its own name.
    let principal = read_one(&router, "/admin/v1/tenants/ten_a/principals/svc_a").await;
    assert_eq!(
        (&principal["name"], &principal["revision"]),
        (&json!("billing"), &json!(1))
    );
    // Status-only full replaces: the disable, then the enable; the same
    // values again: `.update`.
    let body = update_body("billing-2", wider(), "disabled", 2);
    let object = applied(&patch(&router, KEY_TRUST, &a, &body).await, StatusCode::OK);
    assert_eq!(object, stored("billing-2", wider(), "disabled", 3));
    let body = update_body("billing-2", wider(), "enabled", 3);
    let object = applied(&patch(&router, KEY_TRUST, &a, &body).await, StatusCode::OK);
    assert_eq!(object, stored("billing-2", wider(), "enabled", 4));
    let body = update_body("billing-2", wider(), "enabled", 4);
    let object = applied(&patch(&router, KEY_TRUST, &a, &body).await, StatusCode::OK);
    assert_eq!(object, stored("billing-2", wider(), "enabled", 5));
    let object = applied(
        &patch(&router, KEY_TRUST, &a, &short_disable(5)).await,
        StatusCode::OK,
    );
    assert_eq!(object, stored("billing-2", wider(), "disabled", 6));
    // A disabled service is enabled by a full replace that also changes its
    // name, scopes and constraints, here to smaller ones: no write needs
    // its old values back, so none of them can leave it stranded.
    let narrower = || (json!(["read"]), json!({}));
    let body = update_body("b", narrower(), "enabled", 6);
    let object = applied(&patch(&router, KEY_TRUST, &a, &body).await, StatusCode::OK);
    assert_eq!(object, stored("b", narrower(), "enabled", 7));
    assert_eq!(read_one(&router, &a).await, object);

    // An unrenderable `max_resource_constraints` and a stale revision: the
    // full replace reads the stored row strictly before its revision check
    // (500), the short disable reads it rendered (409 `stale_revision`);
    // neither writes anything.
    let x = item_uri("ten_a", "svc_x");
    let before = snapshot(&pool).await;
    let body = update_body("deep", (json!([]), json!({})), "disabled", 9);
    let answer = patch(&router, KEY_TRUST, &x, &body).await;
    assert_error(&answer, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    let answer = patch(&router, KEY_TRUST, &x, &short_disable(9)).await;
    assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
    assert_eq!(snapshot(&pool).await, before);

    // An unrenderable `max_resource_constraints`: the short disable
    // applies, answers `null` and keeps the stored value; a full replace is
    // a server error.
    let object = applied(
        &patch(&router, KEY_TRUST, &x, &short_disable(1)).await,
        StatusCode::OK,
    );
    let expected = with(
        with(seeded_objects()[3].clone(), "status", json!("disabled")),
        "revision",
        json!(2),
    );
    assert_eq!(object, expected);
    let stored_text: String = sqlx::query_scalar(
        "SELECT max_resource_constraints::text FROM service_identity WHERE id = 'svc_x'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored_text.replace(' ', ""), too_deep());
    let before = snapshot(&pool).await;
    let body = update_body("deep", (json!([]), json!({})), "disabled", 2);
    let answer = patch(&router, KEY_TRUST, &x, &body).await;
    assert_error(&answer, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    assert_eq!(snapshot(&pool).await, before);

    // In the disabled tenant: a disable-only write applies; a rename, a
    // wider ceiling or an enable is refused after the revision.
    let bb = item_uri("ten_b", "svc_bb");
    let same = || (json!(["read"]), json!({}));
    for body in [
        update_body("other", same(), "disabled", 1),
        update_body("old", wider(), "disabled", 1),
        update_body("old", same(), "enabled", 1),
    ] {
        let answer = patch(&router, KEY_B, &bb, &body).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
        let stale = with(body, "expected_revision", json!(2));
        let answer = patch(&router, KEY_B, &bb, &stale).await;
        assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
    }
    assert_eq!(snapshot(&pool).await, before);
    let object = applied(
        &patch(
            &router,
            KEY_B,
            &bb,
            &update_body("old", same(), "disabled", 1),
        )
        .await,
        StatusCode::OK,
    );
    let mut expected = with(seeded_object(SEEDED_OTHERS[0]), "revision", json!(2));
    assert_eq!(object, expected);
    let object = applied(
        &patch(&router, KEY_B, &bb, &short_disable(2)).await,
        StatusCode::OK,
    );
    expected["revision"] = json!(3);
    assert_eq!(object, expected);

    assert_eq!(
        events(&pool).await,
        [
            event("service_identity.update", ("ten_a", "svc_a"), Some(1), 2),
            event("service_identity.disable", ("ten_a", "svc_a"), Some(2), 3),
            event("service_identity.enable", ("ten_a", "svc_a"), Some(3), 4),
            event("service_identity.update", ("ten_a", "svc_a"), Some(4), 5),
            event("service_identity.disable", ("ten_a", "svc_a"), Some(5), 6),
            // The enable that also changes the values is an `.update`.
            event("service_identity.update", ("ten_a", "svc_a"), Some(6), 7),
            event("service_identity.disable", ("ten_a", "svc_x"), Some(1), 2),
            event("service_identity.update", ("ten_b", "svc_bb"), Some(1), 2),
            event("service_identity.disable", ("ten_b", "svc_bb"), Some(2), 3),
        ]
    );

    // A taken name; a moved revision, either way; the hidden identities
    // are 404 whatever their body's revision and values.
    let before = snapshot(&pool).await;
    let answer = patch(
        &router,
        KEY_TRUST,
        &a,
        &update_body("zed", same(), "disabled", 7),
    )
    .await;
    assert_error(&answer, StatusCode::CONFLICT, "conflict");
    for revision in [6, 8, 1] {
        for body in [
            update_body("billing-2", wider(), "disabled", revision),
            short_disable(revision),
        ] {
            let answer = patch(&router, KEY_TRUST, &a, &body).await;
            assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
        }
    }
    for id in ["svc_c", "svc_bb", "wld_a", "svc_none"] {
        for body in [
            update_body("x", same(), "enabled", 1),
            short_disable(1),
            update_body("x", same(), "disabled", 9),
            update_body("zed", same(), "enabled", 1),
        ] {
            let answer = patch(&router, KEY_TRUST, &item_uri("ten_a", id), &body).await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The audiences change one at a time: an addition (200, the identity at
/// its new revision with the audience, `service_identity.update`) and a
/// removal (the same). An audience already listed, one not assigned to the
/// tenant and one assigned by a disabled assignment are 409 `conflict`; a
/// stale revision 409 `stale_revision`; a removal of one not listed 404. A
/// disabled tenant refuses an addition (409 `tenant_disabled`) and applies
/// a removal. An addition to an identity whose `max_resource_constraints`
/// no read renders is 500 and writes nothing; a removal applies and
/// answers `null`. Another tenant's identity, a workload principal's ID
/// and a missing one are 404 before every other refusal, the disabled
/// tenant's included.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_audience_is_added_and_removed_one_at_a_time() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let z = audiences_uri("ten_a", "svc_Z");
    let audiences = |ids: &[&str], revision: i64| {
        service(
            ("svc_Z", "ten_a", "zed"),
            (json!(["read"]), json!({}), ids),
            ("enabled", revision),
        )
    };
    let object = applied(
        &post(&router, KEY_TRUST, &z, &audience_body("rsrv_b", 1)).await,
        StatusCode::OK,
    );
    assert_eq!(object, audiences(&["rsrv_b"], 2));
    let object = applied(
        &post(&router, KEY_TRUST, &z, &audience_body("rsrv_a", 2)).await,
        StatusCode::OK,
    );
    assert_eq!(object, audiences(&["rsrv_a", "rsrv_b"], 3));
    assert_eq!(read_one(&router, &item_uri("ten_a", "svc_Z")).await, object);

    let before = snapshot(&pool).await;
    for rs in ["rsrv_a", "rsrv_c", "rsrv_none"] {
        let answer = post(&router, KEY_TRUST, &z, &audience_body(rs, 3)).await;
        assert_error(&answer, StatusCode::CONFLICT, "conflict");
    }
    for revision in [2, 4] {
        let answer = post(&router, KEY_TRUST, &z, &audience_body("rsrv_c", revision)).await;
        assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
        let uri = audience_uri("ten_a", "svc_Z", "rsrv_a");
        let answer = delete(&router, KEY_TRUST, &uri, &remove_body(revision)).await;
        assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
    }
    for rs in ["rsrv_c", "rsrv_none"] {
        let uri = audience_uri("ten_a", "svc_Z", rs);
        let answer = delete(&router, KEY_TRUST, &uri, &remove_body(3)).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    assert_eq!(snapshot(&pool).await, before);

    let uri = audience_uri("ten_a", "svc_Z", "rsrv_a");
    let object = applied(
        &delete(&router, KEY_TRUST, &uri, &remove_body(3)).await,
        StatusCode::OK,
    );
    assert_eq!(object, audiences(&["rsrv_b"], 4));

    // The disabled tenant: an addition is refused (after the path, before
    // the revision), a removal applies.
    let before = snapshot(&pool).await;
    let bb = audiences_uri("ten_b", "svc_bb");
    for revision in [1, 9] {
        let answer = post(&router, KEY_B, &bb, &audience_body("rsrv_a", revision)).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
    }
    assert_eq!(snapshot(&pool).await, before);
    let object = applied(
        &delete(
            &router,
            KEY_B,
            &audience_uri("ten_b", "svc_bb", "rsrv_a"),
            &remove_body(1),
        )
        .await,
        StatusCode::OK,
    );
    let empty: &[&str] = &[];
    let expected = with(
        with(
            seeded_object(SEEDED_OTHERS[0]),
            "resource_server_ids",
            json!(empty),
        ),
        "revision",
        json!(2),
    );
    assert_eq!(object, expected);

    // An unrenderable `max_resource_constraints`.
    let before = snapshot(&pool).await;
    let x = audiences_uri("ten_a", "svc_x");
    let answer = post(&router, KEY_TRUST, &x, &audience_body("rsrv_b", 1)).await;
    assert_error(&answer, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    assert_eq!(snapshot(&pool).await, before);
    let object = applied(
        &delete(
            &router,
            KEY_TRUST,
            &audience_uri("ten_a", "svc_x", "rsrv_a"),
            &remove_body(1),
        )
        .await,
        StatusCode::OK,
    );
    let expected = with(
        with(
            seeded_objects()[3].clone(),
            "resource_server_ids",
            json!(empty),
        ),
        "revision",
        json!(2),
    );
    assert_eq!(object, expected);

    assert_eq!(
        events(&pool).await,
        [
            event("service_identity.update", ("ten_a", "svc_Z"), Some(1), 2),
            event("service_identity.update", ("ten_a", "svc_Z"), Some(2), 3),
            event("service_identity.update", ("ten_a", "svc_Z"), Some(3), 4),
            event("service_identity.update", ("ten_b", "svc_bb"), Some(1), 2),
            event("service_identity.update", ("ten_a", "svc_x"), Some(1), 2),
        ]
    );

    // The path first: 404 before the tenant's status, the revision, the
    // audience and the set.
    let before = snapshot(&pool).await;
    for (tenant, key, id) in [
        ("ten_a", KEY_TRUST, "svc_c"),
        ("ten_a", KEY_TRUST, "svc_bb"),
        ("ten_a", KEY_TRUST, "wld_a"),
        ("ten_a", KEY_TRUST, "svc_none"),
        ("ten_b", KEY_B, "svc_none"),
        ("ten_b", KEY_B, "svc_a"),
    ] {
        for (rs, revision) in [("rsrv_a", 1), ("rsrv_none", 9)] {
            let uri = audiences_uri(tenant, id);
            let answer = post(&router, key, &uri, &audience_body(rs, revision)).await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
            let uri = audience_uri(tenant, id, rs);
            let answer = delete(&router, key, &uri, &remove_body(revision)).await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Inserts `count` enabled resource servers `rsrv_n<four digits>`, each
/// assigned to `ten_a` by an enabled assignment.
async fn bulk_servers(pool: &PgPool, count: i64) {
    sqlx::query(
        "INSERT INTO resource_server \
           (id, audience, name, allowed_profiles, scopes, constraint_versions, status) \
         SELECT 'rsrv_n' || lpad(i::text, 4, '0'), 'https://n' || i || '.example', \
           'n' || i, '[\"wif\"]', '[\"read\"]', '[]', 'enabled' \
         FROM generate_series(1, $1) AS i",
    )
    .bind(count)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audience_tenant_assignment \
           (id, resource_server_id, tenant_id, allowed_profiles, allowed_scopes, \
            constraint_versions, status) \
         SELECT 'ata_' || id, id, 'ten_a', '[\"wif\"]', '[\"read\"]', '[]', 'enabled' \
         FROM resource_server WHERE starts_with(id, 'rsrv_n')",
    )
    .execute(pool)
    .await
    .unwrap();
}

/// The list-set bound: a create of 1,024 audiences applies and one of
/// 1,025 is 400; an identity at 1,024 refuses an addition at its revision
/// with 409 `conflict`, before the tenant's status (the disabled tenant's
/// `tenant_disabled` too) and after the path, while at a stale revision the
/// addition is 409 `stale_revision` in an enabled tenant and 409
/// `tenant_disabled` in a disabled one; a removal applies, then
/// an addition. A set past the bound (written with SQL) is read whole and
/// still shrinks.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_full_audience_set_refuses_an_addition_and_still_shrinks() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    bulk_servers(&pool, 1100).await;
    let all: Vec<String> = (1..=1100).map(|i| format!("rsrv_n{i:04}")).collect();
    let refs: Vec<&str> = all.iter().map(String::as_str).collect();
    let a = list_uri("ten_a");
    let answer = post(
        &router,
        KEY_TRUST,
        &a,
        &create_body("many", &refs[..1025], "enabled"),
    )
    .await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    let object = applied(
        &post(
            &router,
            KEY_TRUST,
            &a,
            &create_body("many", &refs[..1024], "enabled"),
        )
        .await,
        StatusCode::CREATED,
    );
    assert_eq!(
        object["resource_server_ids"].as_array().unwrap().len(),
        1024
    );
    let id = object["id"].as_str().unwrap().to_owned();
    let uri = audiences_uri("ten_a", &id);
    let before = snapshot(&pool).await;
    for rs in ["rsrv_a", "rsrv_none", "rsrv_c", "rsrv_n0001"] {
        let answer = post(&router, KEY_TRUST, &uri, &audience_body(rs, 1)).await;
        assert_error(&answer, StatusCode::CONFLICT, "conflict");
    }
    let answer = post(&router, KEY_TRUST, &uri, &audience_body("rsrv_a", 9)).await;
    assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
    // The tenant disabled: a set full at the expected revision is still 409
    // `conflict`, but a stale revision comes after the tenant's status, so
    // there it is 409 `tenant_disabled`.
    let set_status = async |status: &str| {
        sqlx::query("UPDATE tenant SET status = $1, revision = revision + 1 WHERE id = 'ten_a'")
            .bind(status)
            .execute(&pool)
            .await
            .unwrap();
    };
    set_status("disabled").await;
    let answer = post(&router, KEY_TRUST, &uri, &audience_body("rsrv_a", 1)).await;
    assert_error(&answer, StatusCode::CONFLICT, "conflict");
    let answer = post(&router, KEY_TRUST, &uri, &audience_body("rsrv_a", 9)).await;
    assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
    set_status("enabled").await;
    assert_eq!(snapshot(&pool).await, before);
    let removed = applied(
        &delete(
            &router,
            KEY_TRUST,
            &audience_uri("ten_a", &id, "rsrv_n0001"),
            &remove_body(1),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(
        removed["resource_server_ids"].as_array().unwrap().len(),
        1023
    );
    let added = applied(
        &post(&router, KEY_TRUST, &uri, &audience_body("rsrv_a", 2)).await,
        StatusCode::OK,
    );
    let listed = added["resource_server_ids"].as_array().unwrap();
    assert_eq!((listed.len(), &listed[0]), (1024, &json!("rsrv_a")));
    assert_eq!(added["revision"], 3);

    // Past the bound: 1,100 audiences of `svc_Z`, written with SQL.
    sqlx::query(
        "INSERT INTO service_identity_resource_server (service_id, tenant_id, resource_server_id) \
         SELECT 'svc_Z', 'ten_a', id FROM resource_server WHERE starts_with(id, 'rsrv_n')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let z = item_uri("ten_a", "svc_Z");
    let read = read_one(&router, &z).await;
    assert_eq!(read["resource_server_ids"].as_array().unwrap().len(), 1100);
    let answer = post(
        &router,
        KEY_TRUST,
        &audiences_uri("ten_a", "svc_Z"),
        &audience_body("rsrv_a", 1),
    )
    .await;
    assert_error(&answer, StatusCode::CONFLICT, "conflict");
    let shrunk = applied(
        &delete(
            &router,
            KEY_TRUST,
            &format!("{z}/audiences/rsrv_n0001"),
            &remove_body(1),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(
        shrunk["resource_server_ids"].as_array().unwrap().len(),
        1099
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Every refusal writes nothing: the request checks of every write (an
/// unknown or read-only member, `acknowledge_widening`, `tenant_id` and,
/// on an update, `resource_server_ids` included, a missing member, a wrong
/// type, a `max_resource_constraints` that is not an object or has a member
/// that is not a list of strings, a NUL, another
/// content type, a query, a NUL in the path: 400), and the credential and
/// the role on every write (401, 403; a missing or other tenant's identity,
/// a missing tenant, a stale revision and a write a disabled tenant refuses
/// are 403 for a caller without the role). No other method is a route.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_refusal_writes_nothing() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let collection = list_uri("ten_a");
    let a = item_uri("ten_a", "svc_a");
    let adds = audiences_uri("ten_a", "svc_a");
    let remove = audience_uri("ten_a", "svc_a", "rsrv_a");
    let before = snapshot(&pool).await;

    let create = create_body("fresh", &["rsrv_a"], "enabled");
    let mut bad_creates = vec![
        with(create.clone(), "id", json!("svc_x")),
        with(create.clone(), "tenant_id", json!("ten_a")),
        with(create.clone(), "revision", json!(1)),
        with(create.clone(), "expected_revision", json!(1)),
        with(create.clone(), "acknowledge_widening", json!(true)),
        with(create.clone(), "kind", json!("service")),
        with(create.clone(), "name", json!("a\u{0}b")),
        with(create.clone(), "max_scopes", json!("read")),
        with(create.clone(), "max_scopes", json!([1])),
        with(create.clone(), "max_resource_constraints", json!([])),
        with(create.clone(), "max_resource_constraints", json!(null)),
        with(
            create.clone(),
            "max_resource_constraints",
            json!({"region": "eu"}),
        ),
        with(
            create.clone(),
            "max_resource_constraints",
            json!({"region": [1]}),
        ),
        with(create.clone(), "resource_server_ids", json!("rsrv_a")),
        with(create.clone(), "status", json!("paused")),
        json!({}),
        json!("x"),
    ];
    for name in [
        "name",
        "max_scopes",
        "max_resource_constraints",
        "resource_server_ids",
        "status",
    ] {
        bad_creates.push(without(create.clone(), name));
    }
    for body in &bad_creates {
        let answer = post(&router, KEY_TRUST, &collection, body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let update = update_body("billing", (json!(["read"]), json!({})), "enabled", 1);
    let mut bad_patches = vec![
        with(update.clone(), "id", json!("svc_a")),
        with(update.clone(), "tenant_id", json!("ten_a")),
        with(update.clone(), "resource_server_ids", json!([])),
        with(update.clone(), "revision", json!(1)),
        with(update.clone(), "acknowledge_widening", json!(true)),
        with(update.clone(), "max_resource_constraints", json!("x")),
        with(
            update.clone(),
            "max_resource_constraints",
            json!({"region": ["eu"], "tier": 2}),
        ),
        with(update.clone(), "expected_revision", json!(null)),
        with(update.clone(), "status", json!("Enabled")),
        with(short_disable(1), "acknowledge_widening", json!(false)),
        with(short_disable(1), "status", json!("enabled")),
        json!({"status": "disabled"}),
        json!({}),
    ];
    for name in [
        "name",
        "max_scopes",
        "max_resource_constraints",
        "status",
        "expected_revision",
    ] {
        bad_patches.push(without(update.clone(), name));
    }
    for body in &bad_patches {
        let answer = patch(&router, KEY_TRUST, &a, body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let add = audience_body("rsrv_c", 1);
    for body in [
        with(add.clone(), "acknowledge_widening", json!(true)),
        with(add.clone(), "resource_server_ids", json!(["rsrv_c"])),
        with(add.clone(), "resource_server_id", json!(null)),
        with(add.clone(), "resource_server_id", json!("rsrv\u{0}c")),
        without(add.clone(), "resource_server_id"),
        without(add.clone(), "expected_revision"),
        json!({}),
    ] {
        let answer = post(&router, KEY_TRUST, &adds, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for body in [
        with(remove_body(1), "resource_server_id", json!("rsrv_a")),
        with(remove_body(1), "acknowledge_widening", json!(true)),
        json!({"expected_revision": "1"}),
        json!({}),
    ] {
        let answer = delete(&router, KEY_TRUST, &remove, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let writes = [
        (Method::POST, collection.clone(), create.clone()),
        (Method::PATCH, a.clone(), update.clone()),
        (Method::POST, adds.clone(), add.clone()),
        (Method::DELETE, remove.clone(), remove_body(1)),
    ];
    for (method, uri, body) in &writes {
        let body = body.to_string();
        let request = (method.clone(), uri.as_str());
        let answer = send_typed(&router, Some(KEY_TRUST), request, "text/plain", &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        let answer = send(
            &router,
            Some(KEY_TRUST),
            method.clone(),
            &format!("{uri}?x=1"),
            &body,
        )
        .await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        let nul = uri.replacen("ten_a", "ten%00a", 1);
        let answer = send(&router, Some(KEY_TRUST), method.clone(), &nul, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for (method, uri, body) in [
        (
            Method::PATCH,
            item_uri("ten_a", "svc%00a"),
            short_disable(1),
        ),
        (Method::POST, audiences_uri("ten_a", "svc%00a"), add.clone()),
        (
            Method::DELETE,
            audience_uri("ten_a", "svc%00a", "rsrv_a"),
            remove_body(1),
        ),
        (
            Method::DELETE,
            audience_uri("ten_a", "svc_a", "rsrv%00a"),
            remove_body(1),
        ),
    ] {
        let answer = send(&router, Some(KEY_TRUST), method, &uri, &body.to_string()).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(snapshot(&pool).await, before);

    // The credential and the role, on every write.
    let mut writes = writes.to_vec();
    writes.extend([
        (Method::PATCH, a.clone(), short_disable(9)),
        (Method::PATCH, item_uri("ten_a", "svc_c"), short_disable(1)),
        (
            Method::PATCH,
            item_uri("ten_a", "svc_none"),
            short_disable(1),
        ),
        (
            Method::POST,
            audiences_uri("ten_a", "svc_none"),
            add.clone(),
        ),
        (Method::POST, audiences_uri("ten_b", "svc_bb"), add.clone()),
        (
            Method::DELETE,
            audience_uri("ten_none", "svc_a", "rsrv_a"),
            remove_body(1),
        ),
        (Method::POST, list_uri("ten_b"), create.clone()),
    ]);
    for (method, uri, body) in &writes {
        let body = body.to_string();
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            let answer = send(&router, key, method.clone(), uri, &body).await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        for key in NOT_TRUST_A {
            if key == KEY_B && uri.contains("ten_b") {
                continue;
            }
            let answer = send(&router, Some(key), method.clone(), uri, &body).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
    }
    // No other method is a route: 404 with a peer.
    let body = short_disable(1).to_string();
    for (method, uri) in [
        (Method::PUT, collection.clone()),
        (Method::DELETE, collection.clone()),
        (Method::PATCH, collection.clone()),
        (Method::PUT, a.clone()),
        (Method::DELETE, a.clone()),
        (Method::POST, a.clone()),
        (Method::GET, adds.clone()),
        (Method::DELETE, adds.clone()),
        (Method::PATCH, adds.clone()),
        (Method::GET, remove.clone()),
        (Method::POST, remove.clone()),
        (Method::PATCH, remove.clone()),
    ] {
        let answer = send(&router, Some(KEY_TRUST), method, &uri, &body).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// A service identity whose tenant is not there, written past the foreign
/// keys with a `trust_admin` binding on that tenant, is 404 on the list,
/// the single read, the update and the audience writes, whatever its
/// revision, and the create under that tenant's path is 404 too; nothing is
/// written: the checks join the tenant.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_service_of_a_missing_tenant_is_404() {
    let (db, pool) = seeded().await;
    sqlx::raw_sql(
        "ALTER TABLE principal DROP CONSTRAINT principal_tenant_id_fkey; \
         ALTER TABLE service_identity DROP CONSTRAINT service_identity_tenant_id_fkey; \
         ALTER TABLE admin_role_binding DROP CONSTRAINT admin_role_binding_tenant_id_fkey; \
         INSERT INTO principal (id, tenant_id, kind, name, status) \
           VALUES ('svc_orphan', 'ten_gone', 'service', 'orphan', 'enabled'); \
         INSERT INTO service_identity \
           (id, tenant_id, name, max_scopes, max_resource_constraints, status) \
           VALUES ('svc_orphan', 'ten_gone', 'orphan', '[]', '{}', 'enabled'); \
         INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
           VALUES ('rb_gone', 'adm_trust', 'trust_admin', 'ten_gone', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = snapshot(&pool).await;
    let router = router(&pool);
    for uri in [item_uri("ten_gone", "svc_orphan"), list_uri("ten_gone")] {
        let answer = get(&router, KEY_TRUST, &uri).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    let uri = item_uri("ten_gone", "svc_orphan");
    for revision in [1, 9] {
        let body = update_body("orphan", (json!([]), json!({})), "disabled", revision);
        for body in [body, short_disable(revision)] {
            let answer = patch(&router, KEY_TRUST, &uri, &body).await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        }
        let adds = audiences_uri("ten_gone", "svc_orphan");
        let answer = post(
            &router,
            KEY_TRUST,
            &adds,
            &audience_body("rsrv_a", revision),
        )
        .await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        let remove = audience_uri("ten_gone", "svc_orphan", "rsrv_a");
        let answer = delete(&router, KEY_TRUST, &remove, &remove_body(revision)).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    // Over the list-set bound too: the tenant's 404 comes first.
    let many: Vec<String> = (0..1025).map(|i| format!("rsrv_{i}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let body = create_body("fresh", &many, "enabled");
    let answer = post(&router, KEY_TRUST, &list_uri("ten_gone"), &body).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// A service identity of `ten_a` with no service principal, written past the
/// foreign key, is 404 on the single read, the update and the audience
/// writes, and the list leaves it out; nothing is written: the checks join
/// the principal.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_service_identity_without_its_principal_is_404() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let listed = get(&router, KEY_TRUST, &list_uri("ten_a")).await;
    assert_eq!(listed.status, StatusCode::OK);
    sqlx::raw_sql(
        "ALTER TABLE service_identity \
           DROP CONSTRAINT service_identity_id_fkey; \
         INSERT INTO service_identity \
           (id, tenant_id, name, max_scopes, max_resource_constraints, status) \
           VALUES ('svc_orphan', 'ten_a', 'orphan', '[]', '{}', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = snapshot(&pool).await;
    let uri = item_uri("ten_a", "svc_orphan");
    let answer = get(&router, KEY_TRUST, &uri).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    let body = update_body("orphan", (json!([]), json!({})), "disabled", 1);
    for body in [body, short_disable(1)] {
        let answer = patch(&router, KEY_TRUST, &uri, &body).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    let adds = audiences_uri("ten_a", "svc_orphan");
    let answer = post(&router, KEY_TRUST, &adds, &audience_body("rsrv_a", 1)).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    let remove = audience_uri("ten_a", "svc_orphan", "rsrv_a");
    let answer = delete(&router, KEY_TRUST, &remove, &remove_body(1)).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    let after = get(&router, KEY_TRUST, &list_uri("ten_a")).await;
    assert_eq!(after.body, listed.body);
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// Inserts the service `id` of `ten_a`, enabled, with no audience and a
/// `max_resource_constraints` of one member, a list of one string of
/// `length` bytes.
async fn insert_big(pool: &PgPool, id: &str, length: usize) {
    let constraints = json!({ "k": ["c".repeat(length)] }).to_string();
    insert_service(
        pool,
        (id, "ten_a", id),
        ("[]", &constraints),
        &[],
        "enabled",
    )
    .await;
}

/// The page is cut by its 1 MiB budget, not only by `limit`: with
/// identities of about 400 KiB each, a page lists two, and `next` is the
/// second's ID; one of over 1 MiB is listed alone; the body of a page of
/// two is at most 1 MiB. (The big ones sort before the seeded ones, which
/// follow them on the last page.)
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_page_is_cut_by_its_byte_budget() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    for (id, length) in [
        ("svc_1", 400 * 1024),
        ("svc_2", 400 * 1024),
        ("svc_3", 400 * 1024),
        ("svc_4", 1100 * 1024),
        ("svc_5", 1),
    ] {
        insert_big(&pool, id, length).await;
    }
    let (listed, next, length) = page(&router, "").await;
    assert_eq!((listed, next), (ids(&["svc_1", "svc_2"]), json!("svc_2")));
    assert!(length <= 1_048_576, "{length}");
    let (listed, next, _) = page(&router, "after=svc_2").await;
    assert_eq!((listed, next), (ids(&["svc_3"]), json!("svc_3")));
    let (listed, next, length) = page(&router, "after=svc_3").await;
    assert_eq!((listed, next), (ids(&["svc_4"]), json!("svc_4")));
    assert!(length > 1_048_576, "{length}");
    let (listed, next, _) = page(&router, "after=svc_4").await;
    let last = ids(&["svc_5", "svc_Z", "svc_a", "svc_b", "svc_x"]);
    assert_eq!((listed, next), (last, Value::Null));
    // `limit` still bounds a page the budget would fit.
    let (listed, next, _) = page(&router, "limit=1").await;
    assert_eq!((listed, next), (ids(&["svc_1"]), json!("svc_1")));
    db.drop([pool]).await;
}

/// The bytes the list's probe counts for the service identity `id`: its
/// row with its audiences as PostgreSQL writes it as a JSON object, and its
/// ID as a JSON string.
async fn estimate(pool: &PgPool, id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT (octet_length(row_to_json(s)::text) \
           + octet_length(to_json(s.id)::text))::bigint \
         FROM (SELECT id, tenant_id, name, max_scopes, max_resource_constraints, status, \
           revision, ARRAY(SELECT r.resource_server_id FROM service_identity_resource_server r \
           WHERE r.service_id = service_identity.id \
           ORDER BY r.resource_server_id COLLATE \"C\") AS resource_server_ids \
           FROM service_identity WHERE id = $1) AS s",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The page body is measured as written, not only by the probe's estimate:
/// two identities whose estimates total exactly 1 MiB are both fetched,
/// their page would be longer (the envelope and `next`), so one is listed,
/// with `next`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_fetched_row_the_written_page_does_not_fit_is_left_out() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let first = 500_000;
    insert_big(&pool, "svc_1", first).await;
    // The second row differs from the first only in the digit of its ID
    // and name and in its string's length.
    let size = usize::try_from(estimate(&pool, "svc_1").await).unwrap();
    insert_big(&pool, "svc_2", 1_048_576 - size - (size - first)).await;
    let estimates = estimate(&pool, "svc_1").await + estimate(&pool, "svc_2").await;
    assert_eq!(estimates, 1_048_576);

    let both = [
        read_one(&router, &item_uri("ten_a", "svc_1")).await,
        read_one(&router, &item_uri("ten_a", "svc_2")).await,
    ];
    // As the page builder writes it, `next` is "svc_2" (the seeded `svc_Z`
    // follows); the same body with a `null` `next`, which is shorter, is
    // already over the budget.
    let written = json!({"services": both, "next": null});
    assert!(written.to_string().len() > 1_048_576);

    let (listed, next, length) = page(&router, "").await;
    assert_eq!((listed, next), (ids(&["svc_1"]), json!("svc_1")));
    assert!(length <= 1_048_576, "{length}");
    db.drop([pool]).await;
}
