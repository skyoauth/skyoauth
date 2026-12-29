//! The resource server routes of the admin router (S10a-1) on a real
//! database, driven with `tower::ServiceExt::oneshot` through the tests'
//! fake acceptor (`admin_http::test_support::with_admin_peer`): the page of
//! resource servers (`next` and the 1 MiB page budget included, disabled
//! ones listed) and the read of one (404 for one that does not exist); the
//! create (201), a taken audience (409 `conflict`); the full replace and the
//! short disable (200), a stale `expected_revision` (409 `stale_revision`),
//! a missing resource server (404, after the caller's role, before the
//! revision); a stored `constraint_versions` that cannot be rendered
//! (`null`); the request checks and the database checks (400) and the
//! credential and role checks (401, 403), each refusal writing nothing; and
//! the audit chain intact after the writes.
//!
//! The operators, tenant, resource servers and policy row are seeded with
//! plain SQL; every other resource server comes from the routes.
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

/// An instance `security_admin` (`adm_sec1`).
const KEY_SEC1: &str = "spki-sha256:sec1";
/// An instance `auditor` (`adm_aud`).
const KEY_AUD: &str = "spki-sha256:aud";
/// `ten_a`'s `trust_admin` (`adm_trust`).
const KEY_TRUST: &str = "spki-sha256:trust";
/// `ten_a`'s `client_admin` (`adm_client`).
const KEY_CLIENT: &str = "spki-sha256:client";
/// No credential has it.
const KEY_UNKNOWN: &str = "spki-sha256:unknown";
/// The disabled credential of an instance `security_admin` (`adm_off`).
const KEY_OFF: &str = "spki-sha256:off";

const ANCHOR: &str = "deployment/operator-ca";

const SERVERS: &str = "/admin/v1/resource-servers";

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

fn server_uri(id: &str) -> String {
    format!("{SERVERS}/{id}")
}

/// The resource server object `id`, as every route answers it.
fn server(
    (id, audience, name): (&str, &str, &str),
    (profiles, scopes, constraint_versions): (Value, Value, Value),
    (status, revision): (&str, i64),
) -> Value {
    json!({
        "id": id, "audience": audience, "name": name, "allowed_profiles": profiles,
        "scopes": scopes, "constraint_versions": constraint_versions, "status": status,
        "revision": revision,
    })
}

/// The `constraint_versions` of [`create_body`]: a schema of two versions.
fn created_versions() -> Value {
    json!([
        {"version": 1, "dimensions": {"region": {"required": true}}},
        {"version": 2, "dimensions": {"region": {"required": true}, "team": {"required": false}}},
    ])
}

/// The `constraint_versions` of [`update_body`]: a schema whose version 1
/// defines no dimension.
fn updated_versions() -> Value {
    json!([{"version": 1, "dimensions": {}}])
}

/// A create body of `audience`.
fn create_body(audience: &str) -> Value {
    json!({
        "audience": audience, "name": "new api", "allowed_profiles": ["wif", "human_cli"],
        "scopes": ["read", "write"], "constraint_versions": created_versions(),
        "status": "enabled",
    })
}

/// A full replace body at `expected_revision`.
fn update_body(expected_revision: i64) -> Value {
    json!({
        "name": "renamed", "allowed_profiles": ["human_session"], "scopes": ["admin:all"],
        "constraint_versions": updated_versions(), "status": "enabled",
        "expected_revision": expected_revision,
    })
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

/// A `constraint_versions` text nested deeper than `serde_json`'s
/// recursion limit: valid `jsonb`, but no read can render it.
fn too_deep() -> String {
    format!("{}{}", "[".repeat(200), "]".repeat(200))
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

/// Inserts the resource server `id` with `audience`, `name`, the lists as
/// `jsonb` text, and `status`, at revision 1.
async fn insert_server(
    pool: &PgPool,
    (id, audience, name): (&str, &str, &str),
    (profiles, scopes, constraint_versions): (&str, &str, &str),
    status: &str,
) {
    sqlx::query(
        "INSERT INTO resource_server \
           (id, audience, name, allowed_profiles, scopes, constraint_versions, status) \
         VALUES ($1, $2, $3, $4::jsonb, $5::jsonb, $6::jsonb, $7)",
    )
    .bind(id)
    .bind(audience)
    .bind(name)
    .bind(profiles)
    .bind(scopes)
    .bind(constraint_versions)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
}

/// The seeded database (plain SQL): the policy row, the tenant `ten_a`,
/// the resource servers `rsrv_Z` (enabled; byte-wise before the lowercase
/// IDs), `rsrv_a` (enabled), `rsrv_b` (disabled) and `rsrv_c` (enabled,
/// its `constraint_versions` [`too_deep`]), each at revision 1, and the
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
    sqlx::query(
        "INSERT INTO tenant (id, name, secret_namespace, status) \
         VALUES ('ten_a', 'Tenant A', 'ns_a', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let deep = too_deep();
    for (id, audience, name, lists, status) in [
        (
            "rsrv_Z",
            "https://z.example",
            "zed",
            ("[]", "[]", "[1]"),
            "enabled",
        ),
        (
            "rsrv_a",
            "https://a.example",
            "api a",
            (r#"["wif"]"#, r#"["read"]"#, "[]"),
            "enabled",
        ),
        (
            "rsrv_b",
            "https://b.example",
            "api b",
            (r#"["human_cli","human_session"]"#, "[]", r#"[{"v":1}]"#),
            "disabled",
        ),
        (
            "rsrv_c",
            "https://c.example",
            "api c",
            (r#"["wif"]"#, r#"["read"]"#, deep.as_str()),
            "enabled",
        ),
    ] {
        insert_server(&pool, (id, audience, name), lists, status).await;
    }
    let on = "enabled";
    for (admin, key, credential_status, role, tenant) in [
        ("adm_sec1", KEY_SEC1, on, "security_admin", None),
        ("adm_aud", KEY_AUD, on, "auditor", None),
        ("adm_trust", KEY_TRUST, on, "trust_admin", Some("ten_a")),
        ("adm_client", KEY_CLIENT, on, "client_admin", Some("ten_a")),
        ("adm_off", KEY_OFF, "disabled", "security_admin", None),
    ] {
        insert_operator(&pool, (admin, key, credential_status), (role, tenant)).await;
    }
    (db, pool)
}

/// The seeded resource servers, as the routes answer them.
fn seeded_objects() -> [Value; 4] {
    [
        server(
            ("rsrv_Z", "https://z.example", "zed"),
            (json!([]), json!([]), json!([1])),
            ("enabled", 1),
        ),
        server(
            ("rsrv_a", "https://a.example", "api a"),
            (json!(["wif"]), json!(["read"]), json!([])),
            ("enabled", 1),
        ),
        server(
            ("rsrv_b", "https://b.example", "api b"),
            (
                json!(["human_cli", "human_session"]),
                json!([]),
                json!([{"v": 1}]),
            ),
            ("disabled", 1),
        ),
        server(
            ("rsrv_c", "https://c.example", "api c"),
            (json!(["wif"]), json!(["read"]), Value::Null),
            ("enabled", 1),
        ),
    ]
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

/// The object of an applied write's body, which must be exactly
/// `{"result":"applied","object":...}`.
#[track_caller]
fn applied(answer: &Answer, status: StatusCode) -> Value {
    assert_status(answer, status);
    assert_eq!(members(&answer.body), names(&["result", "object"]));
    assert_eq!(answer.body["result"], "applied");
    answer.body["object"].clone()
}

/// Every row a resource server route may write, as text: the events and
/// the resource servers.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in [
        "SELECT id || ':' || action || ':' || object_id || ':' || outcome || ':' \
           || coalesce(previous_revision::text, '-') || ':' || new_revision \
         FROM audit_event ORDER BY sequence",
        "SELECT id || ':' || audience || ':' || name || ':' || allowed_profiles::text || ':' \
           || scopes::text || ':' || constraint_versions::text || ':' || status || ':' \
           || revision FROM resource_server ORDER BY id",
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

/// `GET uri` as `KEY_SEC1`: 200 and the bare object, whatever the query
/// (one is ignored).
async fn read_one(router: &Router, uri: &str) -> Value {
    let answer = get(router, KEY_SEC1, uri).await;
    assert_status(&answer, StatusCode::OK);
    for query in ["limit=x", "after=a%00b&x=1"] {
        let again = get(router, KEY_SEC1, &format!("{uri}?{query}")).await;
        assert_status(&again, StatusCode::OK);
        assert_eq!(again.body, answer.body, "{uri}?{query}");
    }
    answer.body
}

/// The page of `SERVERS?query`, read by `KEY_SEC1`: the IDs it lists, its
/// `next` and its body's length.
async fn page(router: &Router, query: &str) -> (Vec<String>, Value, usize) {
    let answer = get(router, KEY_SEC1, &format!("{SERVERS}?{query}")).await;
    assert_status(&answer, StatusCode::OK);
    assert_eq!(members(&answer.body), names(&["resource_servers", "next"]));
    let ids = answer.body["resource_servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|server| server["id"].as_str().unwrap().to_owned())
        .collect();
    (ids, answer.body["next"].clone(), answer.length)
}

fn ids(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|id| (*id).to_owned()).collect()
}

/// The page by ID byte-wise, disabled ones included, its `next` the last
/// ID exactly when one follows (a full last page has `null`), the read of
/// one resource server (the list's element, whatever the query; 404 for
/// one that does not exist), each an instance `security_admin`'s only (403
/// otherwise, an instance `auditor` and a tenant's roles included; 401 without a usable
/// credential, before a missing one's 404); a stored `constraint_versions`
/// no read can render is `null`; a bad query is 400. No read writes
/// anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_list_pages_and_the_single_read_answers_the_resource_server() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;

    let objects = seeded_objects();
    let all = get(&router, KEY_SEC1, SERVERS).await;
    assert_status(&all, StatusCode::OK);
    assert_eq!(
        all.body,
        json!({"resource_servers": objects.clone(), "next": null})
    );
    // The members in the contract's order, as written.
    let first = get(
        &router,
        KEY_SEC1,
        &format!("{SERVERS}?limit=1&after=rsrv_Z"),
    )
    .await;
    let expected = concat!(
        r#"{"resource_servers":[{"id":"rsrv_a","audience":"https://a.example","#,
        r#""name":"api a","allowed_profiles":["wif"],"scopes":["read"],"#,
        r#""constraint_versions":[],"status":"enabled","revision":1}],"next":"rsrv_a"}"#
    );
    assert_eq!(first.length, expected.len());
    assert_eq!(first.body, serde_json::from_str::<Value>(expected).unwrap());

    let (listed, next, _) = page(&router, "limit=2").await;
    assert_eq!(
        (listed, next),
        (ids(&["rsrv_Z", "rsrv_a"]), json!("rsrv_a"))
    );
    let (listed, next, _) = page(&router, "limit=2&after=rsrv_a").await;
    assert_eq!((listed, next), (ids(&["rsrv_b", "rsrv_c"]), Value::Null));
    let (listed, next, _) = page(&router, "limit=4").await;
    assert_eq!((listed.len(), next), (4, Value::Null));
    let (listed, next, _) = page(&router, "after=rsrv_c").await;
    assert_eq!((listed, next), (Vec::<String>::new(), Value::Null));
    // `after` need not be an ID that exists.
    let (listed, next, _) = page(&router, "limit=1&after=rsrv_aa").await;
    assert_eq!((listed, next), (ids(&["rsrv_b"]), json!("rsrv_b")));
    // A limit of 0 is 1, and one over the most is the most.
    let (listed, next, _) = page(&router, "limit=0").await;
    assert_eq!((listed, next), (ids(&["rsrv_Z"]), json!("rsrv_Z")));
    let (listed, next, _) = page(&router, "limit=501").await;
    assert_eq!((listed.len(), next), (4, Value::Null));

    for element in &objects {
        let id = element["id"].as_str().unwrap();
        assert_eq!(&read_one(&router, &server_uri(id)).await, element);
    }
    let none = server_uri("rsrv_none");
    assert_error(
        &get(&router, KEY_SEC1, &none).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );

    for uri in [SERVERS, &server_uri("rsrv_a"), &none] {
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            let answer = send(&router, key, Method::GET, uri, "").await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        for key in [KEY_AUD, KEY_TRUST, KEY_CLIENT] {
            let answer = get(&router, key, uri).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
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
        let answer = get(&router, KEY_SEC1, &format!("{SERVERS}?{query}")).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    // U+FFFD sent as itself is a cursor like any other: byte-wise after
    // every seeded ID, so its page is empty.
    let (listed, next, _) = page(&router, "after=%EF%BF%BD").await;
    assert_eq!((listed, next), (Vec::<String>::new(), Value::Null));
    let answer = get(&router, KEY_SEC1, &server_uri("rsrv%00a")).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The page is cut by its 1 MiB budget, not only by `limit`: with
/// resource servers of about 400 KiB each, a page lists two, and `next`
/// is the second's ID; one of over 1 MiB is listed alone; the body of a
/// page of two is at most 1 MiB. (The big ones sort before the seeded
/// ones, which follow them on the last page.)
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_page_is_cut_by_its_byte_budget() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let big = "n".repeat(400 * 1024);
    let huge = "h".repeat(1100 * 1024);
    for (id, name) in [
        ("rsrv_1", big.as_str()),
        ("rsrv_2", big.as_str()),
        ("rsrv_3", big.as_str()),
        ("rsrv_4", huge.as_str()),
        ("rsrv_5", "small"),
    ] {
        let audience = format!("https://{id}.example");
        let lists = (r#"["wif"]"#, "[]", "[]");
        insert_server(&pool, (id, &audience, name), lists, "enabled").await;
    }
    let (listed, next, length) = page(&router, "").await;
    assert_eq!(
        (listed, next),
        (ids(&["rsrv_1", "rsrv_2"]), json!("rsrv_2"))
    );
    assert!(length <= 1_048_576, "{length}");
    let (listed, next, _) = page(&router, "after=rsrv_2").await;
    assert_eq!((listed, next), (ids(&["rsrv_3"]), json!("rsrv_3")));
    let (listed, next, length) = page(&router, "after=rsrv_3").await;
    assert_eq!((listed, next), (ids(&["rsrv_4"]), json!("rsrv_4")));
    assert!(length > 1_048_576, "{length}");
    let (listed, next, _) = page(&router, "after=rsrv_4").await;
    let last = ids(&["rsrv_5", "rsrv_Z", "rsrv_a", "rsrv_b", "rsrv_c"]);
    assert_eq!((listed, next), (last, Value::Null));
    // `limit` still bounds a page the budget would fit.
    let (listed, next, _) = page(&router, "limit=1").await;
    assert_eq!((listed, next), (ids(&["rsrv_1"]), json!("rsrv_1")));
    db.drop([pool]).await;
}

/// The bytes the list's probe counts for the resource server `id`: its row
/// as PostgreSQL writes it as a JSON object, and its ID as a JSON string.
async fn estimate(pool: &PgPool, id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT (octet_length(row_to_json(s)::text) \
           + octet_length(to_json(s.id)::text))::bigint \
         FROM (SELECT id, audience, name, allowed_profiles, scopes, constraint_versions, \
           status, revision FROM resource_server WHERE id = $1) AS s",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The page body is measured as written, not only by the probe's estimate:
/// two resource servers whose estimates total exactly 1 MiB are both
/// fetched, their page would be longer (the envelope and `next`), so one is
/// listed, with `next`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_fetched_row_the_written_page_does_not_fit_is_left_out() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let lists = (r#"["wif"]"#, "[]", "[]");
    let first = 500_000;
    let name = "n".repeat(first);
    let row = ("rsrv_1", "https://rsrv_1.example", name.as_str());
    insert_server(&pool, row, lists, "enabled").await;
    // The second row differs from the first only in the digit of its ID and
    // audience and in its name's length.
    let size = usize::try_from(estimate(&pool, "rsrv_1").await).unwrap();
    let name = "n".repeat(1_048_576 - size - (size - first));
    let row = ("rsrv_2", "https://rsrv_2.example", name.as_str());
    insert_server(&pool, row, lists, "enabled").await;
    let estimates = estimate(&pool, "rsrv_1").await + estimate(&pool, "rsrv_2").await;
    assert_eq!(estimates, 1_048_576);

    let both = [
        read_one(&router, &server_uri("rsrv_1")).await,
        read_one(&router, &server_uri("rsrv_2")).await,
    ];
    // As the page builder measures it: no row follows the two.
    let written = json!({"resource_servers": both, "next": null});
    assert!(written.to_string().len() > 1_048_576);

    let (listed, next, length) = page(&router, "").await;
    assert_eq!((listed, next), (ids(&["rsrv_1"]), json!("rsrv_1")));
    assert!(length <= 1_048_576, "{length}");
    db.drop([pool]).await;
}

/// A create is applied at once (201) with a generated ID, audited as
/// `resource_server.create` at revision 1, and is then the read's and the
/// list's; an audience another resource server has, enabled or disabled,
/// is 409 `conflict` and writes nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_is_applied_and_a_taken_audience_is_a_conflict() {
    let (db, pool) = seeded().await;
    let router = router(&pool);

    let body = create_body("https://new.example/api");
    let object = applied(
        &post(&router, KEY_SEC1, SERVERS, &body).await,
        StatusCode::CREATED,
    );
    let id = object["id"].as_str().unwrap().to_owned();
    assert!(id.starts_with("rsrv_"), "{id}");
    assert_eq!(
        object,
        server(
            (&id, "https://new.example/api", "new api"),
            (
                json!(["wif", "human_cli"]),
                json!(["read", "write"]),
                created_versions()
            ),
            ("enabled", 1),
        )
    );
    assert_eq!(read_one(&router, &server_uri(&id)).await, object);
    let all = get(&router, KEY_SEC1, SERVERS).await;
    let listed = all.body["resource_servers"].as_array().unwrap();
    assert!(listed.contains(&object));
    assert_eq!(
        events(&pool).await,
        [event("resource_server.create", &id, None, 1)]
    );

    // A disabled create.
    let body = with(
        create_body("https://off.example"),
        "status",
        json!("disabled"),
    );
    let off = applied(
        &post(&router, KEY_SEC1, SERVERS, &body).await,
        StatusCode::CREATED,
    );
    assert_eq!(off["status"], "disabled");
    assert_ne!(off["id"], object["id"]);

    let before = snapshot(&pool).await;
    for audience in [
        "https://new.example/api",
        "https://a.example",
        "https://b.example",
        "https://off.example",
    ] {
        let answer = post(&router, KEY_SEC1, SERVERS, &create_body(audience)).await;
        assert_error(&answer, StatusCode::CONFLICT, "conflict");
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The full replace writes every mutable member (200, revision + 1,
/// `resource_server.update`; `.enable` or `.disable` when only the status
/// changes); the short disable writes `status` and the revision alone
/// (`resource_server.disable`), on a disabled resource server too, and on
/// one whose stored `constraint_versions` no read can render (answered
/// `null`, the stored value kept). A stale revision is 409
/// `stale_revision`; a missing resource server 404, before its revision.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_update_replaces_and_the_short_disable_writes_the_status_alone() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = server_uri("rsrv_a");

    let object = applied(
        &patch(&router, KEY_SEC1, &a, &update_body(1)).await,
        StatusCode::OK,
    );
    let replaced = server(
        ("rsrv_a", "https://a.example", "renamed"),
        (
            json!(["human_session"]),
            json!(["admin:all"]),
            updated_versions(),
        ),
        ("enabled", 2),
    );
    assert_eq!(object, replaced);
    assert_eq!(read_one(&router, &a).await, replaced);

    // Status-only full replaces: the disable, then the enable.
    let body = with(update_body(2), "status", json!("disabled"));
    let object = applied(&patch(&router, KEY_SEC1, &a, &body).await, StatusCode::OK);
    assert_eq!(
        (&object["status"], &object["revision"]),
        (&json!("disabled"), &json!(3))
    );
    let object = applied(
        &patch(&router, KEY_SEC1, &a, &update_body(3)).await,
        StatusCode::OK,
    );
    assert_eq!(
        (&object["status"], &object["revision"]),
        (&json!("enabled"), &json!(4))
    );

    // The short disable: the status and the revision, nothing else.
    let object = applied(
        &patch(&router, KEY_SEC1, &a, &short_disable(4)).await,
        StatusCode::OK,
    );
    let disabled = with(
        with(replaced.clone(), "status", json!("disabled")),
        "revision",
        json!(5),
    );
    assert_eq!(object, disabled);
    // Again, on the disabled resource server.
    let object = applied(
        &patch(&router, KEY_SEC1, &a, &short_disable(5)).await,
        StatusCode::OK,
    );
    assert_eq!(object, with(disabled.clone(), "revision", json!(6)));

    // An unrenderable `constraint_versions`: the short disable applies,
    // answers `null` and keeps the stored value.
    let c = server_uri("rsrv_c");
    let object = applied(
        &patch(&router, KEY_SEC1, &c, &short_disable(1)).await,
        StatusCode::OK,
    );
    let expected = with(seeded_objects()[3].clone(), "status", json!("disabled"));
    assert_eq!(object, with(expected, "revision", json!(2)));
    let stored: String = sqlx::query_scalar(
        "SELECT constraint_versions::text FROM resource_server WHERE id = 'rsrv_c'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored.replace(' ', ""), too_deep());

    assert_eq!(
        events(&pool).await,
        [
            event("resource_server.update", "rsrv_a", Some(1), 2),
            event("resource_server.disable", "rsrv_a", Some(2), 3),
            event("resource_server.enable", "rsrv_a", Some(3), 4),
            event("resource_server.disable", "rsrv_a", Some(4), 5),
            event("resource_server.disable", "rsrv_a", Some(5), 6),
            event("resource_server.disable", "rsrv_c", Some(1), 2),
        ]
    );

    // A moved revision, either way; a missing resource server is 404
    // whatever its body's revision and values.
    let before = snapshot(&pool).await;
    for revision in [5, 7, 1] {
        for body in [update_body(revision), short_disable(revision)] {
            let answer = patch(&router, KEY_SEC1, &a, &body).await;
            assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
        }
    }
    let none = server_uri("rsrv_none");
    for body in [
        update_body(1),
        short_disable(1),
        update_body(9),
        with(update_body(1), "name", json!("")),
        with(update_body(1), "scopes", json!(["a b"])),
    ] {
        let answer = patch(&router, KEY_SEC1, &none, &body).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Every refusal writes nothing: the request checks (an unknown, read-only,
/// immutable or repeated member, `acknowledge_widening` included, a
/// missing member, a wrong type, a NUL, another content type, a query, a
/// body over 64 KiB, a NUL in the path: 400), the database checks (400),
/// and the credential and the role on every write (401, 403; a missing
/// resource server is 403 for a caller without the role, never 404, and a
/// value a database check refuses is 403 for one too).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_refusal_writes_nothing() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = server_uri("rsrv_a");
    let create = create_body("https://new.example");
    let field = |name: &str, value: Value| with(create.clone(), name, value);
    let mut bad_creates = vec![
        field("id", json!("rsrv_x")),
        field("revision", json!(1)),
        field("expected_revision", json!(1)),
        field("tenant_id", json!(null)),
        field("acknowledge_widening", json!(true)),
        field("audience", json!(null)),
        field("audience", json!(5)),
        field("audience", json!("https://a.example/\u{0}")),
        field("name", json!(null)),
        field("name", json!("a\u{0}b")),
        field("allowed_profiles", json!("wif")),
        field("allowed_profiles", json!(["Wif"])),
        field("allowed_profiles", json!(["other"])),
        field("allowed_profiles", json!([null])),
        field("allowed_profiles", json!([{"wif": null}])),
        field("allowed_profiles", json!(null)),
        field("scopes", json!("read")),
        field("scopes", json!([1])),
        field("scopes", json!(null)),
        field("constraint_versions", json!({})),
        field("constraint_versions", json!(null)),
        field("constraint_versions", json!(["a\u{0}b"])),
        field("status", json!("paused")),
        field("status", json!("Enabled")),
        field("status", json!(null)),
        json!([create.clone()]),
        json!("x"),
        json!({}),
        // What the database checks refuse.
        field("audience", json!("")),
        field("audience", json!("https://a.example/a b")),
        field("audience", json!("https://a.example/caf\u{e9}")),
        field("audience", json!(format!("https://{}", "a".repeat(2048)))),
        field("name", json!("")),
        field("scopes", json!(["a b"])),
        field("scopes", json!([""])),
        field("scopes", json!(["caf\u{e9}"])),
    ];
    for name in [
        "audience",
        "name",
        "allowed_profiles",
        "scopes",
        "constraint_versions",
        "status",
    ] {
        bad_creates.push(without(create.clone(), name));
    }
    let update = update_body(1);
    let changed = |name: &str, value: Value| with(update.clone(), name, value);
    let mut bad_patches = vec![
        changed("audience", json!("https://a.example")),
        changed("id", json!("rsrv_a")),
        changed("revision", json!(1)),
        changed("acknowledge_widening", json!(true)),
        changed("expected_revision", json!("1")),
        changed("expected_revision", json!(null)),
        changed("allowed_profiles", json!(["other"])),
        changed("status", json!("paused")),
        changed("name", json!("")),
        changed("scopes", json!(["a b"])),
        with(short_disable(1), "status", json!("enabled")),
        with(short_disable(1), "status", json!(null)),
        with(short_disable(1), "audience", json!("https://a.example")),
        with(short_disable(1), "acknowledge_widening", json!(false)),
        with(short_disable(1), "name", json!("api a")),
        with(short_disable(1), "expected_revision", json!(1.5)),
        json!({"status": "disabled"}),
        json!({"expected_revision": 1}),
        json!({}),
        json!([short_disable(1)]),
    ];
    for name in [
        "name",
        "allowed_profiles",
        "scopes",
        "constraint_versions",
        "status",
        "expected_revision",
    ] {
        bad_patches.push(without(update.clone(), name));
    }
    let before = snapshot(&pool).await;
    for body in &bad_creates {
        let answer = post(&router, KEY_SEC1, SERVERS, body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for body in &bad_patches {
        let answer = patch(&router, KEY_SEC1, &a, body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    // A repeated member, a body over its bound, another content type, a
    // query, a NUL in the path.
    let repeated_create = create.to_string().replacen('{', r#"{"name":"twice","#, 1);
    let repeated_patch = r#"{"status":"disabled","status":"disabled","expected_revision":1}"#;
    let oversized = field("name", json!("n".repeat(64 * 1024))).to_string();
    for (method, uri, body) in [
        (Method::POST, SERVERS.to_owned(), repeated_create),
        (Method::PATCH, a.clone(), repeated_patch.to_owned()),
        (Method::POST, SERVERS.to_owned(), oversized),
    ] {
        let answer = send(&router, Some(KEY_SEC1), method, &uri, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for (method, uri, body) in [
        (Method::POST, SERVERS.to_owned(), create.to_string()),
        (Method::PATCH, a.clone(), short_disable(1).to_string()),
    ] {
        for content_type in ["text/plain", "application/merge-patch+json"] {
            let request = (method.clone(), uri.as_str());
            let answer = send_typed(&router, Some(KEY_SEC1), request, content_type, &body).await;
            assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        }
        let with_query = format!("{uri}?x=1");
        let answer = send(&router, Some(KEY_SEC1), method, &with_query, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let nul = server_uri("rsrv%00a");
    let body = short_disable(1).to_string();
    let answer = send(&router, Some(KEY_SEC1), Method::PATCH, &nul, &body).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(snapshot(&pool).await, before);

    // The credential and the role, on every write; a missing resource
    // server and a value the database refuses are the role's 403 too.
    let writes = [
        (Method::POST, SERVERS.to_owned(), create.clone()),
        (
            Method::POST,
            SERVERS.to_owned(),
            field("audience", json!("")),
        ),
        (
            Method::POST,
            SERVERS.to_owned(),
            create_body("https://a.example"),
        ),
        (Method::PATCH, a.clone(), update_body(1)),
        (Method::PATCH, a.clone(), short_disable(1)),
        (Method::PATCH, a.clone(), short_disable(9)),
        (Method::PATCH, server_uri("rsrv_none"), short_disable(1)),
        (Method::PATCH, server_uri("rsrv_none"), update_body(1)),
    ];
    for (method, uri, body) in &writes {
        let body = body.to_string();
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            let answer = send(&router, key, method.clone(), uri, &body).await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        for key in [KEY_AUD, KEY_TRUST, KEY_CLIENT] {
            let answer = send(&router, Some(key), method.clone(), uri, &body).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A create or a full replace whose `constraint_versions` is not in the
/// schema form is 400 `invalid_request`, a replace to `disabled` that
/// changes it too; a replace whose version 1 leaves out a dimension an
/// enabled action of the server requires is 409 `conflict`, and applies once
/// that action is disabled. Neither refusal writes anything. A status-only
/// replace to `disabled` and the short disable apply to a server whose
/// stored value is not in the form (`rsrv_Z` stores `[1]`), and a
/// status-only enable of it is 400.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_constraint_schema_is_checked_on_a_create_and_a_replace() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = server_uri("rsrv_a");
    let malformed = [
        json!([]),
        json!([1]),
        json!([{"v": 1}]),
        json!([{"version": 2, "dimensions": {}}]),
        json!([{"version": 1, "dimensions": {"authorization": {"required": true}}}]),
        json!([{"version": 1, "dimensions": {}}, {"version": 1, "dimensions": {}}]),
    ];
    let before = snapshot(&pool).await;
    for versions in &malformed {
        let body = with(
            create_body("https://new.example"),
            "constraint_versions",
            versions.clone(),
        );
        let answer = post(&router, KEY_SEC1, SERVERS, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        for status in ["enabled", "disabled"] {
            let body = with(update_body(1), "constraint_versions", versions.clone());
            let body = with(body, "status", json!(status));
            let answer = patch(&router, KEY_SEC1, &a, &body).await;
            assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        }
    }
    assert_eq!(snapshot(&pool).await, before);

    // `rsrv_a` defines `region`, which its enabled action then requires.
    let region = json!([{"version": 1, "dimensions": {"region": {"required": true}}}]);
    let body = with(update_body(1), "constraint_versions", region);
    applied(&patch(&router, KEY_SEC1, &a, &body).await, StatusCode::OK);
    sqlx::query(
        "INSERT INTO resource_action (id, resource_server_id, action_name, required_scopes, \
           accepted_profiles, required_resource_dimensions, live_check_required, status) \
         VALUES ('act_a', 'rsrv_a', 'deploy', '[\"read\"]', '[\"wif\"]', '[\"region\"]', \
           false, 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = snapshot(&pool).await;
    for body in [
        update_body(2),
        with(update_body(2), "status", json!("disabled")),
        with(
            update_body(2),
            "constraint_versions",
            json!([
                {"version": 1, "dimensions": {}},
                {"version": 2, "dimensions": {"region": {"required": true}}},
            ]),
        ),
    ] {
        let answer = patch(&router, KEY_SEC1, &a, &body).await;
        assert_error(&answer, StatusCode::CONFLICT, "conflict");
    }
    assert_eq!(snapshot(&pool).await, before);
    sqlx::query(
        "UPDATE resource_action SET status = 'disabled', revision = revision + 1 \
         WHERE id = 'act_a'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let object = applied(
        &patch(&router, KEY_SEC1, &a, &update_body(2)).await,
        StatusCode::OK,
    );
    assert_eq!(object["constraint_versions"], updated_versions());

    // `rsrv_Z` (enabled) stores `[1]`: a status-only replace to `disabled`
    // and the short disable apply; a status-only enable is 400.
    let z = server_uri("rsrv_Z");
    let stored = json!({
        "name": "zed", "allowed_profiles": [], "scopes": [], "constraint_versions": [1],
        "status": "disabled", "expected_revision": 1,
    });
    let object = applied(&patch(&router, KEY_SEC1, &z, &stored).await, StatusCode::OK);
    assert_eq!(object["revision"], 2);
    let object = applied(
        &patch(&router, KEY_SEC1, &z, &short_disable(2)).await,
        StatusCode::OK,
    );
    assert_eq!(object["revision"], 3);
    let before = snapshot(&pool).await;
    let enable = with(
        with(stored, "status", json!("enabled")),
        "expected_revision",
        json!(3),
    );
    let answer = patch(&router, KEY_SEC1, &z, &enable).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(
        events(&pool).await,
        [
            event("resource_server.update", "rsrv_a", Some(1), 2),
            event("resource_server.update", "rsrv_a", Some(2), 3),
            event("resource_server.disable", "rsrv_Z", Some(1), 2),
            event("resource_server.disable", "rsrv_Z", Some(2), 3),
        ]
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}
