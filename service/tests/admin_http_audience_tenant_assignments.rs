//! The audience tenant assignment routes of the admin router (S10a-2) on a
//! real database, driven with `tower::ServiceExt::oneshot` through the
//! tests' fake acceptor (`admin_http::test_support::with_admin_peer`): the
//! page of one resource server's assignments (the cursor, `next` and the
//! 1 MiB page budget included, disabled ones listed, another server's never)
//! and the read of one (404 for one that does not exist or is another
//! server's); the create (201), a missing tenant (404), a disabled tenant
//! (409 `tenant_disabled`), a second assignment of a tenant (409
//! `conflict`); the full replace and the short disable (200), a stale
//! `expected_revision` (409 `stale_revision`), a disabled tenant (only a
//! disable-only update applies); the path's resource server, checked after
//! the caller's role and before the library's refusals (404 for a missing
//! one, a disabled body tenant included, and for an assignment of another
//! server, writing nothing); a stored `constraint_versions` that cannot be
//! rendered (`null`, and its full replace 500); the request checks (400)
//! and the credential and role checks (401, 403), each refusal writing
//! nothing; an assignment enable while a grant audience addition that needs
//! it is pending; and the audit chain intact after the writes.
//!
//! The operators, tenants, resource servers, assignments and policy row
//! are seeded with plain SQL, the grant of the pending addition with the
//! registry's test writers; every other assignment comes from the routes.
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
    admin::{self, AdminRequest},
    admin_http::{AdminState, admin_router, test_support::with_admin_peer},
    ids::test_support::SequentialIds,
    operation::{Clock, Gated},
    persistence::{
        self, PgPool,
        registry::{
            self, ActivationState, AssertionProfile, BindingProfile, ChainVerdict, GrantMode,
            JsonObject, NewPrincipal, NewPrincipalBinding, NewServiceGrant, NewTrustSource,
            PrincipalKind, ReplayMode, Status, TrustSourceKind, verify_audit_chain,
        },
    },
};
use tower::ServiceExt;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
const DAY: u64 = 86_400_000_000;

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

const DISCOVERY: &str =
    "https://token.actions.githubusercontent.com/.well-known/openid-configuration";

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

/// The assignment list of the resource server `rs`.
fn list_uri(rs: &str) -> String {
    format!("/admin/v1/resource-servers/{rs}/tenant-assignments")
}

/// The assignment `id` under the resource server `rs`.
fn item_uri(rs: &str, id: &str) -> String {
    format!("{}/{id}", list_uri(rs))
}

/// The assignment object `id`, as every route answers it.
fn assignment(
    (id, rs, tenant): (&str, &str, &str),
    (profiles, scopes, constraint_versions): (Value, Value, Value),
    (status, revision): (&str, i64),
) -> Value {
    json!({
        "id": id, "resource_server_id": rs, "tenant_id": tenant,
        "allowed_profiles": profiles, "allowed_scopes": scopes,
        "constraint_versions": constraint_versions, "status": status, "revision": revision,
    })
}

/// A create body of `tenant`.
fn create_body(tenant: &str) -> Value {
    json!({
        "tenant_id": tenant, "allowed_profiles": ["wif", "human_cli"],
        "allowed_scopes": ["read", "write"], "constraint_versions": [1, 2, 5],
        "status": "enabled",
    })
}

/// A full replace body at `expected_revision`.
fn update_body(expected_revision: i64) -> Value {
    json!({
        "allowed_profiles": ["human_session"], "allowed_scopes": ["admin:all"],
        "constraint_versions": [1], "status": "enabled", "expected_revision": expected_revision,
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

/// Inserts the assignment `id` of the tenant `tenant` to the resource
/// server `rs`, the lists as `jsonb` text, and `status`, at revision 1.
async fn insert_assignment(
    pool: &PgPool,
    (id, rs, tenant): (&str, &str, &str),
    (profiles, scopes, constraint_versions): (&str, &str, &str),
    status: &str,
) {
    sqlx::query(
        "INSERT INTO audience_tenant_assignment \
           (id, resource_server_id, tenant_id, allowed_profiles, allowed_scopes, \
            constraint_versions, status) \
         VALUES ($1, $2, $3, $4::jsonb, $5::jsonb, $6::jsonb, $7)",
    )
    .bind(id)
    .bind(rs)
    .bind(tenant)
    .bind(profiles)
    .bind(scopes)
    .bind(constraint_versions)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
}

/// The seeded database (plain SQL): the policy row (the gate on), the
/// tenants `ten_a`, `ten_b`, `ten_c` (enabled) and `ten_off` (disabled);
/// the resource servers `rsrv_a`, `rsrv_b` (enabled) and `rsrv_off`
/// (disabled, with no assignment); the assignments of `rsrv_a`: `ata_Z`
/// (`ten_b`; byte-wise before the lowercase IDs), `ata_a1` (`ten_a`),
/// `ata_a2` (`ten_off`, enabled in a disabled tenant) and `ata_c`
/// (`ten_c`, disabled, its `constraint_versions` [`too_deep`]), and of
/// `rsrv_b`: `ata_b1` (`ten_a`; byte-wise between `rsrv_a`'s), each at
/// revision 1; and the operators of the `KEY_*` constants, each with one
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
        ("ten_off", "disabled"),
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
    for (id, status) in [
        ("rsrv_a", "enabled"),
        ("rsrv_b", "enabled"),
        ("rsrv_off", "disabled"),
    ] {
        sqlx::query(
            "INSERT INTO resource_server \
               (id, audience, name, allowed_profiles, scopes, constraint_versions, status) \
             VALUES ($1, 'https://' || $1 || '.example', $1, '[\"wif\"]', '[\"read\"]', \
               '[]', $2)",
        )
        .bind(id)
        .bind(status)
        .execute(&pool)
        .await
        .unwrap();
    }
    let deep = too_deep();
    for (row, lists, status) in [
        (("ata_Z", "rsrv_a", "ten_b"), ("[]", "[]", "[1]"), "enabled"),
        (
            ("ata_a1", "rsrv_a", "ten_a"),
            (r#"["wif"]"#, r#"["read"]"#, "[]"),
            "enabled",
        ),
        (
            ("ata_a2", "rsrv_a", "ten_off"),
            (r#"["human_cli","human_session"]"#, "[]", r#"[{"v":1}]"#),
            "enabled",
        ),
        (
            ("ata_b1", "rsrv_b", "ten_a"),
            (r#"["wif"]"#, r#"["read"]"#, "[1]"),
            "enabled",
        ),
        (
            ("ata_c", "rsrv_a", "ten_c"),
            (r#"["wif"]"#, r#"["read"]"#, deep.as_str()),
            "disabled",
        ),
    ] {
        insert_assignment(&pool, row, lists, status).await;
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

/// The seeded assignments of `rsrv_a`, by ID, as the routes answer them.
fn seeded_objects() -> [Value; 4] {
    [
        assignment(
            ("ata_Z", "rsrv_a", "ten_b"),
            (json!([]), json!([]), json!([1])),
            ("enabled", 1),
        ),
        assignment(
            ("ata_a1", "rsrv_a", "ten_a"),
            (json!(["wif"]), json!(["read"]), json!([])),
            ("enabled", 1),
        ),
        assignment(
            ("ata_a2", "rsrv_a", "ten_off"),
            (
                json!(["human_cli", "human_session"]),
                json!([]),
                json!([{"v": 1}]),
            ),
            ("enabled", 1),
        ),
        assignment(
            ("ata_c", "rsrv_a", "ten_c"),
            (json!(["wif"]), json!(["read"]), Value::Null),
            ("disabled", 1),
        ),
    ]
}

/// The seeded assignment of `rsrv_b`.
fn seeded_b1() -> Value {
    assignment(
        ("ata_b1", "rsrv_b", "ten_a"),
        (json!(["wif"]), json!(["read"]), json!([1])),
        ("enabled", 1),
    )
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

/// Every row an assignment route may write, as text: the events, the
/// operations and the assignments.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in [
        "SELECT id || ':' || action || ':' || object_id || ':' || outcome || ':' \
           || coalesce(previous_revision::text, '-') || ':' || new_revision \
         FROM audit_event ORDER BY sequence",
        "SELECT id || ':' || kind || ':' || coalesce(consumed_at::text, '-') || ':' \
           || coalesce(revoked_at::text, '-') FROM administrative_operation ORDER BY id",
        "SELECT id || ':' || resource_server_id || ':' || tenant_id || ':' \
           || allowed_profiles::text || ':' || allowed_scopes::text || ':' \
           || constraint_versions::text || ':' || status || ':' || revision \
         FROM audience_tenant_assignment ORDER BY id",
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

/// The page of `rs`'s assignments with `query`, read by `KEY_SEC1`: the
/// IDs it lists, its `next` and its body's length. Every element is of
/// `rs`.
async fn page(router: &Router, rs: &str, query: &str) -> (Vec<String>, Value, usize) {
    let answer = get(router, KEY_SEC1, &format!("{}?{query}", list_uri(rs))).await;
    assert_status(&answer, StatusCode::OK);
    assert_eq!(
        members(&answer.body),
        names(&["tenant_assignments", "next"])
    );
    let elements = answer.body["tenant_assignments"].as_array().unwrap();
    for element in elements {
        assert_eq!(element["resource_server_id"], rs, "{query}");
    }
    let ids = elements
        .iter()
        .map(|element| element["id"].as_str().unwrap().to_owned())
        .collect();
    (ids, answer.body["next"].clone(), answer.length)
}

fn ids(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|id| (*id).to_owned()).collect()
}

/// The page of one resource server's assignments by ID byte-wise, disabled
/// ones included and another server's never, the cursor `after` filtering
/// it (an ID of another server's assignment between them included), its
/// `next` the last ID exactly when one of that server follows (a full last
/// page has `null`); the read of one assignment (the list's element,
/// whatever the query; 404 for a missing one and for one of another
/// server); a missing resource server is 404 on both routes, never an empty
/// page, and one with no assignment is an empty page; each an instance
/// `security_admin`'s only (403 otherwise, an instance `auditor` and a
/// tenant's roles included; 401 without a usable credential, before a
/// missing one's 404); a stored `constraint_versions` no read can render
/// is `null`; a bad query is 400. No read writes anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_list_pages_one_servers_assignments_and_the_single_read_answers_one() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    let a = list_uri("rsrv_a");

    let objects = seeded_objects();
    let all = get(&router, KEY_SEC1, &a).await;
    assert_status(&all, StatusCode::OK);
    assert_eq!(
        all.body,
        json!({"tenant_assignments": objects.clone(), "next": null})
    );
    let b = get(&router, KEY_SEC1, &list_uri("rsrv_b")).await;
    assert_eq!(
        b.body,
        json!({"tenant_assignments": [seeded_b1()], "next": null})
    );
    let off = get(&router, KEY_SEC1, &list_uri("rsrv_off")).await;
    assert_eq!(off.body, json!({"tenant_assignments": [], "next": null}));
    // The members in the contract's order, as written.
    let first = get(&router, KEY_SEC1, &format!("{a}?limit=1&after=ata_Z")).await;
    let expected = concat!(
        r#"{"tenant_assignments":[{"id":"ata_a1","resource_server_id":"rsrv_a","#,
        r#""tenant_id":"ten_a","allowed_profiles":["wif"],"allowed_scopes":["read"],"#,
        r#""constraint_versions":[],"status":"enabled","revision":1}],"next":"ata_a1"}"#
    );
    assert_eq!(first.length, expected.len());
    assert_eq!(first.body, serde_json::from_str::<Value>(expected).unwrap());

    let (listed, next, _) = page(&router, "rsrv_a", "limit=2").await;
    assert_eq!((listed, next), (ids(&["ata_Z", "ata_a1"]), json!("ata_a1")));
    // The cursor filters: after `ata_a1`, then after `ata_a2` (past
    // `rsrv_b`'s `ata_b1`, which is never listed here).
    let (listed, next, _) = page(&router, "rsrv_a", "limit=2&after=ata_a1").await;
    assert_eq!((listed, next), (ids(&["ata_a2", "ata_c"]), Value::Null));
    let (listed, next, _) = page(&router, "rsrv_a", "after=ata_a2").await;
    assert_eq!((listed, next), (ids(&["ata_c"]), Value::Null));
    let (listed, next, _) = page(&router, "rsrv_a", "limit=1&after=ata_a2").await;
    assert_eq!((listed, next), (ids(&["ata_c"]), Value::Null));
    let (listed, next, _) = page(&router, "rsrv_a", "limit=1&after=ata_b1").await;
    assert_eq!((listed, next), (ids(&["ata_c"]), Value::Null));
    let (listed, next, _) = page(&router, "rsrv_a", "after=ata_c").await;
    assert_eq!((listed, next), (Vec::<String>::new(), Value::Null));
    let (listed, next, _) = page(&router, "rsrv_b", "after=ata_a1").await;
    assert_eq!((listed, next), (ids(&["ata_b1"]), Value::Null));
    let (listed, next, _) = page(&router, "rsrv_b", "after=ata_b1").await;
    assert_eq!((listed, next), (Vec::<String>::new(), Value::Null));
    // `after` need not be an ID that exists.
    let (listed, next, _) = page(&router, "rsrv_a", "limit=1&after=ata_a10").await;
    assert_eq!((listed, next), (ids(&["ata_a2"]), json!("ata_a2")));
    // A limit of 0 is 1, and one over the most is the most.
    let (listed, next, _) = page(&router, "rsrv_a", "limit=0").await;
    assert_eq!((listed, next), (ids(&["ata_Z"]), json!("ata_Z")));
    let (listed, next, _) = page(&router, "rsrv_a", "limit=501").await;
    assert_eq!((listed.len(), next), (4, Value::Null));
    // U+FFFD sent as itself is a cursor like any other: byte-wise after
    // every seeded ID, so its page is empty.
    let (listed, next, _) = page(&router, "rsrv_a", "after=%EF%BF%BD").await;
    assert_eq!((listed, next), (Vec::<String>::new(), Value::Null));

    for element in &objects {
        let id = element["id"].as_str().unwrap();
        assert_eq!(&read_one(&router, &item_uri("rsrv_a", id)).await, element);
    }
    assert_eq!(
        read_one(&router, &item_uri("rsrv_b", "ata_b1")).await,
        seeded_b1()
    );
    let missing = [
        list_uri("rsrv_none"),
        item_uri("rsrv_a", "ata_none"),
        item_uri("rsrv_a", "ata_b1"),
        item_uri("rsrv_b", "ata_a1"),
        item_uri("rsrv_off", "ata_a1"),
        item_uri("rsrv_none", "ata_a1"),
    ];
    for uri in &missing {
        assert_error(
            &get(&router, KEY_SEC1, uri).await,
            StatusCode::NOT_FOUND,
            "not_found",
        );
        let with_query = format!("{uri}?limit=1");
        assert_error(
            &get(&router, KEY_SEC1, &with_query).await,
            StatusCode::NOT_FOUND,
            "not_found",
        );
    }

    let reads = [a.clone(), item_uri("rsrv_a", "ata_a1")];
    for uri in reads.iter().chain(&missing) {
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
        let answer = get(&router, KEY_SEC1, &format!("{a}?{query}")).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for uri in [
        list_uri("rsrv%00a"),
        item_uri("rsrv%00a", "ata_a1"),
        item_uri("rsrv_a", "ata%00a1"),
    ] {
        let answer = get(&router, KEY_SEC1, &uri).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The page is cut by its 1 MiB budget, not only by `limit`: with
/// assignments of about 400 KiB each, a page lists two, and `next` is the
/// second's ID; one of over 1 MiB is listed alone; the body of a page of
/// two is at most 1 MiB. (The big ones sort before the seeded ones, which
/// follow them on the last page.)
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_page_is_cut_by_its_byte_budget() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let big = json!(["n".repeat(400 * 1024)]).to_string();
    let huge = json!(["h".repeat(1100 * 1024)]).to_string();
    for (id, constraint_versions) in [
        ("ata_1", big.as_str()),
        ("ata_2", big.as_str()),
        ("ata_3", big.as_str()),
        ("ata_4", huge.as_str()),
        ("ata_5", "[]"),
    ] {
        let tenant = format!("ten_{id}");
        sqlx::query(
            "INSERT INTO tenant (id, name, secret_namespace, status) \
             VALUES ($1, $1, 'ns_' || $1, 'enabled')",
        )
        .bind(&tenant)
        .execute(&pool)
        .await
        .unwrap();
        let lists = (r#"["wif"]"#, "[]", constraint_versions);
        insert_assignment(&pool, (id, "rsrv_a", &tenant), lists, "enabled").await;
    }
    let (listed, next, length) = page(&router, "rsrv_a", "").await;
    assert_eq!((listed, next), (ids(&["ata_1", "ata_2"]), json!("ata_2")));
    assert!(length <= 1_048_576, "{length}");
    let (listed, next, _) = page(&router, "rsrv_a", "after=ata_2").await;
    assert_eq!((listed, next), (ids(&["ata_3"]), json!("ata_3")));
    let (listed, next, length) = page(&router, "rsrv_a", "after=ata_3").await;
    assert_eq!((listed, next), (ids(&["ata_4"]), json!("ata_4")));
    assert!(length > 1_048_576, "{length}");
    let (listed, next, _) = page(&router, "rsrv_a", "after=ata_4").await;
    let last = ids(&["ata_5", "ata_Z", "ata_a1", "ata_a2", "ata_c"]);
    assert_eq!((listed, next), (last, Value::Null));
    // `limit` still bounds a page the budget would fit.
    let (listed, next, _) = page(&router, "rsrv_a", "limit=1").await;
    assert_eq!((listed, next), (ids(&["ata_1"]), json!("ata_1")));
    // Another server's page is not cut by these.
    let (listed, next, _) = page(&router, "rsrv_b", "").await;
    assert_eq!((listed, next), (ids(&["ata_b1"]), Value::Null));
    db.drop([pool]).await;
}

/// The bytes the list's probe counts for the assignment `id`: its row as
/// PostgreSQL writes it as a JSON object, and its ID as a JSON string.
async fn estimate(pool: &PgPool, id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT (octet_length(row_to_json(s)::text) \
           + octet_length(to_json(s.id)::text))::bigint \
         FROM (SELECT id, resource_server_id, tenant_id, allowed_profiles, allowed_scopes, \
           constraint_versions, status, revision FROM audience_tenant_assignment \
           WHERE id = $1) AS s",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The page body is measured as written, not only by the probe's estimate:
/// two assignments whose estimates total exactly 1 MiB are both fetched,
/// their page would be longer (the envelope and `next`), so one is listed,
/// with `next`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_fetched_row_the_written_page_does_not_fit_is_left_out() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let constraint_versions = |length: usize| json!(["n".repeat(length)]).to_string();
    let first = 500_000;
    let big = constraint_versions(first);
    let lists = (r#"["wif"]"#, "[]", big.as_str());
    insert_assignment(&pool, ("ata_o1", "rsrv_off", "ten_a"), lists, "enabled").await;
    // The second row differs from the first only in the last character of
    // its ID and tenant and in its string's length.
    let size = usize::try_from(estimate(&pool, "ata_o1").await).unwrap();
    let big = constraint_versions(1_048_576 - size - (size - first));
    let lists = (r#"["wif"]"#, "[]", big.as_str());
    insert_assignment(&pool, ("ata_o2", "rsrv_off", "ten_b"), lists, "enabled").await;
    let estimates = estimate(&pool, "ata_o1").await + estimate(&pool, "ata_o2").await;
    assert_eq!(estimates, 1_048_576);

    let both = [
        read_one(&router, &item_uri("rsrv_off", "ata_o1")).await,
        read_one(&router, &item_uri("rsrv_off", "ata_o2")).await,
    ];
    // As the page builder measures it: no row follows the two.
    let written = json!({"tenant_assignments": both, "next": null});
    assert!(written.to_string().len() > 1_048_576);

    let (listed, next, length) = page(&router, "rsrv_off", "").await;
    assert_eq!((listed, next), (ids(&["ata_o1"]), json!("ata_o1")));
    assert!(length <= 1_048_576, "{length}");
    db.drop([pool]).await;
}

/// A create is applied at once (201) with a generated ID, the path's
/// resource server and the body's tenant, audited as
/// `audience_tenant_assignment.create` at revision 1, and is then the
/// read's and the list's; a disabled one too. A second assignment of a
/// tenant to the server is 409 `conflict`, a tenant that does not exist
/// 404, a disabled one 409 `tenant_disabled` (a disabled create too); a
/// missing resource server is 404 before all of these, a disabled body
/// tenant included. Each refusal writes nothing.
/// An assignment whose resource server is not there, written past the
/// foreign key (a replica-mode session or a restore can leave one), is 404
/// on the single read and on both updates under that server's path, and
/// nothing is written: the check joins the server.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_assignment_of_a_missing_server_is_404() {
    let (db, pool) = seeded().await;
    sqlx::query(
        "DO $$ DECLARE name text; BEGIN \
         FOR name IN SELECT conname FROM pg_constraint \
         WHERE conrelid = 'audience_tenant_assignment'::regclass AND contype = 'f' \
         AND confrelid = 'resource_server'::regclass LOOP \
         EXECUTE format('ALTER TABLE audience_tenant_assignment DROP CONSTRAINT %I', name); \
         END LOOP; END $$",
    )
    .execute(&pool)
    .await
    .unwrap();
    insert_assignment(
        &pool,
        ("ata_orphan", "rsrv_gone", "ten_a"),
        (r#"["wif"]"#, r#"["read"]"#, "[]"),
        "enabled",
    )
    .await;
    let before = snapshot(&pool).await;
    let router = router(&pool);
    let uri = item_uri("rsrv_gone", "ata_orphan");
    let answer = get(&router, KEY_SEC1, &uri).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    for body in [update_body(1), short_disable(1)] {
        let answer = patch(&router, KEY_SEC1, &uri, &body).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_is_applied_and_the_path_server_is_checked_first() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let b = list_uri("rsrv_b");

    let object = applied(
        &post(&router, KEY_SEC1, &b, &create_body("ten_b")).await,
        StatusCode::CREATED,
    );
    let id = object["id"].as_str().unwrap().to_owned();
    assert!(id.starts_with("asgn_"), "{id}");
    assert_eq!(
        object,
        assignment(
            (&id, "rsrv_b", "ten_b"),
            (
                json!(["wif", "human_cli"]),
                json!(["read", "write"]),
                json!([1, 2, 5])
            ),
            ("enabled", 1),
        )
    );
    assert_eq!(read_one(&router, &item_uri("rsrv_b", &id)).await, object);
    let listed = get(&router, KEY_SEC1, &b).await;
    let listed = listed.body["tenant_assignments"].as_array().unwrap();
    assert!(listed.contains(&object));
    // Of `rsrv_b` alone.
    assert_error(
        &get(&router, KEY_SEC1, &item_uri("rsrv_a", &id)).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    assert_eq!(
        events(&pool).await,
        [event("audience_tenant_assignment.create", &id, None, 1)]
    );

    // A disabled create, on a disabled resource server.
    let body = with(create_body("ten_c"), "status", json!("disabled"));
    let disabled = applied(
        &post(&router, KEY_SEC1, &list_uri("rsrv_off"), &body).await,
        StatusCode::CREATED,
    );
    assert_eq!(
        (&disabled["status"], &disabled["resource_server_id"]),
        (&json!("disabled"), &json!("rsrv_off"))
    );
    assert_ne!(disabled["id"], object["id"]);

    let before = snapshot(&pool).await;
    for (uri, tenant) in [(&b, "ten_b"), (&b, "ten_a"), (&list_uri("rsrv_a"), "ten_c")] {
        for status in ["enabled", "disabled"] {
            let body = with(create_body(tenant), "status", json!(status));
            let answer = post(&router, KEY_SEC1, uri, &body).await;
            assert_error(&answer, StatusCode::CONFLICT, "conflict");
        }
    }
    for status in ["enabled", "disabled"] {
        let body = with(create_body("ten_none"), "status", json!(status));
        let answer = post(&router, KEY_SEC1, &b, &body).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        let body = with(create_body("ten_off"), "status", json!(status));
        let answer = post(&router, KEY_SEC1, &b, &body).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
    }
    // A missing resource server is 404 whatever the body's tenant: a
    // disabled one, a missing one, one already assigned elsewhere, a new
    // one.
    let none = list_uri("rsrv_none");
    for tenant in ["ten_off", "ten_none", "ten_a", "ten_c"] {
        for status in ["enabled", "disabled"] {
            let body = with(create_body(tenant), "status", json!(status));
            let answer = post(&router, KEY_SEC1, &none, &body).await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The full replace writes every mutable member (200, revision + 1,
/// `audience_tenant_assignment.update`; `.enable` or `.disable` when only
/// the status changes); the short disable writes `status` and the revision
/// alone (`.disable`), on a disabled assignment too, and on one whose
/// stored `constraint_versions` no read can render (answered `null`, the
/// stored value kept). In a disabled tenant only a disable-only update
/// applies (409 `tenant_disabled` otherwise). A stale revision is 409
/// `stale_revision`; a missing resource server, a missing assignment and an
/// assignment of another server are 404, before the revision and the
/// tenant, and write nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_update_replaces_and_the_short_disable_writes_the_status_alone() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a1 = item_uri("rsrv_a", "ata_a1");

    let object = applied(
        &patch(&router, KEY_SEC1, &a1, &update_body(1)).await,
        StatusCode::OK,
    );
    let replaced = assignment(
        ("ata_a1", "rsrv_a", "ten_a"),
        (json!(["human_session"]), json!(["admin:all"]), json!([1])),
        ("enabled", 2),
    );
    assert_eq!(object, replaced);
    assert_eq!(read_one(&router, &a1).await, replaced);

    // Status-only full replaces: the disable, then the enable.
    let body = with(update_body(2), "status", json!("disabled"));
    let object = applied(&patch(&router, KEY_SEC1, &a1, &body).await, StatusCode::OK);
    assert_eq!(
        (&object["status"], &object["revision"]),
        (&json!("disabled"), &json!(3))
    );
    let object = applied(
        &patch(&router, KEY_SEC1, &a1, &update_body(3)).await,
        StatusCode::OK,
    );
    assert_eq!(
        (&object["status"], &object["revision"]),
        (&json!("enabled"), &json!(4))
    );

    // The short disable: the status and the revision, nothing else.
    let object = applied(
        &patch(&router, KEY_SEC1, &a1, &short_disable(4)).await,
        StatusCode::OK,
    );
    let disabled = with(
        with(replaced.clone(), "status", json!("disabled")),
        "revision",
        json!(5),
    );
    assert_eq!(object, disabled);
    // Again, on the disabled assignment.
    let object = applied(
        &patch(&router, KEY_SEC1, &a1, &short_disable(5)).await,
        StatusCode::OK,
    );
    assert_eq!(object, with(disabled.clone(), "revision", json!(6)));

    // An unrenderable `constraint_versions`: the short disable applies,
    // answers `null` and keeps the stored value.
    let c = item_uri("rsrv_a", "ata_c");
    let object = applied(
        &patch(&router, KEY_SEC1, &c, &short_disable(1)).await,
        StatusCode::OK,
    );
    assert_eq!(
        object,
        with(seeded_objects()[3].clone(), "revision", json!(2))
    );
    let stored: String = sqlx::query_scalar(
        "SELECT constraint_versions::text FROM audience_tenant_assignment WHERE id = 'ata_c'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored.replace(' ', ""), too_deep());

    // A disabled tenant: the disable-only full replace (the stored lists)
    // and the short disable apply; any other update is 409.
    let off = item_uri("rsrv_a", "ata_a2");
    let before = snapshot(&pool).await;
    for body in [
        update_body(1),
        with(update_body(1), "status", json!("disabled")),
        json!({
            "allowed_profiles": ["human_cli", "human_session"], "allowed_scopes": [],
            "constraint_versions": [{"v": 1}], "status": "enabled", "expected_revision": 1,
        }),
    ] {
        let answer = patch(&router, KEY_SEC1, &off, &body).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
    }
    assert_eq!(snapshot(&pool).await, before);
    let disable_only = json!({
        "allowed_profiles": ["human_cli", "human_session"], "allowed_scopes": [],
        "constraint_versions": [{"v": 1}], "status": "disabled", "expected_revision": 1,
    });
    let object = applied(
        &patch(&router, KEY_SEC1, &off, &disable_only).await,
        StatusCode::OK,
    );
    let expected = with(seeded_objects()[2].clone(), "status", json!("disabled"));
    assert_eq!(object, with(expected.clone(), "revision", json!(2)));
    let object = applied(
        &patch(&router, KEY_SEC1, &off, &short_disable(2)).await,
        StatusCode::OK,
    );
    assert_eq!(object, with(expected, "revision", json!(3)));
    let body = with(disable_only.clone(), "status", json!("enabled"));
    let body = with(body, "expected_revision", json!(3));
    let answer = patch(&router, KEY_SEC1, &off, &body).await;
    assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");

    assert_eq!(
        events(&pool).await,
        [
            event("audience_tenant_assignment.update", "ata_a1", Some(1), 2),
            event("audience_tenant_assignment.disable", "ata_a1", Some(2), 3),
            event("audience_tenant_assignment.enable", "ata_a1", Some(3), 4),
            event("audience_tenant_assignment.disable", "ata_a1", Some(4), 5),
            event("audience_tenant_assignment.disable", "ata_a1", Some(5), 6),
            event("audience_tenant_assignment.disable", "ata_c", Some(1), 2),
            event("audience_tenant_assignment.disable", "ata_a2", Some(1), 2),
            event("audience_tenant_assignment.disable", "ata_a2", Some(2), 3),
        ]
    );

    // A moved revision, either way; a missing resource server, a missing
    // assignment and an assignment of another server are 404 whatever the
    // body's revision and values, a disabled tenant's included.
    let before = snapshot(&pool).await;
    for revision in [5, 7, 1] {
        for body in [update_body(revision), short_disable(revision)] {
            let answer = patch(&router, KEY_SEC1, &a1, &body).await;
            assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
        }
    }
    for uri in [
        item_uri("rsrv_none", "ata_a1"),
        item_uri("rsrv_none", "ata_a2"),
        item_uri("rsrv_a", "ata_none"),
        item_uri("rsrv_a", "ata_b1"),
        item_uri("rsrv_b", "ata_a1"),
        item_uri("rsrv_b", "ata_a2"),
        item_uri("rsrv_off", "ata_a1"),
    ] {
        for body in [
            update_body(1),
            short_disable(1),
            update_body(6),
            short_disable(6),
            update_body(9),
            with(update_body(1), "allowed_scopes", json!(["a b"])),
        ] {
            let answer = patch(&router, KEY_SEC1, &uri, &body).await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The full replace of an assignment whose stored `constraint_versions`
/// cannot be decoded (only raw SQL writes one) is 500 `server_error` and
/// writes nothing: the library update reads the stored row strictly, as
/// the resource server update does (the task "Full replace of a tenant
/// assignment whose stored `constraint_versions` cannot be decoded"). The
/// short disable applies (see the update test).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_full_replace_of_an_undecodable_assignment_is_a_server_error() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let c = item_uri("rsrv_a", "ata_c");
    let before = snapshot(&pool).await;
    for body in [
        update_body(1),
        with(update_body(1), "status", json!("disabled")),
    ] {
        let answer = patch(&router, KEY_SEC1, &c, &body).await;
        assert_error(&answer, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// Every refusal writes nothing: the request checks (an unknown, read-only,
/// immutable or repeated member, `resource_server_id` and
/// `acknowledge_widening` included, a missing member, a wrong type, a NUL,
/// another content type, a query, a body over 64 KiB, a NUL in the path:
/// 400), the database checks (400), and the credential and the role on
/// every write (401, 403; a missing resource server or assignment, an
/// assignment of another server, a missing or disabled tenant and a value
/// a database check refuses are 403 for a caller without the role, never
/// 404 or 409).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_refusal_writes_nothing() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let list = list_uri("rsrv_b");
    let a1 = item_uri("rsrv_a", "ata_a1");
    let create = create_body("ten_b");
    let field = |name: &str, value: Value| with(create.clone(), name, value);
    let mut bad_creates = vec![
        field("id", json!("ata_x")),
        field("revision", json!(1)),
        field("expected_revision", json!(1)),
        field("resource_server_id", json!("rsrv_b")),
        field("resource_server_id", json!("rsrv_a")),
        field("acknowledge_widening", json!(true)),
        field("tenant_id", json!(null)),
        field("tenant_id", json!(5)),
        field("tenant_id", json!("ten\u{0}b")),
        field("allowed_profiles", json!("wif")),
        field("allowed_profiles", json!(["Wif"])),
        field("allowed_profiles", json!(["other"])),
        field("allowed_profiles", json!([null])),
        field("allowed_profiles", json!([{"wif": null}])),
        field("allowed_profiles", json!(null)),
        field("allowed_scopes", json!("read")),
        field("allowed_scopes", json!([1])),
        field("allowed_scopes", json!(null)),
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
        field("allowed_scopes", json!(["a b"])),
        field("allowed_scopes", json!([""])),
        field("allowed_scopes", json!(["caf\u{e9}"])),
    ];
    for name in [
        "tenant_id",
        "allowed_profiles",
        "allowed_scopes",
        "constraint_versions",
        "status",
    ] {
        bad_creates.push(without(create.clone(), name));
    }
    let update = update_body(1);
    let changed = |name: &str, value: Value| with(update.clone(), name, value);
    let mut bad_patches = vec![
        changed("tenant_id", json!("ten_a")),
        changed("resource_server_id", json!("rsrv_a")),
        changed("id", json!("ata_a1")),
        changed("revision", json!(1)),
        changed("acknowledge_widening", json!(true)),
        changed("expected_revision", json!("1")),
        changed("expected_revision", json!(null)),
        changed("allowed_profiles", json!(["other"])),
        changed("status", json!("paused")),
        changed("allowed_scopes", json!(["a b"])),
        with(short_disable(1), "status", json!("enabled")),
        with(short_disable(1), "status", json!(null)),
        with(short_disable(1), "tenant_id", json!("ten_a")),
        with(short_disable(1), "resource_server_id", json!("rsrv_a")),
        with(short_disable(1), "acknowledge_widening", json!(false)),
        with(short_disable(1), "expected_revision", json!(1.5)),
        json!({"status": "disabled"}),
        json!({"expected_revision": 1}),
        json!({}),
        json!([short_disable(1)]),
    ];
    for name in [
        "allowed_profiles",
        "allowed_scopes",
        "constraint_versions",
        "status",
        "expected_revision",
    ] {
        bad_patches.push(without(update.clone(), name));
    }
    let before = snapshot(&pool).await;
    for body in &bad_creates {
        let answer = post(&router, KEY_SEC1, &list, body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for body in &bad_patches {
        let answer = patch(&router, KEY_SEC1, &a1, body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    // A repeated member, a body over its bound, another content type, a
    // query, a NUL in the path.
    let repeated_create = create
        .to_string()
        .replacen('{', r#"{"tenant_id":"ten_c","#, 1);
    let repeated_patch = r#"{"status":"disabled","status":"disabled","expected_revision":1}"#;
    let oversized = field("allowed_scopes", json!(["s".repeat(64 * 1024)])).to_string();
    for (method, uri, body) in [
        (Method::POST, list.clone(), repeated_create),
        (Method::PATCH, a1.clone(), repeated_patch.to_owned()),
        (Method::POST, list.clone(), oversized),
    ] {
        let answer = send(&router, Some(KEY_SEC1), method, &uri, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for (method, uri, body) in [
        (Method::POST, list.clone(), create.to_string()),
        (Method::PATCH, a1.clone(), short_disable(1).to_string()),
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
    let body = short_disable(1).to_string();
    for uri in [
        item_uri("rsrv%00a", "ata_a1"),
        item_uri("rsrv_a", "ata%00a1"),
    ] {
        let answer = send(&router, Some(KEY_SEC1), Method::PATCH, &uri, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let create_text = create.to_string();
    let answer = send(
        &router,
        Some(KEY_SEC1),
        Method::POST,
        &list_uri("rsrv%00b"),
        &create_text,
    )
    .await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(snapshot(&pool).await, before);

    // The credential and the role, on every write; a missing resource
    // server or assignment, another server's assignment, a refused tenant
    // and a value the database refuses are the role's 403 too.
    let writes = [
        (Method::POST, list.clone(), create.clone()),
        (
            Method::POST,
            list.clone(),
            field("allowed_scopes", json!([""])),
        ),
        (Method::POST, list.clone(), create_body("ten_a")),
        (Method::POST, list.clone(), create_body("ten_off")),
        (Method::POST, list.clone(), create_body("ten_none")),
        (Method::POST, list_uri("rsrv_none"), create_body("ten_off")),
        (Method::PATCH, a1.clone(), update_body(1)),
        (Method::PATCH, a1.clone(), short_disable(1)),
        (Method::PATCH, a1.clone(), short_disable(9)),
        (Method::PATCH, item_uri("rsrv_a", "ata_a2"), update_body(1)),
        (
            Method::PATCH,
            item_uri("rsrv_b", "ata_a1"),
            short_disable(1),
        ),
        (
            Method::PATCH,
            item_uri("rsrv_a", "ata_none"),
            update_body(1),
        ),
        (
            Method::PATCH,
            item_uri("rsrv_none", "ata_a1"),
            update_body(1),
        ),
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

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

/// Seeds `ten_a`'s grant `grt_1` of the workload `wld_1` through the
/// binding `bnd_1` (of the OIDC trust source `src_a`, its discovery URL on
/// the egress allowlist) to `rsrv_a`, with the registry's test writers.
async fn seed_grant(pool: &PgPool) {
    registry::test_support::create_principal(
        pool,
        &NewPrincipal {
            id: "wld_1".into(),
            tenant_id: "ten_a".into(),
            kind: PrincipalKind::Workload,
            name: "principal-wld_1".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO egress_allowlist_entry (id, purpose, exact_destination, status) \
         VALUES ('egr_gh', 'oidc_discovery', $1, 'enabled')",
    )
    .bind(DISCOVERY)
    .execute(pool)
    .await
    .unwrap();
    registry::test_support::create_trust_source(
        pool,
        &NewTrustSource {
            id: "src_a".into(),
            tenant_id: "ten_a".into(),
            name: "github".into(),
            kind: TrustSourceKind::OidcDiscovery,
            exact_issuer: "https://token.actions.githubusercontent.com".into(),
            discovery_url: Some(DISCOVERY.into()),
            jwks_keyset_id: None,
            cluster_id: None,
            token_review_endpoint: None,
            ca_bundle_ref: None,
            ca_fingerprint: None,
            reviewer_credential_ref: None,
            review_timeout_ms: None,
            audiences: strings(&["https://identity.example.com"]),
            algorithms: Some(strings(&["RS256"])),
            proof_bounds: JsonObject::new(),
            assertion_profile: AssertionProfile::OnDemandJwt,
            stale_revocation_acknowledged: None,
            replay_mode: ReplayMode::SingleUse,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let claims = [
        ("repository_owner_id", "123456"),
        ("repository_id", "456789"),
        ("event_name", "push"),
        ("ref", "refs/heads/main"),
        ("environment", "production"),
        (
            "workflow_ref",
            "acme/platform/.github/workflows/deploy.yml@refs/heads/main",
        ),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .collect();
    registry::test_support::create_principal_binding(
        pool,
        &NewPrincipalBinding {
            id: "bnd_1".into(),
            tenant_id: "ten_a".into(),
            name: "binding-bnd_1".into(),
            trust_source_id: "src_a".into(),
            profile: BindingProfile::GithubProduction,
            claim_match_policy: claims,
            workload_principal_id: "wld_1".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let mut constraints = JsonObject::new();
    constraints.insert("version".into(), json!(1));
    registry::test_support::create_service_grant(
        pool,
        &NewServiceGrant {
            id: "grt_1".into(),
            tenant_id: "ten_a".into(),
            name: "grant-grt_1".into(),
            actor_principal_id: "wld_1".into(),
            target_service_id: None,
            mode: GrantMode::Direct,
            scopes: strings(&["read"]),
            default_scopes: Some(strings(&["read"])),
            resource_constraints: constraints,
            max_ttl: 300,
            valid_until: Some(UNIX_EPOCH + Duration::from_micros(T0 + 2 * DAY)),
            status: Status::Enabled,
            activation_state: ActivationState::NotRequired,
            allowed_binding_ids: strings(&["bnd_1"]),
            resource_server_ids: strings(&["rsrv_a"]),
        },
    )
    .await
    .unwrap();
}

/// Whether the operation `id` is still pending: neither consumed nor
/// revoked.
async fn still_pending(pool: &PgPool, id: &str) -> bool {
    sqlx::query_scalar(
        "SELECT consumed_at IS NULL AND revoked_at IS NULL FROM administrative_operation \
         WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// With `widening_second_approver` on, `ten_a`'s `trust_admin` asks to add
/// `rsrv_b` to the grant `grt_1`, which waits for a second approver (a
/// `service_grant_audience_add` operation, needing the enabled assignment
/// `ata_b1`). Meanwhile the instance `security_admin`'s direct writes of
/// that assignment apply at once and are audited (the assignment writes
/// are in D3's open group, never gated): the short disable, then the enable
/// (a status-only full replace, `audience_tenant_assignment.enable`), and a
/// raise of its ceiling (`.update`). The operation stays pending, and the
/// grant unchanged. The assignment the request was made against has moved,
/// so a second `security_admin`'s approve is then 409 `not_approvable`, the
/// grant still unchanged.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_assignment_enable_applies_while_a_grant_audience_add_is_pending() {
    let (db, pool) = seeded().await;
    seed_grant(&pool).await;
    let router = router(&pool);

    let ids = SequentialIds::with_seed(7);
    let request = AdminRequest {
        public_identity: KEY_TRUST,
        ids: &ids,
        now: FixedClock.now(),
    };
    let mut transaction = pool.begin().await.unwrap();
    let gated = admin::add_service_grant_resource_server(
        &mut transaction,
        &request,
        ("ten_a", "grt_1", 1),
        "rsrv_b",
        true,
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    let Gated::Pending(pending) = gated else {
        panic!("not pending: {gated:?}");
    };
    assert!(still_pending(&pool, &pending.id).await);
    let grant = registry::get_service_grant(&pool, "ten_a", "grt_1")
        .await
        .unwrap();
    let before = events(&pool).await;

    let b1 = item_uri("rsrv_b", "ata_b1");
    let object = applied(
        &patch(&router, KEY_SEC1, &b1, &short_disable(1)).await,
        StatusCode::OK,
    );
    assert_eq!(
        (&object["status"], &object["revision"]),
        (&json!("disabled"), &json!(2))
    );
    let enable = json!({
        "allowed_profiles": ["wif"], "allowed_scopes": ["read"], "constraint_versions": [1],
        "status": "enabled", "expected_revision": 2,
    });
    let object = applied(
        &patch(&router, KEY_SEC1, &b1, &enable).await,
        StatusCode::OK,
    );
    let enabled = with(seeded_b1(), "revision", json!(3));
    assert_eq!(object, enabled);
    assert_eq!(read_one(&router, &b1).await, enabled);
    let raise = with(
        with(enable, "allowed_scopes", json!(["read", "write"])),
        "expected_revision",
        json!(3),
    );
    let object = applied(&patch(&router, KEY_SEC1, &b1, &raise).await, StatusCode::OK);
    assert_eq!(
        (&object["allowed_scopes"], &object["revision"]),
        (&json!(["read", "write"]), &json!(4))
    );

    let after = events(&pool).await;
    assert_eq!(after[..before.len()], before[..]);
    assert_eq!(
        after[before.len()..],
        [
            event("audience_tenant_assignment.disable", "ata_b1", Some(1), 2),
            event("audience_tenant_assignment.enable", "ata_b1", Some(2), 3),
            event("audience_tenant_assignment.update", "ata_b1", Some(3), 4),
        ]
    );
    let outcomes: Vec<String> = sqlx::query_scalar(
        "SELECT outcome FROM audit_event WHERE object_id = 'ata_b1' ORDER BY sequence",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(outcomes, ["success", "success", "success"]);
    assert!(still_pending(&pool, &pending.id).await);
    assert_eq!(
        registry::get_service_grant(&pool, "ten_a", "grt_1")
            .await
            .unwrap(),
        grant
    );

    let operation = format!("/admin/v1/tenants/ten_a/operations/{}", pending.id);
    let read = read_one(&router, &operation).await;
    let echo = json!({
        "request_digest": read["request_digest"],
        "expected_revision": read["expected_revision"],
    });
    assert_error(
        &post(&router, KEY_SEC1, &format!("{operation}/approve"), &echo).await,
        StatusCode::CONFLICT,
        "not_approvable",
    );
    assert!(still_pending(&pool, &pending.id).await);
    assert_eq!(
        registry::get_service_grant(&pool, "ten_a", "grt_1")
            .await
            .unwrap(),
        grant
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A create or a full replace whose `constraint_versions` are not strictly
/// increasing positive integers from 1 is 400 `invalid_request`, a replace
/// to `disabled` that changes them too, and writes nothing; whether the
/// server's schema defines the versions is not checked. A status-only
/// replace to `disabled` applies to an assignment whose stored value is not
/// in the form (`ata_a1` stores `[]`), and a status-only enable of it is
/// 400.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_constraint_versions_are_checked_on_a_create_and_a_replace() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let b = list_uri("rsrv_b");
    let a1 = item_uri("rsrv_a", "ata_a1");
    let before = snapshot(&pool).await;
    for versions in [
        json!([]),
        json!([2]),
        json!([0, 1]),
        json!([1, 1]),
        json!([1, 3, 2]),
        json!([1.5]),
        json!(["1"]),
        json!([{"v": 1}]),
        json!([{"version": 1, "dimensions": {}}]),
    ] {
        let body = with(
            create_body("ten_c"),
            "constraint_versions",
            versions.clone(),
        );
        let answer = post(&router, KEY_SEC1, &b, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        for status in ["enabled", "disabled"] {
            let body = with(update_body(1), "constraint_versions", versions.clone());
            let body = with(body, "status", json!(status));
            let answer = patch(&router, KEY_SEC1, &a1, &body).await;
            assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        }
    }
    assert_eq!(snapshot(&pool).await, before);

    // `rsrv_b` stores `[]`, which defines no version: an assignment of
    // versions it does not define still applies.
    let object = applied(
        &post(&router, KEY_SEC1, &b, &create_body("ten_c")).await,
        StatusCode::CREATED,
    );
    assert_eq!(object["constraint_versions"], json!([1, 2, 5]));
    let id = object["id"].as_str().unwrap().to_owned();

    let stored = json!({
        "allowed_profiles": ["wif"], "allowed_scopes": ["read"], "constraint_versions": [],
        "status": "disabled", "expected_revision": 1,
    });
    let object = applied(
        &patch(&router, KEY_SEC1, &a1, &stored).await,
        StatusCode::OK,
    );
    assert_eq!(
        (&object["status"], &object["revision"]),
        (&json!("disabled"), &json!(2))
    );
    let before = snapshot(&pool).await;
    let enable = with(
        with(stored, "status", json!("enabled")),
        "expected_revision",
        json!(2),
    );
    let answer = patch(&router, KEY_SEC1, &a1, &enable).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(snapshot(&pool).await, before);
    let enable = with(enable, "constraint_versions", json!([1]));
    let object = applied(
        &patch(&router, KEY_SEC1, &a1, &enable).await,
        StatusCode::OK,
    );
    assert_eq!(
        (&object["status"], &object["revision"]),
        (&json!("enabled"), &json!(3))
    );
    assert_eq!(
        events(&pool).await,
        [
            event("audience_tenant_assignment.create", &id, None, 1),
            event("audience_tenant_assignment.disable", "ata_a1", Some(1), 2),
            event("audience_tenant_assignment.update", "ata_a1", Some(2), 3),
        ]
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}
