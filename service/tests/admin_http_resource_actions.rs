//! The resource action routes of the admin router (S10a-3) on a real
//! database, driven with `tower::ServiceExt::oneshot` through the tests'
//! fake acceptor (`admin_http::test_support::with_admin_peer`): the page of
//! one resource server's actions (the cursor, `next` and the 1 MiB page
//! budget included, disabled ones listed, another server's never) and the
//! read of one (404 for one that does not exist or is another server's);
//! the create (201), a name the server already has (409 `conflict`); the
//! full replace (200; there is no short disable), a stale
//! `expected_revision` (409 `stale_revision`); the path's resource server,
//! checked after the caller's role and before the library's refusals (404
//! for a missing one, and for an action of another server, writing
//! nothing); the database's refusal of any stored list no read decodes; the
//! request checks and the database checks (400) and the credential and role
//! checks (401, 403), each refusal writing nothing; and the audit chain
//! intact after the writes. The gate is on throughout (the seeded policy):
//! no action write is gated (D3's open group), so every write applies.
//!
//! The operators, tenant, resource servers, actions and policy row are
//! seeded with plain SQL; every other action comes from the routes.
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

/// The action list of the resource server `rs`.
fn list_uri(rs: &str) -> String {
    format!("/admin/v1/resource-servers/{rs}/actions")
}

/// The action `id` under the resource server `rs`.
fn item_uri(rs: &str, id: &str) -> String {
    format!("{}/{id}", list_uri(rs))
}

/// The action object `id`, as every route answers it, its stream settings
/// the columns' defaults (not stream-capable, no duration, a lease of 15
/// seconds; [`streamed`] sets others).
fn action(
    (id, rs, name): (&str, &str, &str),
    (scopes, profiles, dimensions): (Value, Value, Value),
    (live, status, revision): (bool, &str, i64),
) -> Value {
    json!({
        "id": id, "resource_server_id": rs, "action_name": name,
        "required_scopes": scopes, "accepted_profiles": profiles,
        "required_resource_dimensions": dimensions, "live_check_required": live,
        "stream_capable": false, "max_stream_duration_seconds": null,
        "max_session_lease_seconds": 15,
        "status": status, "revision": revision,
    })
}

/// The stream settings of an action body or object: `stream_capable`,
/// `max_stream_duration_seconds` (`None`: `null`) and
/// `max_session_lease_seconds`.
type Stream = (bool, Option<i64>, i64);

/// Stream settings the database's checks take: each bound of the duration
/// and of the lease, the duration `null` on a stream-capable action and
/// not, and the columns' defaults.
const STREAM_ACCEPTED: [Stream; 6] = [
    (true, Some(1), 1),
    (true, Some(3600), 15),
    (true, None, 1),
    (false, None, 15),
    (false, None, 1),
    (true, Some(60), 7),
];

/// Stream settings the database's checks refuse (400, nothing written): a
/// lease of 0, 16 and beyond, a duration of 0, 3601 and below 0, and a
/// duration, even in range, on an action that is not stream-capable.
const STREAM_REFUSED: [Stream; 8] = [
    (true, None, 0),
    (true, None, 16),
    (true, None, 2_147_483_647),
    (true, Some(0), 15),
    (true, Some(3601), 15),
    (true, Some(-1), 15),
    (false, Some(60), 15),
    (false, Some(1), 1),
];

/// `body` (an action body or object) with the stream settings `stream`.
fn streamed(body: Value, (capable, duration, lease): Stream) -> Value {
    let body = with(body, "stream_capable", json!(capable));
    let body = with(body, "max_stream_duration_seconds", json!(duration));
    with(body, "max_session_lease_seconds", json!(lease))
}

/// A create body of the action `name`.
fn create_body(name: &str) -> Value {
    json!({
        "action_name": name, "required_scopes": ["read", "write"],
        "accepted_profiles": ["wif", "human_cli"], "required_resource_dimensions": ["region"],
        "live_check_required": true, "stream_capable": false,
        "max_stream_duration_seconds": null, "max_session_lease_seconds": 15,
        "status": "enabled",
    })
}

/// A full replace body at `expected_revision`.
fn update_body(expected_revision: i64) -> Value {
    json!({
        "required_scopes": ["admin:all"], "accepted_profiles": ["human_session"],
        "required_resource_dimensions": ["region", "team"], "live_check_required": true,
        "stream_capable": false, "max_stream_duration_seconds": null,
        "max_session_lease_seconds": 15,
        "status": "enabled", "expected_revision": expected_revision,
    })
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

/// The statement [`insert_action`] runs: the action `$1` of the resource
/// server `$2` named `$3`, its lists as `jsonb` text, at revision 1, its
/// stream settings left to the columns' defaults.
const INSERT_ACTION: &str = "INSERT INTO resource_action \
       (id, resource_server_id, action_name, required_scopes, accepted_profiles, \
        required_resource_dimensions, live_check_required, status) \
     VALUES ($1, $2, $3, $4::jsonb, $5::jsonb, $6::jsonb, $7, $8)";

/// Inserts the action `id` of the resource server `rs` named `name`, the
/// lists as `jsonb` text, `live_check_required` and `status`, at revision 1.
async fn insert_action(
    pool: &PgPool,
    (id, rs, name): (&str, &str, &str),
    (scopes, profiles, dimensions): (&str, &str, &str),
    (live, status): (bool, &str),
) {
    sqlx::query(INSERT_ACTION)
        .bind(id)
        .bind(rs)
        .bind(name)
        .bind(scopes)
        .bind(profiles)
        .bind(dimensions)
        .bind(live)
        .bind(status)
        .execute(pool)
        .await
        .unwrap();
}

/// The schema every seeded resource server stores: its version 1 defines
/// `region` and `team`, the dimensions the actions here require.
const SCHEMA: &str = r#"[{"version": 1, "dimensions": {"region": {"required": true}, "team": {"required": false}}}]"#;

/// The seeded database (plain SQL): the policy row (the gate on), the
/// tenant `ten_a`; the resource servers `rsrv_a`, `rsrv_b` (enabled) and
/// `rsrv_off` (disabled, with no action), each storing [`SCHEMA`]; the
/// actions of `rsrv_a`: `act_Z`
/// (`deploy`, empty lists; byte-wise before the lowercase IDs), `act_a1`
/// (`read`), `act_a2` (`write`, a live check) and `act_c` (`purge`,
/// disabled), and of `rsrv_b`: `act_b1` (`read` too; byte-wise between
/// `rsrv_a`'s), each at revision 1; and the operators of the `KEY_*`
/// constants, each with one credential and one binding.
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
         VALUES ('ten_a', 'ten_a', 'ns_ten_a', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    for (id, status) in [
        ("rsrv_a", "enabled"),
        ("rsrv_b", "enabled"),
        ("rsrv_off", "disabled"),
    ] {
        sqlx::query(
            "INSERT INTO resource_server \
               (id, audience, name, allowed_profiles, scopes, constraint_versions, status) \
             VALUES ($1, 'https://' || $1 || '.example', $1, '[\"wif\"]', '[\"read\"]', \
               $3::jsonb, $2)",
        )
        .bind(id)
        .bind(status)
        .bind(SCHEMA)
        .execute(&pool)
        .await
        .unwrap();
    }
    for (row, lists, flags) in [
        (
            ("act_Z", "rsrv_a", "deploy"),
            ("[]", "[]", "[]"),
            (false, "enabled"),
        ),
        (
            ("act_a1", "rsrv_a", "read"),
            (r#"["read"]"#, r#"["wif"]"#, "[]"),
            (false, "enabled"),
        ),
        (
            ("act_a2", "rsrv_a", "write"),
            (
                r#"["write","admin:all"]"#,
                r#"["human_cli","human_session"]"#,
                r#"["region"]"#,
            ),
            (true, "enabled"),
        ),
        (
            ("act_b1", "rsrv_b", "read"),
            (r#"["read"]"#, r#"["wif"]"#, "[]"),
            (false, "enabled"),
        ),
        (
            ("act_c", "rsrv_a", "purge"),
            (r#"["admin:all"]"#, r#"["wif"]"#, r#"["region","team"]"#),
            (false, "disabled"),
        ),
    ] {
        insert_action(&pool, row, lists, flags).await;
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

/// The seeded actions of `rsrv_a`, by ID, as the routes answer them.
fn seeded_objects() -> [Value; 4] {
    [
        action(
            ("act_Z", "rsrv_a", "deploy"),
            (json!([]), json!([]), json!([])),
            (false, "enabled", 1),
        ),
        action(
            ("act_a1", "rsrv_a", "read"),
            (json!(["read"]), json!(["wif"]), json!([])),
            (false, "enabled", 1),
        ),
        action(
            ("act_a2", "rsrv_a", "write"),
            (
                json!(["write", "admin:all"]),
                json!(["human_cli", "human_session"]),
                json!(["region"]),
            ),
            (true, "enabled", 1),
        ),
        action(
            ("act_c", "rsrv_a", "purge"),
            (
                json!(["admin:all"]),
                json!(["wif"]),
                json!(["region", "team"]),
            ),
            (false, "disabled", 1),
        ),
    ]
}

/// The seeded action of `rsrv_b`.
fn seeded_b1() -> Value {
    action(
        ("act_b1", "rsrv_b", "read"),
        (json!(["read"]), json!(["wif"]), json!([])),
        (false, "enabled", 1),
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

/// Every row an action route may write, as text: the events, the
/// operations and the actions.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in [
        "SELECT id || ':' || action || ':' || object_id || ':' || outcome || ':' \
           || coalesce(previous_revision::text, '-') || ':' || new_revision \
         FROM audit_event ORDER BY sequence",
        "SELECT id || ':' || kind || ':' || coalesce(consumed_at::text, '-') || ':' \
           || coalesce(revoked_at::text, '-') FROM administrative_operation ORDER BY id",
        "SELECT id || ':' || resource_server_id || ':' || action_name || ':' \
           || required_scopes::text || ':' || accepted_profiles::text || ':' \
           || required_resource_dimensions::text || ':' || live_check_required || ':' \
           || stream_capable || ':' || coalesce(max_stream_duration_seconds::text, '-') \
           || ':' || max_session_lease_seconds || ':' || status || ':' || revision \
         FROM resource_action ORDER BY id",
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

/// The page of `rs`'s actions with `query`, read by `KEY_SEC1`: the IDs it
/// lists, its `next` and its body's length. Every element is of `rs`.
async fn page(router: &Router, rs: &str, query: &str) -> (Vec<String>, Value, usize) {
    let answer = get(router, KEY_SEC1, &format!("{}?{query}", list_uri(rs))).await;
    assert_status(&answer, StatusCode::OK);
    assert_eq!(members(&answer.body), names(&["actions", "next"]));
    let elements = answer.body["actions"].as_array().unwrap();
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

/// The page of one resource server's actions by ID byte-wise, disabled ones
/// included and another server's never, the cursor `after` filtering it
/// (an ID of another server's action between them included), its `next`
/// the last ID exactly when one of that server follows (a full last page
/// has `null`); the read of one action (the list's element, whatever the
/// query; 404 for a missing one and for one of another server); a missing
/// resource server is 404 on both routes, never an empty page, and one with
/// no action is an empty page; each an instance `security_admin`'s only
/// (403 otherwise, an instance `auditor` and a tenant's roles included; 401
/// without a usable credential, before a missing one's 404); a bad query is
/// 400. No read writes anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_list_pages_one_servers_actions_and_the_single_read_answers_one() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    let a = list_uri("rsrv_a");

    let objects = seeded_objects();
    let all = get(&router, KEY_SEC1, &a).await;
    assert_status(&all, StatusCode::OK);
    assert_eq!(all.body, json!({"actions": objects.clone(), "next": null}));
    let b = get(&router, KEY_SEC1, &list_uri("rsrv_b")).await;
    assert_eq!(b.body, json!({"actions": [seeded_b1()], "next": null}));
    let off = get(&router, KEY_SEC1, &list_uri("rsrv_off")).await;
    assert_eq!(off.body, json!({"actions": [], "next": null}));
    // The members in the contract's order, as written.
    let first = get(&router, KEY_SEC1, &format!("{a}?limit=1&after=act_a1")).await;
    let expected = concat!(
        r#"{"actions":[{"id":"act_a2","resource_server_id":"rsrv_a","action_name":"write","#,
        r#""required_scopes":["write","admin:all"],"#,
        r#""accepted_profiles":["human_cli","human_session"],"#,
        r#""required_resource_dimensions":["region"],"live_check_required":true,"#,
        r#""stream_capable":false,"max_stream_duration_seconds":null,"#,
        r#""max_session_lease_seconds":15,"#,
        r#""status":"enabled","revision":1}],"next":"act_a2"}"#
    );
    assert_eq!(first.length, expected.len());
    assert_eq!(first.body, serde_json::from_str::<Value>(expected).unwrap());

    let (listed, next, _) = page(&router, "rsrv_a", "limit=2").await;
    assert_eq!((listed, next), (ids(&["act_Z", "act_a1"]), json!("act_a1")));
    // The cursor filters: after `act_a1`, then after `act_a2` (past
    // `rsrv_b`'s `act_b1`, which is never listed here).
    let (listed, next, _) = page(&router, "rsrv_a", "limit=2&after=act_a1").await;
    assert_eq!((listed, next), (ids(&["act_a2", "act_c"]), Value::Null));
    let (listed, next, _) = page(&router, "rsrv_a", "after=act_a2").await;
    assert_eq!((listed, next), (ids(&["act_c"]), Value::Null));
    let (listed, next, _) = page(&router, "rsrv_a", "limit=1&after=act_b1").await;
    assert_eq!((listed, next), (ids(&["act_c"]), Value::Null));
    let (listed, next, _) = page(&router, "rsrv_a", "after=act_c").await;
    assert_eq!((listed, next), (Vec::<String>::new(), Value::Null));
    let (listed, next, _) = page(&router, "rsrv_b", "after=act_a1").await;
    assert_eq!((listed, next), (ids(&["act_b1"]), Value::Null));
    let (listed, next, _) = page(&router, "rsrv_b", "after=act_b1").await;
    assert_eq!((listed, next), (Vec::<String>::new(), Value::Null));
    // `after` need not be an ID that exists.
    let (listed, next, _) = page(&router, "rsrv_a", "limit=1&after=act_a10").await;
    assert_eq!((listed, next), (ids(&["act_a2"]), json!("act_a2")));
    // A limit of 0 is 1, and one over the most is the most.
    let (listed, next, _) = page(&router, "rsrv_a", "limit=0").await;
    assert_eq!((listed, next), (ids(&["act_Z"]), json!("act_Z")));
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
        read_one(&router, &item_uri("rsrv_b", "act_b1")).await,
        seeded_b1()
    );
    let missing = [
        list_uri("rsrv_none"),
        item_uri("rsrv_a", "act_none"),
        item_uri("rsrv_a", "act_b1"),
        item_uri("rsrv_b", "act_a1"),
        item_uri("rsrv_off", "act_a1"),
        item_uri("rsrv_none", "act_a1"),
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

    let reads = [a.clone(), item_uri("rsrv_a", "act_a1")];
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
        item_uri("rsrv%00a", "act_a1"),
        item_uri("rsrv_a", "act%00a1"),
    ] {
        let answer = get(&router, KEY_SEC1, &uri).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The page is cut by its 1 MiB budget, not only by `limit`: with actions
/// of about 400 KiB each, a page lists two, and `next` is the second's ID;
/// one of over 1 MiB is listed alone; the body of a page of two is at most
/// 1 MiB. (The big ones sort before the seeded ones, which follow them on
/// the last page.)
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_page_is_cut_by_its_byte_budget() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let big = json!(["n".repeat(400 * 1024)]).to_string();
    let huge = json!(["h".repeat(1100 * 1024)]).to_string();
    for (id, dimensions) in [
        ("act_1", big.as_str()),
        ("act_2", big.as_str()),
        ("act_3", big.as_str()),
        ("act_4", huge.as_str()),
        ("act_5", "[]"),
    ] {
        let name = format!("name_{id}");
        let lists = (r#"["read"]"#, r#"["wif"]"#, dimensions);
        insert_action(&pool, (id, "rsrv_a", &name), lists, (false, "enabled")).await;
    }
    let (listed, next, length) = page(&router, "rsrv_a", "").await;
    assert_eq!((listed, next), (ids(&["act_1", "act_2"]), json!("act_2")));
    assert!(length <= 1_048_576, "{length}");
    let (listed, next, _) = page(&router, "rsrv_a", "after=act_2").await;
    assert_eq!((listed, next), (ids(&["act_3"]), json!("act_3")));
    let (listed, next, length) = page(&router, "rsrv_a", "after=act_3").await;
    assert_eq!((listed, next), (ids(&["act_4"]), json!("act_4")));
    assert!(length > 1_048_576, "{length}");
    let (listed, next, _) = page(&router, "rsrv_a", "after=act_4").await;
    let last = ids(&["act_5", "act_Z", "act_a1", "act_a2", "act_c"]);
    assert_eq!((listed, next), (last, Value::Null));
    // `limit` still bounds a page the budget would fit.
    let (listed, next, _) = page(&router, "rsrv_a", "limit=1").await;
    assert_eq!((listed, next), (ids(&["act_1"]), json!("act_1")));
    // Another server's page is not cut by these.
    let (listed, next, _) = page(&router, "rsrv_b", "").await;
    assert_eq!((listed, next), (ids(&["act_b1"]), Value::Null));
    db.drop([pool]).await;
}

/// The bytes the list's probe counts for the action `id`: its row as
/// PostgreSQL writes it as a JSON object, and its ID as a JSON string.
async fn estimate(pool: &PgPool, id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT (octet_length(row_to_json(s)::text) \
           + octet_length(to_json(s.id)::text))::bigint \
         FROM (SELECT id, resource_server_id, action_name, required_scopes, \
           accepted_profiles, required_resource_dimensions, live_check_required, \
           stream_capable, max_stream_duration_seconds, max_session_lease_seconds, status, \
           revision FROM resource_action WHERE id = $1) AS s",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The page body is measured as written, not only by the probe's estimate:
/// two actions whose estimates total exactly 1 MiB are both fetched, their
/// page would be longer (the envelope and `next`), so one is listed, with
/// `next`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_fetched_row_the_written_page_does_not_fit_is_left_out() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let dimensions = |length: usize| json!(["n".repeat(length)]).to_string();
    let first = 500_000;
    let big = dimensions(first);
    let lists = (r#"["read"]"#, r#"["wif"]"#, big.as_str());
    let flags = (false, "enabled");
    insert_action(&pool, ("act_o1", "rsrv_off", "o1"), lists, flags).await;
    // The second row differs from the first only in the last character of
    // its ID and name and in its string's length.
    let size = usize::try_from(estimate(&pool, "act_o1").await).unwrap();
    let big = dimensions(1_048_576 - size - (size - first));
    let lists = (r#"["read"]"#, r#"["wif"]"#, big.as_str());
    insert_action(&pool, ("act_o2", "rsrv_off", "o2"), lists, flags).await;
    let estimates = estimate(&pool, "act_o1").await + estimate(&pool, "act_o2").await;
    assert_eq!(estimates, 1_048_576);

    let both = [
        read_one(&router, &item_uri("rsrv_off", "act_o1")).await,
        read_one(&router, &item_uri("rsrv_off", "act_o2")).await,
    ];
    // As the page builder measures it: no row follows the two.
    let written = json!({"actions": both, "next": null});
    assert!(written.to_string().len() > 1_048_576);

    let (listed, next, length) = page(&router, "rsrv_off", "").await;
    assert_eq!((listed, next), (ids(&["act_o1"]), json!("act_o1")));
    assert!(length <= 1_048_576, "{length}");
    db.drop([pool]).await;
}

/// A create is applied at once (201), the gate on, with a generated ID and
/// the path's resource server, audited as `resource_action.create` at
/// revision 1, and is then the read's and the list's; a disabled one too,
/// on a disabled resource server. A name the server already has is 409
/// `conflict` (another server's name is free); a missing resource server is
/// 404 before that and before a value the database refuses. Each refusal
/// writes nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_is_applied_and_the_path_server_is_checked_first() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let b = list_uri("rsrv_b");

    // `deploy` is `rsrv_a`'s too.
    let object = applied(
        &post(&router, KEY_SEC1, &b, &create_body("deploy")).await,
        StatusCode::CREATED,
    );
    let id = object["id"].as_str().unwrap().to_owned();
    assert!(id.starts_with("act_"), "{id}");
    assert_eq!(
        object,
        action(
            (&id, "rsrv_b", "deploy"),
            (
                json!(["read", "write"]),
                json!(["wif", "human_cli"]),
                json!(["region"])
            ),
            (true, "enabled", 1),
        )
    );
    assert_eq!(read_one(&router, &item_uri("rsrv_b", &id)).await, object);
    let listed = get(&router, KEY_SEC1, &b).await;
    let listed = listed.body["actions"].as_array().unwrap();
    assert!(listed.contains(&object));
    // Of `rsrv_b` alone.
    assert_error(
        &get(&router, KEY_SEC1, &item_uri("rsrv_a", &id)).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    assert_eq!(
        events(&pool).await,
        [event("resource_action.create", &id, None, 1)]
    );

    // A disabled create, on a disabled resource server, with empty lists.
    let body = json!({
        "action_name": "read", "required_scopes": [], "accepted_profiles": [],
        "required_resource_dimensions": [], "live_check_required": false,
        "stream_capable": false, "max_stream_duration_seconds": null,
        "max_session_lease_seconds": 15, "status": "disabled",
    });
    let disabled = applied(
        &post(&router, KEY_SEC1, &list_uri("rsrv_off"), &body).await,
        StatusCode::CREATED,
    );
    let disabled_id = disabled["id"].as_str().unwrap();
    assert_eq!(
        disabled,
        action(
            (disabled_id, "rsrv_off", "read"),
            (json!([]), json!([]), json!([])),
            (false, "disabled", 1),
        )
    );
    assert_ne!(disabled["id"], object["id"]);

    let before = snapshot(&pool).await;
    for (uri, name) in [(&b, "deploy"), (&b, "read"), (&list_uri("rsrv_a"), "purge")] {
        for status in ["enabled", "disabled"] {
            let body = with(create_body(name), "status", json!(status));
            let answer = post(&router, KEY_SEC1, uri, &body).await;
            assert_error(&answer, StatusCode::CONFLICT, "conflict");
        }
    }
    // A missing resource server is 404 whatever the body: a name another
    // server has, a new one, values the database refuses.
    let none = list_uri("rsrv_none");
    for body in [
        create_body("read"),
        create_body("new"),
        create_body("a b"),
        with(create_body("new"), "required_scopes", json!([""])),
        with(create_body("new"), "status", json!("disabled")),
    ] {
        let answer = post(&router, KEY_SEC1, &none, &body).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    // A body the request layer refuses is 400 first, before any object is
    // read: the empty scope above is the database's refusal, so the server's 404
    // wins over it, but `{}` lacks every member.
    let answer = post(&router, KEY_SEC1, &none, &json!({})).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The full replace writes every mutable member (200, revision + 1,
/// `resource_action.update`; `.enable` or `.disable` when only the status
/// changes; `.update` when nothing does, and when a stream setting alone
/// changes, with an enable too), the gate on, on a disabled action too.
/// A stale revision is 409 `stale_revision`; a missing resource
/// server, a missing action and an action of another server are 404,
/// before the revision and the database's checks, and write nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_update_replaces_every_mutable_member() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a1 = item_uri("rsrv_a", "act_a1");

    let object = applied(
        &patch(&router, KEY_SEC1, &a1, &update_body(1)).await,
        StatusCode::OK,
    );
    let replaced = action(
        ("act_a1", "rsrv_a", "read"),
        (
            json!(["admin:all"]),
            json!(["human_session"]),
            json!(["region", "team"]),
        ),
        (true, "enabled", 2),
    );
    assert_eq!(object, replaced);
    assert_eq!(read_one(&router, &a1).await, replaced);

    // Status-only full replaces: the disable, then the enable.
    let body = with(update_body(2), "status", json!("disabled"));
    let object = applied(&patch(&router, KEY_SEC1, &a1, &body).await, StatusCode::OK);
    assert_eq!(
        object,
        with(
            with(replaced.clone(), "status", json!("disabled")),
            "revision",
            json!(3)
        )
    );
    let object = applied(
        &patch(&router, KEY_SEC1, &a1, &update_body(3)).await,
        StatusCode::OK,
    );
    assert_eq!(object, with(replaced.clone(), "revision", json!(4)));
    // Nothing changed: still a write, an update.
    let object = applied(
        &patch(&router, KEY_SEC1, &a1, &update_body(4)).await,
        StatusCode::OK,
    );
    assert_eq!(object, with(replaced.clone(), "revision", json!(5)));
    // `live_check_required` alone.
    let body = with(update_body(5), "live_check_required", json!(false));
    let object = applied(&patch(&router, KEY_SEC1, &a1, &body).await, StatusCode::OK);
    let unchecked = with(replaced.clone(), "live_check_required", json!(false));
    assert_eq!(object, with(unchecked.clone(), "revision", json!(6)));
    // Each stream setting alone is an update, also with an enable (after a
    // status-only disable): `stream_capable`, the duration, the lease, and
    // the duration back to `null`.
    let mut sent = with(update_body(6), "live_check_required", json!(false));
    let mut stored = unchecked;
    for (revision, status, stream) in [
        (6, "enabled", (true, None, 15)),
        (7, "enabled", (true, Some(3600), 15)),
        (8, "enabled", (true, Some(3600), 1)),
        (9, "disabled", (true, Some(3600), 1)),
        (10, "enabled", (true, None, 1)),
        (11, "disabled", (true, None, 1)),
        (12, "enabled", (true, None, 15)),
        (13, "disabled", (true, None, 15)),
        (14, "enabled", (false, None, 15)),
    ] {
        sent = streamed(with(sent, "status", json!(status)), stream);
        sent = with(sent, "expected_revision", json!(revision));
        let object = applied(&patch(&router, KEY_SEC1, &a1, &sent).await, StatusCode::OK);
        stored = streamed(with(stored, "status", json!(status)), stream);
        stored = with(stored, "revision", json!(revision + 1));
        assert_eq!(object, stored, "{revision}");
        assert_eq!(read_one(&router, &a1).await, stored, "{revision}");
    }

    // A disabled action, kept disabled, its lists emptied.
    let c = item_uri("rsrv_a", "act_c");
    let body = json!({
        "required_scopes": [], "accepted_profiles": [], "required_resource_dimensions": [],
        "live_check_required": false, "stream_capable": false,
        "max_stream_duration_seconds": null, "max_session_lease_seconds": 15,
        "status": "disabled", "expected_revision": 1,
    });
    let object = applied(&patch(&router, KEY_SEC1, &c, &body).await, StatusCode::OK);
    assert_eq!(
        object,
        action(
            ("act_c", "rsrv_a", "purge"),
            (json!([]), json!([]), json!([])),
            (false, "disabled", 2),
        )
    );

    assert_eq!(
        events(&pool).await,
        [
            event("resource_action.update", "act_a1", Some(1), 2),
            event("resource_action.disable", "act_a1", Some(2), 3),
            event("resource_action.enable", "act_a1", Some(3), 4),
            event("resource_action.update", "act_a1", Some(4), 5),
            event("resource_action.update", "act_a1", Some(5), 6),
            event("resource_action.update", "act_a1", Some(6), 7),
            event("resource_action.update", "act_a1", Some(7), 8),
            event("resource_action.update", "act_a1", Some(8), 9),
            event("resource_action.disable", "act_a1", Some(9), 10),
            event("resource_action.update", "act_a1", Some(10), 11),
            event("resource_action.disable", "act_a1", Some(11), 12),
            event("resource_action.update", "act_a1", Some(12), 13),
            event("resource_action.disable", "act_a1", Some(13), 14),
            event("resource_action.update", "act_a1", Some(14), 15),
            event("resource_action.update", "act_c", Some(1), 2),
        ]
    );

    // A moved revision, either way; a missing resource server, a missing
    // action and an action of another server are 404 whatever the body's
    // revision and values.
    let before = snapshot(&pool).await;
    for revision in [14, 16, 1] {
        let answer = patch(&router, KEY_SEC1, &a1, &update_body(revision)).await;
        assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
    }
    for uri in [
        item_uri("rsrv_none", "act_a1"),
        item_uri("rsrv_a", "act_none"),
        item_uri("rsrv_a", "act_b1"),
        item_uri("rsrv_b", "act_a1"),
        item_uri("rsrv_off", "act_a1"),
    ] {
        for body in [
            update_body(1),
            update_body(6),
            update_body(9),
            with(update_body(1), "required_scopes", json!(["a b"])),
            with(update_body(1), "required_resource_dimensions", json!([""])),
        ] {
            let answer = patch(&router, KEY_SEC1, &uri, &body).await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The stream settings are the database's to bound: each one it takes
/// ([`STREAM_ACCEPTED`]: the bounds 1, 15 and 3600 included) is created
/// (201) and replaced (200) as sent, and read back so; each one it refuses
/// ([`STREAM_REFUSED`]: a lease of 0 or 16, a duration of 0 or 3601, a
/// duration without `stream_capable`) is 400 `invalid_request` on a create
/// and on an update alike, writing nothing (no row, no audit event), also
/// an update that only turns `stream_capable` off under a stored duration.
/// An action written without them holds the columns' defaults.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_stream_settings_are_bounded_by_the_database() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let b = list_uri("rsrv_b");
    let a1 = item_uri("rsrv_a", "act_a1");
    // Seeded without them: the defaults.
    let seeded = read_one(&router, &a1).await;
    assert_eq!(seeded, seeded_objects()[1]);
    assert_eq!(
        streamed(seeded.clone(), (false, None, 15)),
        seeded,
        "the defaults"
    );

    let mut expected_events = Vec::new();
    for (n, stream) in STREAM_ACCEPTED.into_iter().enumerate() {
        let name = format!("stream{n}");
        let body = streamed(create_body(&name), stream);
        let object = applied(
            &post(&router, KEY_SEC1, &b, &body).await,
            StatusCode::CREATED,
        );
        let id = object["id"].as_str().unwrap().to_owned();
        let created = action(
            (&id, "rsrv_b", &name),
            (
                json!(["read", "write"]),
                json!(["wif", "human_cli"]),
                json!(["region"]),
            ),
            (true, "enabled", 1),
        );
        assert_eq!(object, streamed(created, stream), "{stream:?}");
        assert_eq!(read_one(&router, &item_uri("rsrv_b", &id)).await, object);
        expected_events.push(event("resource_action.create", &id, None, 1));
    }
    for (revision, stream) in (1..).zip(STREAM_ACCEPTED) {
        let body = streamed(update_body(revision), stream);
        let object = applied(&patch(&router, KEY_SEC1, &a1, &body).await, StatusCode::OK);
        assert_eq!(object["revision"], revision + 1, "{stream:?}");
        assert_eq!(
            [
                &object["stream_capable"],
                &object["max_stream_duration_seconds"],
                &object["max_session_lease_seconds"],
            ],
            [&json!(stream.0), &json!(stream.1), &json!(stream.2)],
            "{stream:?}"
        );
        assert_eq!(read_one(&router, &a1).await, object);
        expected_events.push(event(
            "resource_action.update",
            "act_a1",
            Some(revision),
            revision + 1,
        ));
    }
    assert_eq!(events(&pool).await, expected_events);

    // The last one taken is stream-capable with a duration: an update that
    // only turns `stream_capable` off contradicts it.
    let revision = 7;
    let (_, duration, lease) = STREAM_ACCEPTED[5];
    let before = snapshot(&pool).await;
    let refused = STREAM_REFUSED.into_iter().chain([(false, duration, lease)]);
    for (n, stream) in refused.enumerate() {
        let body = streamed(create_body(&format!("refused{n}")), stream);
        let answer = post(&router, KEY_SEC1, &b, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        let body = streamed(update_body(revision), stream);
        let answer = patch(&router, KEY_SEC1, &a1, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(events(&pool).await, expected_events);
    // The action is as the last update left it, at that revision.
    let object = read_one(&router, &a1).await;
    assert_eq!(object["revision"], revision);
    assert_eq!(object["max_stream_duration_seconds"], 60);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// `result` is the refusal of a `CHECK`, the column's domain (23514).
fn assert_check_violation(
    result: Result<sqlx::postgres::PgQueryResult, sqlx::Error>,
    column: &str,
    value: &str,
) {
    let error = result.expect_err(value);
    let code = error.as_database_error().and_then(|error| error.code());
    assert_eq!(code.as_deref(), Some("23514"), "{column} {value}: {error}");
}

/// An action whose resource server is not there, written past the foreign
/// key (a replica-mode session or a restore can leave one), is 404 on the
/// single read and on the update under that server's path, and nothing is
/// written: the check joins the server.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_action_of_a_missing_server_is_404() {
    let (db, pool) = seeded().await;
    sqlx::query(
        "DO $$ DECLARE name text; BEGIN \
         SELECT conname INTO STRICT name FROM pg_constraint \
         WHERE conrelid = 'resource_action'::regclass AND contype = 'f'; \
         EXECUTE format('ALTER TABLE resource_action DROP CONSTRAINT %I', name); \
         END $$",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(INSERT_ACTION)
        .bind("act_orphan")
        .bind("rsrv_gone")
        .bind("orphan")
        .bind(r#"["read"]"#)
        .bind(r#"["wif"]"#)
        .bind("[]")
        .bind(false)
        .bind("enabled")
        .execute(&pool)
        .await
        .unwrap();
    let before = snapshot(&pool).await;
    let router = router(&pool);
    let uri = "/admin/v1/resource-servers/rsrv_gone/actions/act_orphan";
    let answer = get(&router, KEY_SEC1, uri).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    let body = json!({
        "required_scopes": [],
        "accepted_profiles": ["wif"],
        "required_resource_dimensions": [],
        "live_check_required": false,
        "stream_capable": false,
        "max_stream_duration_seconds": null,
        "max_session_lease_seconds": 15,
        "status": "disabled",
        "expected_revision": 1,
    });
    let answer = patch(&router, KEY_SEC1, uri, &body).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// No stored action is one the library update cannot read: the database
/// refuses, on insert and on update alike, any list element but a string of
/// its domain (`0003`), so even raw SQL stores only what the strict read
/// decodes, and a full replace never fails on the stored row (unlike a
/// resource server's or a tenant assignment's `constraint_versions`).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn raw_sql_stores_no_action_list_the_update_cannot_read() {
    let (db, pool) = seeded().await;
    let elements = [
        r#"[["x"]]"#,
        "[1]",
        r#"[{"a":"b"}]"#,
        "[null]",
        "[true]",
        r#""x""#,
        "{}",
    ];
    // Each column's refused values, then its control: the same insert and
    // the same update statement take a list of the domain.
    for (at, column, update, refused, control) in [
        (
            0,
            "required_scopes",
            "UPDATE resource_action SET required_scopes = $1::jsonb, revision = revision + 1 \
             WHERE id = 'act_a1'",
            vec![r#"["a b"]"#, r#"[""]"#],
            r#"["write"]"#,
        ),
        (
            1,
            "accepted_profiles",
            "UPDATE resource_action SET accepted_profiles = $1::jsonb, revision = revision + 1 \
             WHERE id = 'act_a1'",
            vec![r#"["other"]"#, r#"["WIF"]"#],
            r#"["human_cli"]"#,
        ),
        (
            2,
            "required_resource_dimensions",
            "UPDATE resource_action SET required_resource_dimensions = $1::jsonb, \
             revision = revision + 1 WHERE id = 'act_a1'",
            vec![r#"[""]"#],
            r#"["region"]"#,
        ),
    ] {
        let before = snapshot(&pool).await;
        let insert = |value| {
            let mut lists = [r#"["read"]"#, r#"["wif"]"#, "[]"];
            lists[at] = value;
            sqlx::query(INSERT_ACTION)
                .bind(format!("act_raw{at}"))
                .bind("rsrv_a")
                .bind(format!("raw{at}"))
                .bind(lists[0])
                .bind(lists[1])
                .bind(lists[2])
                .bind(false)
                .bind("enabled")
                .execute(&pool)
        };
        for value in elements.iter().copied().chain(refused) {
            assert_check_violation(insert(value).await, column, value);
            let updated = sqlx::query(update).bind(value).execute(&pool).await;
            assert_check_violation(updated, column, value);
        }
        assert_eq!(snapshot(&pool).await, before, "{column}");
        let inserted = insert(control).await;
        assert_eq!(inserted.unwrap().rows_affected(), 1, "{column} {control}");
        let updated = sqlx::query(update).bind(control).execute(&pool).await;
        assert_eq!(updated.unwrap().rows_affected(), 1, "{column} {control}");
    }
    db.drop([pool]).await;
}

/// Every refusal writes nothing: the request checks (an unknown, read-only,
/// immutable or repeated member, `resource_server_id`, `action_name` on an
/// update and `acknowledge_widening` included, the short disable of other
/// objects, a missing member, a wrong type, a NUL, another content type, a
/// query, a body over 64 KiB, a NUL in the path: 400), the database checks
/// (400), and the credential and the role on every write (401, 403; a
/// missing resource server or action, an action of another server, a taken
/// name, a stale revision and a value a database check refuses are 403 for
/// a caller without the role, never 404 or 409).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_refusal_writes_nothing() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let list = list_uri("rsrv_b");
    let a1 = item_uri("rsrv_a", "act_a1");
    let create = create_body("new");
    let field = |name: &str, value: Value| with(create.clone(), name, value);
    let mut bad_creates = vec![
        field("id", json!("act_x")),
        field("revision", json!(1)),
        field("expected_revision", json!(1)),
        field("resource_server_id", json!("rsrv_b")),
        field("resource_server_id", json!("rsrv_a")),
        field("acknowledge_widening", json!(true)),
        field("action_name", json!(null)),
        field("action_name", json!(5)),
        field("action_name", json!("a\u{0}b")),
        field("required_scopes", json!("read")),
        field("required_scopes", json!([1])),
        field("required_scopes", json!(null)),
        field("required_scopes", json!(["a\u{0}b"])),
        field("accepted_profiles", json!("wif")),
        field("accepted_profiles", json!(["Wif"])),
        field("accepted_profiles", json!(["other"])),
        field("accepted_profiles", json!([null])),
        field("accepted_profiles", json!([{"wif": null}])),
        field("accepted_profiles", json!(null)),
        field("required_resource_dimensions", json!({})),
        field("required_resource_dimensions", json!([1])),
        field("required_resource_dimensions", json!(null)),
        field("live_check_required", json!("true")),
        field("live_check_required", json!(1)),
        field("live_check_required", json!(null)),
        field("stream_capable", json!("true")),
        field("stream_capable", json!(1)),
        field("stream_capable", json!(null)),
        field("max_stream_duration_seconds", json!("60")),
        field("max_stream_duration_seconds", json!(60.5)),
        field("max_stream_duration_seconds", json!(2_147_483_648_i64)),
        field("max_session_lease_seconds", json!("15")),
        field("max_session_lease_seconds", json!(null)),
        field("max_session_lease_seconds", json!(1.5)),
        field("max_session_lease_seconds", json!(-2_147_483_649_i64)),
        field("status", json!("paused")),
        field("status", json!("Enabled")),
        field("status", json!(null)),
        json!([create.clone()]),
        json!("x"),
        json!({}),
        // What the database checks refuse.
        field("action_name", json!("a b")),
        field("action_name", json!("")),
        field("action_name", json!("a\u{1}b")),
        field("action_name", json!("x".repeat(2049))),
        field("required_scopes", json!(["a b"])),
        field("required_scopes", json!([""])),
        field("required_scopes", json!(["caf\u{e9}"])),
        field("required_resource_dimensions", json!([""])),
    ];
    bad_creates.extend(STREAM_REFUSED.map(|stream| streamed(create.clone(), stream)));
    for name in [
        "action_name",
        "required_scopes",
        "accepted_profiles",
        "required_resource_dimensions",
        "live_check_required",
        "stream_capable",
        "max_stream_duration_seconds",
        "max_session_lease_seconds",
        "status",
    ] {
        bad_creates.push(without(create.clone(), name));
    }
    let update = update_body(1);
    let changed = |name: &str, value: Value| with(update.clone(), name, value);
    let mut bad_patches = vec![
        changed("action_name", json!("read")),
        changed("resource_server_id", json!("rsrv_a")),
        changed("id", json!("act_a1")),
        changed("revision", json!(1)),
        changed("acknowledge_widening", json!(true)),
        changed("expected_revision", json!("1")),
        changed("expected_revision", json!(null)),
        changed("expected_revision", json!(1.5)),
        changed("accepted_profiles", json!(["other"])),
        changed("live_check_required", json!("false")),
        changed("stream_capable", json!(null)),
        changed("max_stream_duration_seconds", json!("null")),
        changed("max_session_lease_seconds", json!(null)),
        changed("max_session_lease_seconds", json!("1")),
        changed("status", json!("paused")),
        changed("required_scopes", json!(["a b"])),
        changed("required_resource_dimensions", json!([""])),
        // The short disable of API-157 is not an action's.
        json!({"status": "disabled", "expected_revision": 1}),
        json!({"expected_revision": 1}),
        json!({}),
        json!([update.clone()]),
    ];
    bad_patches.extend(STREAM_REFUSED.map(|stream| streamed(update.clone(), stream)));
    for name in [
        "required_scopes",
        "accepted_profiles",
        "required_resource_dimensions",
        "live_check_required",
        "stream_capable",
        "max_stream_duration_seconds",
        "max_session_lease_seconds",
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
        .replacen('{', r#"{"action_name":"other","#, 1);
    let repeated_patch = update
        .to_string()
        .replacen('{', r#"{"expected_revision":1,"#, 1);
    let oversized = field("required_scopes", json!(["s".repeat(64 * 1024)])).to_string();
    for (method, uri, body) in [
        (Method::POST, list.clone(), repeated_create),
        (Method::PATCH, a1.clone(), repeated_patch),
        (Method::POST, list.clone(), oversized),
    ] {
        let answer = send(&router, Some(KEY_SEC1), method, &uri, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for (method, uri, body) in [
        (Method::POST, list.clone(), create.to_string()),
        (Method::PATCH, a1.clone(), update.to_string()),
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
    let body = update.to_string();
    for uri in [
        item_uri("rsrv%00a", "act_a1"),
        item_uri("rsrv_a", "act%00a1"),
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
    // server or action, another server's action, a taken name, a stale
    // revision and a value the database refuses are the role's 403 too.
    let writes = [
        (Method::POST, list.clone(), create.clone()),
        (
            Method::POST,
            list.clone(),
            field("required_scopes", json!([""])),
        ),
        (Method::POST, list.clone(), create_body("read")),
        (Method::POST, list_uri("rsrv_none"), create_body("new")),
        (
            Method::POST,
            list.clone(),
            streamed(create.clone(), (false, Some(60), 15)),
        ),
        (Method::PATCH, a1.clone(), update_body(1)),
        (Method::PATCH, a1.clone(), update_body(9)),
        (
            Method::PATCH,
            a1.clone(),
            streamed(update.clone(), (true, None, 16)),
        ),
        (
            Method::PATCH,
            a1.clone(),
            changed("required_scopes", json!(["a b"])),
        ),
        (Method::PATCH, item_uri("rsrv_b", "act_a1"), update_body(1)),
        (
            Method::PATCH,
            item_uri("rsrv_a", "act_none"),
            update_body(1),
        ),
        (
            Method::PATCH,
            item_uri("rsrv_none", "act_a1"),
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

/// An action create or full replace that requires a dimension version 1 of
/// its server's schema does not define is 409 `conflict`, whatever the
/// action's status, and writes nothing; a server whose stored schema is not
/// in its form defines none, so only an action requiring no dimension is
/// written under it. An enabled action whose dimension the schema no longer
/// defines (written outside the service) is disabled by a status-only
/// replace; re-enabling it, or a disabled action in the same case, checks
/// the dimensions again: 409.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_action_requires_only_dimensions_its_server_defines() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = list_uri("rsrv_a");
    let a1 = item_uri("rsrv_a", "act_a1");
    let before = snapshot(&pool).await;
    for dimensions in [
        json!(["zone"]),
        json!(["region", "zone"]),
        json!(["Region"]),
    ] {
        for status in ["enabled", "disabled"] {
            let body = with(
                create_body("new"),
                "required_resource_dimensions",
                dimensions.clone(),
            );
            let body = with(body, "status", json!(status));
            let answer = post(&router, KEY_SEC1, &a, &body).await;
            assert_error(&answer, StatusCode::CONFLICT, "conflict");
            let body = with(
                update_body(1),
                "required_resource_dimensions",
                dimensions.clone(),
            );
            let body = with(body, "status", json!(status));
            let answer = patch(&router, KEY_SEC1, &a1, &body).await;
            assert_error(&answer, StatusCode::CONFLICT, "conflict");
        }
    }
    assert_eq!(snapshot(&pool).await, before);

    // `rsrv_a`'s schema now defines `team` alone, written outside the
    // service; `rsrv_b` stores `[]`.
    sqlx::raw_sql(
        "UPDATE resource_server SET constraint_versions = \
           '[{\"version\": 1, \"dimensions\": {\"team\": {\"required\": true}}}]', \
           revision = revision + 1 WHERE id = 'rsrv_a'; \
         UPDATE resource_server SET constraint_versions = '[]', revision = revision + 1 \
           WHERE id = 'rsrv_b'",
    )
    .execute(&pool)
    .await
    .unwrap();
    // `act_a2` (enabled) and `act_c` (disabled) require `region`.
    let a2 = item_uri("rsrv_a", "act_a2");
    let stored_a2 = |status: &str, revision: i64| {
        json!({
            "required_scopes": ["write", "admin:all"],
            "accepted_profiles": ["human_cli", "human_session"],
            "required_resource_dimensions": ["region"], "live_check_required": true,
            "stream_capable": false, "max_stream_duration_seconds": null,
            "max_session_lease_seconds": 15, "status": status, "expected_revision": revision,
        })
    };
    let c = item_uri("rsrv_a", "act_c");
    let enable_c = json!({
        "required_scopes": ["admin:all"], "accepted_profiles": ["wif"],
        "required_resource_dimensions": ["region", "team"], "live_check_required": false,
        "stream_capable": false, "max_stream_duration_seconds": null,
        "max_session_lease_seconds": 15, "status": "enabled", "expected_revision": 1,
    });
    let b = list_uri("rsrv_b");
    let before = snapshot(&pool).await;
    let answer = patch(&router, KEY_SEC1, &c, &enable_c).await;
    assert_error(&answer, StatusCode::CONFLICT, "conflict");
    let answer = post(&router, KEY_SEC1, &b, &create_body("new")).await;
    assert_error(&answer, StatusCode::CONFLICT, "conflict");
    assert_eq!(snapshot(&pool).await, before);
    let object = applied(
        &patch(&router, KEY_SEC1, &a2, &stored_a2("disabled", 1)).await,
        StatusCode::OK,
    );
    assert_eq!(object["revision"], 2);
    let before = snapshot(&pool).await;
    let answer = patch(&router, KEY_SEC1, &a2, &stored_a2("enabled", 2)).await;
    assert_error(&answer, StatusCode::CONFLICT, "conflict");
    assert_eq!(snapshot(&pool).await, before);
    let body = with(
        create_body("new"),
        "required_resource_dimensions",
        json!([]),
    );
    let object = applied(
        &post(&router, KEY_SEC1, &b, &body).await,
        StatusCode::CREATED,
    );
    let id = object["id"].as_str().unwrap().to_owned();
    assert_eq!(
        events(&pool).await,
        [
            event("resource_action.disable", "act_a2", Some(1), 2),
            event("resource_action.create", &id, None, 1),
        ]
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}
