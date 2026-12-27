//! The instance egress allowlist routes of the admin router on a real
//! database, driven with `tower::ServiceExt::oneshot` through the tests'
//! fake acceptor (`admin_http::test_support::with_admin_peer`): the page of
//! entries (`next` included) and the read of one (404 for an entry that
//! does not exist); the tenant view of the entries, a tenant `trust_admin`'s
//! or `auditor`'s; the create, applied at once (201, the gate off or
//! `single_actor_mode`) or pending under the gate (202) and then approved
//! by another instance `security_admin` (200); the enable, applied (200)
//! or pending (202) and approved; the disable, never gated (200); a stale
//! `expected_revision` (409 `stale_revision`); a pair that exists already
//! (409 `conflict` applied at once, 409 `not_approvable` at a second
//! approval); a pending plan whose destination fails the rule (409
//! `not_approvable`); the request checks (400), the acknowledgement (422)
//! and the credential and role checks (401, 403), each refusal writing
//! nothing; and the audit chain intact after the writes.
//!
//! The operators, tenant, entries and policy row are seeded with plain SQL;
//! every other entry and every operation comes from the routes (but the one
//! plan the request never writes, inserted with its own digest as
//! `egress_approval.rs` does).
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` (see
//! `common/mod.rs`); each creates and drops its own database. They are
//! registry tests, not conformance scenarios.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;
mod raw_operation;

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
        registry::{ChainVerdict, JsonObject, verify_audit_chain},
    },
};
use tower::ServiceExt;

use raw_operation::RawOperation;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
/// One hour in microseconds: the server's clock is `T0` plus this.
const HOUR: u64 = 3_600_000_000;
/// [`skyoauth_service::operation::PENDING_OPERATION_TTL`] in microseconds.
const DAY: u64 = 86_400_000_000;

/// Instance `security_admin`s: the requester (`adm_sec1`) and the
/// approver (`adm_sec2`).
const KEY_SEC1: &str = "spki-sha256:sec1";
const KEY_SEC2: &str = "spki-sha256:sec2";
/// An instance `auditor` (`adm_aud`).
const KEY_AUD: &str = "spki-sha256:aud";
/// `ten_a`'s `trust_admin` (`adm_trust`).
const KEY_TRUST: &str = "spki-sha256:trust";
/// No credential has it.
const KEY_UNKNOWN: &str = "spki-sha256:unknown";
/// The disabled credential of an instance `security_admin` (`adm_off`).
const KEY_OFF: &str = "spki-sha256:off";

const ANCHOR: &str = "deployment/operator-ca";

const ENTRIES: &str = "/admin/v1/egress-allowlist";
const OPS: &str = "/admin/v1/operations";

/// The enabled `oidc_discovery` entry `egr_disc`.
const DISCOVERY: &str = "https://issuer.example/.well-known/openid-configuration";
/// The disabled `jwks` entry `egr_off`.
const OFF_JWKS: &str = "https://off.example/jwks";
/// The enabled `token_review` entry `egr_tr`.
const REVIEW: &str = "https://k8s.example/apis/authentication.k8s.io/v1/tokenreviews";
/// A destination no seeded entry has.
const NEW_JWKS: &str = "https://idp.example/jwks";

/// The members of an egress operation's plan.
const PLAN: [&str; 5] = [
    "requester_credential_id",
    "entry_id",
    "purpose",
    "exact_destination",
    "status",
];

const CREATE: &str = "egress_allowlist_entry_create";
const ENABLE: &str = "egress_allowlist_entry_enable";

fn at(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0 + micros)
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

/// A create body of `purpose` on `destination` with `status`,
/// acknowledged.
fn create_body(purpose: &str, destination: &str, status: &str) -> Value {
    json!({
        "purpose": purpose, "exact_destination": destination, "status": status,
        "acknowledge_widening": true,
    })
}

/// A status body: `status` at `expected_revision`, acknowledged or not.
fn status_body(status: &str, expected_revision: i64, acknowledge: bool) -> Value {
    json!({
        "status": status, "expected_revision": expected_revision,
        "acknowledge_widening": acknowledge,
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

/// The member names of the object `value`.
fn members(value: &Value) -> BTreeSet<String> {
    value.as_object().unwrap().keys().cloned().collect()
}

/// `names` as a set of member names.
fn names(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn entry_uri(id: &str) -> String {
    format!("{ENTRIES}/{id}")
}

/// The entry object `id` of `purpose` on `destination` with `status` at
/// `revision`, as every route answers it.
fn entry(id: &str, purpose: &str, destination: &str, status: &str, revision: i64) -> Value {
    json!({
        "id": id, "purpose": purpose, "exact_destination": destination, "status": status,
        "revision": revision,
    })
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

/// The seeded database (plain SQL): the policy row (revision 1,
/// `widening_second_approver` on, `single_actor_mode` off), the tenant
/// `ten_a`, the entries `egr_disc` ([`DISCOVERY`], enabled), `egr_off`
/// ([`OFF_JWKS`], disabled) and `egr_tr` ([`REVIEW`], enabled), each at
/// revision 1, and the operators of the `KEY_*` constants, each with one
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
    sqlx::query(
        "INSERT INTO tenant (id, name, secret_namespace, status) \
         VALUES ('ten_a', 'Tenant A', 'ns_a', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    for (id, purpose, destination, status) in [
        ("egr_disc", "oidc_discovery", DISCOVERY, "enabled"),
        ("egr_off", "jwks", OFF_JWKS, "disabled"),
        ("egr_tr", "token_review", REVIEW, "enabled"),
    ] {
        sqlx::query(
            "INSERT INTO egress_allowlist_entry (id, purpose, exact_destination, status) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(id)
        .bind(purpose)
        .bind(destination)
        .bind(status)
        .execute(&pool)
        .await
        .unwrap();
    }
    let on = "enabled";
    for (admin, key, credential_status, role, tenant) in [
        ("adm_sec1", KEY_SEC1, on, "security_admin", None),
        ("adm_sec2", KEY_SEC2, on, "security_admin", None),
        ("adm_aud", KEY_AUD, on, "auditor", None),
        ("adm_trust", KEY_TRUST, on, "trust_admin", Some("ten_a")),
        ("adm_off", KEY_OFF, "disabled", "security_admin", None),
    ] {
        insert_operator(&pool, (admin, key, credential_status), (role, tenant)).await;
    }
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

/// A response: its status and JSON body.
#[derive(Debug)]
struct Answer {
    status: StatusCode,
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
    assert!(response.headers().get(header::RETRY_AFTER).is_none());
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    Answer {
        status,
        body: serde_json::from_slice(&bytes).unwrap(),
    }
}

/// `body` sent by `key` (no peer when `None`) to `method uri` as JSON.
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

/// The operation of a pending write's 202 body, which must be exactly
/// `{"result":"pending","operation":...}`: an open instance operation of
/// `adm_sec1` of `kind`, whose plan has exactly the members [`PLAN`].
#[track_caller]
fn pending(answer: &Answer, kind: &str) -> Value {
    assert_status(answer, StatusCode::ACCEPTED);
    assert_eq!(members(&answer.body), names(&["result", "operation"]));
    assert_eq!(answer.body["result"], "pending");
    let operation = answer.body["operation"].clone();
    assert_eq!(operation["tenant_id"], Value::Null);
    assert_eq!(operation["actor_id"], "adm_sec1");
    assert_eq!(operation["kind"], kind);
    assert_eq!(operation["outcome"], "pending");
    assert_eq!(operation["revision"], 1);
    assert_eq!(members(&plan(&operation)), names(&PLAN), "{kind}");
    assert_eq!(plan(&operation)["requester_credential_id"], "crd_adm_sec1");
    operation
}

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

/// Every row an egress route may write, as text: the operations, the
/// events and the entries (the tests' own policy changes are not among
/// them).
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in [
        "SELECT id || ':' || outcome || ':' || revision FROM administrative_operation ORDER BY id",
        "SELECT id || ':' || action || ':' || outcome FROM audit_event ORDER BY id",
        "SELECT id || ':' || purpose || ':' || exact_destination || ':' || status || ':' \
           || revision FROM egress_allowlist_entry ORDER BY id",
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

/// The page of `ENTRIES?query`, read by `KEY_SEC1`: the IDs it lists and
/// its `next`.
async fn page(router: &Router, query: &str) -> (Vec<String>, Value) {
    let answer = get(router, KEY_SEC1, &format!("{ENTRIES}?{query}")).await;
    assert_status(&answer, StatusCode::OK);
    assert_eq!(members(&answer.body), names(&["egress_allowlist", "next"]));
    let ids = answer.body["egress_allowlist"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["id"].as_str().unwrap().to_owned())
        .collect();
    (ids, answer.body["next"].clone())
}

/// The page by ID, its `next` the last ID of a full page (and `null` once a
/// page is short), the read of one entry (the list's element, whatever the
/// query; 404 for one that does not exist), each an instance
/// `security_admin`'s only (403 otherwise, 401 without a usable
/// credential, before a missing entry's 404); a bad query is 400. No read
/// writes anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_list_pages_and_the_single_read_answers_the_entry() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;

    let all = get(&router, KEY_SEC1, ENTRIES).await;
    assert_status(&all, StatusCode::OK);
    let entries = [
        entry("egr_disc", "oidc_discovery", DISCOVERY, "enabled", 1),
        entry("egr_off", "jwks", OFF_JWKS, "disabled", 1),
        entry("egr_tr", "token_review", REVIEW, "enabled", 1),
    ];
    assert_eq!(
        all.body,
        json!({"egress_allowlist": entries.clone(), "next": null})
    );
    // Two by two: the full page names its last ID, the short one none.
    let (ids, next) = page(&router, "limit=2").await;
    assert_eq!(
        (ids, next),
        (vec!["egr_disc".into(), "egr_off".into()], json!("egr_off"))
    );
    let (ids, next) = page(&router, "limit=2&after=egr_off").await;
    assert_eq!((ids, next), (vec!["egr_tr".to_owned()], Value::Null));
    // A full last page names its last ID; the page after it is empty.
    let (ids, next) = page(&router, "limit=3").await;
    assert_eq!(ids.len(), 3);
    assert_eq!(next, json!("egr_tr"));
    let (ids, next) = page(&router, "limit=3&after=egr_tr").await;
    assert_eq!((ids, next), (Vec::<String>::new(), Value::Null));
    let (ids, next) = page(&router, "limit=1&after=egr_disc").await;
    assert_eq!((ids, next), (vec!["egr_off".to_owned()], json!("egr_off")));

    for (id, element) in ["egr_disc", "egr_off", "egr_tr"].iter().zip(&entries) {
        assert_eq!(&read_one(&router, KEY_SEC1, &entry_uri(id)).await, element);
    }
    let none = entry_uri("egr_none");
    assert_error(
        &get(&router, KEY_SEC1, &none).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );

    for uri in [ENTRIES, &entry_uri("egr_disc"), &none] {
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            let answer = send(&router, key, Method::GET, uri, "").await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        for key in [KEY_AUD, KEY_TRUST] {
            let answer = get(&router, key, uri).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
    }
    for query in ["limit=x", "limit=-1", "after=a%00b", "x=1"] {
        let answer = get(&router, KEY_SEC1, &format!("{ENTRIES}?{query}")).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let answer = get(&router, KEY_SEC1, &entry_uri("egr%00disc")).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The tenant view of `tenant`'s path.
fn view_uri(tenant: &str) -> String {
    format!("/admin/v1/tenants/{tenant}/egress-allowlist")
}

/// The entry `id` as the tenant view lists it: the instance view's members
/// without `revision`.
fn view(id: &str, purpose: &str, destination: &str, status: &str) -> Value {
    json!({
        "id": id, "purpose": purpose, "exact_destination": destination, "status": status,
    })
}

/// The tenant view (`GET /admin/v1/tenants/{tenant}/egress-allowlist`):
/// every instance entry, disabled ones included, by ID, each with exactly
/// `id`, `purpose`, `exact_destination` and `status` (the instance list's
/// element without its `revision`), paged as the instance list (`next` the
/// last ID of a full page), the same on any path its reader may read; for
/// the tenant's `trust_admin` or `auditor` only, a binding on a disabled
/// tenant counting: an instance `security_admin` or `auditor`, a tenant's
/// `client_admin`, a `trust_admin` of another tenant (on that tenant's
/// path or on a tenant that does not exist) and a disabled binding are 403,
/// a credential that authenticates no one 401; a bad query or a NUL in the
/// path is 400. No read writes anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_tenant_view_lists_every_entry_to_the_tenants_trust_admin_and_auditor() {
    let (db, pool) = seeded().await;
    sqlx::query(
        "INSERT INTO tenant (id, name, secret_namespace, status) \
         VALUES ('ten_b', 'Tenant B', 'ns_b', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let on = "enabled";
    // `ten_a`'s auditor and client_admin, `ten_b`'s trust_admin.
    let tenant_auditor = "spki-sha256:tenant-auditor";
    let client_admin = "spki-sha256:client-admin";
    let other_trust = "spki-sha256:other-trust";
    for (admin, key, role, tenant) in [
        ("adm_taud", tenant_auditor, "auditor", "ten_a"),
        ("adm_client", client_admin, "client_admin", "ten_a"),
        ("adm_trust_b", other_trust, "trust_admin", "ten_b"),
    ] {
        insert_operator(&pool, (admin, key, on), (role, Some(tenant))).await;
    }
    let router = router(&pool);
    let before = snapshot(&pool).await;

    let views = [
        view("egr_disc", "oidc_discovery", DISCOVERY, "enabled"),
        view("egr_off", "jwks", OFF_JWKS, "disabled"),
        view("egr_tr", "token_review", REVIEW, "enabled"),
    ];
    let all = json!({"egress_allowlist": views.clone(), "next": null});
    let ten_a = view_uri("ten_a");
    for key in [KEY_TRUST, tenant_auditor] {
        let answer = get(&router, key, &ten_a).await;
        assert_status(&answer, StatusCode::OK);
        assert_eq!(answer.body, all);
    }
    let answer = get(&router, other_trust, &view_uri("ten_b")).await;
    assert_status(&answer, StatusCode::OK);
    assert_eq!(answer.body, all);
    // Each element is the instance list's without its revision.
    let instance = get(&router, KEY_SEC1, ENTRIES).await;
    let mut stripped = instance.body["egress_allowlist"].clone();
    for element in stripped.as_array_mut().unwrap() {
        element.as_object_mut().unwrap().remove("revision");
    }
    assert_eq!(stripped, all["egress_allowlist"]);

    // Paged as the instance list: the full page names its last ID.
    for (query, ids, next) in [
        ("limit=2", vec!["egr_disc", "egr_off"], json!("egr_off")),
        ("limit=2&after=egr_off", vec!["egr_tr"], Value::Null),
        ("limit=3&after=egr_tr", vec![], Value::Null),
        ("limit=1&after=egr_disc", vec!["egr_off"], json!("egr_off")),
    ] {
        let answer = get(&router, tenant_auditor, &format!("{ten_a}?{query}")).await;
        assert_status(&answer, StatusCode::OK);
        assert_eq!(members(&answer.body), names(&["egress_allowlist", "next"]));
        let listed: Vec<&str> = answer.body["egress_allowlist"]
            .as_array()
            .unwrap()
            .iter()
            .map(|element| element["id"].as_str().unwrap())
            .collect();
        assert_eq!((listed, &answer.body["next"]), (ids, &next), "{query}");
    }

    // A disabled tenant's roles still read it.
    sqlx::query(
        "UPDATE tenant SET status = 'disabled', revision = revision + 1 WHERE id = 'ten_a'",
    )
    .execute(&pool)
    .await
    .unwrap();
    for key in [KEY_TRUST, tenant_auditor] {
        let answer = get(&router, key, &ten_a).await;
        assert_status(&answer, StatusCode::OK);
        assert_eq!(answer.body, all);
    }

    for (key, uri) in [
        (KEY_SEC1, ten_a.clone()),
        (KEY_AUD, ten_a.clone()),
        (client_admin, ten_a.clone()),
        (other_trust, ten_a.clone()),
        (KEY_TRUST, view_uri("ten_b")),
        (KEY_TRUST, view_uri("ten_none")),
    ] {
        let answer = get(&router, key, &uri).await;
        assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
    }
    for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
        let answer = send(&router, key, Method::GET, &ten_a, "").await;
        assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    for query in ["limit=x", "limit=-1", "after=a%00b", "x=1"] {
        let answer = get(&router, KEY_TRUST, &format!("{ten_a}?{query}")).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let answer = get(&router, KEY_TRUST, &view_uri("ten%00a")).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");

    // A disabled binding does not count.
    sqlx::query(
        "UPDATE admin_role_binding SET status = 'disabled', revision = revision + 1 \
         WHERE id = 'rb_adm_trust'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let answer = get(&router, KEY_TRUST, &ten_a).await;
    assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// A create under the gate is pending (202, `egress_allowlist_entry_create`,
/// no entry yet); neither the requester nor an auditor approves it (403);
/// another instance `security_admin` does (200, the entry), and the entry
/// is then the read's and the list's; a second approve is
/// `not_approvable`. With the gate off, and under `single_actor_mode`, a
/// create applies at once (201), enabled or disabled; the same pair again
/// is 409 `conflict` and writes nothing. Two pending creates of one pair
/// both go pending (the request reads no unique key): the first approval
/// applies and the second is 409 `not_approvable`, its operation left
/// pending.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_is_pending_then_approved_or_applied_at_once() {
    let (db, pool) = seeded().await;
    let router = router(&pool);

    let body = create_body("jwks", NEW_JWKS, "enabled");
    let operation = pending(&post(&router, KEY_SEC1, ENTRIES, &body).await, CREATE);
    assert_eq!(operation["expected_revision"], 0);
    let stored = plan(&operation);
    let id = stored["entry_id"].as_str().unwrap().to_owned();
    assert_eq!(stored["purpose"], "jwks");
    assert_eq!(stored["exact_destination"], NEW_JWKS);
    assert_eq!(stored["status"], "enabled");
    let answer = get(&router, KEY_SEC1, &entry_uri(&id)).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");

    let before = snapshot(&pool).await;
    for (key, status, code) in [
        (KEY_SEC1, StatusCode::FORBIDDEN, "forbidden"),
        (KEY_AUD, StatusCode::FORBIDDEN, "forbidden"),
        (KEY_TRUST, StatusCode::FORBIDDEN, "forbidden"),
        (KEY_UNKNOWN, StatusCode::UNAUTHORIZED, "unauthenticated"),
    ] {
        assert_error(&approve(&router, key, &operation).await, status, code);
    }
    assert_eq!(snapshot(&pool).await, before);

    let object = approved(&approve(&router, KEY_SEC2, &operation).await, &operation);
    let expected = entry(&id, "jwks", NEW_JWKS, "enabled", 1);
    assert_eq!(object, expected);
    assert_eq!(read_one(&router, KEY_SEC1, &entry_uri(&id)).await, expected);
    let listed = get(&router, KEY_SEC2, &format!("{ENTRIES}?limit=500")).await;
    let found: Vec<&Value> = (listed.body["egress_allowlist"].as_array().unwrap().iter())
        .filter(|element| element["id"] == json!(id))
        .collect();
    assert_eq!(found, [&expected]);
    let answer = approve(&router, KEY_SEC2, &operation).await;
    assert_error(&answer, StatusCode::CONFLICT, "not_approvable");

    // Applied at once: the gate off, then under `single_actor_mode`.
    for (gate, single_actor, destination, status) in [
        (false, false, "https://one.example/jwks", "disabled"),
        (true, true, "https://two.example/jwks", "enabled"),
    ] {
        set_policy(&pool, gate, single_actor).await;
        let body = create_body("jwks", destination, status);
        let object = applied(
            &post(&router, KEY_SEC1, ENTRIES, &body).await,
            StatusCode::CREATED,
        );
        let id = object["id"].as_str().unwrap();
        assert_eq!(object, entry(id, "jwks", destination, status, 1));
        assert_eq!(read_one(&router, KEY_SEC2, &entry_uri(id)).await, object);
        // The same pair again, with either status: 409 `conflict`.
        let before = snapshot(&pool).await;
        for again in ["enabled", "disabled"] {
            let body = create_body("jwks", destination, again);
            let answer = post(&router, KEY_SEC1, ENTRIES, &body).await;
            assert_error(&answer, StatusCode::CONFLICT, "conflict");
        }
        // A seeded pair too, enabled or disabled.
        for (purpose, destination) in [("oidc_discovery", DISCOVERY), ("jwks", OFF_JWKS)] {
            let body = create_body(purpose, destination, "enabled");
            let answer = post(&router, KEY_SEC1, ENTRIES, &body).await;
            assert_error(&answer, StatusCode::CONFLICT, "conflict");
        }
        assert_eq!(snapshot(&pool).await, before);
    }

    // Two pending creates of one pair: the second approval finds it taken.
    set_policy(&pool, true, false).await;
    let pair = create_body(
        "oidc_discovery",
        "https://three.example/discovery",
        "enabled",
    );
    let first = pending(&post(&router, KEY_SEC1, ENTRIES, &pair).await, CREATE);
    let second = pending(&post(&router, KEY_SEC1, ENTRIES, &pair).await, CREATE);
    approved(&approve(&router, KEY_SEC2, &first).await, &first);
    let before = snapshot(&pool).await;
    let answer = approve(&router, KEY_SEC2, &second).await;
    assert_error(&answer, StatusCode::CONFLICT, "not_approvable");
    assert_eq!(outcome(&router, &second).await, "pending");
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// An enable under the gate is pending (202, `egress_allowlist_entry_enable`,
/// at the entry's revision, the entry unchanged) and approved by another
/// instance `security_admin` (200, the entry enabled); a disable is never
/// gated (200 with the gate on, with or without `acknowledge_widening`,
/// also of a disabled entry); the enable of an enabled entry is gated as
/// any enable (422 unacknowledged, 202 under the gate, 200 with it off);
/// with the gate off, or under
/// `single_actor_mode`, an enable applies at once (200). A stale
/// `expected_revision` is 409 `stale_revision` (pending or applied), a
/// pending enable whose entry moved since is `not_approvable`, and a
/// missing entry is 404, each writing nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_enable_is_gated_and_a_disable_is_not() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let off = entry_uri("egr_off");

    let answer = patch(&router, KEY_SEC1, &off, &status_body("enabled", 1, true)).await;
    let operation = pending(&answer, ENABLE);
    assert_eq!(operation["expected_revision"], 1);
    let stored = plan(&operation);
    assert_eq!(stored["entry_id"], "egr_off");
    assert_eq!(stored["purpose"], "jwks");
    assert_eq!(stored["exact_destination"], OFF_JWKS);
    assert_eq!(stored["status"], "disabled");
    let unchanged = entry("egr_off", "jwks", OFF_JWKS, "disabled", 1);
    assert_eq!(read_one(&router, KEY_SEC1, &off).await, unchanged);
    let answer = approve(&router, KEY_SEC1, &operation).await;
    assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
    let object = approved(&approve(&router, KEY_SEC2, &operation).await, &operation);
    let enabled = entry("egr_off", "jwks", OFF_JWKS, "enabled", 2);
    assert_eq!(object, enabled);
    assert_eq!(read_one(&router, KEY_SEC1, &off).await, enabled);

    // The enable of an entry enabled already (the seeded `egr_disc`, at
    // revision 1) is still the widening enable: unacknowledged 422, gate on
    // or off; acknowledged, pending under the gate (the entry unchanged),
    // applied with the gate off (a new revision, still enabled), after
    // which the pending one's entry has moved (`not_approvable`).
    let disc = entry_uri("egr_disc");
    let seeded = entry("egr_disc", "oidc_discovery", DISCOVERY, "enabled", 1);
    let before = snapshot(&pool).await;
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        for body in [
            status_body("enabled", 1, false),
            without(status_body("enabled", 1, false), "acknowledge_widening"),
        ] {
            let answer = patch(&router, KEY_SEC1, &disc, &body).await;
            let code = "widening_not_acknowledged";
            assert_error(&answer, StatusCode::UNPROCESSABLE_ENTITY, code);
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    set_policy(&pool, true, false).await;
    let answer = patch(&router, KEY_SEC1, &disc, &status_body("enabled", 1, true)).await;
    let again = pending(&answer, ENABLE);
    assert_eq!(again["expected_revision"], 1);
    assert_eq!(plan(&again)["entry_id"], "egr_disc");
    assert_eq!(plan(&again)["status"], "enabled");
    assert_eq!(read_one(&router, KEY_SEC1, &disc).await, seeded);
    set_policy(&pool, false, false).await;
    let body = status_body("enabled", 1, true);
    let object = applied(
        &patch(&router, KEY_SEC1, &disc, &body).await,
        StatusCode::OK,
    );
    let reenabled = entry("egr_disc", "oidc_discovery", DISCOVERY, "enabled", 2);
    assert_eq!(object, reenabled);
    assert_eq!(read_one(&router, KEY_SEC1, &disc).await, reenabled);
    set_policy(&pool, true, false).await;
    let answer = approve(&router, KEY_SEC2, &again).await;
    assert_error(&answer, StatusCode::CONFLICT, "not_approvable");
    assert_eq!(outcome(&router, &again).await, "pending");

    // The disable, the gate on: applied, acknowledged or not, also when
    // the entry is disabled already.
    for (revision, acknowledge) in [(2, false), (3, true)] {
        let body = status_body("disabled", revision, acknowledge);
        let object = applied(&patch(&router, KEY_SEC1, &off, &body).await, StatusCode::OK);
        let disabled = entry("egr_off", "jwks", OFF_JWKS, "disabled", revision + 1);
        assert_eq!(object, disabled);
        assert_eq!(read_one(&router, KEY_SEC1, &off).await, disabled);
    }
    // Without the member at all.
    let body = without(status_body("disabled", 4, false), "acknowledge_widening");
    applied(&patch(&router, KEY_SEC1, &off, &body).await, StatusCode::OK);

    // A stale revision: the gate on (pending) and off (applied), and the
    // disable.
    let before = snapshot(&pool).await;
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        for body in [
            status_body("enabled", 4, true),
            status_body("enabled", 6, true),
            status_body("disabled", 4, false),
        ] {
            let answer = patch(&router, KEY_SEC1, &off, &body).await;
            assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
        }
    }
    assert_eq!(snapshot(&pool).await, before);

    // Applied at once: the gate off, then under `single_actor_mode`.
    for (gate, single_actor, revision) in [(false, false, 5), (true, true, 7)] {
        set_policy(&pool, gate, single_actor).await;
        let body = status_body("enabled", revision, true);
        let object = applied(&patch(&router, KEY_SEC1, &off, &body).await, StatusCode::OK);
        assert_eq!(
            object,
            entry("egr_off", "jwks", OFF_JWKS, "enabled", revision + 1)
        );
        let body = status_body("disabled", revision + 1, false);
        applied(&patch(&router, KEY_SEC1, &off, &body).await, StatusCode::OK);
    }

    // A pending enable whose entry moved since its request.
    set_policy(&pool, true, false).await;
    let answer = patch(&router, KEY_SEC1, &off, &status_body("enabled", 9, true)).await;
    let moved = pending(&answer, ENABLE);
    let body = status_body("disabled", 9, false);
    applied(&patch(&router, KEY_SEC2, &off, &body).await, StatusCode::OK);
    let before = snapshot(&pool).await;
    let answer = approve(&router, KEY_SEC2, &moved).await;
    assert_error(&answer, StatusCode::CONFLICT, "not_approvable");
    assert_eq!(outcome(&router, &moved).await, "pending");

    // A missing entry.
    let none = entry_uri("egr_none");
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        for body in [
            status_body("enabled", 1, true),
            status_body("disabled", 1, false),
        ] {
            let answer = patch(&router, KEY_SEC1, &none, &body).await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        }
    }
    set_policy(&pool, true, false).await;
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Each refusal of a write route writes nothing: a malformed body, an
/// unknown member, a status other than `enabled` or `disabled`, another
/// content type, a query or a NUL in the path (400, from the request); a
/// destination that fails the rule (400 `invalid_request`, acknowledged,
/// gate on or off, after the acknowledgement); no acknowledgement of a
/// create, enabled or disabled, or of an enable (422, gate on or off); no
/// usable credential (401) and a usable one without the instance
/// `security_admin` role (403), on every write; the enable of an entry
/// whose stored destination fails the rule (409 `conflict`, gate on or
/// off), which a disable still applies to.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_refusal_writes_nothing() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let off = entry_uri("egr_off");
    let create = create_body("jwks", NEW_JWKS, "enabled");
    let field = |name: &str, value: Value| with(create.clone(), name, value);
    let bad_creates = [
        field("id", json!("egr_x")),
        field("tenant_id", json!(null)),
        field("revision", json!(1)),
        field("expected_revision", json!(0)),
        field("purpose", json!("Jwks")),
        field("purpose", json!("other")),
        field("purpose", json!(null)),
        field("status", json!("paused")),
        field("status", json!(null)),
        field("exact_destination", json!(5)),
        field("exact_destination", json!(null)),
        field("exact_destination", json!("https://idp.example/a\u{0}b")),
        field("acknowledge_widening", json!(1)),
        without(create.clone(), "purpose"),
        without(create.clone(), "exact_destination"),
        without(create.clone(), "status"),
        json!([create.clone()]),
        json!("x"),
    ];
    let disable = status_body("disabled", 1, false);
    let bad_patches = [
        status_body("paused", 1, true),
        status_body("Enabled", 1, true),
        with(disable.clone(), "status", json!(null)),
        with(disable.clone(), "expected_revision", json!("1")),
        with(disable.clone(), "expected_revision", json!(null)),
        with(disable.clone(), "purpose", json!("jwks")),
        with(disable.clone(), "exact_destination", json!(OFF_JWKS)),
        with(disable.clone(), "id", json!("egr_off")),
        without(disable.clone(), "expected_revision"),
        without(disable.clone(), "status"),
        json!({}),
    ];
    let before = snapshot(&pool).await;
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        for body in &bad_creates {
            let answer = post(&router, KEY_SEC1, ENTRIES, body).await;
            assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        }
        for body in &bad_patches {
            let answer = patch(&router, KEY_SEC1, &off, body).await;
            assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        }
        // Another content type, a query, a NUL in the path.
        let enable = status_body("enabled", 1, true).to_string();
        for (method, uri, body) in [
            (Method::POST, ENTRIES.to_owned(), create.to_string()),
            (Method::PATCH, off.clone(), enable.clone()),
        ] {
            for content_type in ["text/plain", "application/merge-patch+json"] {
                let request = (method.clone(), uri.as_str());
                let answer =
                    send_typed(&router, Some(KEY_SEC1), request, content_type, &body).await;
                assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
            }
            let with_query = format!("{uri}?x=1");
            let answer = send(&router, Some(KEY_SEC1), method, &with_query, &body).await;
            assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        }
        let nul = entry_uri("egr%00off");
        let answer = send(&router, Some(KEY_SEC1), Method::PATCH, &nul, &enable).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");

        // A destination the rule refuses: 400 at the request, applied or
        // pending alike.
        for destination in [
            "https://*.example/jwks",
            "http://idp.example/jwks",
            "https://idp.example/a b",
            "https://user@idp.example/jwks",
            "https://idp.example/jwks#f",
            "https://IDP.example/jwks",
            "idp.example/jwks",
            "",
        ] {
            let body = create_body("jwks", destination, "enabled");
            let answer = post(&router, KEY_SEC1, ENTRIES, &body).await;
            assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
            // Unacknowledged, the acknowledgement's 422 comes first.
            let body = without(body, "acknowledge_widening");
            let answer = post(&router, KEY_SEC1, ENTRIES, &body).await;
            let code = "widening_not_acknowledged";
            assert_error(&answer, StatusCode::UNPROCESSABLE_ENTITY, code);
        }

        // No acknowledgement: a create, enabled or disabled, and an enable.
        let unacknowledged = [
            (
                Method::POST,
                ENTRIES,
                without(create.clone(), "acknowledge_widening"),
            ),
            (
                Method::POST,
                ENTRIES,
                with(
                    create_body("jwks", NEW_JWKS, "disabled"),
                    "acknowledge_widening",
                    json!(false),
                ),
            ),
            (
                Method::PATCH,
                off.as_str(),
                status_body("enabled", 1, false),
            ),
            (
                Method::PATCH,
                off.as_str(),
                without(status_body("enabled", 1, false), "acknowledge_widening"),
            ),
        ];
        for (method, uri, body) in &unacknowledged {
            let answer = send(
                &router,
                Some(KEY_SEC1),
                method.clone(),
                uri,
                &body.to_string(),
            )
            .await;
            let code = "widening_not_acknowledged";
            assert_error(&answer, StatusCode::UNPROCESSABLE_ENTITY, code);
        }
        assert_eq!(snapshot(&pool).await, before);
    }
    set_policy(&pool, true, false).await;

    // The credential and the role, on every write; unacknowledged too: the
    // role's 403 comes before the acknowledgement's 422.
    let writes = [
        (Method::POST, ENTRIES.to_owned(), create.clone()),
        (
            Method::POST,
            ENTRIES.to_owned(),
            without(create.clone(), "acknowledge_widening"),
        ),
        (Method::PATCH, off.clone(), status_body("enabled", 1, true)),
        (
            Method::PATCH,
            off.clone(),
            without(status_body("enabled", 1, true), "acknowledge_widening"),
        ),
        (
            Method::PATCH,
            entry_uri("egr_disc"),
            status_body("disabled", 1, false),
        ),
        // A missing entry: the caller's authorization first, never the 404.
        (
            Method::PATCH,
            entry_uri("egr_none"),
            status_body("disabled", 1, false),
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
    // A bad destination from a caller without the role: 403 first.
    let bad = create_body("jwks", "https://*.example/jwks", "enabled");
    let answer = post(&router, KEY_TRUST, ENTRIES, &bad).await;
    assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
    assert_eq!(snapshot(&pool).await, before);

    // An entry whose stored destination the rule refuses (the pathless
    // `token_review` URL of the A29 fixture, written outside the service):
    // its enable is 409 `conflict`, pending or applied; its disable applies.
    sqlx::query(
        "INSERT INTO egress_allowlist_entry (id, purpose, exact_destination, status) \
         VALUES ('egr_bad', 'token_review', 'https://k8s-a.example:6443', 'disabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let bad = entry_uri("egr_bad");
    let before = snapshot(&pool).await;
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let answer = patch(&router, KEY_SEC1, &bad, &status_body("enabled", 1, true)).await;
        assert_error(&answer, StatusCode::CONFLICT, "conflict");
    }
    assert_eq!(snapshot(&pool).await, before);
    set_policy(&pool, true, false).await;
    let body = status_body("disabled", 1, false);
    let object = applied(&patch(&router, KEY_SEC1, &bad, &body).await, StatusCode::OK);
    assert_eq!(object["revision"], 2);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Inserts a pending `kind` operation `id` of `adm_sec1` at
/// `expected_revision` with `plan` and its own digest, with its create
/// event, as `egress_approval.rs` does (no request writes such a plan: the
/// request checks the destination first).
async fn insert_raw(pool: &PgPool, id: &str, kind: &str, expected_revision: i64, plan: JsonObject) {
    let operation = RawOperation {
        id,
        kind,
        actor_id: "adm_sec1",
        expected_revision,
        requested_at: at(5),
        expires_at: at(5 + DAY),
    };
    raw_operation::insert_pending(pool, &operation, plan).await;
}

/// A pending create whose destination fails the rule (which no request
/// writes: the request is 400 first) is 409 `not_approvable` at the
/// approve route, the operation left pending and nothing written; the
/// operation read serves it as inserted.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_plan_with_an_invalid_destination_is_not_approvable() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let destination = "https://*.example/jwks";
    let plan = json!({
        "requester_credential_id": "crd_adm_sec1",
        "entry_id": "egr_new",
        "purpose": "jwks",
        "exact_destination": destination,
        "status": "enabled",
    });
    let Value::Object(plan) = plan else {
        unreachable!("a plan is an object")
    };
    insert_raw(&pool, "op_bad", CREATE, 0, plan).await;
    let read = get(&router, KEY_SEC2, &format!("{OPS}/op_bad")).await;
    assert_status(&read, StatusCode::OK);
    assert_eq!(read.body["kind"], CREATE);
    assert_eq!(read.body["outcome"], "pending");
    assert_eq!(self::plan(&read.body)["exact_destination"], destination);
    let operation = read.body;
    let before = snapshot(&pool).await;
    for _ in 0..2 {
        let answer = approve(&router, KEY_SEC2, &operation).await;
        assert_error(&answer, StatusCode::CONFLICT, "not_approvable");
    }
    assert_eq!(outcome(&router, &operation).await, "pending");
    assert_eq!(snapshot(&pool).await, before);
    let answer = get(&router, KEY_SEC2, &entry_uri("egr_new")).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    // The request of the same destination is 400, gate on or off.
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let body = create_body("jwks", destination, "enabled");
        let answer = post(&router, KEY_SEC1, ENTRIES, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let answer = post(&router, KEY_SEC1, &op_uri(&operation, "cancel"), &json!({})).await;
    assert_status(&answer, StatusCode::OK);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}
