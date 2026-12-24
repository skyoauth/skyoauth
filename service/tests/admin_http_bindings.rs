//! The principal binding routes of the admin router (S10a-8) on a real
//! database, driven with `tower::ServiceExt::oneshot` through the tests'
//! fake acceptor (`admin_http::test_support::with_admin_peer`): the page of
//! a tenant's bindings (`next` and the 1 MiB page budget included,
//! disabled ones listed, another tenant's never) and the read of one (404
//! for one of another tenant and a missing one, the same bytes); the gated
//! create, full replace and delete (201 or 200 applied with the toggle off
//! or for a single actor who also holds instance `security_admin`, 202
//! pending otherwise, 422 without the acknowledgement, the approve of each
//! pending kind on the tenant's path); the disable, the short one and a
//! disable-only full replace, applied directly whatever the gate, in a
//! disabled tenant too; the library's refusals in their order where two
//! meet (a stale revision before a disabled tenant, the acknowledgement
//! before a disabled tenant, a disabled tenant before a missing predicate,
//! a missing predicate before the references, an enabled binding's delete
//! before the acknowledgement); a create naming another tenant's trust
//! source or principal, a service or human principal, or a missing one
//! (409 `conflict`); a name only hinting at a lost create (a replay under
//! the gate queues another operation, a renamed create is replayed as a
//! second binding); the path's tenant and binding, joined to the binding's
//! trust source and workload principal, checked after the caller's role and
//! before the library's refusals (404, writing nothing, the list agreeing);
//! a stored policy no read can render (its check dropped) 500 everywhere,
//! a stale revision included; the request checks (400) and the credential
//! and role checks (401, 403; every route is the tenant's `trust_admin`'s
//! alone), each refusal writing nothing; and the audit chain intact after
//! the writes.
//!
//! The operators, tenants, principals, keysets, trust sources, bindings and
//! policy row are seeded with plain SQL.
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
        registry::{
            self, AuditActor, ChainVerdict, NewAdministrativeOperation, NewAuditEvent,
            verify_audit_chain,
        },
    },
};
use tower::ServiceExt;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;

/// `ten_a`'s `trust_admin` (`adm_trust`).
const KEY_TRUST: &str = "spki-sha256:trust";
/// `ten_a`'s `trust_admin` who also holds instance `security_admin`
/// (`adm_both`).
const KEY_BOTH: &str = "spki-sha256:both";
/// `ten_a`'s `client_admin` (`adm_client`).
const KEY_CLIENT: &str = "spki-sha256:client";
/// `ten_a`'s `auditor` (`adm_tenant_aud`).
const KEY_TENANT_AUD: &str = "spki-sha256:tenant-aud";
/// An instance `security_admin` (`adm_sec1`): the approver.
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

/// The tenant operation path of `ten_a`.
const OP_A: &str = "/admin/v1/tenants/ten_a/operations";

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
    format!("/admin/v1/tenants/{tenant}/bindings")
}

fn item_uri(tenant: &str, id: &str) -> String {
    format!("/admin/v1/tenants/{tenant}/bindings/{id}")
}

fn approve_uri(id: &str) -> String {
    format!("{OP_A}/{id}/approve")
}

/// A seeded binding: `(id, tenant, name)`, `(trust source, workload
/// principal)`, `(profile, policy)` and its status.
type Seeded = (
    (&'static str, &'static str, &'static str),
    (&'static str, &'static str),
    (&'static str, &'static str),
    &'static str,
);

/// The Kubernetes profile's three required claims, as a stored policy.
const KUBERNETES: &str = r#"{"kubernetes.io/serviceaccount/namespace":"ci","kubernetes.io/serviceaccount/service-account.name":"runner","kubernetes.io/serviceaccount/service-account.uid":"u-1"}"#;

/// The seeded bindings of `ten_a`, by ID byte-wise: `bnd_Z` and `bnd_a`
/// (enabled), `bnd_b` and `bnd_k` (disabled).
const SEEDED_A: [Seeded; 4] = [
    (
        ("bnd_Z", "ten_a", "zed"),
        ("tsrc_a", "wld_a"),
        ("generic_production", r#"{"sub":"z"}"#),
        "enabled",
    ),
    (
        ("bnd_a", "ten_a", "deploy"),
        ("tsrc_a", "wld_a"),
        ("generic_production", r#"{"aud":"x","sub":"a"}"#),
        "enabled",
    ),
    (
        ("bnd_b", "ten_a", "build"),
        ("tsrc_a", "wld_b"),
        ("generic_production", r#"{"sub":"b"}"#),
        "disabled",
    ),
    (
        ("bnd_k", "ten_a", "kube"),
        ("tsrc_a", "wld_b"),
        ("kubernetes_production", KUBERNETES),
        "disabled",
    ),
];

/// The other seeded bindings: `bnd_bb` (enabled) of the disabled `ten_b`
/// and `bnd_c` of `ten_c` (the name of `ten_a`'s `bnd_a`).
const SEEDED_OTHERS: [Seeded; 2] = [
    (
        ("bnd_bb", "ten_b", "old"),
        ("tsrc_bb", "wld_bb"),
        ("generic_production", r#"{"sub":"bb"}"#),
        "enabled",
    ),
    (
        ("bnd_c", "ten_c", "deploy"),
        ("tsrc_c", "wld_c"),
        ("generic_production", r#"{"sub":"c"}"#),
        "enabled",
    ),
];

/// The binding object `id`.
fn binding(seeded: Seeded, revision: i64) -> Value {
    let ((id, tenant, name), (source, principal), (profile, policy), status) = seeded;
    json!({
        "id": id, "tenant_id": tenant, "name": name, "trust_source_id": source,
        "profile": profile, "claim_match_policy": serde_json::from_str::<Value>(policy).unwrap(),
        "workload_principal_id": principal, "status": status, "revision": revision,
    })
}

/// The seeded bindings of `ten_a` as the routes answer them, by ID.
fn seeded_objects() -> Vec<Value> {
    SEEDED_A
        .into_iter()
        .map(|seeded| binding(seeded, 1))
        .collect()
}

/// A create body of `ten_a`'s `tsrc_a` and `wld_a`, acknowledged.
fn create_body(name: &str, sub: &str, status: &str) -> Value {
    json!({
        "name": name, "trust_source_id": "tsrc_a", "profile": "generic_production",
        "claim_match_policy": {"sub": sub}, "workload_principal_id": "wld_a",
        "status": status, "acknowledge_widening": true,
    })
}

/// A full replace body at `expected_revision`, acknowledged.
fn update_body(name: &str, policy: Value, status: &str, expected_revision: i64) -> Value {
    json!({
        "name": name, "profile": "generic_production", "claim_match_policy": policy,
        "status": status, "expected_revision": expected_revision,
        "acknowledge_widening": true,
    })
}

/// The short disable at `expected_revision`.
fn short_disable(expected_revision: i64) -> Value {
    json!({ "status": "disabled", "expected_revision": expected_revision })
}

/// A delete body at `expected_revision`, acknowledged.
fn delete_body(expected_revision: i64) -> Value {
    json!({ "expected_revision": expected_revision, "acknowledge_widening": true })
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

/// Inserts the binding `seeded` at revision 1.
async fn insert_binding(pool: &PgPool, seeded: Seeded) {
    let ((id, tenant, name), (source, principal), (profile, policy), status) = seeded;
    sqlx::query(
        "INSERT INTO principal_binding (id, tenant_id, name, trust_source_id, profile, \
           claim_match_policy, workload_principal_id, status) \
         VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)",
    )
    .bind(id)
    .bind(tenant)
    .bind(name)
    .bind(source)
    .bind(profile)
    .bind(policy)
    .bind(principal)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
}

/// The seeded database (plain SQL): the policy row (the gate on, no single
/// actor), the tenants `ten_a` and `ten_c` (enabled) and `ten_b`
/// (disabled); in `ten_a` the workload principals `wld_a` and `wld_b`, the
/// service principal `svc_a`, the human principal `hum_a`, the keyset
/// `ks_a` and its source `tsrc_a`; in `ten_b` `wld_bb`, `ks_b` and
/// `tsrc_bb`; in `ten_c` `wld_c`, `ks_c` and `tsrc_c`; the [`SEEDED_A`]
/// and [`SEEDED_OTHERS`] bindings; and the operators of the `KEY_*`
/// constants, each with one credential and one binding (`adm_both` two).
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
    for (id, tenant, kind) in [
        ("wld_a", "ten_a", "workload"),
        ("wld_b", "ten_a", "workload"),
        ("svc_a", "ten_a", "service"),
        ("hum_a", "ten_a", "human"),
        ("wld_bb", "ten_b", "workload"),
        ("wld_c", "ten_c", "workload"),
    ] {
        sqlx::query(
            "INSERT INTO principal (id, tenant_id, kind, name, status) \
             VALUES ($1, $2, $3, $1, 'enabled')",
        )
        .bind(id)
        .bind(tenant)
        .bind(kind)
        .execute(&pool)
        .await
        .unwrap();
    }
    for (keyset, source, tenant) in [
        ("ks_a", "tsrc_a", "ten_a"),
        ("ks_b", "tsrc_bb", "ten_b"),
        ("ks_c", "tsrc_c", "ten_c"),
    ] {
        sqlx::query(
            "INSERT INTO trust_keyset (id, tenant_id, name, status) \
             VALUES ($1, $2, $1, 'enabled')",
        )
        .bind(keyset)
        .bind(tenant)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO trust_source (id, tenant_id, name, kind, exact_issuer, jwks_keyset_id, \
               audiences, algorithms, proof_bounds, assertion_profile, replay_mode, status) \
             VALUES ($1, $2, $1, 'uploaded_jwks', 'https://issuer.example', $3, '[\"a\"]', \
               '[\"ES256\"]', '{}', 'reusable_jwt', 'reusable', 'enabled')",
        )
        .bind(source)
        .bind(tenant)
        .bind(keyset)
        .execute(&pool)
        .await
        .unwrap();
    }
    for seeded in SEEDED_A.into_iter().chain(SEEDED_OTHERS) {
        insert_binding(&pool, seeded).await;
    }
    let on = "enabled";
    for (admin, key, credential_status, role, tenant) in [
        ("adm_trust", KEY_TRUST, on, "trust_admin", Some("ten_a")),
        ("adm_both", KEY_BOTH, on, "trust_admin", Some("ten_a")),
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
    sqlx::query(
        "INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
         VALUES ('rb_adm_both_sec', 'adm_both', 'security_admin', NULL, 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    (db, pool)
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

/// The ID and the approve body of a pending operation (202) of `kind` in
/// `ten_a`, requested by `actor` at `expected_revision`, and its plan.
#[track_caller]
fn pending_operation(
    answer: &Answer,
    (kind, actor, expected_revision): (&str, &str, i64),
) -> (String, Value, Value) {
    assert_status(answer, StatusCode::ACCEPTED);
    assert_eq!(members(&answer.body), names(&["result", "operation"]));
    assert_eq!(answer.body["result"], "pending");
    let operation = &answer.body["operation"];
    assert_eq!(operation["tenant_id"], "ten_a");
    let id = operation["id"].as_str().unwrap();
    assert!(id.starts_with("oper_"), "{id}");
    assert_eq!(operation["kind"], kind);
    assert_eq!(operation["actor_id"], actor);
    assert_eq!(operation["expected_revision"], expected_revision);
    assert_eq!(operation["outcome"], "pending");
    let plan: Value = serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap();
    let echo = json!({
        "request_digest": operation["request_digest"],
        "expected_revision": operation["expected_revision"],
    });
    (id.to_owned(), echo, plan)
}

/// The approve of the pending operation `id` by `KEY_SEC1`: 200 with the
/// applied binding, which it returns.
async fn approve(router: &Router, id: &str, echo: &Value) -> Value {
    let approved = post(router, KEY_SEC1, &approve_uri(id), echo).await;
    assert_status(&approved, StatusCode::OK);
    assert_eq!(
        members(&approved.body),
        names(&["result", "operation_id", "object"])
    );
    assert_eq!(approved.body["result"], "applied");
    assert_eq!(approved.body["operation_id"], id);
    approved.body["object"].clone()
}

/// Every row a binding route may write, as text: the events, the
/// operations and the bindings.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in [
        "SELECT id || ':' || action || ':' || object_id || ':' || outcome || ':' \
           || coalesce(previous_revision::text, '-') || ':' \
           || coalesce(new_revision::text, '-') FROM audit_event ORDER BY sequence",
        "SELECT id || ':' || kind || ':' || outcome FROM administrative_operation ORDER BY id",
        "SELECT id || ':' || tenant_id || ':' || name || ':' || trust_source_id || ':' \
           || profile || ':' || claim_match_policy::text || ':' || workload_principal_id \
           || ':' || status || ':' || revision FROM principal_binding ORDER BY id",
    ] {
        let found: Vec<String> = sqlx::query_scalar(statement).fetch_all(pool).await.unwrap();
        rows.push(statement.to_owned());
        rows.extend(found);
    }
    rows
}

/// An audit event's `(action, object_id, outcome, previous_revision,
/// new_revision)`.
type Event = (String, String, String, Option<i64>, Option<i64>);

fn event(
    action: &str,
    object_id: &str,
    outcome: &str,
    (previous, new): (Option<i64>, Option<i64>),
) -> Event {
    (
        action.to_owned(),
        object_id.to_owned(),
        outcome.to_owned(),
        previous,
        new,
    )
}

/// The last audit event, which must be of `ten_a`.
async fn last_event(pool: &PgPool) -> Event {
    let (tenant, action, object, outcome, previous, new): (
        Option<String>,
        String,
        String,
        String,
        Option<i64>,
        Option<i64>,
    ) = sqlx::query_as(
        "SELECT tenant_id, action, object_id, outcome, previous_revision, new_revision \
         FROM audit_event ORDER BY sequence DESC LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(tenant.as_deref(), Some("ten_a"));
    (action, object, outcome, previous, new)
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

async fn read_one(router: &Router, id: &str) -> Value {
    read_as(router, KEY_TRUST, &item_uri("ten_a", id)).await
}

/// The page of `ten_a`'s bindings with `query`, read by `KEY_TRUST`: the
/// IDs it lists, its `next` and its body's length.
async fn page(router: &Router, query: &str) -> (Vec<String>, Value, usize) {
    let answer = get(router, KEY_TRUST, &format!("{}?{query}", list_uri("ten_a"))).await;
    assert_status(&answer, StatusCode::OK);
    assert_eq!(members(&answer.body), names(&["bindings", "next"]));
    let ids = answer.body["bindings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|binding| binding["id"].as_str().unwrap().to_owned())
        .collect();
    (ids, answer.body["next"].clone(), answer.length)
}

fn ids(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|id| (*id).to_owned()).collect()
}

/// The open operations of `ten_a` that `KEY_TRUST` reads on the tenant's
/// operation list (its own), each `(kind, plan)`.
async fn open_operations(router: &Router) -> Vec<(String, Value)> {
    let answer = get(router, KEY_TRUST, OP_A).await;
    assert_status(&answer, StatusCode::OK);
    answer.body["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|operation| {
            let plan = serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap();
            (operation["kind"].as_str().unwrap().to_owned(), plan)
        })
        .collect()
}

/// The page by ID byte-wise, disabled ones included, another tenant's
/// never; its `next` the last ID exactly when one follows (a full last page
/// has `null`); each element the single read's object. The list is the
/// tenant's `trust_admin`'s only (403 otherwise: its other tenant roles,
/// another tenant's `trust_admin`, an instance `security_admin` and
/// `auditor`; 401 without a usable credential); a disabled tenant's
/// `trust_admin` lists its bindings; a tenant that does not exist is 403
/// (no binding names it); a bad query is 400. No read writes anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_list_pages_a_tenants_bindings() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    let a = list_uri("ten_a");

    let objects = seeded_objects();
    let all = get(&router, KEY_TRUST, &a).await;
    assert_status(&all, StatusCode::OK);
    assert_eq!(all.body, json!({"bindings": objects.clone(), "next": null}));
    // The members in the contract's order, as written.
    let first = get(&router, KEY_TRUST, &format!("{a}?limit=1&after=bnd_Z")).await;
    let expected = concat!(
        r#"{"bindings":[{"id":"bnd_a","tenant_id":"ten_a","name":"deploy","#,
        r#""trust_source_id":"tsrc_a","profile":"generic_production","#,
        r#""claim_match_policy":{"aud":"x","sub":"a"},"workload_principal_id":"wld_a","#,
        r#""status":"enabled","revision":1}],"next":"bnd_a"}"#
    );
    assert_eq!(first.length, expected.len());
    assert_eq!(first.body, serde_json::from_str::<Value>(expected).unwrap());

    let (listed, next, _) = page(&router, "limit=2").await;
    assert_eq!((listed, next), (ids(&["bnd_Z", "bnd_a"]), json!("bnd_a")));
    let (listed, next, _) = page(&router, "limit=2&after=bnd_a").await;
    assert_eq!((listed, next), (ids(&["bnd_b", "bnd_k"]), Value::Null));
    let (listed, next, _) = page(&router, "limit=4").await;
    assert_eq!((listed.len(), next), (4, Value::Null));
    let (listed, next, _) = page(&router, "after=bnd_k").await;
    assert_eq!((listed, next), (Vec::<String>::new(), Value::Null));
    // `after` need not be an ID that exists.
    let (listed, next, _) = page(&router, "limit=1&after=bnd_ZZ").await;
    assert_eq!((listed, next), (ids(&["bnd_a"]), json!("bnd_a")));
    // A limit of 0 is 1, and one over the most is the most.
    let (listed, next, _) = page(&router, "limit=0").await;
    assert_eq!((listed, next), (ids(&["bnd_Z"]), json!("bnd_Z")));
    let (listed, next, _) = page(&router, "limit=501").await;
    assert_eq!((listed.len(), next), (4, Value::Null));

    for element in &objects {
        let id = element["id"].as_str().unwrap();
        assert_eq!(&read_one(&router, id).await, element);
    }
    // The disabled tenant's own `trust_admin` lists its bindings, and
    // another tenant's lists only its own.
    let b = get(&router, KEY_B, &list_uri("ten_b")).await;
    let bb = binding(SEEDED_OTHERS[0], 1);
    assert_eq!(b.body, json!({"bindings": [bb], "next": null}));
    let c = get(&router, KEY_C, &list_uri("ten_c")).await;
    let bnd_c = binding(SEEDED_OTHERS[1], 1);
    assert_eq!(c.body, json!({"bindings": [bnd_c], "next": null}));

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
    let answer = get(&router, KEY_TRUST, &list_uri("ten%00a")).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The single read answers the binding; one of another tenant and a
/// missing one are each 404, the same bytes, to the tenant's `trust_admin`;
/// every other caller is 403 for each (the role is looked up before any
/// row is read), 401 without a usable credential; a NUL in the path is
/// 400. No read writes anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_single_read_answers_one_binding_and_404_otherwise() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    assert_eq!(read_one(&router, "bnd_k").await, seeded_objects()[3]);
    let bb = binding(SEEDED_OTHERS[0], 1);
    assert_eq!(
        read_as(&router, KEY_B, &item_uri("ten_b", "bnd_bb")).await,
        bb
    );
    let mut bodies = BTreeSet::new();
    for id in ["bnd_c", "bnd_bb", "bnd_none", "wld_a", "tsrc_a"] {
        let answer = get(&router, KEY_TRUST, &item_uri("ten_a", id)).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        bodies.insert(answer.length);
    }
    assert_eq!(bodies.len(), 1);
    for id in ["bnd_a", "bnd_none", "bnd_c"] {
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
    for uri in [item_uri("ten_a", "bnd%00a"), item_uri("ten%00a", "bnd_a")] {
        let answer = get(&router, KEY_TRUST, &uri).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The create applies at once when the gate allows it: 201 with the
/// binding at revision 1, its ID generated, as its read and the list answer
/// it, `principal_binding.create` in the tenant with outcome
/// `success_widening` (the toggle off) or `success_single_actor` (under
/// `single_actor_mode`, a `trust_admin` who also holds instance
/// `security_admin`); under `single_actor_mode` a requester without
/// `security_admin` is pending. A disabled binding may be created; a name
/// another binding of the tenant holds is 409 `conflict` (another tenant's
/// is free). Without the acknowledgement it is 422, whatever the gate.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_applies_when_the_gate_allows_it() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = list_uri("ten_a");

    set_policy(&pool, true, true).await;
    let object = applied(
        &post(&router, KEY_BOTH, &a, &create_body("one", "s1", "enabled")).await,
        StatusCode::CREATED,
    );
    let id = object["id"].as_str().unwrap().to_owned();
    assert!(id.starts_with("bind_"), "{id}");
    let expected = with(
        with(
            json!({
                "tenant_id": "ten_a", "name": "one", "trust_source_id": "tsrc_a",
                "profile": "generic_production", "claim_match_policy": {"sub": "s1"},
                "workload_principal_id": "wld_a", "status": "enabled", "revision": 1,
            }),
            "id",
            json!(id),
        ),
        "status",
        json!("enabled"),
    );
    assert_eq!(object, expected);
    assert_eq!(read_one(&router, &id).await, object);
    assert_eq!(
        last_event(&pool).await,
        event(
            "principal_binding.create",
            &id,
            "success_single_actor",
            (None, Some(1))
        )
    );
    let pending = post(&router, KEY_TRUST, &a, &create_body("two", "s2", "enabled")).await;
    pending_operation(&pending, ("principal_binding_create", "adm_trust", 0));

    set_policy(&pool, false, false).await;
    let object = applied(
        &post(
            &router,
            KEY_TRUST,
            &a,
            &create_body("two", "s2", "disabled"),
        )
        .await,
        StatusCode::CREATED,
    );
    let two = object["id"].as_str().unwrap().to_owned();
    assert_eq!(object["status"], "disabled");
    assert_eq!(
        last_event(&pool).await,
        event(
            "principal_binding.create",
            &two,
            "success_widening",
            (None, Some(1))
        )
    );
    let (listed, _, _) = page(&router, "").await;
    let mut expected_ids = ids(&["bnd_Z", "bnd_a", "bnd_b", "bnd_k"]);
    expected_ids.extend([id.clone(), two.clone()]);
    expected_ids.sort();
    assert_eq!(listed, expected_ids);

    // A name the tenant's bindings hold, applied: 409, nothing written;
    // `ten_c`'s name is free in `ten_a`'s... and `ten_a`'s in `ten_c`.
    let before = snapshot(&pool).await;
    for name in ["one", "deploy"] {
        let answer = post(&router, KEY_TRUST, &a, &create_body(name, "s9", "enabled")).await;
        assert_error(&answer, StatusCode::CONFLICT, "conflict");
    }
    // Without the acknowledgement, whatever the gate: 422.
    for body in [
        without(
            create_body("three", "s3", "enabled"),
            "acknowledge_widening",
        ),
        with(
            create_body("three", "s3", "disabled"),
            "acknowledge_widening",
            json!(false),
        ),
    ] {
        let answer = post(&router, KEY_TRUST, &a, &body).await;
        assert_error(
            &answer,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    let body = json!({
        "name": "one", "trust_source_id": "tsrc_c", "profile": "generic_production",
        "claim_match_policy": {"sub": "c2"}, "workload_principal_id": "wld_c",
        "status": "enabled", "acknowledge_widening": true,
    });
    let object = applied(
        &post(&router, KEY_C, &list_uri("ten_c"), &body).await,
        StatusCode::CREATED,
    );
    assert_eq!(object["tenant_id"], "ten_c");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Under the gate (the toggle on, no single actor) a create is a pending
/// `principal_binding_create` operation (202) of the path's tenant, with no
/// binding written, its plan naming the binding by `binding_id` and
/// carrying the stored trust source and workload principal; the requester
/// reads it on the tenant's operation path; an instance `security_admin`
/// approves it there, which writes the binding the plan names, answered as
/// the object a direct create answers. An update that is not disable-only
/// and a delete are pending the same way (`principal_binding_update` and
/// `principal_binding_delete`, at the stored revision), and their approves
/// apply them: the update's at the next revision, the delete's answering
/// the binding as it was.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_gated_writes_are_pending_until_approved() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = list_uri("ten_a");
    let bindings_before: i64 = sqlx::query_scalar("SELECT count(*) FROM principal_binding")
        .fetch_one(&pool)
        .await
        .unwrap();

    let pending = post(
        &router,
        KEY_TRUST,
        &a,
        &create_body("gated", "g", "enabled"),
    )
    .await;
    let (id, echo, plan) =
        pending_operation(&pending, ("principal_binding_create", "adm_trust", 0));
    let binding_id = plan["binding_id"].as_str().unwrap().to_owned();
    assert!(binding_id.starts_with("bind_"), "{binding_id}");
    assert_eq!(plan["name"], "gated");
    assert_eq!(plan["trust_source_id"], "tsrc_a");
    assert_eq!(plan["workload_principal_id"], "wld_a");
    assert_eq!(plan["claim_match_policy"], json!({"sub": "g"}));
    assert_eq!(plan["trust_source"]["id"], "tsrc_a");
    assert_eq!(plan["workload_principal"]["id"], "wld_a");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM principal_binding")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, bindings_before);
    let read = get(&router, KEY_TRUST, &format!("{OP_A}/{id}")).await;
    assert_eq!(read.body, pending.body["operation"]);
    assert_eq!(
        open_operations(&router).await,
        vec![("principal_binding_create".to_owned(), plan.clone())]
    );
    let object = approve(&router, &id, &echo).await;
    assert_eq!(object["id"], binding_id.as_str());
    assert_eq!(object["name"], "gated");
    assert_eq!(object["revision"], 1);
    assert_eq!(read_one(&router, &binding_id).await, object);

    // A widening update: pending at the stored revision; its approve
    // applies it at the next.
    let body = update_body("deploy-2", json!({"sub": "a2"}), "enabled", 1);
    let pending = patch(&router, KEY_TRUST, &item_uri("ten_a", "bnd_a"), &body).await;
    let (id, echo, plan) =
        pending_operation(&pending, ("principal_binding_update", "adm_trust", 1));
    assert_eq!(plan["binding_id"], "bnd_a");
    assert_eq!(read_one(&router, "bnd_a").await, seeded_objects()[1]);
    let object = approve(&router, &id, &echo).await;
    assert_eq!(object["name"], "deploy-2");
    assert_eq!(object["claim_match_policy"], json!({"sub": "a2"}));
    assert_eq!(object["revision"], 2);
    assert_eq!(read_one(&router, "bnd_a").await, object);

    // A delete of a disabled binding: pending at the stored revision; its
    // approve answers the binding as it was.
    let pending = delete(
        &router,
        KEY_TRUST,
        &item_uri("ten_a", "bnd_b"),
        &delete_body(1),
    )
    .await;
    let (id, echo, plan) =
        pending_operation(&pending, ("principal_binding_delete", "adm_trust", 1));
    assert_eq!(plan["binding_id"], "bnd_b");
    assert_eq!(read_one(&router, "bnd_b").await, seeded_objects()[2]);
    let object = approve(&router, &id, &echo).await;
    assert_eq!(object, seeded_objects()[2]);
    let answer = get(&router, KEY_TRUST, &item_uri("ten_a", "bnd_b")).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A name is only a hint to reconcile a lost create answer by (API-162):
/// under the gate a replayed create reads no name, so it queues another
/// pending operation (202) though the first holds the same name, both
/// listed among the requester's open operations with the name in their
/// plans; the first approve applies, the second is 409 `not_approvable`
/// (the name is taken), and both stay distinguishable only by their
/// `binding_id`. With the toggle off, a create renamed before the search is
/// replayed as a second binding, and a deleted one as a new one.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_name_only_hints_at_a_lost_create() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = list_uri("ten_a");
    let body = create_body("lost", "l", "disabled");
    let first = post(&router, KEY_TRUST, &a, &body).await;
    let (first_id, first_echo, first_plan) =
        pending_operation(&first, ("principal_binding_create", "adm_trust", 0));
    let second = post(&router, KEY_TRUST, &a, &body).await;
    let (second_id, second_echo, second_plan) =
        pending_operation(&second, ("principal_binding_create", "adm_trust", 0));
    assert_ne!(first_id, second_id);
    assert_ne!(first_plan["binding_id"], second_plan["binding_id"]);
    let open = open_operations(&router).await;
    assert_eq!(open.len(), 2);
    for (kind, plan) in &open {
        assert_eq!(kind, "principal_binding_create");
        assert_eq!(plan["name"], "lost");
    }
    let object = approve(&router, &first_id, &first_echo).await;
    assert_eq!(object["id"], first_plan["binding_id"]);
    let answer = post(&router, KEY_SEC1, &approve_uri(&second_id), &second_echo).await;
    assert_error(&answer, StatusCode::CONFLICT, "not_approvable");

    set_policy(&pool, false, false).await;
    let body = create_body("replayed", "r", "disabled");
    let original = applied(
        &post(&router, KEY_TRUST, &a, &body).await,
        StatusCode::CREATED,
    );
    let original_id = original["id"].as_str().unwrap().to_owned();
    let renamed = update_body("renamed", json!({"sub": "r"}), "disabled", 1);
    let answer = patch(
        &router,
        KEY_TRUST,
        &item_uri("ten_a", &original_id),
        &renamed,
    )
    .await;
    assert_eq!(applied(&answer, StatusCode::OK)["name"], "renamed");
    let replay = applied(
        &post(&router, KEY_TRUST, &a, &body).await,
        StatusCode::CREATED,
    );
    assert_ne!(replay["id"], original["id"]);
    assert_eq!(replay["name"], "replayed");
    let uri = item_uri("ten_a", replay["id"].as_str().unwrap());
    applied(
        &delete(&router, KEY_TRUST, &uri, &delete_body(1)).await,
        StatusCode::OK,
    );
    let again = applied(
        &post(&router, KEY_TRUST, &a, &body).await,
        StatusCode::CREATED,
    );
    assert_ne!(again["id"], replay["id"]);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A create's references are the library's checks, after the path's
/// tenant: another tenant's trust source or workload principal, a service
/// or a human principal, and a missing one are each 409 `conflict`, applied
/// at once (the insert's foreign keys) and pending alike (read at the
/// request, no operation queued). The predicates the profile requires come
/// before the references (400), the tenant's status before the predicates
/// (409 `tenant_disabled`), and the acknowledgement before the tenant's
/// status (422). Nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_is_refused_in_the_librarys_order() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = list_uri("ten_a");
    let before = snapshot(&pool).await;
    let base = create_body("refs", "r", "enabled");
    let refused_refs = [
        with(base.clone(), "trust_source_id", json!("tsrc_c")),
        with(base.clone(), "trust_source_id", json!("tsrc_bb")),
        with(base.clone(), "trust_source_id", json!("tsrc_none")),
        with(base.clone(), "workload_principal_id", json!("wld_c")),
        with(base.clone(), "workload_principal_id", json!("svc_a")),
        with(base.clone(), "workload_principal_id", json!("hum_a")),
        with(base.clone(), "workload_principal_id", json!("wld_none")),
    ];
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        for body in &refused_refs {
            let answer = post(&router, KEY_TRUST, &a, body).await;
            assert_error(&answer, StatusCode::CONFLICT, "conflict");
            // A missing predicate comes first.
            let unmatched = with(body.clone(), "claim_match_policy", json!({"aud": "x"}));
            let answer = post(&router, KEY_TRUST, &a, &unmatched).await;
            assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        }
        for policy in [json!({"sub": ""}), json!({"aud": "x"})] {
            let body = with(base.clone(), "claim_match_policy", policy);
            let answer = post(&router, KEY_TRUST, &a, &body).await;
            assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        }
        let github = with(base.clone(), "profile", json!("github_production"));
        let answer = post(&router, KEY_TRUST, &a, &github).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        // The disabled tenant: its own `trust_admin`, its own references.
        let b = json!({
            "name": "new", "trust_source_id": "tsrc_bb", "profile": "generic_production",
            "claim_match_policy": {"sub": "n"}, "workload_principal_id": "wld_bb",
            "status": "disabled", "acknowledge_widening": true,
        });
        let answer = post(&router, KEY_B, &list_uri("ten_b"), &b).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
        let unmatched = with(b.clone(), "claim_match_policy", json!({"aud": "x"}));
        let answer = post(&router, KEY_B, &list_uri("ten_b"), &unmatched).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
        // The tenant's status before the references too.
        for (member, missing) in [
            ("trust_source_id", "tsrc_none"),
            ("workload_principal_id", "wld_a"),
        ] {
            let body = with(b.clone(), member, json!(missing));
            let answer = post(&router, KEY_B, &list_uri("ten_b"), &body).await;
            assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
        }
        let unacknowledged = without(unmatched, "acknowledge_widening");
        let answer = post(&router, KEY_B, &list_uri("ten_b"), &unacknowledged).await;
        assert_error(
            &answer,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
        assert_eq!(snapshot(&pool).await, before);
    }
    // The policy row's revision is the only change.
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The update: a disable-only full replace (`"disabled"`, the other members
/// as stored) and the short disable apply at once without the
/// acknowledgement whatever the gate (200, `principal_binding.disable`,
/// outcome `success`); any other update, an enable included, is widening:
/// 422 without the acknowledgement, 200 applied with the toggle off
/// (`principal_binding.update`, or `.enable` when only the status changes,
/// outcome `success_widening`). A stale revision is 409 `stale_revision`;
/// a policy without its profile's predicates 400; the trust source and the
/// workload principal are immutable (400 as members).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_update_replaces_and_the_short_disable_writes_the_status_alone() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let uri = item_uri("ten_a", "bnd_a");
    let policy = json!({"aud": "x", "sub": "a"});

    // The gate on: the disable-only full replace, unacknowledged.
    let body = without(
        update_body("deploy", policy.clone(), "disabled", 1),
        "acknowledge_widening",
    );
    let object = applied(
        &patch(&router, KEY_TRUST, &uri, &body).await,
        StatusCode::OK,
    );
    let expected = with(
        with(seeded_objects()[1].clone(), "status", json!("disabled")),
        "revision",
        json!(2),
    );
    assert_eq!(object, expected);
    assert_eq!(
        last_event(&pool).await,
        event(
            "principal_binding.disable",
            "bnd_a",
            "success",
            (Some(1), Some(2))
        )
    );
    // The short disable of an already disabled binding: a new revision.
    let object = applied(
        &patch(&router, KEY_TRUST, &uri, &short_disable(2)).await,
        StatusCode::OK,
    );
    assert_eq!(object, with(expected.clone(), "revision", json!(3)));
    assert_eq!(
        last_event(&pool).await,
        event(
            "principal_binding.disable",
            "bnd_a",
            "success",
            (Some(2), Some(3))
        )
    );
    let before = snapshot(&pool).await;
    for body in [
        update_body("deploy", policy.clone(), "enabled", 3),
        update_body("deploy", policy.clone(), "disabled", 3),
    ] {
        let body = without(body, "acknowledge_widening");
        let answer = patch(&router, KEY_TRUST, &uri, &body).await;
        let status = answer.status;
        if body["status"] == "enabled" {
            assert_error(
                &answer,
                StatusCode::UNPROCESSABLE_ENTITY,
                "widening_not_acknowledged",
            );
        } else {
            // A disable-only update of a disabled binding still applies; it
            // changes nothing, so its event is `.update`.
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                last_event(&pool).await,
                event(
                    "principal_binding.update",
                    "bnd_a",
                    "success",
                    (Some(3), Some(4))
                )
            );
        }
    }
    // The acknowledgement before the profile's predicates.
    let unmatched = without(
        update_body("deploy", json!({"aud": "x"}), "enabled", 4),
        "acknowledge_widening",
    );
    let answer = patch(&router, KEY_TRUST, &uri, &unmatched).await;
    assert_error(
        &answer,
        StatusCode::UNPROCESSABLE_ENTITY,
        "widening_not_acknowledged",
    );
    let before_enable = snapshot(&pool).await;
    assert_ne!(before_enable, before);

    set_policy(&pool, false, false).await;
    let enable = update_body("deploy", policy.clone(), "enabled", 4);
    let object = applied(
        &patch(&router, KEY_TRUST, &uri, &enable).await,
        StatusCode::OK,
    );
    assert_eq!(
        (&object["status"], &object["revision"]),
        (&json!("enabled"), &json!(5))
    );
    assert_eq!(
        last_event(&pool).await,
        event(
            "principal_binding.enable",
            "bnd_a",
            "success_widening",
            (Some(4), Some(5))
        )
    );
    // Removing a predicate widens: an update, applied with the toggle off.
    let narrower = update_body("deploy-x", json!({"sub": "a"}), "enabled", 5);
    let object = applied(
        &patch(&router, KEY_TRUST, &uri, &narrower).await,
        StatusCode::OK,
    );
    assert_eq!(object["claim_match_policy"], json!({"sub": "a"}));
    assert_eq!(object["name"], "deploy-x");
    assert_eq!(
        last_event(&pool).await,
        event(
            "principal_binding.update",
            "bnd_a",
            "success_widening",
            (Some(5), Some(6))
        )
    );
    let before = snapshot(&pool).await;
    for body in [
        update_body("deploy-x", json!({"sub": "a"}), "enabled", 5),
        short_disable(5),
        update_body("deploy-x", json!({"sub": "a"}), "disabled", 9),
    ] {
        let answer = patch(&router, KEY_TRUST, &uri, &body).await;
        assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
    }
    let answer = patch(
        &router,
        KEY_TRUST,
        &uri,
        &update_body("deploy-x", json!({"aud": "x"}), "enabled", 6),
    )
    .await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    let kubernetes = with(
        update_body("deploy-x", json!({"sub": "a"}), "enabled", 6),
        "profile",
        json!("kubernetes_production"),
    );
    let answer = patch(&router, KEY_TRUST, &uri, &kubernetes).await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    // The name of another binding of the tenant.
    let taken = update_body("zed", json!({"sub": "a"}), "enabled", 6);
    let answer = patch(&router, KEY_TRUST, &uri, &taken).await;
    assert_error(&answer, StatusCode::CONFLICT, "conflict");
    for (member, value) in [
        ("trust_source_id", json!("tsrc_a")),
        ("workload_principal_id", json!("wld_a")),
    ] {
        let body = with(
            update_body("deploy-x", json!({"sub": "a"}), "enabled", 6),
            member,
            value,
        );
        let answer = patch(&router, KEY_TRUST, &uri, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A disabled tenant refuses every binding write but the disable: the
/// short disable and a disable-only full replace apply (200), even with the
/// gate on; a widening update and a create are 409 `tenant_disabled`, a
/// delete too. Where two refusals meet: a stale revision is
/// `stale_revision` before the tenant's status, the acknowledgement (422)
/// before it, and an enabled binding's delete is 409 `conflict` before
/// both.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_disabled_tenant_refuses_every_binding_write_but_the_disable() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let uri = item_uri("ten_b", "bnd_bb");
    let policy = json!({"sub": "bb"});
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        let widening = update_body("old-2", policy.clone(), "enabled", 1);
        let answer = patch(&router, KEY_B, &uri, &widening).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
        // The tenant's status before the profile's predicates.
        let unmatched = with(widening.clone(), "claim_match_policy", json!({"aud": "x"}));
        let answer = patch(&router, KEY_B, &uri, &unmatched).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
        let stale = update_body("old-2", policy.clone(), "enabled", 9);
        let answer = patch(&router, KEY_B, &uri, &stale).await;
        assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
        let answer = patch(&router, KEY_B, &uri, &short_disable(9)).await;
        assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
        let unacknowledged = without(widening, "acknowledge_widening");
        let answer = patch(&router, KEY_B, &uri, &unacknowledged).await;
        assert_error(
            &answer,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
        // An enabled binding's delete: 409 before the acknowledgement, a
        // stale revision before both.
        for body in [
            delete_body(1),
            without(delete_body(1), "acknowledge_widening"),
        ] {
            let answer = delete(&router, KEY_B, &uri, &body).await;
            assert_error(&answer, StatusCode::CONFLICT, "conflict");
        }
        let answer = delete(&router, KEY_B, &uri, &delete_body(9)).await;
        assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
        assert_eq!(snapshot(&pool).await, before);
    }
    set_policy(&pool, true, false).await;
    let object = applied(
        &patch(&router, KEY_B, &uri, &short_disable(1)).await,
        StatusCode::OK,
    );
    assert_eq!(
        (&object["status"], &object["revision"]),
        (&json!("disabled"), &json!(2))
    );
    let echo = without(
        update_body("old", policy.clone(), "disabled", 2),
        "acknowledge_widening",
    );
    let object = applied(&patch(&router, KEY_B, &uri, &echo).await, StatusCode::OK);
    assert_eq!(object["revision"], 3);
    // A disabled binding's delete: the acknowledgement first, then the
    // tenant's status.
    let before = snapshot(&pool).await;
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let answer = delete(
            &router,
            KEY_B,
            &uri,
            &without(delete_body(3), "acknowledge_widening"),
        )
        .await;
        assert_error(
            &answer,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
        let answer = delete(&router, KEY_B, &uri, &delete_body(3)).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
    }
    let after: Vec<String> = snapshot(&pool).await;
    assert_eq!(after, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Inserts an open `service_grant_binding_add` operation of `ten_a` by
/// `adm_trust` whose plan names `binding`: a reference of a binding delete.
async fn insert_reference(pool: &PgPool, id: &str, binding: &str) {
    let mut transaction = pool.begin().await.unwrap();
    let at = UNIX_EPOCH + Duration::from_micros(T0);
    let audit_id = format!("evt_{id}");
    registry::test_support::append_audit_event(
        &mut transaction,
        &NewAuditEvent {
            id: audit_id.clone(),
            tenant_id: Some("ten_a".into()),
            timestamp: at,
            actor: AuditActor::Operator("adm_trust".into()),
            action: "administrative_operation.create".into(),
            object_id: id.into(),
            previous_revision: None,
            new_revision: Some(1),
            outcome: "success".into(),
        },
    )
    .await
    .unwrap();
    let Value::Object(plan) = json!({ "binding_id": binding }) else {
        unreachable!()
    };
    registry::test_support::insert_administrative_operation(
        &mut transaction,
        &NewAdministrativeOperation {
            id: id.into(),
            tenant_id: Some("ten_a".into()),
            actor_id: "adm_trust".into(),
            kind: "service_grant_binding_add".into(),
            request_digest: vec![0x5a; 32],
            expected_revision: 0,
            immutable_plan: plan,
            expires_at: Some(at + Duration::from_secs(86_400)),
            approves_operation_id: None,
            outcome: "pending".into(),
            audit_id,
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
}

/// The delete of a disabled, unreferenced binding applies with the toggle
/// off: 200 with the binding as it was at the expected revision,
/// `principal_binding.delete` with no new revision, the binding gone from
/// the reads. An enabled binding is 409 `conflict` before the
/// acknowledgement; a referenced one 409 `conflict`, applied at once and
/// pending alike (no operation queued); a stale revision 409
/// `stale_revision`. Nothing is written by a refusal.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_delete_removes_a_disabled_unreferenced_binding() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    insert_reference(&pool, "op_ref", "bnd_k").await;
    let before = snapshot(&pool).await;
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        for body in [
            delete_body(1),
            without(delete_body(1), "acknowledge_widening"),
        ] {
            let answer = delete(&router, KEY_TRUST, &item_uri("ten_a", "bnd_a"), &body).await;
            assert_error(&answer, StatusCode::CONFLICT, "conflict");
        }
        let answer = delete(
            &router,
            KEY_TRUST,
            &item_uri("ten_a", "bnd_k"),
            &delete_body(1),
        )
        .await;
        assert_error(&answer, StatusCode::CONFLICT, "conflict");
        // The acknowledgement before the references.
        let unacknowledged = without(delete_body(1), "acknowledge_widening");
        let referenced = item_uri("ten_a", "bnd_k");
        let answer = delete(&router, KEY_TRUST, &referenced, &unacknowledged).await;
        assert_error(
            &answer,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
        let answer = delete(
            &router,
            KEY_TRUST,
            &item_uri("ten_a", "bnd_b"),
            &delete_body(2),
        )
        .await;
        assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
        let unacknowledged = without(delete_body(1), "acknowledge_widening");
        let answer = delete(
            &router,
            KEY_TRUST,
            &item_uri("ten_a", "bnd_b"),
            &unacknowledged,
        )
        .await;
        assert_error(
            &answer,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
        assert_eq!(snapshot(&pool).await, before);
    }
    assert_eq!(snapshot(&pool).await, before);
    let object = applied(
        &delete(
            &router,
            KEY_TRUST,
            &item_uri("ten_a", "bnd_b"),
            &delete_body(1),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(object, seeded_objects()[2]);
    assert_eq!(
        last_event(&pool).await,
        event(
            "principal_binding.delete",
            "bnd_b",
            "success_widening",
            (Some(1), None)
        )
    );
    let answer = get(&router, KEY_TRUST, &item_uri("ten_a", "bnd_b")).await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    let answer = delete(
        &router,
        KEY_TRUST,
        &item_uri("ten_a", "bnd_b"),
        &delete_body(1),
    )
    .await;
    assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    let (listed, _, _) = page(&router, "").await;
    assert_eq!(listed, ids(&["bnd_Z", "bnd_a", "bnd_k"]));
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Every request refusal (400), credential refusal (401) and role refusal
/// (403) writes nothing, whatever the body; a binding of another tenant
/// or a missing one under `ten_a`'s path is 403 to every caller but
/// `ten_a`'s `trust_admin` (the role first). No other method is a route.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_refusal_writes_nothing() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let a = item_uri("ten_a", "bnd_a");
    let collection = list_uri("ten_a");
    let update = update_body("renamed", json!({"sub": "a"}), "enabled", 1);
    let changed = |name: &str, value: Value| with(update.clone(), name, value);
    let mut bad_patches = vec![
        changed("id", json!("bnd_a")),
        changed("tenant_id", json!("ten_a")),
        changed("trust_source_id", json!("tsrc_a")),
        changed("workload_principal_id", json!("wld_a")),
        changed("revision", json!(1)),
        changed("acknowledge_widening", json!("true")),
        changed("expected_revision", json!("1")),
        changed("expected_revision", json!(null)),
        changed("expected_revision", json!(1.5)),
        changed("name", json!(null)),
        changed("name", json!("a\u{0}b")),
        changed("profile", json!("generic")),
        changed("claim_match_policy", json!({"sub": 1})),
        changed("claim_match_policy", json!([])),
        changed("status", json!("paused")),
        with(short_disable(1), "status", json!("enabled")),
        with(short_disable(1), "acknowledge_widening", json!(false)),
        json!({"status": "disabled"}),
        json!({"expected_revision": 1}),
        json!({}),
        json!([short_disable(1)]),
        json!("x"),
    ];
    for name in [
        "name",
        "profile",
        "claim_match_policy",
        "status",
        "expected_revision",
    ] {
        bad_patches.push(without(update.clone(), name));
    }
    let before = snapshot(&pool).await;
    for body in &bad_patches {
        let answer = patch(&router, KEY_TRUST, &a, body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let repeated = r#"{"status":"disabled","status":"disabled","expected_revision":1}"#;
    let repeated_claim = update
        .to_string()
        .replacen(r#""sub":"a""#, r#""sub":"a","sub":"b""#, 1);
    let oversized = changed("name", json!("n".repeat(64 * 1024))).to_string();
    for body in [repeated.to_owned(), repeated_claim, oversized] {
        let answer = send(&router, Some(KEY_TRUST), Method::PATCH, &a, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for body in [
        json!({}),
        json!({"expected_revision": 1, "status": "disabled"}),
        json!({"expected_revision": "1"}),
        json!({"expected_revision": 1, "acknowledge_widening": 1}),
    ] {
        let answer = delete(&router, KEY_TRUST, &item_uri("ten_a", "bnd_b"), &body).await;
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
        item_uri("ten_a", "bnd%00a"),
        item_uri("ten%00a", "bnd_a"),
    ] {
        let answer = send(&router, Some(KEY_TRUST), Method::PATCH, &uri, &body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let create = create_body("runner", "r", "enabled");
    let changed = |name: &str, value: Value| with(create.clone(), name, value);
    let mut bad_creates = vec![
        changed("id", json!("bind_x")),
        changed("tenant_id", json!("ten_a")),
        changed("revision", json!(1)),
        changed("expected_revision", json!(1)),
        changed("name", json!(null)),
        changed("trust_source_id", json!(1)),
        changed("profile", json!("Generic_production")),
        changed("claim_match_policy", json!({"sub": null})),
        changed("workload_principal_id", json!(["wld_a"])),
        changed("status", json!("Enabled")),
        json!({}),
        json!([create.clone()]),
        json!("x"),
    ];
    for name in [
        "name",
        "trust_source_id",
        "profile",
        "claim_match_policy",
        "workload_principal_id",
        "status",
    ] {
        bad_creates.push(without(create.clone(), name));
    }
    for body in &bad_creates {
        let answer = post(&router, KEY_TRUST, &collection, body).await;
        assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let body = create.to_string();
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
        (Method::PATCH, a.clone(), update.clone()),
        (Method::PATCH, a.clone(), short_disable(1)),
        (Method::PATCH, a.clone(), short_disable(9)),
        (Method::DELETE, item_uri("ten_a", "bnd_b"), delete_body(1)),
        (Method::DELETE, a.clone(), delete_body(1)),
        (Method::PATCH, item_uri("ten_a", "bnd_c"), short_disable(1)),
        (
            Method::DELETE,
            item_uri("ten_a", "bnd_none"),
            delete_body(1),
        ),
        (
            Method::PATCH,
            item_uri("ten_none", "bnd_a"),
            short_disable(1),
        ),
        (Method::POST, collection.clone(), create.clone()),
        (Method::POST, list_uri("ten_none"), create.clone()),
    ];
    for (method, uri, body) in &writes {
        let body = body.to_string();
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            let answer = send(&router, key, method.clone(), uri, &body).await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        for key in NOT_TRUST_A {
            let answer = send(&router, Some(key), method.clone(), uri, &body).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
    }
    // No other method is a route: 404 with a peer.
    for (method, uri) in [
        (Method::PUT, collection.clone()),
        (Method::DELETE, collection.clone()),
        (Method::PATCH, collection.clone()),
        (Method::PUT, a.clone()),
        (Method::POST, a.clone()),
    ] {
        let answer = send(&router, Some(KEY_TRUST), method, &uri, &body).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A binding whose tenant is not there, written past the foreign keys
/// with a `trust_admin` binding on that tenant (a replica-mode session or a
/// restore can leave one), is 404 on the list, the single read, the update
/// and the delete, whatever its revision and whatever the body the library
/// would refuse (a missing predicate, no acknowledgement); the create under
/// that tenant's path is 404 too, with such a body as well; nothing is
/// written: the checks join the tenant.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_binding_of_a_missing_tenant_is_404() {
    let (db, pool) = seeded().await;
    sqlx::raw_sql(
        "ALTER TABLE principal DROP CONSTRAINT principal_tenant_id_fkey; \
         ALTER TABLE trust_keyset DROP CONSTRAINT trust_keyset_tenant_id_fkey; \
         ALTER TABLE trust_source DROP CONSTRAINT trust_source_tenant_id_fkey; \
         ALTER TABLE principal_binding DROP CONSTRAINT principal_binding_tenant_id_fkey; \
         ALTER TABLE admin_role_binding DROP CONSTRAINT admin_role_binding_tenant_id_fkey; \
         INSERT INTO principal (id, tenant_id, kind, name, status) \
           VALUES ('wld_gone', 'ten_gone', 'workload', 'orphan', 'enabled'); \
         INSERT INTO trust_keyset (id, tenant_id, name, status) \
           VALUES ('ks_gone', 'ten_gone', 'orphan', 'enabled'); \
         INSERT INTO trust_source (id, tenant_id, name, kind, exact_issuer, jwks_keyset_id, \
           audiences, algorithms, proof_bounds, assertion_profile, replay_mode, status) \
           VALUES ('tsrc_gone', 'ten_gone', 'orphan', 'uploaded_jwks', 'https://i.example', \
           'ks_gone', '[\"a\"]', '[\"ES256\"]', '{}', 'reusable_jwt', 'reusable', 'enabled'); \
         INSERT INTO principal_binding (id, tenant_id, name, trust_source_id, profile, \
           claim_match_policy, workload_principal_id, status) \
           VALUES ('bnd_orphan', 'ten_gone', 'orphan', 'tsrc_gone', 'generic_production', \
           '{\"sub\":\"o\"}', 'wld_gone', 'disabled'); \
         INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
           VALUES ('rb_gone', 'adm_trust', 'trust_admin', 'ten_gone', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = snapshot(&pool).await;
    let router = router(&pool);
    let uri = item_uri("ten_gone", "bnd_orphan");
    for uri in [uri.clone(), list_uri("ten_gone")] {
        let answer = get(&router, KEY_TRUST, &uri).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    for revision in [1, 9] {
        let update = update_body("orphan", json!({"sub": "o"}), "enabled", revision);
        for body in [
            update.clone(),
            with(update.clone(), "claim_match_policy", json!({"aud": "x"})),
            without(update, "acknowledge_widening"),
            short_disable(revision),
        ] {
            let answer = patch(&router, KEY_TRUST, &uri, &body).await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        }
        for body in [
            delete_body(revision),
            without(delete_body(revision), "acknowledge_widening"),
        ] {
            let answer = delete(&router, KEY_TRUST, &uri, &body).await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        }
    }
    let create = json!({
        "name": "fresh", "trust_source_id": "tsrc_gone", "profile": "generic_production",
        "claim_match_policy": {"sub": "f"}, "workload_principal_id": "wld_gone",
        "status": "enabled", "acknowledge_widening": true,
    });
    for body in [
        create.clone(),
        with(create.clone(), "claim_match_policy", json!({"aud": "x"})),
        with(create.clone(), "trust_source_id", json!("tsrc_a")),
        without(create, "acknowledge_widening"),
    ] {
        let answer = post(&router, KEY_TRUST, &list_uri("ten_gone"), &body).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// A binding of `ten_a` whose trust source is not there, whose workload
/// principal is not there, or whose principal is of another kind (each
/// written past its foreign key) is 404 on the single read, the update and
/// the delete, whatever its revision, and the list leaves it out (the same
/// condition); nothing is written: the checks join the parents.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_binding_without_its_trust_source_or_principal_is_404() {
    let (db, pool) = seeded().await;
    sqlx::raw_sql(
        "ALTER TABLE principal_binding \
           DROP CONSTRAINT principal_binding_trust_source_id_fkey, \
           DROP CONSTRAINT principal_binding_workload_principal_id_fkey; \
         INSERT INTO principal_binding (id, tenant_id, name, trust_source_id, profile, \
           claim_match_policy, workload_principal_id, status) VALUES \
           ('bnd_A', 'ten_a', 'first', 'tsrc_none', 'generic_production', \
             '{\"sub\":\"n\"}', 'wld_a', 'disabled'), \
           ('bnd_nosrc', 'ten_a', 'nosrc', 'tsrc_none', 'generic_production', \
             '{\"sub\":\"n\"}', 'wld_a', 'disabled'), \
           ('bnd_othersrc', 'ten_a', 'othersrc', 'tsrc_c', 'generic_production', \
             '{\"sub\":\"n\"}', 'wld_a', 'disabled'), \
           ('bnd_nowld', 'ten_a', 'nowld', 'tsrc_a', 'generic_production', \
             '{\"sub\":\"n\"}', 'wld_none', 'disabled'), \
           ('bnd_otherwld', 'ten_a', 'otherwld', 'tsrc_a', 'generic_production', \
             '{\"sub\":\"n\"}', 'wld_c', 'disabled'), \
           ('bnd_svc', 'ten_a', 'svc', 'tsrc_a', 'generic_production', \
             '{\"sub\":\"n\"}', 'svc_a', 'disabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = snapshot(&pool).await;
    let router = router(&pool);
    let (listed, next, _) = page(&router, "").await;
    assert_eq!(
        (listed, next),
        (ids(&["bnd_Z", "bnd_a", "bnd_b", "bnd_k"]), Value::Null)
    );
    let (listed, next, _) = page(&router, "limit=1&after=bnd_k").await;
    assert_eq!((listed, next), (Vec::<String>::new(), Value::Null));
    // `bnd_A` sorts before every listed one: the probe leaves it out too,
    // or a page of one would hold nothing.
    let (listed, next, _) = page(&router, "limit=1").await;
    assert_eq!((listed, next), (ids(&["bnd_Z"]), json!("bnd_Z")));
    for id in [
        "bnd_A",
        "bnd_nosrc",
        "bnd_othersrc",
        "bnd_nowld",
        "bnd_otherwld",
        "bnd_svc",
    ] {
        let uri = item_uri("ten_a", id);
        let answer = get(&router, KEY_TRUST, &uri).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        for revision in [1, 9] {
            for body in [
                update_body("x", json!({"sub": "n"}), "enabled", revision),
                short_disable(revision),
            ] {
                let answer = patch(&router, KEY_TRUST, &uri, &body).await;
                assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
            }
            let answer = delete(&router, KEY_TRUST, &uri, &delete_body(revision)).await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// A name the `0004` checks refuse (empty, a space or control character,
/// over 2048 bytes) is 400 `invalid_request` on the create and on a
/// widening full replace with the gate on as with it off, before the
/// acknowledgement and the tenant's status, so nothing is queued. A name at
/// the bound, and one with a space outside ASCII, which the database takes,
/// are pending under the gate.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_bad_name_is_refused_before_the_gate() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let create = |name: &str| {
        json!({
            "name": name, "trust_source_id": "tsrc_a", "profile": "generic_production",
            "claim_match_policy": {"sub": "n"}, "workload_principal_id": "wld_a",
            "status": "enabled", "acknowledge_widening": true,
        })
    };
    let replace = |name: &str| update_body(name, json!({"sub": "n"}), "enabled", 1);
    let uri = item_uri("ten_a", "bnd_a");
    let long = "n".repeat(2049);
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        for name in [
            "", "a b", "a\tb", "a\nb", "a\u{b}b", "a\u{1}b", "a\u{7f}", "a\u{85}b", "a\u{9f}",
            &long,
        ] {
            for acknowledged in [true, false] {
                let strip = |body: Value| {
                    if acknowledged {
                        body
                    } else {
                        without(body, "acknowledge_widening")
                    }
                };
                let body = strip(create(name));
                let answer = post(&router, KEY_TRUST, &list_uri("ten_a"), &body).await;
                assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
                let answer = patch(&router, KEY_TRUST, &uri, &strip(replace(name))).await;
                assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
            }
        }
        assert_eq!(snapshot(&pool).await, before);
    }
    // A referenced ID over 255 bytes is 400, as the insert's check; one of
    // 255 bytes that names nothing is 409: the same with the gate on or off.
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        for member in ["trust_source_id", "workload_principal_id"] {
            for (length, status, code) in [
                (256, StatusCode::BAD_REQUEST, "invalid_request"),
                (255, StatusCode::CONFLICT, "conflict"),
            ] {
                let body = with(create("fresh"), member, json!("x".repeat(length)));
                let answer = post(&router, KEY_TRUST, &list_uri("ten_a"), &body).await;
                assert_error(&answer, status, code);
            }
        }
        assert_eq!(snapshot(&pool).await, before);
    }
    set_policy(&pool, true, false).await;
    for name in ["n".repeat(2048), "a\u{a0}b".to_owned()] {
        let answer = post(&router, KEY_TRUST, &list_uri("ten_a"), &create(&name)).await;
        assert_status(&answer, StatusCode::ACCEPTED);
        let answer = patch(&router, KEY_TRUST, &uri, &replace(&name)).await;
        assert_status(&answer, StatusCode::ACCEPTED);
    }
    db.drop([pool]).await;
}

/// The name check agrees with the database's, character by character over
/// U+0001 to U+00A0 (U+0000 is not `text`): an unacknowledged create is 400
/// exactly when `[[:space:][:cntrl:]]` under `"C"` matches the character,
/// and 422 otherwise. The name check precedes the acknowledgement, so the
/// answer is the service's check, never the insert's, and nothing is
/// written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_name_check_agrees_with_the_database() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    let mut refused_count = 0;
    for code in 1..=0xa0_u32 {
        let c = char::from_u32(code).unwrap();
        let name = format!("a{c}{code}");
        let refused: bool =
            sqlx::query_scalar("SELECT ($1::text COLLATE \"C\") ~ '[[:space:][:cntrl:]]'")
                .bind(&name)
                .fetch_one(&pool)
                .await
                .unwrap();
        let body = json!({
            "name": name, "trust_source_id": "tsrc_a", "profile": "generic_production",
            "claim_match_policy": {"sub": "n"}, "workload_principal_id": "wld_a",
            "status": "disabled",
        });
        let answer = post(&router, KEY_TRUST, &list_uri("ten_a"), &body).await;
        let expected = if refused {
            refused_count += 1;
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::UNPROCESSABLE_ENTITY
        };
        assert_eq!(answer.status, expected, "U+{code:04X}");
    }
    // U+0001 to U+0020, U+007F to U+009F.
    assert_eq!(refused_count, 32 + 33);
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// A stored policy no read can render (a number in it, written past the
/// `0004` check, dropped by hand) is 500 `server_error` on the single read,
/// on the list (its whole page) and on every write of that binding, the
/// short disable and the delete included, at its revision and at a stale
/// one alike (each write reads the stored binding strictly before its
/// revision check); the other bindings are read and written as ever.
/// Nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_unrenderable_stored_policy_is_500() {
    let (db, pool) = seeded().await;
    sqlx::raw_sql(
        "ALTER TABLE principal_binding DROP CONSTRAINT principal_binding_claim_match_policy_check; \
         INSERT INTO principal_binding (id, tenant_id, name, trust_source_id, profile, \
           claim_match_policy, workload_principal_id, status) VALUES \
           ('bnd_bad', 'ten_a', 'bad', 'tsrc_a', 'generic_production', \
             '{\"sub\":\"x\",\"n\":1}', 'wld_a', 'disabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let router = router(&pool);
    let uri = item_uri("ten_a", "bnd_bad");
    let answer = get(&router, KEY_TRUST, &uri).await;
    assert_error(&answer, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    let answer = get(&router, KEY_TRUST, &list_uri("ten_a")).await;
    assert_error(&answer, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    // A page that stops before it lists the others.
    let (listed, next, _) = page(&router, "limit=2").await;
    assert_eq!((listed, next), (ids(&["bnd_Z", "bnd_a"]), json!("bnd_a")));
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        for revision in [1, 9] {
            for body in [
                update_body("bad", json!({"sub": "x"}), "disabled", revision),
                update_body("bad", json!({"sub": "x"}), "enabled", revision),
                short_disable(revision),
            ] {
                let answer = patch(&router, KEY_TRUST, &uri, &body).await;
                assert_error(&answer, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
            }
            for body in [
                delete_body(revision),
                without(delete_body(revision), "acknowledge_widening"),
            ] {
                let answer = delete(&router, KEY_TRUST, &uri, &body).await;
                assert_error(&answer, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
            }
        }
        assert_eq!(snapshot(&pool).await, before);
    }
    // A page whose fetch budget selects the row fails, even one that only
    // follows `bnd_b`; a row before it that fills the budget by itself
    // leaves it unfetched.
    let after_b = format!("{}?after=bnd_b&limit=2", list_uri("ten_a"));
    let answer = get(&router, KEY_TRUST, &after_b).await;
    assert_error(&answer, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    sqlx::raw_sql(
        "INSERT INTO principal_binding (id, tenant_id, name, trust_source_id, profile, \
           claim_match_policy, workload_principal_id, status) VALUES \
           ('bnd_b0', 'ten_a', 'big', 'tsrc_a', 'generic_production', \
             jsonb_build_object('sub', repeat('y', 1100000)), 'wld_a', 'disabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (listed, next, _) = page(&router, "after=bnd_b&limit=2").await;
    assert_eq!((listed, next), (ids(&["bnd_b0"]), json!("bnd_b0")));
    let after_big = format!("{}?after=bnd_b0&limit=2", list_uri("ten_a"));
    let answer = get(&router, KEY_TRUST, &after_big).await;
    assert_error(&answer, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    let object = applied(
        &patch(
            &router,
            KEY_TRUST,
            &item_uri("ten_a", "bnd_a"),
            &short_disable(1),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(object["revision"], 2);
    db.drop([pool]).await;
}

/// Inserts `count` bindings `bnd_p<six digits>` of `ten_a`, each with a
/// `sub` of `length` bytes, all `"` (two bytes each as written).
async fn bulk_bindings(pool: &PgPool, count: i64, length: i32) {
    sqlx::query(
        "INSERT INTO principal_binding (id, tenant_id, name, trust_source_id, profile, \
           claim_match_policy, workload_principal_id, status) \
         SELECT 'bnd_p' || lpad(i::text, 6, '0'), 'ten_a', 'bulk-' || i, 'tsrc_a', \
           'generic_production', jsonb_build_object('sub', repeat('\"', $2)), 'wld_a', \
           'enabled' \
         FROM generate_series(1, $1) AS i",
    )
    .bind(count)
    .bind(length)
    .execute(pool)
    .await
    .unwrap();
}

/// The page is cut by its 1 MiB budget, not only by `limit`: with 400
/// bindings of a 4,000-byte `sub` (about 8 KiB written), a page of
/// `limit=500` lists fewer than 400, `next` its last ID, its body at most
/// 1 MiB; the pages that follow list the rest, each at most 1 MiB.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_page_is_cut_by_its_byte_budget() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    bulk_bindings(&pool, 400, 4000).await;
    let (first, next, length) = page(&router, "limit=500&after=bnd_k").await;
    assert!(first.len() > 100 && first.len() < 400, "{}", first.len());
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
    let expected: Vec<String> = (1..=400).map(|i| format!("bnd_p{i:06}")).collect();
    assert_eq!(all, expected);
    // `limit` still bounds a page the budget would fit.
    let (listed, next, _) = page(&router, "limit=2").await;
    assert_eq!((listed, next), (ids(&["bnd_Z", "bnd_a"]), json!("bnd_a")));
    db.drop([pool]).await;
}

/// The bytes the list's probe counts for the binding `id`: its row as
/// PostgreSQL writes it as a JSON object, and its ID as a JSON string.
async fn estimate(pool: &PgPool, id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT (octet_length(row_to_json(s)::text) \
           + octet_length(to_json(s.id)::text))::bigint \
         FROM (SELECT id, tenant_id, name, trust_source_id, profile, claim_match_policy, \
           workload_principal_id, status, revision \
           FROM principal_binding WHERE id = $1) AS s",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The page body is measured as written, not only by the probe's estimate:
/// two bindings whose estimates total exactly 1 MiB are both fetched, their
/// page would be longer (the envelope and `next`), so one is listed, with
/// `next`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_fetched_row_the_written_page_does_not_fit_is_left_out() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let insert = |id: &'static str, name: &'static str, length: usize| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO principal_binding (id, tenant_id, name, trust_source_id, profile, \
                   claim_match_policy, workload_principal_id, status) \
                 VALUES ($1, 'ten_a', $2, 'tsrc_a', 'generic_production', \
                   jsonb_build_object('sub', repeat('n', $3)), 'wld_a', 'enabled')",
            )
            .bind(id)
            .bind(name)
            .bind(i32::try_from(length).unwrap())
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    let first = 500_000;
    insert("bnd_1", "big-1", first).await;
    // The second row differs from the first only in the digit of its ID
    // and of its name, and in its policy's length.
    let size = usize::try_from(estimate(&pool, "bnd_1").await).unwrap();
    insert("bnd_2", "big-2", 1_048_576 - size - (size - first)).await;
    let estimates = estimate(&pool, "bnd_1").await + estimate(&pool, "bnd_2").await;
    assert_eq!(estimates, 1_048_576);

    let both = [
        read_one(&router, "bnd_1").await,
        read_one(&router, "bnd_2").await,
    ];
    // The page of the two, as the page builder would write it, has `next`
    // "bnd_2": the seeded `bnd_Z` follows them byte-wise. The same body
    // with a `null` `next`, which is shorter, is already over the budget.
    let written = json!({"bindings": both, "next": null});
    assert!(written.to_string().len() > 1_048_576);

    let (listed, next, length) = page(&router, "").await;
    assert_eq!((listed, next), (ids(&["bnd_1"]), json!("bnd_1")));
    assert!(length <= 1_048_576, "{length}");
    db.drop([pool]).await;
}
