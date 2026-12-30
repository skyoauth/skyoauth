//! The trust source reads of the admin router (S4 write router open task
//! (f), precondition (1)) on a real database, driven with
//! `tower::ServiceExt::oneshot` through the tests' fake acceptor
//! (`admin_http::test_support::with_admin_peer`): `GET
//! /admin/v1/tenants/{tenant}/trust-sources` (one page,
//! `{"sources":[...],"next":...}`) and `GET
//! /admin/v1/tenants/{tenant}/trust-sources/{source}` (the bare source).
//! Each source reads exactly as its last write answered it, of every kind
//! (a TokenReview source's `cluster_id` included), disabled sources and a
//! disabled tenant's included; only the tenant's `trust_admin` reads (401,
//! then 403 for another role, another tenant's path and an unknown tenant,
//! then 404 for a source the path's tenant does not hold); the list pages
//! by ID with `limit` (clamped) and `after`, `next` set exactly when a
//! source follows; a page body is at most 1 MiB except a page of one
//! source, listed alone whatever its size; and no read writes anything or
//! needs a write privilege.
//!
//! The operators, tenants, keysets, egress entries and policy row are
//! seeded with plain SQL; the sources come from the routes, but those of
//! the budget tests whose size the service's 64 KiB body cannot reach.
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
        AdminState, DEFAULT_PAGE_SIZE, TRUST_SOURCE, TRUST_SOURCES, admin_router,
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

/// `ten_a`'s `trust_admin`.
const KEY_TRUST: &str = "spki-sha256:trust";
/// `ten_a`'s `trust_admin` who is also an instance `security_admin`.
const KEY_BOTH: &str = "spki-sha256:both";
/// `ten_b`'s `trust_admin`.
const KEY_TRUST_B: &str = "spki-sha256:trust_b";
/// An instance `security_admin` without a tenant role: the approver.
const KEY_SEC: &str = "spki-sha256:sec";
/// `ten_a`'s `auditor`.
const KEY_AUD: &str = "spki-sha256:aud";
/// `ten_a`'s `client_admin`.
const KEY_CLIENT: &str = "spki-sha256:client";
/// No credential has it.
const KEY_UNKNOWN: &str = "spki-sha256:unknown";
/// A disabled credential of `ten_a`'s `trust_admin`.
const KEY_OFF: &str = "spki-sha256:off";

/// The destinations of the seeded egress entries.
const DISCOVERY: &str = "https://issuer.example/.well-known/openid-configuration";
const TOKEN_REVIEW: &str = "https://k8s.example:6443/apis/authentication.k8s.io/v1/tokenreviews";

const SOURCES_A: &str = "/admin/v1/tenants/ten_a/trust-sources";
const SOURCES_B: &str = "/admin/v1/tenants/ten_b/trust-sources";
const OP_A: &str = "/admin/v1/tenants/ten_a/operations";

/// The page budget (public-api, the trust-sources row): 1 MiB, the most a
/// page body holds, as sent, except a page of one source, listed alone
/// whatever its size: an envelope and cursor can push a one-element page
/// over the cap.
const BUDGET: usize = 1_048_576;

/// The bytes of a page body besides its sources, the commas between them
/// and its `next`: `{"sources":[`, `],"next":` and `}`.
const ENVELOPE: usize = 22;

/// The members of a source as a write answers it, sorted.
const SOURCE_MEMBERS: [&str; 21] = [
    "algorithms",
    "assertion_profile",
    "audiences",
    "ca_bundle_ref",
    "ca_fingerprint",
    "cluster_id",
    "discovery_url",
    "exact_issuer",
    "id",
    "jwks_keyset_id",
    "kind",
    "name",
    "proof_bounds",
    "replay_mode",
    "review_timeout_ms",
    "reviewer_credential_ref",
    "revision",
    "stale_revocation_acknowledged",
    "status",
    "tenant_id",
    "token_review_endpoint",
];

/// The fifteen mutable members of a source, as an update names them.
const MUTABLE: [&str; 15] = [
    "name",
    "exact_issuer",
    "discovery_url",
    "token_review_endpoint",
    "ca_bundle_ref",
    "ca_fingerprint",
    "reviewer_credential_ref",
    "review_timeout_ms",
    "audiences",
    "algorithms",
    "proof_bounds",
    "assertion_profile",
    "stale_revocation_acknowledged",
    "replay_mode",
    "status",
];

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

/// The seeded database (plain SQL): the policy row (revision 1,
/// `widening_second_approver` on, `single_actor_mode` off), the tenants
/// `ten_a` (keyset `ks_1`) and `ten_b` (keyset `ks_b`), the egress entries
/// of [`DISCOVERY`] and [`TOKEN_REVIEW`], and the operators of the `KEY_*`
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
    sqlx::raw_sql(
        "INSERT INTO tenant (id, name, secret_namespace, status) VALUES \
           ('ten_a', 'Tenant A', 'ns_a', 'enabled'), \
           ('ten_b', 'Tenant B', 'ns_b', 'enabled'); \
         INSERT INTO trust_keyset (id, tenant_id, name, status) VALUES \
           ('ks_1', 'ten_a', 'keyset-1', 'enabled'), \
           ('ks_b', 'ten_b', 'keyset-b', 'enabled');",
    )
    .execute(&pool)
    .await
    .unwrap();
    for (id, purpose, destination) in [
        ("egr_disc", "oidc_discovery", DISCOVERY),
        ("egr_tr", "token_review", TOKEN_REVIEW),
    ] {
        sqlx::query(
            "INSERT INTO egress_allowlist_entry (id, purpose, exact_destination, status) \
             VALUES ($1, $2, $3, 'enabled')",
        )
        .bind(id)
        .bind(purpose)
        .bind(destination)
        .execute(&pool)
        .await
        .unwrap();
    }
    let (on, a) = ("enabled", Some("ten_a"));
    for (admin, key, credential_status, role, tenant) in [
        ("adm_trust", KEY_TRUST, on, "trust_admin", a),
        ("adm_both", KEY_BOTH, on, "trust_admin", a),
        ("adm_trust_b", KEY_TRUST_B, on, "trust_admin", Some("ten_b")),
        ("adm_sec", KEY_SEC, on, "security_admin", None),
        ("adm_aud", KEY_AUD, on, "auditor", a),
        ("adm_client", KEY_CLIENT, on, "client_admin", a),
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

/// A response: its status, `Retry-After`, JSON body and the body's length
/// in bytes as sent.
#[derive(Debug, Clone, PartialEq)]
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
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "application/json",
        "{uri}"
    );
    let status = response.status();
    let retry_after = (response.headers().get(header::RETRY_AFTER))
        .map(|value| value.to_str().unwrap().to_owned());
    // Only a 503 may ask for a retry.
    assert!(status == StatusCode::SERVICE_UNAVAILABLE || retry_after.is_none());
    let bytes = to_bytes(response.into_body(), 1 << 26).await.unwrap();
    Answer {
        status,
        retry_after,
        body: serde_json::from_slice(&bytes).unwrap(),
        body_len: bytes.len(),
    }
}

/// `GET uri` as `key` (no peer when `None`).
async fn get(router: &Router, key: Option<&str>, uri: &str) -> Answer {
    send(router, key, Method::GET, uri, "").await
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

/// An `oidc_discovery` create body named `name` on [`DISCOVERY`], enabled,
/// acknowledged.
fn oidc(name: &str) -> Value {
    json!({
        "name": name,
        "kind": "oidc_discovery",
        "exact_issuer": "https://issuer.example",
        "discovery_url": DISCOVERY,
        "jwks_keyset_id": null,
        "token_review_endpoint": null,
        "ca_bundle_ref": null,
        "ca_fingerprint": null,
        "reviewer_credential_ref": null,
        "review_timeout_ms": null,
        "audiences": ["https://identity.example.com"],
        "algorithms": ["ES256"],
        "proof_bounds": {"max_lifetime_seconds": 600},
        "assertion_profile": "on_demand_jwt",
        "stale_revocation_acknowledged": null,
        "replay_mode": "single_use",
        "status": "enabled",
        "acknowledge_widening": true,
    })
}

/// A `kubernetes_token_review` create body named `name` on the cluster of
/// [`TOKEN_REVIEW`], acknowledged; its `cluster_id` is the server's.
fn k8s(name: &str) -> Value {
    let mut body = oidc(name);
    for (member, value) in [
        ("kind", json!("kubernetes_token_review")),
        ("exact_issuer", json!("https://kubernetes.default.svc")),
        ("discovery_url", Value::Null),
        ("token_review_endpoint", json!(TOKEN_REVIEW)),
        ("ca_bundle_ref", json!("ca_k3s")),
        ("ca_fingerprint", json!("sha256:ca")),
        ("reviewer_credential_ref", json!("reviewer_k3s")),
        ("review_timeout_ms", json!(5000)),
        ("algorithms", Value::Null),
        ("proof_bounds", json!({})),
        ("assertion_profile", json!("projected_service_account")),
        ("replay_mode", json!("reusable")),
    ] {
        body[member] = value;
    }
    body
}

/// An `uploaded_jwks` create body named `name` on `keyset`, acknowledged.
fn uploaded(name: &str, keyset: &str) -> Value {
    let mut body = oidc(name);
    for (member, value) in [
        ("kind", json!("uploaded_jwks")),
        ("discovery_url", Value::Null),
        ("jwks_keyset_id", json!(keyset)),
        ("assertion_profile", json!("reusable_jwt")),
        ("replay_mode", json!("reusable")),
    ] {
        body[member] = value;
    }
    body
}

/// The update body that echoes `object` (a source as a write or a read
/// answers it): its fifteen mutable members and its revision as
/// `expected_revision`, no acknowledgement.
fn echo(object: &Value) -> Value {
    let mut body = json!({"expected_revision": object["revision"]});
    for member in MUTABLE {
        body[member] = object[member].clone();
    }
    body
}

fn source_uri(tenant: &str, source: &str) -> String {
    format!("/admin/v1/tenants/{tenant}/trust-sources/{source}")
}

/// The source `object`'s ID.
fn id_of(object: &Value) -> String {
    object["id"].as_str().unwrap().to_owned()
}

/// What a write would change: the operation rows, the audit events (the
/// ledger), the trust sources, the tenants and the bindings.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in [
        "SELECT id || ':' || outcome || ':' || revision FROM administrative_operation ORDER BY id",
        "SELECT id || ':' || action || ':' || outcome || ':' || sequence FROM audit_event \
           ORDER BY id",
        "SELECT row_to_json(trust_source)::text FROM trust_source ORDER BY id",
        "SELECT id || ':' || status || ':' || revision FROM tenant ORDER BY id",
        "SELECT id || ':' || status || ':' || revision FROM admin_role_binding ORDER BY id",
    ] {
        let found: Vec<String> = sqlx::query_scalar(statement).fetch_all(pool).await.unwrap();
        rows.push(statement.to_owned());
        rows.extend(found);
    }
    rows
}

/// The policy row set to the two flags (one statement each, and only when
/// the value changes, as the row's trigger wants).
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

/// The tenant `id`'s status set to `status`, its revision one more.
async fn set_tenant(pool: &PgPool, id: &str, status: &str) {
    sqlx::query(
        "UPDATE tenant SET status = $2, revision = revision + 1 \
         WHERE id = $1 AND status <> $2",
    )
    .bind(id)
    .bind(status)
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

/// The object of an applied write (`status`, `{"result":"applied",
/// "object":...}`).
#[track_caller]
fn applied(answer: &Answer, status: StatusCode) -> Value {
    assert_eq!(answer.status, status, "{:?}", answer.body);
    assert_eq!(members(&answer.body), ["object", "result"]);
    assert_eq!(answer.body["result"], "applied");
    let object = answer.body["object"].clone();
    assert_eq!(members(&object), SOURCE_MEMBERS);
    object
}

/// The source `body` created by `key` in the tenant of `uri`, applied at
/// once (the gate must allow it): its object.
async fn created(router: &Router, key: &str, uri: &str, body: &Value) -> Value {
    applied(&post(router, key, uri, body).await, StatusCode::CREATED)
}

/// A page of the list: 200, exactly `sources` and `next`; its sources and
/// its `next`.
#[track_caller]
fn page(answer: &Answer) -> (Vec<Value>, Value) {
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_eq!(members(&answer.body), ["next", "sources"]);
    let sources = answer.body["sources"].as_array().unwrap().clone();
    (sources, answer.body["next"].clone())
}

/// Every source of the page of `uri` read by `key`, which must be the last
/// (`next` is `null`).
async fn listed(router: &Router, key: &str, uri: &str) -> Vec<Value> {
    let (sources, next) = page(&get(router, Some(key), uri).await);
    assert_eq!(next, Value::Null, "{uri}");
    sources
}

/// The source `uri` read by `key`: 200 and the bare source object.
async fn read_one(router: &Router, key: &str, uri: &str) -> Value {
    let answer = get(router, Some(key), uri).await;
    assert_eq!(answer.status, StatusCode::OK, "{uri}: {:?}", answer.body);
    assert_eq!(members(&answer.body), SOURCE_MEMBERS, "{uri}");
    answer.body
}

// ---------------------------------------------------------------------------
// What the reads answer

/// Each source reads exactly as the write that last changed it answered it
/// (a create's 201, a full replace's 200, a short disable's 200, an
/// approve's 200), of every kind: an `oidc_discovery`, an `uploaded_jwks`
/// and a `kubernetes_token_review` source, whose `cluster_id` is the one
/// the server generated; a disabled source too. The single read answers
/// the bare object; the list answers every source of the path's tenant by
/// ID, `next` `null`, never another tenant's or a pending create's. What a
/// read answers is enough to write: an echo of the read's members and
/// `revision` is a disable-only update, and a short disable takes the
/// read's `revision`. No read writes anything.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn each_source_reads_as_its_writes_answer_it() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    assert_eq!(
        listed(&router, KEY_TRUST, SOURCES_A).await,
        Vec::<Value>::new()
    );
    assert_eq!(
        listed(&router, KEY_TRUST_B, SOURCES_B).await,
        Vec::<Value>::new()
    );

    set_policy(&pool, false, false).await;
    let oidc_source = created(&router, KEY_TRUST, SOURCES_A, &oidc("issuer")).await;
    let cluster = created(&router, KEY_TRUST, SOURCES_A, &k8s("cluster")).await;
    let keyset = created(&router, KEY_TRUST, SOURCES_A, &uploaded("uploaded", "ks_1")).await;
    let other = created(&router, KEY_TRUST_B, SOURCES_B, &uploaded("other", "ks_b")).await;
    let cluster_id = cluster["cluster_id"].as_str().unwrap();
    assert!(cluster_id.starts_with("clst_"), "{cluster_id}");

    // A full replace (widening) of the first, a short disable of the
    // second: their 200s replace their 201s.
    let mut body = echo(&oidc_source);
    body["audiences"] = json!(["https://identity.example.com", "https://two.example"]);
    body["proof_bounds"] = json!({"max_lifetime_seconds": 300});
    body["acknowledge_widening"] = json!(true);
    let oidc_source = applied(
        &patch(
            &router,
            KEY_TRUST,
            &source_uri("ten_a", &id_of(&oidc_source)),
            &body,
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(oidc_source["revision"], 2);
    let cluster = applied(
        &patch(
            &router,
            KEY_TRUST,
            &source_uri("ten_a", &id_of(&cluster)),
            &json!({"status": "disabled", "expected_revision": 1}),
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(
        (&cluster["status"], &cluster["revision"]),
        (&json!("disabled"), &json!(2))
    );
    assert_eq!(cluster["cluster_id"], cluster_id);

    // A pending create is no source until approved; the approve's object
    // is then read as it answered it.
    set_policy(&pool, true, false).await;
    let pending = post(&router, KEY_TRUST, SOURCES_A, &oidc("pending")).await;
    assert_eq!(pending.status, StatusCode::ACCEPTED, "{:?}", pending.body);
    let operation = &pending.body["operation"];
    assert_eq!(listed(&router, KEY_TRUST, SOURCES_A).await.len(), 3);
    let approve = json!({
        "request_digest": operation["request_digest"],
        "expected_revision": operation["expected_revision"],
    });
    let approved = post(
        &router,
        KEY_SEC,
        &format!("{OP_A}/{}/approve", operation["id"].as_str().unwrap()),
        &approve,
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{:?}", approved.body);
    let approved = approved.body["object"].clone();
    assert_eq!(members(&approved), SOURCE_MEMBERS);

    let before = snapshot(&pool).await;
    let written = [&oidc_source, &cluster, &keyset, &approved];
    for object in written {
        let uri = source_uri("ten_a", &id_of(object));
        assert_eq!(&read_one(&router, KEY_TRUST, &uri).await, object, "{uri}");
    }
    let sources = listed(&router, KEY_TRUST, SOURCES_A).await;
    assert_eq!(sources, written.map(Clone::clone));
    let ids: Vec<String> = sources.iter().map(id_of).collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(ids, sorted);
    // Each kind, with its own members.
    let kinds: Vec<&Value> = sources.iter().map(|source| &source["kind"]).collect();
    assert_eq!(
        kinds,
        [
            "oidc_discovery",
            "kubernetes_token_review",
            "uploaded_jwks",
            "oidc_discovery"
        ]
    );
    assert_eq!(sources[1]["cluster_id"], cluster_id);
    assert_eq!(sources[1]["token_review_endpoint"], TOKEN_REVIEW);
    assert_eq!(sources[1]["algorithms"], Value::Null);
    assert_eq!(sources[2]["jwks_keyset_id"], "ks_1");
    for source in [&sources[0], &sources[2], &sources[3]] {
        assert_eq!(source["cluster_id"], Value::Null);
    }
    assert_eq!(
        sources[0]["proof_bounds"],
        json!({"max_lifetime_seconds": 300})
    );
    assert_eq!(
        listed(&router, KEY_TRUST_B, SOURCES_B).await,
        std::slice::from_ref(&other)
    );
    assert_eq!(
        read_one(&router, KEY_TRUST_B, &source_uri("ten_b", &id_of(&other))).await,
        other
    );
    assert_eq!(snapshot(&pool).await, before);

    // What a read answers is what a write echoes: the echo of the
    // disabled-to-be keyset source is disable-only (applied at once under
    // the gate, without the acknowledgement), and the short disable of the
    // first source takes the revision the read gives.
    let read = read_one(&router, KEY_TRUST, &source_uri("ten_a", &id_of(&keyset))).await;
    let mut body = echo(&read);
    body["status"] = json!("disabled");
    let disabled = applied(
        &patch(
            &router,
            KEY_TRUST,
            &source_uri("ten_a", &id_of(&keyset)),
            &body,
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(disabled["revision"], 2);
    let read = read_one(
        &router,
        KEY_TRUST,
        &source_uri("ten_a", &id_of(&oidc_source)),
    )
    .await;
    let short = json!({"status": "disabled", "expected_revision": read["revision"]});
    let disabled_too = applied(
        &patch(
            &router,
            KEY_TRUST,
            &source_uri("ten_a", &id_of(&oidc_source)),
            &short,
        )
        .await,
        StatusCode::OK,
    );
    assert_eq!(disabled_too["revision"], 3);
    for object in [&disabled, &disabled_too] {
        let uri = source_uri("ten_a", &id_of(object));
        assert_eq!(&read_one(&router, KEY_TRUST, &uri).await, object, "{uri}");
    }
    db.drop([pool]).await;
}

/// The reads are the tenant's `trust_admin`'s, in this order: 401 without a
/// peer and for a peer that names no usable credential (whatever the path
/// names); then 403 for a usable credential without that binding (an
/// instance `security_admin`, the tenant's `auditor` and `client_admin`,
/// another tenant's `trust_admin`), on another tenant's path and on a
/// tenant that does not exist, the same bytes for a source that exists and
/// one that does not; then 404 for a source the path's tenant does not
/// hold, another tenant's included, the bytes of a missing one. A disabled
/// tenant's sources, and a disabled source, are still read by its
/// `trust_admin` (and still refused to the others). A store that cannot be
/// reached is 503. Nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_trust_source_reads_are_the_tenants_trust_admins() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    let mine = created(&router, KEY_TRUST, SOURCES_A, &oidc("issuer")).await;
    let mut body = uploaded("off", "ks_1");
    body["status"] = json!("disabled");
    let off = created(&router, KEY_TRUST, SOURCES_A, &body).await;
    assert_eq!(off["status"], "disabled");
    let theirs = created(&router, KEY_TRUST_B, SOURCES_B, &uploaded("other", "ks_b")).await;
    let (mine_id, off_id, theirs_id) = (id_of(&mine), id_of(&off), id_of(&theirs));
    let own = source_uri("ten_a", &mine_id);
    let own_off = source_uri("ten_a", &off_id);
    let missing = source_uri("ten_a", "tsrc_missing");

    for tenant_status in ["enabled", "disabled"] {
        set_tenant(&pool, "ten_a", tenant_status).await;
        let before = snapshot(&pool).await;
        for key in [KEY_TRUST, KEY_BOTH] {
            assert_eq!(
                listed(&router, key, SOURCES_A).await,
                [mine.clone(), off.clone()]
            );
            assert_eq!(read_one(&router, key, &own).await, mine);
            assert_eq!(read_one(&router, key, &own_off).await, off);
        }
        let everywhere = [
            SOURCES_A.to_owned(),
            own.clone(),
            own_off.clone(),
            missing.clone(),
            "/admin/v1/tenants/ten_x/trust-sources".to_owned(),
            source_uri("ten_x", &mine_id),
            SOURCES_B.to_owned(),
            source_uri("ten_b", &theirs_id),
        ];
        for uri in &everywhere {
            for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
                assert_error(
                    &get(&router, key, uri).await,
                    StatusCode::UNAUTHORIZED,
                    "unauthenticated",
                );
            }
        }
        for key in [KEY_SEC, KEY_AUD, KEY_CLIENT, KEY_TRUST_B] {
            for uri in [SOURCES_A, &own, &own_off, &missing] {
                assert_error(
                    &get(&router, Some(key), uri).await,
                    StatusCode::FORBIDDEN,
                    "forbidden",
                );
            }
        }
        for uri in [
            // Another tenant's path: its list, its source, and the
            // caller's own source under it.
            SOURCES_B.to_owned(),
            source_uri("ten_b", &theirs_id),
            source_uri("ten_b", &mine_id),
            // A tenant that does not exist: no binding names it.
            "/admin/v1/tenants/ten_x/trust-sources".to_owned(),
            source_uri("ten_x", &mine_id),
            source_uri("ten_x", "tsrc_missing"),
        ] {
            assert_error(
                &get(&router, Some(KEY_TRUST), &uri).await,
                StatusCode::FORBIDDEN,
                "forbidden",
            );
        }
        for (key, uri) in [
            (KEY_TRUST, missing.clone()),
            // Another tenant's source on the caller's own tenant path.
            (KEY_TRUST, source_uri("ten_a", &theirs_id)),
            (KEY_TRUST_B, source_uri("ten_b", &mine_id)),
            (KEY_TRUST_B, source_uri("ten_b", &off_id)),
            (KEY_TRUST, source_uri("ten_a", "TSRC")),
        ] {
            assert_error(
                &get(&router, Some(key), &uri).await,
                StatusCode::NOT_FOUND,
                "not_found",
            );
        }
        assert_eq!(snapshot(&pool).await, before);
    }

    // The store cannot be reached: 503 without `Retry-After`.
    let closed = db.pool().await;
    let unreachable = crate::router(&closed);
    closed.close().await;
    for uri in [SOURCES_A, &own] {
        let answer = get(&unreachable, Some(KEY_TRUST), uri).await;
        assert_error(&answer, StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable");
        assert_eq!(answer.retry_after, None);
    }
    db.drop([pool]).await;
}

/// The list pages by ID (never by name: the names here run the other
/// way) with the lists' query: `limit` (default 100,
/// clamped to `1..=500`) and the cursor `after`, compared byte-wise; `next`
/// is the page's last ID when a source follows it and `null` otherwise, a
/// full last page included. A malformed query, and a malformed path
/// segment of either read, is 400, also for a peer that names no usable
/// credential or holds no binding (the request's bytes first), and 401
/// without a peer (the peer before anything). The single read takes no
/// query: one is ignored, as an operation read ignores it. Nothing is
/// written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_trust_sources_list_pages_by_id() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    assert_eq!(DEFAULT_PAGE_SIZE, 100);
    let mut ids = Vec::new();
    for (n, status) in ["enabled", "disabled", "enabled", "disabled", "enabled"]
        .into_iter()
        .enumerate()
    {
        // Names in the reverse order of the IDs: the list is by ID.
        let mut body = uploaded(&format!("source-{}", 9 - n), "ks_1");
        body["status"] = json!(status);
        ids.push(id_of(&created(&router, KEY_TRUST, SOURCES_A, &body).await));
    }
    created(&router, KEY_TRUST_B, SOURCES_B, &uploaded("b", "ks_b")).await;
    let before = snapshot(&pool).await;
    let read = |query: String| {
        let router = router.clone();
        async move { page(&get(&router, Some(KEY_TRUST), &format!("{SOURCES_A}?{query}")).await) }
    };
    let listed_ids = |sources: &[Value]| sources.iter().map(id_of).collect::<Vec<_>>();

    let (all, next) = read(String::new()).await;
    assert_eq!(listed_ids(&all), ids);
    assert_eq!(next, Value::Null);
    let statuses: Vec<&Value> = all.iter().map(|source| &source["status"]).collect();
    assert_eq!(
        statuses,
        ["enabled", "disabled", "enabled", "disabled", "enabled"]
    );
    // Pages of two, followed by their cursors.
    let mut seen = Vec::new();
    let mut after: Option<String> = None;
    for expected in [&ids[0..2], &ids[2..4], &ids[4..5]] {
        let query = match &after {
            Some(after) => format!("limit=2&after={after}"),
            None => "limit=2".to_owned(),
        };
        let (sources, next) = read(query).await;
        let got = listed_ids(&sources);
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
    // A full page with nothing behind it has no `next`, nor does the page
    // that ends exactly at the last source; the page after it is empty.
    let (sources, next) = read("limit=5".to_owned()).await;
    assert_eq!(listed_ids(&sources), ids);
    assert_eq!(next, Value::Null);
    let (sources, next) = read("limit=4".to_owned()).await;
    assert_eq!(listed_ids(&sources), &ids[..4]);
    assert_eq!(next, json!(ids[3]));
    let (sources, next) = read(format!("limit=2&after={}", ids[2])).await;
    assert_eq!(listed_ids(&sources), &ids[3..5]);
    assert_eq!(next, Value::Null);
    let (sources, next) = read(format!("after={}", ids[4])).await;
    assert!(sources.is_empty());
    assert_eq!(next, Value::Null);
    // The cursor need not be a stored ID: it is compared byte-wise.
    let (sources, _) = read(format!("after={}0", ids[1])).await;
    assert_eq!(listed_ids(&sources), &ids[2..]);
    let (sources, _) = read("after=tsrc_".to_owned()).await;
    assert_eq!(listed_ids(&sources), ids);
    let (sources, _) = read("after=TSRC".to_owned()).await;
    assert_eq!(listed_ids(&sources), ids);
    let (sources, next) = read("after=zzz".to_owned()).await;
    assert!(sources.is_empty() && next.is_null());
    // `limit` clamps to `1..=500`.
    let (sources, next) = read("limit=0".to_owned()).await;
    assert_eq!(listed_ids(&sources), &ids[0..1]);
    assert_eq!(next, json!(ids[0]));
    let (sources, next) = read("limit=1".to_owned()).await;
    assert_eq!(listed_ids(&sources), &ids[0..1]);
    assert_eq!(next, json!(ids[0]));
    for limit in ["500", "501", "4294967295"] {
        let (sources, next) = read(format!("limit={limit}")).await;
        assert_eq!(sources.len(), 5, "{limit}");
        assert_eq!(next, Value::Null, "{limit}");
    }
    // The single read ignores a query.
    let one = source_uri("ten_a", &ids[1]);
    let plain = get(&router, Some(KEY_TRUST), &one).await;
    assert_eq!(plain.body, all[1]);
    for query in ["limit=1", "after=zzz", "x=1"] {
        assert_eq!(
            get(&router, Some(KEY_TRUST), &format!("{one}?{query}")).await,
            plain
        );
    }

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
        "name=source-1",
        "status=enabled",
        "kind=uploaded_jwks",
        "limit=1&tenant=ten_b",
    ] {
        let uri = format!("{SOURCES_A}?{query}");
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
    for uri in [
        "/admin/v1/tenants/%FF/trust-sources".to_owned(),
        "/admin/v1/tenants/ten%00a/trust-sources".to_owned(),
        "/admin/v1/tenants/%FF/trust-sources/tsrc_1".to_owned(),
        "/admin/v1/tenants/ten%00a/trust-sources/tsrc_1".to_owned(),
        "/admin/v1/tenants/ten_a/trust-sources/%FF".to_owned(),
        format!("/admin/v1/tenants/ten_a/trust-sources/{}%00", ids[0]),
    ] {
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
    // A `HEAD` is the fallback's: 401 without a peer, 404 with one, no
    // body.
    for uri in [SOURCES_A.to_owned(), one.clone()] {
        for (key, status) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some(KEY_TRUST), StatusCode::NOT_FOUND),
        ] {
            let mut request = Request::builder()
                .method(Method::HEAD)
                .uri(&uri)
                .body(Body::empty())
                .unwrap();
            if let Some(key) = key {
                request = with_admin_peer(request, key);
            }
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), status, "{uri}");
            let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
            assert!(bytes.is_empty(), "{uri}");
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The reads write nothing and need no write privilege: with every
/// `INSERT`, `UPDATE`, `DELETE` and `TRUNCATE` of the runtime role revoked
/// (so that the database refuses any write as that role, as the control
/// shows), each read as that role answers exactly what it answers as the
/// owner: the pages, the single reads, a 404, a 403 and a 401.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_trust_source_reads_need_no_write_privilege() {
    let (mut db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    let mut ids = Vec::new();
    for name in ["one", "two", "three"] {
        ids.push(id_of(
            &created(&router, KEY_TRUST, SOURCES_A, &k8s(name)).await,
        ));
    }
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
    let refused = sqlx::query("UPDATE trust_source SET name = name")
        .execute(&runtime)
        .await
        .unwrap_err();
    let code = refused.as_database_error().and_then(|err| err.code());
    assert_eq!(code.as_deref(), Some("42501"), "{refused}");

    let before = snapshot(&pool).await;
    let as_runtime = crate::router(&runtime);
    let mut uris: Vec<(&str, String)> = vec![
        (KEY_TRUST, SOURCES_A.to_owned()),
        (KEY_TRUST, format!("{SOURCES_A}?limit=1")),
        (KEY_TRUST, format!("{SOURCES_A}?limit=2&after={}", ids[0])),
        (KEY_TRUST, source_uri("ten_a", "tsrc_missing")),
        (KEY_SEC, SOURCES_A.to_owned()),
        (KEY_UNKNOWN, source_uri("ten_a", &ids[0])),
    ];
    for id in &ids {
        uris.push((KEY_TRUST, source_uri("ten_a", id)));
    }
    for (key, uri) in &uris {
        let owner = get(&router, Some(key), uri).await;
        assert_eq!(get(&as_runtime, Some(key), uri).await, owner, "{uri}");
    }
    assert_eq!(
        page(&get(&as_runtime, Some(KEY_TRUST), SOURCES_A).await)
            .0
            .len(),
        3
    );
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool, runtime]).await;
}

// ---------------------------------------------------------------------------
// Stored bounds no answer can hold

/// Inserts, with plain SQL, an enabled `uploaded_jwks` source `id` of
/// `ten_a` on `ks_1`, named after its ID, whose `proof_bounds` is the
/// `jsonb` of `bounds` (the service cannot write a number beyond `f64`
/// range or bounds nested beyond `serde_json`'s recursion limit).
async fn insert_bounds(pool: &PgPool, id: &str, bounds: &str) {
    sqlx::query(
        "INSERT INTO trust_source (id, tenant_id, name, kind, exact_issuer, jwks_keyset_id, \
           audiences, algorithms, proof_bounds, assertion_profile, replay_mode, status) \
         VALUES ($1, 'ten_a', $2, 'uploaded_jwks', 'https://issuer.example', 'ks_1', '[\"a\"]', \
           '[\"ES256\"]', $3::jsonb, 'reusable_jwt', 'reusable', 'enabled')",
    )
    .bind(id)
    .bind(&id[5..])
    .bind(bounds)
    .execute(pool)
    .await
    .unwrap();
}

/// The object a read answers for a source of [`insert_bounds`] (or of
/// [`insert_padded`] on `ten_a`'s `ks_1`, named after its ID) at revision
/// 1, its `proof_bounds` `bounds`.
fn inserted_object(id: &str, bounds: Value) -> Value {
    json!({
        "id": id,
        "tenant_id": "ten_a",
        "name": &id[5..],
        "kind": "uploaded_jwks",
        "exact_issuer": "https://issuer.example",
        "discovery_url": null,
        "jwks_keyset_id": "ks_1",
        "cluster_id": null,
        "token_review_endpoint": null,
        "ca_bundle_ref": null,
        "ca_fingerprint": null,
        "reviewer_credential_ref": null,
        "review_timeout_ms": null,
        "audiences": ["a"],
        "algorithms": ["ES256"],
        "proof_bounds": bounds,
        "assertion_profile": "reusable_jwt",
        "stale_revocation_acknowledged": null,
        "replay_mode": "reusable",
        "status": "enabled",
        "revision": 1,
    })
}

/// Stored bounds beyond `f64` range (PostgreSQL keeps `1e999` exactly, as
/// a `numeric` of a thousand digits), of either sign, nested in arrays and
/// objects, beside a string and a key that look like numbers beyond range,
/// a number within range and one beyond `f64` precision.
const HUGE_BOUNDS: &str = "{\"max_ttl_s\": 1e999, \"nested\": [-1e400, [1e400], \
     {\"x\": 2.5e400}], \"s\": \"1e999\", \"1e999\": 600, \"skew\": 0.10000000000000000001}";

/// The levels of [`deep_bounds`]: PostgreSQL's `jsonb` takes them,
/// `serde_json` stops at its recursion limit of 128.
const DEEP: usize = 200;

/// Stored bounds nested [`DEEP`] levels (arrays in an object, a number
/// beyond range at the bottom), beside a member within range.
fn deep_bounds() -> String {
    format!(
        "{{\"max_ttl_s\": 600, \"deep\": {}1e400{}}}",
        "[".repeat(DEEP),
        "]".repeat(DEEP)
    )
}

/// The trust source reads answer a stored `proof_bounds` as the short
/// disable does (the tasks' S4 write router note (k), its read part): a
/// row whose bounds hold numbers beyond `f64` range (raw SQL) is answered
/// with each clamped to the largest finite `f64` of its sign (strings and
/// keys as stored, a number beyond precision rounded), and a row whose
/// bounds nest beyond `serde_json`'s recursion limit with `proof_bounds`
/// `null`, every other member as stored, for that source alone. The list
/// answers 200 with every source of the page, rows within range before,
/// between and after them as ever, by ID, `next` set exactly when a source
/// follows (each `limit` and cursor); the single read of each answers the
/// same object. So in an enabled tenant and in a disabled one, and no read
/// writes anything or changes the stored text.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn stored_bounds_beyond_range_or_too_deep_read_clamped_or_null() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let deep = deep_bounds();
    let rows = [
        ("tsrc_g1", "{\"max_ttl_s\": 600, \"skew\": 1.5}"),
        ("tsrc_g2", HUGE_BOUNDS),
        ("tsrc_g3", deep.as_str()),
        ("tsrc_g4", "{\"z\": [1, \"x\"], \"a\": {}}"),
    ];
    for (id, bounds) in rows {
        insert_bounds(&pool, id, bounds).await;
    }
    let ids: Vec<String> = rows.iter().map(|(id, _)| (*id).to_owned()).collect();
    let max = f64::MAX;
    let expected = [
        inserted_object("tsrc_g1", json!({"max_ttl_s": 600, "skew": 1.5})),
        inserted_object(
            "tsrc_g2",
            json!({
                "max_ttl_s": max, "nested": [-max, [max], {"x": max}], "s": "1e999",
                "1e999": 600, "skew": 0.1
            }),
        ),
        inserted_object("tsrc_g3", Value::Null),
        inserted_object("tsrc_g4", json!({"z": [1, "x"], "a": {}})),
    ];
    let stored_text = || async {
        sqlx::query_scalar::<_, String>(
            "SELECT proof_bounds::text FROM trust_source ORDER BY id COLLATE \"C\"",
        )
        .fetch_all(&pool)
        .await
        .unwrap()
    };
    let kept = stored_text().await;
    assert!(
        kept[1].contains(&format!("1{}", "0".repeat(999))),
        "{}",
        kept[1]
    );
    assert!(kept[2].contains(&"[".repeat(DEEP)), "{}", kept[2]);

    for tenant in ["enabled", "disabled"] {
        set_tenant(&pool, "ten_a", tenant).await;
        let before = snapshot(&pool).await;
        // The whole list, one page.
        let answer = get(&router, Some(KEY_TRUST), SOURCES_A).await;
        let (sources, next) = page(&answer);
        assert_eq!(sources, expected, "{tenant}");
        assert_eq!(next, Value::Null, "{tenant}");
        // Each page by `limit` and cursor, in ID order.
        assert_eq!(
            walk_ids(&router, "limit=1&").await,
            cut(&ids, &[1, 2, 3, 4]),
            "{tenant}"
        );
        assert_eq!(
            walk_ids(&router, "limit=2&").await,
            cut(&ids, &[2, 4]),
            "{tenant}"
        );
        for (after, from) in [("tsrc_g1", 1), ("tsrc_g2", 2), ("tsrc_g3", 3)] {
            let uri = format!("{SOURCES_A}?after={after}");
            let (sources, next) = page(&get(&router, Some(KEY_TRUST), &uri).await);
            assert_eq!(sources, expected[from..], "{tenant} {after}");
            assert_eq!(next, Value::Null, "{tenant} {after}");
        }
        let uri = format!("{SOURCES_A}?limit=2&after=tsrc_g1");
        let (sources, next) = page(&get(&router, Some(KEY_TRUST), &uri).await);
        assert_eq!(sources, expected[1..3], "{tenant}");
        assert_eq!(next, json!("tsrc_g3"), "{tenant}");
        // The single read of each.
        for (id, object) in ids.iter().zip(&expected) {
            let one = read_one(&router, KEY_TRUST, &source_uri("ten_a", id)).await;
            assert_eq!(&one, object, "{tenant} {id}");
        }
        // Another tenant's path still reads nothing of them.
        assert_eq!(
            listed(&router, KEY_TRUST_B, SOURCES_B).await,
            Vec::<Value>::new()
        );
        assert_eq!(snapshot(&pool).await, before, "{tenant}");
        assert_eq!(stored_text().await, kept, "{tenant}");
    }
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// The page budget

/// The estimate that bounds what the read fetches, for each source of
/// `ids`, by ID: the length in bytes of its row as PostgreSQL writes it as
/// JSON plus that of its ID as a JSON string (read from the database).
async fn measured(pool: &PgPool, ids: &[String]) -> Vec<i64> {
    sqlx::query_scalar(
        "SELECT (octet_length(row_to_json(s)::text) + octet_length(to_json(s.id)::text))::bigint \
         FROM (SELECT id, tenant_id, name, kind, exact_issuer, discovery_url, jwks_keyset_id, \
           cluster_id, token_review_endpoint, ca_bundle_ref, ca_fingerprint, \
           reviewer_credential_ref, review_timeout_ms, audiences, algorithms, proof_bounds, \
           assertion_profile, stale_revocation_acknowledged, replay_mode, status, revision \
           FROM trust_source WHERE id = ANY($1)) AS s ORDER BY s.id COLLATE \"C\"",
    )
    .bind(ids)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The IDs of every page of `SOURCES_A` read by `KEY_TRUST` with `query`
/// (which ends with `&` or is empty), each with its body's length as sent,
/// following `next` from the first page until it is `null`; every page
/// but the last has `next`, the ID of its own last source, and is not
/// empty.
async fn walk(router: &Router, query: &str) -> Vec<(Vec<String>, usize)> {
    walk_after(router, query, String::new()).await
}

/// [`walk`] from the page after `after` (`after=ID`, or empty for the
/// first page).
async fn walk_after(router: &Router, query: &str, mut after: String) -> Vec<(Vec<String>, usize)> {
    let mut pages = Vec::new();
    loop {
        assert!(pages.len() < 50, "the pages never end");
        let uri = format!("{SOURCES_A}?{query}{after}");
        let answer = get(router, Some(KEY_TRUST), &uri).await;
        let (sources, next) = page(&answer);
        let ids: Vec<String> = sources.iter().map(id_of).collect();
        pages.push((ids.clone(), answer.body_len));
        let Some(next) = next.as_str() else {
            assert_eq!(next, Value::Null, "{uri}");
            break;
        };
        assert!(!ids.is_empty(), "{uri}");
        assert_eq!(Some(next), ids.last().map(String::as_str), "{uri}");
        after = format!("after={next}");
    }
    pages
}

/// The IDs of the pages of [`walk`].
async fn walk_ids(router: &Router, query: &str) -> Vec<Vec<String>> {
    walk(router, query)
        .await
        .into_iter()
        .map(|(ids, _)| ids)
        .collect()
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

/// The objects of `ids` (all of `ten_a`'s sources, by ID): each source's
/// single read, and that body's length as sent, which is the source's
/// element in a page.
async fn objects(router: &Router, ids: &[String]) -> Vec<(Value, usize)> {
    let mut objects = Vec::new();
    for id in ids {
        let one = get(router, Some(KEY_TRUST), &source_uri("ten_a", id)).await;
        assert_eq!(one.status, StatusCode::OK, "{id}");
        objects.push((one.body, one.body_len));
    }
    objects
}

/// The length of the page body of the sources `start..end` of `ids` whose
/// elements are `lens` long: the envelope, the elements, the commas and
/// `next`, the last ID when a source follows (no ID here holds a character
/// JSON escapes), else `null`.
fn body_len(ids: &[String], lens: &[usize], (start, end): (usize, usize)) -> usize {
    let next = if end < ids.len() {
        ids[end - 1].len() + 2
    } else {
        "null".len()
    };
    ENVELOPE + lens[start..end].iter().sum::<usize>() + (end - start - 1) + next
}

/// The pages the read answers for `ids` (all of `ten_a`'s sources, by ID)
/// with `limit`, following `next` from the first: each page fetches the
/// leading sources (at most `limit`) while their `estimates` sum to at
/// most the budget, at least one, then leaves out its trailing sources
/// while its body as written passes the budget ([`body_len`]), at least
/// one. Also how many pages left out a fetched source.
fn model(
    ids: &[String],
    estimates: &[i64],
    lens: &[usize],
    limit: usize,
) -> (Vec<Vec<String>>, usize) {
    let (mut pages, mut trims, mut start) = (Vec::new(), 0, 0);
    while start < ids.len() {
        let (mut end, mut total) = (start, 0);
        while end < ids.len() && end - start < limit {
            total += usize::try_from(estimates[end]).unwrap();
            if end > start && total > BUDGET {
                break;
            }
            end += 1;
        }
        let fetched = end;
        while end - start > 1 && body_len(ids, lens, (start, end)) > BUDGET {
            end -= 1;
        }
        trims += usize::from(end < fetched);
        pages.push(ids[start..end].to_vec());
        start = end;
    }
    (pages, trims)
}

/// Creates the source of the create body `text` with the gate off, but with
/// the empty `proof_bounds`, the only bounds a `kubernetes_token_review`
/// source's write takes (IR-153), then stores the body's `proof_bounds` by
/// raw SQL, the revision one more, as the service once stored a create's:
/// each number as `serde_json` reads it, written back as it writes it.
/// Returns the source's ID.
async fn created_with_bounds(router: &Router, pool: &PgPool, text: &str) -> String {
    let mut body: Value = serde_json::from_str(text).unwrap();
    let bounds = std::mem::replace(&mut body["proof_bounds"], json!({}));
    let answer = send(
        router,
        Some(KEY_TRUST),
        Method::POST,
        SOURCES_A,
        &body.to_string(),
    )
    .await;
    let id = id_of(&applied(&answer, StatusCode::CREATED));
    sqlx::query(
        "UPDATE trust_source SET proof_bounds = $2::jsonb, revision = revision + 1 WHERE id = $1",
    )
    .bind(&id)
    .bind(bounds.to_string())
    .execute(pool)
    .await
    .unwrap();
    id
}

/// The create body of the largest `kubernetes_token_review` source a create
/// could once write, named after `n`, as JSON text of at most 64 KiB (the
/// write's bound): its five free strings at their database bound of 2048
/// bytes, each of a character JSON escapes (`"` or `\`, two bytes on the
/// wire), and `proof_bounds` an array of `1e15` up to the bound, each of
/// which the service stores and answers as `1000000000000000.0` (18 bytes
/// for 4), so the source's object is about three times its create body.
/// A create now takes no such bounds: [`created_with_bounds`] stores them.
fn largest_create(n: usize) -> String {
    let mut body = k8s("x");
    body["name"] = json!(format!("{}{n:04}", "\"".repeat(2044)));
    body["exact_issuer"] = json!("\\".repeat(2048));
    body["ca_bundle_ref"] = json!("\"".repeat(2048));
    body["ca_fingerprint"] = json!("\\".repeat(2048));
    body["reviewer_credential_ref"] = json!("\"".repeat(2048));
    body["proof_bounds"] = json!({"p": []});
    let text = body.to_string();
    let room = 65_536 - text.len();
    let numbers = vec!["1e15"; (room + 1) / 5].join(",");
    let text = text.replacen(r#""p":[]"#, &format!(r#""p":[{numbers}]"#), 1);
    assert!(
        text.len() <= 65_536 && text.len() > 65_536 - 5,
        "{}",
        text.len()
    );
    text
}

/// Walks the list of `ten_a` with each of `limits` and checks every page
/// against [`model`]: each page body, as sent, is at most 1 MiB (each of
/// these pages holds more than one source) and is exactly as long as the
/// model writes it, the pages are the model's, and the walk lists every
/// source once, by ID. Returns how many pages of the default `limit`
/// left out a fetched source.
async fn check_walks(router: &Router, pool: &PgPool, ids: &[String], limits: &[usize]) -> usize {
    let estimates = measured(pool, ids).await;
    let lens: Vec<usize> = (objects(router, ids).await)
        .into_iter()
        .map(|(_, len)| len)
        .collect();
    let mut default_trims = 0;
    for &limit in limits {
        let (expected, trims) = model(ids, &estimates, &lens, limit);
        if limit == usize::try_from(DEFAULT_PAGE_SIZE).unwrap() {
            default_trims = trims;
        }
        let pages = walk(router, &format!("limit={limit}&")).await;
        let mut start = 0;
        for (listed, len) in &pages {
            assert!(*len <= BUDGET, "{limit}: {len}");
            let end = start + listed.len();
            assert_eq!(*len, body_len(ids, &lens, (start, end)), "{limit}");
            start = end;
        }
        let pages: Vec<Vec<String>> = pages.into_iter().map(|(ids, _)| ids).collect();
        assert_eq!(pages, expected, "{limit}");
        assert_eq!(pages.concat(), ids, "{limit}");
    }
    default_trims
}

/// Each page body of the list, as sent, is at most 1 MiB, with the
/// largest sources a create could once write ([`largest_create`], their
/// bounds stored by [`created_with_bounds`]): twelve of
/// them, each object about 190 KB (twelve make over 2 MiB, so no `limit`
/// alone keeps a page within 1 MiB), are listed in the pages the budget
/// cuts (with any `limit` from 500 down), following `next` until it is
/// `null`, every source once, by ID, each whole, each page exactly the
/// [`model`]'s.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn each_page_body_of_the_sources_read_is_at_most_1_mib() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    let mut ids = Vec::new();
    for n in 0..12 {
        ids.push(created_with_bounds(&router, &pool, &largest_create(n)).await);
    }
    let mut total = 0;
    for (id, (object, len)) in ids.iter().zip(objects(&router, &ids).await) {
        assert!(len > 150_000, "{id}: {len}");
        assert_eq!(object["proof_bounds"]["p"][0].as_f64(), Some(1e15));
        assert_eq!(object["name"].as_str().unwrap().len(), 2048);
        total += len;
    }
    assert!(total > 2 * BUDGET, "{total}");
    check_walks(&router, &pool, &ids, &[100, 500, 6]).await;
    assert!(walk_ids(&router, "").await.len() >= 3);
    db.drop([pool]).await;
}

/// The create body of a `kubernetes_token_review` source named after `n`,
/// as JSON text of at most 64 KiB (the write's bound), whose
/// `proof_bounds` is an array of integers just beyond the 64-bit ones,
/// alternately `18446744073709551616` (`u64::MAX` + 1) and
/// `-9223372036854775809` (`i64::MIN` - 1), for [`created_with_bounds`].
/// It reads each as an `f64`, as a create once did, so PostgreSQL stores
/// `18446744073709552000` and
/// `-9223372036854776000` (20 bytes, and a space after each comma) and the
/// service answers `1.8446744073709552e+19` and `-9.223372036854776e+18`
/// (22 bytes): each object is longer than PostgreSQL's estimate of it.
fn beyond_64_bit_create(n: usize) -> String {
    let mut body = k8s(&format!("big-{n:02}"));
    body["proof_bounds"] = json!({"p": []});
    let text = body.to_string();
    let room = 65_536 - text.len();
    let numbers: Vec<&str> = (0..(room + 1) / 21)
        .map(|index| {
            if index % 2 == 0 {
                "18446744073709551616"
            } else {
                "-9223372036854775809"
            }
        })
        .collect();
    let text = text.replacen(r#""p":[]"#, &format!(r#""p":[{}]"#, numbers.join(",")), 1);
    assert!(
        text.len() <= 65_536 && text.len() > 65_536 - 21,
        "{}",
        text.len()
    );
    text
}

/// PostgreSQL's estimate bounds what a page fetches, and so what it holds,
/// even where the bytes would fit more: twelve sources whose
/// `proof_bounds` is an array of `1` up to a 64 KiB create body (stored by
/// [`created_with_bounds`]; PostgreSQL
/// writes `1, ` where the page writes `1,`, so each estimate is about one
/// and a half times its object) are listed in pages the estimate cuts
/// (exactly the [`model`]'s), the first with `next` although its body
/// leaves room for the next source.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_estimate_bounds_what_a_page_fetches() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    let mut ids = Vec::new();
    for n in 0..12 {
        let mut body = uploaded(&format!("ones-{n:02}"), "ks_1");
        body["proof_bounds"] = json!({"p": []});
        let text = body.to_string();
        let ones = vec!["1"; (65_536 - text.len()) / 2].join(",");
        let text = text.replacen(r#""p":[]"#, &format!(r#""p":[{ones}]"#), 1);
        ids.push(created_with_bounds(&router, &pool, &text).await);
    }
    check_walks(&router, &pool, &ids, &[100, 500]).await;
    let lens: Vec<usize> = (objects(&router, &ids).await)
        .into_iter()
        .map(|(_, len)| len)
        .collect();
    let answer = get(&router, Some(KEY_TRUST), SOURCES_A).await;
    let (sources, next) = page(&answer);
    let taken = sources.len();
    assert!(taken > 1 && taken < ids.len(), "{taken}");
    assert_eq!(next, json!(ids[taken - 1]));
    // The bytes alone would fit one more source.
    assert!(body_len(&ids, &lens, (0, taken + 1)) <= BUDGET);
    db.drop([pool]).await;
}

/// A number stored beyond the 64-bit integers, as a create once wrote it,
/// reads back longer
/// than PostgreSQL writes it, so PostgreSQL's estimate of a source is no
/// bound of its object (the estimate only bounds what the read fetches):
/// twenty sources of [`beyond_64_bit_create`], each object about 3,000
/// bytes longer than its estimate, still make pages whose bodies, as sent,
/// are at most 1 MiB. The read leaves out the trailing sources its estimate
/// fetched but the body does not fit, so a page ends with `next` before
/// one it fetched, and the walk by `next` lists every source once, by ID,
/// with any `limit`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn numbers_beyond_64_bits_keep_each_page_body_within_1_mib() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    let mut ids = Vec::new();
    for n in 0..20 {
        ids.push(created_with_bounds(&router, &pool, &beyond_64_bit_create(n)).await);
    }
    let estimates = measured(&pool, &ids).await;
    for ((id, (object, len)), estimate) in
        ids.iter().zip(objects(&router, &ids).await).zip(estimates)
    {
        let numbers = object["proof_bounds"]["p"].as_array().unwrap();
        assert!(numbers.len() > 3_000, "{id}");
        assert_eq!(numbers[0].as_f64(), Some(2f64.powi(64)));
        assert_eq!(numbers[1].as_f64(), Some(-(2f64.powi(63))));
        let text = serde_json::to_string(&numbers[..2]).unwrap();
        assert_eq!(text, "[1.8446744073709552e+19,-9.223372036854776e+18]");
        // The object is longer than PostgreSQL's estimate, by about a byte
        // a number.
        let over = i64::try_from(len).unwrap() - estimate;
        assert!(over > 2_500, "{id}: {len} {estimate}");
    }
    let trims = check_walks(&router, &pool, &ids, &[100, 500, 15, 7]).await;
    assert!(trims > 0, "no page left out a fetched source");
    // The first page: fetched by its estimate, cut by its bytes.
    let (sources, next) = page(&get(&router, Some(KEY_TRUST), SOURCES_A).await);
    assert!(sources.len() > 1 && sources.len() < ids.len());
    assert_eq!(next, json!(id_of(sources.last().unwrap())));
    // The last fifteen: the estimate fetches them all, the last one
    // included (nothing follows it), and the bytes leave out at least one,
    // so `next` is the page's own last ID.
    let estimates = measured(&pool, &ids).await;
    let fetched: i64 = estimates[5..].iter().sum();
    assert!(usize::try_from(fetched).unwrap() <= BUDGET, "{fetched}");
    let uri = format!("{SOURCES_A}?after={}", ids[4]);
    let answer = get(&router, Some(KEY_TRUST), &uri).await;
    assert!(answer.body_len <= BUDGET, "{}", answer.body_len);
    let (sources, next) = page(&answer);
    let listed: Vec<String> = sources.iter().map(id_of).collect();
    assert!(listed.len() > 1 && listed.len() < 15, "{}", listed.len());
    assert_eq!(listed, ids[5..5 + listed.len()]);
    assert_eq!(next, json!(listed.last().unwrap()));
    db.drop([pool]).await;
}

/// Inserts, with plain SQL, an `uploaded_jwks` source `id` of `tenant` on
/// `keyset`, named `name`, whose `proof_bounds` is `{"pad": "x…x"}` with a
/// pad of `pad` bytes (the service's 64 KiB body cannot write one larger).
async fn insert_padded(
    pool: &PgPool,
    (tenant, keyset): (&str, &str),
    id: &str,
    name: &str,
    pad: i64,
) {
    sqlx::query(
        "INSERT INTO trust_source (id, tenant_id, name, kind, exact_issuer, jwks_keyset_id, \
           audiences, algorithms, proof_bounds, assertion_profile, replay_mode, status) \
         VALUES ($1, $2, $3, 'uploaded_jwks', 'https://issuer.example', $4, '[\"a\"]', \
           '[\"ES256\"]', jsonb_build_object('pad', repeat('x', $5)), 'reusable_jwt', \
           'reusable', 'enabled')",
    )
    .bind(id)
    .bind(tenant)
    .bind(name)
    .bind(keyset)
    .bind(i32::try_from(pad).unwrap())
    .execute(pool)
    .await
    .unwrap();
}

/// The budget is inclusive and counts the page body as sent: the envelope,
/// each source's object, the commas and `next`. Five sources written with
/// plain SQL (a pad no 64 KiB body can write): the first two make a body of
/// exactly 1 MiB, `next` included, and share a page; the third is one
/// byte larger, so it and the fourth make one byte more and the third is
/// alone (its `next` its own ID); the fourth and the small fifth, the last
/// (`next` `null`, 4 bytes, so 5 bytes less than with an ID), share the
/// last page. PostgreSQL's estimate fetches both sources of the first two
/// pages, so the bytes cut them. A source whose size alone passes the
/// budget (2 MiB of `proof_bounds`) is listed alone, with `next` while one
/// follows it and `null` when it is the last, a page body over 1 MiB only
/// then; a small source before it ends its page there, a short page that
/// is not the last.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_page_holds_exactly_its_budget_but_always_its_first_source() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let ids: Vec<String> = ["tsrc_r1", "tsrc_r2", "tsrc_r3", "tsrc_r4", "tsrc_r5"]
        .map(str::to_owned)
        .into();
    // The object of a source of these ID and name lengths without its pad
    // (each pad byte one more).
    insert_padded(&pool, ("ten_a", "ks_1"), "tsrc_r5", "r5", 0).await;
    let base = objects(&router, &ids[4..]).await[0].1;
    // Two elements, a comma and `"tsrc_r2"` (9 bytes) in the envelope.
    let half = (BUDGET - ENVELOPE - 1 - 9) / 2;
    assert_eq!(2 * half + ENVELOPE + 1 + 9, BUDGET);
    let pad = i64::try_from(half - base).unwrap();
    for (id, pad) in ids[..4].iter().zip([pad, pad, pad + 1, pad]) {
        insert_padded(&pool, ("ten_a", "ks_1"), id, &id[5..], pad).await;
    }
    let lens: Vec<usize> = (objects(&router, &ids).await)
        .into_iter()
        .map(|(_, len)| len)
        .collect();
    assert_eq!(lens, [half, half, half + 1, half, base]);
    assert_eq!(body_len(&ids, &lens, (0, 2)), BUDGET);
    assert_eq!(body_len(&ids, &lens, (2, 4)), BUDGET + 1);
    assert_eq!(
        body_len(&ids, &lens, (3, 5)),
        half + base + ENVELOPE + 1 + 4
    );
    // PostgreSQL's estimate fetches each pair: the bytes cut the pages.
    let estimates = measured(&pool, &ids).await;
    let fetch = |at: usize| usize::try_from(estimates[at] + estimates[at + 1]).unwrap();
    assert!(fetch(0) <= BUDGET && fetch(2) <= BUDGET, "{estimates:?}");

    for query in ["", "limit=2&", "limit=500&"] {
        let pages = walk(&router, query).await;
        let lens: Vec<usize> = pages.iter().map(|(_, len)| *len).collect();
        assert_eq!(lens[..2], [BUDGET, half + 1 + ENVELOPE + 9], "{query}");
        let pages: Vec<Vec<String>> = pages.into_iter().map(|(ids, _)| ids).collect();
        assert_eq!(pages, cut(&ids, &[2, 3, 5]), "{query}");
    }
    assert_eq!(
        walk_ids(&router, "limit=1&").await,
        cut(&ids, &[1, 2, 3, 4, 5])
    );
    for (query, expected, next) in [
        ("", &ids[..2], json!("tsrc_r2")),
        ("?after=tsrc_r2", &ids[2..3], json!("tsrc_r3")),
        ("?after=tsrc_r3", &ids[3..], Value::Null),
    ] {
        let uri = format!("{SOURCES_A}{query}");
        let (sources, got) = page(&get(&router, Some(KEY_TRUST), &uri).await);
        assert_eq!(sources.iter().map(id_of).collect::<Vec<_>>(), expected);
        assert_eq!(got, next, "{query}");
    }

    // A source over the budget alone, then two small ones, then another
    // large one (IDs after the others).
    let large = 2 * 1_048_576;
    let more: Vec<String> = ["tsrc_x1", "tsrc_x2", "tsrc_x3", "tsrc_x4"]
        .map(str::to_owned)
        .into();
    for (id, pad) in more.iter().zip([large, 1024, 1024, large]) {
        insert_padded(&pool, ("ten_a", "ks_1"), id, &id[5..], pad).await;
    }
    let pages = walk_after(&router, "", "after=tsrc_r5".to_owned()).await;
    let lens: Vec<bool> = pages.iter().map(|(_, len)| *len > BUDGET).collect();
    assert_eq!(lens, [true, false, true]);
    let pages: Vec<Vec<String>> = pages.into_iter().map(|(ids, _)| ids).collect();
    assert_eq!(pages, cut(&more, &[1, 3, 4]));
    for (query, expected, next) in [
        ("after=tsrc_r5", &more[..1], json!("tsrc_x1")),
        ("after=tsrc_x1", &more[1..3], json!("tsrc_x3")),
        ("after=tsrc_x2", &more[2..3], json!("tsrc_x3")),
        ("after=tsrc_x3", &more[3..], Value::Null),
    ] {
        let uri = format!("{SOURCES_A}?{query}");
        let (sources, got) = page(&get(&router, Some(KEY_TRUST), &uri).await);
        assert_eq!(
            sources.iter().map(id_of).collect::<Vec<_>>(),
            expected,
            "{query}"
        );
        assert_eq!(got, next, "{query}");
    }
    let one = read_one(&router, KEY_TRUST, &source_uri("ten_a", "tsrc_x1")).await;
    let pad = one["proof_bounds"]["pad"].as_str().unwrap();
    assert_eq!(pad.len(), usize::try_from(large).unwrap());
    db.drop([pool]).await;
}

/// Bounds whose answer is longer than PostgreSQL's text of them though it
/// clamps them: a number beyond `f64` range of each sign (a `numeric` of
/// 401 and 1,000 digits PostgreSQL writes whole, each answered as the 23
/// or 24 bytes of the largest finite `f64`), then 3,000 integers just
/// beyond the 64-bit ones, each of which PostgreSQL writes as
/// `18446744073709551616, ` (22 bytes) and the answer as
/// `1.8446744073709552e+19,` (23 bytes).
fn clamped_bounds() -> String {
    format!(
        "{{\"huge\": 1e400, \"neg\": -1e999, \"p\": [{}]}}",
        vec!["18446744073709551616"; 3_000].join(", ")
    )
}

/// Sets the pad of the source `id` of [`insert_padded`] to `pad` bytes, by
/// plain SQL, the revision one more.
async fn set_pad(pool: &PgPool, id: &str, pad: usize) {
    sqlx::query(
        "UPDATE trust_source SET proof_bounds = jsonb_build_object('pad', repeat('x', $2)), \
         revision = revision + 1 WHERE id = $1",
    )
    .bind(id)
    .bind(i32::try_from(pad).unwrap())
    .execute(pool)
    .await
    .unwrap();
}

/// A page measures a source of clamped bounds as it writes it, clamped:
/// two such sources ([`clamped_bounds`], each object longer than
/// PostgreSQL's estimate of it, so the estimate fetches what the bytes
/// cannot hold) and two padded ones (plain SQL). The first pair's body,
/// `next` included, is exactly 1 MiB and shares a page; the second pair's,
/// with `next` `null`, is one byte more, so its clamped source is listed
/// alone (`next` its own ID) and the last page holds the other. Each page
/// body, as sent, is exactly the sum of its sources' single reads, the
/// envelope, the commas and `next`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_page_measures_clamped_bounds_as_it_writes_them() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let ids: Vec<String> = ["tsrc_k1", "tsrc_k2", "tsrc_k3", "tsrc_k4"]
        .map(str::to_owned)
        .into();
    let clamped = clamped_bounds();
    for id in [&ids[0], &ids[2]] {
        insert_bounds(&pool, id, &clamped).await;
    }
    for id in [&ids[1], &ids[3]] {
        insert_padded(&pool, ("ten_a", "ks_1"), id, &id[5..], 0).await;
    }
    let lens: Vec<usize> = (objects(&router, &ids).await)
        .into_iter()
        .map(|(_, len)| len)
        .collect();
    // The padded sources at revision 2 (one byte as 1), one pad byte a
    // byte more.
    let first = BUDGET - ENVELOPE - 1 - 9 - lens[0];
    let second = BUDGET + 1 - ENVELOPE - 1 - 4 - lens[2];
    set_pad(&pool, &ids[1], first - lens[1]).await;
    set_pad(&pool, &ids[3], second - lens[3]).await;

    let answered = objects(&router, &ids).await;
    let lens: Vec<usize> = answered.iter().map(|(_, len)| *len).collect();
    assert_eq!(lens[1], first);
    assert_eq!(lens[3], second);
    assert_eq!(body_len(&ids, &lens, (0, 2)), BUDGET);
    assert_eq!(body_len(&ids, &lens, (2, 4)), BUDGET + 1);
    // Each clamped source is answered clamped, and longer than its
    // estimate, so its stored text measures shorter than it writes.
    let max = f64::MAX;
    let estimates = measured(&pool, &ids).await;
    for at in [0, 2] {
        let bounds = &answered[at].0["proof_bounds"];
        assert_eq!(
            (&bounds["huge"], &bounds["neg"]),
            (&json!(max), &json!(-max))
        );
        assert_eq!(bounds["p"].as_array().unwrap().len(), 3_000);
        assert_eq!(bounds["p"][0].as_f64(), Some(2f64.powi(64)));
        let over = i64::try_from(lens[at]).unwrap() - estimates[at];
        assert!(over > 1_500, "{}: {} {}", ids[at], lens[at], estimates[at]);
    }
    // The estimate fetches each pair whole: only the bytes cut the second.
    let fetch = |at: usize| usize::try_from(estimates[at] + estimates[at + 1]).unwrap();
    assert!(fetch(0) <= BUDGET && fetch(2) <= BUDGET, "{estimates:?}");

    for query in ["", "limit=2&", "limit=500&"] {
        let pages = walk(&router, query).await;
        let sent: Vec<usize> = pages.iter().map(|(_, len)| *len).collect();
        assert_eq!(
            sent,
            [
                BUDGET,
                body_len(&ids, &lens, (2, 3)),
                body_len(&ids, &lens, (3, 4))
            ],
            "{query}"
        );
        let pages: Vec<Vec<String>> = pages.into_iter().map(|(ids, _)| ids).collect();
        assert_eq!(pages, cut(&ids, &[2, 3, 4]), "{query}");
    }
    let uri = format!("{SOURCES_A}?after=tsrc_k2");
    let (sources, next) = page(&get(&router, Some(KEY_TRUST), &uri).await);
    assert_eq!(sources, [answered[2].0.clone()]);
    assert_eq!(next, json!("tsrc_k3"));
    db.drop([pool]).await;
}

/// The routes the reads are served on: the write routes' own paths.
#[test]
fn the_reads_are_on_the_write_paths() {
    assert_eq!(TRUST_SOURCES, "/admin/v1/tenants/{tenant}/trust-sources");
    assert_eq!(
        TRUST_SOURCE,
        "/admin/v1/tenants/{tenant}/trust-sources/{source}"
    );
    assert_eq!(SOURCES_A, TRUST_SOURCES.replace("{tenant}", "ten_a"));
}
