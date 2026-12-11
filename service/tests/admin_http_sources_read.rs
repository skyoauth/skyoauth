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
//! source follows; a page body is at most 1 MiB but for a single larger
//! source; and no read writes anything or needs a write privilege.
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

/// The page budget (public-api, the trust-sources row): 1 MiB, also the
/// most a page body holds, but for a single source larger than that.
const BUDGET: i64 = 1_048_576;

/// The bytes the budget counts for each source besides its measured size
/// ([`measured`]).
const ROW: i64 = 64;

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
        "proof_bounds": {"max_ttl_s": 600, "skew": 1.5},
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
    body["proof_bounds"] = json!({"max_ttl_s": 300, "nested": {"a": [1, 2.5, "x"]}});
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
        json!({"max_ttl_s": 300, "nested": {"a": [1, 2.5, "x"]}})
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

/// The list pages by ID with the lists' query: `limit` (default 100,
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
        let mut body = uploaded(&format!("source-{n}"), "ks_1");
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
// The page budget

/// The size the page budget counts for each source of `ids`, by ID: the
/// length in bytes of its row as PostgreSQL writes it as JSON plus that of
/// its ID as a JSON string (read from the database).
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

/// The create body of the largest `kubernetes_token_review` source the
/// service accepts, named after `n`, as JSON text of at most 64 KiB (the
/// write's bound): its five free strings at their database bound of 2048
/// bytes, each of a character JSON escapes (`"` or `\`, two bytes on the
/// wire), and `proof_bounds` an array of `1e15` up to the bound, each of
/// which the service stores and answers as `1000000000000000.0` (18 bytes
/// for 4), so the source's object is about three times its create body.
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

/// Each page body of the list, as sent, is at most 1 MiB, with the
/// largest sources the service accepts ([`largest_create`]): twelve of
/// them, each object about 190 KB (twelve make over 2 MiB, so no `limit`
/// alone keeps a page within 1 MiB), are listed in pages the budget cuts
/// (with any `limit` from 500 down), following `next` until it is `null`,
/// every source once, by ID, each whole. The budget's count of each source
/// is never less than its object's bytes (its single read's body), and a
/// page stops exactly before the source that would take that count past
/// 1 MiB.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn each_page_body_of_the_sources_read_is_at_most_1_mib() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, false, false).await;
    let mut ids = Vec::new();
    for n in 0..12 {
        let answer = send(
            &router,
            Some(KEY_TRUST),
            Method::POST,
            SOURCES_A,
            &largest_create(n),
        )
        .await;
        ids.push(id_of(&applied(&answer, StatusCode::CREATED)));
    }
    let sizes = measured(&pool, &ids).await;
    let mut objects = 0;
    for (id, size) in ids.iter().zip(&sizes) {
        let one = get(&router, Some(KEY_TRUST), &source_uri("ten_a", id)).await;
        assert_eq!(one.status, StatusCode::OK);
        assert!(one.body_len > 150_000, "{id}: {}", one.body_len);
        assert!(
            i64::try_from(one.body_len).unwrap() <= *size,
            "{id}: {} > {size}",
            one.body_len
        );
        assert_eq!(one.body["proof_bounds"]["p"][0].as_f64(), Some(1e15));
        assert_eq!(one.body["name"].as_str().unwrap().len(), 2048);
        objects += one.body_len;
    }
    assert!(objects > 2 * 1_048_576, "{objects}");
    // The pages the budget cuts: each page while its count fits.
    let mut ends = Vec::new();
    let mut total = 0;
    for (index, size) in sizes.iter().enumerate() {
        if total > 0 && total + size + ROW > BUDGET {
            ends.push(index);
            total = 0;
        }
        total += size + ROW;
    }
    ends.push(ids.len());
    assert!(ends.len() >= 3, "{ends:?}");
    let expected = cut(&ids, &ends);

    for query in ["", "limit=500&", "limit=6&"] {
        let pages = walk(&router, query).await;
        for (_, len) in &pages {
            assert!(*len <= 1_048_576, "{query}: {len}");
        }
        let pages: Vec<Vec<String>> = pages.into_iter().map(|(ids, _)| ids).collect();
        assert_eq!(pages, expected, "{query}");
        assert_eq!(pages.concat(), ids, "{query}");
    }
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

/// The budget is inclusive and counts 64 bytes for each source besides its
/// measured size: two sources counted at exactly half of 1 MiB each, the
/// 64 bytes included, share a page (`next` set, since one follows); a
/// source one byte larger does not share a page with the next. Each page
/// body is at most 1 MiB. A source whose size alone passes the budget (2
/// MiB of `proof_bounds`, written with plain SQL) is listed alone, with
/// `next` while one follows it and `null` when it is the last, a page body
/// over 1 MiB only then; a small source before it ends its page there, a
/// short page that is not the last.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_page_holds_exactly_its_budget_but_always_its_first_source() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    // The size of a source of these IDs and names without its pad, from a
    // source of `ten_b` of the same lengths (each pad byte one more).
    insert_padded(&pool, ("ten_b", "ks_b"), "tsrc_p0", "p0", 0).await;
    let base = measured(&pool, &["tsrc_p0".to_owned()]).await[0];
    let half = BUDGET / 2 - ROW - base;
    let ids: Vec<String> = ["tsrc_r1", "tsrc_r2", "tsrc_r3", "tsrc_r4"]
        .map(str::to_owned)
        .into();
    for (id, pad) in ids.iter().zip([half, half, half + 1, half]) {
        insert_padded(&pool, ("ten_a", "ks_1"), id, &id[5..], pad).await;
    }
    let sizes = measured(&pool, &ids).await;
    assert_eq!(
        sizes,
        [
            BUDGET / 2 - ROW,
            BUDGET / 2 - ROW,
            BUDGET / 2 - ROW + 1,
            BUDGET / 2 - ROW
        ]
    );
    assert_eq!(sizes[0] + sizes[1] + 2 * ROW, BUDGET);

    for query in ["", "limit=2&", "limit=500&"] {
        let pages = walk(&router, query).await;
        let lens: Vec<usize> = pages.iter().map(|(_, len)| *len).collect();
        assert!(
            lens.iter().all(|len| *len <= 1_048_576),
            "{query}: {lens:?}"
        );
        assert!(lens[0] > 1_048_576 - 4096, "{query}: {lens:?}");
        let pages: Vec<Vec<String>> = pages.into_iter().map(|(ids, _)| ids).collect();
        assert_eq!(pages, cut(&ids, &[2, 3, 4]), "{query}");
    }
    assert_eq!(
        walk_ids(&router, "limit=1&").await,
        cut(&ids, &[1, 2, 3, 4])
    );
    let (sources, next) = page(&get(&router, Some(KEY_TRUST), SOURCES_A).await);
    assert_eq!(sources.iter().map(id_of).collect::<Vec<_>>(), &ids[..2]);
    assert_eq!(next, json!("tsrc_r2"));
    let pad = sources[0]["proof_bounds"]["pad"].as_str().unwrap();
    assert_eq!(i64::try_from(pad.len()).unwrap(), half);

    // A source over the budget alone, then two small ones, then another
    // large one (IDs after the others).
    let large = 2 * 1_048_576;
    let more: Vec<String> = ["tsrc_x1", "tsrc_x2", "tsrc_x3", "tsrc_x4"]
        .map(str::to_owned)
        .into();
    for (id, pad) in more.iter().zip([large, 1024, 1024, large]) {
        insert_padded(&pool, ("ten_a", "ks_1"), id, &id[5..], pad).await;
    }
    let pages = walk_after(&router, "", "after=tsrc_r4".to_owned()).await;
    let lens: Vec<bool> = pages.iter().map(|(_, len)| *len > 1_048_576).collect();
    assert_eq!(lens, [true, false, true]);
    let pages: Vec<Vec<String>> = pages.into_iter().map(|(ids, _)| ids).collect();
    assert_eq!(pages, cut(&more, &[1, 3, 4]));
    for (query, expected, next) in [
        ("after=tsrc_r4", &more[..1], json!("tsrc_x1")),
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
