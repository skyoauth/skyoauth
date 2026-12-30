//! The trust source routes of the admin router (S4-2) on a real database,
//! driven with `tower::ServiceExt::oneshot` through the tests' fake
//! acceptor (`admin_http::test_support::with_admin_peer`): the create,
//! pending under the gate (202) and applied when the gate allows it (201),
//! with the tenant from the path and never from the body, and a
//! TokenReview source's `cluster_id` generated (two tenants enrol one
//! physical cluster each under its own); the update with
//! the fifteen mutable members and `expected_revision`, classified by the
//! server (Q2): a disable-only update applied at once without the
//! acknowledgement whatever the gate, any other update gated as a create;
//! the short disable (`{"status":"disabled","expected_revision":n}`, the
//! disable-only update of the stored members) and its refusals;
//! the acknowledgement (422), a malformed body, a destination that is not
//! canonical, an unknown algorithm name and a refused `CHECK` (400), a
//! destination with no enabled egress entry, a name already used and a
//! keyset the tenant does not hold (409), a moved revision
//! (409; at the approve, a moved revision and a name taken since the
//! request are 409 `not_approvable`), another tenant, an unknown tenant and a caller without the role
//! (403), an unknown source or another tenant's (404), a member of another
//! kind and any other `CHECK` of the caller's own values (400 in every gate
//! mode, nothing queued), each refusal writing nothing; the peer before the body (401); the signature
//! algorithm policy's refusals (400 at the request, 409 `not_approvable` at
//! the approve) and its unreadable row (503, a disable-only update still
//! applied); a replayed create (409) and a lost one found among the
//! requester's open operations; a disabled tenant (409 `tenant_disabled`
//! for a create and a widening update, at the request and at the approve,
//! the disable-only updates still applied, cancel and reject allowed); and
//! the audit chain intact after the writes.
//!
//! The operators, tenants, keysets, egress entries and policy row are
//! seeded with plain SQL; every source comes from the routes.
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
    body::{Body, Bytes, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use common::TestDb;
use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::{
        AdminState, admin_router,
        test_support::{with_admin_peer, with_admin_peer_anchored},
    },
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

/// `ten_a`'s `trust_admin`.
const KEY_TRUST: &str = "spki-sha256:trust";
/// `ten_a`'s `trust_admin` who is also an instance `security_admin`: the
/// one actor of `single_actor_mode`.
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

/// The destinations of the seeded egress entries: two enabled discovery
/// entries, a disabled one, and an enabled TokenReview entry.
const DISCOVERY: &str = "https://issuer.example/.well-known/openid-configuration";
const DISCOVERY_2: &str = "https://issuer2.example/.well-known/openid-configuration";
const DISCOVERY_OFF: &str = "https://off.example/.well-known/openid-configuration";
const TOKEN_REVIEW: &str = "https://k8s.example:6443/apis/authentication.k8s.io/v1/tokenreviews";
/// Listed by no entry.
const DISCOVERY_UNLISTED: &str = "https://unlisted.example/.well-known/openid-configuration";

const SOURCES_A: &str = "/admin/v1/tenants/ten_a/trust-sources";
const SOURCES_B: &str = "/admin/v1/tenants/ten_b/trust-sources";
const OP_A: &str = "/admin/v1/tenants/ten_a/operations";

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
/// of the `DISCOVERY*` and `TOKEN_REVIEW` constants, and the operators of
/// the `KEY_*` constants, each with one credential.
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
    for (id, purpose, destination, status) in [
        ("egr_disc", "oidc_discovery", DISCOVERY, "enabled"),
        ("egr_disc_2", "oidc_discovery", DISCOVERY_2, "enabled"),
        ("egr_disc_off", "oidc_discovery", DISCOVERY_OFF, "disabled"),
        ("egr_tr", "token_review", TOKEN_REVIEW, "enabled"),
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

/// A response: its status, `Retry-After` and JSON body, with its headers
/// and body bytes as received.
#[derive(Debug)]
struct Answer {
    status: StatusCode,
    retry_after: Option<String>,
    body: Value,
    headers: HeaderMap,
    bytes: Bytes,
}

impl Answer {
    /// The response as received: its status, every header and the body's
    /// bytes, so two answers compare equal only when no byte differs. The
    /// router adds no header that varies from one answer to the next; a
    /// header that does (a request ID, say) must be left out here.
    fn raw(&self) -> (StatusCode, HeaderMap, Bytes) {
        (self.status, self.headers.clone(), self.bytes.clone())
    }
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
    let status = response.status();
    let retry_after = (response.headers().get(header::RETRY_AFTER))
        .map(|value| value.to_str().unwrap().to_owned());
    // Only a 503 may ask for a retry.
    assert!(status == StatusCode::SERVICE_UNAVAILABLE || retry_after.is_none());
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    Answer {
        status,
        retry_after,
        body: serde_json::from_slice(&bytes).unwrap(),
        headers,
        bytes,
    }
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

/// `body` with `name` set to `value` (`Value::Null` is kept as `null`).
fn with(mut body: Value, name: &str, value: Value) -> Value {
    body[name] = value;
    body
}

/// `body` without `name`.
fn without(mut body: Value, name: &str) -> Value {
    body.as_object_mut().unwrap().remove(name);
    body
}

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

/// The update body that echoes `object` (a source as a write answers it):
/// its fifteen mutable members and its revision as `expected_revision`, no
/// acknowledgement.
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

/// What the writes changed: the operation rows, the audit events and the
/// trust sources.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in [
        "SELECT id || ':' || outcome || ':' || revision FROM administrative_operation ORDER BY id",
        "SELECT id || ':' || action || ':' || outcome FROM audit_event ORDER BY id",
        "SELECT id || ':' || tenant_id || ':' || name || ':' || status || ':' || revision \
           || ':' || coalesce(discovery_url, '-') || ':' || coalesce(algorithms::text, '-') \
           FROM trust_source ORDER BY id",
    ] {
        let found: Vec<String> = sqlx::query_scalar(statement).fetch_all(pool).await.unwrap();
        rows.push(statement.to_owned());
        rows.extend(found);
    }
    rows
}

/// The last audit event: its ID, actor, action, object and outcome.
async fn last_event(pool: &PgPool) -> (String, String, String, String, String) {
    sqlx::query_as(
        "SELECT id, actor, action, object_id, outcome FROM audit_event \
         ORDER BY sequence DESC LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The stored tenant, name, status and revision of the source `id`.
async fn stored(pool: &PgPool, id: &str) -> (String, String, String, i64) {
    sqlx::query_as("SELECT tenant_id, name, status, revision FROM trust_source WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn sources(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM trust_source")
        .fetch_one(pool)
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

/// The names of a body's members, sorted.
fn members(body: &Value) -> Vec<String> {
    let mut names: Vec<String> = body.as_object().unwrap().keys().cloned().collect();
    names.sort();
    names
}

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

/// `answer` is an applied write with `status`, whose object is the source
/// `body` describes (its members as sent, but the acknowledgement) in
/// `tenant`, at `revision`; returns the object.
#[track_caller]
fn assert_source(
    answer: &Answer,
    status: StatusCode,
    (tenant, body, revision): (&str, &Value, i64),
) -> Value {
    assert_eq!(answer.status, status, "{:?}", answer.body);
    assert_eq!(members(&answer.body), ["object", "result"]);
    assert_eq!(answer.body["result"], "applied");
    let object = answer.body["object"].clone();
    assert_eq!(members(&object), SOURCE_MEMBERS);
    assert!(object["id"].as_str().unwrap().starts_with("tsrc_"));
    // The server's `cluster_id`: a generated ID on a TokenReview source,
    // none on another kind.
    if object["kind"] == "kubernetes_token_review" {
        let cluster = object["cluster_id"].as_str().unwrap();
        assert!(cluster.starts_with("clst_"), "{cluster}");
    } else {
        assert_eq!(object["cluster_id"], Value::Null);
    }
    assert_eq!(object["tenant_id"], tenant);
    assert_eq!(object["revision"], revision);
    for (member, value) in body.as_object().unwrap() {
        if !["acknowledge_widening", "expected_revision"].contains(&member.as_str()) {
            assert_eq!(&object[member], value, "{member}");
        }
    }
    object
}

/// The ID and the approve body of a pending operation (202) of `kind` in
/// `ten_a`, requested by `actor` at `expected_revision`, and its plan.
#[track_caller]
fn pending_operation(
    answer: &Answer,
    (kind, actor, expected_revision): (&str, &str, i64),
) -> (String, Value, Value) {
    assert_eq!(answer.status, StatusCode::ACCEPTED, "{:?}", answer.body);
    assert_eq!(members(&answer.body), ["operation", "result"]);
    assert_eq!(answer.body["result"], "pending");
    let operation = &answer.body["operation"];
    assert_eq!(
        members(operation),
        [
            "actor_id",
            "expected_revision",
            "expires_at",
            "id",
            "kind",
            "outcome",
            "plan",
            "request_digest",
            "revision",
            "tenant_id",
        ]
    );
    assert_eq!(operation["tenant_id"], "ten_a");
    // The route's generated operation ID.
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
    (operation["id"].as_str().unwrap().to_owned(), echo, plan)
}

fn approve_uri(id: &str) -> String {
    format!("{OP_A}/{id}/approve")
}

/// Under the gate (`widening_second_approver` on, no single actor), a
/// create is a pending `trust_source_create` operation (202) of the path's
/// tenant, with no source written; without the acknowledgement it is 422,
/// a disabled create included; an instance `security_admin` approves it on
/// the tenant's path, which writes the source the plan names, answered as
/// the same object a direct create answers.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_under_the_gate_is_pending_until_approved() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    for body in [
        without(oidc("issuer"), "acknowledge_widening"),
        with(oidc("issuer"), "acknowledge_widening", json!(false)),
        without(
            with(oidc("issuer"), "status", json!("disabled")),
            "acknowledge_widening",
        ),
    ] {
        assert_error(
            &post(&router, KEY_TRUST, SOURCES_A, &body).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
    }
    assert_eq!(snapshot(&pool).await, before);

    let pending = post(&router, KEY_TRUST, SOURCES_A, &oidc("issuer")).await;
    let (id, approve, plan) = pending_operation(&pending, ("trust_source_create", "adm_trust", 0));
    assert_eq!(plan["tenant_id"], "ten_a");
    assert_eq!(plan["name"], "issuer");
    assert_eq!(plan["discovery_url"], DISCOVERY);
    let source_id = plan["id"].as_str().unwrap().to_owned();
    assert!(source_id.starts_with("tsrc_"), "{source_id}");
    assert_eq!(sources(&pool).await, 0);
    let (_, actor, action, object, outcome) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), object.as_str(), outcome.as_str()),
        ("administrative_operation.create", id.as_str(), "success")
    );
    assert!(actor.contains("adm_trust"), "{actor}");
    // The operation read returns the same body.
    let read = send(
        &router,
        Some(KEY_SEC),
        Method::GET,
        &format!("{OP_A}/{id}"),
        "",
    )
    .await;
    assert_eq!(read.body, pending.body["operation"]);

    let approved = post(&router, KEY_SEC, &approve_uri(&id), &approve).await;
    assert_eq!(
        members(&approved.body),
        ["object", "operation_id", "result"]
    );
    let object = approved.body["object"].clone();
    let answer = Answer {
        retry_after: None,
        body: json!({"result": "applied", "object": object}),
        ..approved
    };
    assert_source(&answer, StatusCode::OK, ("ten_a", &oidc("issuer"), 1));
    assert_eq!(object["id"], source_id.as_str());
    assert_eq!(
        stored(&pool, &source_id).await,
        ("ten_a".into(), "issuer".into(), "enabled".into(), 1)
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The create applies at once when the gate allows it: 201 with the source,
/// every member as sent, in the path's tenant, its event's outcome
/// `success_single_actor` (one actor who is also an instance
/// `security_admin`) or `success_widening` (`widening_second_approver`
/// off). Under `single_actor_mode` a requester without `security_admin`
/// still goes pending. Each kind applies; the source IDs are the server's.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_applies_at_once_when_the_gate_allows_it() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    set_policy(&pool, true, true).await;
    let single = post(&router, KEY_BOTH, SOURCES_A, &oidc("issuer")).await;
    let object = assert_source(&single, StatusCode::CREATED, ("ten_a", &oidc("issuer"), 1));
    let id = object["id"].as_str().unwrap().to_owned();
    assert_eq!(
        stored(&pool, &id).await,
        ("ten_a".into(), "issuer".into(), "enabled".into(), 1)
    );
    let (event_id, _, action, object_id, outcome) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), object_id.as_str(), outcome.as_str()),
        ("trust_source.create", id.as_str(), "success_single_actor")
    );
    // The route's generated event ID.
    assert!(event_id.starts_with("evt_"), "{event_id}");
    let pending = post(&router, KEY_TRUST, SOURCES_A, &oidc("other")).await;
    let (_, _, plan) = pending_operation(&pending, ("trust_source_create", "adm_trust", 0));
    assert_eq!(plan["cluster_id"], Value::Null);
    // A pending TokenReview create's plan names its generated cluster.
    let pending = post(&router, KEY_TRUST, SOURCES_A, &k8s("pending")).await;
    let (_, _, plan) = pending_operation(&pending, ("trust_source_create", "adm_trust", 0));
    let cluster = plan["cluster_id"].as_str().unwrap();
    assert!(cluster.starts_with("clst_"), "{cluster}");

    set_policy(&pool, false, false).await;
    let disabled_k8s = with(k8s("cluster"), "status", json!("disabled"));
    let answer = post(&router, KEY_TRUST, SOURCES_A, &disabled_k8s).await;
    let object = assert_source(&answer, StatusCode::CREATED, ("ten_a", &disabled_k8s, 1));
    let (_, _, action, object_id, outcome) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), object_id.as_str(), outcome.as_str()),
        (
            "trust_source.create",
            object["id"].as_str().unwrap(),
            "success_widening"
        )
    );
    let answer = post(&router, KEY_TRUST, SOURCES_A, &uploaded("keys", "ks_1")).await;
    assert_source(
        &answer,
        StatusCode::CREATED,
        ("ten_a", &uploaded("keys", "ks_1"), 1),
    );
    // The tenant is the path's: `ten_b`'s admin on `ten_b`'s path, with a
    // name `ten_a` already uses.
    let answer = post(&router, KEY_TRUST_B, SOURCES_B, &oidc("issuer")).await;
    let object = assert_source(&answer, StatusCode::CREATED, ("ten_b", &oidc("issuer"), 1));
    let id_b = object["id"].as_str().unwrap().to_owned();
    assert_ne!(id_b, id);
    assert_eq!(stored(&pool, &id_b).await.0, "ten_b");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Every refusal of a create, under the gate and with it off, writes
/// nothing: a malformed body, a tenant or an ID in the body, a destination
/// that is not canonical, an unknown algorithm name and any `CHECK` the
/// caller's own values break, a member of another kind included (400, in
/// every gate mode: nothing is queued that no approve can apply); a
/// destination with no enabled egress entry of its purpose (409); a tenant
/// the caller holds no `trust_admin` binding on, an unknown tenant included,
/// and a caller without the role (403); a credential that authenticates no
/// one, and no peer at all, whatever the body (401); a `cluster_id` in the
/// body, `null` included, is 400 (the server generates it). With the gate
/// off, a name already used and a keyset the tenant does not hold are 409
/// too, and two tenants (and one tenant's two sources) each enrol the same
/// physical cluster under their own generated `cluster_id`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_refused_create_writes_nothing() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let invalid = [
        // The tenant and the ID are never the body's; read-only members.
        with(oidc("issuer"), "tenant_id", json!("ten_a")),
        with(oidc("issuer"), "tenant_id", json!("ten_b")),
        with(oidc("issuer"), "id", json!("tsrc_mine")),
        // The cluster ID is the server's (OQ-ADR011-1): refused on every
        // kind, even as `null`.
        with(k8s("cluster"), "cluster_id", json!("prod-east")),
        with(k8s("cluster"), "cluster_id", Value::Null),
        with(oidc("issuer"), "cluster_id", Value::Null),
        with(oidc("issuer"), "revision", json!(1)),
        with(oidc("issuer"), "expected_revision", json!(0)),
        // Every member is required, a nullable one included.
        without(oidc("issuer"), "jwks_keyset_id"),
        without(oidc("issuer"), "stale_revocation_acknowledged"),
        without(oidc("issuer"), "name"),
        with(oidc("issuer"), "kind", json!("oidc")),
        with(oidc("issuer"), "kind", json!({"oidc_discovery": null})),
        with(oidc("issuer"), "replay_mode", json!("single-use")),
        with(oidc("issuer"), "status", json!("pending")),
        with(
            oidc("issuer"),
            "review_timeout_ms",
            json!(2_147_483_648_i64),
        ),
        // Not canonical.
        with(
            oidc("issuer"),
            "discovery_url",
            json!("https://ISSUER.example/.well-known/openid-configuration"),
        ),
        with(
            oidc("issuer"),
            "discovery_url",
            json!("http://issuer.example/.well-known/openid-configuration"),
        ),
        with(
            k8s("cluster"),
            "token_review_endpoint",
            json!("https://k8s.example:6443"),
        ),
        // Unknown algorithm names.
        with(oidc("issuer"), "algorithms", json!(["none"])),
        with(oidc("issuer"), "algorithms", json!(["ES256", "HS256"])),
        with(oidc("issuer"), "algorithms", json!(["es256"])),
        // The plainly typed `CHECK`s the request pre-validates (D27): a
        // non-positive timeout, empty lists and names, an empty member, an
        // acknowledgement of stale revocation that is `false`.
        with(k8s("cluster"), "review_timeout_ms", json!(0)),
        with(oidc("issuer"), "audiences", json!([])),
        with(oidc("issuer"), "audiences", json!([""])),
        with(oidc("issuer"), "algorithms", json!([])),
        with(oidc("issuer"), "name", json!("")),
        with(oidc("issuer"), "exact_issuer", json!("")),
        with(k8s("cluster"), "ca_bundle_ref", json!("")),
        with(
            oidc("issuer"),
            "stale_revocation_acknowledged",
            json!(false),
        ),
        // The other checks of the caller's own values, where the insert
        // would run them and so never queued (lead ruling, 2026-12-24): a
        // space or a control character (a C1 one included) and over 2048
        // bytes in a free-text member, a keyset ID over 255 bytes, and the
        // kind, profile and replay checks.
        with(oidc("issuer"), "name", json!("issuer one")),
        with(oidc("issuer"), "name", json!("issuer\u{85}")),
        with(oidc("issuer"), "name", json!("n".repeat(2049))),
        with(
            oidc("issuer"),
            "exact_issuer",
            json!("https://issuer.example\t"),
        ),
        with(oidc("issuer"), "exact_issuer", json!("i".repeat(2049))),
        with(k8s("cluster"), "ca_bundle_ref", json!("ca k3s")),
        with(k8s("cluster"), "ca_fingerprint", json!("f".repeat(2049))),
        with(k8s("cluster"), "reviewer_credential_ref", json!("r\u{9f}")),
        uploaded("keys", &"k".repeat(256)),
        // An audience is 1 to 2048 bytes of 0x21 to 0x7E (OQ-IR-9).
        with(oidc("issuer"), "audiences", json!(["aud a"])),
        with(oidc("issuer"), "audiences", json!(["aud_a", "caf\u{e9}"])),
        with(oidc("issuer"), "audiences", json!(["a".repeat(2049)])),
        with(oidc("issuer"), "token_review_endpoint", json!(TOKEN_REVIEW)),
        with(oidc("issuer"), "ca_bundle_ref", json!("ca_k3s")),
        with(k8s("cluster-9"), "jwks_keyset_id", json!("ks_1")),
        with(uploaded("keys", "ks_1"), "discovery_url", json!(DISCOVERY)),
        with(oidc("issuer"), "algorithms", Value::Null),
        with(k8s("cluster"), "algorithms", json!(["ES256"])),
        with(k8s("cluster"), "review_timeout_ms", Value::Null),
        with(k8s("cluster"), "assertion_profile", json!("on_demand_jwt")),
        with(uploaded("keys", "ks_1"), "replay_mode", json!("single_use")),
        with(oidc("issuer"), "stale_revocation_acknowledged", json!(true)),
        with(
            with(
                oidc("issuer"),
                "assertion_profile",
                json!("projected_service_account"),
            ),
            "replay_mode",
            json!("reusable"),
        ),
        // The shape of `proof_bounds` (IR-153), a TokenReview source's
        // empty object included.
        with(oidc("issuer"), "proof_bounds", json!({"max_ttl_s": 600})),
        with(
            k8s("cluster"),
            "proof_bounds",
            json!({"max_lifetime_seconds": 600}),
        ),
    ];
    let conflicts = [
        with(oidc("issuer"), "discovery_url", json!(DISCOVERY_OFF)),
        with(oidc("issuer"), "discovery_url", json!(DISCOVERY_UNLISTED)),
        // A TokenReview entry does not list a discovery URL.
        with(oidc("issuer"), "discovery_url", json!(TOKEN_REVIEW)),
        // The entries before the checks of the values, as the insert comes
        // after them: with a member of another kind too, 409.
        with(
            with(oidc("issuer"), "discovery_url", json!(DISCOVERY_UNLISTED)),
            "review_timeout_ms",
            json!(5000),
        ),
        // No entry lists a destination over 2048 bytes (the entry's own
        // bound), so its length is the entry check's.
        with(
            oidc("issuer"),
            "discovery_url",
            json!(format!("https://issuer.example/{}", "a".repeat(2048))),
        ),
    ];
    let forbidden = [
        (KEY_TRUST, SOURCES_B),
        (KEY_TRUST, "/admin/v1/tenants/ten_x/trust-sources"),
        (KEY_TRUST_B, SOURCES_A),
        (KEY_SEC, SOURCES_A),
        (KEY_AUD, SOURCES_A),
        (KEY_CLIENT, SOURCES_A),
    ];
    for (widening, single) in [(true, false), (false, false), (true, true)] {
        set_policy(&pool, widening, single).await;
        let before = snapshot(&pool).await;
        for body in &invalid {
            for key in [KEY_TRUST, KEY_BOTH] {
                let answer = post(&router, key, SOURCES_A, body).await;
                assert_eq!(
                    (answer.status, &answer.body),
                    (
                        StatusCode::BAD_REQUEST,
                        &json!({"error": "invalid_request"})
                    ),
                    "{key} {body}"
                );
            }
        }
        for body in &conflicts {
            for key in [KEY_TRUST, KEY_BOTH] {
                assert_error(
                    &post(&router, key, SOURCES_A, body).await,
                    StatusCode::CONFLICT,
                    "conflict",
                );
            }
        }
        for (key, uri) in forbidden {
            assert_error(
                &post(&router, key, uri, &oidc("issuer")).await,
                StatusCode::FORBIDDEN,
                "forbidden",
            );
        }
        // A credential that authenticates no one: 401 for a well-formed
        // body; no peer: 401 whatever the body.
        for key in [KEY_UNKNOWN, KEY_OFF] {
            for body in [oidc("issuer"), k8s("cluster")] {
                let answer = post(&router, key, SOURCES_A, &body).await;
                assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
            }
        }
        for body in [oidc("issuer"), invalid[0].clone(), json!([])] {
            let answer = send(&router, None, Method::POST, SOURCES_A, &body.to_string()).await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        // The peer before the body: no peer is 401 also for bytes that are
        // no JSON, or with a query, and with a peer the same bytes are 400.
        for (uri, body) in [
            (SOURCES_A, "{"),
            ("/admin/v1/tenants/ten_a/trust-sources?x", "{}"),
        ] {
            let answer = send(&router, None, Method::POST, uri, body).await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
            let answer = send(&router, Some(KEY_TRUST), Method::POST, uri, body).await;
            assert_error(&answer, StatusCode::BAD_REQUEST, "invalid_request");
        }
        assert_eq!(snapshot(&pool).await, before, "{widening} {single}");
    }

    // With the gate off, the stored state's conflicts: a name used in the
    // tenant, a keyset of another tenant or of no tenant.
    set_policy(&pool, false, false).await;
    let answer = post(&router, KEY_TRUST, SOURCES_A, &k8s("cluster")).await;
    assert_eq!(answer.status, StatusCode::CREATED, "{:?}", answer.body);
    let cluster_a = answer.body["object"]["cluster_id"].clone();
    let before = snapshot(&pool).await;
    for (key, uri, body) in [
        (KEY_TRUST, SOURCES_A, k8s("cluster")),
        (KEY_TRUST, SOURCES_A, uploaded("cluster", "ks_1")),
        (KEY_TRUST, SOURCES_A, uploaded("keys", "ks_b")),
        (KEY_TRUST, SOURCES_A, uploaded("keys", "ks_x")),
    ] {
        assert_error(
            &post(&router, key, uri, &body).await,
            StatusCode::CONFLICT,
            "conflict",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    // The same creates, valid, apply: the refusals above were the request's.
    let answer = post(&router, KEY_TRUST, SOURCES_A, &oidc("issuer")).await;
    assert_eq!(answer.status, StatusCode::CREATED, "{:?}", answer.body);
    // Two tenants each enrol the same physical cluster (the same endpoint,
    // CA and name), each through its own source with its own generated
    // `cluster_id` (OQ-ADR011-1): no tenant learns the other's, and none can
    // take a cluster ID first. So may one tenant, through a second source.
    let answer = post(&router, KEY_TRUST_B, SOURCES_B, &k8s("cluster")).await;
    let object = assert_source(&answer, StatusCode::CREATED, ("ten_b", &k8s("cluster"), 1));
    let cluster_b = object["cluster_id"].clone();
    let answer = post(&router, KEY_TRUST, SOURCES_A, &k8s("cluster-2")).await;
    let object = assert_source(
        &answer,
        StatusCode::CREATED,
        ("ten_a", &k8s("cluster-2"), 1),
    );
    let clusters = [cluster_a, cluster_b, object["cluster_id"].clone()];
    assert_ne!(clusters[0], clusters[1]);
    assert_ne!(clusters[0], clusters[2]);
    assert_ne!(clusters[1], clusters[2]);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The source `body` creates in `ten_a` with the gate off (201), as its
/// object; the gate is left off.
async fn created(router: &Router, pool: &PgPool, body: &Value) -> Value {
    set_policy(pool, false, false).await;
    let answer = post(router, KEY_TRUST, SOURCES_A, body).await;
    assert_source(&answer, StatusCode::CREATED, ("ten_a", body, 1))
}

/// The `proof_bounds` shape (IR-153) on the routes: a create and a full
/// replace of any other value are 400 `invalid_request` and write nothing, a
/// `kubernetes_token_review` source's bound included; a disable-only update
/// of a row another writer gave such a value still applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_proof_bounds_of_another_shape_is_refused_but_on_a_disable() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    for (base, bounds) in [
        (oidc("bad"), json!({"max_ttl_s": 600})),
        (oidc("bad"), json!({"max_lifetime_seconds": 0})),
        (oidc("bad"), json!({"max_lifetime_seconds": 600.0})),
        (k8s("bad"), json!({"max_lifetime_seconds": 600})),
    ] {
        let body = with(base, "proof_bounds", bounds);
        assert_error(
            &post(&router, KEY_TRUST, SOURCES_A, &body).await,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    }
    assert_eq!(sources(&pool).await, 0);
    assert_eq!(snapshot(&pool).await, before);

    let object = created(&router, &pool, &oidc("issuer")).await;
    let id = object["id"].as_str().unwrap().to_owned();
    let uri = source_uri("ten_a", &id);
    let bad = json!({"max_ttl_s": 600});
    let replace = with(echo(&object), "proof_bounds", bad.clone());
    let replace = with(replace, "acknowledge_widening", json!(true));
    let before = snapshot(&pool).await;
    assert_error(
        &patch(&router, KEY_TRUST, &uri, &replace).await,
        StatusCode::BAD_REQUEST,
        "invalid_request",
    );
    assert_eq!(snapshot(&pool).await, before);

    // Another writer's value: an echo of it is a disable-only update.
    sqlx::query("UPDATE trust_source SET proof_bounds = $2, revision = 2 WHERE id = $1")
        .bind(&id)
        .bind(&bad)
        .execute(&pool)
        .await
        .unwrap();
    let disable = with(
        with(echo(&object), "status", json!("disabled")),
        "proof_bounds",
        bad,
    );
    let disable = with(disable, "expected_revision", json!(2));
    let answer = patch(&router, KEY_TRUST, &uri, &disable).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);

    db.drop([pool]).await;
}

/// The update classes (Q2) on the route, under the gate: the fifteen
/// mutable members and `expected_revision` echoed with `"disabled"` are a
/// disable-only update, applied at once (200, outcome `success`) without
/// the acknowledgement, also with the `proof_bounds` number spelled
/// otherwise (`600.0`, which it stores); a re-enable, a disable that also
/// renames, an echo of an enabled source and a rename are widening: 422
/// without the acknowledgement, pending with it (the source unchanged),
/// applied by the approve, and a re-enable echoing the stored `600.0` is 400
/// (IR-153). With the gate off a widening update applies (200,
/// `success_widening`); under `single_actor_mode` the one actor's applies
/// (200, `success_single_actor`).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_update_classes_on_the_route() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let object = created(&router, &pool, &oidc("issuer")).await;
    let id = object["id"].as_str().unwrap().to_owned();
    let uri = source_uri("ten_a", &id);
    set_policy(&pool, true, false).await;

    // Widening, under the gate: 422 without the acknowledgement.
    let before = snapshot(&pool).await;
    let enabled = echo(&object);
    let renamed = with(echo(&object), "name", json!("renamed"));
    let disable_and_rename = with(renamed.clone(), "status", json!("disabled"));
    let moved_bounds = with(
        echo(&object),
        "proof_bounds",
        json!({"max_lifetime_seconds": 601}),
    );
    for body in [&enabled, &renamed, &disable_and_rename, &moved_bounds] {
        for acknowledge in [None, Some(false)] {
            let body = match acknowledge {
                None => body.clone(),
                Some(flag) => with(body.clone(), "acknowledge_widening", json!(flag)),
            };
            assert_error(
                &patch(&router, KEY_TRUST, &uri, &body).await,
                StatusCode::UNPROCESSABLE_ENTITY,
                "widening_not_acknowledged",
            );
        }
    }
    assert_eq!(snapshot(&pool).await, before);

    // Disable-only: applied at once, without the acknowledgement, with
    // `600` spelled `600.0`: a spelling no create or widening write takes,
    // and a disable is never refused for.
    let disable = with(
        with(echo(&object), "status", json!("disabled")),
        "proof_bounds",
        json!({"max_lifetime_seconds": 600.0}),
    );
    let answer = patch(&router, KEY_TRUST, &uri, &disable).await;
    // The members as sent: the stored `proof_bounds` is the request's.
    let disabled = assert_source(&answer, StatusCode::OK, ("ten_a", &disable, 2));
    assert_eq!(disabled["id"], id.as_str());
    let (event_id, _, action, object_id, outcome) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), object_id.as_str(), outcome.as_str()),
        ("trust_source.update", id.as_str(), "success")
    );
    assert!(event_id.starts_with("evt_"), "{event_id}");
    // Again on the disabled source, with an acknowledgement it ignores: the
    // class is the server's.
    let again = with(echo(&disabled), "acknowledge_widening", json!(true));
    let answer = patch(&router, KEY_TRUST, &uri, &again).await;
    let disabled = assert_source(&answer, StatusCode::OK, ("ten_a", &echo(&disabled), 3));
    let (_, _, _, _, outcome) = last_event(&pool).await;
    assert_eq!(outcome, "success");

    // A re-enable is widening: 422, then pending with the acknowledgement.
    // Its echo of the stored `600.0` would be refused (400), as any widening
    // write of that spelling; `600`, equal to it, changes no member.
    let echoed = with(echo(&disabled), "status", json!("enabled"));
    assert_eq!(
        echoed["proof_bounds"],
        json!({"max_lifetime_seconds": 600.0})
    );
    assert_error(
        &patch(
            &router,
            KEY_TRUST,
            &uri,
            &with(echoed.clone(), "acknowledge_widening", json!(true)),
        )
        .await,
        StatusCode::BAD_REQUEST,
        "invalid_request",
    );
    let enable = with(echoed, "proof_bounds", json!({"max_lifetime_seconds": 600}));
    assert_error(
        &patch(&router, KEY_TRUST, &uri, &enable).await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "widening_not_acknowledged",
    );
    let pending = patch(
        &router,
        KEY_TRUST,
        &uri,
        &with(enable.clone(), "acknowledge_widening", json!(true)),
    )
    .await;
    let (operation, approve, plan) =
        pending_operation(&pending, ("trust_source_update", "adm_trust", 3));
    assert_eq!(plan["source_id"], id.as_str());
    assert_eq!(plan["changed"], json!(["status"]));
    assert_eq!(
        stored(&pool, &id).await,
        ("ten_a".into(), "issuer".into(), "disabled".into(), 3)
    );
    let approved = post(&router, KEY_SEC, &approve_uri(&operation), &approve).await;
    let answer = Answer {
        retry_after: None,
        body: json!({"result": approved.body["result"], "object": approved.body["object"]}),
        ..approved
    };
    let enabled = assert_source(&answer, StatusCode::OK, ("ten_a", &enable, 4));
    assert_eq!(enabled["id"], id.as_str());

    // With the gate off, a widening update applies at once.
    set_policy(&pool, false, false).await;
    let rename = with(
        with(echo(&enabled), "name", json!("renamed")),
        "acknowledge_widening",
        json!(true),
    );
    let answer = patch(&router, KEY_TRUST, &uri, &rename).await;
    let renamed = assert_source(&answer, StatusCode::OK, ("ten_a", &rename, 5));
    let (_, _, action, _, outcome) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), outcome.as_str()),
        ("trust_source.update", "success_widening")
    );
    // Under `single_actor_mode`, the one actor's change applies, and the
    // other `trust_admin`'s goes pending.
    set_policy(&pool, true, true).await;
    let moved = with(
        with(echo(&renamed), "discovery_url", json!(DISCOVERY_2)),
        "acknowledge_widening",
        json!(true),
    );
    let pending = patch(&router, KEY_TRUST, &uri, &moved).await;
    pending_operation(&pending, ("trust_source_update", "adm_trust", 5));
    let answer = patch(&router, KEY_BOTH, &uri, &moved).await;
    assert_source(&answer, StatusCode::OK, ("ten_a", &moved, 6));
    let (_, _, action, _, outcome) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), outcome.as_str()),
        ("trust_source.update", "success_single_actor")
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Every refusal of an update writes nothing: a moved revision (409
/// `stale_revision`, a disable-only update and a widening one alike); an
/// unknown source, and another tenant's on the caller's path (404); the
/// other tenant's path, an unknown tenant and a caller without the role
/// (403); a malformed body, an immutable, read-only or unknown member, a
/// missing one (400); a changed destination that is not canonical or an
/// added unknown algorithm name (400); a `CHECK` the caller's own values
/// break, a member of another kind on the stored kind included (400, in
/// every gate mode: nothing is queued that no approve can apply); a changed
/// destination with no enabled entry (409); a credential that authenticates
/// no one (401). A
/// destination whose entry was disabled after it was stored still takes a
/// disable-only update.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_refused_update_writes_nothing() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let object = created(&router, &pool, &oidc("issuer")).await;
    let id = object["id"].as_str().unwrap().to_owned();
    let uri = source_uri("ten_a", &id);
    let answer = post(&router, KEY_TRUST_B, SOURCES_B, &oidc("other")).await;
    assert_eq!(answer.status, StatusCode::CREATED, "{:?}", answer.body);
    let other = answer.body["object"]["id"].as_str().unwrap().to_owned();
    let disable = with(echo(&object), "status", json!("disabled"));
    let widen = with(
        with(echo(&object), "name", json!("renamed")),
        "acknowledge_widening",
        json!(true),
    );
    let stale = StatusCode::CONFLICT;
    let cases: Vec<(&str, String, Value, StatusCode, &str)> = vec![
        // An audience outside 0x21 to 0x7E (OQ-IR-9) queues nothing.
        (
            KEY_TRUST,
            uri.clone(),
            with(widen.clone(), "audiences", json!(["aud a"])),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            uri.clone(),
            with(disable.clone(), "expected_revision", json!(2)),
            stale,
            "stale_revision",
        ),
        (
            KEY_TRUST,
            uri.clone(),
            with(disable.clone(), "expected_revision", json!(0)),
            stale,
            "stale_revision",
        ),
        (
            KEY_TRUST,
            uri.clone(),
            with(widen.clone(), "expected_revision", json!(7)),
            stale,
            "stale_revision",
        ),
        (
            KEY_TRUST,
            source_uri("ten_a", "tsrc_missing"),
            disable.clone(),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            KEY_TRUST,
            source_uri("ten_a", "tsrc_missing"),
            widen.clone(),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        // Another tenant's source on the caller's own path.
        (
            KEY_TRUST,
            source_uri("ten_a", &other),
            disable.clone(),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            KEY_TRUST,
            source_uri("ten_a", &other),
            widen.clone(),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        // The other tenant's path, its source or the caller's, and a tenant
        // that does not exist: 403, before any source is read.
        (
            KEY_TRUST,
            source_uri("ten_b", &other),
            disable.clone(),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            KEY_TRUST,
            source_uri("ten_b", &id),
            widen.clone(),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            KEY_TRUST,
            source_uri("ten_x", &id),
            disable.clone(),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            KEY_TRUST,
            source_uri("ten_x", "tsrc_missing"),
            widen.clone(),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            KEY_TRUST_B,
            uri.clone(),
            disable.clone(),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            KEY_SEC,
            uri.clone(),
            widen.clone(),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            KEY_AUD,
            uri.clone(),
            disable.clone(),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            KEY_CLIENT,
            uri.clone(),
            disable.clone(),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            KEY_UNKNOWN,
            uri.clone(),
            disable.clone(),
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
        ),
        (
            KEY_OFF,
            uri.clone(),
            widen.clone(),
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
        ),
        // A changed destination: syntax (400) and entry (409).
        (
            KEY_TRUST,
            uri.clone(),
            with(
                widen.clone(),
                "discovery_url",
                json!("https://issuer.example:443/.well-known/openid-configuration"),
            ),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            uri.clone(),
            with(widen.clone(), "discovery_url", json!(DISCOVERY_OFF)),
            StatusCode::CONFLICT,
            "conflict",
        ),
        (
            KEY_TRUST,
            uri.clone(),
            with(widen.clone(), "discovery_url", json!(DISCOVERY_UNLISTED)),
            StatusCode::CONFLICT,
            "conflict",
        ),
        // An added unknown algorithm name.
        (
            KEY_TRUST,
            uri.clone(),
            with(widen.clone(), "algorithms", json!(["ES256", "none"])),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        // The plainly typed `CHECK`s the request pre-validates (D27), before
        // the source is read: a disable-only update and an unknown source
        // included.
        (
            KEY_TRUST,
            uri.clone(),
            with(widen.clone(), "audiences", json!([])),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            uri.clone(),
            with(disable.clone(), "review_timeout_ms", json!(0)),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            source_uri("ten_a", "tsrc_missing"),
            with(disable.clone(), "name", json!("")),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        // The other checks of the caller's own values, where the
        // compare-and-set would run them and so never queued (lead ruling,
        // 2026-12-24): a space, a control character and over 2048 bytes in
        // a free-text member, and the kind, profile and replay checks on
        // the stored kind.
        (
            KEY_TRUST,
            uri.clone(),
            with(widen.clone(), "name", json!("renamed one")),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            uri.clone(),
            with(widen.clone(), "exact_issuer", json!("i".repeat(2049))),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            uri.clone(),
            with(widen.clone(), "reviewer_credential_ref", json!("r\u{7f}")),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        // They come after the egress entries: a changed destination no
        // entry lists is the 409 first.
        (
            KEY_TRUST,
            uri.clone(),
            with(
                with(
                    widen.clone(),
                    "discovery_url",
                    json!("https://unlisted.example/.well-known/openid-configuration"),
                ),
                "name",
                json!("renamed one"),
            ),
            StatusCode::CONFLICT,
            "conflict",
        ),
        // Unlike D27's, they wait for the source: an unknown one is 404.
        (
            KEY_TRUST,
            source_uri("ten_a", "tsrc_missing"),
            with(disable.clone(), "ca_bundle_ref", json!("ca\u{7f}")),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            KEY_TRUST,
            uri.clone(),
            with(widen.clone(), "token_review_endpoint", json!(TOKEN_REVIEW)),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            uri.clone(),
            with(widen.clone(), "review_timeout_ms", json!(5000)),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            uri.clone(),
            with(widen.clone(), "algorithms", Value::Null),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            uri.clone(),
            with(widen.clone(), "stale_revocation_acknowledged", json!(true)),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            uri.clone(),
            with(
                with(widen.clone(), "assertion_profile", json!("reusable_jwt")),
                "replay_mode",
                json!("single_use"),
            ),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            uri.clone(),
            with(
                with(
                    widen.clone(),
                    "assertion_profile",
                    json!("projected_service_account"),
                ),
                "replay_mode",
                json!("reusable"),
            ),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
    ];
    let mut malformed = Vec::new();
    for member in MUTABLE.iter().chain(&["expected_revision"]) {
        malformed.push(without(disable.clone(), member));
    }
    for (member, value) in [
        ("kind", json!("oidc_discovery")),
        ("jwks_keyset_id", Value::Null),
        ("cluster_id", Value::Null),
        ("tenant_id", json!("ten_a")),
        ("id", json!(id)),
        ("revision", json!(1)),
        ("expected_revision", json!("1")),
        ("expected_revision", Value::Null),
        ("status", json!("retired")),
        ("status", json!({"disabled": null})),
        ("assertion_profile", json!("ON_DEMAND_JWT")),
    ] {
        malformed.push(with(disable.clone(), member, value));
    }
    for (widening, single) in [(true, false), (false, false), (true, true)] {
        set_policy(&pool, widening, single).await;
        let before = snapshot(&pool).await;
        for (key, uri, body, status, code) in &cases {
            let answer = patch(&router, key, uri, body).await;
            assert_eq!(
                (answer.status, &answer.body),
                (*status, &json!({ "error": code })),
                "{key} {uri} {body}"
            );
        }
        for body in &malformed {
            for key in [KEY_TRUST, KEY_TRUST_B] {
                assert_error(
                    &patch(&router, key, &uri, body).await,
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                );
            }
            let answer = send(&router, None, Method::PATCH, &uri, &body.to_string()).await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        assert_eq!(snapshot(&pool).await, before, "{widening} {single}");
    }

    // A disabled tenant is refused before the checks of the values, in
    // every gate mode.
    set_tenant(&pool, "ten_a", "disabled").await;
    let spaced = with(widen.clone(), "name", json!("renamed one"));
    for (widening, single) in [(true, false), (false, false), (true, true)] {
        set_policy(&pool, widening, single).await;
        let before = snapshot(&pool).await;
        assert_error(
            &patch(&router, KEY_TRUST, &uri, &spaced).await,
            StatusCode::CONFLICT,
            "tenant_disabled",
        );
        assert_eq!(snapshot(&pool).await, before, "{widening} {single}");
    }
    set_tenant(&pool, "ten_a", "enabled").await;

    // The stored destination's entry disabled since: an update that leaves
    // the destination unchanged is never refused for it, so the disable
    // applies (200).
    sqlx::query("UPDATE egress_allowlist_entry SET status = 'disabled', revision = revision + 1 WHERE id = 'egr_disc'")
        .execute(&pool)
        .await
        .unwrap();
    set_policy(&pool, true, false).await;
    let answer = patch(&router, KEY_TRUST, &uri, &disable).await;
    assert_source(&answer, StatusCode::OK, ("ten_a", &disable, 2));
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Sets the policy row's signature algorithm policy to `text`, without a
/// revision bump (`docs/proposals/signature-algorithm-policy.md`).
async fn set_algorithms(pool: &PgPool, text: &str) {
    sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
        .bind(text)
        .execute(pool)
        .await
        .unwrap();
}

const P256_FLAGGED: &str =
    "ed25519=allowed,p256=flagged,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";
const P256_REFUSED: &str =
    "ed25519=allowed,p256=refused,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";
const ALL_ALLOWED: &str =
    "ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";

/// The signature algorithm policy on the routes
/// (`docs/proposals/signature-algorithm-policy.md`, slice 2): a name it
/// refuses is 400 `invalid_request` at a create and at an update that adds
/// it, and writes nothing; an update that echoes the stored name is not
/// refused for it (a disable-only one applies); a flagged name applies with
/// a `trust_source.use_flagged_algorithm` event after the write's, its ID
/// the route's own generator's, and no member added to the body; a create
/// pending while the name was flagged and approved after it was refused is
/// 409 `not_approvable` and applies nothing, and the same approval applies
/// once the name is flagged again.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_signature_algorithm_policy_applies_on_the_routes() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let es256 = created(&router, &pool, &oidc("issuer")).await;
    let rs256 = created(
        &router,
        &pool,
        &with(oidc("rsa"), "algorithms", json!(["RS256"])),
    )
    .await;

    set_algorithms(&pool, P256_REFUSED).await;
    let before = snapshot(&pool).await;
    for (widening, single) in [(false, false), (true, false), (true, true)] {
        set_policy(&pool, widening, single).await;
        for key in [KEY_TRUST, KEY_BOTH] {
            assert_error(
                &post(&router, key, SOURCES_A, &oidc("new")).await,
                StatusCode::BAD_REQUEST,
                "invalid_request",
            );
            let adds = with(
                with(echo(&rs256), "algorithms", json!(["RS256", "ES256"])),
                "acknowledge_widening",
                json!(true),
            );
            let uri = source_uri("ten_a", rs256["id"].as_str().unwrap());
            assert_error(
                &patch(&router, key, &uri, &adds).await,
                StatusCode::BAD_REQUEST,
                "invalid_request",
            );
        }
    }
    set_policy(&pool, false, false).await;
    assert_eq!(snapshot(&pool).await, before);
    // The stored name is echoed, never refused: a disable-only update and
    // a rename apply.
    let uri = source_uri("ten_a", es256["id"].as_str().unwrap());
    let rename = with(
        with(echo(&es256), "name", json!("renamed")),
        "acknowledge_widening",
        json!(true),
    );
    let answer = patch(&router, KEY_TRUST, &uri, &rename).await;
    let renamed = assert_source(&answer, StatusCode::OK, ("ten_a", &rename, 2));
    let disable = with(echo(&renamed), "status", json!("disabled"));
    let answer = patch(&router, KEY_TRUST, &uri, &disable).await;
    assert_source(&answer, StatusCode::OK, ("ten_a", &disable, 3));

    // Flagged: applied, with the flagged-use event after the write's.
    set_algorithms(&pool, P256_FLAGGED).await;
    let answer = post(&router, KEY_TRUST, SOURCES_A, &oidc("flagged")).await;
    let flagged = assert_source(&answer, StatusCode::CREATED, ("ten_a", &oidc("flagged"), 1));
    let id = flagged["id"].as_str().unwrap();
    let (event_id, actor, action, object_id, outcome) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), object_id.as_str(), outcome.as_str()),
        ("trust_source.use_flagged_algorithm", id, "success")
    );
    assert_eq!(actor, r#"{"id":"adm_trust","type":"operator"}"#);
    // The route's generator (seed 0), not the production one.
    assert!(event_id.starts_with("evt_0000000000"), "{event_id}");
    // An update that adds the flagged name: the same event.
    let adds = with(
        with(echo(&rs256), "algorithms", json!(["RS256", "ES256"])),
        "acknowledge_widening",
        json!(true),
    );
    let rs256_uri = source_uri("ten_a", rs256["id"].as_str().unwrap());
    let answer = patch(&router, KEY_TRUST, &rs256_uri, &adds).await;
    assert_source(&answer, StatusCode::OK, ("ten_a", &adds, 2));
    let (event_id, _, action, object_id, _) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), object_id.as_str()),
        (
            "trust_source.use_flagged_algorithm",
            rs256["id"].as_str().unwrap()
        )
    );
    assert!(event_id.starts_with("evt_0000000000"), "{event_id}");

    // Pending while flagged, approved while refused: 409, nothing applied.
    set_policy(&pool, true, false).await;
    let pending = post(&router, KEY_TRUST, SOURCES_A, &oidc("later")).await;
    let (operation, approve, _) =
        pending_operation(&pending, ("trust_source_create", "adm_trust", 0));
    set_algorithms(&pool, P256_REFUSED).await;
    let before = snapshot(&pool).await;
    assert_error(
        &post(&router, KEY_SEC, &approve_uri(&operation), &approve).await,
        StatusCode::CONFLICT,
        "not_approvable",
    );
    assert_eq!(snapshot(&pool).await, before);
    set_algorithms(&pool, ALL_ALLOWED).await;
    let approved = post(&router, KEY_SEC, &approve_uri(&operation), &approve).await;
    assert_eq!(approved.status, StatusCode::OK, "{:?}", approved.body);
    assert_eq!(approved.body["object"]["name"], "later");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A stored signature algorithm policy that is not canonical (its `CHECK`
/// dropped by hand) is no policy at all, as a missing row: a create and a
/// widening update answer 503 `auth_unavailable` with `Retry-After: 1` and
/// write nothing, applied or gated alike; a disable-only update, which
/// needs no policy, answers 200.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_unreadable_algorithm_policy_is_503_on_the_routes() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let object = created(&router, &pool, &oidc("issuer")).await;
    let uri = source_uri("ten_a", object["id"].as_str().unwrap());
    sqlx::raw_sql(
        "ALTER TABLE instance_security_policy \
         DROP CONSTRAINT instance_security_policy_signature_algorithm_policy_check",
    )
    .execute(&pool)
    .await
    .unwrap();
    set_algorithms(&pool, "p256=blocked").await;
    let rename = with(
        with(echo(&object), "name", json!("renamed")),
        "acknowledge_widening",
        json!(true),
    );
    for (widening, single) in [(false, false), (true, false), (true, true)] {
        set_policy(&pool, widening, single).await;
        let before = snapshot(&pool).await;
        for key in [KEY_TRUST, KEY_BOTH] {
            for answer in [
                post(&router, key, SOURCES_A, &oidc("new")).await,
                patch(&router, key, &uri, &rename).await,
            ] {
                assert_error(&answer, StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable");
                assert_eq!(answer.retry_after.as_deref(), Some("1"));
            }
        }
        assert_eq!(snapshot(&pool).await, before);
    }
    let disable = with(echo(&object), "status", json!("disabled"));
    let answer = patch(&router, KEY_TRUST, &uri, &disable).await;
    assert_source(&answer, StatusCode::OK, ("ten_a", &disable, 2));
    db.drop([pool]).await;
}

/// The order of a disabled tenant and an unreadable signature algorithm
/// policy (lead ruling, 2026-12-11; the code's order): a create reads the
/// tenant before the algorithm policy, so in a disabled tenant it is 409
/// `tenant_disabled`, not the policy's retryable 503, applied or gated
/// alike, while in an enabled tenant the same create is 503. A widening
/// update reads the algorithm policy with the policy row, before the
/// source row that decides its class, and is refused for it (503) before
/// the tenant (409); the approve of a pending create or update reads the
/// algorithm policy after the operation row and before the tenant, so it is
/// 503 too, and 409 `tenant_disabled` once the policy is readable again.
/// Nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_in_a_disabled_tenant_is_409_before_an_unreadable_algorithm_policy() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let object = created(&router, &pool, &oidc("issuer")).await;
    let uri = source_uri("ten_a", object["id"].as_str().unwrap());
    let rename = with(
        with(echo(&object), "name", json!("renamed")),
        "acknowledge_widening",
        json!(true),
    );
    set_policy(&pool, true, false).await;
    let (create_op, create_echo, _) = pending_operation(
        &post(&router, KEY_TRUST, SOURCES_A, &oidc("pending")).await,
        ("trust_source_create", "adm_trust", 0),
    );
    let (update_op, update_echo, _) = pending_operation(
        &patch(&router, KEY_TRUST, &uri, &rename).await,
        ("trust_source_update", "adm_trust", 1),
    );
    sqlx::raw_sql(
        "ALTER TABLE instance_security_policy \
         DROP CONSTRAINT instance_security_policy_signature_algorithm_policy_check",
    )
    .execute(&pool)
    .await
    .unwrap();
    set_algorithms(&pool, "p256=blocked").await;
    let unavailable = |answer: &Answer| {
        assert_error(answer, StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable");
        assert_eq!(answer.retry_after.as_deref(), Some("1"));
    };

    // An enabled tenant: the create is refused for the policy.
    for (widening, single) in [(false, false), (true, false), (true, true)] {
        set_policy(&pool, widening, single).await;
        for key in [KEY_TRUST, KEY_BOTH] {
            unavailable(&post(&router, key, SOURCES_A, &oidc("new")).await);
        }
    }

    set_tenant(&pool, "ten_a", "disabled").await;
    for (widening, single) in [(false, false), (true, false), (true, true)] {
        set_policy(&pool, widening, single).await;
        let before = snapshot(&pool).await;
        for key in [KEY_TRUST, KEY_BOTH] {
            // A create: the tenant first.
            let answer = post(&router, key, SOURCES_A, &oidc("new")).await;
            assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
            assert_eq!(answer.retry_after, None);
            // A widening update: the policy first.
            unavailable(&patch(&router, key, &uri, &rename).await);
        }
        // Over an anchored peer the caller check reads the policy before
        // the handler: the same create is 503.
        let request = Request::builder()
            .method(Method::POST)
            .uri(SOURCES_A)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(oidc("new").to_string()))
            .unwrap();
        let request = with_admin_peer_anchored(request, KEY_TRUST, &["deployment/operator-ca"]);
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::RETRY_AFTER], "1");
        // The approve: the policy first.
        for (id, echo) in [(&create_op, &create_echo), (&update_op, &update_echo)] {
            unavailable(&post(&router, KEY_SEC, &approve_uri(id), echo).await);
            assert_eq!(outcome(&pool, id).await, "pending", "{id}");
        }
        assert_eq!(snapshot(&pool).await, before);
    }

    // The policy readable again: the approve reaches the tenant.
    set_algorithms(&pool, ALL_ALLOWED).await;
    for (id, echo) in [(&create_op, &create_echo), (&update_op, &update_echo)] {
        let answer = post(&router, KEY_SEC, &approve_uri(id), echo).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
        assert_eq!(outcome(&pool, id).await, "pending", "{id}");
    }
    db.drop([pool]).await;
}

/// A create whose answer was lost: replayed after it applied, it is 409
/// `conflict` (the name is the source's natural key in its tenant) and
/// writes nothing; replayed after it went pending (202), it is a second
/// pending operation, and the requester finds both by the plan's `name`
/// among its own open operations on the tenant path. The first approve
/// applies; the second is then 409 `not_approvable` (the name is taken:
/// the approver cannot fix it; lead ruling, 2026-12-12) and applies
/// nothing. An update replayed after it applied is 409 `stale_revision`. A
/// pending create on another tenant's keyset is 409 `conflict` at the
/// approve.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_replayed_create_is_a_conflict_and_a_lost_pending_one_is_listed() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let object = created(&router, &pool, &oidc("issuer")).await;
    let before = snapshot(&pool).await;
    assert_error(
        &post(&router, KEY_TRUST, SOURCES_A, &oidc("issuer")).await,
        StatusCode::CONFLICT,
        "conflict",
    );
    assert_eq!(snapshot(&pool).await, before);
    let uri = source_uri("ten_a", object["id"].as_str().unwrap());
    let disable = with(echo(&object), "status", json!("disabled"));
    let answer = patch(&router, KEY_TRUST, &uri, &disable).await;
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_error(
        &patch(&router, KEY_TRUST, &uri, &disable).await,
        StatusCode::CONFLICT,
        "stale_revision",
    );

    set_policy(&pool, true, false).await;
    let first = post(&router, KEY_TRUST, SOURCES_A, &oidc("gated")).await;
    let (first, first_echo, first_plan) =
        pending_operation(&first, ("trust_source_create", "adm_trust", 0));
    let second = post(&router, KEY_TRUST, SOURCES_A, &oidc("gated")).await;
    let (second, second_echo, second_plan) =
        pending_operation(&second, ("trust_source_create", "adm_trust", 0));
    assert_ne!(first, second);
    assert_ne!(first_plan["id"], second_plan["id"]);
    let listed = send(&router, Some(KEY_TRUST), Method::GET, OP_A, "").await;
    assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.body);
    let mut found: Vec<String> = listed.body["operations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|operation| {
            let plan: Value = serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap();
            operation["kind"] == "trust_source_create" && plan["name"] == "gated"
        })
        .map(|operation| operation["id"].as_str().unwrap().to_owned())
        .collect();
    found.sort();
    let mut expected = vec![first.clone(), second.clone()];
    expected.sort();
    assert_eq!(found, expected);

    let approved = post(&router, KEY_SEC, &approve_uri(&first), &first_echo).await;
    assert_eq!(approved.status, StatusCode::OK, "{:?}", approved.body);
    assert_eq!(approved.body["object"]["id"], first_plan["id"]);
    let before = snapshot(&pool).await;
    assert_error(
        &post(&router, KEY_SEC, &approve_uri(&second), &second_echo).await,
        StatusCode::CONFLICT,
        "not_approvable",
    );
    assert_eq!(snapshot(&pool).await, before);
    // A pending create checks no foreign key: another tenant's keyset is
    // pending, and the approve is 409 `not_approvable` (the approver cannot
    // fix a plan naming another tenant's keyset), the operation pending.
    let pending = post(&router, KEY_TRUST, SOURCES_A, &uploaded("keys", "ks_b")).await;
    let (operation, approve, _) =
        pending_operation(&pending, ("trust_source_create", "adm_trust", 0));
    let before = snapshot(&pool).await;
    assert_error(
        &post(&router, KEY_SEC, &approve_uri(&operation), &approve).await,
        StatusCode::CONFLICT,
        "not_approvable",
    );
    assert_eq!(snapshot(&pool).await, before);
    // The egress entry of a pending create's destination disabled since the
    // request: an instance-level entry change fixes it, so the approve stays
    // 409 `conflict`, the operation pending.
    let pending = post(&router, KEY_TRUST, SOURCES_A, &oidc("egress")).await;
    let (operation, approve, _) =
        pending_operation(&pending, ("trust_source_create", "adm_trust", 0));
    sqlx::query(
        "UPDATE egress_allowlist_entry SET status = 'disabled', revision = revision + 1 \
         WHERE id = 'egr_disc'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = snapshot(&pool).await;
    assert_error(
        &post(&router, KEY_SEC, &approve_uri(&operation), &approve).await,
        StatusCode::CONFLICT,
        "conflict",
    );
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The short disable of the `PATCH` (public-api API-157's exception):
/// exactly `{"status":"disabled","expected_revision":n}`.
fn short_disable(expected_revision: i64) -> Value {
    json!({"status": "disabled", "expected_revision": expected_revision})
}

/// Every column of the stored source `id`, as JSON.
async fn stored_row(pool: &PgPool, id: &str) -> Value {
    let text: String =
        sqlx::query_scalar("SELECT to_jsonb(t)::text FROM trust_source t WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap();
    serde_json::from_str(&text).unwrap()
}

/// The last audit event's columns but its ID, sequence, hash and object.
async fn last_event_columns(pool: &PgPool) -> Value {
    let text: String = sqlx::query_scalar(
        "SELECT (to_jsonb(e) - 'id' - 'sequence' - 'prev_hash' - 'object_id')::text \
         FROM audit_event e ORDER BY sequence DESC LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    serde_json::from_str(&text).unwrap()
}

async fn operations(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM administrative_operation")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The short disable is the disable-only update of the stored members:
/// applied at once (200, outcome `success`), with no acknowledgement and
/// no operation, under the gate, with it off and under
/// `single_actor_mode`; the answer is the source as it was, but `status`
/// `disabled` and the revision one more, and the stored row keeps every
/// other column (the TokenReview source's nullable members and
/// `cluster_id` included). Its audit event is the full-replace disable's
/// (the same columns but the object). The short disable of a source
/// already disabled applies the same way (a disable-only update of the
/// same members: revision one more, outcome `success`).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_short_disable_applies_the_stored_members_at_once() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let mut objects = Vec::new();
    for body in [k8s("cluster"), oidc("issuer"), uploaded("keys", "ks_1")] {
        objects.push(created(&router, &pool, &body).await);
    }
    for (object, (widening, single)) in
        objects
            .iter()
            .zip([(true, false), (false, false), (true, true)])
    {
        set_policy(&pool, widening, single).await;
        let id = object["id"].as_str().unwrap();
        let before = stored_row(&pool, id).await;
        let answer = patch(
            &router,
            KEY_TRUST,
            &source_uri("ten_a", id),
            &short_disable(1),
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
        let expected = with(
            with(object.clone(), "status", json!("disabled")),
            "revision",
            json!(2),
        );
        assert_eq!(
            answer.body,
            json!({"result": "applied", "object": expected})
        );
        let after = stored_row(&pool, id).await;
        let unchanged = |row: &Value| without(without(row.clone(), "status"), "revision");
        assert_eq!(unchanged(&after), unchanged(&before), "{id}");
        assert_eq!(
            (&after["status"], &after["revision"]),
            (&json!("disabled"), &json!(2))
        );
        let (event_id, actor, action, object_id, outcome) = last_event(&pool).await;
        assert!(event_id.starts_with("evt_"), "{event_id}");
        let actor: Value = serde_json::from_str(&actor).unwrap();
        assert_eq!(actor, json!({"id": "adm_trust", "type": "operator"}));
        assert_eq!(
            (action.as_str(), object_id.as_str(), outcome.as_str()),
            ("trust_source.update", id, "success")
        );
        assert_eq!(operations(&pool).await, 0);
    }
    let short_event = last_event_columns(&pool).await;

    // The full-replace disable of a fourth source, under the same policy:
    // the same event but its object.
    let object = created(&router, &pool, &oidc("other")).await;
    set_policy(&pool, true, true).await;
    let id = object["id"].as_str().unwrap();
    let disable = with(echo(&object), "status", json!("disabled"));
    let answer = patch(&router, KEY_TRUST, &source_uri("ten_a", id), &disable).await;
    assert_source(&answer, StatusCode::OK, ("ten_a", &disable, 2));
    assert_eq!(last_event_columns(&pool).await, short_event);

    // Again on a disabled source: applied, the revision one more.
    let id = objects[0]["id"].as_str().unwrap();
    let before = stored_row(&pool, id).await;
    let answer = patch(
        &router,
        KEY_TRUST,
        &source_uri("ten_a", id),
        &short_disable(2),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_eq!(answer.body["object"]["status"], "disabled");
    assert_eq!(answer.body["object"]["revision"], 3);
    let after = stored_row(&pool, id).await;
    assert_eq!(after, with(before, "revision", json!(3)));
    let (_, _, action, object_id, outcome) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), object_id.as_str(), outcome.as_str()),
        ("trust_source.update", id, "success")
    );
    assert_eq!(operations(&pool).await, 0);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The short disable needs no signature algorithm policy: while the stored
/// policy is not canonical, a widening update is 503 and the short disable
/// applies (200), as the full-replace disable does.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_short_disable_applies_while_the_algorithm_policy_is_unreadable() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let object = created(&router, &pool, &oidc("issuer")).await;
    let uri = source_uri("ten_a", object["id"].as_str().unwrap());
    sqlx::raw_sql(
        "ALTER TABLE instance_security_policy \
         DROP CONSTRAINT instance_security_policy_signature_algorithm_policy_check",
    )
    .execute(&pool)
    .await
    .unwrap();
    set_algorithms(&pool, "p256=blocked").await;
    set_policy(&pool, true, false).await;
    let rename = with(
        with(echo(&object), "name", json!("renamed")),
        "acknowledge_widening",
        json!(true),
    );
    let answer = patch(&router, KEY_TRUST, &uri, &rename).await;
    assert_error(&answer, StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable");
    let answer = patch(&router, KEY_TRUST, &uri, &short_disable(1)).await;
    let expected = with(
        with(object, "status", json!("disabled")),
        "revision",
        json!(2),
    );
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_eq!(
        answer.body,
        json!({"result": "applied", "object": expected})
    );
    let (_, _, action, _, outcome) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), outcome.as_str()),
        ("trust_source.update", "success")
    );
    db.drop([pool]).await;
}

/// Every refusal of a short disable writes nothing, as the full-replace
/// disable's: a moved revision (409 `stale_revision`); an unknown source
/// and another tenant's on the caller's path (404); the other tenant's
/// path, an unknown tenant and a caller without the role (403); a
/// credential that authenticates no one, and no peer before any body
/// (401). A body that is not exactly the short disable is a full replace
/// with members missing (400): `"enabled"`, a member left out, one more
/// member (the acknowledgement included).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_refused_short_disable_writes_nothing() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let object = created(&router, &pool, &oidc("issuer")).await;
    let id = object["id"].as_str().unwrap().to_owned();
    let uri = source_uri("ten_a", &id);
    let answer = post(&router, KEY_TRUST_B, SOURCES_B, &oidc("other")).await;
    assert_eq!(answer.status, StatusCode::CREATED, "{:?}", answer.body);
    let other = answer.body["object"]["id"].as_str().unwrap().to_owned();
    set_policy(&pool, true, false).await;
    let short = short_disable(1).to_string();
    let bad = StatusCode::BAD_REQUEST;
    let forbidden = StatusCode::FORBIDDEN;
    let unauthenticated = StatusCode::UNAUTHORIZED;
    let cases: Vec<(Option<&str>, String, String, StatusCode, &str)> = vec![
        (
            Some(KEY_TRUST),
            uri.clone(),
            short_disable(2).to_string(),
            StatusCode::CONFLICT,
            "stale_revision",
        ),
        (
            Some(KEY_TRUST),
            uri.clone(),
            short_disable(0).to_string(),
            StatusCode::CONFLICT,
            "stale_revision",
        ),
        (
            Some(KEY_TRUST),
            source_uri("ten_a", "tsrc_missing"),
            short.clone(),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            Some(KEY_TRUST),
            source_uri("ten_a", &other),
            short.clone(),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            Some(KEY_TRUST),
            source_uri("ten_b", &other),
            short.clone(),
            forbidden,
            "forbidden",
        ),
        (
            Some(KEY_TRUST),
            source_uri("ten_x", &id),
            short.clone(),
            forbidden,
            "forbidden",
        ),
        (
            Some(KEY_TRUST_B),
            uri.clone(),
            short.clone(),
            forbidden,
            "forbidden",
        ),
        (
            Some(KEY_SEC),
            uri.clone(),
            short.clone(),
            forbidden,
            "forbidden",
        ),
        (
            Some(KEY_AUD),
            uri.clone(),
            short.clone(),
            forbidden,
            "forbidden",
        ),
        (
            Some(KEY_CLIENT),
            uri.clone(),
            short.clone(),
            forbidden,
            "forbidden",
        ),
        (
            Some(KEY_UNKNOWN),
            uri.clone(),
            short.clone(),
            unauthenticated,
            "unauthenticated",
        ),
        (
            Some(KEY_OFF),
            uri.clone(),
            short.clone(),
            unauthenticated,
            "unauthenticated",
        ),
        (
            None,
            uri.clone(),
            short.clone(),
            unauthenticated,
            "unauthenticated",
        ),
        // No peer: 401 before the body is read, a malformed one included.
        (
            None,
            uri.clone(),
            r#"{"status":"enabled","expected_revision":1}"#.into(),
            unauthenticated,
            "unauthenticated",
        ),
        (
            None,
            uri.clone(),
            "{".into(),
            unauthenticated,
            "unauthenticated",
        ),
        (
            Some(KEY_TRUST),
            uri.clone(),
            r#"{"status":"enabled","expected_revision":1}"#.into(),
            bad,
            "invalid_request",
        ),
        (
            Some(KEY_TRUST),
            uri.clone(),
            r#"{"expected_revision":1}"#.into(),
            bad,
            "invalid_request",
        ),
        (
            Some(KEY_TRUST),
            uri.clone(),
            r#"{"status":"disabled"}"#.into(),
            bad,
            "invalid_request",
        ),
        (
            Some(KEY_TRUST),
            uri.clone(),
            with(short_disable(1), "name", json!("issuer")).to_string(),
            bad,
            "invalid_request",
        ),
        (
            Some(KEY_TRUST),
            uri.clone(),
            with(short_disable(1), "acknowledge_widening", json!(true)).to_string(),
            bad,
            "invalid_request",
        ),
    ];
    let before = snapshot(&pool).await;
    let row = stored_row(&pool, &id).await;
    for (key, uri, body, status, code) in cases {
        let answer = send(&router, key, Method::PATCH, &uri, &body).await;
        assert_eq!(
            answer.status, status,
            "{key:?} {uri} {body}: {:?}",
            answer.body
        );
        assert_eq!(
            answer.body,
            json!({ "error": code }),
            "{key:?} {uri} {body}"
        );
        assert_eq!(snapshot(&pool).await, before, "{key:?} {uri} {body}");
    }
    assert_eq!(stored_row(&pool, &id).await, row);
    // The same short disable, at the right revision, applies.
    let answer = patch(&router, KEY_TRUST, &uri, &short_disable(1)).await;
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    db.drop([pool]).await;
}

/// Every column of the stored source `id` but `status` and `revision`, as
/// the database's own text (`to_jsonb` keeps each `jsonb` number as
/// stored, and the spelling of its scale), and its `proof_bounds` as text:
/// what the short disable must keep byte for byte. A JSON value read
/// through `serde_json` would round a number beyond `f64` precision and
/// refuse one beyond its range.
async fn kept_columns(pool: &PgPool, id: &str) -> (String, String) {
    sqlx::query_as(
        "SELECT (to_jsonb(t) - 'status' - 'revision')::text, proof_bounds::text \
         FROM trust_source t WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Writes `text` as the stored `proof_bounds` of the source `id` by raw
/// SQL, the revision one more: the service cannot write a number beyond
/// `f64` precision or range.
async fn set_raw_bounds(pool: &PgPool, id: &str, text: &str) {
    sqlx::query(
        "UPDATE trust_source SET proof_bounds = $2::jsonb, revision = revision + 1 WHERE id = $1",
    )
    .bind(id)
    .bind(text)
    .execute(pool)
    .await
    .unwrap();
}

/// Stored bounds beyond `f64` precision: 17 to 20 significant digits.
const PRECISE_BOUNDS: &str = "{\"max_ttl_s\": 18446744073709551617, \
     \"skew\": 0.10000000000000000001, \"a\": 12345678901234567, \"b\": 1234567890123456789, \
     \"c\": 12345678901234567890, \"d\": -0.12345678901234567891}";

/// Stored bounds beyond `f64` range (PostgreSQL keeps `1e400` exactly, as
/// a `numeric`), nested in arrays and objects, beside a string and a key
/// that look like numbers beyond range, and a number within range.
const HUGE_BOUNDS: &str = "{\"max_ttl_s\": 1e400, \"nested\": [-1e400, [1e400], \
     {\"x\": 2.5e400}], \"s\": \"1e400\", \"1e400\": 600}";

/// The short disable is status-only (the tasks' S4 write router note (m),
/// fixed): on a row whose stored `proof_bounds` holds numbers beyond `f64`
/// precision or beyond its range (written by raw SQL), in an enabled
/// tenant and in a disabled one, under the gate, it applies at once (200,
/// the revision one more, `status` `disabled`, its `trust_source.update`
/// event with outcome `success`, no operation), and every other column,
/// the `jsonb` ones included, keeps its stored text byte for byte. Its
/// answer is the source as written, its `proof_bounds` rendered as every
/// read renders it (a number beyond precision rounded) and a number beyond
/// range clamped to the largest finite `f64` of its sign (strings and keys
/// as stored). Again on the disabled source, it applies the same way.
///
/// The full replace is unchanged: its echo of the imprecise row is
/// widening (422 without the acknowledgement; 409 `tenant_disabled` with it
/// in a disabled tenant). A row beyond range, which the full replace once
/// failed to read (500), is read with its bounds as text (the tasks' note
/// (k), done), and its disable is widening too, also when it echoes the
/// `GET`'s clamped bounds: no request's bounds equal the stored ones. The
/// `GET` of each row and the list `GET` of the page holding them answer
/// them as the short disable does (200).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_short_disable_of_bounds_beyond_f64_precision_or_range_applies() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let max = f64::MAX;
    let precise: Value = serde_json::from_str(PRECISE_BOUNDS).unwrap();
    let huge = json!({
        "max_ttl_s": max, "nested": [-max, [max], {"x": max}], "s": "1e400", "1e400": 600
    });
    let mut cases = Vec::new();
    for (bounds, answered) in [(PRECISE_BOUNDS, &precise), (HUGE_BOUNDS, &huge)] {
        for tenant in ["enabled", "disabled"] {
            let name = format!("issuer-{}-{tenant}", cases.len());
            let object = created(&router, &pool, &oidc(&name)).await;
            let id = object["id"].as_str().unwrap().to_owned();
            set_raw_bounds(&pool, &id, bounds).await;
            cases.push((object, id, bounds, answered, tenant));
        }
    }
    // Under the gate (each create above sets the policy without it).
    set_policy(&pool, true, false).await;
    let precise_id = cases[0].1.clone();
    let huge_id = cases[2].1.clone();

    // The full replace in an enabled tenant: the echo of the imprecise row
    // is widening, and so is a disable of the row beyond range, with the
    // bounds as created or as the `GET` answers them, clamped (once 500:
    // the replace could not read the stored row under its lock).
    let echoed = |object: &Value, bounds: Value| {
        with(
            with(
                with(echo(object), "expected_revision", json!(2)),
                "proof_bounds",
                bounds,
            ),
            "status",
            json!("disabled"),
        )
    };
    let before = snapshot(&pool).await;
    assert_error(
        &patch(
            &router,
            KEY_TRUST,
            &source_uri("ten_a", &precise_id),
            &echoed(&cases[0].0, precise.clone()),
        )
        .await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "widening_not_acknowledged",
    );
    for bounds in [cases[2].0["proof_bounds"].clone(), huge.clone()] {
        let body = with(
            echoed(&cases[2].0, bounds),
            "acknowledge_widening",
            json!(false),
        );
        let uri = source_uri("ten_a", &huge_id);
        assert_error(
            &patch(&router, KEY_TRUST, &uri, &body).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
    }
    // The reads answer every row as the short disable does: the imprecise
    // one rounded, the one beyond range clamped (the tasks' note (k), its
    // read part done).
    let read_object = |object: &Value, answered: &Value| {
        with(
            with(object.clone(), "revision", json!(2)),
            "proof_bounds",
            answered.clone(),
        )
    };
    let get = send(&router, Some(KEY_TRUST), Method::GET, SOURCES_A, "").await;
    assert_eq!(get.status, StatusCode::OK, "{:?}", get.body);
    let mut expected: Vec<Value> = (cases.iter())
        .map(|(object, _, _, answered, _)| read_object(object, answered))
        .collect();
    expected.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    assert_eq!(get.body, json!({"sources": expected, "next": null}));
    for (object, id, _, answered, _) in &cases {
        let uri = source_uri("ten_a", id);
        let get = send(&router, Some(KEY_TRUST), Method::GET, &uri, "").await;
        assert_eq!(get.status, StatusCode::OK, "{:?}", get.body);
        assert_eq!(get.body, read_object(object, answered));
    }
    assert_eq!(snapshot(&pool).await, before);

    for tenant in ["enabled", "disabled"] {
        set_tenant(&pool, "ten_a", tenant).await;
        for (object, id, bounds, answered, _) in cases.iter().filter(|case| case.4 == tenant) {
            let uri = source_uri("ten_a", id);
            if tenant == "disabled" {
                // The acknowledged full replace that echoes the row as the
                // `GET` answers it (rounded or clamped) is widening: 409 in
                // a disabled tenant.
                let body = with(
                    echoed(object, (*answered).clone()),
                    "acknowledge_widening",
                    json!(true),
                );
                let before = snapshot(&pool).await;
                assert_error(
                    &patch(&router, KEY_TRUST, &uri, &body).await,
                    StatusCode::CONFLICT,
                    "tenant_disabled",
                );
                assert_eq!(snapshot(&pool).await, before);
            }
            let kept = kept_columns(&pool, id).await;
            assert!(kept.1.contains(if *bounds == PRECISE_BOUNDS {
                "18446744073709551617"
            } else {
                "1000000000000000000000"
            }));
            for revision in [2, 3] {
                let answer = patch(&router, KEY_TRUST, &uri, &short_disable(revision)).await;
                assert_eq!(answer.status, StatusCode::OK, "{tenant} {:?}", answer.body);
                let expected = with(
                    with(
                        with(object.clone(), "status", json!("disabled")),
                        "revision",
                        json!(revision + 1),
                    ),
                    "proof_bounds",
                    (*answered).clone(),
                );
                assert_eq!(
                    answer.body,
                    json!({"result": "applied", "object": expected}),
                    "{tenant} {bounds}"
                );
                assert_eq!(kept_columns(&pool, id).await, kept, "{tenant} {bounds}");
                assert_eq!(
                    stored(&pool, id).await,
                    (
                        "ten_a".into(),
                        object["name"].as_str().unwrap().into(),
                        "disabled".into(),
                        revision + 1
                    )
                );
                let (_, _, action, object_id, outcome) = last_event(&pool).await;
                assert_eq!(
                    (action.as_str(), object_id.as_str(), outcome.as_str()),
                    ("trust_source.update", id.as_str(), "success")
                );
            }
        }
    }
    assert_eq!(operations(&pool).await, 0);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The levels of [`deep_bounds`]: PostgreSQL's `jsonb` takes them,
/// `serde_json` stops at its recursion limit of 128.
const DEEP: usize = 200;

/// Stored bounds nested [`DEEP`] levels (arrays in an object, a number at
/// the bottom), beside a member within range.
fn deep_bounds() -> String {
    format!(
        "{{\"max_ttl_s\": 600, \"deep\": {}1{}}}",
        "[".repeat(DEEP),
        "]".repeat(DEEP)
    )
}

/// The short disable always applies (lead ruling, 2026-12-11): on a row
/// whose stored `proof_bounds` nests deeper than `serde_json`'s recursion
/// limit (written by raw SQL), in an enabled tenant and in a disabled one,
/// under the gate, it applies at once (200, the revision one more,
/// `status` `disabled`, its `trust_source.update` event with outcome
/// `success`, no operation), and every other column, `proof_bounds`
/// included, keeps its stored text byte for byte. Its answer is the source
/// as written but `proof_bounds`, `null`: the stored bounds cannot be
/// rendered. Again on the disabled source, it applies the same way. The
/// `GET` of the row and the list `GET` of the page holding it answer it the
/// same way (200, `proof_bounds` `null`). A full replace of it, once 500,
/// reads it (the tasks' note (k), done): its disable is widening (422
/// without the acknowledgement, 409 `tenant_disabled` with it in a disabled
/// tenant) and writes nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_short_disable_of_bounds_too_deep_to_render_applies_and_answers_null() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let deep = deep_bounds();
    let mut cases = Vec::new();
    for tenant in ["enabled", "disabled"] {
        let object = created(&router, &pool, &oidc(&format!("issuer-deep-{tenant}"))).await;
        let id = object["id"].as_str().unwrap().to_owned();
        set_raw_bounds(&pool, &id, &deep).await;
        cases.push((object, id, tenant));
    }
    set_policy(&pool, true, false).await;
    for (object, id, tenant) in &cases {
        set_tenant(&pool, "ten_a", tenant).await;
        let uri = source_uri("ten_a", id);
        let before = snapshot(&pool).await;
        // The reads answer the row as the short disable does: its bounds
        // `null`, every other member as stored; the list holds both rows.
        let get = send(&router, Some(KEY_TRUST), Method::GET, &uri, "").await;
        assert_eq!(get.status, StatusCode::OK, "{tenant} {:?}", get.body);
        let read = with(
            with(object.clone(), "revision", json!(2)),
            "proof_bounds",
            Value::Null,
        );
        assert_eq!(get.body, read, "{tenant}");
        let list = send(&router, Some(KEY_TRUST), Method::GET, SOURCES_A, "").await;
        assert_eq!(list.status, StatusCode::OK, "{tenant} {:?}", list.body);
        let listed = list.body["sources"].as_array().unwrap();
        assert_eq!(listed.len(), 2, "{tenant}");
        assert!(listed.contains(&read), "{tenant}");
        assert!(listed.iter().all(|source| source["proof_bounds"].is_null()));
        assert_eq!(list.body["next"], Value::Null);
        let replace = with(
            with(echo(object), "expected_revision", json!(2)),
            "status",
            json!("disabled"),
        );
        assert_error(
            &patch(&router, KEY_TRUST, &uri, &replace).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
        if *tenant == "disabled" {
            assert_error(
                &patch(
                    &router,
                    KEY_TRUST,
                    &uri,
                    &with(replace, "acknowledge_widening", json!(true)),
                )
                .await,
                StatusCode::CONFLICT,
                "tenant_disabled",
            );
        }
        // A client that echoes the `GET`'s mutable members as a full replace
        // (`echo`: no response-only member, `expected_revision`) sends
        // `"proof_bounds": null`, which is no object: 400, before the write's
        // transaction, and nothing written; `null` is the only invalid member.
        let echoed = with(
            with(echo(&read), "status", json!("disabled")),
            "acknowledge_widening",
            json!(true),
        );
        assert_error(
            &patch(&router, KEY_TRUST, &uri, &echoed).await,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
        // Another tenant's `trust_admin` reads such a row as a source that
        // does not exist.
        assert_error(
            &send(
                &router,
                Some(KEY_TRUST_B),
                Method::GET,
                &source_uri("ten_b", id),
                "",
            )
            .await,
            StatusCode::NOT_FOUND,
            "not_found",
        );
        assert_eq!(snapshot(&pool).await, before, "{tenant}");

        let kept = kept_columns(&pool, id).await;
        assert!(kept.1.contains(&"[".repeat(DEEP)), "{}", kept.1);
        for revision in [2, 3] {
            let answer = patch(&router, KEY_TRUST, &uri, &short_disable(revision)).await;
            assert_eq!(answer.status, StatusCode::OK, "{tenant} {:?}", answer.body);
            let expected = with(
                with(
                    with(object.clone(), "status", json!("disabled")),
                    "revision",
                    json!(revision + 1),
                ),
                "proof_bounds",
                Value::Null,
            );
            assert_eq!(
                answer.body,
                json!({"result": "applied", "object": expected}),
                "{tenant}"
            );
            assert_eq!(kept_columns(&pool, id).await, kept, "{tenant}");
            assert_eq!(
                stored(&pool, id).await,
                (
                    "ten_a".into(),
                    object["name"].as_str().unwrap().into(),
                    "disabled".into(),
                    revision + 1
                )
            );
            let (_, _, action, object_id, outcome) = last_event(&pool).await;
            assert_eq!(
                (action.as_str(), object_id.as_str(), outcome.as_str()),
                ("trust_source.update", id.as_str(), "success"),
                "{tenant}"
            );
        }
    }
    assert_eq!(operations(&pool).await, 0);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Every column of the stored source `id` that a full replace echoing its
/// members leaves as stored, as the database's own text: all but
/// `proof_bounds`, `status` and `revision`.
async fn other_columns(pool: &PgPool, id: &str) -> String {
    sqlx::query_scalar(
        "SELECT (to_jsonb(t) - 'proof_bounds' - 'status' - 'revision')::text \
         FROM trust_source t WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Whether the stored `proof_bounds` of the source `id` is `jsonb`-equal to
/// `bounds`, and its status and revision.
async fn stored_bounds(pool: &PgPool, id: &str, bounds: &Value) -> (bool, String, i64) {
    sqlx::query_as(
        "SELECT proof_bounds = $2::text::jsonb, status, revision FROM trust_source WHERE id = $1",
    )
    .bind(id)
    .bind(bounds.to_string())
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The full replace reads a row whose stored `proof_bounds` holds a number
/// beyond `f64` range or nests deeper than `serde_json`'s recursion limit
/// (written by raw SQL; once 500 `server_error`, the tasks' note (k)), and
/// compares the stored bounds in the database: no request's bounds equal
/// them, so the bounds are a changed member and every replace widening.
/// The `GET` answers them clamped, or, for the row too deep, `null`, no
/// object; the clamped bounds are no shape a widening write takes
/// (IR-153), so a replace echoing them is 422 without the acknowledgement
/// and 400 `invalid_request` with it, under the gate and with it off, and
/// writes nothing.
///
/// On one row of each: its disable setting the empty bounds is 422 without
/// the acknowledgement and writes nothing; under the gate it is pending
/// with `changed` `["proof_bounds","status"]`, the row untouched, and the
/// approve applies it (200): the stored bounds are the request's, every
/// other column as stored. On another row of each, with the gate off, an
/// acknowledged replace that sets ordinary bounds applies at once (200,
/// `success_widening`), answers the written row, and stores the request's
/// bounds, every other column as stored. On a third row of each, with the
/// gate off, the disable setting the empty bounds is 422 without the
/// acknowledgement, and with it applies at once (200) as a widening write,
/// outcome `success_widening`, not the `success` of a disable-only one.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_full_replace_of_bounds_beyond_f64_range_or_too_deep_applies() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let max = f64::MAX;
    let clamped = json!({
        "max_ttl_s": max, "nested": [-max, [max], {"x": max}], "s": "1e400", "1e400": 600
    });
    let deep = deep_bounds();
    // The bounds each disable below sends: conforming, unlike the stored.
    let echoed = &json!({});
    // A replace echoing the clamped bounds of the `GET`: 422 without the
    // acknowledgement, 400 with it, nothing written.
    let refused_echo = async |uri: &str, disable: &Value| {
        let echo = with(disable.clone(), "proof_bounds", clamped.clone());
        let before = snapshot(&pool).await;
        assert_error(
            &patch(&router, KEY_TRUST, uri, &echo).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
        let echo = with(echo, "acknowledge_widening", json!(true));
        assert_error(
            &patch(&router, KEY_TRUST, uri, &echo).await,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
        assert_eq!(snapshot(&pool).await, before);
    };
    for raw in [HUGE_BOUNDS, deep.as_str()] {
        let mut rows = Vec::new();
        for case in ["gated", "replaced", "disabled"] {
            let name = format!("issuer-{}-{case}", raw.len());
            let object = created(&router, &pool, &oidc(&name)).await;
            let id = object["id"].as_str().unwrap().to_owned();
            set_raw_bounds(&pool, &id, raw).await;
            rows.push((object, id));
        }

        // Under the gate: the disable echoing the `GET` but its bounds.
        set_policy(&pool, true, false).await;
        let (object, id) = &rows[0];
        let uri = source_uri("ten_a", id);
        let get = send(&router, Some(KEY_TRUST), Method::GET, &uri, "").await;
        assert_eq!(get.status, StatusCode::OK, "{:?}", get.body);
        let rendered = if raw == HUGE_BOUNDS {
            &clamped
        } else {
            &Value::Null
        };
        assert_eq!(&get.body["proof_bounds"], rendered);
        let disable = with(
            with(echo(&get.body), "status", json!("disabled")),
            "proof_bounds",
            echoed.clone(),
        );
        let (others, kept) = (
            other_columns(&pool, id).await,
            kept_columns(&pool, id).await,
        );
        refused_echo(&uri, &disable).await;
        let before = snapshot(&pool).await;
        assert_error(
            &patch(&router, KEY_TRUST, &uri, &disable).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
        assert_eq!(snapshot(&pool).await, before);
        let acknowledged = with(disable.clone(), "acknowledge_widening", json!(true));
        let pending = patch(&router, KEY_TRUST, &uri, &acknowledged).await;
        let (operation, approve, plan) =
            pending_operation(&pending, ("trust_source_update", "adm_trust", 2));
        assert_eq!(plan["changed"], json!(["proof_bounds", "status"]));
        assert_eq!(kept_columns(&pool, id).await, kept);
        let approved = post(&router, KEY_SEC, &approve_uri(&operation), &approve).await;
        assert_eq!(approved.status, StatusCode::OK, "{:?}", approved.body);
        let written = with(
            with(object.clone(), "status", json!("disabled")),
            "proof_bounds",
            echoed.clone(),
        );
        assert_eq!(approved.body["object"], with(written, "revision", json!(3)));
        assert_eq!(
            stored_bounds(&pool, id, echoed).await,
            (true, "disabled".into(), 3)
        );
        assert_eq!(other_columns(&pool, id).await, others);

        // With the gate off: an acknowledged replace setting ordinary
        // bounds applies at once.
        set_policy(&pool, false, false).await;
        let (object, id) = &rows[1];
        let uri = source_uri("ten_a", id);
        let bounds = json!({"max_lifetime_seconds": 900});
        let replace = with(
            with(
                with(echo(object), "expected_revision", json!(2)),
                "proof_bounds",
                bounds.clone(),
            ),
            "acknowledge_widening",
            json!(true),
        );
        let others = other_columns(&pool, id).await;
        let answer = patch(&router, KEY_TRUST, &uri, &replace).await;
        let written = assert_source(&answer, StatusCode::OK, ("ten_a", &replace, 3));
        assert_eq!(
            written,
            with(
                with(object.clone(), "proof_bounds", bounds.clone()),
                "revision",
                json!(3)
            )
        );
        let (_, _, action, object_id, outcome) = last_event(&pool).await;
        assert_eq!(
            (action.as_str(), object_id.as_str(), outcome.as_str()),
            ("trust_source.update", id.as_str(), "success_widening")
        );
        assert_eq!(
            stored_bounds(&pool, id, &bounds).await,
            (true, "enabled".into(), 3)
        );
        assert_eq!(other_columns(&pool, id).await, others);
        let get = send(&router, Some(KEY_TRUST), Method::GET, &uri, "").await;
        assert_eq!(get.body, written);

        // With the gate off: the disable setting other bounds is still
        // widening, never disable-only: 422 without the acknowledgement,
        // writing nothing; with it, applied at once (200) with outcome
        // `success_widening`, not `success`. The echo of the clamped bounds
        // is refused as under the gate.
        let (object, id) = &rows[2];
        let uri = source_uri("ten_a", id);
        let disable = with(
            with(
                with(echo(object), "expected_revision", json!(2)),
                "status",
                json!("disabled"),
            ),
            "proof_bounds",
            echoed.clone(),
        );
        let others = other_columns(&pool, id).await;
        refused_echo(&uri, &disable).await;
        let before = snapshot(&pool).await;
        assert_error(
            &patch(&router, KEY_TRUST, &uri, &disable).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
        assert_eq!(snapshot(&pool).await, before);
        let acknowledged = with(disable, "acknowledge_widening", json!(true));
        let answer = patch(&router, KEY_TRUST, &uri, &acknowledged).await;
        assert_source(&answer, StatusCode::OK, ("ten_a", &acknowledged, 3));
        let (_, _, action, object_id, outcome) = last_event(&pool).await;
        assert_eq!(
            (action.as_str(), object_id.as_str(), outcome.as_str()),
            ("trust_source.update", id.as_str(), "success_widening")
        );
        assert_eq!(
            stored_bounds(&pool, id, echoed).await,
            (true, "disabled".into(), 3)
        );
        assert_eq!(other_columns(&pool, id).await, others);
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The short disable writes `status` and `revision` and no other column:
/// on sources of every kind, with every nullable member their kind sets
/// (the TokenReview source's included), the other columns keep their
/// stored text byte for byte, a `proof_bounds` number spelled with a
/// scale (`600.0`, which `jsonb` keeps) and a key order included.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_short_disable_writes_the_status_and_the_revision_alone() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    for body in [k8s("cluster"), oidc("issuer"), uploaded("keys", "ks_1")] {
        let object = created(&router, &pool, &body).await;
        let id = object["id"].as_str().unwrap();
        set_raw_bounds(&pool, id, "{\"z\": 600.0, \"a\": [1.50, -0.0]}").await;
        let kept = kept_columns(&pool, id).await;
        assert!(
            kept.1.contains("600.0") && kept.1.contains("1.50"),
            "{}",
            kept.1
        );
        let answer = patch(
            &router,
            KEY_TRUST,
            &source_uri("ten_a", id),
            &short_disable(2),
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
        assert_eq!(kept_columns(&pool, id).await, kept, "{id}");
        let (_, _, status, revision) = stored(&pool, id).await;
        assert_eq!((status.as_str(), revision), ("disabled", 3));
    }
    db.drop([pool]).await;
}

/// The number of audit events of `action`.
async fn events_of(pool: &PgPool, action: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_event WHERE action = $1")
        .bind(action)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The short disable adds no algorithm name, so the signature algorithm
/// policy neither refuses it nor flags it: a source whose stored name the
/// policy flags, or refuses, since it was written takes the short disable
/// (200, outcome `success`), and no `trust_source.use_flagged_algorithm`
/// event is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_short_disable_is_neither_flagged_nor_refused_for_a_stored_algorithm() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let flagged = created(&router, &pool, &oidc("flagged")).await;
    let refused = created(&router, &pool, &oidc("refused")).await;
    set_policy(&pool, true, false).await;
    for (object, policy) in [(&flagged, P256_FLAGGED), (&refused, P256_REFUSED)] {
        set_algorithms(&pool, policy).await;
        let id = object["id"].as_str().unwrap();
        let answer = patch(
            &router,
            KEY_TRUST,
            &source_uri("ten_a", id),
            &short_disable(1),
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK, "{policy}: {:?}", answer.body);
        assert_eq!(answer.body["object"]["status"], "disabled");
        assert_eq!(answer.body["object"]["algorithms"], json!(["ES256"]));
        let (_, _, action, object_id, outcome) = last_event(&pool).await;
        assert_eq!(
            (action.as_str(), object_id.as_str(), outcome.as_str()),
            ("trust_source.update", id, "success"),
            "{policy}"
        );
    }
    assert_eq!(
        events_of(&pool, "trust_source.use_flagged_algorithm").await,
        0
    );
    db.drop([pool]).await;
}

/// A short disable moves the revision, so a widening update pending at the
/// earlier revision is 409 `not_approvable` at its approve (the approver
/// cannot fix it; lead ruling, 2026-12-12), and applies nothing: the source
/// stays disabled under its old name, and the operation stays pending.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_short_disable_makes_a_pending_update_stale() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let object = created(&router, &pool, &oidc("issuer")).await;
    let id = object["id"].as_str().unwrap().to_owned();
    let uri = source_uri("ten_a", &id);
    set_policy(&pool, true, false).await;
    let rename = with(
        with(echo(&object), "name", json!("renamed")),
        "acknowledge_widening",
        json!(true),
    );
    let pending = patch(&router, KEY_TRUST, &uri, &rename).await;
    let (operation, approve, _) =
        pending_operation(&pending, ("trust_source_update", "adm_trust", 1));
    let answer = patch(&router, KEY_TRUST, &uri, &short_disable(1)).await;
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    let before = snapshot(&pool).await;
    assert_error(
        &post(&router, KEY_SEC, &approve_uri(&operation), &approve).await,
        StatusCode::CONFLICT,
        "not_approvable",
    );
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(
        stored(&pool, &id).await,
        ("ten_a".into(), "issuer".into(), "disabled".into(), 2)
    );
    assert_eq!(outcome(&pool, &operation).await, "pending");
    db.drop([pool]).await;
}

/// An approve whose plan the stored state refuses in a way the approver
/// cannot fix is 409 `not_approvable` (lead ruling, 2026-12-12), without
/// `Retry-After`, not the direct write's `conflict` or `stale_revision`: a
/// pending create whose name was taken since the request, a pending update
/// whose source moved since (a direct rename, and the short disable), and a
/// pending rename to a name taken since. Nothing is applied, each operation
/// stays pending, and its cancel and reject stay allowed. The same
/// conditions on the direct writes (the create, the full update and the
/// short disable) answer 409 `conflict` and `stale_revision`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_approve_the_stored_state_refuses_is_not_approvable() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let issuer = created(&router, &pool, &oidc("issuer")).await;
    let other = created(&router, &pool, &oidc("other")).await;
    let third = created(&router, &pool, &oidc("third")).await;
    let uri = |object: &Value| source_uri("ten_a", object["id"].as_str().unwrap());
    let rename = |object: &Value, name: &str| {
        with(
            with(echo(object), "name", json!(name)),
            "acknowledge_widening",
            json!(true),
        )
    };
    let update = ("trust_source_update", "adm_trust", 1);

    // Under the gate: a create, and three renames at revision 1.
    set_policy(&pool, true, false).await;
    let answer = post(&router, KEY_TRUST, SOURCES_A, &oidc("fresh")).await;
    let (create_op, create_echo, _) =
        pending_operation(&answer, ("trust_source_create", "adm_trust", 0));
    let answer = patch(
        &router,
        KEY_TRUST,
        &uri(&issuer),
        &rename(&issuer, "renamed"),
    )
    .await;
    let (moved_op, moved_echo, _) = pending_operation(&answer, update);
    let answer = patch(
        &router,
        KEY_TRUST,
        &uri(&third),
        &rename(&third, "renamed_3"),
    )
    .await;
    let (disabled_op, disabled_echo, _) = pending_operation(&answer, update);
    let answer = patch(&router, KEY_TRUST, &uri(&other), &rename(&other, "wanted")).await;
    let (taken_op, taken_echo, _) = pending_operation(&answer, update);

    // Since the requests, with the gate off: the names `fresh` and
    // `wanted` taken, `issuer` renamed and `third` disabled.
    set_policy(&pool, false, false).await;
    created(&router, &pool, &oidc("fresh")).await;
    created(&router, &pool, &oidc("wanted")).await;
    let answer = patch(&router, KEY_TRUST, &uri(&issuer), &rename(&issuer, "moved")).await;
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    let answer = patch(&router, KEY_TRUST, &uri(&third), &short_disable(1)).await;
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);

    let before = snapshot(&pool).await;
    for (operation, echo) in [
        (&create_op, &create_echo),
        (&moved_op, &moved_echo),
        (&disabled_op, &disabled_echo),
        (&taken_op, &taken_echo),
    ] {
        let answer = post(&router, KEY_SEC, &approve_uri(operation), echo).await;
        assert_error(&answer, StatusCode::CONFLICT, "not_approvable");
        assert_eq!(answer.retry_after, None);
        assert_eq!(outcome(&pool, operation).await, "pending", "{operation}");
    }
    assert_eq!(snapshot(&pool).await, before);

    // The same conditions on the direct writes (the gate off) keep their
    // codes.
    for key in [KEY_TRUST, KEY_BOTH] {
        assert_error(
            &post(&router, key, SOURCES_A, &oidc("fresh")).await,
            StatusCode::CONFLICT,
            "conflict",
        );
    }
    assert_error(
        &patch(&router, KEY_TRUST, &uri(&issuer), &rename(&issuer, "again")).await,
        StatusCode::CONFLICT,
        "stale_revision",
    );
    assert_error(
        &patch(&router, KEY_TRUST, &uri(&third), &short_disable(1)).await,
        StatusCode::CONFLICT,
        "stale_revision",
    );
    assert_error(
        &patch(&router, KEY_TRUST, &uri(&other), &rename(&other, "wanted")).await,
        StatusCode::CONFLICT,
        "conflict",
    );
    assert_eq!(snapshot(&pool).await, before);

    // Each refused operation can still be cancelled or rejected.
    let cancelled = post(
        &router,
        KEY_TRUST,
        &format!("{OP_A}/{create_op}/cancel"),
        &json!({}),
    )
    .await;
    assert_eq!(
        (cancelled.status, cancelled.body),
        (
            StatusCode::OK,
            json!({"id": create_op, "outcome": "cancelled"})
        )
    );
    let rejected = post(
        &router,
        KEY_SEC,
        &format!("{OP_A}/{moved_op}/reject"),
        &json!({}),
    )
    .await;
    assert_eq!(
        (rejected.status, rejected.body),
        (
            StatusCode::OK,
            json!({"id": moved_op, "outcome": "rejected"})
        )
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A short disable changes no destination, so the egress entry of the
/// stored one is never checked: disabled since the source was written, it
/// does not block the short disable (200).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_short_disable_ignores_a_disabled_egress_entry() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let object = created(&router, &pool, &oidc("issuer")).await;
    assert_eq!(object["discovery_url"], DISCOVERY);
    sqlx::query(
        "UPDATE egress_allowlist_entry SET status = 'disabled', revision = revision + 1 \
         WHERE id = 'egr_disc'",
    )
    .execute(&pool)
    .await
    .unwrap();
    set_policy(&pool, true, false).await;
    let uri = source_uri("ten_a", object["id"].as_str().unwrap());
    let answer = patch(&router, KEY_TRUST, &uri, &short_disable(1)).await;
    let expected = with(
        with(object, "status", json!("disabled")),
        "revision",
        json!(2),
    );
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_eq!(
        answer.body,
        json!({"result": "applied", "object": expected})
    );
    db.drop([pool]).await;
}

/// `status` set on the tenant `id` with plain SQL (its revision advanced).
async fn set_tenant(pool: &PgPool, id: &str, status: &str) {
    sqlx::query("UPDATE tenant SET status = $2, revision = revision + 1 WHERE id = $1")
        .bind(id)
        .bind(status)
        .execute(pool)
        .await
        .unwrap();
}

/// The outcome of the operation `id`.
async fn outcome(pool: &PgPool, id: &str) -> String {
    sqlx::query_scalar("SELECT outcome FROM administrative_operation WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A disabled tenant takes no trust source create and no widening update
/// (lead ruling, 2026-12-11): 409 `tenant_disabled` whatever the gate
/// (applied at once with it off, single-actor, or pending), a disabled
/// create, a rename, a re-enable and an echo of an enabled source alike,
/// checked after the authorization (another tenant's `trust_admin`, an
/// auditor, a `security_admin` and a `client_admin` are still 403, an
/// unknown tenant too, each answer the same bytes, headers and status as in
/// the enabled tenant, so the status is no oracle), after the flag (422 first) and, for an update,
/// after the source's own 404 and 409 `stale_revision` (only the stored row
/// gives the class). Nothing is written and no operation is created. A
/// disable-only update still applies (200, outcome `success`): a full
/// replace that disables, the short disable, and both again on a source
/// already disabled (the revision one more). Once the tenant is enabled
/// again, the same create and update apply.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_disabled_tenant_takes_no_source_create_or_widening_update() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let live = created(&router, &pool, &oidc("issuer")).await;
    let off = created(
        &router,
        &pool,
        &with(oidc("off"), "status", json!("disabled")),
    )
    .await;
    let other = created(&router, &pool, &oidc("other")).await;
    let live_uri = source_uri("ten_a", live["id"].as_str().unwrap());
    let off_uri = source_uri("ten_a", off["id"].as_str().unwrap());
    let other_uri = source_uri("ten_a", other["id"].as_str().unwrap());
    let acknowledged = |body: Value| with(body, "acknowledge_widening", json!(true));
    let rename = acknowledged(with(echo(&live), "name", json!("renamed")));
    let moved = acknowledged(with(echo(&live), "discovery_url", json!(DISCOVERY_2)));
    let disable_and_rename = with(rename.clone(), "status", json!("disabled"));
    let enable = acknowledged(with(echo(&off), "status", json!("enabled")));
    let unchanged = acknowledged(echo(&live));
    // The caller's refusals, as received (status, headers, body bytes):
    // another tenant's `trust_admin`, the auditor, a `security_admin`, a
    // `client_admin`, and a tenant that does not exist.
    let refusals = async |router: &Router| {
        let mut answers = Vec::new();
        for key in [KEY_TRUST_B, KEY_AUD, KEY_SEC, KEY_CLIENT] {
            answers.push(post(router, key, SOURCES_A, &oidc("new")).await);
            answers.push(patch(router, key, &live_uri, &rename).await);
        }
        let unknown = "/admin/v1/tenants/ten_x/trust-sources";
        answers.push(post(router, KEY_TRUST, unknown, &oidc("new")).await);
        for answer in &answers {
            assert_error(answer, StatusCode::FORBIDDEN, "forbidden");
        }
        answers.iter().map(Answer::raw).collect::<Vec<_>>()
    };
    let enabled_refusals = refusals(&router).await;
    set_tenant(&pool, "ten_a", "disabled").await;

    let before = snapshot(&pool).await;
    for (widening, single) in [(false, false), (true, false), (true, true)] {
        set_policy(&pool, widening, single).await;
        for key in [KEY_TRUST, KEY_BOTH] {
            for body in [
                oidc("new"),
                with(oidc("new"), "status", json!("disabled")),
                k8s("cluster"),
                uploaded("keys", "ks_1"),
            ] {
                let answer = post(&router, key, SOURCES_A, &body).await;
                assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
            }
            for (uri, body) in [
                (&live_uri, &rename),
                (&live_uri, &moved),
                (&live_uri, &disable_and_rename),
                (&live_uri, &unchanged),
                (&off_uri, &enable),
            ] {
                let answer = patch(&router, key, uri, body).await;
                assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
            }
        }
        // The caller's refusals first, byte for byte those of the enabled
        // tenant: no oracle of the tenant's status.
        assert_eq!(refusals(&router).await, enabled_refusals);
        // The flag before the tenant.
        let answer = post(
            &router,
            KEY_TRUST,
            SOURCES_A,
            &without(oidc("new"), "acknowledge_widening"),
        )
        .await;
        assert_error(
            &answer,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
        let answer = patch(
            &router,
            KEY_TRUST,
            &live_uri,
            &without(rename.clone(), "acknowledge_widening"),
        )
        .await;
        assert_error(
            &answer,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        );
        // An update's own 404 and 409 before the tenant.
        let answer = patch(
            &router,
            KEY_TRUST,
            &source_uri("ten_a", "tsrc_missing"),
            &rename,
        )
        .await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        let answer = patch(
            &router,
            KEY_TRUST,
            &live_uri,
            &with(rename.clone(), "expected_revision", json!(7)),
        )
        .await;
        assert_error(&answer, StatusCode::CONFLICT, "stale_revision");
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(operations(&pool).await, 0);

    // Disable-only updates narrow: each applies in the disabled tenant,
    // under the gate and with it off, with outcome `success`.
    let mut revisions = Vec::new();
    for (widening, (uri, body)) in [true, false].into_iter().zip([
        (&live_uri, with(echo(&live), "status", json!("disabled"))),
        (&other_uri, short_disable(1)),
    ]) {
        set_policy(&pool, widening, false).await;
        let answer = patch(&router, KEY_TRUST, uri, &body).await;
        assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
        assert_eq!(answer.body["object"]["status"], "disabled");
        assert_eq!(answer.body["object"]["revision"], 2);
        let (_, _, action, _, outcome) = last_event(&pool).await;
        assert_eq!(
            (action.as_str(), outcome.as_str()),
            ("trust_source.update", "success")
        );
        revisions.push(answer.body["object"].clone());
    }
    // A source already disabled: the full replace that echoes it and the
    // short disable, the revision one more each.
    set_policy(&pool, true, false).await;
    let answer = patch(&router, KEY_TRUST, &off_uri, &echo(&off)).await;
    let echoed = assert_source(&answer, StatusCode::OK, ("ten_a", &echo(&off), 2));
    let answer = patch(&router, KEY_TRUST, &off_uri, &short_disable(2)).await;
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_eq!(answer.body["object"], with(echoed, "revision", json!(3)));
    let (_, _, action, _, outcome) = last_event(&pool).await;
    assert_eq!(
        (action.as_str(), outcome.as_str()),
        ("trust_source.update", "success")
    );
    assert_eq!(operations(&pool).await, 0);

    // Enabled again: the same create applies at once or goes pending, and a
    // widening update applies.
    set_tenant(&pool, "ten_a", "enabled").await;
    set_policy(&pool, false, false).await;
    created(&router, &pool, &oidc("new")).await;
    set_policy(&pool, true, false).await;
    let pending = post(&router, KEY_TRUST, SOURCES_A, &oidc("newer")).await;
    pending_operation(&pending, ("trust_source_create", "adm_trust", 0));
    set_policy(&pool, false, false).await;
    let enable = acknowledged(with(echo(&revisions[0]), "status", json!("enabled")));
    let answer = patch(&router, KEY_TRUST, &live_uri, &enable).await;
    assert_source(&answer, StatusCode::OK, ("ten_a", &enable, 3));
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A pending create and pending widening updates (a rename, a re-enable, a
/// disable that also renames, whose plan's `status` is `disabled`)
/// requested while their tenant was enabled and approved after it was
/// disabled are 409 `tenant_disabled` (lead ruling, 2026-12-11), after the
/// approval's authorization: the requester, another tenant's
/// `trust_admin`, the tenant's auditor, and a requester approving its own
/// operation are 403 first, the same status, headers and body bytes as
/// while the tenant was enabled, so the status is no oracle. Nothing is applied and each
/// operation stays pending. A cancel and a reject of such an operation
/// still revoke it (200). Once the tenant is enabled again, the same
/// approvals apply.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_approve_of_a_source_write_in_a_disabled_tenant_is_409_and_applies_nothing() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let live = created(&router, &pool, &oidc("issuer")).await;
    let off = created(
        &router,
        &pool,
        &with(oidc("off"), "status", json!("disabled")),
    )
    .await;
    let third = created(&router, &pool, &oidc("third")).await;
    let live_uri = source_uri("ten_a", live["id"].as_str().unwrap());
    let off_uri = source_uri("ten_a", off["id"].as_str().unwrap());
    let third_uri = source_uri("ten_a", third["id"].as_str().unwrap());
    let acknowledged = |body: Value| with(body, "acknowledge_widening", json!(true));
    set_policy(&pool, true, false).await;
    let (create_op, create_echo, _) = pending_operation(
        &post(&router, KEY_TRUST, SOURCES_A, &oidc("new")).await,
        ("trust_source_create", "adm_trust", 0),
    );
    let rename = acknowledged(with(echo(&live), "name", json!("renamed")));
    let (rename_op, rename_echo, _) = pending_operation(
        &patch(&router, KEY_TRUST, &live_uri, &rename).await,
        ("trust_source_update", "adm_trust", 1),
    );
    let enable = acknowledged(with(echo(&off), "status", json!("enabled")));
    let (enable_op, enable_echo, _) = pending_operation(
        &patch(&router, KEY_TRUST, &off_uri, &enable).await,
        ("trust_source_update", "adm_trust", 1),
    );
    // A disable that also renames: its plan's `status` is `disabled`, yet
    // it widens.
    let disable_and_rename = acknowledged(with(
        with(echo(&third), "name", json!("third-renamed")),
        "status",
        json!("disabled"),
    ));
    let (narrowing_op, narrowing_echo, _) = pending_operation(
        &patch(&router, KEY_TRUST, &third_uri, &disable_and_rename).await,
        ("trust_source_update", "adm_trust", 1),
    );
    let (own_op, own_echo, _) = pending_operation(
        &post(&router, KEY_BOTH, SOURCES_A, &oidc("own")).await,
        ("trust_source_create", "adm_both", 0),
    );
    let (cancel_op, _, _) = pending_operation(
        &post(&router, KEY_TRUST, SOURCES_A, &oidc("cancelled")).await,
        ("trust_source_create", "adm_trust", 0),
    );
    let moved = acknowledged(with(echo(&live), "discovery_url", json!(DISCOVERY_2)));
    let (reject_op, _, _) = pending_operation(
        &patch(&router, KEY_TRUST, &live_uri, &moved).await,
        ("trust_source_update", "adm_trust", 1),
    );
    let ops = [
        (&create_op, &create_echo),
        (&rename_op, &rename_echo),
        (&enable_op, &enable_echo),
        (&narrowing_op, &narrowing_echo),
    ];
    // What the refused callers are told, as received (status, headers,
    // body bytes): each a 403.
    let refusals = async |router: &Router| {
        let mut answers = Vec::new();
        for (id, echo) in ops {
            for key in [KEY_TRUST, KEY_TRUST_B, KEY_AUD, KEY_CLIENT] {
                answers.push(post(router, key, &approve_uri(id), echo).await);
            }
        }
        answers.push(post(router, KEY_BOTH, &approve_uri(&own_op), &own_echo).await);
        for answer in &answers {
            assert_error(answer, StatusCode::FORBIDDEN, "forbidden");
        }
        answers.iter().map(Answer::raw).collect::<Vec<_>>()
    };
    let enabled_refusals = refusals(&router).await;
    set_tenant(&pool, "ten_a", "disabled").await;

    let before = snapshot(&pool).await;
    assert_eq!(refusals(&router).await, enabled_refusals);
    for (id, echo) in ops.into_iter().chain([(&own_op, &own_echo)]) {
        let answer = post(&router, KEY_SEC, &approve_uri(id), echo).await;
        assert_error(&answer, StatusCode::CONFLICT, "tenant_disabled");
        assert_eq!(outcome(&pool, id).await, "pending", "{id}");
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(sources(&pool).await, 3);
    assert_eq!(
        stored(&pool, live["id"].as_str().unwrap()).await,
        ("ten_a".into(), "issuer".into(), "enabled".into(), 1)
    );
    assert_eq!(
        stored(&pool, off["id"].as_str().unwrap()).await,
        ("ten_a".into(), "off".into(), "disabled".into(), 1)
    );

    // A cancel and a reject narrow: both still revoke.
    for (key, id, verb, expected) in [
        (KEY_TRUST, &cancel_op, "cancel", "cancelled"),
        (KEY_SEC, &reject_op, "reject", "rejected"),
    ] {
        let answer = post(&router, key, &format!("{OP_A}/{id}/{verb}"), &json!({})).await;
        assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
        assert_eq!(answer.body, json!({"id": id, "outcome": expected}));
        assert_eq!(outcome(&pool, id).await, expected);
    }

    // Enabled again: the same approvals apply.
    set_tenant(&pool, "ten_a", "enabled").await;
    for (id, echo) in ops.into_iter().chain([(&own_op, &own_echo)]) {
        let answer = post(&router, KEY_SEC, &approve_uri(id), echo).await;
        assert_eq!(answer.status, StatusCode::OK, "{id}: {:?}", answer.body);
        assert_eq!(answer.body["result"], "applied");
        assert_eq!(outcome(&pool, id).await, "applied", "{id}");
    }
    assert_eq!(
        stored(&pool, live["id"].as_str().unwrap()).await,
        ("ten_a".into(), "renamed".into(), "enabled".into(), 2)
    );
    assert_eq!(
        stored(&pool, off["id"].as_str().unwrap()).await,
        ("ten_a".into(), "off".into(), "enabled".into(), 2)
    );
    assert_eq!(
        stored(&pool, third["id"].as_str().unwrap()).await,
        ("ten_a".into(), "third-renamed".into(), "disabled".into(), 2)
    );
    assert_eq!(sources(&pool).await, 5);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}
