//! The first write routes of the admin router (S4-1) on a real database,
//! driven with `tower::ServiceExt::oneshot` through the tests' fake
//! acceptor (`admin_http::test_support::with_admin_peer`): the approve of
//! a pending keyset version create, trust source create and widening
//! toggle, which applies the object and answers it; the refusals of a
//! wrong digest, a moved revision, a self-approval and an operation outside
//! the path; the cancel and reject twins, with the 404 of a tenant path and
//! the 403 of the instance path; the widening toggle applied under
//! `single_actor_mode` (200) or pending (202), and its acknowledgement,
//! checked after the authorization and whatever the current value; an
//! expired operation, which may still be cancelled or rejected but not
//! approved; and 401 for a credential that authenticates no one on every
//! route, and for a credential on a key the signature algorithm policy
//! blocks on every write and dry run route (slice 4), with nothing written
//! by any refusal.
//!
//! The operators, tenants, keyset, egress entry and policy row are seeded
//! with plain SQL; the pending keyset and source operations come from the
//! library's own gated submissions, the toggle's from its route.
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` (see
//! `common/mod.rs`); each creates and drops its own database. They are
//! registry tests, not conformance scenarios.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::{
    sync::{Arc, LazyLock},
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
        ACTION_READ_ROUTES, ADMIN_DRY_RUN_ROUTES, ADMIN_WRITE_ROUTES, ASSIGNMENT_READ_ROUTES,
        AdminState, BINDING, BINDING_READ_ROUTES, BINDINGS, CHECKER_READ_ROUTES,
        EGRESS_READ_ROUTES, GRANT, GRANT_AUDIENCE, GRANT_AUDIENCES, GRANT_BINDING, GRANT_BINDINGS,
        GRANT_READ_ROUTES, GRANTS, ISSUER_KEY, ISSUER_KEYS, KEYSET_READ_ROUTES,
        OPERATOR_READ_ROUTES, POLICY_READ_ROUTES, PRINCIPAL, PRINCIPAL_READ_ROUTES, PRINCIPALS,
        RESOURCE_SERVER_READ_ROUTES, SERVICE, SERVICE_AUDIENCE, SERVICE_AUDIENCES,
        SERVICE_READ_ROUTES, SERVICES, SOURCE_READ_ROUTES, TENANT, TENANT_READ_ROUTES, TENANTS,
        admin_router,
        test_support::{with_admin_peer, with_admin_peer_anchored},
    },
    ids::test_support::SequentialIds,
    jwk::{Algorithm, DEFAULT_ALLOWED_ALGORITHMS},
    operation::{Clock, DigestEnvelope, Gated, PendingOperation, Submission},
    persistence::{
        self, PgPool,
        registry::{
            AssertionProfile, ChainVerdict, JsonObject, NewTrustSource, ReplayMode, Status,
            TrustSourceKind, verify_audit_chain,
        },
    },
    trust::{NewKeysetVersion, submit_create_source, submit_create_version, validate_upload},
};
use tower::ServiceExt;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
/// One hour in microseconds: the server's clock is `T0` plus this.
const HOUR: u64 = 3_600_000_000;
/// 24 hours in microseconds: an operation's lifetime.
const DAY: u64 = 86_400_000_000;
const ALLOWED: &[Algorithm] = DEFAULT_ALLOWED_ALGORITHMS;

/// `ten_a`'s `trust_admin`, the requester of the tenant operations.
const KEY_TRUST: &str = "spki-sha256:trust";
/// Another `trust_admin` of `ten_a`.
const KEY_TRUST2: &str = "spki-sha256:trust2";
/// `ten_b`'s `trust_admin`.
const KEY_TRUST_B: &str = "spki-sha256:trust_b";
/// Instance `security_admin`s: the approvers, and the toggle's requester.
const KEY_SEC1: &str = "spki-sha256:sec1";
const KEY_SEC2: &str = "spki-sha256:sec2";
/// `ten_a`'s `auditor`: reads, never writes.
const KEY_AUD: &str = "spki-sha256:aud";
/// No credential has it.
const KEY_UNKNOWN: &str = "spki-sha256:unknown";
/// A disabled credential of an instance `security_admin`.
const KEY_OFF: &str = "spki-sha256:off";
/// The keys that authenticate no one.
const UNAUTHENTICATED: [&str; 2] = [KEY_UNKNOWN, KEY_OFF];

const DISCOVERY: &str = "https://issuer.example/.well-known/openid-configuration";

// The RFC 7517 appendix A.1 P-256 key (see `service/tests/keyset_approval.rs`).
const A_X: &str = "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4";
const A_Y: &str = "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM";

static PROVENANCE: LazyLock<JsonObject> =
    LazyLock::new(|| object(json!({"supplied_by": "operator", "via": ["upload"]})));

fn at(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0 + micros)
}

fn micros(micros: u64) -> i64 {
    i64::try_from(T0 + micros).unwrap()
}

fn object(value: Value) -> JsonObject {
    match value {
        Value::Object(members) => members,
        other => panic!("not an object: {other}"),
    }
}

/// The server's clock: fixed, this many microseconds after `T0`.
struct FixedClock(u64);

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        at(self.0)
    }
}

/// The admin router on `pool`, with the clock one hour after `T0` and
/// sequential IDs.
fn router(pool: &PgPool) -> Router {
    let state = AdminState::new(pool.clone(), Arc::new(FixedClock(HOUR)))
        .with_ids(Arc::new(SequentialIds::new()));
    admin_router(state)
}

/// As [`router`], with the clock `micros` after `T0` and IDs seeded with
/// `micros`, so they never repeat those of [`router`] on the same database.
fn router_at(pool: &PgPool, micros: u64) -> Router {
    let state = AdminState::new(pool.clone(), Arc::new(FixedClock(micros)))
        .with_ids(Arc::new(SequentialIds::with_seed(micros)));
    admin_router(state)
}

/// The seeded database (plain SQL): the policy row (revision 1,
/// `widening_second_approver` on, `single_actor_mode` off), the tenants
/// `ten_a` (keyset `ks_1`) and `ten_b`, the enabled egress entry of
/// [`DISCOVERY`], and the operators of the `KEY_*` constants, each with
/// one credential.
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
         INSERT INTO trust_keyset (id, tenant_id, name, status) \
           VALUES ('ks_1', 'ten_a', 'keyset-1', 'enabled'); \
         INSERT INTO egress_allowlist_entry (id, purpose, exact_destination, status) \
           VALUES ('egr_disc', 'oidc_discovery', \
                   'https://issuer.example/.well-known/openid-configuration', 'enabled');",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (on, a) = ("enabled", Some("ten_a"));
    for (admin, key, credential_status, role, tenant) in [
        ("adm_trust", KEY_TRUST, on, "trust_admin", a),
        ("adm_trust2", KEY_TRUST2, on, "trust_admin", a),
        ("adm_trust_b", KEY_TRUST_B, on, "trust_admin", Some("ten_b")),
        ("adm_sec1", KEY_SEC1, on, "security_admin", None),
        ("adm_sec2", KEY_SEC2, on, "security_admin", None),
        ("adm_aud", KEY_AUD, on, "auditor", a),
        ("adm_off", KEY_OFF, "disabled", "security_admin", None),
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
    (db, pool)
}

fn submission<'a>(key: &'a str, op: &'a str, event_id: &'a str) -> Submission<'a> {
    Submission {
        public_identity: key,
        acknowledge_widening: true,
        operation_id: op,
        event_id,
        now: at(0),
    }
}

/// A pending create of the `ten_a` keyset version `id` (key A) by
/// [`KEY_TRUST`], as the operation `op`.
async fn pending_version(pool: &PgPool, op: &str, id: &str) -> PendingOperation {
    let keys = validate_upload(
        json!({"keys": [{"kty": "EC", "kid": id, "crv": "P-256", "x": A_X, "y": A_Y}]}),
        ALLOWED,
    )
    .await
    .unwrap();
    let new = NewKeysetVersion {
        id,
        tenant_id: "ten_a",
        keyset_id: "ks_1",
        keys: &keys,
        effective_at: at(0),
        expires_at: None,
        status: Status::Enabled,
        provenance: &PROVENANCE,
    };
    let event_id = format!("evt_{op}");
    let mut transaction = pool.begin().await.unwrap();
    let gated = submit_create_version(
        &mut transaction,
        &submission(KEY_TRUST, op, &event_id),
        &new,
        ALLOWED,
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    match gated {
        Gated::Pending(pending) => pending,
        Gated::Applied(version) => panic!("applied: {version:?}"),
    }
}

/// A pending create of the `ten_a` OIDC source `id` by [`KEY_TRUST`], as
/// the operation `op`.
async fn pending_source(pool: &PgPool, op: &str, id: &str) -> PendingOperation {
    let new = NewTrustSource {
        id: id.into(),
        tenant_id: "ten_a".into(),
        name: format!("source-{id}"),
        kind: TrustSourceKind::OidcDiscovery,
        exact_issuer: "https://issuer.example".into(),
        discovery_url: Some(DISCOVERY.into()),
        jwks_keyset_id: None,
        cluster_id: None,
        token_review_endpoint: None,
        ca_bundle_ref: None,
        ca_fingerprint: None,
        reviewer_credential_ref: None,
        review_timeout_ms: None,
        audiences: vec!["https://identity.example.com".into()],
        algorithms: Some(vec!["RS256".into()]),
        proof_bounds: object(json!({"max_lifetime_seconds": 600})),
        assertion_profile: AssertionProfile::OnDemandJwt,
        stale_revocation_acknowledged: None,
        replay_mode: ReplayMode::SingleUse,
        status: Status::Enabled,
    };
    let event_id = format!("evt_{op}");
    let mut transaction = pool.begin().await.unwrap();
    let gated = submit_create_source(
        &mut transaction,
        &submission(KEY_TRUST, op, &event_id),
        &new,
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    match gated {
        Gated::Pending(pending) => pending,
        Gated::Applied(source) => panic!("applied: {source:?}"),
    }
}

/// A response: its status, `Retry-After` and JSON body.
#[derive(Debug)]
struct Answer {
    status: StatusCode,
    retry_after: Option<String>,
    body: Value,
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
    let retry_after = response
        .headers()
        .get(header::RETRY_AFTER)
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let body = if method == Method::HEAD {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    Answer {
        status,
        retry_after,
        body,
    }
}

async fn post(router: &Router, key: &str, uri: &str, body: &str) -> Answer {
    send(router, Some(key), Method::POST, uri, body).await
}

async fn patch(router: &Router, key: &str, body: &str) -> Answer {
    send(
        router,
        Some(key),
        Method::PATCH,
        "/admin/v1/instance-security-policy",
        body,
    )
    .await
}

#[track_caller]
fn assert_error(answer: &Answer, status: StatusCode, code: &str) {
    assert_eq!(answer.status, status, "{:?}", answer.body);
    assert_eq!(answer.body, json!({ "error": code }));
}

/// The approve body that echoes `pending`.
fn echo(pending: &PendingOperation) -> String {
    echo_with(
        &base64url(pending.request_digest.as_bytes()),
        pending.expected_revision,
    )
}

fn echo_with(digest: &str, expected_revision: i64) -> String {
    json!({"request_digest": digest, "expected_revision": expected_revision}).to_string()
}

/// Unpadded base64url.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0_u32, |n, (index, byte)| {
            n | u32::from(*byte) << (16 - 8 * index)
        });
        for index in 0..=chunk.len() {
            out.push(char::from(
                ALPHABET[((n >> (18 - 6 * index)) & 63) as usize],
            ));
        }
    }
    out
}

/// What the writes changed: the operation rows (ID, outcome), the audit
/// events, the policy row, and the keyset version and source IDs.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in [
        "SELECT id || ':' || outcome || ':' || revision FROM administrative_operation ORDER BY id",
        "SELECT id FROM audit_event ORDER BY id",
        "SELECT widening_second_approver || ':' || revision FROM instance_security_policy",
        "SELECT id || ':' || status || ':' || revision FROM trust_keyset_version ORDER BY id",
        "SELECT id || ':' || status || ':' || revision FROM trust_source ORDER BY id",
    ] {
        let found: Vec<String> = sqlx::query_scalar(statement).fetch_all(pool).await.unwrap();
        rows.push(statement.to_owned());
        rows.extend(found);
    }
    rows
}

async fn outcome(pool: &PgPool, id: &str) -> String {
    sqlx::query_scalar("SELECT outcome FROM administrative_operation WHERE id = $1")
        .bind(id)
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

/// The status of an error code (the wire catalogue's).
fn status_of(code: &str) -> StatusCode {
    match code {
        "invalid_request" => StatusCode::BAD_REQUEST,
        "unauthenticated" => StatusCode::UNAUTHORIZED,
        "forbidden" => StatusCode::FORBIDDEN,
        "not_found" => StatusCode::NOT_FOUND,
        "conflict" | "stale_revision" | "not_approvable" => StatusCode::CONFLICT,
        "widening_not_acknowledged" => StatusCode::UNPROCESSABLE_ENTITY,
        other => panic!("no status for {other}"),
    }
}

/// `{}` posted by `key` to each `uri`: the error `code`, with its status.
async fn assert_refusals(router: &Router, cases: &[(&str, String, &str)]) {
    for (key, uri, code) in cases {
        let answer = post(router, key, uri, "{}").await;
        assert_eq!(
            (answer.status, answer.body),
            (status_of(code), json!({ "error": code })),
            "{key} {uri}"
        );
    }
}

const OP_A: &str = "/admin/v1/tenants/ten_a/operations";
const OP_B: &str = "/admin/v1/tenants/ten_b/operations";
const OP_I: &str = "/admin/v1/operations";

/// A pending keyset version create, approved over HTTP by an instance
/// `security_admin` with the digest and revision the operation read
/// returns: 200 with the version, which is now in the registry; every
/// refusal before it (a wrong digest or revision echo, the instance path,
/// another tenant's path, an approver without the role, a credential that
/// authenticates no one) answers its error and writes nothing; a second
/// approve is 409 `not_approvable`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn approving_a_keyset_version_create_applies_it() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let pending = pending_version(&pool, "op_kv", "tkv_1").await;
    // The client's flow: read the operation, echo what it read.
    let uri = format!("{OP_A}/op_kv");
    let read = send(&router, Some(KEY_SEC1), Method::GET, &uri, "").await;
    assert_eq!(read.status, StatusCode::OK, "{:?}", read.body);
    let body = echo_with(
        read.body["request_digest"].as_str().unwrap(),
        read.body["expected_revision"].as_i64().unwrap(),
    );
    assert_eq!(body, echo(&pending));
    let approve = format!("{OP_A}/op_kv/approve");
    let before = snapshot(&pool).await;

    let wrong_digest = echo_with(&base64url(&[7; 32]), pending.expected_revision);
    assert_error(
        &post(&router, KEY_SEC1, &approve, &wrong_digest).await,
        StatusCode::CONFLICT,
        "conflict",
    );
    let wrong_revision = echo_with(
        &base64url(pending.request_digest.as_bytes()),
        pending.expected_revision + 1,
    );
    assert_error(
        &post(&router, KEY_SEC1, &approve, &wrong_revision).await,
        StatusCode::CONFLICT,
        "conflict",
    );
    for uri in [
        format!("{OP_I}/op_kv/approve"),
        format!("{OP_B}/op_kv/approve"),
        format!("{OP_A}/op_missing/approve"),
    ] {
        assert_error(
            &post(&router, KEY_SEC1, &uri, &body).await,
            StatusCode::NOT_FOUND,
            "not_found",
        );
    }
    for key in [KEY_TRUST2, KEY_AUD, KEY_TRUST_B] {
        assert_error(
            &post(&router, key, &approve, &body).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
    }
    for key in UNAUTHENTICATED {
        assert_error(
            &post(&router, key, &approve, &body).await,
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
        );
    }
    // A digest of the wrong length or text is the request's (400).
    for digest in [
        base64url(&[0; 31]),
        base64url(&[0; 33]),
        format!("{}=", base64url(&[0; 32])),
    ] {
        assert_error(
            &post(&router, KEY_SEC1, &approve, &echo_with(&digest, 0)).await,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    }
    assert_eq!(snapshot(&pool).await, before);

    let applied = post(&router, KEY_SEC1, &approve, &body).await;
    assert_eq!(applied.status, StatusCode::OK, "{:?}", applied.body);
    assert_eq!(applied.retry_after, None);
    assert_eq!(applied.body["result"], "applied");
    assert_eq!(applied.body["operation_id"], "op_kv");
    let version = &applied.body["object"];
    assert_eq!(version["id"], "tkv_1");
    assert_eq!(version["tenant_id"], "ten_a");
    assert_eq!(version["keyset_id"], "ks_1");
    assert_eq!(version["status"], "enabled");
    assert_eq!(version["effective_at"], micros(0));
    assert_eq!(version["expires_at"], Value::Null);
    assert_eq!(
        version["provenance"],
        json!({"supplied_by": "operator", "via": ["upload"]})
    );
    assert_eq!(version["revision"], 1);
    assert!(version["fingerprint"].is_string());
    assert!(version.get("public_jwks").is_none());
    let members: Vec<&str> = version
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        members,
        [
            "effective_at",
            "expires_at",
            "fingerprint",
            "id",
            "keyset_id",
            "provenance",
            "revision",
            "status",
            "tenant_id",
        ]
    );
    let (status, revision): (String, i64) =
        sqlx::query_as("SELECT status, revision FROM trust_keyset_version WHERE id = 'tkv_1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((status.as_str(), revision), ("enabled", 1));
    assert_eq!(outcome(&pool, "op_kv").await, "applied");
    assert_chain_intact(&pool).await;

    let after = snapshot(&pool).await;
    assert_error(
        &post(&router, KEY_SEC2, &approve, &body).await,
        StatusCode::CONFLICT,
        "not_approvable",
    );
    assert_eq!(snapshot(&pool).await, after);
    db.drop([pool]).await;
}

/// A pending trust source create, approved over HTTP: 200 with the
/// source.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn approving_a_trust_source_create_applies_it() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let pending = pending_source(&pool, "op_src", "src_1").await;
    let approve = format!("{OP_A}/op_src/approve");
    let applied = post(&router, KEY_SEC2, &approve, &echo(&pending)).await;
    assert_eq!(applied.status, StatusCode::OK, "{:?}", applied.body);
    assert_eq!(applied.body["result"], "applied");
    assert_eq!(applied.body["operation_id"], "op_src");
    let source = &applied.body["object"];
    assert_eq!(source["id"], "src_1");
    assert_eq!(source["tenant_id"], "ten_a");
    assert_eq!(source["kind"], "oidc_discovery");
    assert_eq!(source["discovery_url"], DISCOVERY);
    assert_eq!(source["status"], "enabled");
    assert_eq!(source["revision"], 1);
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM trust_source WHERE id = 'src_1'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 1);
    assert_eq!(outcome(&pool, "op_src").await, "applied");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The widening toggle: setting false without the acknowledgement is 422;
/// with it, a pending operation (202) that recomputes from the response
/// alone; its requester cannot approve it (403); another
/// `security_admin` does (200, the policy); under `single_actor_mode` the
/// toggle applies at once (200); a moved revision is 409
/// `stale_revision`; only an instance `security_admin` toggles.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_toggle_is_pending_or_applied_and_its_approve_applies_it() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    for (key, body, status, code) in [
        (
            KEY_SEC1,
            r#"{"widening_second_approver":false,"expected_revision":1}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        ),
        (
            KEY_SEC1,
            r#"{"widening_second_approver":false,"expected_revision":1,"acknowledge_widening":false}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            "widening_not_acknowledged",
        ),
        (
            KEY_SEC1,
            r#"{"widening_second_approver":true,"expected_revision":2}"#,
            StatusCode::CONFLICT,
            "stale_revision",
        ),
        (
            KEY_SEC1,
            r#"{"widening_second_approver":true,"expected_revision":1,"single_actor_mode":true}"#,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            KEY_TRUST,
            r#"{"widening_second_approver":true,"expected_revision":1}"#,
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            KEY_AUD,
            r#"{"widening_second_approver":true,"expected_revision":1}"#,
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            KEY_UNKNOWN,
            r#"{"widening_second_approver":true,"expected_revision":1}"#,
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
        ),
        (
            KEY_OFF,
            r#"{"widening_second_approver":true,"expected_revision":1}"#,
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
        ),
    ] {
        assert_error(&patch(&router, key, body).await, status, code);
    }
    assert_eq!(snapshot(&pool).await, before);

    let pending = patch(
        &router,
        KEY_SEC1,
        r#"{"widening_second_approver":false,"expected_revision":1,"acknowledge_widening":true}"#,
    )
    .await;
    assert_eq!(pending.status, StatusCode::ACCEPTED, "{:?}", pending.body);
    assert_eq!(pending.body["result"], "pending");
    let operation = &pending.body["operation"];
    let id = operation["id"].as_str().unwrap().to_owned();
    assert_eq!(operation["tenant_id"], Value::Null);
    assert_eq!(operation["actor_id"], "adm_sec1");
    assert_eq!(operation["kind"], "instance_security_policy_update");
    assert_eq!(operation["expected_revision"], 1);
    assert_eq!(operation["expires_at"], micros(HOUR + DAY));
    assert_eq!(operation["outcome"], "pending");
    assert_eq!(operation["revision"], 1);
    let plan: JsonObject = serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap();
    assert_eq!(
        Value::Object(plan.clone()),
        json!({"requester_credential_id": "crd_adm_sec1", "widening_second_approver": false})
    );
    let digest = DigestEnvelope {
        id: &id,
        tenant_id: None,
        actor_id: "adm_sec1",
        kind: "instance_security_policy_update",
        expected_revision: 1,
        expires_at_us: micros(HOUR + DAY),
        plan: &plan,
    }
    .digest()
    .unwrap();
    assert_eq!(operation["request_digest"], base64url(digest.as_bytes()));
    // The operation read returns the same body.
    let uri = format!("{OP_I}/{id}");
    let read = send(&router, Some(KEY_SEC2), Method::GET, &uri, "").await;
    assert_eq!(&read.body, operation);
    let policy: (bool, i64) =
        sqlx::query_as("SELECT widening_second_approver, revision FROM instance_security_policy")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(policy, (true, 1));

    let body = echo_with(operation["request_digest"].as_str().unwrap(), 1);
    let approve = format!("{OP_I}/{id}/approve");
    let pending_state = snapshot(&pool).await;
    assert_error(
        &post(&router, KEY_SEC1, &approve, &body).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    assert_error(
        &post(&router, KEY_SEC2, &format!("{OP_A}/{id}/approve"), &body).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    assert_eq!(snapshot(&pool).await, pending_state);
    let applied = post(&router, KEY_SEC2, &approve, &body).await;
    assert_eq!(applied.status, StatusCode::OK, "{:?}", applied.body);
    assert_eq!(
        applied.body,
        json!({"result": "applied", "operation_id": id, "object": {
            "instance_id": INSTANCE_ID, "widening_second_approver": false,
            "single_actor_mode": false, "audit_sink_config_digest": null,
            "audit_sink_validated_at": null, "revision": 2,
        }})
    );
    assert_eq!(outcome(&pool, &id).await, "applied");

    // Under `single_actor_mode` the toggle applies at once.
    sqlx::query("UPDATE instance_security_policy SET single_actor_mode = true")
        .execute(&pool)
        .await
        .unwrap();
    let applied = patch(
        &router,
        KEY_SEC2,
        r#"{"widening_second_approver":true,"expected_revision":2}"#,
    )
    .await;
    assert_eq!(applied.status, StatusCode::OK, "{:?}", applied.body);
    assert_eq!(
        applied.body,
        json!({"result": "applied", "object": {
            "instance_id": INSTANCE_ID, "widening_second_approver": true,
            "single_actor_mode": true, "audit_sink_config_digest": null,
            "audit_sink_validated_at": null, "revision": 3,
        }})
    );
    assert_error(
        &patch(
            &router,
            KEY_SEC2,
            r#"{"widening_second_approver":true,"expected_revision":2}"#,
        )
        .await,
        StatusCode::CONFLICT,
        "stale_revision",
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A toggle approved after the policy row moved is refused with the
/// policy's revision conflict and applies nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn approving_after_the_target_moved_is_stale() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let pending = patch(
        &router,
        KEY_SEC1,
        r#"{"widening_second_approver":true,"expected_revision":1}"#,
    )
    .await;
    assert_eq!(pending.status, StatusCode::ACCEPTED, "{:?}", pending.body);
    let operation = &pending.body["operation"];
    let id = operation["id"].as_str().unwrap();
    let body = echo_with(operation["request_digest"].as_str().unwrap(), 1);
    sqlx::query("UPDATE instance_security_policy SET revision = revision + 1")
        .execute(&pool)
        .await
        .unwrap();
    let before = snapshot(&pool).await;
    assert_error(
        &post(&router, KEY_SEC2, &format!("{OP_I}/{id}/approve"), &body).await,
        StatusCode::CONFLICT,
        "stale_revision",
    );
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The cancel and the reject, on a tenant's operation: only its requester
/// cancels, on its tenant's path; another operator's cancel, and any
/// cancel on the instance or another tenant's path, is 404; the requester's
/// reject is 403. Each refusal writes nothing; the cancel is 200, and a
/// second revocation 409 `not_approvable`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn cancel_and_reject_of_a_tenant_operation() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    pending_version(&pool, "op_c", "tkv_c").await;
    pending_version(&pool, "op_r", "tkv_r").await;
    let before = snapshot(&pool).await;
    let cases = [
        (KEY_TRUST2, format!("{OP_A}/op_c/cancel"), "not_found"),
        // Not a `trust_admin` of `ten_a`: no requester on its path.
        (KEY_SEC1, format!("{OP_A}/op_c/cancel"), "forbidden"),
        (KEY_TRUST, format!("{OP_I}/op_c/cancel"), "forbidden"),
        (KEY_TRUST, format!("{OP_B}/op_c/cancel"), "forbidden"),
        (KEY_TRUST_B, format!("{OP_B}/op_c/cancel"), "not_found"),
        (KEY_TRUST, format!("{OP_A}/op_c/reject"), "forbidden"),
        (KEY_AUD, format!("{OP_A}/op_r/reject"), "forbidden"),
        (KEY_SEC1, format!("{OP_I}/op_r/reject"), "not_found"),
        (
            KEY_UNKNOWN,
            format!("{OP_A}/op_c/cancel"),
            "unauthenticated",
        ),
        (KEY_OFF, format!("{OP_A}/op_r/reject"), "unauthenticated"),
    ];
    assert_refusals(&router, &cases).await;
    // A body that is not exactly `{}`.
    for body in [r#"{"reason":"x"}"#, "[]", ""] {
        assert_error(
            &post(&router, KEY_TRUST, &format!("{OP_A}/op_c/cancel"), body).await,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    }
    assert_eq!(snapshot(&pool).await, before);

    let cancelled = post(&router, KEY_TRUST, &format!("{OP_A}/op_c/cancel"), "{}").await;
    assert_eq!(cancelled.status, StatusCode::OK, "{:?}", cancelled.body);
    assert_eq!(
        cancelled.body,
        json!({"id": "op_c", "outcome": "cancelled"})
    );
    assert_eq!(outcome(&pool, "op_c").await, "cancelled");
    let rejected = post(&router, KEY_SEC1, &format!("{OP_A}/op_r/reject"), "{}").await;
    assert_eq!(rejected.status, StatusCode::OK, "{:?}", rejected.body);
    assert_eq!(rejected.body, json!({"id": "op_r", "outcome": "rejected"}));
    assert_eq!(outcome(&pool, "op_r").await, "rejected");
    let after = snapshot(&pool).await;
    for (key, uri) in [
        (KEY_TRUST, format!("{OP_A}/op_c/cancel")),
        (KEY_SEC2, format!("{OP_A}/op_c/reject")),
        (KEY_TRUST, format!("{OP_A}/op_r/cancel")),
    ] {
        assert_error(
            &post(&router, key, &uri, "{}").await,
            StatusCode::CONFLICT,
            "not_approvable",
        );
    }
    let approve = post(
        &router,
        KEY_SEC1,
        &format!("{OP_A}/op_c/approve"),
        &echo_with(&base64url(&[0; 32]), 0),
    )
    .await;
    assert_error(&approve, StatusCode::CONFLICT, "not_approvable");
    assert_eq!(snapshot(&pool).await, after);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The cancel and the reject, on an instance operation (the toggle): another
/// `security_admin`'s cancel is 403 on the instance path; the requester's
/// reject is 403; any tenant path is 404; the other's reject is 200.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn cancel_and_reject_of_an_instance_operation() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let mut ids = Vec::new();
    for _ in 0..2 {
        let pending = patch(
            &router,
            KEY_SEC1,
            r#"{"widening_second_approver":true,"expected_revision":1}"#,
        )
        .await;
        assert_eq!(pending.status, StatusCode::ACCEPTED, "{:?}", pending.body);
        ids.push(pending.body["operation"]["id"].as_str().unwrap().to_owned());
    }
    let (first, second) = (&ids[0], &ids[1]);
    let before = snapshot(&pool).await;
    let cases = [
        (KEY_SEC2, format!("{OP_I}/{first}/cancel"), "forbidden"),
        (KEY_SEC1, format!("{OP_I}/{first}/reject"), "forbidden"),
        (KEY_TRUST, format!("{OP_I}/{first}/reject"), "forbidden"),
        (KEY_SEC1, format!("{OP_A}/{first}/cancel"), "forbidden"),
        (KEY_TRUST, format!("{OP_A}/{first}/cancel"), "not_found"),
        (KEY_SEC2, format!("{OP_A}/{first}/reject"), "not_found"),
    ];
    assert_refusals(&router, &cases).await;
    assert_eq!(snapshot(&pool).await, before);

    let rejected = post(&router, KEY_SEC2, &format!("{OP_I}/{first}/reject"), "{}").await;
    assert_eq!(rejected.status, StatusCode::OK, "{:?}", rejected.body);
    assert_eq!(rejected.body, json!({"id": first, "outcome": "rejected"}));
    let cancelled = post(&router, KEY_SEC1, &format!("{OP_I}/{second}/cancel"), "{}").await;
    assert_eq!(cancelled.status, StatusCode::OK, "{:?}", cancelled.body);
    assert_eq!(
        cancelled.body,
        json!({"id": second, "outcome": "cancelled"})
    );
    assert_eq!(outcome(&pool, first).await, "rejected");
    assert_eq!(outcome(&pool, second).await, "cancelled");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// With the server's clock at `T0` plus 25 hours, past the 24-hour lifetime
/// of every operation (the tenant ones requested at `T0`, the toggles at
/// `T0` plus one hour): the approve is 409 `not_approvable` and writes
/// nothing, on the instance and the tenant path; the cancel by the
/// requester and the reject by another `security_admin` are 200, each on
/// its own operation.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_expired_operation_may_be_cancelled_or_rejected_not_approved() {
    let (db, pool) = seeded().await;
    let now = router(&pool);
    let mut toggles = Vec::new();
    for _ in 0..3 {
        let pending = patch(
            &now,
            KEY_SEC1,
            r#"{"widening_second_approver":true,"expected_revision":1}"#,
        )
        .await;
        assert_eq!(pending.status, StatusCode::ACCEPTED, "{:?}", pending.body);
        assert_eq!(pending.body["operation"]["expires_at"], micros(HOUR + DAY));
        toggles.push(pending.body["operation"].clone());
    }
    let approvable = pending_version(&pool, "op_a", "tkv_a").await;
    pending_version(&pool, "op_c", "tkv_c").await;
    pending_version(&pool, "op_r", "tkv_r").await;
    assert_eq!(approvable.expires_at, at(DAY));

    let later = router_at(&pool, HOUR + DAY);
    // Expired at the server's clock: the open lists hold none of them.
    for (key, uri) in [(KEY_SEC1, OP_I), (KEY_SEC1, OP_A)] {
        let list = send(&later, Some(key), Method::GET, uri, "").await;
        assert_eq!(list.status, StatusCode::OK, "{:?}", list.body);
        assert_eq!(list.body["operations"], json!([]), "{uri}");
    }
    let before = snapshot(&pool).await;
    let expired = toggles[0]["id"].as_str().unwrap();
    for (key, uri, body) in [
        (
            KEY_SEC2,
            format!("{OP_I}/{expired}/approve"),
            echo_with(toggles[0]["request_digest"].as_str().unwrap(), 1),
        ),
        (KEY_SEC1, format!("{OP_A}/op_a/approve"), echo(&approvable)),
    ] {
        assert_error(
            &post(&later, key, &uri, &body).await,
            StatusCode::CONFLICT,
            "not_approvable",
        );
    }
    assert_eq!(snapshot(&pool).await, before);

    let (cancel, reject) = (
        toggles[1]["id"].as_str().unwrap(),
        toggles[2]["id"].as_str().unwrap(),
    );
    for (key, path, id, action, revoked) in [
        (KEY_SEC1, OP_I, cancel, "cancel", "cancelled"),
        (KEY_SEC2, OP_I, reject, "reject", "rejected"),
        (KEY_TRUST, OP_A, "op_c", "cancel", "cancelled"),
        (KEY_SEC1, OP_A, "op_r", "reject", "rejected"),
    ] {
        let uri = format!("{path}/{id}/{action}");
        let answer = post(&later, key, &uri, "{}").await;
        assert_eq!(answer.status, StatusCode::OK, "{uri}: {:?}", answer.body);
        assert_eq!(answer.body, json!({"id": id, "outcome": revoked}));
        assert_eq!(outcome(&pool, id).await, revoked);
    }
    assert_eq!(outcome(&pool, expired).await, "pending");
    assert_eq!(outcome(&pool, "op_a").await, "pending");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The acknowledgement of the toggle, as the code decides it (the module
/// docs of `skyoauth_service::operation`, "The toggle"): every request that
/// sets `widening_second_approver` to false needs `acknowledge_widening`,
/// whatever the current value, so a false to false request without it is
/// 422 too; the check comes after the authorization, so a caller without
/// instance `security_admin` is 403, never 422; and it holds under
/// `single_actor_mode` (422). None of them writes anything; with the
/// acknowledgement, the one actor applies the false to false request at
/// once (200, the next revision).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_toggle_needs_the_acknowledgement_after_the_authorization() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    // Already off (a write of the flag advances the revision).
    sqlx::query(
        "UPDATE instance_security_policy \
         SET widening_second_approver = false, revision = revision + 1",
    )
    .execute(&pool)
    .await
    .unwrap();
    let off = r#"{"widening_second_approver":false,"expected_revision":2}"#;
    let off_no =
        r#"{"widening_second_approver":false,"expected_revision":2,"acknowledge_widening":false}"#;
    let refusals = [
        (KEY_SEC1, off, "widening_not_acknowledged"),
        (KEY_SEC1, off_no, "widening_not_acknowledged"),
        (KEY_TRUST, off, "forbidden"),
        (KEY_AUD, off, "forbidden"),
        (KEY_UNKNOWN, off, "unauthenticated"),
    ];
    let before = snapshot(&pool).await;
    for (key, body, code) in refusals {
        assert_error(&patch(&router, key, body).await, status_of(code), code);
    }
    assert_eq!(snapshot(&pool).await, before);

    sqlx::query("UPDATE instance_security_policy SET single_actor_mode = true")
        .execute(&pool)
        .await
        .unwrap();
    for (key, body, code) in refusals {
        assert_error(&patch(&router, key, body).await, status_of(code), code);
    }
    assert_eq!(snapshot(&pool).await, before);
    let applied = patch(
        &router,
        KEY_SEC1,
        r#"{"widening_second_approver":false,"expected_revision":2,"acknowledge_widening":true}"#,
    )
    .await;
    assert_eq!(applied.status, StatusCode::OK, "{:?}", applied.body);
    assert_eq!(
        applied.body,
        json!({"result": "applied", "object": {
            "instance_id": INSTANCE_ID, "widening_second_approver": false,
            "single_actor_mode": true, "audit_sink_config_digest": null,
            "audit_sink_validated_at": null, "revision": 3,
        }})
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// `route`, a write's, with its parameters filled in from the seeded
/// database (or IDs it does not hold).
fn write_uri(route: &str) -> String {
    route
        .replace("{tenant}", "ten_a")
        .replace("{operation}", "op_1")
        .replace("{keyset}", "ks_1")
        .replace("{version}", "tkv_1")
        .replace("{source}", "tsrc_1")
        .replace("{admin}", "adm_sec2")
        .replace("{credential}", "crd_adm_sec2")
        .replace("{binding}", "rb_adm_sec2")
        .replace("{entry}", "egr_disc")
        .replace("{rs}", "rsrv_1")
        .replace("{assignment}", "asgn_1")
        .replace("{action}", "act_1")
        .replace("{checker}", "chk_1")
        .replace("{principal}", "wld_1")
        .replace("{service}", "svc_1")
        .replace("{grant}", "grt_1")
        .replace("{kid}", "isk_1")
}

/// A well-formed body of the write `method route` (its approve echoes
/// `pending`), so a request reaches the store.
fn write_body(method: &Method, route: &str, pending: &PendingOperation) -> String {
    let operator_key = json!({
        "public_key_der": "MCowBQYDK2VwAyEAA6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg",
        "trust_anchor_ref": "deployment/operator-ca",
        "acknowledge_widening": true,
    })
    .to_string();
    if route.ends_with("/operators") || route.ends_with("/credentials") {
        operator_key
    } else if route.ends_with("/operators/{admin}") || route.ends_with("/credentials/{credential}")
    {
        r#"{"status":"disabled"}"#.to_owned()
    } else if route.ends_with("/operator-roles") {
        json!({
            "admin_id": "adm_sec2", "role": "auditor", "tenant_id": null,
            "acknowledge_widening": true,
        })
        .to_string()
    } else if route.ends_with("/operator-roles/{binding}") {
        r#"{"status":"disabled","expected_revision":1}"#.to_owned()
    } else if route.ends_with("/approve") {
        echo(pending)
    } else if route.ends_with("/cancel") || route.ends_with("/reject") {
        "{}".to_owned()
    } else if route.ends_with("/versions") {
        json!({
            "public_jwks": {"keys": [{"kty": "EC", "kid": "k1", "crv": "P-256", "x": A_X, "y": A_Y}]},
            "effective_at": micros(0), "expires_at": null, "status": "enabled",
            "provenance": {}, "acknowledge_widening": true,
        })
        .to_string()
    } else if route.ends_with("/versions/{version}") {
        r#"{"status":"disabled","expected_revision":1}"#.to_owned()
    } else if route.ends_with("/keysets") {
        r#"{"name":"k","status":"enabled","acknowledge_widening":true}"#.to_owned()
    } else if route.ends_with("/keysets/{keyset}") {
        r#"{"name":"k","status":"disabled","expected_revision":1}"#.to_owned()
    } else if route.ends_with("/trust-sources") || route.ends_with("/trust-sources/{source}") {
        let mut source = json!({
            "name": "keys", "exact_issuer": "https://issuer.example",
            "discovery_url": null, "token_review_endpoint": null, "ca_bundle_ref": null,
            "ca_fingerprint": null, "reviewer_credential_ref": null,
            "review_timeout_ms": null, "audiences": ["https://identity.example.com"],
            "algorithms": ["ES256"], "proof_bounds": {}, "assertion_profile": "reusable_jwt",
            "stale_revocation_acknowledged": null, "replay_mode": "reusable",
            "status": "disabled",
        });
        if route.ends_with("/trust-sources") {
            source["kind"] = json!("uploaded_jwks");
            source["jwks_keyset_id"] = json!("ks_1");
            source["acknowledge_widening"] = json!(true);
        } else {
            source["expected_revision"] = json!(1);
        }
        source.to_string()
    } else if route.ends_with("/egress-allowlist") {
        json!({
            "purpose": "jwks", "exact_destination": "https://issuer.example/jwks",
            "status": "enabled", "acknowledge_widening": true,
        })
        .to_string()
    } else if route == TENANTS || route == PRINCIPALS {
        r#"{"name":"t","status":"enabled"}"#.to_owned()
    } else if route == SERVICES {
        json!({
            "name": "s", "max_scopes": ["read"], "max_resource_constraints": {},
            "resource_server_ids": [], "status": "enabled",
        })
        .to_string()
    } else if route == SERVICE_AUDIENCES {
        r#"{"resource_server_id":"rsrv_1","expected_revision":1}"#.to_owned()
    } else if route == SERVICE_AUDIENCE {
        r#"{"expected_revision":1}"#.to_owned()
    } else if route == BINDINGS {
        json!({
            "name": "b", "trust_source_id": "tsrc_1", "profile": "generic_production",
            "claim_match_policy": {"sub": "x"}, "workload_principal_id": "wld_1",
            "status": "enabled", "acknowledge_widening": true,
        })
        .to_string()
    } else if (route == BINDING || route == GRANT) && *method == Method::DELETE {
        r#"{"expected_revision":1,"acknowledge_widening":true}"#.to_owned()
    } else if route == GRANTS {
        json!({
            "name": "g", "actor_principal_id": "wld_1", "target_service_id": null,
            "mode": "direct", "scopes": ["read"], "default_scopes": null,
            "resource_constraints": {}, "max_ttl": 60, "valid_until": null,
            "status": "enabled", "activation_state": "not_required",
            "allowed_binding_ids": ["bnd_1"], "resource_server_ids": [],
            "acknowledge_widening": true,
        })
        .to_string()
    } else if route == GRANT_BINDINGS {
        r#"{"binding_id":"bnd_1","expected_revision":1,"acknowledge_widening":true}"#.to_owned()
    } else if route == GRANT_AUDIENCES {
        r#"{"resource_server_id":"rsrv_1","expected_revision":1,"acknowledge_widening":true}"#
            .to_owned()
    } else if route == GRANT_BINDING || route == GRANT_AUDIENCE {
        r#"{"expected_revision":1}"#.to_owned()
    } else if route.ends_with("/egress-allowlist/{entry}")
        || route.ends_with("/resource-servers/{rs}")
        || route.ends_with("/tenant-assignments/{assignment}")
        || route == TENANT
        || route == PRINCIPAL
        || route == SERVICE
        || route == BINDING
        || route == GRANT
    {
        r#"{"status":"disabled","expected_revision":1}"#.to_owned()
    } else if route.ends_with("/actions/{action}") {
        // An action has no short form: a full replace.
        json!({
            "required_scopes": ["read"], "accepted_profiles": ["wif"],
            "required_resource_dimensions": [], "live_check_required": false,
            "stream_capable": false, "max_stream_duration_seconds": null,
            "max_session_lease_seconds": 15, "status": "disabled", "expected_revision": 1,
        })
        .to_string()
    } else if route.ends_with("/actions") {
        json!({
            "action_name": "read", "required_scopes": ["read"],
            "accepted_profiles": ["wif"], "required_resource_dimensions": [],
            "live_check_required": false, "stream_capable": false,
            "max_stream_duration_seconds": null, "max_session_lease_seconds": 15,
            "status": "enabled",
        })
        .to_string()
    } else if route.ends_with("/resource-servers") {
        json!({
            "audience": "https://api.example.com", "name": "api",
            "allowed_profiles": ["wif"], "scopes": ["read"],
            "constraint_versions": [{"version": 1, "dimensions": {}}], "status": "enabled",
        })
        .to_string()
    } else if route.ends_with("/tenant-assignments") {
        json!({
            "tenant_id": "ten_a", "allowed_profiles": ["wif"], "allowed_scopes": ["read"],
            "constraint_versions": [1], "status": "enabled",
        })
        .to_string()
    } else if route.ends_with("/checker-identities") {
        json!({
            "public_key_der": "MCowBQYDK2VwAyEAA6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg",
            "status": "enabled",
        })
        .to_string()
    } else if route.ends_with("/checker-identities/{checker}") {
        // A checker has no short form either: a `null` key keeps the
        // stored one.
        r#"{"public_key_der":null,"status":"disabled","expected_revision":1}"#.to_owned()
    } else if route.ends_with("/checker-identities/{checker}/tenants") {
        r#"{"tenant_id":"ten_a","expected_revision":1}"#.to_owned()
    } else if route.ends_with("/checker-identities/{checker}/tenants/{tenant}") {
        r#"{"expected_revision":1}"#.to_owned()
    } else if route == ISSUER_KEYS {
        json!({
            "algorithm": "ES256",
            "public_key_der": "MCowBQYDK2VwAyEAA6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg",
            "signing_key_reference": "issuer.pem",
        })
        .to_string()
    } else if route == ISSUER_KEY {
        r#"{"status":"disabled","expected_revision":1}"#.to_owned()
    } else {
        r#"{"widening_second_approver":true,"expected_revision":1}"#.to_owned()
    }
}

/// Every write route: no peer, and a credential that authenticates no one,
/// is 401 with any body; every other method of a route is 404 with a usable
/// credential (401 without), but the `GET` of an operator list, of the
/// instance security policy, of the egress allowlist, of the tenant list, of
/// a tenant and of the resource server list on the same path (200; a
/// resource server that does not exist 404, and so are the tenant
/// assignment, resource action and checker reads under it) and the `GET` of
/// the keyset versions read, of the trust
/// source reads and of the principal, service identity, principal
/// binding and service grant reads (403 for an
/// instance `security_admin` without the tenant's `trust_admin`), and the
/// other write of a principal binding's or a service grant's path (`PATCH`
/// and `DELETE`: 400, the body of the one refused by the other, before the
/// role); nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_write_route_needs_a_usable_credential() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let pending = pending_version(&pool, "op_1", "tkv_1").await;
    let before = snapshot(&pool).await;
    for (method, route) in ADMIN_WRITE_ROUTES {
        let uri = write_uri(route);
        let body = write_body(&method, route, &pending);
        for key in [None, Some(KEY_UNKNOWN), Some(KEY_OFF)] {
            let answer = send(&router, key, method.clone(), &uri, &body).await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        for other in [
            Method::GET,
            Method::HEAD,
            Method::POST,
            Method::PATCH,
            Method::PUT,
            Method::DELETE,
        ] {
            if other == method {
                continue;
            }
            let answer = send(&router, None, other.clone(), &uri, &body).await;
            assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{other} {uri}");
            let answer = send(&router, Some(KEY_SEC1), other.clone(), &uri, &body).await;
            let expected = if ADMIN_WRITE_ROUTES.contains(&(other.clone(), route)) {
                // Another write of the same path (a principal binding's or
                // a service grant's `PATCH` and `DELETE`): its body is
                // refused before the role.
                StatusCode::BAD_REQUEST
            } else if other == Method::GET
                && (OPERATOR_READ_ROUTES.contains(&route)
                    || POLICY_READ_ROUTES.contains(&route)
                    || EGRESS_READ_ROUTES.contains(&route)
                    || TENANT_READ_ROUTES.contains(&route)
                    || route == ISSUER_KEYS)
            {
                // The operator lists, the policy's read, the egress
                // allowlist reads, the tenant's read (of the seeded
                // `ten_a`) and the issuer key list are an instance
                // `security_admin`'s.
                StatusCode::OK
            } else if other == Method::GET && RESOURCE_SERVER_READ_ROUTES.contains(&route) {
                // The resource server reads are an instance
                // `security_admin`'s too: the list is 200, and the seeded
                // database holds no `rsrv_1` (404).
                if route.ends_with("{rs}") {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::OK
                }
            } else if other == Method::GET
                && (ASSIGNMENT_READ_ROUTES.contains(&route)
                    || ACTION_READ_ROUTES.contains(&route)
                    || CHECKER_READ_ROUTES.contains(&route))
            {
                // The tenant assignment, resource action and checker reads
                // are an instance `security_admin`'s too, under a resource
                // server the seeded database does not hold (404, the lists
                // included).
                StatusCode::NOT_FOUND
            } else if other == Method::GET
                && (KEYSET_READ_ROUTES.contains(&route)
                    || SOURCE_READ_ROUTES.contains(&route)
                    || PRINCIPAL_READ_ROUTES.contains(&route)
                    || SERVICE_READ_ROUTES.contains(&route)
                    || BINDING_READ_ROUTES.contains(&route)
                    || GRANT_READ_ROUTES.contains(&route))
            {
                // The keyset and keyset version paths, the trust source paths and the
                // principal, service identity, principal binding and
                // service grant paths are also reads, which an instance
                // `security_admin` without the tenant's `trust_admin` may
                // not do.
                StatusCode::FORBIDDEN
            } else {
                StatusCode::NOT_FOUND
            };
            assert_eq!(answer.status, expected, "{other} {uri}");
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The trust anchor reference of every seeded credential.
const ANCHOR: &str = "deployment/operator-ca";

/// The canonical policy with `ed25519`, the key of every seeded credential,
/// in `state`, every other key `allowed`.
fn ed25519_policy(state: &str) -> String {
    format!("ed25519={state},p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed")
}

/// Writes `policy` into the policy row as the owner (the mirror's column
/// alone, so the row keeps its revision).
async fn set_algorithms(pool: &PgPool, policy: &str) {
    sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
        .bind(policy)
        .execute(pool)
        .await
        .unwrap();
}

/// A response as bytes: its status, every header, and its body.
type RawAnswer = (StatusCode, Vec<(String, Vec<u8>)>, Vec<u8>);

/// `body` sent to `method uri` by `key`, whose chain verified under `refs`.
async fn send_anchored(
    router: &Router,
    key: &str,
    refs: &[&str],
    method: Method,
    uri: &str,
    body: &str,
) -> RawAnswer {
    let request = Request::builder()
        .method(&method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap();
    let response = router
        .clone()
        .oneshot(with_admin_peer_anchored(request, key, refs))
        .await
        .unwrap();
    let status = response.status();
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
        .collect();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, headers, bytes.to_vec())
}

/// Slice 4 of the signature algorithm policy: a credential whose stored
/// key algorithm the policy row marks `blocked` is refused by the anchored
/// check on every write route and every dry run route, whatever its
/// operator's role, with a well-formed body: 401 `unauthenticated`, the
/// status, headers and body bytes of an anchor mismatch, and nothing is
/// written. With the key `refused` instead (new use only), the same
/// credential gets past the check on every dry run (none is 401), which
/// writes nothing either.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_blocked_credential_is_401_on_every_write_and_dry_run_route() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let pending = pending_version(&pool, "op_1", "tkv_1").await;
    set_algorithms(&pool, &ed25519_policy("blocked")).await;
    let before = snapshot(&pool).await;
    let mut dry_runs = Vec::new();
    for (method, route) in ADMIN_WRITE_ROUTES {
        let body = write_body(&method, route, &pending);
        let dry = format!(
            "/admin/v1/dry-run/{}",
            route.strip_prefix("/admin/v1/").unwrap()
        );
        let mut uris = vec![write_uri(route)];
        if ADMIN_DRY_RUN_ROUTES.contains(&(method.clone(), dry.as_str())) {
            uris.push(write_uri(&dry));
            dry_runs.push((method.clone(), write_uri(&dry), body.clone()));
        }
        for uri in &uris {
            let mismatch = send_anchored(
                &router,
                KEY_SEC1,
                &["deployment/other-ca"],
                method.clone(),
                uri,
                &body,
            )
            .await;
            assert_eq!(mismatch.0, StatusCode::UNAUTHORIZED, "{method} {uri}");
            assert_eq!(
                mismatch.2, br#"{"error":"unauthenticated"}"#,
                "{method} {uri}"
            );
            for key in [KEY_SEC1, KEY_TRUST, KEY_AUD] {
                let blocked =
                    send_anchored(&router, key, &[ANCHOR], method.clone(), uri, &body).await;
                assert_eq!(blocked, mismatch, "{key} {method} {uri}");
            }
        }
    }
    assert_eq!(dry_runs.len(), ADMIN_DRY_RUN_ROUTES.len());
    assert_eq!(snapshot(&pool).await, before);

    set_algorithms(&pool, &ed25519_policy("refused")).await;
    for (method, uri, body) in &dry_runs {
        let (status, _, answer) =
            send_anchored(&router, KEY_SEC1, &[ANCHOR], method.clone(), uri, body).await;
        assert_ne!(
            status,
            StatusCode::UNAUTHORIZED,
            "{method} {uri} {}",
            String::from_utf8_lossy(&answer)
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}
