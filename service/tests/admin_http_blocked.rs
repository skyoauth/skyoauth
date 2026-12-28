//! Slice 4 of the signature algorithm policy
//! (`docs/proposals/signature-algorithm-policy.md`, section 5, "`blocked`
//! on established connections") on a real database, driven with
//! `tower::ServiceExt::oneshot` through the tests' fake acceptor
//! (`admin_http::test_support::with_admin_peer_anchored`, a peer whose
//! chain verified under the given references): an operator credential
//! whose stored key algorithm the policy row marks `blocked` is refused by
//! the anchored check of every admin read, 401 `unauthenticated`, byte for
//! byte the answer to an anchor mismatch, to an unknown credential and to
//! a disabled one, and nothing is written; a block committed between two
//! requests of one peer refuses the second, with a WARN
//! `signature_algorithm.blocked` naming the credential's ID and never its
//! public identity, while a credential on another key, and the same one
//! under `refused` or `flagged`, keeps working; a missing policy row is 503
//! `auth_unavailable` for a checked peer; and the approve of an operation
//! whose requester's credential is on a key blocked since the request is
//! refused as one whose requester's credential was disabled (409
//! `conflict`, nothing written, still pending), and applies once the key is
//! no longer blocked. The last-admin check of the narrowing operator
//! writes and their dry runs counts no `security_admin` on a blocked key
//! (the lead's ruling, 2026-12-28). The write and dry run routes are in
//! `admin_http_writes.rs`
//! (`a_blocked_credential_is_401_on_every_write_and_dry_run_route`).
//!
//! The operators, tenant and policy row are seeded with plain SQL, as the
//! owner; the policy text is changed the same way, as a start's mirror
//! would.
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` (see
//! `common/mod.rs`); each creates and drops its own database. They are
//! registry tests, not conformance scenarios.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::{
    io,
    sync::{Arc, Mutex},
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
        ACTION_READ_ROUTES, ADMIN_ROUTES, ASSIGNMENT_READ_ROUTES, AdminState, BINDING_READ_ROUTES,
        CHECKER_READ_ROUTES, EGRESS_READ_ROUTES, GRANT_READ_ROUTES, IDENTITY_READ_ROUTES,
        INSTANCE_OPERATIONS, INSTANCE_SECURITY_POLICY, KEYSET_READ_ROUTES, OPERATOR_READ_ROUTES,
        POLICY_READ_ROUTES, PRINCIPAL_READ_ROUTES, RESOURCE_SERVER_READ_ROUTES,
        SERVICE_READ_ROUTES, SOURCE_READ_ROUTES, TENANT_EGRESS_READ_ROUTES, TENANT_READ_ROUTES,
        admin_router,
        test_support::{with_admin_peer, with_admin_peer_anchored},
    },
    ids::test_support::SequentialIds,
    operation::Clock,
    persistence::{self, PgPool},
};
use tower::ServiceExt;
use tracing::{Level, subscriber::DefaultGuard};
use tracing_subscriber::fmt::MakeWriter;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;

/// The trust anchor reference of every seeded credential.
const ANCHOR: &str = "deployment/operator-ca";
/// A reference no seeded credential has.
const OTHER_ANCHOR: &str = "deployment/other-ca";

/// An instance `security_admin` on an `ed25519` key.
const KEY_SEC_ED: &str = "spki-sha256:sec_ed";
/// An instance `security_admin` on a `p256` key.
const KEY_SEC_P256: &str = "spki-sha256:sec_p256";
/// `ten_a`'s `trust_admin`, on an `ed25519` key.
const KEY_TRUST_ED: &str = "spki-sha256:trust_ed";
/// The disabled `p256` credential of an instance `security_admin`.
const KEY_OFF_P256: &str = "spki-sha256:off_p256";
/// No credential has it.
const KEY_UNKNOWN: &str = "spki-sha256:unknown";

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

/// The canonical policy with `ed25519` in `ed25519` and `p256` in `p256`,
/// every other key `allowed`.
fn policy(ed25519: &str, p256: &str) -> String {
    format!("ed25519={ed25519},p256={p256},p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed")
}

/// The seeded database (plain SQL): the policy row (every key allowed,
/// `widening_second_approver` on, `single_actor_mode` off), the enabled
/// tenant `ten_a`, and the operators of the `KEY_*` constants, each with
/// one credential under [`ANCHOR`] and one enabled binding.
async fn seeded() -> (TestDb, PgPool) {
    let (db, pool) = seeded_without_policy().await;
    sqlx::query(
        "INSERT INTO instance_security_policy \
           (instance_id, widening_second_approver, single_actor_mode) VALUES ($1, true, false)",
    )
    .bind(INSTANCE_ID)
    .execute(&pool)
    .await
    .unwrap();
    (db, pool)
}

/// [`seeded`] without the policy row (a policy row is never deleted).
async fn seeded_without_policy() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    sqlx::raw_sql(
        "INSERT INTO tenant (id, name, secret_namespace, status) \
           VALUES ('ten_a', 'Tenant A', 'ns_a', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    for (admin, key, algorithm, credential_status, role, tenant) in [
        (
            "adm_sec_ed",
            KEY_SEC_ED,
            "ed25519",
            "enabled",
            "security_admin",
            None,
        ),
        (
            "adm_sec_p256",
            KEY_SEC_P256,
            "p256",
            "enabled",
            "security_admin",
            None,
        ),
        (
            "adm_trust_ed",
            KEY_TRUST_ED,
            "ed25519",
            "enabled",
            "trust_admin",
            Some("ten_a"),
        ),
        (
            "adm_off_p256",
            KEY_OFF_P256,
            "p256",
            "disabled",
            "security_admin",
            None,
        ),
    ] {
        sqlx::query(
            "INSERT INTO admin_identity (id, status, created_at) \
             VALUES ($1, 'enabled', timestamptz 'epoch' + interval '1790000000 seconds')",
        )
        .bind(admin)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO admin_credential \
               (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(format!("crd_{admin}"))
        .bind(admin)
        .bind(key)
        .bind(algorithm)
        .bind(ANCHOR)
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

/// Writes `policy` into the policy row as the owner (the mirror's column
/// alone, so the row keeps its revision).
async fn set_algorithms(pool: &PgPool, policy: &str) {
    sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
        .bind(policy)
        .execute(pool)
        .await
        .unwrap();
}

/// Every row a refusal could write: the operations, the audit events and
/// the policy row's gate and revision.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in [
        "SELECT id || ':' || outcome || ':' || revision FROM administrative_operation ORDER BY id",
        "SELECT id FROM audit_event ORDER BY id",
        "SELECT widening_second_approver || ':' || revision FROM instance_security_policy",
    ] {
        let found: Vec<String> = sqlx::query_scalar(statement).fetch_all(pool).await.unwrap();
        rows.push(statement.to_owned());
        rows.extend(found);
    }
    rows
}

/// A response as bytes: its status, every header, and its body.
#[derive(Debug, PartialEq, Eq)]
struct Answer {
    status: StatusCode,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

/// `body` sent to `method uri` by `key`, whose chain verified under `refs`
/// (the unchecked peer for `None`).
async fn send(
    router: &Router,
    key: &str,
    refs: Option<&[&str]>,
    method: Method,
    uri: &str,
    body: &str,
) -> Answer {
    let request = Request::builder()
        .method(&method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap();
    let request = match refs {
        Some(refs) => with_admin_peer_anchored(request, key, refs),
        None => with_admin_peer(request, key),
    };
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
        .collect();
    let body = to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap()
        .to_vec();
    Answer {
        status,
        headers,
        body,
    }
}

/// `GET uri` by `key`, whose chain verified under [`ANCHOR`].
async fn get(router: &Router, key: &str, uri: &str) -> Answer {
    send(router, key, Some(&[ANCHOR]), Method::GET, uri, "").await
}

#[track_caller]
fn assert_error(answer: &Answer, status: StatusCode, code: &str) {
    assert_eq!(
        answer.status,
        status,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    assert_eq!(answer.body, format!("{{\"error\":\"{code}\"}}").as_bytes());
}

/// `route` with each `{name}` segment filled in.
fn filled(route: &str) -> String {
    route
        .split('/')
        .map(|segment| match segment {
            "{tenant}" => "ten_a".to_owned(),
            segment if segment.starts_with('{') => {
                format!("{}_1", segment.trim_matches(|c| c == '{' || c == '}'))
            }
            segment => segment.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Log output captured in memory.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

/// Captures every line this thread logs until the guard drops.
fn capture() -> (Captured, DefaultGuard) {
    let logs = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(Level::TRACE)
        .with_ansi(false)
        .with_writer(logs.clone())
        .finish();
    (logs, tracing::subscriber::set_default(subscriber))
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Captured {
    type Writer = Self;

    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

/// Every read route of the admin router, by its table (17 tables).
fn read_routes() -> Vec<&'static str> {
    [
        &ADMIN_ROUTES[..],
        &KEYSET_READ_ROUTES[..],
        &SOURCE_READ_ROUTES[..],
        &POLICY_READ_ROUTES[..],
        &IDENTITY_READ_ROUTES[..],
        &OPERATOR_READ_ROUTES[..],
        &EGRESS_READ_ROUTES[..],
        &TENANT_EGRESS_READ_ROUTES[..],
        &RESOURCE_SERVER_READ_ROUTES[..],
        &ASSIGNMENT_READ_ROUTES[..],
        &ACTION_READ_ROUTES[..],
        &CHECKER_READ_ROUTES[..],
        &TENANT_READ_ROUTES[..],
        &PRINCIPAL_READ_ROUTES[..],
        &SERVICE_READ_ROUTES[..],
        &BINDING_READ_ROUTES[..],
        &GRANT_READ_ROUTES[..],
    ]
    .concat()
}

/// Every read route, a listing and an operation read included: with
/// `ed25519` blocked, each of the two `ed25519` credentials (an instance
/// `security_admin` and a tenant `trust_admin`) is 401 `unauthenticated`,
/// the status, headers and body bytes of an anchor mismatch, of an unknown
/// credential and of a disabled one (on `p256`, which is not blocked), and
/// nothing is written; each blocked request logs one WARN
/// `signature_algorithm.blocked`. The `p256` `security_admin` still reads
/// the operation list and the policy.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_blocked_credential_is_401_on_every_read_route_as_a_mismatch_is() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    // Captured here too, not only to count: a thread that reaches the WARN's
    // callsite first with no subscriber of its own can make `tracing` cache
    // it as disabled for every thread (its interest is rebuilt against the
    // one registered subscriber's thread only), and another test of this
    // file asserts that WARN.
    let (logs, guard) = capture();
    set_algorithms(&pool, &policy("blocked", "allowed")).await;
    let before = snapshot(&pool).await;
    let routes = read_routes();
    assert_eq!(routes.len(), 39);
    for route in routes {
        let uri = filled(route);
        let mismatch = send(
            &router,
            KEY_SEC_ED,
            Some(&[OTHER_ANCHOR]),
            Method::GET,
            &uri,
            "",
        )
        .await;
        assert_error(&mismatch, StatusCode::UNAUTHORIZED, "unauthenticated");
        for key in [KEY_UNKNOWN, KEY_OFF_P256, KEY_SEC_ED, KEY_TRUST_ED] {
            assert_eq!(get(&router, key, &uri).await, mismatch, "{key} {uri}");
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    for uri in [INSTANCE_OPERATIONS, INSTANCE_SECURITY_POLICY] {
        let answer = get(&router, KEY_SEC_P256, uri).await;
        assert_eq!(answer.status, StatusCode::OK, "{uri}");
    }
    drop(guard);
    let text = logs.text();
    let blocked = text
        .lines()
        .filter(|line| line.contains("signature_algorithm.blocked"))
        .count();
    assert_eq!(blocked, 39 * 2);
    db.drop([pool]).await;
}

/// One peer's two requests with a block committed between them: the first
/// reads (200), the second is 401 `unauthenticated` and logs one WARN
/// `signature_algorithm.blocked` with the surface `admin_request`, the
/// credential's ID and the key, never its public identity. Meanwhile the
/// `p256` credential reads. Under `refused` and `flagged`, which refuse or
/// flag new use only, and once allowed again, the same peer reads again,
/// and logs no such WARN. Blocking `p256` too refuses both.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_block_between_two_requests_refuses_the_second() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let (logs, guard) = capture();

    let first = get(&router, KEY_SEC_ED, INSTANCE_OPERATIONS).await;
    assert_eq!(first.status, StatusCode::OK);
    assert!(!logs.text().contains("signature_algorithm.blocked"));

    set_algorithms(&pool, &policy("blocked", "allowed")).await;
    let second = get(&router, KEY_SEC_ED, INSTANCE_OPERATIONS).await;
    assert_error(&second, StatusCode::UNAUTHORIZED, "unauthenticated");
    let text = logs.text();
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("signature_algorithm.blocked"))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    for expected in ["WARN", "admin_request", "crd_adm_sec_ed", "ed25519"] {
        assert!(lines[0].contains(expected), "{expected}: {}", lines[0]);
    }
    assert!(!text.contains(KEY_SEC_ED), "{text}");
    let other = get(&router, KEY_SEC_P256, INSTANCE_OPERATIONS).await;
    assert_eq!(other.status, StatusCode::OK);

    for (ed25519, p256) in [
        ("refused", "allowed"),
        ("flagged", "refused"),
        ("allowed", "allowed"),
    ] {
        set_algorithms(&pool, &policy(ed25519, p256)).await;
        for key in [KEY_SEC_ED, KEY_SEC_P256] {
            let answer = get(&router, key, INSTANCE_OPERATIONS).await;
            assert_eq!(answer.status, StatusCode::OK, "{ed25519} {p256} {key}");
        }
    }
    set_algorithms(&pool, &policy("blocked", "blocked")).await;
    for key in [KEY_SEC_ED, KEY_SEC_P256] {
        let answer = get(&router, key, INSTANCE_OPERATIONS).await;
        assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    drop(guard);
    let blocked = logs
        .text()
        .lines()
        .filter(|line| line.contains("signature_algorithm.blocked"))
        .count();
    assert_eq!(blocked, 3);
    db.drop([pool]).await;
}

/// With no policy row (before bootstrap), the anchored check cannot read
/// the key's state: a checked peer whose reference matches is 503
/// `auth_unavailable` with `Retry-After: 1`, a mismatched one is 401 still,
/// and nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_missing_policy_row_is_503_for_a_checked_peer() {
    let (db, pool) = seeded_without_policy().await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    for key in [KEY_SEC_ED, KEY_SEC_P256] {
        let answer = get(&router, key, INSTANCE_OPERATIONS).await;
        assert_error(&answer, StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable");
        assert!(
            answer
                .headers
                .contains(&("retry-after".to_owned(), b"1".to_vec())),
            "{:?}",
            answer.headers
        );
        let mismatch = send(
            &router,
            key,
            Some(&[OTHER_ANCHOR]),
            Method::GET,
            INSTANCE_OPERATIONS,
            "",
        )
        .await;
        assert_error(&mismatch, StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The lead's ruling (d): a pending operation whose requester's credential
/// is on a key blocked since the request is refused at the approve as one
/// whose requester's credential was disabled: 409 `conflict`, the same
/// bytes, nothing written, the operation still pending, and a WARN
/// `signature_algorithm.blocked` with the surface `approval_requester` and
/// the requester's credential ID. The approver (`p256`) is not blocked.
/// Under `refused` the requester is not refused (new use only), and the
/// approve applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_operation_whose_requester_is_blocked_since_is_not_approved() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let pending = send(
        &router,
        KEY_SEC_ED,
        Some(&[ANCHOR]),
        Method::PATCH,
        INSTANCE_SECURITY_POLICY,
        r#"{"widening_second_approver":false,"expected_revision":1,"acknowledge_widening":true}"#,
    )
    .await;
    assert_eq!(pending.status, StatusCode::ACCEPTED);
    let operation = pending.json()["operation"].clone();
    let plan: Value = serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap();
    assert_eq!(
        plan,
        json!({"requester_credential_id": "crd_adm_sec_ed", "widening_second_approver": false})
    );
    let id = operation["id"].as_str().unwrap().to_owned();
    let approve = format!("/admin/v1/operations/{id}/approve");
    let echo = json!({
        "request_digest": operation["request_digest"],
        "expected_revision": operation["expected_revision"],
    })
    .to_string();
    let (logs, guard) = capture();

    set_algorithms(&pool, &policy("blocked", "allowed")).await;
    let before = snapshot(&pool).await;
    let approve_as_p256 = || {
        send(
            &router,
            KEY_SEC_P256,
            Some(&[ANCHOR]),
            Method::POST,
            &approve,
            &echo,
        )
    };
    let blocked = approve_as_p256().await;
    assert_error(&blocked, StatusCode::CONFLICT, "conflict");
    assert_eq!(snapshot(&pool).await, before);
    let text = logs.text();
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("signature_algorithm.blocked"))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    for expected in ["WARN", "approval_requester", "crd_adm_sec_ed", "ed25519"] {
        assert!(lines[0].contains(expected), "{expected}: {}", lines[0]);
    }
    drop(guard);

    // The disabled requester's answer, with the key no longer blocked.
    set_algorithms(&pool, &policy("refused", "allowed")).await;
    sqlx::query("UPDATE admin_credential SET status = 'disabled' WHERE id = 'crd_adm_sec_ed'")
        .execute(&pool)
        .await
        .unwrap();
    let disabled = approve_as_p256().await;
    assert_eq!(disabled, blocked);
    assert_eq!(snapshot(&pool).await, before);
    sqlx::query("UPDATE admin_credential SET status = 'enabled' WHERE id = 'crd_adm_sec_ed'")
        .execute(&pool)
        .await
        .unwrap();

    // `refused` refuses new use only: the approve applies.
    let applied = approve_as_p256().await;
    assert_eq!(
        applied.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&applied.body)
    );
    assert_eq!(applied.json()["object"]["widening_second_approver"], false);
    db.drop([pool]).await;
}

/// The operator rows, as text: what a narrowing write changes.
async fn operator_rows(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in [
        "SELECT id || ':' || status FROM admin_identity ORDER BY id",
        "SELECT id || ':' || status || ':' || (revoked_at IS NULL) \
         FROM admin_credential ORDER BY id",
        "SELECT id || ':' || status || ':' || revision FROM admin_role_binding ORDER BY id",
    ] {
        let texts: Vec<String> = sqlx::query_scalar(statement).fetch_all(pool).await.unwrap();
        rows.extend(texts);
    }
    rows
}

/// The lead's ruling of 2026-12-28: the last-admin check counts only a
/// `security_admin` whose credential's key is not `blocked`. With
/// `ed25519` blocked, `adm_sec_p256` is the one usable `security_admin`
/// (`adm_sec_ed` is on `ed25519`, `adm_off_p256`'s credential is
/// disabled): its own identity disable, credential revocation and binding
/// disable, each as a write and as a dry run, are 409 `conflict`, nothing
/// written. Under `refused` the dry runs apply (rolled back): `adm_sec_ed`
/// counts. Narrowing `adm_sec_ed`, already unusable, applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_narrowing_write_keeps_a_security_admin_whose_key_is_not_blocked() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let own = [
        (
            "/admin/v1/operators/adm_sec_p256",
            r#"{"status":"disabled"}"#,
        ),
        (
            "/admin/v1/operators/adm_sec_p256/credentials/crd_adm_sec_p256",
            r#"{"status":"disabled"}"#,
        ),
        (
            "/admin/v1/operator-roles/rb_adm_sec_p256",
            r#"{"status":"disabled","expected_revision":1}"#,
        ),
    ];
    let dry = |uri: &str| uri.replacen("/admin/v1/", "/admin/v1/dry-run/", 1);
    let patch = |uri: String, body: &'static str| {
        let router = router.clone();
        async move {
            send(
                &router,
                KEY_SEC_P256,
                Some(&[ANCHOR]),
                Method::PATCH,
                &uri,
                body,
            )
            .await
        }
    };

    set_algorithms(&pool, &policy("refused", "allowed")).await;
    for (uri, body) in own {
        let answer = patch(dry(uri), body).await;
        assert_eq!(
            answer.status,
            StatusCode::OK,
            "{uri}: {}",
            String::from_utf8_lossy(&answer.body)
        );
    }

    set_algorithms(&pool, &policy("blocked", "allowed")).await;
    let before = (snapshot(&pool).await, operator_rows(&pool).await);
    for (uri, body) in own {
        for uri in [dry(uri), uri.to_owned()] {
            let answer = patch(uri.clone(), body).await;
            assert_error(&answer, StatusCode::CONFLICT, "conflict");
        }
    }
    assert_eq!((snapshot(&pool).await, operator_rows(&pool).await), before);

    let answer = patch(
        "/admin/v1/operators/adm_sec_ed".to_owned(),
        r#"{"status":"disabled"}"#,
    )
    .await;
    assert_eq!(
        answer.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    db.drop([pool]).await;
}
