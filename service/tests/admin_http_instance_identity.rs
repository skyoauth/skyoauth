//! The instance-identity read of the admin router (public-api OQ-API-16;
//! tasks section 13, "Instance identity read") on a real database, driven
//! with `tower::ServiceExt::oneshot` through the tests' fake acceptor
//! (`admin_http::test_support`): `GET /admin/v1/instance-identity` answers
//! exactly `{"instance_id":"<UUIDv7>"}`, the policy row's `instance_id`, to
//! every authenticated operator (a usable credential with an enabled
//! binding of any role, instance or on an enabled tenant; a binding on a
//! disabled tenant does not count), 401 before 403 before the row; a
//! revoked credential is 401 even set back to `enabled`; the anchored
//! check comes first; a query is ignored; only `GET` is served;
//! the read is bounded by the state's lock timeout (503 with
//! `Retry-After: 1`), writes nothing and needs no write privilege; a
//! stored `instance_id` that is not a lowercase UUIDv7 is 500, never a
//! 404; a missing row is 503 `auth_unavailable` with `Retry-After: 1` for
//! a real peer, whose anchored check fails closed first (500 only past
//! that check, for the test-only unchecked peer).
//!
//! The operators, tenants and policy row are seeded with plain SQL, as the
//! owner.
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
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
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
        ADMIN_ROUTES, ADMIN_WRITE_ROUTES, AdminState, IDENTITY_READ_ROUTES, INSTANCE_IDENTITY,
        admin_router,
        test_support::{with_admin_peer, with_admin_peer_anchored},
    },
    ids::test_support::SequentialIds,
    operation::Clock,
    persistence::{self, PgPool},
};
use sqlx::AssertSqlSafe;
use tower::ServiceExt;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;

const IDENTITY: &str = "/admin/v1/instance-identity";

/// The trust anchor reference of every seeded credential.
const ANCHOR: &str = "deployment/operator-ca";

/// An instance `security_admin`.
const KEY_SEC: &str = "spki-sha256:sec";
/// An instance `auditor`.
const KEY_INSTANCE_AUD: &str = "spki-sha256:instance_aud";
/// `ten_a`'s `trust_admin` (an enabled tenant): a tenant-only operator.
const KEY_TRUST: &str = "spki-sha256:trust";
/// `ten_a`'s `auditor`.
const KEY_AUD: &str = "spki-sha256:aud";
/// `ten_a`'s `client_admin`.
const KEY_CLIENT: &str = "spki-sha256:client";
/// `ten_a`'s `provider_admin`, no other role: with the four above, every
/// role of the binding table reads.
const KEY_PROVIDER: &str = "spki-sha256:provider";
/// A `trust_admin` of the disabled `ten_b` and of the enabled `ten_a`: the
/// second binding counts.
const KEY_MIXED: &str = "spki-sha256:mixed";
/// A disabled instance `security_admin` binding and an enabled `auditor`
/// binding of `ten_a`: the second counts.
const KEY_ONE_OFF: &str = "spki-sha256:one_off";
/// Only a binding on the disabled tenant `ten_b`, itself enabled.
const KEY_DISABLED_TENANT: &str = "spki-sha256:disabled_tenant";
/// Only disabled bindings: an instance `security_admin` and `ten_a`'s
/// `trust_admin`.
const KEY_BINDING_OFF: &str = "spki-sha256:binding_off";
/// A usable credential of an operator with no binding at all.
const KEY_UNBOUND: &str = "spki-sha256:unbound";
/// No credential has it.
const KEY_UNKNOWN: &str = "spki-sha256:unknown";
/// A disabled credential of an instance `security_admin`.
const KEY_OFF: &str = "spki-sha256:off";
/// A revoked (and so disabled) credential of an instance `security_admin`.
const KEY_REVOKED: &str = "spki-sha256:revoked";
/// The enabled credential of a disabled operator, an instance
/// `security_admin`.
const KEY_IDENTITY_OFF: &str = "spki-sha256:identity_off";

/// The keys whose operator holds a binding that counts: 200. Every role of
/// the binding table (`security_admin`, `trust_admin`, `client_admin`,
/// `provider_admin` and `auditor`, instance and tenant) has a reader of its
/// own.
const READERS: [&str; 8] = [
    KEY_SEC,
    KEY_INSTANCE_AUD,
    KEY_TRUST,
    KEY_AUD,
    KEY_CLIENT,
    KEY_PROVIDER,
    KEY_MIXED,
    KEY_ONE_OFF,
];

/// The usable keys without a binding that counts: 403.
const FORBIDDEN: [&str; 3] = [KEY_DISABLED_TENANT, KEY_BINDING_OFF, KEY_UNBOUND];

/// The keys that authenticate no one, though three of them hold an instance
/// `security_admin` binding: 401 before any binding is read.
const UNAUTHENTICATED: [&str; 4] = [KEY_UNKNOWN, KEY_OFF, KEY_REVOKED, KEY_IDENTITY_OFF];

/// The server's clock: `T0`.
struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_micros(T0)
    }
}

fn state(pool: &PgPool) -> AdminState {
    AdminState::new(pool.clone(), Arc::new(FixedClock)).with_ids(Arc::new(SequentialIds::new()))
}

fn router(pool: &PgPool) -> Router {
    admin_router(state(pool))
}

/// A seeded role binding: its role, tenant (`None` for the instance) and
/// status.
type Binding = (&'static str, Option<&'static str>, &'static str);

/// A seeded operator: its ID, its credential's key, the operator's and the
/// credential's status, whether the credential is revoked, and its
/// bindings.
type Operator<'a> = (&'a str, &'a str, &'a str, &'a str, bool, &'a [Binding]);

/// The seeded database (plain SQL): the policy row when `instance_id` is
/// set, the enabled tenant `ten_a` and the disabled tenant `ten_b`, and the
/// operators of the `KEY_*` constants, each with one credential and its
/// bindings.
async fn seeded(instance_id: Option<&str>) -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    if let Some(instance_id) = instance_id {
        sqlx::query(
            "INSERT INTO instance_security_policy \
               (instance_id, widening_second_approver, single_actor_mode) VALUES ($1, true, false)",
        )
        .bind(instance_id)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::raw_sql(
        "INSERT INTO tenant (id, name, secret_namespace, status) VALUES \
           ('ten_a', 'Tenant A', 'ns_a', 'enabled'), \
           ('ten_b', 'Tenant B', 'ns_b', 'disabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (on, off) = ("enabled", "disabled");
    let (a, b) = (Some("ten_a"), Some("ten_b"));
    let sec_on = ("security_admin", None, on);
    let operators: [Operator<'_>; 15] = [
        ("adm_sec", KEY_SEC, on, on, false, &[sec_on]),
        (
            "adm_iaud",
            KEY_INSTANCE_AUD,
            on,
            on,
            false,
            &[("auditor", None, on)],
        ),
        (
            "adm_trust",
            KEY_TRUST,
            on,
            on,
            false,
            &[("trust_admin", a, on)],
        ),
        ("adm_aud", KEY_AUD, on, on, false, &[("auditor", a, on)]),
        (
            "adm_client",
            KEY_CLIENT,
            on,
            on,
            false,
            &[("client_admin", a, on)],
        ),
        (
            "adm_provider",
            KEY_PROVIDER,
            on,
            on,
            false,
            &[("provider_admin", a, on)],
        ),
        (
            "adm_mixed",
            KEY_MIXED,
            on,
            on,
            false,
            &[("trust_admin", b, on), ("trust_admin", a, on)],
        ),
        (
            "adm_one_off",
            KEY_ONE_OFF,
            on,
            on,
            false,
            &[("security_admin", None, off), ("auditor", a, on)],
        ),
        (
            "adm_dten",
            KEY_DISABLED_TENANT,
            on,
            on,
            false,
            &[("trust_admin", b, on)],
        ),
        (
            "adm_boff",
            KEY_BINDING_OFF,
            on,
            on,
            false,
            &[("security_admin", None, off), ("trust_admin", a, off)],
        ),
        ("adm_unbound", KEY_UNBOUND, on, on, false, &[]),
        ("adm_off", KEY_OFF, on, off, false, &[sec_on]),
        // Revoked, so disabled (`admin_credential_revoked_disabled_check`).
        ("adm_revoked", KEY_REVOKED, on, off, true, &[sec_on]),
        ("adm_ioff", KEY_IDENTITY_OFF, off, on, false, &[sec_on]),
        // A second instance `security_admin`, so that the disabled and
        // revoked ones are not the last.
        ("adm_sec2", "spki-sha256:sec2", on, on, false, &[sec_on]),
    ];
    for (admin, key, identity_status, credential_status, revoked, bindings) in operators {
        sqlx::query(
            "INSERT INTO admin_identity (id, status, created_at) \
             VALUES ($1, $2, timestamptz 'epoch' + $3 * interval '1 microsecond')",
        )
        .bind(admin)
        .bind(identity_status)
        .bind(i64::try_from(T0).unwrap())
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO admin_credential \
               (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status, revoked_at) \
             VALUES ($1, $2, $3, 'ed25519', $4, $5, \
               CASE WHEN $6 THEN timestamptz 'epoch' + $7 * interval '1 microsecond' END)",
        )
        .bind(format!("crd_{admin}"))
        .bind(admin)
        .bind(key)
        .bind(ANCHOR)
        .bind(credential_status)
        .bind(revoked)
        .bind(i64::try_from(T0).unwrap())
        .execute(&pool)
        .await
        .unwrap();
        for (index, (role, tenant, status)) in bindings.iter().enumerate() {
            sqlx::query(
                "INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(format!("rb_{admin}_{index}"))
            .bind(admin)
            .bind(role)
            .bind(tenant)
            .bind(status)
            .execute(&pool)
            .await
            .unwrap();
        }
    }
    (db, pool)
}

/// A response: its status, `Retry-After` and the body as sent.
#[derive(Debug, Clone, PartialEq)]
struct Answer {
    status: StatusCode,
    retry_after: Option<String>,
    text: String,
}

/// `request` sent to `router`: every answer is `no-store`, JSON and names
/// no method in an `Allow` header.
async fn answer(router: &Router, request: Request<Body>) -> Answer {
    let method = request.method().clone();
    let uri = request.uri().to_string();
    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        "no-store",
        "{method} {uri}"
    );
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "application/json",
        "{method} {uri}"
    );
    assert!(
        response.headers().get(header::ALLOW).is_none(),
        "{method} {uri}: an Allow header"
    );
    let status = response.status();
    let retry_after = (response.headers().get(header::RETRY_AFTER))
        .map(|value| value.to_str().unwrap().to_owned());
    // Only a 503 may ask for a retry.
    assert!(status == StatusCode::SERVICE_UNAVAILABLE || retry_after.is_none());
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    Answer {
        status,
        retry_after,
        text: String::from_utf8(bytes.to_vec()).unwrap(),
    }
}

fn request(method: &Method, uri: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

/// `method uri` as `key` (no peer when `None`), from the fake acceptor's
/// unchecked peer.
async fn send(router: &Router, key: Option<&str>, method: &Method, uri: &str) -> Answer {
    let mut request = request(method, uri);
    if let Some(key) = key {
        request = with_admin_peer(request, key);
    }
    answer(router, request).await
}

/// `GET uri` as `key`.
async fn get(router: &Router, key: Option<&str>, uri: &str) -> Answer {
    send(router, key, &Method::GET, uri).await
}

/// `GET uri` as `key`, whose chain verified under the references `refs`.
async fn get_anchored(router: &Router, key: &str, refs: &[&str], uri: &str) -> Answer {
    answer(
        router,
        with_admin_peer_anchored(request(&Method::GET, uri), key, refs),
    )
    .await
}

#[track_caller]
fn assert_error(answer: &Answer, status: StatusCode, code: &str) {
    assert_eq!(answer.status, status, "{}", answer.text);
    assert_eq!(answer.text, format!("{{\"error\":\"{code}\"}}"));
}

/// The body of a 200: exactly the one member, byte for byte.
fn identity_body(instance_id: &str) -> String {
    format!("{{\"instance_id\":\"{instance_id}\"}}")
}

/// Every row a read could change: the operations, the audit events, the
/// policy row, the tenants, the operators, their credentials and bindings.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for table in [
        "administrative_operation",
        "audit_event",
        "instance_security_policy",
        "tenant",
        "admin_identity",
        "admin_credential",
        "admin_role_binding",
    ] {
        let found: Vec<String> = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT row_to_json(t)::text FROM {table} t ORDER BY 1"
        )))
        .fetch_all(pool)
        .await
        .unwrap();
        rows.push(table.to_owned());
        rows.extend(found);
    }
    rows
}

/// The read answers exactly `{"instance_id":"<the stored UUIDv7>"}`, the
/// same bytes to every operator with a binding that counts: an instance
/// `security_admin`, an instance `auditor`, a tenant-only `trust_admin`,
/// `auditor`, `client_admin` and `provider_admin`, an operator with a disabled-tenant binding
/// beside an enabled-tenant one, and one with a disabled binding beside an
/// enabled one. A query is ignored, whatever it holds. Nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_authenticated_operator_reads_exactly_the_instance_id() {
    let (db, pool) = seeded(Some(INSTANCE_ID)).await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    let expected = identity_body(INSTANCE_ID);
    for key in READERS {
        let answer = get(&router, Some(key), IDENTITY).await;
        assert_eq!(answer.status, StatusCode::OK, "{key}: {}", answer.text);
        assert_eq!(answer.text, expected, "{key}");
        let body: Value = serde_json::from_str(&answer.text).unwrap();
        assert_eq!(body, json!({ "instance_id": INSTANCE_ID }), "{key}");
        assert_eq!(body.as_object().unwrap().len(), 1, "{key}");
    }
    for query in [
        "?x=1",
        "?",
        "?limit=x",
        "?after=a%00b",
        "?instance_id=other&instance_id=again",
        "?tenant=ten_b",
    ] {
        let uri = format!("{IDENTITY}{query}");
        for key in [KEY_SEC, KEY_TRUST] {
            let answer = get(&router, Some(key), &uri).await;
            assert_eq!(
                (answer.status, answer.text.as_str()),
                (StatusCode::OK, expected.as_str()),
                "{key} {uri}"
            );
        }
        let answer = get(&router, Some(KEY_UNBOUND), &uri).await;
        assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The authorization: without a peer, and with a credential that
/// authenticates no one (unknown, disabled, revoked, of a disabled
/// operator, though three of them hold an instance `security_admin`
/// binding), 401; with a usable credential without a binding that counts
/// (only a binding on a disabled tenant, only disabled bindings, none at
/// all), 403, the same bytes each time; no 404. A tenant enabled later
/// makes its binding count; disabled again, it does not. A binding
/// disabled later stops counting. A `HEAD` is the router's fallback. A
/// store that cannot be reached is 503 without `Retry-After`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_binding_that_counts_is_any_enabled_one_on_no_disabled_tenant() {
    let (db, pool) = seeded(Some(INSTANCE_ID)).await;
    let router = router(&pool);
    let unauthenticated = get(&router, None, IDENTITY).await;
    assert_error(
        &unauthenticated,
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
    );
    for key in UNAUTHENTICATED {
        assert_eq!(
            get(&router, Some(key), IDENTITY).await,
            unauthenticated,
            "{key}"
        );
    }
    let forbidden = get(&router, Some(KEY_UNBOUND), IDENTITY).await;
    assert_error(&forbidden, StatusCode::FORBIDDEN, "forbidden");
    for key in FORBIDDEN {
        assert_eq!(get(&router, Some(key), IDENTITY).await, forbidden, "{key}");
    }
    let head = send(&router, None, &Method::HEAD, IDENTITY).await;
    assert_eq!(head.status, StatusCode::UNAUTHORIZED);
    for key in [KEY_SEC, KEY_TRUST, KEY_UNKNOWN] {
        let head = send(&router, Some(key), &Method::HEAD, IDENTITY).await;
        assert_eq!(
            (head.status, head.text.as_str()),
            (StatusCode::NOT_FOUND, ""),
            "{key}"
        );
    }

    // The tenant `ten_b` enabled: its binding counts; disabled again: not.
    let set_tenant = |status: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "UPDATE tenant SET status = $1, revision = revision + 1 WHERE id = 'ten_b'",
            )
            .bind(status)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    set_tenant("enabled").await;
    let read = get(&router, Some(KEY_DISABLED_TENANT), IDENTITY).await;
    assert_eq!(
        (read.status, read.text),
        (StatusCode::OK, identity_body(INSTANCE_ID))
    );
    set_tenant("disabled").await;
    assert_eq!(
        get(&router, Some(KEY_DISABLED_TENANT), IDENTITY).await,
        forbidden
    );
    // The mixed operator still reads through its `ten_a` binding.
    assert_eq!(
        get(&router, Some(KEY_MIXED), IDENTITY).await.status,
        StatusCode::OK
    );
    // A tenant-only operator's binding disabled: 403, the same bytes.
    sqlx::query(
        "UPDATE admin_role_binding SET status = 'disabled', revision = revision + 1 \
         WHERE id = 'rb_adm_trust_0'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(get(&router, Some(KEY_TRUST), IDENTITY).await, forbidden);

    // The store cannot be reached: 503 without `Retry-After`.
    let closed = db.pool().await;
    let unreachable = crate::router(&closed);
    closed.close().await;
    let answer = get(&unreachable, Some(KEY_SEC), IDENTITY).await;
    assert_error(&answer, StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable");
    assert_eq!(answer.retry_after, None);
    db.drop([pool]).await;
}

/// `revoked_at IS NULL` is checked on its own, not only through `status`
/// (as the operator lookups): with `admin_credential_revoked_disabled_check`
/// dropped (as the table owner can), the revoked credential of an instance
/// `security_admin` set back to `enabled` still authenticates no one, 401,
/// where the same binding on an unrevoked credential reads.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_revoked_credential_is_refused_even_without_the_status_check() {
    let (db, pool) = seeded(Some(INSTANCE_ID)).await;
    let router = router(&pool);
    sqlx::raw_sql(
        "ALTER TABLE admin_credential DROP CONSTRAINT admin_credential_revoked_disabled_check;
         UPDATE admin_credential SET status = 'enabled' WHERE id = 'crd_adm_revoked';",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (status, revoked): (String, bool) = sqlx::query_as(
        "SELECT status, revoked_at IS NOT NULL FROM admin_credential WHERE id = 'crd_adm_revoked'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((status.as_str(), revoked), ("enabled", true));
    let unauthenticated = get(&router, Some(KEY_REVOKED), IDENTITY).await;
    assert_error(
        &unauthenticated,
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
    );
    let read = get(&router, Some(KEY_SEC), IDENTITY).await;
    assert_eq!(
        (read.status, read.text),
        (StatusCode::OK, identity_body(INSTANCE_ID))
    );
    db.drop([pool]).await;
}

/// The anchored check comes before the binding: a peer whose chain
/// verified under references that do not name its credential's
/// `trust_anchor_ref` byte for byte (none, another, a case change, one
/// byte more) is 401 where its binding would answer 200 or 403; under the
/// matching reference, among others or alone, the read answers as for an
/// unchecked peer.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_anchored_check_comes_before_the_binding() {
    let (db, pool) = seeded(Some(INSTANCE_ID)).await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    let mismatched: [&[&str]; 4] = [
        &[],
        &["deployment/other-ca"],
        &["Deployment/operator-ca"],
        &["deployment/operator-ca/"],
    ];
    let matching: [&[&str]; 2] = [&[ANCHOR], &["deployment/other-ca", ANCHOR]];
    for key in [KEY_SEC, KEY_TRUST, KEY_UNBOUND, KEY_DISABLED_TENANT] {
        let unchecked = get(&router, Some(key), IDENTITY).await;
        assert_ne!(unchecked.status, StatusCode::UNAUTHORIZED, "{key}");
        for refs in mismatched {
            let answer = get_anchored(&router, key, refs, IDENTITY).await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        for refs in matching {
            assert_eq!(
                get_anchored(&router, key, refs, IDENTITY).await,
                unchecked,
                "{key} {refs:?}"
            );
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// Only `GET` is served: every other method, with a peer that would read
/// the identity, is the router's 404 (401 without a peer), and so are the
/// path with a trailing slash and paths under it. Nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn only_get_is_served_and_nothing_is_under_the_path() {
    let (db, pool) = seeded(Some(INSTANCE_ID)).await;
    let router = router(&pool);
    let before = snapshot(&pool).await;
    for method in [
        Method::POST,
        Method::PATCH,
        Method::PUT,
        Method::DELETE,
        Method::OPTIONS,
    ] {
        let answer = send(&router, None, &method, IDENTITY).await;
        assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        for key in [KEY_SEC, KEY_TRUST] {
            let answer = send(&router, Some(key), &method, IDENTITY).await;
            assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
        }
    }
    for uri in [
        format!("{IDENTITY}/"),
        format!("{IDENTITY}/x"),
        format!("{IDENTITY}/{INSTANCE_ID}"),
    ] {
        let answer = get(&router, Some(KEY_SEC), &uri).await;
        assert_error(&answer, StatusCode::NOT_FOUND, "not_found");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The read runs in a bounded transaction: while another session holds an
/// `ACCESS EXCLUSIVE` lock on a table the read reads (the credentials,
/// read by the authorization, or the policy row, read after it), the read
/// answers 503 `auth_unavailable` with `Retry-After: 1` within the state's
/// lock timeout (200 ms here), well before the test's guard; once the
/// lock is released, it answers 200. Nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_held_table_lock_is_503_with_retry_after() {
    let (db, pool) = seeded(Some(INSTANCE_ID)).await;
    let bound = Duration::from_millis(200);
    let router = admin_router(state(&pool).with_write_timeouts(bound, Duration::from_secs(30)));
    let before = snapshot(&pool).await;
    for table in ["admin_credential", "instance_security_policy"] {
        let mut holder = pool.begin().await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!(
            "LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"
        )))
        .execute(&mut *holder)
        .await
        .unwrap();
        for key in [KEY_SEC, KEY_TRUST] {
            let start = Instant::now();
            let answer =
                tokio::time::timeout(Duration::from_secs(10), get(&router, Some(key), IDENTITY))
                    .await
                    .expect("the read waits no longer than its bound");
            let elapsed = start.elapsed();
            assert_error(&answer, StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable");
            assert_eq!(answer.retry_after.as_deref(), Some("1"), "{table} {key}");
            assert!(
                elapsed < Duration::from_secs(2),
                "{table} {key} {elapsed:?}"
            );
        }
        holder.rollback().await.unwrap();
        let answer = get(&router, Some(KEY_TRUST), IDENTITY).await;
        assert_eq!(
            (answer.status, answer.text),
            (StatusCode::OK, identity_body(INSTANCE_ID)),
            "{table}"
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The read's own answers, with the test-only unchecked peer, which skips
/// the anchored check: no policy row (raw SQL only: the start writes it
/// before any bootstrap, and bootstrap enrolls the first operator), and a
/// stored `instance_id` that is not a lowercase hyphenated UUIDv7 (the
/// database checks only its length), are 500 `server_error`, never a 404,
/// after the 401 and the 403; nothing is written. A real peer never meets
/// the first: the anchored check answers 503 for no row first
/// ([`with_a_real_peer_no_row_is_503_and_a_stored_id_not_a_uuid_v7_is_500`]).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn no_row_or_a_stored_id_not_a_uuid_v7_is_500() {
    for stored in [
        None,
        Some("default"),
        Some("019A9F3C-5B2E-7C41-9D8E-0123456789AB"),
        // Version 4, not 7.
        Some("019a9f3c-5b2e-4c41-9d8e-0123456789ab"),
        Some("019a9f3c5b2e7c419d8e0123456789ab"),
    ] {
        let (db, pool) = seeded(stored).await;
        let router = router(&pool);
        let before = snapshot(&pool).await;
        for key in [KEY_SEC, KEY_TRUST] {
            let answer = get(&router, Some(key), IDENTITY).await;
            assert_error(&answer, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
        }
        for key in UNAUTHENTICATED {
            let answer = get(&router, Some(key), IDENTITY).await;
            assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
        }
        for key in FORBIDDEN {
            let answer = get(&router, Some(key), IDENTITY).await;
            assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
        }
        assert_eq!(snapshot(&pool).await, before, "{stored:?}");
        db.drop([pool]).await;
    }
}

/// With a real peer (the anchored check, which every admin request of the
/// listener runs, reads the credential with the policy row): no policy row
/// is 503 `auth_unavailable` with `Retry-After: 1` for every stored
/// credential, whatever its status or bindings, since the check fails
/// closed before it reads them (the lead's ruling, 2026-12-28; API-157),
/// and 401 only for a key no credential holds; a stored `instance_id` that
/// is not a lowercase UUIDv7 is 500 `server_error` after the 401 and the
/// 403, as for the unchecked peer. Nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn with_a_real_peer_no_row_is_503_and_a_stored_id_not_a_uuid_v7_is_500() {
    let (db, pool) = seeded(None).await;
    let served = router(&pool);
    let before = snapshot(&pool).await;
    for key in [KEY_SEC, KEY_TRUST, KEY_OFF, KEY_REVOKED, KEY_IDENTITY_OFF]
        .into_iter()
        .chain(FORBIDDEN)
    {
        let answer = get_anchored(&served, key, &[ANCHOR], IDENTITY).await;
        assert_error(&answer, StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable");
        assert_eq!(answer.retry_after.as_deref(), Some("1"), "{key}");
    }
    let answer = get_anchored(&served, KEY_UNKNOWN, &[ANCHOR], IDENTITY).await;
    assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;

    let (db, pool) = seeded(Some("default")).await;
    let served = router(&pool);
    let before = snapshot(&pool).await;
    for key in [KEY_SEC, KEY_TRUST] {
        let answer = get_anchored(&served, key, &[ANCHOR], IDENTITY).await;
        assert_error(&answer, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    }
    for key in UNAUTHENTICATED {
        let answer = get_anchored(&served, key, &[ANCHOR], IDENTITY).await;
        assert_error(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    for key in FORBIDDEN {
        let answer = get_anchored(&served, key, &[ANCHOR], IDENTITY).await;
        assert_error(&answer, StatusCode::FORBIDDEN, "forbidden");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The read writes nothing and needs no write privilege: with every
/// `INSERT`, `UPDATE`, `DELETE` and `TRUNCATE` of the runtime role revoked
/// (so that the database refuses any write as that role, as the control
/// shows), the read as that role answers exactly what it answers as the
/// owner: the identity, a 403 and a 401.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_read_needs_no_write_privilege() {
    let (mut db, pool) = seeded(Some(INSTANCE_ID)).await;
    let router = router(&pool);
    let runtime = db.runtime_pool().await;
    let role = db.runtime_role_name();
    // The name is the test database's: digits, letters and underscores.
    sqlx::raw_sql(AssertSqlSafe(format!(
        "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA public FROM {role};"
    )))
    .execute(&pool)
    .await
    .unwrap();
    let refused = sqlx::query("UPDATE tenant SET name = name")
        .execute(&runtime)
        .await
        .unwrap_err();
    let code = refused.as_database_error().and_then(|err| err.code());
    assert_eq!(code.as_deref(), Some("42501"), "{refused}");
    let as_runtime = crate::router(&runtime);
    let before = snapshot(&pool).await;
    for key in [KEY_SEC, KEY_TRUST, KEY_UNBOUND, KEY_UNKNOWN] {
        let owner = get(&router, Some(key), IDENTITY).await;
        assert_eq!(get(&as_runtime, Some(key), IDENTITY).await, owner, "{key}");
    }
    assert_eq!(
        get(&as_runtime, Some(KEY_AUD), IDENTITY).await.text,
        identity_body(INSTANCE_ID)
    );
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool, runtime]).await;
}

/// The read is its own table's one route, a `GET` only: not an operation
/// read and not a write's path.
#[test]
fn the_read_is_its_own_get_route() {
    assert_eq!(IDENTITY_READ_ROUTES, [INSTANCE_IDENTITY]);
    assert_eq!(INSTANCE_IDENTITY, IDENTITY);
    assert!(!ADMIN_ROUTES.contains(&IDENTITY));
    assert!(
        ADMIN_WRITE_ROUTES
            .iter()
            .all(|(_, route)| *route != IDENTITY)
    );
}
