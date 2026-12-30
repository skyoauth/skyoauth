//! The minimum rule of the admin writes' timeouts (S7a-2 of
//! `docs/proposals/s7-admin-listener.md`, sections 2(b) and 4(b)): a
//! write's transaction runs with the smaller of the session's own
//! `lock_timeout` (or `statement_timeout`) and the state's bound, a session
//! value of 0 meaning none. Each test creates its own login role, a member
//! of the test database's runtime role (`TestDb::runtime_login`, the grants
//! as the server's login gets them), gives it its own setting with `ALTER
//! ROLE ... SET`, and drives the admin router (`tower::ServiceExt::oneshot`
//! through the tests' fake acceptor) on a fresh pool connected as that
//! role. The role is dropped with the test's database.
//!
//! While a second session holds the tenant row `FOR UPDATE`, a trust
//! source's short disable (the incident path) answers 503
//! `auth_unavailable` with `Retry-After: 1`, not before the bound that
//! applies and well before the other one, and writes nothing: the source's
//! revision and the audit event count are unchanged. Once the holder rolls
//! back, the same disable applies as the role (its grants suffice). The
//! `statement_timeout` cases cut the same lock wait (a `statement_timeout`
//! counts a statement's lock waits) with the state's `lock_timeout` at
//! 60 s: the production routes have no statement that sleeps, and the unit
//! tests of `admin_http::write` check the statement itself against the
//! `effective_bound` table and a statement past the bound (`pg_sleep`).
//!
//! The reads (S7a-3, the note's 2(c)) take the same minimum: while the
//! owner holds `admin_credential` in `ACCESS EXCLUSIVE` mode (a read waits
//! for no row lock, only behind a table lock), a trust sources list and an
//! operation list answer the same 503 by the bound that applies, and 200
//! once the lock is released; a role's own settings survive the reads.
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` (see
//! `common/mod.rs`), with `CREATEROLE`; each creates and drops its own
//! database. They are registry tests, not conformance scenarios.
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
    admin_http::{AdminState, DEFAULT_LOCK_TIMEOUT, admin_router, test_support::with_admin_peer},
    ids::test_support::SequentialIds,
    operation::Clock,
    persistence::{self, DatabaseConfig, PgPool},
};
use sqlx::{AssertSqlSafe, Postgres, Transaction};
use tower::ServiceExt;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
/// One hour in microseconds: the server's clock is `T0` plus this.
const HOUR: u64 = 3_600_000_000;

/// `ten_a`'s `trust_admin`.
const KEY_TRUST: &str = "spki-sha256:trust";
const ANCHOR: &str = "deployment/operator-ca";
const DISCOVERY: &str = "https://issuer.example/.well-known/openid-configuration";
const SOURCES_A: &str = "/admin/v1/tenants/ten_a/trust-sources";

/// How long a request may take before the test fails instead of hanging.
const HANG: Duration = Duration::from_secs(10);
/// A bound no test reaches: the state's other bound while a test measures
/// one.
const LONG: Duration = Duration::from_secs(60);

/// The `statement_timeout` under test (the role's or the state's). The
/// server applies it to every statement, those of the requests that must
/// succeed too (the create, and the request once the lock is released), so
/// it has room for a slow statement on a loaded server: at 300 ms another
/// test's forced checkpoint cancelled a listing that waited on no lock.
///
/// A request blocked on the lock must answer before
/// [`DEFAULT_LOCK_TIMEOUT`] (5 s): a route that fell back to the default
/// bounds would answer the same 503 at that time.
const STATEMENT: Duration = Duration::from_secs(2);

/// The server's clock: one hour after `T0`.
struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_micros(T0 + HOUR)
    }
}

/// The router on `pool` with the writes' bounds `lock` and `statement`.
fn router(pool: &PgPool, lock: Duration, statement: Duration) -> Router {
    admin_router(
        AdminState::new(pool.clone(), Arc::new(FixedClock))
            .with_ids(Arc::new(SequentialIds::new()))
            .with_write_timeouts(lock, statement),
    )
}

/// The seeded database (plain SQL, as the owner): the policy row (the gate
/// off), the tenant `ten_a`, the egress entry of [`DISCOVERY`] and the
/// operator of [`KEY_TRUST`]; and the owner's pool.
async fn seeded() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    let micros = i64::try_from(T0).unwrap();
    for (statement, binds) in [
        (
            "INSERT INTO instance_security_policy \
               (instance_id, widening_second_approver, single_actor_mode) \
             VALUES ($1, false, false)",
            vec![INSTANCE_ID],
        ),
        (
            "INSERT INTO tenant (id, name, secret_namespace, status) VALUES \
               ('ten_a', 'Tenant A', 'ns_a', 'enabled')",
            vec![],
        ),
        (
            "INSERT INTO egress_allowlist_entry (id, purpose, exact_destination, status) \
             VALUES ('egr_disc', 'oidc_discovery', $1, 'enabled')",
            vec![DISCOVERY],
        ),
    ] {
        let mut query = sqlx::query(statement);
        for bind in binds {
            query = query.bind(bind);
        }
        query.execute(&pool).await.unwrap();
    }
    sqlx::query(
        "INSERT INTO admin_identity (id, status, created_at) \
         VALUES ('adm_trust', 'enabled', timestamptz 'epoch' + $1 * interval '1 microsecond')",
    )
    .bind(micros)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO admin_credential \
           (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) \
         VALUES ('crd_adm_trust', 'adm_trust', $1, 'ed25519', $2, 'enabled')",
    )
    .bind(KEY_TRUST)
    .bind(ANCHOR)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
         VALUES ('rb_adm_trust', 'adm_trust', 'trust_admin', 'ten_a', 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    (db, pool)
}

/// A fresh login role of this test (a member of the runtime role) with
/// `settings` as its own (`ALTER ROLE ... SET`), and a pool of `size`
/// connections as it. Its sessions read the settings back, so the test is
/// not vacuous.
async fn role_pool(
    db: &mut TestDb,
    owner: &PgPool,
    settings: &[(&str, &str, &str)],
    size: u32,
) -> PgPool {
    let (login, connect) = db.runtime_login().await;
    for &(name, value, _) in settings {
        // The role name is generated (digits, hex and underscores); the
        // setting's name and value are constants of the test.
        sqlx::raw_sql(AssertSqlSafe(format!(
            "ALTER ROLE {login} SET {name} = '{value}'"
        )))
        .execute(owner)
        .await
        .unwrap();
    }
    let config = DatabaseConfig::new(connect, None, size, Duration::from_secs(10)).unwrap();
    let pool = persistence::connect(&config).await.unwrap();
    for &(name, _, shown) in settings {
        assert_eq!(show(&pool, name).await, shown, "{name}");
    }
    pool
}

/// The session's `name` setting, as `SHOW` prints it.
async fn show(pool: &PgPool, name: &str) -> String {
    sqlx::query_scalar("SELECT current_setting($1)")
        .bind(name)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A response: its status, `Retry-After` and JSON body, and how long it
/// took.
#[derive(Debug)]
struct Answer {
    status: StatusCode,
    retry_after: Option<String>,
    body: Value,
    elapsed: Duration,
}

/// `body` sent by [`KEY_TRUST`] to `method uri`; fails the test when the
/// answer takes longer than [`HANG`].
async fn send(router: &Router, method: Method, uri: &str, body: &Value) -> Answer {
    let request = Request::builder()
        .method(&method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    answer(router, method, uri, request).await
}

/// `GET uri` by [`KEY_TRUST`], as [`send`].
async fn get(router: &Router, uri: &str) -> Answer {
    let request = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    answer(router, Method::GET, uri, request).await
}

/// The answer to `request` (`method uri`) by [`KEY_TRUST`].
async fn answer(router: &Router, method: Method, uri: &str, request: Request<Body>) -> Answer {
    let request = with_admin_peer(request, KEY_TRUST);
    let start = Instant::now();
    let response = tokio::time::timeout(HANG, router.clone().oneshot(request))
        .await
        .unwrap_or_else(|_| panic!("{method} {uri} waited past {HANG:?}"))
        .unwrap();
    let elapsed = start.elapsed();
    let status = response.status();
    let retry_after = (response.headers().get(header::RETRY_AFTER))
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    Answer {
        status,
        retry_after,
        body: serde_json::from_slice(&bytes).unwrap(),
        elapsed,
    }
}

/// The applied object of `answer`, of `status`.
#[track_caller]
fn applied(answer: &Answer, status: StatusCode) -> Value {
    assert_eq!(answer.status, status, "{:?}", answer.body);
    assert_eq!(answer.retry_after, None);
    assert_eq!(answer.body["result"], "applied");
    answer.body["object"].clone()
}

/// `answer` is the 503 of a timeout: `auth_unavailable` with
/// `Retry-After: 1`, not before `bound` and before `upper`.
#[track_caller]
fn assert_timed_out(answer: &Answer, bound: Duration, upper: Duration) {
    assert_eq!(
        answer.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{:?}",
        answer.body
    );
    assert_eq!(answer.retry_after.as_deref(), Some("1"));
    assert_eq!(answer.body, json!({"error": "auth_unavailable"}));
    assert!(answer.elapsed >= bound, "{:?}", answer.elapsed);
    assert!(answer.elapsed < upper, "{:?}", answer.elapsed);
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

fn short_disable(expected_revision: i64) -> Value {
    json!({"status": "disabled", "expected_revision": expected_revision})
}

/// The source's revision and the number of audit events.
async fn written(owner: &PgPool, source: &str) -> (i64, i64) {
    let revision = sqlx::query_scalar("SELECT revision::bigint FROM trust_source WHERE id = $1")
        .bind(source)
        .fetch_one(owner)
        .await
        .unwrap();
    let events = sqlx::query_scalar("SELECT count(*) FROM audit_event")
        .fetch_one(owner)
        .await
        .unwrap();
    (revision, events)
}

/// The test of the note's 4(b): a role whose own `settings` (name, value,
/// as `SHOW` prints it) are given, and a router with the state's bounds
/// `lock` and `statement`. A source is created as the role; with the
/// tenant row held `FOR UPDATE` by the owner, its short disable answers the
/// 503 after at least `bound` and before `upper`, writing nothing; once the
/// holder rolls back, the same disable applies.
async fn the_disable_times_out(
    settings: &[(&str, &str, &str)],
    (lock, statement): (Duration, Duration),
    bound: Duration,
    upper: Duration,
) {
    let (mut db, owner) = seeded().await;
    let runtime = role_pool(&mut db, &owner, settings, 4).await;
    let router = router(&runtime, lock, statement);
    let object = applied(
        &send(&router, Method::POST, SOURCES_A, &oidc("source-1")).await,
        StatusCode::CREATED,
    );
    let uri = format!("{SOURCES_A}/{}", object["id"].as_str().unwrap());
    let source = object["id"].as_str().unwrap().to_owned();
    let before = written(&owner, &source).await;

    let mut holder: Transaction<'static, Postgres> = owner.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM tenant WHERE id = 'ten_a' FOR UPDATE")
        .execute(&mut *holder)
        .await
        .unwrap();
    let answer = send(&router, Method::PATCH, &uri, &short_disable(1)).await;
    assert_timed_out(&answer, bound, upper);
    assert_eq!(written(&owner, &source).await, before);
    holder.rollback().await.unwrap();

    let object = applied(
        &send(&router, Method::PATCH, &uri, &short_disable(1)).await,
        StatusCode::OK,
    );
    assert_eq!(
        (object["status"].as_str(), object["revision"].as_i64()),
        (Some("disabled"), Some(2))
    );
    db.drop([owner, runtime]).await;
}

/// A role `lock_timeout` of 150 ms beats the state's 5 s (the role's
/// `statement_timeout` set too, to 60 s, so that no inherited shorter one
/// answers first, as on the reads).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_stricter_role_lock_timeout_wins() {
    the_disable_times_out(
        &[
            ("lock_timeout", "150ms", "150ms"),
            ("statement_timeout", "60s", "1min"),
        ],
        (Duration::from_secs(5), Duration::from_secs(30)),
        Duration::from_millis(150),
        Duration::from_secs(2),
    )
    .await;
}

/// A role `lock_timeout` of 60 s is capped by the state's 200 ms (the
/// role's `statement_timeout` set too, to 60 s, as above).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_looser_role_lock_timeout_is_capped() {
    the_disable_times_out(
        &[
            ("lock_timeout", "60s", "1min"),
            ("statement_timeout", "60s", "1min"),
        ],
        (Duration::from_millis(200), Duration::from_secs(30)),
        Duration::from_millis(200),
        Duration::from_secs(5),
    )
    .await;
}

/// A role `lock_timeout` of 0 (none) takes the state's 200 ms (the role's
/// `statement_timeout` set too, to 60 s, as above).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_role_without_lock_timeout_takes_the_configured_one() {
    the_disable_times_out(
        &[
            ("lock_timeout", "0", "0"),
            ("statement_timeout", "60s", "1min"),
        ],
        (Duration::from_millis(200), Duration::from_secs(30)),
        Duration::from_millis(200),
        Duration::from_secs(5),
    )
    .await;
}

/// A role `statement_timeout` of 2 s beats the state's 30 s, cutting
/// the lock wait (the state's `lock_timeout` at 60 s, the role's none).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_stricter_role_statement_timeout_wins() {
    the_disable_times_out(
        &[
            ("statement_timeout", "2s", "2s"),
            ("lock_timeout", "0", "0"),
        ],
        (LONG, Duration::from_secs(30)),
        STATEMENT,
        DEFAULT_LOCK_TIMEOUT,
    )
    .await;
}

/// A role `statement_timeout` of 60 s is capped by the state's 2 s.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_looser_role_statement_timeout_is_capped() {
    the_disable_times_out(
        &[
            ("statement_timeout", "60s", "1min"),
            ("lock_timeout", "0", "0"),
        ],
        (LONG, STATEMENT),
        STATEMENT,
        DEFAULT_LOCK_TIMEOUT,
    )
    .await;
}

/// A role `statement_timeout` of 0 (none) takes the state's 2 s.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_role_without_statement_timeout_takes_the_configured_one() {
    the_disable_times_out(
        &[("statement_timeout", "0", "0"), ("lock_timeout", "0", "0")],
        (LONG, STATEMENT),
        STATEMENT,
        DEFAULT_LOCK_TIMEOUT,
    )
    .await;
}

/// On a pool of one connection as a role with its own `lock_timeout` and
/// `statement_timeout`, a write (the state's defaults, 5 s and 30 s)
/// applies, and afterwards the session answers the role's values again:
/// the minimum is set for the write's transaction only.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_session_settings_survive_the_write() {
    let (mut db, owner) = seeded().await;
    let runtime = role_pool(
        &mut db,
        &owner,
        &[
            ("lock_timeout", "150ms", "150ms"),
            ("statement_timeout", "60s", "1min"),
        ],
        1,
    )
    .await;
    let router = admin_router(
        AdminState::new(runtime.clone(), Arc::new(FixedClock))
            .with_ids(Arc::new(SequentialIds::new())),
    );
    for name in ["source-1", "source-2"] {
        applied(
            &send(&router, Method::POST, SOURCES_A, &oidc(name)).await,
            StatusCode::CREATED,
        );
        assert_eq!(show(&runtime, "lock_timeout").await, "150ms");
        assert_eq!(show(&runtime, "statement_timeout").await, "1min");
    }
    db.drop([owner, runtime]).await;
}

/// The reads of the role's tenant: a list of registry rows (`read_as`) and
/// an operation list (the operation reads, in the router's transaction).
const READS: [&str; 2] = [SOURCES_A, "/admin/v1/tenants/ten_a/operations"];

/// The reads' test (the S7 note, 2(c)): a role whose own `settings` are
/// given, and a router with the state's bounds `lock` and `statement`.
/// While the owner holds `admin_credential` in `ACCESS EXCLUSIVE` mode (as
/// a migration would; a read waits for no row lock), each of [`READS`]
/// answers the 503 after at least `bound` and before `upper`; once the
/// holder rolls back, each answers 200 as the role.
async fn the_reads_time_out(
    settings: &[(&str, &str, &str)],
    (lock, statement): (Duration, Duration),
    bound: Duration,
    upper: Duration,
) {
    let (mut db, owner) = seeded().await;
    let runtime = role_pool(&mut db, &owner, settings, 4).await;
    let router = router(&runtime, lock, statement);

    let mut holder: Transaction<'static, Postgres> = owner.begin().await.unwrap();
    sqlx::query("LOCK TABLE admin_credential IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *holder)
        .await
        .unwrap();
    for uri in READS {
        assert_timed_out(&get(&router, uri).await, bound, upper);
    }
    holder.rollback().await.unwrap();

    for uri in READS {
        let answer = get(&router, uri).await;
        assert_eq!(answer.status, StatusCode::OK, "{uri} {:?}", answer.body);
        assert_eq!(answer.retry_after, None);
    }
    db.drop([owner, runtime]).await;
}

/// A role `lock_timeout` of 150 ms beats the state's 5 s on a read (the
/// role's `statement_timeout` set too, to 60 s, so that no inherited
/// shorter one answers first).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_stricter_role_lock_timeout_bounds_the_reads() {
    the_reads_time_out(
        &[
            ("lock_timeout", "150ms", "150ms"),
            ("statement_timeout", "60s", "1min"),
        ],
        (Duration::from_secs(5), Duration::from_secs(30)),
        Duration::from_millis(150),
        Duration::from_secs(2),
    )
    .await;
}

/// A role `lock_timeout` of 60 s is capped by the state's 200 ms on a
/// read (the role's `statement_timeout` set too, to 60 s, as above).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_looser_role_lock_timeout_is_capped_on_the_reads() {
    the_reads_time_out(
        &[
            ("lock_timeout", "60s", "1min"),
            ("statement_timeout", "60s", "1min"),
        ],
        (Duration::from_millis(200), Duration::from_secs(30)),
        Duration::from_millis(200),
        Duration::from_secs(5),
    )
    .await;
}

/// A role `statement_timeout` of 2 s beats the state's 30 s on a read,
/// cutting the lock wait (the state's `lock_timeout` at 60 s, the role's
/// none).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_stricter_role_statement_timeout_bounds_the_reads() {
    the_reads_time_out(
        &[
            ("statement_timeout", "2s", "2s"),
            ("lock_timeout", "0", "0"),
        ],
        (LONG, Duration::from_secs(30)),
        STATEMENT,
        DEFAULT_LOCK_TIMEOUT,
    )
    .await;
}

/// A read that waits past the state's `statement_timeout` of 2 s (the
/// role's 60 s capped, the `lock_timeout` 60 s) is the 503 with
/// `Retry-After: 1`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_looser_role_statement_timeout_is_capped_on_the_reads() {
    the_reads_time_out(
        &[
            ("statement_timeout", "60s", "1min"),
            ("lock_timeout", "0", "0"),
        ],
        (LONG, STATEMENT),
        STATEMENT,
        DEFAULT_LOCK_TIMEOUT,
    )
    .await;
}

/// On a pool of one connection as a role with its own `lock_timeout` and
/// `statement_timeout`, the reads (the state's defaults) answer, and
/// afterwards the session answers the role's values again: the minimum is
/// set for each read's transaction only.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_session_settings_survive_the_reads() {
    let (mut db, owner) = seeded().await;
    let runtime = role_pool(
        &mut db,
        &owner,
        &[
            ("lock_timeout", "150ms", "150ms"),
            ("statement_timeout", "60s", "1min"),
        ],
        1,
    )
    .await;
    let router = admin_router(AdminState::new(runtime.clone(), Arc::new(FixedClock)));
    for uri in READS {
        let answer = get(&router, uri).await;
        assert_eq!(answer.status, StatusCode::OK, "{uri} {:?}", answer.body);
        assert_eq!(show(&runtime, "lock_timeout").await, "150ms");
        assert_eq!(show(&runtime, "statement_timeout").await, "1min");
    }
    db.drop([owner, runtime]).await;
}
