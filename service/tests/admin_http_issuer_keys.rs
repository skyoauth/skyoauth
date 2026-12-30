//! The issuer key routes of the admin router on a real database, driven with
//! `tower::ServiceExt::oneshot` through the tests' fake acceptor
//! (`admin_http::test_support::with_admin_peer`): the enrollment (201, and
//! 409 `conflict` while no audit sink is ready), the page and the read, the
//! promotion, retirement and disable, their dry runs (a promotion's showing
//! the key it retires), the alert a promotion or a disable logs when no sink
//! is ready, and the request, state and role refusals, each writing nothing.
//!
//! The operators and the policy row are seeded with plain SQL; every key
//! comes from the routes.
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` (see
//! `common/mod.rs`); each creates and drops its own database. They are
//! registry tests, not conformance scenarios.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    encoding::AsDer as _,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use common::TestDb;
use serde_json::{Value, json};
use skyoauth_service::{
    admin::PUBLICATION_WAIT,
    admin_http::{AdminState, admin_router, test_support::with_admin_peer},
    ids::test_support::SequentialIds,
    operation::Clock,
    persistence::{
        self, PgPool,
        registry::{ChainVerdict, verify_audit_chain},
    },
};
use tower::ServiceExt;
use tracing_subscriber::fmt::MakeWriter;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;

/// An instance `security_admin`.
const KEY_SEC: &str = "spki-sha256:sec";
/// An instance `auditor`.
const KEY_AUD: &str = "spki-sha256:aud";
/// No credential has it.
const KEY_UNKNOWN: &str = "spki-sha256:unknown";

const KEYS: &str = "/admin/v1/issuer-keys";
const DRY_KEYS: &str = "/admin/v1/dry-run/issuer-keys";
const ALERT: &str = "issuer_key.audit_sink_not_ready";

/// A clock a test moves: `T0` and these seconds.
#[derive(Default)]
struct TestClock(Mutex<u64>);

impl TestClock {
    fn set(&self, seconds: u64) {
        *self.0.lock().unwrap() = seconds;
    }
}

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_micros(T0) + Duration::from_secs(*self.0.lock().unwrap())
    }
}

/// `seconds` after `T0`, in microseconds since the Unix epoch.
fn micros(seconds: u64) -> i64 {
    i64::try_from(T0 + seconds * 1_000_000).unwrap()
}

/// Log output captured in memory: every WARN and ERROR of this thread.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Captured {
    type Writer = Self;

    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

impl Captured {
    /// The lines of [`ALERT`] captured so far, then everything cleared.
    fn alerts(&self) -> Vec<String> {
        let bytes = std::mem::take(&mut *self.0.lock().unwrap());
        String::from_utf8(bytes)
            .unwrap()
            .lines()
            .filter(|line| line.contains(ALERT))
            .map(str::to_owned)
            .collect()
    }
}

struct Instance {
    db: TestDb,
    pool: PgPool,
    clock: Arc<TestClock>,
    router: Router,
}

/// The policy row and the operators of [`KEY_SEC`] and [`KEY_AUD`], with no
/// audit sink, the clock at `T0`.
async fn seeded() -> Instance {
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
    for (admin, key, role) in [
        ("adm_sec", KEY_SEC, "security_admin"),
        ("adm_aud", KEY_AUD, "auditor"),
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
             VALUES ($1, $2, $3, 'ed25519', 'deployment/operator-ca', 'enabled')",
        )
        .bind(format!("crd_{admin}"))
        .bind(admin)
        .bind(key)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
             VALUES ($1, $2, $3, NULL, 'enabled')",
        )
        .bind(format!("rb_{admin}"))
        .bind(admin)
        .bind(role)
        .execute(&pool)
        .await
        .unwrap();
    }
    let clock = Arc::new(TestClock::default());
    let state =
        AdminState::new(pool.clone(), clock.clone()).with_ids(Arc::new(SequentialIds::new()));
    Instance {
        db,
        pool,
        clock,
        router: admin_router(state),
    }
}

/// The policy row's sink, set and validated or neither.
async fn set_sink(pool: &PgPool, ready: bool) {
    sqlx::query(
        "UPDATE instance_security_policy SET \
         audit_sink_config_digest = CASE WHEN $1 THEN '\\x0102'::bytea END, \
         audit_sink_validated_at = CASE WHEN $1 THEN timestamptz '2026-01-01T00:00:00Z' END",
    )
    .bind(ready)
    .execute(pool)
    .await
    .unwrap();
}

/// `body` sent by `key` to `method uri`: the status and the JSON body.
async fn send(
    router: &Router,
    key: &str,
    method: Method,
    uri: &str,
    body: &str,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap();
    let response = router
        .clone()
        .oneshot(with_admin_peer(request, key))
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// A `GET` of `uri` by [`KEY_SEC`], which answers 200.
async fn get(router: &Router, uri: &str) -> Value {
    let (status, body) = send(router, KEY_SEC, Method::GET, uri, "").await;
    assert_eq!(status, StatusCode::OK, "{uri}: {body}");
    body
}

/// [`KEY_SEC`]'s write answered `status`: the object of an applied write,
/// else the body (a dry run's or an error's).
async fn write(
    router: &Router,
    method: Method,
    uri: &str,
    body: &Value,
    status: StatusCode,
) -> Value {
    let (answered, answer) = send(router, KEY_SEC, method, uri, &body.to_string()).await;
    assert_eq!(answered, status, "{uri} {body}: {answer}");
    match answer.get("result") {
        Some(result) => {
            assert_eq!(result, "applied", "{uri} {body}");
            answer["object"].clone()
        }
        None => answer,
    }
}

/// A new P-256 public key, unpadded base64url.
fn public_key() -> String {
    let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    base64url(pair.public_key().as_der().unwrap().as_ref())
}

fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, group[0], group[1], group[2]]);
        for index in 0..=chunk.len() {
            let sextet = (bits >> (18 - 6 * index)) & 0x3f;
            text.push(char::from(ALPHABET[sextet as usize]));
        }
    }
    text
}

fn enrollment(public_key: &str) -> Value {
    json!({
        "algorithm": "ES256",
        "public_key_der": public_key,
        "signing_key_reference": "issuer-1.pem",
    })
}

/// `body` with `name` set to `value`.
fn with(mut body: Value, name: &str, value: Value) -> Value {
    body[name] = value;
    body
}

fn promotion(expected_revision: i64) -> Value {
    json!({"signing_state": "active", "expected_revision": expected_revision})
}

fn retirement(expected_revision: i64) -> Value {
    json!({"signing_state": "retired", "expected_revision": expected_revision})
}

fn disable(expected_revision: i64) -> Value {
    json!({"status": "disabled", "expected_revision": expected_revision})
}

/// The key's URI, and its dry run's.
fn uris(key: &Value) -> (String, String) {
    let id = key["id"].as_str().unwrap();
    (format!("{KEYS}/{id}"), format!("{DRY_KEYS}/{id}"))
}

/// Every row an issuer key route may write, as text.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for statement in [
        "SELECT id || ':' || action || ':' || object_id FROM audit_event ORDER BY sequence",
        "SELECT kid || ':' || signing_state || ':' || status || ':' || revision \
           FROM issuer_key_version ORDER BY kid",
    ] {
        let found: Vec<String> = sqlx::query_scalar(statement).fetch_all(pool).await.unwrap();
        rows.push(statement.to_owned());
        rows.extend(found);
    }
    rows
}

/// The alert's fields of the audit chain head as it stands.
async fn head_fields(pool: &PgPool) -> String {
    let (sequence, hash): (i64, String) =
        sqlx::query_as("SELECT sequence, encode(head_hash, 'hex') FROM audit_chain_head")
            .fetch_one(pool)
            .await
            .unwrap();
    format!("head_sequence={sequence} head_hash=\"{hash}\"")
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_enrollment_is_answered_listed_and_read() {
    let Instance {
        db, pool, router, ..
    } = seeded().await;
    let key = public_key();
    let body = enrollment(&key);

    let refused = write(&router, Method::POST, KEYS, &body, StatusCode::CONFLICT).await;
    assert_eq!(refused, json!({"error": "conflict"}));
    assert_eq!(
        get(&router, KEYS).await,
        json!({"issuer_keys": [], "next": null})
    );

    set_sink(&pool, true).await;
    let before = snapshot(&pool).await;
    let preview = write(&router, Method::POST, DRY_KEYS, &body, StatusCode::OK).await;
    assert_eq!(preview["events"], json!(["issuer_key_version.create"]));
    assert_eq!(preview["mode"], "success");
    assert_eq!(preview["acknowledgement_required"], false);
    assert_eq!(preview["not_shown"], json!([]));
    assert_eq!(
        preview["generated"],
        json!(["changes.0.after.id", "changes.0.id"])
    );
    assert_eq!(preview["changes"][0]["kind"], "issuer_key_version");
    assert_eq!(preview["changes"][0]["before"], Value::Null);
    assert_eq!(
        preview["changes"][0]["after"]["public_key_der"],
        key.as_str()
    );
    assert_eq!(snapshot(&pool).await, before);

    let enrolled = write(&router, Method::POST, KEYS, &body, StatusCode::CREATED).await;
    let id = enrolled["id"].as_str().unwrap().to_owned();
    assert!(id.starts_with("ikey_"), "{id}");
    assert_eq!(
        enrolled,
        json!({
            "id": id,
            "algorithm": "ES256",
            "public_key_der": key,
            "signing_key_reference": "issuer-1.pem",
            "published_at": micros(0),
            "activate_after": micros(PUBLICATION_WAIT.as_secs()),
            "valid_until": null,
            "signing_state": "standby",
            "status": "enabled",
            "revision": 1,
        })
    );
    assert_eq!(get(&router, &uris(&enrolled).0).await, enrolled);
    assert_eq!(
        get(&router, KEYS).await,
        json!({"issuer_keys": [enrolled], "next": null})
    );

    let with_end = with(
        enrollment(&public_key()),
        "valid_until",
        json!(micros(10_000)),
    );
    let second = write(&router, Method::POST, KEYS, &with_end, StatusCode::CREATED).await;
    assert_eq!(second["valid_until"], micros(10_000));
    let page = get(&router, &format!("{KEYS}?limit=1")).await;
    assert_eq!(page, json!({"issuer_keys": [enrolled], "next": id}));
    let page = get(&router, &format!("{KEYS}?after={id}")).await;
    assert_eq!(page, json!({"issuer_keys": [second], "next": null}));
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn keys_are_promoted_retired_and_disabled_and_their_dry_runs_write_nothing() {
    let Instance {
        db,
        pool,
        clock,
        router,
    } = seeded().await;
    let logs = Captured::default();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish(),
    );
    set_sink(&pool, true).await;
    let mut keys = Vec::new();
    for _ in 0..3 {
        let body = enrollment(&public_key());
        keys.push(write(&router, Method::POST, KEYS, &body, StatusCode::CREATED).await);
    }
    let [(first, first_dry), (second, second_dry), (third, third_dry)] =
        <[Value; 3]>::try_from(keys).unwrap().map(|key| uris(&key));

    let early = write(
        &router,
        Method::PATCH,
        &first,
        &promotion(1),
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(early, json!({"error": "conflict"}));
    clock.set(PUBLICATION_WAIT.as_secs());

    // The first activation: no key to retire.
    let preview = write(
        &router,
        Method::PATCH,
        &first_dry,
        &promotion(1),
        StatusCode::OK,
    )
    .await;
    assert_eq!(preview["events"], json!(["issuer_key_version.update"]));
    assert_eq!(preview["changes"].as_array().unwrap().len(), 1);
    let active = write(
        &router,
        Method::PATCH,
        &first,
        &promotion(1),
        StatusCode::OK,
    )
    .await;
    assert_eq!(active["signing_state"], "active");
    assert_eq!(active["revision"], 2);

    // The rotation's dry run shows the key it would retire, first.
    let before = snapshot(&pool).await;
    let preview = write(
        &router,
        Method::PATCH,
        &second_dry,
        &promotion(1),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        preview["events"],
        json!(["issuer_key_version.update", "issuer_key_version.update"])
    );
    assert_eq!(
        preview["changes"],
        json!([
            {
                "kind": "issuer_key_version",
                "id": active["id"],
                "before": {"signing_state": "active", "revision": 2},
                "after": {"signing_state": "retired", "revision": 3},
            },
            {
                "kind": "issuer_key_version",
                "id": get(&router, &second).await["id"],
                "before": {"signing_state": "standby", "revision": 1},
                "after": {"signing_state": "active", "revision": 2},
            },
        ])
    );
    assert_eq!(snapshot(&pool).await, before);
    write(
        &router,
        Method::PATCH,
        &second,
        &promotion(1),
        StatusCode::OK,
    )
    .await;
    assert_eq!(get(&router, &first).await["signing_state"], "retired");

    // An active key is not retired; a standby is.
    write(
        &router,
        Method::PATCH,
        &second,
        &retirement(2),
        StatusCode::CONFLICT,
    )
    .await;
    let stale = write(
        &router,
        Method::PATCH,
        &third,
        &retirement(2),
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(stale, json!({"error": "stale_revision"}));
    let preview = write(
        &router,
        Method::PATCH,
        &third_dry,
        &retirement(1),
        StatusCode::OK,
    )
    .await;
    assert_eq!(preview["changes"][0]["after"]["signing_state"], "retired");
    let retired = write(
        &router,
        Method::PATCH,
        &third,
        &retirement(1),
        StatusCode::OK,
    )
    .await;
    assert_eq!(retired["signing_state"], "retired");
    assert_eq!(logs.alerts(), Vec::<String>::new());

    // Without a sink a disable still applies, and alerts once, after it
    // committed; its dry run does not.
    set_sink(&pool, false).await;
    let preview = write(
        &router,
        Method::PATCH,
        &second_dry,
        &disable(2),
        StatusCode::OK,
    )
    .await;
    assert_eq!(preview["events"], json!(["issuer_key_version.disable"]));
    assert_eq!(logs.alerts(), Vec::<String>::new());
    let disabled = write(&router, Method::PATCH, &second, &disable(2), StatusCode::OK).await;
    assert_eq!(disabled["status"], "disabled");
    assert_eq!(disabled["signing_state"], "active");
    let alerts = logs.alerts();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    let head = head_fields(&pool).await;
    assert!(alerts[0].contains(&head), "{head}: {}", alerts[0]);
    let id = disabled["id"].as_str().unwrap();
    assert!(alerts[0].contains(&format!("kid={id} ")), "{}", alerts[0]);

    let mut connection = pool.acquire().await.unwrap();
    let verdict = verify_audit_chain(&mut connection).await.unwrap();
    assert!(
        matches!(verdict, ChainVerdict::Intact { .. }),
        "{verdict:?}"
    );
    drop(connection);
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_promotion_without_a_sink_alerts() {
    let Instance {
        db,
        pool,
        clock,
        router,
    } = seeded().await;
    let logs = Captured::default();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish(),
    );
    set_sink(&pool, true).await;
    let body = enrollment(&public_key());
    let enrolled = write(&router, Method::POST, KEYS, &body, StatusCode::CREATED).await;
    set_sink(&pool, false).await;
    clock.set(PUBLICATION_WAIT.as_secs());
    write(
        &router,
        Method::PATCH,
        &uris(&enrolled).0,
        &promotion(1),
        StatusCode::OK,
    )
    .await;
    let alerts = logs.alerts();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    let head = head_fields(&pool).await;
    assert!(alerts[0].contains(&head), "{head}: {}", alerts[0]);
    db.drop([pool]).await;
}

/// A sink the row holds as validated, by a server whose forwarder failed to
/// start: an enrollment and its dry run are refused, a promotion and a
/// disable alert, their dry runs do not.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_failed_forwarder_refuses_enrollment_and_alerts() {
    let Instance {
        db, pool, clock, ..
    } = seeded().await;
    let state =
        AdminState::new(pool.clone(), clock.clone()).with_ids(Arc::new(SequentialIds::new()));
    let healthy = admin_router(state.clone());
    let router = admin_router(state.with_failed_sink_forwarder());
    let logs = Captured::default();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish(),
    );
    set_sink(&pool, true).await;
    let body = enrollment(&public_key());
    let before = snapshot(&pool).await;
    for uri in [DRY_KEYS, KEYS] {
        let refused = write(&router, Method::POST, uri, &body, StatusCode::CONFLICT).await;
        assert_eq!(refused, json!({"error": "conflict"}), "{uri}");
    }
    assert_eq!(snapshot(&pool).await, before);
    let enrolled = write(&healthy, Method::POST, KEYS, &body, StatusCode::CREATED).await;
    clock.set(PUBLICATION_WAIT.as_secs());
    let (uri, dry_uri) = uris(&enrolled);
    for (revision, change) in [(1, promotion(1)), (2, disable(2))] {
        write(&router, Method::PATCH, &dry_uri, &change, StatusCode::OK).await;
        assert_eq!(logs.alerts(), Vec::<String>::new(), "{revision}");
        write(&router, Method::PATCH, &uri, &change, StatusCode::OK).await;
        let alerts = logs.alerts();
        assert_eq!(alerts.len(), 1, "{revision}: {alerts:?}");
        let head = head_fields(&pool).await;
        assert!(alerts[0].contains(&head), "{head}: {}", alerts[0]);
    }
    db.drop([pool]).await;
}

/// `change` sent to `uri` while another transaction holds the uncommitted
/// `statement`, which commits once the request waits on it: the answer.
async fn racing(
    instance: &Instance,
    statement: &'static str,
    kid: &str,
    uri: String,
    change: Value,
) -> (StatusCode, Value) {
    let blocker_pool = instance.db.pool().await;
    let mut blocker = blocker_pool.begin().await.unwrap();
    sqlx::query(statement)
        .bind(kid)
        .execute(&mut *blocker)
        .await
        .unwrap();
    let router = instance.router.clone();
    let run = tokio::spawn(async move {
        send(&router, KEY_SEC, Method::PATCH, &uri, &change.to_string()).await
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM pg_stat_activity \
         WHERE datname = current_database() AND wait_event_type = 'Lock'",
    )
    .fetch_one(&instance.pool)
    .await
    .unwrap()
        == 0
    {
        assert!(
            !run.is_finished() && std::time::Instant::now() < deadline,
            "the request never waited on the row lock"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    blocker.commit().await.unwrap();
    let answer = run.await.unwrap();
    blocker_pool.close().await;
    answer
}

/// A promotion that waits on a disable of its standby answers
/// `stale_revision` and retires nothing; a promotion's dry run whose read of
/// the active key is stale answers the retryable 503.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_promotion_racing_another_write_changes_nothing_it_did_not_show() {
    let instance = seeded().await;
    set_sink(&instance.pool, true).await;
    let mut kids = Vec::new();
    for _ in 0..3 {
        let body = enrollment(&public_key());
        let key = write(
            &instance.router,
            Method::POST,
            KEYS,
            &body,
            StatusCode::CREATED,
        )
        .await;
        kids.push(key["id"].as_str().unwrap().to_owned());
    }
    instance.clock.set(PUBLICATION_WAIT.as_secs());
    let [first, second, third] = [&kids[0], &kids[1], &kids[2]];
    let uri = format!("{KEYS}/{first}");
    write(
        &instance.router,
        Method::PATCH,
        &uri,
        &promotion(1),
        StatusCode::OK,
    )
    .await;

    let answer = racing(
        &instance,
        "UPDATE issuer_key_version SET status = 'disabled', revision = revision + 1 \
         WHERE kid = $1",
        second,
        format!("{KEYS}/{second}"),
        promotion(1),
    )
    .await;
    assert_eq!(
        answer,
        (StatusCode::CONFLICT, json!({"error": "stale_revision"}))
    );

    let answer = racing(
        &instance,
        "UPDATE issuer_key_version SET revision = revision + 1 WHERE kid = $1",
        first,
        format!("{DRY_KEYS}/{third}"),
        promotion(1),
    )
    .await;
    assert_eq!(
        answer,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "auth_unavailable"})
        )
    );

    let states: Vec<String> = sqlx::query_scalar(
        "SELECT signing_state FROM issuer_key_version WHERE kid = ANY($1) ORDER BY kid",
    )
    .bind(&kids)
    .fetch_all(&instance.pool)
    .await
    .unwrap();
    assert_eq!(states, ["active", "standby", "standby"]);
    let Instance { db, pool, .. } = instance;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn refused_requests_write_nothing() {
    let Instance {
        db, pool, router, ..
    } = seeded().await;
    set_sink(&pool, true).await;
    let key = public_key();
    let enrolled = write(
        &router,
        Method::POST,
        KEYS,
        &enrollment(&key),
        StatusCode::CREATED,
    )
    .await;
    let (uri, _) = uris(&enrolled);
    let before = snapshot(&pool).await;
    let new = || enrollment(&public_key());

    for body in [
        with(new(), "algorithm", json!("ES512")),
        with(new(), "algorithm", json!("EdDSA")),
        with(new(), "public_key_der", json!("AAAA")),
        with(new(), "public_key_der", json!("not base64url!")),
        with(new(), "signing_key_reference", json!("../issuer.pem")),
        with(new(), "valid_until", json!(micros(1))),
        with(new(), "valid_until", json!(i64::MAX)),
        with(new(), "kid", json!("ikey_mine")),
        with(new(), "acknowledge_widening", json!(true)),
    ] {
        let refused = write(&router, Method::POST, KEYS, &body, StatusCode::BAD_REQUEST).await;
        assert_eq!(refused, json!({"error": "invalid_request"}), "{body}");
    }
    let taken = write(
        &router,
        Method::POST,
        KEYS,
        &enrollment(&key),
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(taken, json!({"error": "conflict"}));

    for body in [
        json!({"expected_revision": 1}),
        json!({"status": "disabled"}),
        json!({"signing_state": "standby", "expected_revision": 1}),
        json!({"status": "enabled", "expected_revision": 1}),
        json!({"signing_state": null, "status": "disabled", "expected_revision": 1}),
        json!({"signing_state": "active", "status": null, "expected_revision": 1}),
        json!({"signing_state": "retired", "status": "disabled", "expected_revision": 1}),
    ] {
        let refused = write(&router, Method::PATCH, &uri, &body, StatusCode::BAD_REQUEST).await;
        assert_eq!(refused, json!({"error": "invalid_request"}), "{body}");
    }

    let missing = format!("{KEYS}/ikey_none");
    write(
        &router,
        Method::PATCH,
        &missing,
        &disable(1),
        StatusCode::NOT_FOUND,
    )
    .await;
    let (status, _) = send(&router, KEY_SEC, Method::GET, &missing, "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let create = new().to_string();
    let change = disable(1).to_string();
    for (actor, expected) in [
        (KEY_AUD, StatusCode::FORBIDDEN),
        (KEY_UNKNOWN, StatusCode::UNAUTHORIZED),
    ] {
        for (method, path, body) in [
            (Method::GET, KEYS, ""),
            (Method::GET, uri.as_str(), ""),
            (Method::GET, missing.as_str(), ""),
            (Method::POST, KEYS, create.as_str()),
            (Method::PATCH, uri.as_str(), change.as_str()),
            (Method::POST, DRY_KEYS, create.as_str()),
        ] {
            let (status, _) = send(&router, actor, method.clone(), path, body).await;
            assert_eq!(status, expected, "{method} {path}");
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}
