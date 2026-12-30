//! `GET /.well-known/jwks.json` of the public router on a real database
//! (M2 WP5, part 5c), and `0020`'s retirement time. The keys are written
//! with plain SQL, their times relative to the database's `now()`, the clock
//! the publication rule reads.
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` (see
//! `common/mod.rs`); each creates and drops its own database. They are
//! registry tests, not conformance scenarios.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::time::Duration;

use aws_lc_rs::{
    encoding::AsDer as _,
    signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
        EcdsaSigningAlgorithm, KeyPair as _,
    },
};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use common::TestDb;
use serde_json::{Value, json};
use skyoauth_service::persistence::{self, PgPool};
use sqlx::{
    AssertSqlSafe,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use tower::ServiceExt;

const PATH: &str = "/.well-known/jwks.json";

/// A new key's `SubjectPublicKeyInfo`.
fn public_key(algorithm: &'static EcdsaSigningAlgorithm) -> Vec<u8> {
    EcdsaKeyPair::generate(algorithm)
        .unwrap()
        .public_key()
        .as_der()
        .unwrap()
        .as_ref()
        .to_vec()
}

/// Inserts an enabled standby key, `valid_until` the SQL value given.
async fn insert(pool: &PgPool, kid: &str, algorithm: &str, der: &[u8], valid_until: &str) {
    let sql = format!(
        "INSERT INTO issuer_key_version (kid, algorithm, public_key, signing_key_reference, \
         published_at, activate_after, signing_state, valid_until, status, revision) \
         VALUES ($1, $2, $3, 'key.pem', now() - interval '2 days', now() - interval '1 day', \
         'standby', {valid_until}, 'enabled', 1)"
    );
    sqlx::query(AssertSqlSafe(sql))
        .bind(kid)
        .bind(algorithm)
        .bind(der)
        .execute(pool)
        .await
        .unwrap();
}

async fn set(pool: &PgPool, kid: &str, change: &str) {
    let sql =
        format!("UPDATE issuer_key_version SET {change}, revision = revision + 1 WHERE kid = $1");
    sqlx::query(AssertSqlSafe(sql))
        .bind(kid)
        .execute(pool)
        .await
        .unwrap();
}

/// Moves `kid`'s retirement time back, which only the table's owner can do,
/// with the guard off.
async fn retired_ago(pool: &PgPool, kid: &str, ago: &str) {
    for sql in [
        "ALTER TABLE issuer_key_version DISABLE TRIGGER issuer_key_version_retirement".to_owned(),
        format!(
            "UPDATE issuer_key_version SET retired_at = now() - interval '{ago}', \
             revision = revision + 1 WHERE kid = '{kid}'"
        ),
        "ALTER TABLE issuer_key_version ENABLE ALWAYS TRIGGER issuer_key_version_retirement"
            .to_owned(),
    ] {
        sqlx::query(AssertSqlSafe(sql)).execute(pool).await.unwrap();
    }
}

/// The status, `Cache-Control` and body of a request of the JWKS.
async fn get(app: &Router, method: Method) -> (StatusCode, String, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(PATH)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let cache = response
        .headers()
        .get(header::CACHE_CONTROL)
        .map(|value| value.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, cache, body.to_vec())
}

/// The `kid`s of a 200 answer.
async fn kids(app: &Router) -> Vec<String> {
    let (status, _, body) = get(app, Method::GET).await;
    assert_eq!(status, StatusCode::OK);
    let set: Value = serde_json::from_slice(&body).unwrap();
    set["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key["kid"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_set_holds_each_published_key_with_its_members_only() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    // One router for every read, so that nothing it holds goes unseen.
    let app = skyoauth_service::app(pool.clone());

    let (status, cache, body) = get(&app, Method::GET).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cache, "public, max-age=300, must-revalidate");
    assert_eq!(body, br#"{"keys":[]}"#);

    let p256 = public_key(&ECDSA_P256_SHA256_FIXED_SIGNING);
    let p384 = public_key(&ECDSA_P384_SHA384_FIXED_SIGNING);
    insert(&pool, "kid_b", "ES384", &p384, "NULL").await;
    insert(&pool, "kid_a", "ES256", &p256, "NULL").await;
    set(&pool, "kid_a", "signing_state = 'active'").await;

    let (status, _, body) = get(&app, Method::GET).await;
    assert_eq!(status, StatusCode::OK);
    let answer: Value = serde_json::from_slice(&body).unwrap();
    // The coordinates are the last bytes of the `SubjectPublicKeyInfo`.
    let coordinates = |der: &[u8], size: usize| {
        let point = &der[der.len() - 2 * size..];
        (base64url(&point[..size]), base64url(&point[size..]))
    };
    let (x_a, y_a) = coordinates(&p256, 32);
    let (x_b, y_b) = coordinates(&p384, 48);
    assert_eq!(
        answer,
        json!({"keys": [
            {"kty": "EC", "crv": "P-256", "x": x_a, "y": y_a, "kid": "kid_a",
             "alg": "ES256", "use": "sig"},
            {"kty": "EC", "crv": "P-384", "x": x_b, "y": y_b, "kid": "kid_b",
             "alg": "ES384", "use": "sig"},
        ]})
    );

    let (status, cache, body) = get(&app, Method::HEAD).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cache, "public, max-age=300, must-revalidate");
    assert!(body.is_empty());
    let (status, _, _) = get(&app, Method::POST).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    db.drop([pool]).await;
}

/// Unpadded base64url, written here so that the expected members do not come
/// from the encoder under test.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let bits: Vec<u8> = bytes
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |bit| (byte >> bit) & 1))
        .collect();
    bits.chunks(6)
        .map(|chunk| {
            let index = (0..6).fold(0, |index, at| {
                index * 2 + usize::from(chunk.get(at).copied().unwrap_or(0))
            });
            char::from(ALPHABET[index])
        })
        .collect()
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn disabled_retired_and_expired_keys_leave_the_set() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    // One router for every read, so that nothing it holds goes unseen.
    let app = skyoauth_service::app(pool.clone());
    for (kid, valid_until) in [
        ("disabled", "NULL"),
        ("retired", "NULL"),
        ("expiring", "now() - interval '6 minutes'"),
        ("expired", "now() - interval '420 seconds'"),
        ("kept", "now() + interval '1 day'"),
    ] {
        insert(
            &pool,
            kid,
            "ES256",
            &public_key(&ECDSA_P256_SHA256_FIXED_SIGNING),
            valid_until,
        )
        .await;
    }
    assert_eq!(
        kids(&app).await,
        ["disabled", "expiring", "kept", "retired"]
    );

    // A disabled key is gone from the next answer (API-043).
    set(&pool, "disabled", "status = 'disabled'").await;
    // A retired key stays for the overlap.
    set(&pool, "retired", "signing_state = 'retired'").await;
    assert_eq!(kids(&app).await, ["expiring", "kept", "retired"]);
    retired_ago(&pool, "retired", "6 minutes").await;
    assert_eq!(kids(&app).await, ["expiring", "kept", "retired"]);
    retired_ago(&pool, "retired", "420 seconds").await;
    assert_eq!(kids(&app).await, ["expiring", "kept"]);

    // Disabled and then retired: still never published.
    set(&pool, "disabled", "signing_state = 'retired'").await;
    assert_eq!(kids(&app).await, ["expiring", "kept"]);
    db.drop([pool]).await;
}

/// A row that is not an issuer key refuses the whole answer, which is not
/// cached, rather than publish a set short of a key.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_unreadable_published_row_refuses_the_set() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    insert(
        &pool,
        "good",
        "ES256",
        &public_key(&ECDSA_P256_SHA256_FIXED_SIGNING),
        "NULL",
    )
    .await;
    insert(&pool, "junk", "ES256", b"junk", "NULL").await;
    let app = skyoauth_service::app(pool.clone());

    let (status, cache, body) = get(&app, Method::GET).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(cache, "no-store");
    assert!(body.is_empty());

    // Disabling it brings the set back.
    set(&pool, "junk", "status = 'disabled'").await;
    assert_eq!(kids(&app).await, ["good"]);
    db.drop([pool]).await;
}

/// A client that goes away mid-read does not free its place: the database
/// is still working on the read, so dropped requests open no more sessions.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn dropped_requests_do_not_add_database_sessions() {
    const NAME: &str = "jwks_dropped_reads";
    let db = TestDb::create().await;
    let owner = db.pool().await;
    persistence::migrate(&owner).await.unwrap();
    let options: PgConnectOptions = db.database_url().parse().unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options.application_name(NAME))
        .await
        .unwrap();
    let app = skyoauth_service::app(pool.clone());

    // Every read waits for the table until its lock timeout.
    let mut lock = owner.acquire().await.unwrap();
    sqlx::raw_sql("BEGIN; LOCK TABLE issuer_key_version IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    for _ in 0..30 {
        let request = Request::get(PATH).body(Body::empty()).unwrap();
        // The future dropped, as hyper drops it when the client is gone.
        let answer = tokio::time::timeout(Duration::from_millis(50), app.clone().oneshot(request));
        if let Ok(response) = answer.await {
            assert_eq!(response.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    // Past the places, a request is refused at once, and a query on another
    // pool still completes.
    let response = tokio::time::timeout(
        Duration::from_secs(1),
        app.clone()
            .oneshot(Request::get(PATH).body(Body::empty()).unwrap()),
    )
    .await
    .expect("refused at once")
    .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()[header::RETRY_AFTER], "1");
    let sessions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE application_name = $1",
    )
    .bind(NAME)
    .fetch_one(&owner)
    .await
    .unwrap();
    assert!((1..=3).contains(&sessions), "{sessions}");

    sqlx::raw_sql("ROLLBACK").execute(&mut *lock).await.unwrap();
    drop(lock);
    db.drop([owner, pool]).await;
}

/// The upgrade to `0020` stamps a key retired before it, once, so that it
/// stays published for the overlap from then.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_upgrade_stamps_a_key_already_retired() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::MIGRATOR.run_to(19, &pool).await.unwrap();
    insert(
        &pool,
        "old",
        "ES256",
        &public_key(&ECDSA_P256_SHA256_FIXED_SIGNING),
        "NULL",
    )
    .await;
    set(&pool, "old", "signing_state = 'retired'").await;

    persistence::migrate(&pool).await.unwrap();
    let (stamped, revision): (bool, i64) = sqlx::query_as(
        "SELECT retired_at BETWEEN now() - interval '1 minute' AND now(), revision \
         FROM issuer_key_version",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(stamped);
    assert_eq!(revision, 3);
    let app = skyoauth_service::app(pool.clone());
    assert_eq!(kids(&app).await, ["old"]);
    db.drop([pool]).await;
}

/// `0020`: the database stamps the retirement time from its own clock, and
/// no writer sets, moves or clears it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn only_the_database_sets_the_retirement_time() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    insert(&pool, "kid_a", "ES256", b"a", "NULL").await;

    let refused = async |change: &str| {
        let sql = format!(
            "UPDATE issuer_key_version SET {change}, revision = revision + 1 WHERE kid = 'kid_a'"
        );
        let err = sqlx::query(AssertSqlSafe(sql.clone()))
            .execute(&pool)
            .await
            .expect_err(&sql);
        let code = err.as_database_error().and_then(|db| db.code());
        assert_eq!(code.as_deref(), Some("SK001"), "{sql}");
    };
    refused("retired_at = now()").await;

    // A value the writer gives with the retirement is replaced.
    set(
        &pool,
        "kid_a",
        "signing_state = 'retired', retired_at = now() - interval '1 day'",
    )
    .await;
    let stamped: bool = sqlx::query_scalar(
        "SELECT retired_at BETWEEN now() - interval '1 minute' AND now() \
         FROM issuer_key_version WHERE kid = 'kid_a'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(stamped);
    refused("retired_at = NULL").await;
    refused("retired_at = retired_at - interval '1 second'").await;
    // A write that keeps it is taken.
    set(&pool, "kid_a", "status = 'disabled'").await;
    db.drop([pool]).await;
}
