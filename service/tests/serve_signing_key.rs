//! The server's start with `SKYOAUTH_SIGNING_KEY_DIR` (M2 WP20): a relative
//! path refuses the start; the active issuer key loads from the directory,
//! and one that cannot, or is past its validity, is an alert, not a refusal; a
//! key row that cannot be read refuses the start. The key rows are written
//! with plain SQL and the keys generated here at run time.
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` with `CREATEROLE`
//! (see `common/mod.rs`).
//!
//! No test here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`.

#![cfg(unix)]

mod common;
mod runtime_server;
mod signing_fixture;

use std::{
    io::{Read as _, Write as _},
    net::TcpStream,
    process::Stdio,
    time::{Duration, Instant},
};

use signing_fixture::{KeyDir, generate};

use runtime_server::{RuntimeDb, server_command, spawn_until_listening};
use skyoauth_service::persistence::registry::read_active_issuer_key;

const DIR_VAR: &str = "SKYOAUTH_SIGNING_KEY_DIR";
const EXCHANGE_VAR: &str = "SKYOAUTH_DATABASE_EXCHANGE_URL";
const DEADLINE: Duration = Duration::from_secs(10);
const ALERT: &str = "alert=\"issuer_key.signing_key_unavailable\"";

/// The active key `issuer-1`, registered as the file `active.pem`, and the
/// standby `issuer-2`, whose file no test writes.
async fn register(runtime: &RuntimeDb, spki: &[u8]) {
    register_keys(runtime, spki, false).await;
}

/// [`register`]; with `expired`, `issuer-1` with a `valid_until` an hour
/// ago (the column is immutable, so it is set at the insert).
async fn register_keys(runtime: &RuntimeDb, spki: &[u8], expired: bool) {
    sqlx::query(
        "INSERT INTO issuer_key_version (kid, algorithm, public_key, signing_key_reference, \
         published_at, activate_after, signing_state, status, revision, valid_until) \
         SELECT kid, 'ES256', public_key, reference, now() - interval '2 days', \
         now() - interval '1 day', 'standby', 'enabled', 1, \
         CASE WHEN $2 AND kid = 'issuer-1' THEN now() - interval '1 hour' END \
         FROM (VALUES ('issuer-1', $1::bytea, 'active.pem'), \
         ('issuer-2', '\\x02'::bytea, 'standby.pem')) AS key (kid, public_key, reference)",
    )
    .bind(spki)
    .bind(expired)
    .execute(&runtime.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE issuer_key_version SET signing_state = 'active', revision = 2 \
         WHERE kid = 'issuer-1'",
    )
    .execute(&runtime.pool)
    .await
    .unwrap();
}

/// The server's output up to `listening`, with `dir` as the signing key
/// directory.
fn start(runtime: &RuntimeDb, exchange: &str, dir: &KeyDir) -> String {
    let mut command = server_command(Some(&runtime.url));
    command.env(DIR_VAR, &dir.0).env(EXCHANGE_VAR, exchange);
    // Dropping the server kills it.
    let (_server, lines) = spawn_until_listening(command);
    lines
}

#[test]
fn a_relative_signing_key_directory_refuses_the_start() {
    // Refused before the database is reached: nothing listens on port 1.
    let output = server_command(Some("postgres://nobody@127.0.0.1:1/none"))
        .env(DIR_VAR, "keys")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let text = runtime_server::all_output(&output);
    assert!(
        text.contains("SKYOAUTH_SIGNING_KEY_DIR must be an absolute path"),
        "{text}"
    );
}

/// A token-issuing replica names its issuer: without one, or with one that
/// is no `https` URL, the start is refused.
#[test]
fn a_signing_key_directory_without_an_issuer_url_refuses_the_start() {
    // Refused before the database is reached: nothing listens on port 1.
    for (issuer, why) in [
        (None, "is required"),
        (Some("http://a.example"), "https URL"),
    ] {
        let mut command = server_command(Some("postgres://nobody@127.0.0.1:1/none"));
        command.env(DIR_VAR, "/nonexistent/keys");
        match issuer {
            None => command.env_remove("SKYOAUTH_ISSUER_URL"),
            Some(issuer) => command.env("SKYOAUTH_ISSUER_URL", issuer),
        };
        let output = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        let text = runtime_server::all_output(&output);
        assert!(
            text.contains("SKYOAUTH_ISSUER_URL") && text.contains(why),
            "{text}"
        );
    }
}

/// The answer to an empty `POST /oauth/token` of the server whose output is
/// `lines`.
fn empty_exchange(lines: &str) -> String {
    answer_of(
        lines,
        "POST /oauth/token HTTP/1.1\r\nhost: a\r\nconnection: close\r\ncontent-length: 0\r\n\r\n",
    )
}

/// The answer to `request` of the server whose output is `lines`.
fn answer_of(lines: &str, request: &str) -> String {
    let (_, rest) = lines
        .lines()
        .find(|line| line.contains("listening") && !line.contains("admin listener"))
        .and_then(|line| line.split_once("addr="))
        .unwrap();
    let mut stream = TcpStream::connect(rest.split_whitespace().next().unwrap()).unwrap();
    stream.set_read_timeout(Some(DEADLINE)).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

/// Only a token-issuing replica serves the token route.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn only_a_token_issuing_replica_serves_the_token_route() {
    let mut runtime = RuntimeDb::create().await;
    let exchange = runtime.exchange_url().await;
    let dir = KeyDir::new();
    let mut command = server_command(Some(&runtime.url));
    command.env(DIR_VAR, &dir.0).env(EXCHANGE_VAR, &exchange);
    let (server, lines) = spawn_until_listening(command);
    let answer = empty_exchange(&lines);
    assert!(answer.starts_with("HTTP/1.1 400 "), "{answer}");
    assert!(answer.contains("cache-control: no-store"), "{answer}");
    let metadata = "GET /.well-known/oauth-authorization-server HTTP/1.1\r\nhost: a\r\n\
                    connection: close\r\n\r\n";
    let answer = answer_of(&lines, metadata);
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    assert!(answer.contains("\"token_endpoint\":\"https://"), "{answer}");
    drop(server);
    let (_server, lines) = spawn_until_listening(server_command(Some(&runtime.url)));
    let answer = empty_exchange(&lines);
    assert!(answer.starts_with("HTTP/1.1 404 "), "{answer}");
    assert!(answer.contains("cache-control: no-store"), "{answer}");
    let answer = answer_of(&lines, metadata);
    assert!(answer.starts_with("HTTP/1.1 404 "), "{answer}");
    assert!(answer.contains("cache-control: no-store"), "{answer}");
    runtime.drop().await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_active_key_loads_and_a_standbys_file_is_not_needed() {
    let mut runtime = RuntimeDb::create().await;
    let exchange = runtime.exchange_url().await;
    let dir = KeyDir::new();
    let (pem, spki) = generate();
    std::fs::write(dir.0.join("active.pem"), pem).unwrap();
    register(&runtime, &spki).await;
    let lines = start(&runtime, &exchange, &dir);
    let loaded = lines
        .lines()
        .find(|line| line.contains("signing key loaded"))
        .unwrap_or_else(|| panic!("{lines}"));
    assert!(loaded.contains("kid=\"issuer-1\""), "{loaded}");
    assert!(!lines.contains(ALERT), "{lines}");
    runtime.drop().await;
}

/// No file, then another key's file: an alert each, naming neither the
/// directory nor the file, and the server serves.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_active_key_that_does_not_load_is_an_alert() {
    let mut runtime = RuntimeDb::create().await;
    let exchange = runtime.exchange_url().await;
    let dir = KeyDir::new();
    register(&runtime, &generate().1).await;
    for (file, reason) in [(None, "cannot be read"), (Some(generate().0), "public key")] {
        if let Some(pem) = file {
            std::fs::write(dir.0.join("active.pem"), pem).unwrap();
        }
        let lines = start(&runtime, &exchange, &dir);
        let alert = lines
            .lines()
            .find(|line| line.contains(ALERT))
            .unwrap_or_else(|| panic!("{lines}"));
        assert!(
            alert.contains(" ERROR ") && alert.contains(reason),
            "{alert}"
        );
        assert!(!alert.contains("active.pem"), "{alert}");
        assert!(!alert.contains(dir.0.to_str().unwrap()), "{alert}");
        assert!(!lines.contains("signing key loaded"), "{lines}");
    }
    runtime.drop().await;
}

/// An active key that is disabled is not loaded, though its file is there.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_disabled_active_key_is_not_loaded() {
    let mut runtime = RuntimeDb::create().await;
    let exchange = runtime.exchange_url().await;
    let dir = KeyDir::new();
    let (pem, spki) = generate();
    std::fs::write(dir.0.join("active.pem"), pem).unwrap();
    register(&runtime, &spki).await;
    sqlx::query(
        "UPDATE issuer_key_version SET status = 'disabled', revision = 3 \
         WHERE kid = 'issuer-1'",
    )
    .execute(&runtime.pool)
    .await
    .unwrap();
    let lines = start(&runtime, &exchange, &dir);
    assert!(lines.contains("no enabled issuer key is active"), "{lines}");
    assert!(!lines.contains("signing key loaded"), "{lines}");
    assert!(!lines.contains(ALERT), "{lines}");
    runtime.drop().await;
}

/// An active key past its `valid_until` is not loaded, though its file is
/// there: the alert, naming its `kid`, and the server serves.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_expired_active_key_is_an_alert() {
    let mut runtime = RuntimeDb::create().await;
    let exchange = runtime.exchange_url().await;
    let dir = KeyDir::new();
    let (pem, spki) = generate();
    std::fs::write(dir.0.join("active.pem"), pem).unwrap();
    register_keys(&runtime, &spki, true).await;
    let lines = start(&runtime, &exchange, &dir);
    let alert = lines
        .lines()
        .find(|line| line.contains(ALERT))
        .unwrap_or_else(|| panic!("{lines}"));
    assert!(
        alert.contains("valid_until") && alert.contains("kid=\"issuer-1\""),
        "{alert}"
    );
    assert!(!lines.contains("signing key loaded"), "{lines}");
    runtime.drop().await;
}

/// The row of the active key cannot be read (a table lock holds the read
/// up past its bound): the start is refused, exit 1.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_active_key_that_cannot_be_read_refuses_the_start() {
    let mut runtime = RuntimeDb::create().await;
    let exchange = runtime.exchange_url().await;
    let dir = KeyDir::new();
    let mut lock = runtime.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE issuer_key_version IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let mut command = server_command(Some(&runtime.url));
    command
        .env(DIR_VAR, &dir.0)
        .env(EXCHANGE_VAR, &exchange)
        .env("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap();
    lock.rollback().await.unwrap();
    let text = runtime_server::all_output(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(
        text.contains("the active issuer key could not be read"),
        "{text}"
    );
    runtime.drop().await;
}

/// The start's read of the active key, cancelled or timed out while it waits
/// on a lock, leaves no connection that holds up the pool's close.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_blocked_active_key_read_does_not_hold_the_pool() {
    let runtime = RuntimeDb::create().await;
    let mut lock = runtime.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE issuer_key_version IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let pool = runtime.db.pool().await;
    let read = tokio::spawn({
        let pool = pool.clone();
        async move { read_active_issuer_key(&pool, Duration::from_secs(60)).await }
    });
    let waiting = "SELECT EXISTS (SELECT FROM pg_catalog.pg_locks \
                   WHERE relation = 'issuer_key_version'::regclass AND NOT granted)";
    let start = Instant::now();
    while !sqlx::query_scalar::<_, bool>(waiting)
        .fetch_one(&runtime.pool)
        .await
        .unwrap()
    {
        assert!(start.elapsed() < DEADLINE, "the read never waited");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    read.abort();
    assert!(read.await.unwrap_err().is_cancelled());
    tokio::time::timeout(DEADLINE, pool.close())
        .await
        .expect("the pool closes while the lock is held");

    let pool = runtime.db.pool().await;
    let timed_out = tokio::time::timeout(
        DEADLINE,
        read_active_issuer_key(&pool, Duration::from_millis(200)),
    )
    .await
    .expect("the read is bounded");
    assert!(timed_out.is_err(), "{timed_out:?}");
    pool.close().await;
    lock.rollback().await.unwrap();
    runtime.drop().await;
}

/// A replica with a directory and no active key serves and warns; one
/// without the variable reads no key.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn no_active_key_is_a_warning_and_no_directory_reads_none() {
    let mut runtime = RuntimeDb::create().await;
    let exchange = runtime.exchange_url().await;
    let dir = KeyDir::new();
    let lines = start(&runtime, &exchange, &dir);
    assert!(lines.contains("no enabled issuer key is active"), "{lines}");
    assert!(!lines.contains(ALERT), "{lines}");
    let (_server, lines) = spawn_until_listening(server_command(Some(&runtime.url)));
    assert!(
        lines.contains("SKYOAUTH_SIGNING_KEY_DIR is not set"),
        "{lines}"
    );
    runtime.drop().await;
}
