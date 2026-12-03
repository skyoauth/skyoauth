//! The server's start (`docs/proposals/runtime-role-split.md`, R3, R4a, R7
//! and R8; T10.1 PR 5): before it binds, the server reads
//! `SKYOAUTH_DATABASE_URL`, opens its runtime pool and runs the schema and
//! role checks on one connection of it (`persistence::connect_runtime`). A
//! refusal exits 1 without listening; a role that passes serves, and the
//! pool keeps every connection on the checked schema.
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` with `CREATEROLE`
//! (see `common/mod.rs`); each creates and drops its own database and
//! roles. The tests without a database run in every build.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

#![cfg(unix)]

mod common;
mod runtime_server;

use std::{
    io::{Read, Write},
    net::TcpStream,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// How long a refused start may take: the database steps are local.
const EXIT_DEADLINE: Duration = Duration::from_secs(60);

use common::TestDb;
use runtime_server::{
    RuntimeDb, all_output, create_login, run, server_command, spawn_until_listening,
};
use skyoauth_service::persistence::{DatabaseConfig, connect_runtime};
use sqlx::postgres::PgConnectOptions;

/// The address in the `listening` line, such as `127.0.0.1:40417`.
fn listening_addr(lines: &str) -> String {
    let line = lines
        .lines()
        .find(|line| line.contains("listening"))
        .unwrap();
    let (_, rest) = line.split_once("addr=").unwrap();
    rest.split_whitespace().next().unwrap().to_string()
}

/// `GET /healthz` over a plain HTTP/1.1 connection; returns the response.
fn get_healthz(addr: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

fn sigterm(pid: u32) {
    let status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success());
}

/// The happy start: a schema migrated by `migrate` with the runtime group
/// role, and the server logged in as an inheriting member of it. The
/// checks pass with no warning, the checked schema is logged, the server
/// serves with its pool open, and SIGTERM stops it with exit code 0.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_server_starts_as_a_runtime_login_on_a_migrated_schema() {
    let runtime = RuntimeDb::create().await;
    let (mut child, lines) = spawn_until_listening(server_command(Some(&runtime.url)));
    let passed = lines
        .lines()
        .find(|line| line.contains("start checks passed"))
        .unwrap_or_else(|| panic!("no start-check line: {lines}"));
    assert!(passed.contains("INFO"), "{passed}");
    assert!(passed.contains("schema=public"), "{passed}");
    assert!(!lines.contains("WARN"), "{lines}");
    assert!(lines.contains("purpose: runtime,"), "{lines}");
    let url = url::Url::parse(&runtime.url).unwrap();
    let password = url.password().unwrap();
    assert!(!lines.contains(password), "{lines}");

    let response = get_healthz(&listening_addr(&lines));
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    // The runtime pool stays open while the server serves.
    let sessions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_catalog.pg_stat_activity \
         WHERE usename = $1 AND datname = current_database()",
    )
    .bind(&runtime.login)
    .fetch_one(&runtime.pool)
    .await
    .unwrap();
    assert!(sessions >= 1, "{sessions}");

    sigterm(child.id());
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(0), "{status:?}");
    runtime.drop().await;
}

/// A login that does not inherit the runtime role's privileges, and whose
/// sessions start as the runtime role (`ALTER ROLE login SET role`): the
/// role check of the server's own session (`RoleSubject::CurrentUser`)
/// finds the grants on the role the queries run as, so the server starts.
/// A check of the login by name would refuse it for lacking them.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_server_checks_its_own_session_whose_role_may_be_the_runtime_role() {
    let runtime = RuntimeDb::create_with(|runtime_role, login| {
        format!(
            "ALTER ROLE {login} NOINHERIT; GRANT {runtime_role} TO {login}; \
             ALTER ROLE {login} SET role = '{runtime_role}'"
        )
    })
    .await;
    let (mut child, lines) = spawn_until_listening(server_command(Some(&runtime.url)));
    assert!(lines.contains("start checks passed"), "{lines}");
    sigterm(child.id());
    assert_eq!(child.wait().unwrap().code(), Some(0));
    runtime.drop().await;
}

/// Runs the server to its exit and asserts that it refused to start: exit
/// code 1, `message` in its output, and no `listening` line.
/// A server that does not exit within [`EXIT_DEADLINE`] is killed and the
/// test fails, rather than hanging on a server that started.
fn assert_refused(mut command: Command, message: &str) -> String {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > EXIT_DEADLINE {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            panic!(
                "the server did not exit within {EXIT_DEADLINE:?}: {}",
                all_output(&output)
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let output = child.wait_with_output().unwrap();
    let text = all_output(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains(message), "{text}");
    assert!(!text.contains("listening"), "{text}");
    assert!(!text.contains("start checks passed"), "{text}");
    text
}

/// A schema `migrate` has not run on: the schema check refuses and names
/// the step to run.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_server_refuses_an_unmigrated_schema() {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let (_, password, url) = create_login(&mut db, &pool).await;
    let text = assert_refused(
        server_command(Some(&url)),
        "the server refuses to start: the database schema does not match this binary: \
         migration 1 is not applied: run `skyoauth-service migrate`",
    );
    assert!(!text.contains(&password), "{text}");
    db.drop([pool]).await;
}

/// The owner of the schema's objects as the server's role: a deployment of
/// one role, migrated by `migrate` with `SKYOAUTH_DATABASE_URL` alone. The
/// role check refuses it (R8), naming what it owns.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_server_refuses_the_owner_role() {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let (owner, password, url) = create_login(&mut db, &pool).await;
    run(&pool, &format!("GRANT CREATE ON SCHEMA public TO {owner}")).await;
    let output = Command::new(env!("CARGO_BIN_EXE_skyoauth-service"))
        .arg("migrate")
        .env_remove("SKYOAUTH_DATABASE_MIGRATE_URL")
        .env_remove("PGHOSTADDR")
        .env("SKYOAUTH_DATABASE_URL", &url)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", all_output(&output));
    let text = assert_refused(
        server_command(Some(&url)),
        "the server refuses to start: the role check refuses the role: ",
    );
    assert!(
        text.contains(&format!("role {owner} owns ")),
        "{owner}: {text}"
    );
    assert!(text.contains("the runtime role must own nothing"), "{text}");
    assert!(
        text.contains(&format!("role {owner} has CREATE on schema public")),
        "{text}"
    );
    assert!(!text.contains(&password), "{text}");
    db.drop([pool]).await;
}

/// Without `SKYOAUTH_DATABASE_URL` the server does not start, and says
/// which variable is missing.
#[test]
fn the_server_refuses_to_start_without_the_runtime_url() {
    for url in [None, Some("")] {
        let text = assert_refused(server_command(url), "SKYOAUTH_DATABASE_URL is not set");
        assert!(!text.contains("connecting"), "{text}");
    }
}

/// A runtime URL error names the variable and repeats nothing of the URL.
#[test]
fn a_runtime_url_error_names_the_variable_and_prints_none_of_the_url() {
    const SECRET: &str = "Rq-vxkzm";
    let url = format!("postgres://runtime:40417?{SECRET}@127.0.0.1:1/skyoauth");
    let text = assert_refused(
        server_command(Some(&url)),
        "SKYOAUTH_DATABASE_URL has a character that must be percent-encoded",
    );
    for fragment in [SECRET, "runtime:", "postgres://"] {
        assert!(!text.contains(fragment), "{fragment} in {text}");
    }
}

/// R4a, as `migrate` applies it: with both URLs in the environment, a
/// `PGHOSTADDR` is refused before connecting. The R7 WARN still comes
/// first.
#[test]
fn the_server_refuses_pghostaddr_when_both_urls_are_set() {
    let mut command = server_command(Some("postgres://runtime@127.0.0.1:1/skyoauth"));
    command
        .env(
            "SKYOAUTH_DATABASE_MIGRATE_URL",
            "postgres://migrator@127.0.0.1:2/skyoauth",
        )
        .env("PGHOSTADDR", "127.0.0.1");
    let text = assert_refused(command, "PGHOSTADDR is set while both");
    assert!(!text.contains("connecting"), "{text}");
    assert!(
        text.contains("SKYOAUTH_DATABASE_MIGRATE_URL is set in the server's environment"),
        "{text}"
    );
}

/// A connection refused before the checks exits 1 too, naming the step
/// that failed.
#[test]
fn the_server_exits_1_when_it_cannot_connect() {
    let mut command = server_command(Some("postgres://runtime@127.0.0.1:1/skyoauth"));
    command.env("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "1");
    assert_refused(
        command,
        "the server refuses to start: cannot connect to the database",
    );
}

/// The runtime pool keeps every connection on the checked schema: once the
/// login's sessions start in another schema, a new connection is refused,
/// while the one already open keeps working.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_runtime_pool_refuses_a_connection_on_another_schema() {
    let runtime = RuntimeDb::create().await;
    let connect: PgConnectOptions = runtime.url.parse().unwrap();
    let config = DatabaseConfig::new(connect, None, 2, Duration::from_secs(1)).unwrap();
    let (pool, report) = connect_runtime(&config).await.unwrap();
    assert_eq!(report.schema, "public");
    assert!(report.notices.is_empty(), "{:?}", report.notices);
    // Both connections the pool may open exist now; closing one frees its
    // slot, so the next acquire must open a new connection.
    let mut held = pool.acquire().await.unwrap();
    let other = pool.acquire().await.unwrap();
    other.close().await.unwrap();
    // A schema the login may use, first in its sessions' search_path.
    run(
        &runtime.pool,
        &format!(
            "CREATE SCHEMA elsewhere; GRANT USAGE ON SCHEMA elsewhere TO {login}; \
             ALTER ROLE {login} SET search_path = elsewhere, public",
            login = runtime.login
        ),
    )
    .await;
    let err = pool.acquire().await.unwrap_err();
    assert!(matches!(err, sqlx::Error::PoolTimedOut), "{err:?}");
    let schema: String = sqlx::query_scalar("SELECT current_schema()")
        .fetch_one(&mut *held)
        .await
        .unwrap();
    assert_eq!(schema, "public");
    drop(held);
    pool.close().await;
    // A pool opened now checks, and pins, the schema the login now selects,
    // which `migrate` has not run on.
    let err = connect_runtime(&config).await.unwrap_err().to_string();
    assert!(
        err.starts_with(
            "the database schema does not match this binary: migration 1 is not applied"
        ),
        "{err}"
    );
    runtime.drop().await;
}
