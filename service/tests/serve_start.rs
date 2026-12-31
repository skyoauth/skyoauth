//! The server's start (`docs/proposals/runtime-role-split.md`, R3, R7 and
//! R8; T10.1 PR 5): before it binds, the server reads
//! `SKYOAUTH_DATABASE_URL`, opens its runtime pool and runs the schema and
//! role checks in one transaction on one connection of it
//! (`persistence::open_runtime` and `RuntimePool::check`). A refusal exits
//! 1 without listening; a role that passes serves, and the pool keeps every
//! connection on the checked schema and role. A stop signal during the
//! start exits 0 without listening.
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
    RuntimeDb, Server, all_output, login_url, run, server_command, spawn_until_listening,
    url_with_login, without_sink_alert,
};
use skyoauth_service::persistence::{
    DatabaseConfig, PgPool, SessionMoved, StartError, connect_runtime, open_runtime,
};
use sqlx::{
    AssertSqlSafe, Connection, PgConnection, Postgres, pool::PoolConnection,
    postgres::PgConnectOptions,
};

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
    get(addr, "/healthz")
}

/// `GET path` likewise.
fn get(addr: &str, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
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

/// The happy start: a migrated schema whose runtime group role holds the
/// grants file's privileges, and the server logged in as an inheriting
/// member of it (`TestDb::runtime_login`). The
/// checks pass with no warning, the checked schema is logged, the server
/// serves with its pool open, and SIGTERM stops it with exit code 0.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_server_starts_as_a_runtime_login_on_a_migrated_schema() {
    let runtime = RuntimeDb::create().await;
    // A pool of one, so that the sessions tell the JWKS's pool apart.
    let mut command = server_command(Some(&runtime.url));
    command.env("SKYOAUTH_DATABASE_MAX_CONNECTIONS", "1");
    let (mut child, lines) = spawn_until_listening(command);
    let passed = lines
        .lines()
        .find(|line| line.contains("start checks passed"))
        .unwrap_or_else(|| panic!("no start-check line: {lines}"));
    assert!(passed.contains("INFO"), "{passed}");
    assert!(passed.contains("schema=public"), "{passed}");
    assert!(!without_sink_alert(&lines).contains("WARN"), "{lines}");
    assert!(lines.contains("purpose: runtime,"), "{lines}");
    assert!(!lines.contains(&runtime.password), "{lines}");

    let response = get_healthz(&listening_addr(&lines));
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    // The runtime pool stays open while the server serves.
    let sessions = async || -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM pg_catalog.pg_stat_activity \
             WHERE usename = $1 AND datname = current_database()",
        )
        .bind(&runtime.login)
        .fetch_one(&runtime.pool)
        .await
        .unwrap()
    };
    assert_eq!(sessions().await, 1);
    // The JWKS's own pool connects as the same login when first asked.
    let response = get(&listening_addr(&lines), "/.well-known/jwks.json");
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(response.ends_with(r#"{"keys":[]}"#), "{response}");
    assert_eq!(sessions().await, 2);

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
    let (login, _) = db.create_login_role().await;
    let (password, url) = login_url(&db, &pool, &login).await;
    let text = assert_refused(
        server_command(Some(&url)),
        "the server refuses to start: the database schema does not match this binary: \
         migration 1 is not applied: run `skyoauth-service migrate`",
    );
    // The message names the schema it checked: a login whose search_path
    // selects another schema than `migrate` ran on is not fixed by it.
    assert!(
        text.contains(
            "run `skyoauth-service migrate` (checked in schema public, the current schema of \
             the sessions of SKYOAUTH_DATABASE_URL; if migrate ran on another schema, fix the \
             login's search_path instead)"
        ),
        "{text}"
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
    let (owner, _) = db.create_login_role().await;
    let (password, url) = login_url(&db, &pool, &owner).await;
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
    assert!(
        text.contains("the server's database roles must own nothing"),
        "{text}"
    );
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

/// An invalid replay digest key file (`SKYOAUTH_REPLAY_KEYS_FILE`, M2 WP1)
/// refuses the start before the server connects, naming the variable and
/// printing no value, no path and no key byte; a valid one does not, and
/// the start goes on to connect (here to a closed port).
#[test]
fn an_invalid_replay_key_file_refuses_the_start_naming_only_the_variable() {
    let directory = std::env::temp_dir().join(format!(
        "skyoauth-serve-replay-keys-markerdir-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    const KEY: &[u8] = b"markerkeymarkerkeymarkerkeymarkerkey";
    let key_file = directory.join("markerkey.key");
    std::fs::write(&key_file, KEY).unwrap();
    let key_file = key_file.to_str().unwrap();
    // The retiring key is another one: one key twice is refused.
    let old_key_file = directory.join("markerold.key");
    std::fs::write(&old_key_file, b"markeroldmarkeroldmarkeroldmarkerold").unwrap();
    let old_key_file = old_key_file.to_str().unwrap();
    let write = |name: &str, json: serde_json::Value| {
        let path = directory.join(name);
        std::fs::write(&path, json.to_string()).unwrap();
        path
    };
    let invalid = write(
        "invalid.json",
        serde_json::json!({
            "current": {"version": "markerversion", "key_file": key_file},
            "markerunknown": "markervalue",
        }),
    );
    let valid = write(
        "valid.json",
        serde_json::json!({
            "current": {"version": "markerversion", "key_file": key_file},
            "retiring": [{"version": "markerold", "key_file": old_key_file, "cutover_at": 0}],
        }),
    );
    let command = |keys: &std::path::Path| {
        let mut command = server_command(Some("postgres://runtime@127.0.0.1:1/skyoauth"));
        command
            .env("SKYOAUTH_REPLAY_KEYS_FILE", keys)
            .env("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "1");
        command
    };

    let text = assert_refused(
        command(&invalid),
        "the server refuses to start: the file named by SKYOAUTH_REPLAY_KEYS_FILE must be \
         one JSON object",
    );
    assert!(!text.contains("connecting"), "{text}");
    assert!(!text.contains("marker"), "{text}");
    assert!(
        !text.contains(String::from_utf8_lossy(KEY).as_ref()),
        "{text}"
    );

    // The valid file passes; its retiring key's drain ended long ago (a
    // WARN by its position), and the start fails only at the connection.
    let text = assert_refused(
        command(&valid),
        "the server refuses to start: cannot connect to the database of \
         SKYOAUTH_DATABASE_URL: ",
    );
    assert!(text.contains("connecting"), "{text}");
    assert!(
        text.lines().any(|line| line.contains("WARN")
            && line.contains("retiring key 1 of SKYOAUTH_REPLAY_KEYS_FILE has drained")),
        "{text}"
    );
    assert!(!text.contains("marker"), "{text}");
    std::fs::remove_dir_all(&directory).unwrap();
}

/// The server does not refuse `PGHOSTADDR`, with both URLs in its
/// environment or not (R4a is `migrate`'s): it reads only the runtime URL,
/// so `PGHOSTADDR` can redirect only that connection. It goes on to
/// connect, here to a closed port.
#[test]
fn the_server_does_not_refuse_pghostaddr() {
    for migrate_url in [None, Some("postgres://migrator@127.0.0.1:2/skyoauth")] {
        let mut command = server_command(Some("postgres://runtime@127.0.0.1:1/skyoauth"));
        command
            .env("PGHOSTADDR", "127.0.0.1")
            .env("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "1");
        if let Some(url) = migrate_url {
            command.env("SKYOAUTH_DATABASE_MIGRATE_URL", url);
        }
        let text = assert_refused(
            command,
            "the server refuses to start: cannot connect to the database of \
             SKYOAUTH_DATABASE_URL: ",
        );
        assert!(text.contains("connecting"), "{text}");
        assert!(!text.contains("PGHOSTADDR"), "{text}");
    }
}

/// A connection refused before the checks exits 1 too, naming the
/// variable whose database could not be reached, and prints neither the
/// URL nor its password.
#[test]
fn the_server_exits_1_when_it_cannot_connect_and_prints_none_of_the_url() {
    const PASSWORD: &str = "Kx7-qvtmzw";
    let url = format!("postgres://runtime:{PASSWORD}@127.0.0.1:1/skyoauth");
    let mut command = server_command(Some(&url));
    command.env("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "1");
    let text = assert_refused(
        command,
        "the server refuses to start: cannot connect to the database of \
         SKYOAUTH_DATABASE_URL: ",
    );
    for fragment in [PASSWORD, url.as_str(), "postgres://", "runtime:"] {
        assert!(!text.contains(fragment), "{fragment} in {text}");
    }
}

/// A stop signal while the server connects (here to a listener that
/// accepts the connection and never answers, so the connection would wait
/// for the acquire timeout) stops it at once, exit code 0, without
/// listening.
#[test]
fn a_stop_signal_while_connecting_exits_without_listening() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = format!("postgres://runtime@127.0.0.1:{port}/skyoauth?sslmode=disable");
    let mut command = server_command(Some(&url));
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut server = Server::spawn(command);
    let start = Instant::now();
    let _accepted = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    server.try_wait().unwrap().is_none(),
                    "the server exited before it connected"
                );
                assert!(
                    start.elapsed() < EXIT_DEADLINE,
                    "the server never connected"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => panic!("{err}"),
        }
    };
    let signalled = Instant::now();
    sigterm(server.id());
    let output = server.wait_with_output_within(Duration::from_secs(10));
    let text = all_output(&output);
    assert!(
        signalled.elapsed() < Duration::from_secs(10),
        "the server took {:?} to stop: {text}",
        signalled.elapsed()
    );
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(
        text.contains("stop signal received while connecting; not serving"),
        "{text}"
    );
    assert!(!text.contains("listening"), "{text}");
}

/// The role check's notices are logged as WARN lines, and the server
/// starts: an extra `SELECT` granted to the runtime role on a table whose
/// entry in the grants file lists none.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_server_logs_the_role_check_notices_as_warn_lines() {
    let runtime = RuntimeDb::create().await;
    run(
        &runtime.pool,
        &format!("GRANT SELECT ON schema_info TO {}", runtime.runtime_role),
    )
    .await;
    let (mut child, lines) = spawn_until_listening(server_command(Some(&runtime.url)));
    let notice = lines
        .lines()
        .find(|line| line.contains("has SELECT on"))
        .unwrap_or_else(|| panic!("no notice: {lines}"));
    assert!(notice.contains("WARN"), "{notice}");
    // Named for the role the queries run as, the login, which inherits it.
    assert!(
        notice.contains(&format!(
            "role {} has SELECT on schema_info.",
            runtime.login
        )),
        "{notice}"
    );
    assert!(lines.contains("start checks passed"), "{lines}");
    sigterm(child.id());
    assert_eq!(child.wait().unwrap().code(), Some(0));
    runtime.drop().await;
}

/// Holds an `ACCESS EXCLUSIVE` lock on `_sqlx_migrations`, as a `migrate`
/// that is still running can, on a connection of the owner, in a
/// transaction that is open until the returned connection is closed.
async fn lock_migrations_table(runtime: &RuntimeDb) -> PgConnection {
    let mut conn = PgConnection::connect(&runtime.db.database_url())
        .await
        .unwrap();
    sqlx::raw_sql("BEGIN; LOCK TABLE _sqlx_migrations IN ACCESS EXCLUSIVE MODE")
        .execute(&mut conn)
        .await
        .unwrap();
    conn
}

/// Waits until a session of `login` waits for a lock on `_sqlx_migrations`,
/// and returns whether that session holds the lock it took on
/// `pg_namespace` earlier in the same check, that is, whether the schema
/// check runs inside a transaction that began before the waiting query.
/// Reads `pg_locks`, which every role may read.
async fn wait_for_blocked_check(pool: &PgPool, server: &mut Server) -> bool {
    wait_for_lock_wait(pool, || server.try_wait().unwrap().is_none()).await
}

/// [`wait_for_blocked_check`] for a check that `running` says is still
/// running.
async fn wait_for_lock_wait(pool: &PgPool, mut running: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    loop {
        let blocked: Option<bool> = sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM pg_catalog.pg_locks AS held \
                 WHERE held.pid = waiting.pid AND held.granted \
                   AND held.relation = 'pg_catalog.pg_namespace'::regclass) \
             FROM pg_catalog.pg_locks AS waiting \
             WHERE waiting.relation = '_sqlx_migrations'::regclass AND NOT waiting.granted",
        )
        .fetch_optional(pool)
        .await
        .unwrap();
        if let Some(in_transaction) = blocked {
            return in_transaction;
        }
        assert!(running(), "the check ended before it waited on the lock");
        assert!(
            start.elapsed() < EXIT_DEADLINE,
            "the server's check never waited on the lock"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A stop signal while the start checks wait on a lock (a `migrate` still
/// running, say) stops the server at once: the signal handlers are
/// installed before it connects, so the signal is neither lost nor fatal,
/// and the server closes its pool and exits 0 without listening. The
/// waiting check runs inside the one transaction of the start checks.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_stop_signal_during_the_start_checks_exits_without_listening() {
    let runtime = RuntimeDb::create().await;
    let lock = lock_migrations_table(&runtime).await;
    // The acquire timeout, and so the checks' deadline, stays at 30 s.
    let mut command = server_command(Some(&runtime.url));
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut server = Server::spawn(command);
    let in_transaction = wait_for_blocked_check(&runtime.pool, &mut server).await;
    assert!(
        in_transaction,
        "the schema check waits outside the start checks' transaction"
    );
    let signalled = Instant::now();
    sigterm(server.id());
    let output = server.wait_with_output_within(Duration::from_secs(10));
    let text = all_output(&output);
    assert!(
        signalled.elapsed() < Duration::from_secs(10),
        "the server took {:?} to stop: {text}",
        signalled.elapsed()
    );
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(
        text.contains("stop signal received during the start checks; not serving"),
        "{text}"
    );
    assert!(!text.contains("listening"), "{text}");
    assert!(!text.contains("start checks passed"), "{text}");
    lock.close().await.unwrap();
    runtime.drop().await;
}

/// A stop signal while the start's read of the issuer keys waits on a lock
/// stops the server at once, without listening.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_stop_signal_during_the_issuer_key_read_exits_without_listening() {
    let runtime = RuntimeDb::create().await;
    let mut lock = PgConnection::connect(&runtime.db.database_url())
        .await
        .unwrap();
    sqlx::raw_sql("BEGIN; LOCK TABLE issuer_key_version IN ACCESS EXCLUSIVE MODE")
        .execute(&mut lock)
        .await
        .unwrap();
    let mut command = server_command(Some(&runtime.url));
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut server = Server::spawn(command);
    let start = Instant::now();
    while !sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT FROM pg_catalog.pg_locks \
         WHERE relation = 'issuer_key_version'::regclass AND NOT granted)",
    )
    .fetch_one(&runtime.pool)
    .await
    .unwrap()
    {
        assert!(server.try_wait().unwrap().is_none(), "the server ended");
        assert!(start.elapsed() < EXIT_DEADLINE, "the read never waited");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    sigterm(server.id());
    let output = server.wait_with_output_within(Duration::from_secs(10));
    let text = all_output(&output);
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(
        text.contains("stop signal received while reading the issuer keys; not serving"),
        "{text}"
    );
    assert!(!text.contains("listening"), "{text}");
    lock.close().await.unwrap();
    runtime.drop().await;
}

/// The start checks must finish within the acquire timeout: a check that
/// waits on a lock longer is refused with a message that names the
/// variable, and the server exits 1 without listening.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_start_checks_time_out_on_a_lock() {
    let runtime = RuntimeDb::create().await;
    let lock = lock_migrations_table(&runtime).await;
    let mut command = server_command(Some(&runtime.url));
    command.env("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "2");
    let start = Instant::now();
    assert_refused(
        command,
        "the server refuses to start: the start checks did not finish within 2 s \
         (SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS)",
    );
    assert!(
        start.elapsed() < Duration::from_secs(30),
        "{:?}",
        start.elapsed()
    );
    lock.close().await.unwrap();
    runtime.drop().await;
}

/// A runtime pool of at most two connections, checked
/// (`connect_runtime`), with one connection held and a free slot, so the
/// next acquire opens a new connection, which the after-connect hook
/// checks. The held connection is returned.
async fn checked_pool_with_a_free_slot(
    runtime: &RuntimeDb,
) -> (PgPool, PoolConnection<Postgres>, DatabaseConfig) {
    let connect: PgConnectOptions = runtime.url.parse().unwrap();
    let config = DatabaseConfig::new(connect, None, 2, Duration::from_secs(1)).unwrap();
    let (pool, report) = connect_runtime(&config).await.unwrap();
    assert_eq!(report.schema, "public");
    assert!(report.notices.is_empty(), "{:?}", report.notices);
    // Both connections the pool may open exist now; closing one frees its
    // slot, so the next acquire must open a new connection.
    let held = pool.acquire().await.unwrap();
    let other = pool.acquire().await.unwrap();
    other.close().await.unwrap();
    (pool, held, config)
}

/// The runtime pool keeps every connection on the checked schema: once the
/// login's sessions start in another schema, a new connection is refused,
/// while the one already open keeps working.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_runtime_pool_refuses_a_connection_on_another_schema() {
    let runtime = RuntimeDb::create().await;
    let (pool, mut held, config) = checked_pool_with_a_free_slot(&runtime).await;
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
    // The message names that schema: `migrate` would not fix it.
    let err = connect_runtime(&config).await.unwrap_err().to_string();
    assert!(
        err.starts_with(
            "the database schema does not match this binary: migration 1 is not applied"
        ),
        "{err}"
    );
    assert!(err.contains("(checked in schema elsewhere,"), "{err}");
    runtime.drop().await;
}

/// The after-connect hook compares the unquoted schema and role names: a
/// role setting that quotes every identifier (`quote_all_identifiers`)
/// changes what `quote_ident` returns, not the schema, so a new connection
/// with it is accepted.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_runtime_pool_compares_unquoted_names() {
    let runtime = RuntimeDb::create().await;
    let (pool, held, _) = checked_pool_with_a_free_slot(&runtime).await;
    run(
        &runtime.pool,
        &format!(
            "ALTER ROLE {} SET quote_all_identifiers = on",
            runtime.login
        ),
    )
    .await;
    let mut new = pool.acquire().await.unwrap();
    let quoted: String = sqlx::query_scalar("SELECT quote_ident(current_schema())")
        .fetch_one(&mut *new)
        .await
        .unwrap();
    assert_eq!(quoted, "\"public\"");
    drop((held, new));
    pool.close().await;
    runtime.drop().await;
}

/// The after-connect hook refuses a new connection whose queries run as
/// another role than the checked one: here the runtime group role, after
/// `ALTER ROLE login SET role`. The open connection keeps working.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_runtime_pool_refuses_a_connection_as_another_role() {
    let runtime = RuntimeDb::create().await;
    let (pool, mut held, _) = checked_pool_with_a_free_slot(&runtime).await;
    run(
        &runtime.pool,
        &format!(
            "ALTER ROLE {} SET role = '{}'",
            runtime.login, runtime.runtime_role
        ),
    )
    .await;
    let err = pool.acquire().await.unwrap_err();
    assert!(matches!(err, sqlx::Error::PoolTimedOut), "{err:?}");
    let user: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(&mut *held)
        .await
        .unwrap();
    assert_eq!(user, runtime.login);
    drop(held);
    pool.close().await;
    runtime.drop().await;
}

/// The after-connect hook refuses a new connection whose
/// `session_replication_role` is not `origin`, here from a stored role
/// setting made after the checks. Needs `SET` on the parameter for the role
/// of `SKYOAUTH_IT_DATABASE_URL`, as the replica-role tests do.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_runtime_pool_refuses_a_connection_with_a_replica_replication_role() {
    let runtime = RuntimeDb::create().await;
    let (pool, held, _) = checked_pool_with_a_free_slot(&runtime).await;
    run(
        &runtime.pool,
        &format!(
            "ALTER ROLE {} SET session_replication_role = replica",
            runtime.login
        ),
    )
    .await;
    let err = pool.acquire().await.unwrap_err();
    assert!(matches!(err, sqlx::Error::PoolTimedOut), "{err:?}");
    drop(held);
    pool.close().await;
    runtime.drop().await;
}

/// The runtime pool's configuration for `runtime`'s login: at most two
/// connections, and a 30 s acquire timeout, the start checks' deadline.
fn runtime_config(runtime: &RuntimeDb) -> DatabaseConfig {
    runtime_config_within(runtime, Duration::from_secs(30))
}

/// [`runtime_config`] with `timeout` as the acquire timeout.
fn runtime_config_within(runtime: &RuntimeDb, timeout: Duration) -> DatabaseConfig {
    let connect: PgConnectOptions = runtime.url.parse().unwrap();
    DatabaseConfig::new(connect, None, 2, timeout).unwrap()
}

/// Asserts that `err` refuses a session that selects the schema named after
/// `login`, not `public`, the pinned one.
fn assert_moved_to_the_login_schema(err: &StartError, login: &str) {
    match err {
        StartError::SessionMoved(SessionMoved::Schema { expected, found }) => {
            assert_eq!(expected.as_deref(), Some("public"), "{err}");
            assert_eq!(found.as_deref(), Some(login), "{err}");
        }
        other => panic!("not a moved session: {other}"),
    }
}

/// SQL that creates a schema named after `login`, which `$user` puts first
/// in the login's default `search_path`, with `USAGE` for it, and in it a
/// `_sqlx_migrations` table that the login may not read.
fn login_schema_with_an_unreadable_migrations_table(login: &str) -> String {
    format!(
        "CREATE SCHEMA {login}; GRANT USAGE ON SCHEMA {login} TO {login}; \
         CREATE TABLE {login}._sqlx_migrations \
             (version bigint PRIMARY KEY, success boolean, checksum bytea)"
    )
}

/// A login whose sessions start with `session_replication_role = replica`,
/// from a stored role setting made before the start: the start checks read
/// the session as their transaction begins and refuse it there, with the
/// runtime pool's message, before the schema and role checks run, so a lock
/// on `_sqlx_migrations`, which the schema check would wait on, does not
/// hold the refusal back. Needs `SET` on the parameter for the role of
/// `SKYOAUTH_IT_DATABASE_URL`, as the replica-role tests do.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_start_checks_refuse_a_session_with_a_replica_replication_role() {
    let runtime = RuntimeDb::create().await;
    run(
        &runtime.pool,
        &format!(
            "ALTER ROLE {} SET session_replication_role = replica",
            runtime.login
        ),
    )
    .await;
    let lock = lock_migrations_table(&runtime).await;
    let err = connect_runtime(&runtime_config(&runtime))
        .await
        .unwrap_err();
    lock.close().await.unwrap();
    assert!(
        matches!(
            &err,
            StartError::SessionMoved(SessionMoved::ReplicationRole { found }) if found == "replica"
        ),
        "{err}"
    );
    assert!(
        err.to_string()
            .starts_with("a database connection runs with session_replication_role = replica; the server requires origin:"),
        "{err}"
    );
    runtime.drop().await;
}

/// A session whose current schema changes while the start checks run is
/// refused: here a schema named after the login, which `$user` puts first
/// in the default `search_path`, is created while the schema check waits on
/// a lock on `_sqlx_migrations`. The session read at the end of the check
/// transaction finds the new schema and refuses it, whatever the role check
/// found in it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_session_whose_schema_changes_during_the_start_checks_is_refused() {
    let runtime = RuntimeDb::create().await;
    let lock = lock_migrations_table(&runtime).await;
    let config = runtime_config(&runtime);
    let check = tokio::spawn(async move { connect_runtime(&config).await.map(|(pool, _)| pool) });
    let in_transaction = wait_for_lock_wait(&runtime.pool, || !check.is_finished()).await;
    assert!(
        in_transaction,
        "the schema check waits outside a transaction"
    );
    let login = &runtime.login;
    run(
        &runtime.pool,
        &format!("CREATE SCHEMA {login}; GRANT USAGE ON SCHEMA {login} TO {login}"),
    )
    .await;
    lock.close().await.unwrap();
    let err = check.await.unwrap().unwrap_err();
    assert_moved_to_the_login_schema(&err, login);
    runtime.drop().await;
}

/// As above, with a `_sqlx_migrations` in the new schema that the login may
/// not read: the waiting query of the schema check resolves the name again
/// once the lock is released, finds that table and fails (SQLSTATE 42501).
/// The checks run in a savepoint, so the transaction survives that error,
/// the session read at its end finds the new schema, and the refusal is a
/// moved session, not the check's error naming `public`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_session_that_moves_while_a_check_fails_in_the_database_is_refused_as_moved() {
    let runtime = RuntimeDb::create().await;
    let lock = lock_migrations_table(&runtime).await;
    let config = runtime_config(&runtime);
    let check = tokio::spawn(async move { connect_runtime(&config).await.map(|(pool, _)| pool) });
    assert!(wait_for_lock_wait(&runtime.pool, || !check.is_finished()).await);
    let login = &runtime.login;
    run(
        &runtime.pool,
        &login_schema_with_an_unreadable_migrations_table(login),
    )
    .await;
    lock.close().await.unwrap();
    let err = check.await.unwrap().unwrap_err();
    assert_moved_to_the_login_schema(&err, login);
    runtime.drop().await;
}

/// A session that moves between the pool's first connection, whose session
/// is pinned, and the start checks is refused by the read that begins the
/// check transaction, before any check runs: here the schema named after
/// the login is created after `open_runtime`, with a `_sqlx_migrations`
/// that the login may not read, locked by another session. A check that
/// ran would wait on that lock until the deadline.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_session_that_moved_before_the_start_checks_is_refused_before_they_run() {
    let runtime = RuntimeDb::create().await;
    let config = runtime_config_within(&runtime, Duration::from_secs(5));
    let pool = open_runtime(&config).await.unwrap();
    let login = &runtime.login;
    run(
        &runtime.pool,
        &login_schema_with_an_unreadable_migrations_table(login),
    )
    .await;
    let mut lock = PgConnection::connect(&runtime.db.database_url())
        .await
        .unwrap();
    sqlx::raw_sql(AssertSqlSafe(format!(
        "BEGIN; LOCK TABLE {login}._sqlx_migrations IN ACCESS EXCLUSIVE MODE"
    )))
    .execute(&mut lock)
    .await
    .unwrap();
    let err = pool.check().await.unwrap_err();
    assert_moved_to_the_login_schema(&err, login);
    lock.close().await.unwrap();
    pool.pool().close().await;
    runtime.drop().await;
}

/// A session that moves during start checks that then pass is refused as
/// moved: only the read at the end of the check transaction catches it.
/// A second schema is migrated and granted under another name ahead of
/// time; while the schema check waits on a lock on `public`'s
/// `_sqlx_migrations`, it is renamed after the login, which `$user` puts
/// first in the login's `search_path`. The waiting check resolves the name
/// again, and both checks then run in, and pass in, the moved-to schema;
/// the read at the end refuses the session. A new start on that schema,
/// pinned from the first connection, passes: the refusal is the move,
/// not the checks.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_session_that_moves_during_checks_that_then_pass_is_refused_as_moved() {
    let runtime = RuntimeDb::create().await;
    let login = &runtime.login;
    let staged = format!("{login}_staged");
    run(&runtime.pool, &format!("CREATE SCHEMA {staged}")).await;
    let options = runtime
        .db
        .database_url()
        .parse::<PgConnectOptions>()
        .unwrap()
        .options([("search_path", staged.as_str())]);
    let owner = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .unwrap();
    skyoauth_service::persistence::migrate(&owner)
        .await
        .unwrap();
    skyoauth_service::persistence::apply_runtime_privileges(&owner, &runtime.runtime_role)
        .await
        .unwrap();
    owner.close().await;

    let lock = lock_migrations_table(&runtime).await;
    let config = runtime_config(&runtime);
    let check = tokio::spawn(async move { connect_runtime(&config).await.map(|(pool, _)| pool) });
    assert!(wait_for_lock_wait(&runtime.pool, || !check.is_finished()).await);
    run(
        &runtime.pool,
        &format!("ALTER SCHEMA {staged} RENAME TO {login}"),
    )
    .await;
    lock.close().await.unwrap();
    let err = check.await.unwrap().unwrap_err();
    assert_moved_to_the_login_schema(&err, login);

    // The control: the same schema, selected from the start, passes.
    let (pool, report) = connect_runtime(&runtime_config(&runtime)).await.unwrap();
    assert_eq!(report.schema, *login);
    pool.close().await;
    runtime.drop().await;
}

/// The pinned session's `session_replication_role` must be `origin`, even
/// when the connection the checks run on has `origin`: here the pool's
/// first connection is opened with a stored `replica` setting, which is
/// pinned, then the setting is reset and that connection terminated, so the
/// checks run on a new connection with `origin`, and are refused with the
/// pinned value. Needs `SET` on the parameter, as the replica-role tests do.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_start_checks_refuse_a_pinned_replica_session_on_an_origin_connection() {
    let runtime = RuntimeDb::create().await;
    let login = &runtime.login;
    run(
        &runtime.pool,
        &format!("ALTER ROLE {login} SET session_replication_role = replica"),
    )
    .await;
    let pool = open_runtime(&runtime_config(&runtime)).await.unwrap();
    run(
        &runtime.pool,
        &format!("ALTER ROLE {login} RESET session_replication_role"),
    )
    .await;
    // Terminates the pool's connection and waits until it is gone.
    let start = Instant::now();
    loop {
        let left: i64 = sqlx::query_scalar(
            "SELECT count(pg_catalog.pg_terminate_backend(pid)) \
             FROM pg_catalog.pg_stat_activity \
             WHERE usename = $1 AND datname = current_database()",
        )
        .bind(login)
        .fetch_one(&runtime.pool)
        .await
        .unwrap();
        if left == 0 {
            break;
        }
        assert!(start.elapsed() < EXIT_DEADLINE, "the connection stays");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let err = pool.check().await.unwrap_err();
    assert!(
        matches!(
            &err,
            StartError::SessionMoved(SessionMoved::ReplicationRole { found }) if found == "replica"
        ),
        "{err}"
    );
    // The pool's connections now have `origin`.
    let found: String =
        sqlx::query_scalar("SELECT pg_catalog.current_setting('session_replication_role')")
            .fetch_one(pool.pool())
            .await
            .unwrap();
    assert_eq!(found, "origin");
    pool.pool().close().await;
    runtime.drop().await;
}

/// The URL `login_url` builds names the login and its password once, as
/// sqlx reads them: `user` and `password` query pairs of the base URL,
/// which sqlx applies after the user information, are removed (matched on
/// their decoded key, as sqlx matches them), and the other pairs are kept.
#[test]
fn the_login_url_replaces_the_credentials_of_the_query() {
    let url = url_with_login(
        "postgres://admin:secret@127.0.0.1:5432/db?user=admin&sslmode=disable&password=secret&us%65r=other",
        "login",
        "0123abcd",
    );
    assert_eq!(
        url,
        "postgres://login:0123abcd@127.0.0.1:5432/db?sslmode=disable"
    );
    let options: PgConnectOptions = url.parse().unwrap();
    assert_eq!(options.get_username(), "login");
}

/// A URL with no host, such as one that names a Unix socket directory in
/// its query, cannot carry user information: the login and its password go
/// in the query instead, replacing any there.
#[test]
fn the_login_url_of_a_socket_url_without_a_host_puts_the_credentials_in_the_query() {
    let url = url_with_login(
        "postgres:///db?host=/run/postgresql&user=admin&password=secret",
        "login",
        "0123abcd",
    );
    assert_eq!(
        url,
        "postgres:///db?host=/run/postgresql&user=login&password=0123abcd"
    );
    let options: PgConnectOptions = url.parse().unwrap();
    assert_eq!(options.get_username(), "login");
    assert_eq!(
        options.get_socket().map(|path| path.to_str().unwrap()),
        Some("/run/postgresql")
    );
    assert_eq!(options.get_database(), Some("db"));
}

/// A check that fails in the database, with the session unchanged, is
/// refused with its own error: it fails in the savepoint the checks run in,
/// which is rolled back, so the session is read again at the end of the
/// check transaction, is still the pinned one, and the check's error is
/// the refusal. Here the runtime role lacks `SELECT` on `_sqlx_migrations`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_check_that_fails_in_the_database_is_refused_with_its_own_error() {
    let runtime = RuntimeDb::create().await;
    run(
        &runtime.pool,
        &format!(
            "REVOKE SELECT ON _sqlx_migrations FROM {}",
            runtime.runtime_role
        ),
    )
    .await;
    let err = connect_runtime(&runtime_config(&runtime))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with("cannot check the database schema: "),
        "{err}"
    );
    assert!(err.contains("permission denied"), "{err}");
    assert!(err.contains("(checked in schema public,"), "{err}");
    runtime.drop().await;
}
