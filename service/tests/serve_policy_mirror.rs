//! The server's startup mirror (S8 of
//! `docs/proposals/mirror-revision-rule.md`, sections 3 and 4): after the
//! start checks and the listener's bind, and before the listener serves,
//! the server writes `SKYOAUTH_SINGLE_ACTOR_MODE` and the audit sink's
//! digest into the instance security policy row, as the runtime role,
//! creating the row when there is none. A mirror that fails or cannot
//! finish refuses the start (exit 1, no listening line, no secret in the
//! output); a stop signal while it waits exits 0 without listening. An
//! invalid `SKYOAUTH_SINGLE_ACTOR_MODE` or `SKYOAUTH_ADDR` refuses the
//! start before the server connects, naming the variable and not its
//! value; an address that cannot be listened on refuses it before the
//! mirror writes. `SKYOAUTH_SIGNATURE_ALGORITHMS` refuses the same way, and
//! a widening of the row's policy needs the acknowledgement the refused
//! start prints (W1 of `docs/proposals/signature-algorithm-policy.md`).
//! The start's counts of the flagged and blocked keys, and its lockout
//! WARN when the blocked keys leave no `security_admin` who can sign in,
//! log only: a count or check that fails is a WARN, never a refusal.
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` with `CREATEROLE`
//! (see `common/mod.rs`); each creates and drops its own database and
//! roles.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

#![cfg(unix)]

mod common;
mod runtime_server;

use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use runtime_server::{
    RuntimeDb, Server, all_output, server_command, spawn_until_listening, without_sink_alert,
};
use skyoauth_service::persistence::PgPool;
use sqlx::AssertSqlSafe;

/// How long a refused start may take: the database steps are local.
const EXIT_DEADLINE: Duration = Duration::from_secs(60);

fn sigterm(pid: u32) {
    let status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success());
}

/// The policy row's `single_actor_mode`, sink digest and revision, if
/// there is a row.
async fn row(pool: &PgPool) -> Option<(bool, Option<Vec<u8>>, i64)> {
    sqlx::query_as(
        "SELECT single_actor_mode, audit_sink_config_digest, revision \
         FROM instance_security_policy",
    )
    .fetch_optional(pool)
    .await
    .unwrap()
}

/// The actions of the policy row's events, in sequence order.
async fn policy_events(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT action FROM audit_event WHERE action LIKE 'instance_security_policy.%' \
         ORDER BY sequence",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The whole audit history: the number of events and the last sequence.
async fn history(pool: &PgPool) -> (i64, Option<i64>) {
    sqlx::query_as("SELECT count(*), max(sequence) FROM audit_event")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Stops a server that listens and returns its whole output.
fn stop(mut server: Server, lines: &str) -> String {
    sigterm(server.id());
    let output = server.wait_with_output_within(Duration::from_secs(30));
    let mut text = lines.to_owned();
    text.push_str(&all_output(&output));
    assert_eq!(output.status.code(), Some(0), "{text}");
    text
}

/// Runs `command` to its exit within [`EXIT_DEADLINE`] and returns its exit
/// code and output.
fn run_to_exit(mut command: Command) -> (Option<i32>, String) {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut server = Server::spawn(command);
    let output = server.wait_with_output_within(EXIT_DEADLINE);
    (output.status.code(), all_output(&output))
}

/// The mirror commits before the listener serves: the row is there when the
/// `listening` line is. A restart with `SKYOAUTH_SINGLE_ACTOR_MODE=true`
/// changes it at the same revision, with one `mirror` event and one WARN
/// naming the column; a restart with the same configuration writes nothing
/// and says the row matches.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_mirror_commits_before_the_server_listens_and_logs_each_start() {
    let runtime = RuntimeDb::create().await;
    let (server, lines) = spawn_until_listening(server_command(Some(&runtime.url)));
    assert_eq!(row(&runtime.pool).await, Some((false, None, 1)));
    assert!(
        lines.contains("instance security policy row created from the deployment configuration"),
        "{lines}"
    );
    let first = lines.find("row created").unwrap();
    assert!(
        lines.find("start checks passed").unwrap() < first,
        "{lines}"
    );
    assert!(first < lines.find("listening").unwrap(), "{lines}");
    let text = stop(server, &lines);
    assert!(!without_sink_alert(&text).contains("WARN"), "{text}");

    let mut command = server_command(Some(&runtime.url));
    command.env("SKYOAUTH_SINGLE_ACTOR_MODE", "true");
    let (server, lines) = spawn_until_listening(command);
    assert_eq!(row(&runtime.pool).await, Some((true, None, 1)));
    let changed = lines
        .lines()
        .find(|line| line.contains("alert=\"policy_mirror.changed\""))
        .unwrap_or_else(|| panic!("no WARN: {lines}"));
    assert!(changed.contains(" WARN "), "{changed}");
    assert!(changed.contains("columns=single_actor_mode "), "{changed}");
    assert!(changed.contains("revision=1"), "{changed}");
    stop(server, &lines);

    let mut command = server_command(Some(&runtime.url));
    command.env("SKYOAUTH_SINGLE_ACTOR_MODE", "true");
    let (server, lines) = spawn_until_listening(command);
    assert!(
        lines.contains("instance security policy row matches the deployment configuration"),
        "{lines}"
    );
    let text = stop(server, &lines);
    assert!(!text.contains("policy_mirror.changed"), "{text}");
    assert_eq!(row(&runtime.pool).await, Some((true, None, 1)));
    assert_eq!(
        policy_events(&runtime.pool).await,
        [
            "instance_security_policy.create",
            "instance_security_policy.mirror"
        ]
    );
    runtime.drop().await;
}

/// `SKYOAUTH_SINGLE_ACTOR_MODE` is exactly `true` or `false`: any other
/// value refuses the start with exit 1, naming the variable and not the
/// value, before the server connects, so no row is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_invalid_single_actor_mode_refuses_the_start_without_echoing_it() {
    let runtime = RuntimeDb::create().await;
    for value in ["TRUE", "1", "yes", "value-3e9f"] {
        let mut command = server_command(Some(&runtime.url));
        command.env("SKYOAUTH_SINGLE_ACTOR_MODE", value);
        let (code, text) = run_to_exit(command);
        assert_eq!(code, Some(1), "{text}");
        assert!(
            text.contains("SKYOAUTH_SINGLE_ACTOR_MODE must be true or false (lowercase)"),
            "{text}"
        );
        assert!(!text.contains(&format!("\"{value}\"")), "{text}");
        assert!(!text.contains("value-3e9f"), "{text}");
        assert!(!text.contains("connecting"), "{text}");
        assert!(!text.contains("listening"), "{text}");
    }
    assert_eq!(row(&runtime.pool).await, None);
    runtime.drop().await;
}

/// A start that cannot listen writes nothing: the server binds its
/// listener after the start checks and before the mirror, so an address
/// another socket holds refuses the start (exit 1, no `listening` line, no
/// line of the mirror) although the configuration differs from the row
/// (`SKYOAUTH_SINGLE_ACTOR_MODE=true` against a row that holds `false`):
/// the row and the audit history are as they were. A crash-looping
/// replica so never re-applies its configuration.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_start_on_an_occupied_address_refuses_before_the_mirror_writes() {
    let runtime = RuntimeDb::create().await;
    let (server, lines) = spawn_until_listening(server_command(Some(&runtime.url)));
    stop(server, &lines);
    let before = (row(&runtime.pool).await, history(&runtime.pool).await);
    assert_eq!(before.0, Some((false, None, 1)));

    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut command = server_command(Some(&runtime.url));
    command
        .env("SKYOAUTH_ADDR", occupied.local_addr().unwrap().to_string())
        .env("SKYOAUTH_SINGLE_ACTOR_MODE", "true");
    let (code, text) = run_to_exit(command);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("start checks passed"), "{text}");
    assert!(
        text.contains("the server refuses to start: it cannot listen on SKYOAUTH_ADDR"),
        "{text}"
    );
    assert!(!text.contains("listening"), "{text}");
    assert!(!text.contains("instance security policy row"), "{text}");
    assert!(!text.contains("policy_mirror.changed"), "{text}");
    assert_eq!(
        (row(&runtime.pool).await, history(&runtime.pool).await),
        before
    );
    drop(occupied);
    runtime.drop().await;
}

/// `SKYOAUTH_ADDR` is read with the rest of the configuration, before the
/// server connects: an address that does not parse refuses the start with
/// exit 1, naming the variable, and the row and the audit history are as
/// they were although the configuration differs from the row.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_invalid_listen_address_refuses_the_start_before_it_connects() {
    let runtime = RuntimeDb::create().await;
    let (server, lines) = spawn_until_listening(server_command(Some(&runtime.url)));
    stop(server, &lines);
    let before = (row(&runtime.pool).await, history(&runtime.pool).await);

    let mut command = server_command(Some(&runtime.url));
    command
        .env("SKYOAUTH_ADDR", "not-an-address")
        .env("SKYOAUTH_SINGLE_ACTOR_MODE", "true");
    let (code, text) = run_to_exit(command);
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("SKYOAUTH_ADDR is not an address to listen on"),
        "{text}"
    );
    assert!(!text.contains("connecting"), "{text}");
    assert!(!text.contains("listening"), "{text}");
    assert!(!text.contains("instance security policy row"), "{text}");
    assert_eq!(
        (row(&runtime.pool).await, history(&runtime.pool).await),
        before
    );
    runtime.drop().await;
}

/// A `SKYOAUTH_ADDR` that is not UTF-8 is refused, not replaced by the
/// default address nor read lossily: the start exits 1 before it connects,
/// naming the variable and not its value, and the row and the audit history
/// are as they were although the configuration differs from the row.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_listen_address_that_is_not_utf8_refuses_the_start_before_it_connects() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt as _};

    let runtime = RuntimeDb::create().await;
    let (server, lines) = spawn_until_listening(server_command(Some(&runtime.url)));
    stop(server, &lines);
    let before = (row(&runtime.pool).await, history(&runtime.pool).await);

    let mut command = server_command(Some(&runtime.url));
    command
        .env(
            "SKYOAUTH_ADDR",
            OsStr::from_bytes(b"127.0.0.1:0\xffvalue-5c1d"),
        )
        .env("SKYOAUTH_SINGLE_ACTOR_MODE", "true");
    let (code, text) = run_to_exit(command);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("SKYOAUTH_ADDR is not UTF-8"), "{text}");
    assert!(!text.contains("value-5c1d"), "{text}");
    assert!(!text.contains("127.0.0.1:0"), "{text}");
    assert!(!text.contains("connecting"), "{text}");
    assert!(!text.contains("listening"), "{text}");
    assert!(!text.contains("instance security policy row"), "{text}");
    assert_eq!(
        (row(&runtime.pool).await, history(&runtime.pool).await),
        before
    );
    runtime.drop().await;
}

/// A mirror that cannot take the policy row's lock within its bound (here
/// a transaction of this test holds the row `FOR UPDATE`, and the acquire
/// timeout, which bounds each of the mirror's statements, is one second)
/// refuses the start: exit 1, no `listening` line, nothing of the URL in
/// the output, and the row as it was.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_mirror_that_cannot_lock_the_row_refuses_the_start() {
    let runtime = RuntimeDb::create().await;
    let (server, lines) = spawn_until_listening(server_command(Some(&runtime.url)));
    stop(server, &lines);
    let mut holder = runtime.pool.acquire().await.unwrap();
    sqlx::raw_sql("BEGIN; SELECT FROM instance_security_policy FOR UPDATE")
        .execute(&mut *holder)
        .await
        .unwrap();

    let mut command = server_command(Some(&runtime.url));
    command
        .env("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "1")
        .env("SKYOAUTH_SINGLE_ACTOR_MODE", "true");
    let started = Instant::now();
    let (code, text) = run_to_exit(command);
    assert_eq!(code, Some(1), "{text}");
    assert!(started.elapsed() < Duration::from_secs(30), "{text}");
    assert!(text.contains("start checks passed"), "{text}");
    assert!(
        text.contains(
            "the server refuses to start: the instance security policy row could not be \
             brought in line with the deployment configuration"
        ),
        "{text}"
    );
    // The statement's own bound ended the wait: `statement_timeout`
    // (SQLSTATE 57014), not the bound on the whole mirror ("did not finish
    // within twice ..."). `lock_timeout` is set to the same value, but its
    // clock starts when the wait does, after the statement's, so at equal
    // values the statement's fires first (55P03 is not seen).
    assert!(text.contains("(SQLSTATE 57014)"), "{text}");
    assert!(!text.contains("55P03"), "{text}");
    assert!(!text.contains("did not finish"), "{text}");
    assert!(!text.contains("listening"), "{text}");
    assert!(!text.contains(&runtime.password), "{text}");
    assert!(!text.contains(&runtime.url), "{text}");
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *holder)
        .await
        .unwrap();
    drop(holder);
    assert_eq!(row(&runtime.pool).await, Some((false, None, 1)));
    runtime.drop().await;
}

/// A stop signal while the mirror waits for the policy row's lock stops the
/// server at once, exit 0, without listening, and the row is as it was.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_stop_signal_during_the_mirror_exits_without_listening() {
    let runtime = RuntimeDb::create().await;
    let (server, lines) = spawn_until_listening(server_command(Some(&runtime.url)));
    stop(server, &lines);
    let mut holder = runtime.pool.acquire().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *holder)
        .await
        .unwrap();
    sqlx::raw_sql("BEGIN; SELECT FROM instance_security_policy FOR UPDATE")
        .execute(&mut *holder)
        .await
        .unwrap();

    let mut command = server_command(Some(&runtime.url));
    command
        .env("SKYOAUTH_SINGLE_ACTOR_MODE", "true")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut server = Server::spawn(command);
    let start = Instant::now();
    loop {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))",
        )
        .bind(holder_pid)
        .fetch_one(&runtime.pool)
        .await
        .unwrap();
        if blocked {
            break;
        }
        assert!(
            server.try_wait().unwrap().is_none(),
            "the server exited before the mirror waited"
        );
        assert!(start.elapsed() < EXIT_DEADLINE, "the mirror never waited");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let signalled = Instant::now();
    sigterm(server.id());
    let output = server.wait_with_output_within(Duration::from_secs(10));
    let text = all_output(&output);
    assert!(
        signalled.elapsed() < Duration::from_secs(5),
        "the server took {:?} to stop: {text}",
        signalled.elapsed()
    );
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(
        text.contains("stop signal received during the policy mirror; not serving"),
        "{text}"
    );
    assert!(!text.contains("listening"), "{text}");
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *holder)
        .await
        .unwrap();
    drop(holder);
    assert_eq!(row(&runtime.pool).await, Some((false, None, 1)));
    runtime.drop().await;
}

/// The canonical text with `p256` refused, every other key allowed.
const NO_P256: &str =
    "ed25519=allowed,p256=refused,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";
/// Every key allowed.
const ALL_ALLOWED: &str =
    "ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";

/// The row's `signature_algorithm_policy`, if there is a row.
async fn algorithms(pool: &PgPool) -> Option<String> {
    sqlx::query_scalar("SELECT signature_algorithm_policy FROM instance_security_policy")
        .fetch_optional(pool)
        .await
        .unwrap()
}

/// The first output line with `alert="<alert>"`.
#[track_caller]
fn alert_line<'a>(lines: &'a str, alert: &str) -> &'a str {
    let tag = format!("alert=\"{alert}\"");
    lines
        .lines()
        .find(|line| line.contains(&tag))
        .unwrap_or_else(|| panic!("no {alert} line: {lines}"))
}

/// A start over a row with keys this release does not know warns once,
/// naming them, and keeps the row.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_start_warns_of_the_unknown_algorithm_keys_of_the_row() {
    let runtime = RuntimeDb::create().await;
    let (server, lines) = spawn_until_listening(server_command(Some(&runtime.url)));
    let text = stop(server, &lines);
    assert!(!text.contains("signature_algorithm.unknown_keys"), "{text}");

    let stored = format!("a1=blocked,{ALL_ALLOWED},x448=refused");
    sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
        .bind(&stored)
        .execute(&runtime.pool)
        .await
        .unwrap();
    let (server, lines) = spawn_until_listening(server_command(Some(&runtime.url)));
    let unknown = alert_line(&lines, "signature_algorithm.unknown_keys");
    assert!(unknown.contains(" WARN "), "{unknown}");
    assert!(unknown.ends_with("keys=a1,x448"), "{unknown}");
    stop(server, &lines);
    assert_eq!(algorithms(&runtime.pool).await, Some(stored));
}

/// `SKYOAUTH_SIGNATURE_ALGORITHMS` with an unknown key or state, a repeated
/// key, white space or any other syntax, or one that leaves nothing usable,
/// refuses the start with exit 1 before the server connects, naming the
/// variable and not the value, so no row is written; `flagged` counts as
/// usable, and `blocked` as `refused` (slice 4).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_invalid_signature_algorithm_policy_refuses_the_start_without_echoing_it() {
    let runtime = RuntimeDb::create().await;
    for (value, reason) in [
        ("p256=block", "names an unknown state"),
        ("p256=refused,p256=refused", "names a key more than once"),
        ("p256=refused,P256=refused", "in lowercase ASCII only"),
        ("p256 = refused", "is not a comma-separated list"),
        ("es256=refused", "names an unknown key"),
        ("value-3e9f", "is not a comma-separated list"),
        ("ed25519=refused,p256=refused", "leaves nothing usable"),
        ("ed25519=blocked,p256=refused", "leaves nothing usable"),
        ("ed25519=blocked,p256=blocked", "leaves nothing usable"),
        (
            "ed25519=refused,p256=refused,p384=refused,p521=refused,rsa=refused,rsa2048=refused",
            "refuses every key",
        ),
        (
            "ed25519=blocked,p256=refused,p384=blocked,p521=refused,rsa=blocked,rsa2048=refused",
            "refuses every key",
        ),
    ] {
        let mut command = server_command(Some(&runtime.url));
        command.env("SKYOAUTH_SIGNATURE_ALGORITHMS", value);
        let (code, text) = run_to_exit(command);
        assert_eq!(code, Some(1), "{value}: {text}");
        assert!(text.contains("SKYOAUTH_SIGNATURE_ALGORITHMS "), "{text}");
        assert!(text.contains(reason), "{value}: {text}");
        assert!(!text.contains(value), "{text}");
        assert!(!text.contains("value-3e9f"), "{text}");
        assert!(!text.contains("connecting"), "{text}");
    }
    assert_eq!(algorithms(&runtime.pool).await, None);
    let usable =
        "ed25519=refused,p256=flagged,p384=refused,p521=refused,rsa=refused,rsa2048=refused";
    let mut command = server_command(Some(&runtime.url));
    command.env("SKYOAUTH_SIGNATURE_ALGORITHMS", usable);
    let (server, lines) = spawn_until_listening(command);
    stop(server, &lines);
    assert_eq!(algorithms(&runtime.pool).await.as_deref(), Some(usable));
    runtime.drop().await;
}

/// A start that widens the row's policy without the acknowledgement is
/// refused (exit 1, nothing written) and prints the acknowledgement that
/// would pass; with another value set it is refused too, after a WARN that
/// the value did not match, which never shows it; with the right one the
/// start applies the widening and logs a WARN that
/// it matched; while the variable stays set each later start logs a WARN
/// that it was ignored. A flagged key logs one WARN with its count, and an
/// `ed25519` that is not allowed the recovery key's exemption, all before
/// the server listens.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_widening_start_needs_the_acknowledgement_it_prints() {
    let runtime = RuntimeDb::create().await;
    let mut command = server_command(Some(&runtime.url));
    command.env("SKYOAUTH_SIGNATURE_ALGORITHMS", "p256=refused");
    let (server, lines) = spawn_until_listening(command);
    let text = stop(server, &lines);
    assert!(
        text.contains(&format!("signature_algorithms={NO_P256}")),
        "{text}"
    );
    assert!(!text.contains("signature_algorithm."), "{text}");
    assert_eq!(algorithms(&runtime.pool).await.as_deref(), Some(NO_P256));
    let before = history(&runtime.pool).await;

    let acknowledgement = format!("initial;{NO_P256};{ALL_ALLOWED}");
    let (code, text) = run_to_exit(server_command(Some(&runtime.url)));
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains(
            "SKYOAUTH_SIGNATURE_ALGORITHMS widens p256 against the row, where refused or \
             blocked, and SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING does not acknowledge \
             this change"
        ),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "set SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING to exactly {acknowledgement}"
        )),
        "{text}"
    );
    assert!(!text.contains("listening"), "{text}");
    assert!(
        !text.contains("signature_algorithm.widening_acknowledged"),
        "{text}"
    );
    assert_eq!(history(&runtime.pool).await, before);
    assert_eq!(algorithms(&runtime.pool).await.as_deref(), Some(NO_P256));

    // A stale or mistyped value: refused the same way, after a WARN that
    // it did not match, which never shows it.
    let mut command = server_command(Some(&runtime.url));
    command.env(
        "SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING",
        "initial;value-7c1d",
    );
    let (code, text) = run_to_exit(command);
    assert_eq!(code, Some(1), "{text}");
    let unmatched = alert_line(&text, "signature_algorithm.widening_acknowledged");
    assert!(unmatched.contains(" WARN "), "{unmatched}");
    assert!(
        unmatched.contains("does not match the widening this start needs"),
        "{unmatched}"
    );
    assert!(
        unmatched.contains(&format!("signature_algorithms={ALL_ALLOWED}")),
        "{unmatched}"
    );
    assert!(
        text.contains(&format!(
            "set SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING to exactly {acknowledgement}"
        )),
        "{text}"
    );
    assert!(!text.contains("value-7c1d"), "{text}");
    assert!(!text.contains("listening"), "{text}");
    assert_eq!(history(&runtime.pool).await, before);
    assert_eq!(algorithms(&runtime.pool).await.as_deref(), Some(NO_P256));

    let mut command = server_command(Some(&runtime.url));
    command.env(
        "SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING",
        &acknowledgement,
    );
    let (server, lines) = spawn_until_listening(command);
    let matched = alert_line(&lines, "signature_algorithm.widening_acknowledged");
    assert!(matched.contains(" WARN "), "{matched}");
    assert!(matched.contains("matched the widening"), "{matched}");
    let changed = alert_line(&lines, "policy_mirror.changed");
    assert!(
        changed.contains("columns=signature_algorithm_policy "),
        "{changed}"
    );
    assert!(
        changed.contains(&format!("signature_algorithms_from={NO_P256} ")),
        "{changed}"
    );
    stop(server, &lines);
    assert_eq!(
        algorithms(&runtime.pool).await.as_deref(),
        Some(ALL_ALLOWED)
    );

    // Still set, with flagged keys and ed25519 not allowed: ignored.
    let mut command = server_command(Some(&runtime.url));
    command
        .env(
            "SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING",
            &acknowledgement,
        )
        .env(
            "SKYOAUTH_SIGNATURE_ALGORITHMS",
            "ed25519=flagged,rsa=flagged",
        );
    let (server, lines) = spawn_until_listening(command);
    let ignored = alert_line(&lines, "signature_algorithm.widening_acknowledged");
    assert!(ignored.contains("it was ignored"), "{ignored}");
    let exempt = alert_line(&lines, "signature_algorithm.recovery_key_exempt");
    assert!(exempt.contains(" WARN "), "{exempt}");
    assert!(exempt.contains("ed25519=flagged"), "{exempt}");
    let flagged: Vec<&str> = lines
        .lines()
        .filter(|line| line.contains("alert=\"signature_algorithm.flagged\""))
        .collect();
    assert_eq!(flagged.len(), 2, "{lines}");
    assert!(
        flagged[0].contains("key=ed25519 keyset_versions=0"),
        "{lines}"
    );
    assert!(flagged[1].contains("key=rsa keyset_versions=0"), "{lines}");
    let listening = lines.find("listening").unwrap();
    assert!(lines.find(flagged[1]).unwrap() < listening, "{lines}");
    stop(server, &lines);
    assert_eq!(
        policy_events(&runtime.pool).await,
        [
            "instance_security_policy.create",
            "instance_security_policy.change_algorithms",
            "instance_security_policy.change_algorithms"
        ]
    );
    runtime.drop().await;
}

/// Slice 4 of the signature algorithm policy at the start: a move from
/// `refused` into `blocked` is a narrowing, applied without the
/// acknowledgement, and the start logs, before it listens, one WARN
/// `signature_algorithm.blocked` per blocked key with the counts of the
/// enabled keyset versions, operator credentials and checkers on it (a
/// disabled credential and one on another key are not counted). Leaving
/// `blocked`, even for `refused`, widens: refused with exit 1 and nothing
/// written, printing the acknowledgement; with it, the start applies the
/// change.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_blocked_key_is_counted_at_the_start_and_leaving_it_needs_the_acknowledgement() {
    const REFUSED: &str =
        "ed25519=refused,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";
    const BLOCKED: &str =
        "ed25519=blocked,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";
    let runtime = RuntimeDb::create().await;
    sqlx::raw_sql(
        "INSERT INTO admin_identity (id, status, created_at) \
           VALUES ('adm_a', 'enabled', timestamptz 'epoch' + interval '1790000000 seconds'); \
         INSERT INTO admin_credential \
           (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) VALUES \
           ('crd_a', 'adm_a', 'spki-sha256:a', 'ed25519', 'deployment/operator-ca', 'enabled'), \
           ('crd_b', 'adm_a', 'spki-sha256:b', 'ed25519', 'deployment/operator-ca', 'disabled'), \
           ('crd_c', 'adm_a', 'spki-sha256:c', 'p256', 'deployment/operator-ca', 'enabled');",
    )
    .execute(&runtime.pool)
    .await
    .unwrap();
    for (policy, stored) in [("ed25519=refused", REFUSED), ("ed25519=blocked", BLOCKED)] {
        let mut command = server_command(Some(&runtime.url));
        command.env("SKYOAUTH_SIGNATURE_ALGORITHMS", policy);
        let (server, lines) = spawn_until_listening(command);
        let text = stop(server, &lines);
        assert_eq!(
            algorithms(&runtime.pool).await.as_deref(),
            Some(stored),
            "{text}"
        );
        let blocked: Vec<&str> = lines
            .lines()
            .filter(|line| line.contains("alert=\"signature_algorithm.blocked\""))
            .collect();
        if stored == REFUSED {
            assert_eq!(blocked, Vec::<&str>::new(), "{lines}");
        } else {
            assert_eq!(blocked.len(), 1, "{lines}");
            assert!(blocked[0].contains(" WARN "), "{lines}");
            assert!(
                blocked[0].contains(
                    "surface=\"start\" key=ed25519 keyset_versions=0 admin_credentials=1 \
                     checkers=0"
                ),
                "{lines}"
            );
            let listening = lines.find("listening").unwrap();
            assert!(lines.find(blocked[0]).unwrap() < listening, "{lines}");
        }
    }
    let before = history(&runtime.pool).await;

    let mut command = server_command(Some(&runtime.url));
    command.env("SKYOAUTH_SIGNATURE_ALGORITHMS", "ed25519=refused");
    let (code, text) = run_to_exit(command);
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains(
            "SKYOAUTH_SIGNATURE_ALGORITHMS widens ed25519 against the row, where refused or \
             blocked"
        ),
        "{text}"
    );
    let marker = "set SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING to exactly ";
    let acknowledgement = text[text.find(marker).unwrap() + marker.len()..]
        .split(|c: char| c.is_whitespace() || c == '"')
        .next()
        .unwrap()
        .to_owned();
    assert!(
        acknowledgement.ends_with(&format!(";{BLOCKED};{REFUSED}")),
        "{acknowledgement}"
    );
    assert!(!text.contains("listening"), "{text}");
    assert_eq!(history(&runtime.pool).await, before);
    assert_eq!(algorithms(&runtime.pool).await.as_deref(), Some(BLOCKED));

    let mut command = server_command(Some(&runtime.url));
    command
        .env("SKYOAUTH_SIGNATURE_ALGORITHMS", "ed25519=refused")
        .env(
            "SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING",
            &acknowledgement,
        );
    let (server, lines) = spawn_until_listening(command);
    let matched = alert_line(&lines, "signature_algorithm.widening_acknowledged");
    assert!(matched.contains("matched the widening"), "{matched}");
    stop(server, &lines);
    assert_eq!(algorithms(&runtime.pool).await.as_deref(), Some(REFUSED));
    runtime.drop().await;
}

/// The output lines of a start with `alert="signature_algorithm.security_admin_lockout"`.
fn lockout_lines(lines: &str) -> Vec<&str> {
    lines
        .lines()
        .filter(|line| line.contains("alert=\"signature_algorithm.security_admin_lockout\""))
        .collect()
}

/// Closes bootstrap as the bootstrap would, as the owner: the recovery
/// state row with its first key, for the policy row's instance.
async fn close_bootstrap(pool: &PgPool) {
    sqlx::raw_sql(
        "INSERT INTO recovery_key_history (epoch, recovery_key_algorithm, recovery_public_key) \
           VALUES (1, 'ed25519', \
           '\\xc050c5637a44fa8629fff3cccce2300cb362a63d99d95fc54145266f4332445a'); \
         INSERT INTO recovery_state (instance_id, bootstrap_closed, recovery_key_algorithm, \
           recovery_public_key, recovery_key_epoch) \
           SELECT instance_id, true, 'ed25519', \
           '\\xc050c5637a44fa8629fff3cccce2300cb362a63d99d95fc54145266f4332445a', 1 \
           FROM instance_security_policy",
    )
    .execute(pool)
    .await
    .unwrap();
}

/// The words of the start's lockout WARN: the lockout, the restore, and
/// the start that unblocks with its condition.
const LOCKOUT_WORDS: [&str; 4] = [
    "SKYOAUTH_SIGNATURE_ALGORITHMS leaves no active security_admin with an enabled credential \
     on a key that is not blocked: no security_admin can sign in to the admin API",
    "A recovery restore with a replacement key on an allowed algorithm ends this",
    "A start whose SKYOAUTH_SIGNATURE_ALGORITHMS moves a key out of blocked, with the \
     SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING that start prints, ends it only if an \
     active security_admin still has an enabled credential on that key",
    "with none, the restore is the only way out",
];

/// Slice 4 at the start: when the blocked keys leave no instance
/// `security_admin` who can sign in (an enabled one with an enabled
/// credential on a key that is not blocked, as the narrowing writes' guard
/// counts) and bootstrap is closed, the start logs, before it listens, one
/// WARN `signature_algorithm.security_admin_lockout` naming the lockout,
/// the restore, and the unblocking start with its condition (an active
/// `security_admin` left on a blocked key), and serves; the same WARN when
/// no `security_admin` is active at all. None while bootstrap is still
/// open, nor once a `security_admin` has an enabled credential on a key
/// that is not blocked (one on a disabled credential does not count). A
/// check that cannot read in time is a WARN of the same alert, not a
/// refusal.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_start_whose_blocked_key_leaves_no_security_admin_warns_of_the_lockout() {
    let runtime = RuntimeDb::create().await;
    let (server, lines) = spawn_until_listening(server_command(Some(&runtime.url)));
    stop(server, &lines);
    sqlx::raw_sql(
        "INSERT INTO admin_identity (id, status) VALUES ('adm_ed', 'enabled'), \
           ('adm_p', 'enabled'); \
         INSERT INTO admin_credential \
           (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) VALUES \
           ('crd_ed', 'adm_ed', 'spki-sha256:e', 'ed25519', 'deployment/operator-ca', \
            'enabled'), \
           ('crd_p_off', 'adm_p', 'spki-sha256:p', 'p256', 'deployment/operator-ca', \
            'disabled'); \
         INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) VALUES \
           ('rb_ed', 'adm_ed', 'security_admin', NULL, 'enabled'), \
           ('rb_p', 'adm_p', 'security_admin', NULL, 'enabled');",
    )
    .execute(&runtime.pool)
    .await
    .unwrap();
    let blocked_start = || {
        let mut command = server_command(Some(&runtime.url));
        command.env("SKYOAUTH_SIGNATURE_ALGORITHMS", "ed25519=blocked");
        command
    };

    // Bootstrap still open: no lockout, although no one could sign in.
    let (server, lines) = spawn_until_listening(blocked_start());
    let text = stop(server, &lines);
    assert!(
        text.contains("alert=\"signature_algorithm.blocked\""),
        "{text}"
    );
    assert_eq!(lockout_lines(&text), Vec::<&str>::new(), "{text}");

    // Bootstrap closed, adm_p's p256 credential disabled: locked out.
    close_bootstrap(&runtime.pool).await;
    let (server, lines) = spawn_until_listening(blocked_start());
    let text = stop(server, &lines);
    let lockout = lockout_lines(&text);
    assert_eq!(lockout.len(), 1, "{text}");
    assert!(lockout[0].contains(" WARN "), "{text}");
    assert!(
        lockout[0].contains("surface=\"start\" blocked_keys=ed25519"),
        "{text}"
    );
    for words in LOCKOUT_WORDS {
        assert!(lockout[0].contains(words), "{words}: {text}");
    }
    let listening = lines.find("listening").unwrap();
    assert!(lines.find(lockout[0]).unwrap() < listening, "{text}");

    // No active security_admin at all (both bindings disabled, as a library
    // write may leave it when none was usable): the same WARN, which names
    // the restore as the only way out then.
    sqlx::raw_sql("UPDATE admin_role_binding SET status = 'disabled', revision = revision + 1")
        .execute(&runtime.pool)
        .await
        .unwrap();
    let (server, lines) = spawn_until_listening(blocked_start());
    let text = stop(server, &lines);
    let lockout = lockout_lines(&text);
    assert_eq!(lockout.len(), 1, "{text}");
    for words in LOCKOUT_WORDS {
        assert!(lockout[0].contains(words), "{words}: {text}");
    }
    sqlx::raw_sql("UPDATE admin_role_binding SET status = 'enabled', revision = revision + 1")
        .execute(&runtime.pool)
        .await
        .unwrap();

    // A security_admin with an enabled p256 credential: no lockout.
    sqlx::raw_sql(
        "INSERT INTO admin_credential \
           (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) VALUES \
           ('crd_p', 'adm_p', 'spki-sha256:q', 'p256', 'deployment/operator-ca', 'enabled')",
    )
    .execute(&runtime.pool)
    .await
    .unwrap();
    let (server, lines) = spawn_until_listening(blocked_start());
    let text = stop(server, &lines);
    assert!(
        text.contains("alert=\"signature_algorithm.blocked\""),
        "{text}"
    );
    assert_eq!(lockout_lines(&text), Vec::<&str>::new(), "{text}");

    // A check that cannot read the bindings in time: a WARN, and it serves.
    let mut holder = runtime.pool.acquire().await.unwrap();
    sqlx::raw_sql("BEGIN; LOCK TABLE admin_role_binding IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *holder)
        .await
        .unwrap();
    let mut command = blocked_start();
    command.env("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "1");
    let (server, lines) = spawn_until_listening(command);
    let text = stop(server, &lines);
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *holder)
        .await
        .unwrap();
    drop(holder);
    let lockout = lockout_lines(&lines);
    assert_eq!(lockout.len(), 1, "{text}");
    assert!(lockout[0].contains(" WARN "), "{text}");
    assert!(
        lockout[0].contains(
            "whether a security_admin can still sign in under the blocked keys could not be \
             checked"
        ) || lockout[0].contains(
            "whether a security_admin can still sign in under the blocked keys was not checked \
             within twice"
        ),
        "{text}"
    );
    assert!(!lockout[0].contains("recovery restore"), "{text}");
    runtime.drop().await;
}

/// The RFC 7517 appendix A.1 P-256 key's coordinates.
const P256_X: &str = "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4";
const P256_Y: &str = "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM";

/// A stored keyset version longer than the stored-set limit
/// (`MAX_STORED_BYTES`, 256 KiB), seeded with plain SQL, is counted as
/// unreadable by the start's count of the keyset versions on a flagged
/// key, without being fetched: a WARN, never a refusal. The server logs the
/// readable version on its key and the unreadable one apart, both before
/// it listens, and serves. Under a policy with a flagged and a blocked key
/// the unreadable version is one WARN under each key's alert.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_oversized_stored_keyset_is_a_warn_of_the_flagged_count_not_a_refusal() {
    let runtime = RuntimeDb::create().await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        r#"INSERT INTO tenant (id, name, secret_namespace, status)
               VALUES ('ten_a', 'a', 'ns_a', 'enabled');
           INSERT INTO trust_keyset (id, tenant_id, name, status)
               VALUES ('ks_1', 'ten_a', 'partner', 'enabled');
           INSERT INTO trust_keyset_version (id, tenant_id, keyset_id, public_jwks,
               fingerprint, effective_at, expires_at, status, provenance)
               VALUES ('kv_p256', 'ten_a', 'ks_1',
                   '{{"keys": [{{"kty": "EC", "kid": "a", "crv": "P-256",
                     "x": "{P256_X}", "y": "{P256_Y}"}}]}}',
                   'sha256:01', '2026-01-01Z', NULL, 'enabled', '{{"uploaded_by": "adm_1"}}');
           INSERT INTO trust_keyset_version (id, tenant_id, keyset_id, public_jwks,
               fingerprint, effective_at, expires_at, status, provenance)
               SELECT 'kv_over', tenant_id, keyset_id,
                   jsonb_set(public_jwks, '{{pad}}', to_jsonb(repeat('x', 300000))),
                   fingerprint, effective_at, expires_at, status, provenance
               FROM trust_keyset_version WHERE id = 'kv_p256';"#
    )))
    .execute(&runtime.pool)
    .await
    .unwrap();

    let mut command = server_command(Some(&runtime.url));
    command.env("SKYOAUTH_SIGNATURE_ALGORITHMS", "p256=flagged");
    let (server, lines) = spawn_until_listening(command);
    let flagged: Vec<&str> = lines
        .lines()
        .filter(|line| line.contains("alert=\"signature_algorithm.flagged\""))
        .collect();
    assert_eq!(flagged.len(), 2, "{lines}");
    assert!(
        flagged.iter().all(|line| line.contains(" WARN ")),
        "{lines}"
    );
    assert!(flagged[0].contains("key=p256 keyset_versions=1"), "{lines}");
    assert!(
        flagged[1].contains("unreadable_keyset_versions=1"),
        "{lines}"
    );
    let listening = lines.find("listening").unwrap();
    assert!(lines.find(flagged[1]).unwrap() < listening, "{lines}");
    stop(server, &lines);

    // A mixed policy: the unreadable version is told under each alert.
    let mut command = server_command(Some(&runtime.url));
    command.env("SKYOAUTH_SIGNATURE_ALGORITHMS", "p256=flagged,rsa=blocked");
    let (server, lines) = spawn_until_listening(command);
    let text = stop(server, &lines);
    for alert in ["signature_algorithm.flagged", "signature_algorithm.blocked"] {
        let unreadable: Vec<&str> = text
            .lines()
            .filter(|line| line.contains(&format!("alert=\"{alert}\"")))
            .filter(|line| line.contains("unreadable_keyset_versions=1"))
            .collect();
        assert_eq!(unreadable.len(), 1, "{alert}: {text}");
    }
    runtime.drop().await;
}

/// Seeds the operator credentials and checkers the start counts on a
/// flagged key by their stored `key_algorithm` (signature-algorithm-policy,
/// slice 1b), as the owner: on `p256` one enabled and one revoked (so
/// disabled) credential, and one enabled and one disabled checker; on
/// `ed25519` one enabled checker and no credential.
async fn seed_identity_keys(pool: &PgPool) {
    sqlx::raw_sql(
        r#"INSERT INTO admin_identity (id, status) VALUES ('adm_count', 'enabled');
           INSERT INTO admin_credential (id, admin_id, public_identity, key_algorithm,
               trust_anchor_ref, status, revoked_at)
               VALUES
               ('crd_p256', 'adm_count', 'spki-sha256:c1', 'p256', 'ops-ca', 'enabled', NULL),
               ('crd_p256_revoked', 'adm_count', 'spki-sha256:c2', 'p256', 'ops-ca',
                'disabled', '2026-01-01Z');
           INSERT INTO resource_server (id, audience, name, allowed_profiles, scopes,
               constraint_versions, status)
               VALUES ('rs_count', 'api-count', 'Count', '["wif"]', '["read"]', '[]', 'enabled');
           INSERT INTO resource_server_checker (id, resource_server_id, public_mtls_identity,
               key_algorithm, status)
               VALUES
               ('chk_p256', 'rs_count', 'spki-sha256:k1', 'p256', 'enabled'),
               ('chk_p256_off', 'rs_count', 'spki-sha256:k2', 'p256', 'disabled'),
               ('chk_ed25519', 'rs_count', 'spki-sha256:k3', 'ed25519', 'enabled');"#,
    )
    .execute(pool)
    .await
    .unwrap();
}

/// The `signature_algorithm.flagged` lines of a start.
fn flagged_lines(lines: &str) -> Vec<&str> {
    lines
        .lines()
        .filter(|line| line.contains("alert=\"signature_algorithm.flagged\""))
        .collect()
}

/// The start's WARN per flagged key carries the enabled operator
/// credentials and enabled checkers on it, read from their stored
/// `key_algorithm`, beside the keyset versions: disabled and revoked rows
/// are left out, and each table is counted apart (no `ed25519` credential,
/// one `ed25519` checker).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_flagged_count_names_the_enabled_credentials_and_checkers_on_each_key() {
    let runtime = RuntimeDb::create().await;
    seed_identity_keys(&runtime.pool).await;
    let mut command = server_command(Some(&runtime.url));
    command.env(
        "SKYOAUTH_SIGNATURE_ALGORITHMS",
        "ed25519=flagged,p256=flagged",
    );
    let (server, lines) = spawn_until_listening(command);
    let flagged = flagged_lines(&lines);
    assert_eq!(flagged.len(), 2, "{lines}");
    assert!(
        flagged.iter().all(|line| line.contains(" WARN ")),
        "{lines}"
    );
    assert!(
        flagged[0].contains("key=ed25519 keyset_versions=0 admin_credentials=0 checkers=1"),
        "{lines}"
    );
    assert!(
        flagged[1].contains("key=p256 keyset_versions=0 admin_credentials=1 checkers=1"),
        "{lines}"
    );
    let listening = lines.find("listening").unwrap();
    assert!(lines.find(flagged[1]).unwrap() < listening, "{lines}");
    stop(server, &lines);
    runtime.drop().await;
}

/// When the keyset versions cannot be counted in time (a transaction of
/// this test holds `trust_keyset_version` `ACCESS EXCLUSIVE`, as in
/// [`a_flagged_count_that_times_out_warns_and_does_not_hold_up_the_stop`]),
/// the WARN per flagged key still carries the identity counts, without a
/// keyset version count.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_timed_out_keyset_count_still_names_the_credentials_and_checkers() {
    let runtime = RuntimeDb::create().await;
    let (server, lines) = spawn_until_listening(server_command(Some(&runtime.url)));
    stop(server, &lines);
    seed_identity_keys(&runtime.pool).await;
    let mut holder = runtime.pool.acquire().await.unwrap();
    sqlx::raw_sql("BEGIN; LOCK TABLE trust_keyset_version IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *holder)
        .await
        .unwrap();

    let mut command = server_command(Some(&runtime.url));
    command
        .env("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "1")
        .env("SKYOAUTH_SIGNATURE_ALGORITHMS", "p256=flagged");
    let (server, lines) = spawn_until_listening(command);
    let text = stop(server, &lines);
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *holder)
        .await
        .unwrap();
    drop(holder);

    let flagged = flagged_lines(&lines);
    assert_eq!(flagged.len(), 2, "{text}");
    assert!(
        flagged[0].contains("the keyset versions on flagged keys could not be counted")
            || flagged[0].contains("the keyset versions on flagged keys were not counted within"),
        "{text}"
    );
    assert!(
        flagged[1].contains("key=p256 admin_credentials=1 checkers=1"),
        "{text}"
    );
    assert!(!flagged[1].contains("keyset_versions="), "{text}");
    let listening = lines.find("listening").unwrap();
    assert!(lines.find(flagged[1]).unwrap() < listening, "{text}");
    runtime.drop().await;
}

/// When both counts run out of time (a transaction of this test holds
/// `trust_keyset_version` and `admin_credential` `ACCESS EXCLUSIVE`, and the
/// acquire timeout is one second) under a policy with a flagged and a
/// blocked key: each count's WARN comes once under each key's alert, the
/// blocked key's WARN still comes, without numbers, the flagged key's does
/// not, and the server listens.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn with_both_counts_timed_out_a_blocked_key_still_warns_under_its_own_alert() {
    let runtime = RuntimeDb::create().await;
    let (server, lines) = spawn_until_listening(server_command(Some(&runtime.url)));
    stop(server, &lines);
    let mut holder = runtime.pool.acquire().await.unwrap();
    sqlx::raw_sql(
        "BEGIN; LOCK TABLE trust_keyset_version, admin_credential IN ACCESS EXCLUSIVE MODE",
    )
    .execute(&mut *holder)
    .await
    .unwrap();

    let mut command = server_command(Some(&runtime.url));
    command
        .env("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "1")
        .env("SKYOAUTH_SIGNATURE_ALGORITHMS", "p256=flagged,rsa=blocked");
    let (server, lines) = spawn_until_listening(command);
    let text = stop(server, &lines);
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *holder)
        .await
        .unwrap();
    drop(holder);

    let failed = |what: &str, words: &str| {
        let could_not = format!("the {what} on {words} could not be counted");
        let not_in_time = format!("the {what} on {words} were not counted within");
        move |line: &&str| line.contains(&could_not) || line.contains(&not_in_time)
    };
    let flagged = flagged_lines(&lines);
    assert_eq!(flagged.len(), 2, "{text}");
    assert_eq!(
        flagged
            .iter()
            .copied()
            .filter(failed("keyset versions", "flagged keys"))
            .count(),
        1,
        "{text}"
    );
    assert_eq!(
        flagged
            .iter()
            .copied()
            .filter(failed("operator credentials and checkers", "flagged keys"))
            .count(),
        1,
        "{text}"
    );
    assert!(!lines.contains("key=p256"), "{text}");
    let blocked: Vec<&str> = lines
        .lines()
        .filter(|line| line.contains("alert=\"signature_algorithm.blocked\""))
        .collect();
    assert_eq!(blocked.len(), 3, "{text}");
    assert!(blocked.iter().all(|line| line.contains(" WARN ")), "{text}");
    assert_eq!(
        blocked
            .iter()
            .copied()
            .filter(failed("keyset versions", "blocked keys"))
            .count(),
        1,
        "{text}"
    );
    assert_eq!(
        blocked
            .iter()
            .copied()
            .filter(failed("operator credentials and checkers", "blocked keys"))
            .count(),
        1,
        "{text}"
    );
    let key = blocked
        .iter()
        .find(|line| line.contains("surface=\"start\" key=rsa"))
        .unwrap_or_else(|| panic!("no blocked key line: {text}"));
    for field in ["keyset_versions=", "admin_credentials=", "checkers="] {
        assert!(!key.contains(field), "{field}: {text}");
    }
    assert!(
        key.contains("SKYOAUTH_SIGNATURE_ALGORITHMS blocks rsa"),
        "{text}"
    );
    let listening = lines.find("listening").unwrap();
    assert!(lines.find(key).unwrap() < listening, "{text}");
    runtime.drop().await;
}

/// The count of the keyset versions on a flagged key logs only: when it
/// cannot read `trust_keyset_version` (a transaction of this test holds it
/// `ACCESS EXCLUSIVE`, and the acquire timeout, which bounds each of the
/// count's statements, is one second) it is a WARN and the server still
/// listens. It leaves nothing behind that waits for the lock: a stop
/// signal while the lock is still held exits 0 at once.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_flagged_count_that_times_out_warns_and_does_not_hold_up_the_stop() {
    let runtime = RuntimeDb::create().await;
    let (server, lines) = spawn_until_listening(server_command(Some(&runtime.url)));
    stop(server, &lines);
    let mut holder = runtime.pool.acquire().await.unwrap();
    sqlx::raw_sql("BEGIN; LOCK TABLE trust_keyset_version IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *holder)
        .await
        .unwrap();

    let mut command = server_command(Some(&runtime.url));
    command
        .env("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "1")
        .env("SKYOAUTH_SIGNATURE_ALGORITHMS", "p256=flagged")
        .stderr(Stdio::piped());
    let started = Instant::now();
    let (mut server, lines) = spawn_until_listening(command);
    let listened = started.elapsed();
    sigterm(server.id());
    let signalled = Instant::now();
    let output = server.wait_with_output_within(Duration::from_secs(20));
    let stopped = signalled.elapsed();
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *holder)
        .await
        .unwrap();
    drop(holder);
    let mut text = lines.clone();
    text.push_str(&all_output(&output));

    let warned = alert_line(&lines, "signature_algorithm.flagged");
    assert!(warned.contains(" WARN "), "{warned}");
    assert!(
        warned.contains("the keyset versions on flagged keys could not be counted")
            || warned.contains("the keyset versions on flagged keys were not counted within"),
        "{warned}"
    );
    assert!(lines.find(warned).unwrap() < lines.find("listening").unwrap());
    assert!(listened < Duration::from_secs(30), "{text}");
    assert!(
        stopped < Duration::from_secs(5),
        "the server took {stopped:?} to stop: {text}"
    );
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(!text.contains(&runtime.password), "{text}");
    runtime.drop().await;
}
