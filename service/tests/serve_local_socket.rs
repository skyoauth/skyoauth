//! The server's deployment-local socket (`docs/proposals/local-socket-binding.md`,
//! slice 1): `serve()` reads `SKYOAUTH_LOCAL_SOCKET` (default
//! `/run/skyoauth/local.sock`) before it connects, binds the socket after
//! the start checks and before the HTTP listener and the policy mirror,
//! serves it only after the mirror and the sink task's start, and removes
//! it at the stop, after its open requests, before the pool closes. A
//! value refused by its form, a socket directory with a group or other
//! write bit (sticky or not) and any bind refusal stop the start (exit 1).
//!
//! The tests speak the wire as raw JSON lines, as `local_transport.rs`
//! does: the service package does not depend on the operator crate. The
//! database tests need `SKYOAUTH_IT_DATABASE_URL` with `CREATEROLE` (see
//! `common/mod.rs`); each creates and drops its own database and roles.
//! The server runs as the test's own UID. One test needs root and a
//! second local user (`SKYOAUTH_IT_PEER_USER`), for a socket directory of
//! another UID ([`a_socket_directory_of_another_uid_refuses_the_start`]):
//! the `ci-root` run gives them (`scripts/ci/root-transport-run.sh`);
//! without them it prints a notice and passes.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

#![cfg(unix)]

mod common;
mod runtime_server;

use std::{
    env,
    ffi::OsStr,
    fs,
    io::{self, Read as _, Write as _},
    os::unix::{
        ffi::OsStrExt as _,
        fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _},
        net::{UnixListener as StdListener, UnixStream as StdStream},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

use common::TestDb;
use ed25519_dalek::{Signer as _, SigningKey};
use runtime_server::{
    RuntimeDb, Server, all_output, login_url, server_command, spawn_until_listening,
    without_sink_alert,
};
use serde_json::{Value, json};
use skyoauth_service::persistence::PgPool;
use sqlx::{Connection as _, PgConnection};

/// The variable of the socket's path.
const SOCKET_VAR: &str = "SKYOAUTH_LOCAL_SOCKET";
/// How long a refused start may take: the database steps are local.
const EXIT_DEADLINE: Duration = Duration::from_secs(60);
/// The client's wait for a reply.
const CLIENT_WAIT: Duration = Duration::from_secs(20);
/// The seed of the bootstrap recovery key, a test key.
const SEED: [u8; 32] = [0x51; 32];
/// The seed of the key a restore rotates to.
const NEW_SEED: [u8; 32] = [0x52; 32];
/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo`.
const ED25519_SPKI_PREFIX: &str = "302a300506032b6570032100";
const ANCHOR: &str = "deployment/operator-ca";
/// The transport's refusal of a path another transport holds
/// (`BindError::InUse`).
const IN_USE: &str = "another process holds or listens on the local socket";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// The hex DER `SubjectPublicKeyInfo` of the operator key numbered `n`, a
/// valid Ed25519 point.
fn spki(n: u8) -> String {
    format!("{ED25519_SPKI_PREFIX}{}", hex(&public_key(&[n; 32])))
}

/// A fresh private directory (mode 0700) under the system's temporary
/// directory, removed when dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = env::temp_dir().join(format!(
            "skyoauth-serve-local-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }

    fn socket(&self) -> PathBuf {
        self.0.join("local.sock")
    }

    /// The names in the directory.
    fn entries(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The process's effective UID: the owner of a file it creates.
fn effective_uid(dir: &Path) -> u32 {
    let probe = dir.join("uid-probe");
    fs::write(&probe, b"").unwrap();
    let uid = fs::metadata(&probe).unwrap().uid();
    fs::remove_file(&probe).unwrap();
    uid
}

/// The server of `url` with its socket at `socket`.
fn command(url: &str, socket: impl AsRef<OsStr>) -> Command {
    let mut command = server_command(Some(url));
    command.env(SOCKET_VAR, socket);
    command
}

fn sigterm(pid: u32) {
    let status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success());
}

/// Stops a server that listens and returns its whole output; it must exit 0.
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

/// Sends `request` as one line to the socket at `path`, closes the write
/// half and returns the reply object.
fn call(path: &Path, request: &Value) -> Value {
    let mut stream = StdStream::connect(path).unwrap();
    stream.set_read_timeout(Some(CLIENT_WAIT)).unwrap();
    stream.set_write_timeout(Some(CLIENT_WAIT)).unwrap();
    let mut line = serde_json::to_vec(request).unwrap();
    line.push(b'\n');
    stream.write_all(&line).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    let body = reply
        .strip_suffix('\n')
        .unwrap_or_else(|| panic!("no newline: {reply:?}"));
    serde_json::from_str(body).unwrap()
}

fn status_request(operation_id: Option<&str>) -> Value {
    json!({
        "op": "status",
        "operation_id": operation_id,
        "credential_spki": null,
        "revoked_after": null,
    })
}

fn bootstrap_request(instance_id: &str, credential: u8) -> Value {
    json!({
        "op": "bootstrap",
        "instance_id": instance_id,
        "credential_spki": spki(credential),
        "trust_anchor_ref": ANCHOR,
        "recovery_key_algorithm": "ed25519",
        "recovery_public_key": hex(&public_key(&SEED)),
    })
}

/// The policy row's `instance_id`, which the mirror created.
async fn policy_instance(pool: &PgPool) -> String {
    sqlx::query_scalar("SELECT instance_id FROM instance_security_policy")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The whole policy row, every column, as JSON text, if there is one.
async fn policy_row(pool: &PgPool) -> Option<String> {
    sqlx::query_scalar("SELECT to_jsonb(p)::text FROM instance_security_policy p")
        .fetch_optional(pool)
        .await
        .unwrap()
}

/// The server's output names `dir`, where its socket was to be, only in the
/// INFO line before the bind: no refusal repeats the path.
fn assert_path_only_in_the_info_line(text: &str, dir: &Path) {
    let dir = dir.display().to_string();
    for line in text.lines().filter(|line| line.contains(&dir)) {
        assert!(
            line.contains(" INFO ") && line.contains("binding the deployment-local socket"),
            "{line}"
        );
    }
}

/// The line of `lines` that contains `text`.
fn line_with<'a>(lines: &'a str, text: &str) -> &'a str {
    lines
        .lines()
        .find(|line| line.contains(text))
        .unwrap_or_else(|| panic!("no line with {text:?}: {lines}"))
}

/// The server binds the path it is given, a socket of its UID with mode
/// 0600, and the INFO line before the bind names it. Through the served
/// socket, as the runtime role: `status` before bootstrap reports the
/// mirror's `instance_id` and nothing else of a state (Q7); a bootstrap
/// that names it commits and adopts the mirror's row, whose columns stay
/// as they were; an issue, a test-key signature of `M`, a preview and a
/// restore follow, and `status` reports the operation restored.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_server_serves_its_socket_as_the_runtime_role() {
    let runtime = RuntimeDb::create().await;
    let dir = TempDir::new();
    let path = dir.socket();
    let (server, lines) = spawn_until_listening(command(&runtime.url, &path));
    let binding = line_with(&lines, "binding the deployment-local socket");
    assert!(binding.contains(" INFO "), "{binding}");
    assert!(
        binding.contains(&format!("path={}", path.display())),
        "{binding}"
    );
    assert!(
        lines.find("start checks passed").unwrap() < lines.find(binding).unwrap(),
        "{lines}"
    );
    let socket = fs::symlink_metadata(&path).unwrap();
    assert!(socket.file_type().is_socket());
    assert_eq!(socket.mode() & 0o7777, 0o600);
    assert_eq!(socket.uid(), effective_uid(&dir.0));
    assert_eq!(dir.entries(), ["local.sock", "local.sock.lock"]);

    let instance = policy_instance(&runtime.pool).await;
    let mirrored = policy_row(&runtime.pool).await;
    let status = call(&path, &status_request(None));
    assert_eq!(status["instance_id"], instance.as_str(), "{status}");
    for member in [
        "recovery_key_epoch",
        "recovery_state_revision",
        "recovery_key_algorithm",
        "recovery_public_key",
        "recovery_key_identity",
        "operation_state",
        "enrolled_state",
    ] {
        assert_eq!(status[member], Value::Null, "{member}: {status}");
    }

    let reply = call(&path, &bootstrap_request(&instance, 1));
    assert_eq!(reply["instance_id"], instance.as_str(), "{reply}");
    assert_eq!(reply["recovery_key_epoch"], 1, "{reply}");
    assert_eq!(policy_row(&runtime.pool).await, mirrored);

    let issued = call(
        &path,
        &json!({
            "op": "issue_challenge",
            "credential_spki": spki(2),
            "trust_anchor_ref": ANCHOR,
            "new_recovery_key_algorithm": "ed25519",
            "new_recovery_public_key": hex(&public_key(&NEW_SEED)),
        }),
    );
    let operation_id = issued["operation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{issued}"))
        .to_owned();
    let challenge = unhex(issued["challenge"].as_str().unwrap());
    let signature = hex(&SigningKey::from_bytes(&SEED).sign(&challenge).to_bytes());
    let response =
        |op: &str| json!({ "op": op, "operation_id": operation_id, "signature": signature });
    let preview = call(&path, &response("preview"));
    assert_eq!(preview["new_recovery_key_epoch"], 2, "{preview}");
    let restored = call(&path, &response("restore"));
    assert_eq!(restored["recovery_key_epoch"], 2, "{restored}");
    assert_eq!(restored["revoked_credential_count"], 1, "{restored}");
    assert_eq!(restored["admin_id"], preview["admin_id"], "{restored}");
    let status = call(&path, &status_request(Some(&operation_id)));
    assert_eq!(status["operation_state"], "restored", "{status}");
    assert_eq!(status["instance_id"], instance.as_str(), "{status}");
    assert_eq!(status["recovery_key_epoch"], 2, "{status}");

    let text = stop(server, &lines);
    assert!(!without_sink_alert(&text).contains(" WARN "), "{text}");
    assert!(!text.contains(&runtime.password), "{text}");
    runtime.drop().await;
}

/// Bootstrap closes for good (T13.4): a second server process on the same
/// database, at the same path after the first stopped, answers a second
/// bootstrap `conflict`, and its `status` reports the first one's state.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn bootstrap_stays_closed_across_a_restart() {
    let runtime = RuntimeDb::create().await;
    let dir = TempDir::new();
    let path = dir.socket();
    let (server, lines) = spawn_until_listening(command(&runtime.url, &path));
    let instance = policy_instance(&runtime.pool).await;
    let reply = call(&path, &bootstrap_request(&instance, 1));
    assert_eq!(reply["recovery_key_epoch"], 1, "{reply}");
    stop(server, &lines);

    let (server, lines) = spawn_until_listening(command(&runtime.url, &path));
    assert_eq!(
        call(&path, &bootstrap_request(&instance, 3)),
        json!({ "error": "conflict" })
    );
    let status = call(&path, &status_request(None));
    assert_eq!(status["instance_id"], instance.as_str(), "{status}");
    assert_eq!(status["recovery_key_epoch"], 1, "{status}");
    assert_eq!(status["recovery_state_revision"], 1, "{status}");
    stop(server, &lines);
    runtime.drop().await;
}

/// A committed bootstrap and a committed restore each raise one
/// warning-level alert (T13.5), with no key and no signature; a refused
/// request raises none.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_bootstrap_and_a_restore_each_raise_one_alert() {
    let runtime = RuntimeDb::create().await;
    let dir = TempDir::new();
    let path = dir.socket();
    // The alerts follow `listening`, after which `spawn_until_listening`
    // stops reading, so this server writes its log to a file.
    let log = path.with_extension("log");
    let mut logging = command(&runtime.url, &path);
    logging.stdout(fs::File::create(&log).unwrap());
    let mut server = Server::spawn(logging);
    let started = Instant::now();
    while !fs::read_to_string(&log)
        .unwrap()
        .lines()
        .any(|line| line.contains("listening") && !line.contains("admin listener"))
    {
        assert!(server.try_wait().unwrap().is_none(), "the server exited");
        assert!(started.elapsed() < EXIT_DEADLINE, "no listening line");
        std::thread::sleep(Duration::from_millis(20));
    }
    let instance = policy_instance(&runtime.pool).await;
    let reply = call(&path, &bootstrap_request(&instance, 1));
    assert_eq!(reply["recovery_key_epoch"], 1, "{reply}");
    let refused = call(&path, &bootstrap_request(&instance, 3));
    assert_eq!(refused, json!({ "error": "conflict" }));
    let new_key = hex(&public_key(&NEW_SEED));
    let issued = call(
        &path,
        &json!({
            "op": "issue_challenge",
            "credential_spki": spki(2),
            "trust_anchor_ref": ANCHOR,
            "new_recovery_key_algorithm": "ed25519",
            "new_recovery_public_key": new_key,
        }),
    );
    let challenge = unhex(issued["challenge"].as_str().unwrap());
    let signature = hex(&SigningKey::from_bytes(&SEED).sign(&challenge).to_bytes());
    let restored = call(
        &path,
        &json!({
            "op": "restore",
            "operation_id": issued["operation_id"],
            "signature": signature,
        }),
    );
    assert_eq!(restored["recovery_key_epoch"], 2, "{restored}");
    sigterm(server.id());
    let output = server.wait_with_output_within(Duration::from_secs(30));
    assert_eq!(output.status.code(), Some(0));
    let logs = fs::read_to_string(&log).unwrap();
    for alert in ["recovery.bootstrap_completed", "recovery.operator_restored"] {
        let found: Vec<&str> = logs.lines().filter(|line| line.contains(alert)).collect();
        assert_eq!(found.len(), 1, "{alert}: {logs}");
        assert!(found[0].contains(" WARN "), "{logs}");
    }
    for secret in [signature, new_key, hex(&public_key(&SEED))] {
        assert!(!logs.contains(&secret), "{logs}");
    }
    runtime.drop().await;
}

/// How many sessions wait for a lock that the session `holder` holds.
async fn waiting_on(pool: &PgPool, holder: i32) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
    )
    .bind(holder)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// A stop removes the socket (the lock file stays) and exits 0, after the
/// open requests got their normal replies. At the signal, a first `status`
/// holds its database connection, waiting at its barrier on the
/// `recovery_state` row this test locks (released after the signal), and a
/// second is queued behind it on the transport's mutex, not yet holding a
/// connection: both are answered, the second not `auth_unavailable`, so
/// the pool closed only after the socket's task ended.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_stop_removes_the_socket_after_its_open_requests() {
    let runtime = RuntimeDb::create().await;
    let dir = TempDir::new();
    let path = dir.socket();
    let (mut server, lines) = spawn_until_listening(command(&runtime.url, &path));
    let instance = policy_instance(&runtime.pool).await;
    let reply = call(&path, &bootstrap_request(&instance, 1));
    assert_eq!(reply["recovery_key_epoch"], 1, "{reply}");

    let mut holder = PgConnection::connect(&runtime.db.database_url())
        .await
        .unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut holder)
        .await
        .unwrap();
    sqlx::raw_sql("BEGIN; SELECT FROM recovery_state FOR UPDATE")
        .execute(&mut holder)
        .await
        .unwrap();
    let first = {
        let path = path.clone();
        std::thread::spawn(move || call(&path, &status_request(None)))
    };
    let start = Instant::now();
    while waiting_on(&runtime.pool, holder_pid).await == 0 {
        assert!(server.try_wait().unwrap().is_none(), "the server exited");
        assert!(start.elapsed() < EXIT_DEADLINE, "the status never waited");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let second = {
        let path = path.clone();
        std::thread::spawn(move || call(&path, &status_request(None)))
    };
    // No event shows that the transport accepted and read the second
    // request (it waits for the mutex, holding no database connection):
    // give its accept and read time before the signal.
    tokio::time::sleep(Duration::from_millis(500)).await;

    sigterm(server.id());
    let signalled = Instant::now();
    while fs::symlink_metadata(&path).is_ok() {
        assert!(
            signalled.elapsed() < Duration::from_secs(10),
            "the socket was not removed at the stop"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(dir.entries(), ["local.sock.lock"]);
    // The first request still waits at its barrier, the second behind it.
    assert_eq!(waiting_on(&runtime.pool, holder_pid).await, 1);
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut holder)
        .await
        .unwrap();
    holder.close().await.unwrap();

    for (name, request) in [("first", first), ("second", second)] {
        let reply = request.join().unwrap();
        assert_eq!(reply.get("error"), None, "{name}: {reply}");
        assert_eq!(reply["instance_id"], instance.as_str(), "{name}: {reply}");
        assert_eq!(reply["recovery_key_epoch"], 1, "{name}: {reply}");
    }
    let output = server.wait_with_output_within(Duration::from_secs(30));
    let text = format!("{lines}{}", all_output(&output));
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert_eq!(dir.entries(), ["local.sock.lock"]);
    runtime.drop().await;
}

/// The socket is served only after the mirror committed. On a database
/// with no policy row, a transaction of the owner holds the policy table
/// `IN EXCLUSIVE MODE`, so the mirror waits; a `status` sent once the
/// socket is bound (its read takes no lock that waits on this one) gets no
/// reply while the mirror waits. Released, the mirror commits, and the
/// reply names the row the mirror created.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_socket_answers_only_after_the_mirror_commits() {
    let runtime = RuntimeDb::create().await;
    assert_eq!(policy_row(&runtime.pool).await, None);
    let dir = TempDir::new();
    let path = dir.socket();

    let mut holder = PgConnection::connect(&runtime.db.database_url())
        .await
        .unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut holder)
        .await
        .unwrap();
    sqlx::raw_sql("BEGIN; LOCK TABLE instance_security_policy IN EXCLUSIVE MODE")
        .execute(&mut holder)
        .await
        .unwrap();
    let mut server = {
        let mut command = command(&runtime.url, &path);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        Server::spawn(command)
    };
    // The socket is bound before the mirror starts, and the mirror waits
    // on this test's lock: from then on the socket accepts into its
    // backlog.
    let start = Instant::now();
    while !fs::symlink_metadata(&path).is_ok_and(|socket| socket.file_type().is_socket())
        || waiting_on(&runtime.pool, holder_pid).await == 0
    {
        assert!(server.try_wait().unwrap().is_none(), "the server exited");
        assert!(
            start.elapsed() < EXIT_DEADLINE,
            "the socket was not bound or the mirror never waited"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let mut stream = StdStream::connect(&path).unwrap();
    stream.set_write_timeout(Some(CLIENT_WAIT)).unwrap();
    let mut line = serde_json::to_vec(&status_request(None)).unwrap();
    line.push(b'\n');
    stream.write_all(&line).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut first = [0_u8; 1];
    let silent = stream.read(&mut first);
    assert!(
        silent.as_ref().is_err_and(|err| matches!(
            err.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        )),
        "the socket answered while the mirror waited: {silent:?}"
    );
    assert!(server.try_wait().unwrap().is_none(), "the server exited");
    assert_eq!(waiting_on(&runtime.pool, holder_pid).await, 1);
    assert_eq!(policy_row(&runtime.pool).await, None);

    sqlx::raw_sql("ROLLBACK")
        .execute(&mut holder)
        .await
        .unwrap();
    holder.close().await.unwrap();
    stream.set_read_timeout(Some(CLIENT_WAIT)).unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    let body = reply
        .strip_suffix('\n')
        .unwrap_or_else(|| panic!("no newline: {reply:?}"));
    let status: Value = serde_json::from_str(body).unwrap();
    assert_eq!(status.get("error"), None, "{status}");
    assert_eq!(
        status["instance_id"],
        policy_instance(&runtime.pool).await.as_str(),
        "{status}"
    );

    sigterm(server.id());
    let output = server.wait_with_output_within(Duration::from_secs(30));
    let text = all_output(&output);
    assert_eq!(output.status.code(), Some(0), "{text}");
    let created = text
        .find("instance security policy row created")
        .unwrap_or_else(|| panic!("{text}"));
    assert!(created < text.find("listening").unwrap(), "{text}");
    runtime.drop().await;
}

/// An HTTP address the server cannot listen on refuses the start (exit 1)
/// after the socket was bound and before the mirror writes: the bound
/// socket's listener is dropped, so the path holds nothing and the lock
/// file stays, and no policy row was created.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_http_bind_failure_removes_the_bound_socket() {
    let runtime = RuntimeDb::create().await;
    let dir = TempDir::new();
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut command = command(&runtime.url, dir.socket());
    command.env("SKYOAUTH_ADDR", occupied.local_addr().unwrap().to_string());
    let started = Instant::now();
    let (code, text) = run_to_exit(command);
    assert_eq!(code, Some(1), "{text}");
    assert!(started.elapsed() < Duration::from_secs(30), "{text}");
    assert!(
        text.contains("binding the deployment-local socket"),
        "{text}"
    );
    assert!(
        text.contains("the server refuses to start: it cannot listen on SKYOAUTH_ADDR"),
        "{text}"
    );
    assert!(!text.contains("listening"), "{text}");
    assert_eq!(dir.entries(), ["local.sock.lock"]);
    assert_eq!(policy_row(&runtime.pool).await, None);
    drop(occupied);
    runtime.drop().await;
}

/// How long [`leave_stale_socket`] waits for the refused connection.
const STALE_WAIT: Duration = Duration::from_secs(5);

/// Leaves a socket file at `path` that no process listens on, and returns
/// once a connection to it is refused.
///
/// The drop alone is not enough: a child process that another test of this
/// binary forks between the bind and the drop holds a duplicate of the
/// listening socket until it executes its program, and for that moment the
/// socket still accepts a connection (the race that `try_rebind` in
/// `local_transport.rs` describes). A server started then would refuse the
/// path as in use. No later fork can hold the closed listener, so the first
/// refused connection is final.
fn leave_stale_socket(path: &Path) {
    drop(StdListener::bind(path).unwrap());
    let started = Instant::now();
    loop {
        match StdStream::connect(path) {
            Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => return,
            Ok(_) if started.elapsed() < STALE_WAIT => {
                std::thread::sleep(Duration::from_millis(10));
            }
            other => panic!("{}: {other:?}", path.display()),
        }
    }
}

/// A socket of the server's UID that no process listens on, as a killed
/// server leaves it, is stale: the next start replaces it and serves.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_stale_socket_is_replaced_at_start() {
    let runtime = RuntimeDb::create().await;
    let dir = TempDir::new();
    let path = dir.socket();
    leave_stale_socket(&path);
    // A mode the server's socket never has, so the replacement shows.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let stale = fs::symlink_metadata(&path).unwrap();
    assert!(stale.file_type().is_socket());

    let (server, lines) = spawn_until_listening(command(&runtime.url, &path));
    let socket = fs::symlink_metadata(&path).unwrap();
    assert!(socket.file_type().is_socket());
    assert_eq!(socket.mode() & 0o7777, 0o600);
    let status = call(&path, &status_request(None));
    assert_eq!(
        status["instance_id"],
        policy_instance(&runtime.pool).await.as_str(),
        "{status}"
    );
    stop(server, &lines);
    runtime.drop().await;
}

/// A second server with the same path is refused (exit 1, the transport's
/// `InUse`, naming the variable and not the path) without listening, and
/// the first still answers.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_second_server_on_the_same_path_is_refused() {
    let runtime = RuntimeDb::create().await;
    let dir = TempDir::new();
    let path = dir.socket();
    let (server, lines) = spawn_until_listening(command(&runtime.url, &path));
    let (code, text) = run_to_exit(command(&runtime.url, &path));
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains(&format!(
            "the server refuses to start: it cannot bind {SOCKET_VAR}: {IN_USE}"
        )),
        "{text}"
    );
    assert_path_only_in_the_info_line(&text, &dir.0);
    assert!(!text.contains("listening"), "{text}");
    let status = call(&path, &status_request(None));
    assert_eq!(
        status["instance_id"],
        policy_instance(&runtime.pool).await.as_str(),
        "{status}"
    );
    stop(server, &lines);
    runtime.drop().await;
}

/// Holds an `ACCESS EXCLUSIVE` lock on `_sqlx_migrations`, as a `migrate`
/// that is still running can, until the returned connection is closed.
async fn lock_migrations_table(url: &str) -> PgConnection {
    let mut conn = PgConnection::connect(url).await.unwrap();
    sqlx::raw_sql("BEGIN; LOCK TABLE _sqlx_migrations IN ACCESS EXCLUSIVE MODE")
        .execute(&mut conn)
        .await
        .unwrap();
    conn
}

/// No socket exists before the start checks passed: a start they refuse
/// (an unmigrated schema, the owner role) and a stop signal while they
/// wait leave nothing at the path and no lock file.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn no_socket_is_bound_before_the_start_checks_pass() {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let (login, _) = db.create_login_role().await;
    let (_, url) = login_url(&db, &pool, &login).await;
    let dir = TempDir::new();
    let (code, text) = run_to_exit(command(&url, dir.socket()));
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("the database schema does not match"),
        "{text}"
    );
    assert!(dir.entries().is_empty(), "{:?}: {text}", dir.entries());
    db.drop([pool]).await;

    let runtime = RuntimeDb::create().await;
    let (code, text) = run_to_exit(command(&runtime.db.database_url(), dir.socket()));
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("the server refuses to start: the role check refuses the role: "),
        "{text}"
    );
    assert!(dir.entries().is_empty(), "{:?}: {text}", dir.entries());

    let lock = lock_migrations_table(&runtime.db.database_url()).await;
    let mut server = {
        let mut command = command(&runtime.url, dir.socket());
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        Server::spawn(command)
    };
    let start = Instant::now();
    loop {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM pg_catalog.pg_locks \
             WHERE relation = '_sqlx_migrations'::regclass AND NOT granted)",
        )
        .fetch_one(&runtime.pool)
        .await
        .unwrap();
        if waiting {
            break;
        }
        assert!(server.try_wait().unwrap().is_none(), "the server exited");
        assert!(start.elapsed() < EXIT_DEADLINE, "the checks never waited");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    sigterm(server.id());
    let output = server.wait_with_output_within(Duration::from_secs(10));
    let text = all_output(&output);
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(
        text.contains("stop signal received during the start checks; not serving"),
        "{text}"
    );
    assert!(dir.entries().is_empty(), "{:?}: {text}", dir.entries());
    lock.close().await.unwrap();
    runtime.drop().await;
}

/// The setting is read and checked by its form before the server connects:
/// with a database URL that cannot be reached, a relative value, a value
/// that names a directory and one over 107 bytes each exit 1 with the
/// variable's message and no connection attempt, and the message does not
/// repeat the value.
#[test]
fn the_socket_setting_is_checked_before_the_database() {
    let long = format!("/{}", "s".repeat(107));
    for (value, message) in [
        (
            "relative/local.sock",
            "SKYOAUTH_LOCAL_SOCKET must be an absolute path",
        ),
        (
            "local.sock",
            "SKYOAUTH_LOCAL_SOCKET must be an absolute path",
        ),
        (
            "/run/skyoauth-value/",
            "SKYOAUTH_LOCAL_SOCKET names a directory",
        ),
        (
            "/run/skyoauth-value/.",
            "SKYOAUTH_LOCAL_SOCKET names a directory",
        ),
        (
            long.as_str(),
            "SKYOAUTH_LOCAL_SOCKET is longer than 107 bytes",
        ),
    ] {
        let mut command = command("postgres://runtime@127.0.0.1:1/skyoauth", value);
        command.env("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "1");
        let (code, text) = run_to_exit(command);
        assert_eq!(code, Some(1), "{value}: {text}");
        assert!(text.contains(message), "{value}: {text}");
        assert!(!text.contains(value), "{value}: {text}");
        assert!(!text.contains("connecting"), "{value}: {text}");
        assert!(!text.contains("cannot connect"), "{value}: {text}");
    }
}

/// A socket directory the server or the operator's client would refuse
/// stops the start after the checks: exit 1, a message that names the
/// variable and not the path, nothing at the path, no listening line and
/// no policy row. A missing directory is the transport's refusal; one with
/// a group or other write bit, sticky or not (as `/tmp`, which the
/// transport alone would accept), is the server's own, before the bind,
/// so no lock file is created either.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_unsafe_socket_directory_refuses_the_start() {
    let runtime = RuntimeDb::create().await;
    let dir = TempDir::new();
    let missing = dir.0.join("missing");
    let (code, text) = run_to_exit(command(&runtime.url, missing.join("local.sock")));
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains(&format!(
            "the server refuses to start: it cannot bind {SOCKET_VAR}: "
        )),
        "{text}"
    );
    assert_path_only_in_the_info_line(&text, &dir.0);
    assert!(!text.contains("listening"), "{text}");
    assert!(dir.entries().is_empty(), "{:?}", dir.entries());

    for mode in [0o770, 0o730, 0o707, 0o703, 0o1777, 0o1733] {
        let socket_dir = dir.0.join(format!("{mode:o}"));
        fs::create_dir(&socket_dir).unwrap();
        fs::set_permissions(&socket_dir, fs::Permissions::from_mode(mode)).unwrap();
        let (code, text) = run_to_exit(command(&runtime.url, socket_dir.join("local.sock")));
        assert_eq!(code, Some(1), "{mode:o}: {text}");
        assert!(
            text.contains(&format!(
                "the server refuses to start: {SOCKET_VAR}: the socket's directory is \
                 writable by its group or others"
            )),
            "{mode:o}: {text}"
        );
        assert_path_only_in_the_info_line(&text, &dir.0);
        assert!(!text.contains("listening"), "{mode:o}: {text}");
        assert_eq!(
            fs::read_dir(&socket_dir).unwrap().count(),
            0,
            "{mode:o}: {text}"
        );
        fs::set_permissions(&socket_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    assert_eq!(policy_row(&runtime.pool).await, None);
    runtime.drop().await;
}

/// The transport's refusal of a socket directory of another UID
/// (`BindError::UnsafeDirectory`).
const UNSAFE_DIRECTORY: &str = "the local socket's directory must be owned by the service UID or \
                                root (by root when the service UID is not the process's), not be \
                                a symbolic link, and not be writable by group or others unless \
                                sticky";

/// The transport's refusal of a socket directory reached through a
/// directory `depth` levels below the root directory of another UID
/// (`BindError::UnsafeAncestor`).
fn unsafe_ancestor(depth: usize) -> String {
    format!(
        "the local socket's directory is reached through a directory {depth} levels below the \
         root directory that is not owned by root (or by the service UID when it is the \
         process's UID), is writable by group or others without the sticky bit, or holds a \
         symbolic link on the way of another owner"
    )
}

/// The UID of the local user `name`.
fn uid_of(name: &str) -> u32 {
    let output = Command::new("id").args(["-u", name]).output().unwrap();
    assert!(output.status.success(), "id -u {name}: {output:?}");
    String::from_utf8(output.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// A socket directory of another UID, or one reached through a directory
/// of another UID, stops the start after the checks: the server, root
/// here, binds for its own UID, so the transport trusts root alone with
/// the socket's directory and every directory above it. Each is exit 1
/// with the transport's refusal (`UnsafeDirectory`; `UnsafeAncestor`, which
/// names the directory above by its depth), a message that names the
/// variable and not the path, no listening line, nothing in the socket's
/// directory (no socket, no lock file) and no policy row. Every directory
/// is mode 0755, which the server's own check of the mode lets through, so
/// the owner alone refuses them. It needs root and a second local user
/// (`SKYOAUTH_IT_PEER_USER`), as the `ci-root` run has them
/// (`scripts/ci/root-transport-run.sh`); otherwise it prints a notice and
/// passes.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_socket_directory_of_another_uid_refuses_the_start() {
    let dir = TempDir::new();
    let uid = effective_uid(&dir.0);
    // The variable that names a second local user, as in
    // `local_transport.rs`, written out here: only this test of the file is
    // in the root step's selection (`scripts/ci/root-transport-run.sh`).
    let user = match env::var("SKYOAUTH_IT_PEER_USER") {
        Ok(user) if uid == 0 => user,
        _ => {
            eprintln!(
                "NOTICE: not root or SKYOAUTH_IT_PEER_USER is not set: a socket directory of \
                 another UID, and one below a directory of another UID, were NOT tested (they \
                 need root and a second local user; run as root with \
                 SKYOAUTH_IT_PEER_USER=<user> to run them)"
            );
            return;
        }
    };
    let peer = uid_of(&user);
    assert_ne!(peer, 0, "SKYOAUTH_IT_PEER_USER must not be root");
    let runtime = RuntimeDb::create().await;

    // The socket's directory is the peer user's.
    let of_peer = dir.0.join("of-peer");
    // A directory of root below one of the peer user's.
    let above = dir.0.join("above");
    let below = above.join("of-root");
    fs::create_dir(&of_peer).unwrap();
    fs::create_dir_all(&below).unwrap();
    for at in [&of_peer, &above, &below] {
        fs::set_permissions(at, fs::Permissions::from_mode(0o755)).unwrap();
    }
    for at in [&of_peer, &above] {
        std::os::unix::fs::lchown(at, Some(peer), Some(peer)).unwrap();
    }
    let depth = above.components().count() - 1;

    for (socket_dir, refusal) in [
        (&of_peer, UNSAFE_DIRECTORY.to_owned()),
        (&below, unsafe_ancestor(depth)),
    ] {
        let (code, text) = run_to_exit(command(&runtime.url, socket_dir.join("local.sock")));
        assert_eq!(code, Some(1), "{}: {text}", socket_dir.display());
        assert!(
            text.contains(&format!(
                "the server refuses to start: it cannot bind {SOCKET_VAR}: {refusal}"
            )),
            "{}: {text}",
            socket_dir.display()
        );
        assert_path_only_in_the_info_line(&text, &dir.0);
        assert!(!text.contains("listening"), "{text}");
        assert_eq!(
            fs::read_dir(socket_dir).unwrap().count(),
            0,
            "{}: {text}",
            socket_dir.display()
        );
    }
    assert_eq!(policy_row(&runtime.pool).await, None);
    runtime.drop().await;
}

/// A value that is not Unicode is a native path: the server binds it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_socket_path_need_not_be_unicode() {
    let runtime = RuntimeDb::create().await;
    let dir = TempDir::new();
    let mut bytes = dir.0.as_os_str().as_bytes().to_vec();
    bytes.extend_from_slice(b"/local-\xff.sock");
    let path = PathBuf::from(OsStr::from_bytes(&bytes));
    let (server, lines) = spawn_until_listening(command(&runtime.url, &path));
    assert!(fs::symlink_metadata(&path).unwrap().file_type().is_socket());
    let status = call(&path, &status_request(None));
    assert_eq!(status.get("error"), None, "{status}");
    stop(server, &lines);
    assert!(matches!(
        fs::symlink_metadata(&path),
        Err(err) if err.kind() == io::ErrorKind::NotFound
    ));
    runtime.drop().await;
}
