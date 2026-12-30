//! The admin listener in the server (S7b-4 of
//! `docs/proposals/s7-admin-listener.md`, 7.5 item 5 and section 4(f)):
//! `main` reads `SKYOAUTH_ADMIN_*` (through `admin_http::AdminListener`)
//! before it connects, binds the admin addresses right after the HTTP
//! listener and before the policy mirror writes, and serves the admin
//! router through the rustls acceptor until SIGTERM, then drains.
//!
//! - a partial or invalid configuration exits 1 naming the variable,
//!   before the server connects, and prints no value, file name or file
//!   content (no database needed: these run in every build);
//! - no admin variable is one INFO line, and no admin listener;
//! - a wildcard address is a WARN naming the variable;
//! - an address in use exits 1 before the mirror writes (no policy row), and
//!   so does an address overlapping the HTTP listener's bound one, refused
//!   as the overlap, and a pool of fewer than 3 connections (naming
//!   `SKYOAUTH_DATABASE_MAX_CONNECTIONS`);
//! - the in-flight request cap follows the pool (its size less 2): with a
//!   pool of 3, a second request while the first waits on a lock is the
//!   cap's 503 with one `Retry-After: 1`, at once;
//! - SIGTERM drains at the grace of 7.3 (G2: 10 s, at most the longest
//!   request deadline): a request in flight answered within the grace is
//!   answered, one still in flight at the grace is not, its connection
//!   closed; the pool then closes and the exit is 0;
//! - a request whose head or body is still arriving at SIGTERM, which holds
//!   no pool connection, is answered once it is complete, and the exit is
//!   0: `main` joins the admin listener's task before the pool closes;
//! - a key blocked in the policy row (signature algorithm policy slice 4)
//!   refuses the next request of a connection already open, 401, and the
//!   connection stays open;
//! - the logs hold no certificate, key, file content, file name or client
//!   identity.
//!
//! The certificates are the committed test set
//! `tests/conformance/fixtures/_tls/tls.test-key.json`, read at run time
//! and written to a fresh directory; the server runs with the real clock,
//! at which every good certificate of the set is valid (2026-01-01 to
//! 2126-01-01).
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
    ffi::OsString,
    io::{BufRead, BufReader, Read},
    net::SocketAddr,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

use runtime_server::{RuntimeDb, all_output, run, server_command};
use skyoauth_service::{identity::canonical_public_identity, persistence::PgPool};
use sqlx::{Connection, PgConnection};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
};
use tokio_rustls::{
    TlsConnector, client,
    rustls::{
        self, ClientConfig, RootCertStore,
        pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
        server::ParsedCertificate,
    },
};

/// How long a refused start may take.
const EXIT_DEADLINE: Duration = Duration::from_secs(60);

/// The admin listener's variables.
const ADDR: &str = "SKYOAUTH_ADMIN_ADDR";
const CERT: &str = "SKYOAUTH_ADMIN_TLS_CERT_FILE";
const KEY: &str = "SKYOAUTH_ADMIN_TLS_KEY_FILE";
const ANCHORS: &str = "SKYOAUTH_ADMIN_TRUST_ANCHORS_FILE";
const LOCK_TIMEOUT: &str = "SKYOAUTH_ADMIN_LOCK_TIMEOUT_MS";
const STATEMENT_TIMEOUT: &str = "SKYOAUTH_ADMIN_STATEMENT_TIMEOUT_MS";
/// The pool's size, which the in-flight cap follows.
const POOL_SIZE: &str = "SKYOAUTH_DATABASE_MAX_CONNECTIONS";

/// The route whose anchored check reads `admin_credential` (a read).
const INSTANCE_IDENTITY: &str = "/admin/v1/instance-identity";

/// The INFO line of a start without an admin listener.
const NOT_CONFIGURED: &str = "no admin listener is configured";
/// The INFO line of each bound admin address.
const ADMIN_LISTENING: &str = "admin listener listening";

/// A database URL nothing listens on: a test that never connects.
const UNUSED_DATABASE: &str = "postgres://skyoauth:unused@127.0.0.1:1/skyoauth";

/// The committed TLS fixture set.
struct Fixture(serde_json::Value);

impl Fixture {
    fn load() -> Self {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../tests/conformance/fixtures/_tls/tls.test-key.json"
        );
        let text = std::fs::read_to_string(path).expect("the TLS fixture is readable");
        Self(serde_json::from_str(&text).expect("the TLS fixture is JSON"))
    }

    fn entry(&self, name: &str) -> &serde_json::Value {
        let entries: Vec<&serde_json::Value> = self.0["certificates"]
            .as_array()
            .expect("a certificate list")
            .iter()
            .filter(|entry| entry["name"] == name)
            .collect();
        assert_eq!(entries.len(), 1, "one fixture entry {name}");
        entries[0]
    }

    fn certificate(&self, name: &str) -> String {
        self.entry(name)["certificate"].as_str().unwrap().to_owned()
    }

    fn private_key(&self, name: &str) -> String {
        self.entry(name)["private_key"].as_str().unwrap().to_owned()
    }
}

/// The admin listener's files in a fresh directory, removed when dropped:
/// the `server_localhost` chain (leaf, then CA) and a key, and the trust
/// anchors file with the reference `ops-a` (the client CA).
struct AdminFiles {
    dir: PathBuf,
    /// Every file's content, for the checks that the logs hold none.
    contents: Vec<String>,
}

impl AdminFiles {
    /// The files with the server key of the fixture entry `key`.
    fn with_key(fixture: &Fixture, key: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "skyoauth-serve-admin-dirmark-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut files = Self {
            dir,
            contents: Vec::new(),
        };
        let chain = fixture.certificate("server_localhost") + &fixture.certificate("server_ca");
        files.write("cert.pem", &chain);
        files.write("key.pem", &fixture.private_key(key));
        let bundle = files.write("bundle.pem", &fixture.certificate("client_ca"));
        let anchors = serde_json::json!({ "ops-a": bundle.to_str().unwrap() }).to_string();
        files.write("anchors.json", &anchors);
        files
    }

    fn new(fixture: &Fixture) -> Self {
        Self::with_key(fixture, "server_localhost")
    }

    fn write(&mut self, name: &str, text: &str) -> PathBuf {
        let file = self.dir.join(name);
        std::fs::write(&file, text).unwrap();
        self.contents.push(text.to_owned());
        file
    }

    fn file(&self, name: &str) -> OsString {
        self.dir.join(name).into_os_string()
    }

    /// The variables of a full configuration on `addr`.
    fn vars(&self, addr: &str) -> Vars {
        vec![
            (ADDR, addr.into()),
            (CERT, self.file("cert.pem")),
            (KEY, self.file("key.pem")),
            (ANCHORS, self.file("anchors.json")),
        ]
    }

    /// Asserts that `logs` hold no file's name, directory or content line
    /// (no PEM line, no base64 line of a certificate or key).
    fn assert_absent_from(&self, logs: &str) {
        assert!(
            !logs.contains("dirmark"),
            "the logs name the directory: {logs}"
        );
        for name in ["cert.pem", "key.pem", "bundle.pem", "anchors.json"] {
            assert!(!logs.contains(name), "the logs name {name}: {logs}");
        }
        assert!(!logs.contains("BEGIN"), "the logs hold PEM: {logs}");
        assert!(!logs.contains("PRIVATE"), "the logs hold PEM: {logs}");
        for content in &self.contents {
            for line in content.lines().filter(|line| line.len() >= 16) {
                assert!(!logs.contains(line), "the logs hold a file's line: {logs}");
            }
        }
    }
}

impl Drop for AdminFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Variables and their values, set on a server's command.
type Vars = Vec<(&'static str, OsString)>;

/// `command` with the admin variables `vars`. The pool's size
/// (`SKYOAUTH_DATABASE_MAX_CONNECTIONS`) is not inherited from the test's
/// environment: it is the server's default (10) unless `vars` sets it, so
/// an inherited value can neither refuse the admin listener's start (below
/// 3) nor shrink its in-flight cap (the pool's size less 2).
fn with_vars(mut command: Command, vars: &[(&'static str, OsString)]) -> Command {
    command.env_remove(POOL_SIZE);
    for (var, value) in vars {
        command.env(var, value);
    }
    command
}

/// Runs `command` to its exit, which must be 1 within [`EXIT_DEADLINE`];
/// returns its output. It never connected: the refusal came first.
fn refused(command: Command) -> String {
    let mut server = runtime_server::Server::spawn({
        let mut command = command;
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        command
    });
    let output = server.wait_with_output_within(EXIT_DEADLINE);
    let text = all_output(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("the server refuses to start"), "{text}");
    text
}

/// A partial configuration, a file that cannot be read, a key that does
/// not match its certificate and a request timeout out of bounds each exit
/// 1 naming the variable, before the server connects, printing no value,
/// no file name and no file content.
#[test]
fn a_partial_or_invalid_admin_configuration_exits_1_naming_the_variable() {
    let fixture = Fixture::load();
    let files = AdminFiles::new(&fixture);
    let mismatched = AdminFiles::with_key(&fixture, "server_localhost_ed25519");
    let full = files.vars("127.0.0.1:0");
    let without = |var: &str| -> Vars {
        full.iter()
            .filter(|(name, _)| *name != var)
            .cloned()
            .collect()
    };
    let missing_file = OsString::from("/nonexistent/skyoauth-markerfile.pem");
    let cases: Vec<(Vars, &str, &AdminFiles)> = vec![
        (without(CERT), CERT, &files),
        (without(KEY), KEY, &files),
        (without(ANCHORS), ANCHORS, &files),
        (without(ADDR), ADDR, &files),
        (vec![(CERT, files.file("cert.pem"))], ADDR, &files),
        (
            full.iter()
                .cloned()
                .map(|(var, value)| {
                    (
                        var,
                        if var == KEY {
                            missing_file.clone()
                        } else {
                            value
                        },
                    )
                })
                .collect(),
            KEY,
            &files,
        ),
        (mismatched.vars("127.0.0.1:0"), KEY, &mismatched),
        (
            full.iter()
                .cloned()
                .chain([(LOCK_TIMEOUT, OsString::from("0"))])
                .collect(),
            LOCK_TIMEOUT,
            &files,
        ),
        (
            full.iter()
                .cloned()
                .chain([(STATEMENT_TIMEOUT, OsString::from("300001"))])
                .collect(),
            STATEMENT_TIMEOUT,
            &files,
        ),
    ];
    for (vars, variable, files) in cases {
        let text = refused(with_vars(server_command(Some(UNUSED_DATABASE)), &vars));
        let refusal = text
            .lines()
            .find(|line| line.contains("the server refuses to start"))
            .unwrap();
        assert!(refusal.contains(variable), "{variable}: {text}");
        assert!(!text.contains("connecting"), "{variable}: {text}");
        assert!(!text.contains("unused@"), "{variable}: {text}");
        assert!(!text.contains("markerfile"), "{variable}: {text}");
        assert!(!text.contains("300001"), "{variable}: {text}");
        files.assert_absent_from(&text);
        if std::ptr::eq(files, &mismatched) {
            assert!(refusal.contains("does not match"), "{text}");
        }
    }
}

/// A running server whose output is read on threads of its own into
/// [`Running::logs`]; killed when dropped while still running. Once the
/// server has exited, [`Running::exit_within`] joins the reader threads, so
/// the logs then hold every line it wrote.
struct Running {
    child: Child,
    logs: Arc<Mutex<String>>,
    /// The reader threads of stdout and stderr, until joined.
    readers: Vec<std::thread::JoinHandle<()>>,
}

impl Running {
    fn spawn(mut command: Command) -> Self {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let logs = Arc::new(Mutex::new(String::new()));
        let mut readers = Vec::new();
        for pipe in [
            Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>,
            Box::new(child.stderr.take().unwrap()),
        ] {
            let logs = Arc::clone(&logs);
            readers.push(std::thread::spawn(move || {
                for line in BufReader::new(pipe).lines() {
                    let Ok(line) = line else { return };
                    let mut logs = logs.lock().unwrap();
                    logs.push_str(&line);
                    logs.push('\n');
                }
            }));
        }
        Self {
            child,
            logs,
            readers,
        }
    }

    fn logs(&self) -> String {
        self.logs.lock().unwrap().clone()
    }

    /// Waits until a line of the output satisfies `found`, for at most
    /// `deadline`; returns the output then.
    fn wait_for_line(&self, found: impl Fn(&str) -> bool, deadline: Duration) -> String {
        let start = Instant::now();
        loop {
            let logs = self.logs();
            if logs.lines().any(&found) {
                return logs;
            }
            assert!(
                self.child_running(),
                "the server exited before the line: {logs}"
            );
            assert!(
                start.elapsed() < deadline,
                "no line within {deadline:?}: {logs}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn child_running(&self) -> bool {
        // `try_wait` needs `&mut`; `/proc` tells without it.
        std::path::Path::new(&format!("/proc/{}", self.child.id())).exists()
            && !std::fs::read_to_string(format!("/proc/{}/stat", self.child.id()))
                .is_ok_and(|stat| stat.split_whitespace().nth(2) == Some("Z"))
    }

    /// The `addr` of the first line holding `message`, once logged.
    fn addr_of(&self, message: &str, deadline: Duration) -> SocketAddr {
        let logs = self.wait_for_line(|line| line.contains(message), deadline);
        let line = logs.lines().find(|line| line.contains(message)).unwrap();
        let (_, rest) = line.split_once("addr=").unwrap();
        rest.split_whitespace().next().unwrap().parse().unwrap()
    }

    /// The HTTP listener's `listening` line (not the admin listener's).
    fn http_listening(&self) -> String {
        self.wait_for_line(
            |line| line.contains("listening") && !line.contains("admin listener"),
            Duration::from_secs(60),
        )
    }

    fn sigterm(&self) {
        let status = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
    }

    /// Waits for the exit, for at most `deadline`, then for the reader
    /// threads to reach the end of both pipes (the exit closed them), so
    /// every line is in [`Running::logs`]; returns the exit code.
    fn exit_within(&mut self, deadline: Duration) -> Option<i32> {
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                for reader in self.readers.drain(..) {
                    reader.join().expect("a log reader thread");
                }
                return status.code();
            }
            assert!(
                start.elapsed() < deadline,
                "the server did not exit within {deadline:?}: {}",
                self.logs()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Whether the instance security policy row exists (the mirror's write).
async fn policy_row(pool: &PgPool) -> bool {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM instance_security_policy")
        .fetch_one(pool)
        .await
        .unwrap()
        > 0
}

/// No admin variable: one INFO line, no admin listener, and the server
/// serves and stops as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn without_an_admin_listener_the_server_logs_one_info_line_and_serves() {
    let runtime = RuntimeDb::create().await;
    let mut server = Running::spawn(server_command(Some(&runtime.url)));
    let logs = server.http_listening();
    let lines: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains(NOT_CONFIGURED))
        .collect();
    assert_eq!(lines.len(), 1, "{logs}");
    assert!(lines[0].contains("INFO"), "{logs}");
    assert!(lines[0].contains(ADDR), "{logs}");
    assert!(!logs.contains(ADMIN_LISTENING), "{logs}");
    server.sigterm();
    assert_eq!(server.exit_within(EXIT_DEADLINE), Some(0));
    let logs = server.logs();
    assert_eq!(logs.matches(NOT_CONFIGURED).count(), 1, "{logs}");
    assert!(!logs.contains(ADMIN_LISTENING), "{logs}");
    runtime.drop().await;
}

/// A wildcard address is one WARN naming the variable, and the listener
/// is still served, on that address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_wildcard_admin_address_logs_the_warn_and_is_served() {
    let runtime = RuntimeDb::create().await;
    let fixture = Fixture::load();
    let files = AdminFiles::new(&fixture);
    let mut server = Running::spawn(with_vars(
        server_command(Some(&runtime.url)),
        &files.vars("0.0.0.0:0"),
    ));
    let admin = server.addr_of(ADMIN_LISTENING, Duration::from_secs(60));
    assert!(admin.ip().is_unspecified(), "{admin}");
    let logs = server.http_listening();
    let warns: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains("WARN") && line.contains(ADDR))
        .collect();
    assert_eq!(warns.len(), 1, "{logs}");
    assert!(!warns[0].contains("0.0.0.0"), "{logs}");
    assert!(!logs.contains(NOT_CONFIGURED), "{logs}");
    // Served: a request reaches the admin router through the acceptor.
    let loopback = SocketAddr::from(([127, 0, 0, 1], admin.port()));
    let mut client = AdminClient::connect(loopback).await;
    let answer = client.get("/admin/v1/unknown").await;
    assert!(answer.starts_with("HTTP/1.1 404"), "{answer}");
    server.sigterm();
    assert_eq!(server.exit_within(EXIT_DEADLINE), Some(0));
    files.assert_absent_from(&server.logs());
    runtime.drop().await;
}

/// An admin address in use exits 1 naming the variable, after the HTTP
/// listener's bind and before the mirror writes: no policy row, nothing
/// listening.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_admin_address_in_use_exits_1_before_the_mirror_writes() {
    let runtime = RuntimeDb::create().await;
    assert!(
        !policy_row(&runtime.pool).await,
        "a fresh database has no row"
    );
    let fixture = Fixture::load();
    let files = AdminFiles::new(&fixture);
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap();
    let text = refused(with_vars(
        server_command(Some(&runtime.url)),
        &files.vars(&addr.to_string()),
    ));
    let refusal = text
        .lines()
        .find(|line| line.contains("the server refuses to start"))
        .unwrap();
    assert!(
        refusal.contains("the admin listener cannot listen on SKYOAUTH_ADMIN_ADDR"),
        "{text}"
    );
    assert!(!refusal.contains(&addr.port().to_string()), "{text}");
    assert!(text.contains("start checks passed"), "{text}");
    assert!(!text.contains("listening"), "{text}");
    assert!(!text.contains("instance security policy row"), "{text}");
    assert!(!policy_row(&runtime.pool).await, "the mirror wrote nothing");
    files.assert_absent_from(&text);
    drop(taken);
    runtime.drop().await;
}

/// A TLS client of the admin listener: `client_ed25519` under the
/// reference `ops-a`, trusting `server_ca`, `http/1.1`, server name
/// `localhost`; or a client with no certificate.
struct AdminClient(client::TlsStream<TcpStream>);

impl AdminClient {
    fn config(present: bool) -> Arc<ClientConfig> {
        let fixture = Fixture::load();
        let mut roots = RootCertStore::empty();
        let cas: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(fixture.certificate("server_ca").as_bytes())
                .collect::<Result<_, _>>()
                .unwrap();
        roots.add_parsable_certificates(cas);
        let builder = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
        let mut config = if present {
            let chain: Vec<CertificateDer<'static>> =
                CertificateDer::pem_slice_iter(fixture.certificate("client_ed25519").as_bytes())
                    .collect::<Result<_, _>>()
                    .unwrap();
            let key =
                PrivateKeyDer::from_pem_slice(fixture.private_key("client_ed25519").as_bytes())
                    .unwrap();
            builder.with_client_auth_cert(chain, key).unwrap()
        } else {
            builder.with_no_client_auth()
        };
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(config)
    }

    async fn connect(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).await.unwrap();
        let stream = TlsConnector::from(Self::config(true))
            .connect(ServerName::try_from("localhost").unwrap(), stream)
            .await
            .unwrap();
        Self(stream)
    }

    /// Writes `bytes` as they are (a request in parts), then flushes.
    async fn write_raw(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.0.write_all(bytes).await?;
        self.0.flush().await
    }

    /// Sends `GET target`, keeping the connection open.
    async fn send(&mut self, target: &str) {
        let request = format!("GET {target} HTTP/1.1\r\nhost: localhost\r\n\r\n");
        self.0.write_all(request.as_bytes()).await.unwrap();
        self.0.flush().await.unwrap();
    }

    /// The bytes read until the server closes the connection (or a read
    /// error, which a closed TLS connection may be).
    async fn read_until_closed(&mut self) -> Vec<u8> {
        let mut read = Vec::new();
        let mut buffer = [0_u8; 4096];
        loop {
            match self.0.read(&mut buffer).await {
                Ok(0) | Err(_) => return read,
                Ok(n) => read.extend_from_slice(&buffer[..n]),
            }
        }
    }

    /// One `GET target` on a connection kept open: the answer's head and
    /// its body, by its `content-length`.
    async fn exchange(&mut self, target: &str) -> String {
        self.send(target).await;
        let mut read = Vec::new();
        let mut buffer = [0_u8; 4096];
        loop {
            if let Some(end) = read.windows(4).position(|window| window == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&read[..end]).to_ascii_lowercase();
                let length: usize = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .map_or(0, |value| value.trim().parse().unwrap());
                if read.len() >= end + 4 + length {
                    return String::from_utf8_lossy(&read[..end + 4 + length]).into_owned();
                }
            }
            let n = self.0.read(&mut buffer).await.unwrap();
            assert_ne!(n, 0, "the server closed the connection");
            read.extend_from_slice(&buffer[..n]);
        }
    }

    /// One `GET target` on a connection the server closes after it.
    async fn get(&mut self, target: &str) -> String {
        let request =
            format!("GET {target} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n");
        self.0.write_all(request.as_bytes()).await.unwrap();
        String::from_utf8_lossy(&self.read_until_closed().await).into_owned()
    }
}

/// The pids of the login's backends waiting on a lock.
async fn lock_waiters(pool: &PgPool, login: &str) -> Vec<i32> {
    sqlx::query_scalar(
        "SELECT pid FROM pg_stat_activity \
         WHERE usename = $1 AND wait_event_type = 'Lock' ORDER BY query_start",
    )
    .bind(login)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Waits until the login's lock waiters are `count`, for at most 30 s.
async fn wait_for_waiters(pool: &PgPool, login: &str, count: usize) -> Vec<i32> {
    let start = Instant::now();
    loop {
        let waiters = lock_waiters(pool, login).await;
        if waiters.len() == count {
            return waiters;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "{} lock waiters, not {count}",
            waiters.len()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// SIGTERM drains at the grace (G2): the admin request deadlines are long
/// (60 s bounds), so the grace is its 10 s. Two requests wait on a lock of
/// `admin_credential` (the anchored check's table) at the signal: B's
/// statement is cancelled 1 s into the grace, so B is answered within it;
/// A's waits past it, so A is never answered and its connection is closed
/// at the grace, not before. The pool closes after the drain (no backend of
/// the login is left once the lock is released) and the exit is 0. The
/// logs hold no certificate, key, file content or the client's identity,
/// at DEBUG too (an anonymous client's refused handshake is logged there,
/// by its reason class only).
///
/// A is closed within [9 s, 13 s) of the signal, so a grace of 15 s or more
/// fails it (a mutant of 30 s, `ServeLimits::default`, was run by hand,
/// S7b-4). It does not test `main`'s join of the admin listener's task:
/// A and B each hold a pool connection while they wait on the lock, and
/// the pool's close waits for those, so the process outlives the drain
/// without the join too. The partial-request tests below do.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn sigterm_drains_the_admin_listener_at_the_grace() {
    let runtime = RuntimeDb::create().await;
    let fixture = Fixture::load();
    let files = AdminFiles::new(&fixture);
    let mut vars = files.vars("127.0.0.1:0");
    vars.push((LOCK_TIMEOUT, "60000".into()));
    vars.push((STATEMENT_TIMEOUT, "60000".into()));
    // A and B are in flight at once: a pool of 4 gives an in-flight cap of
    // 2, whatever the test's environment holds.
    vars.push((POOL_SIZE, "4".into()));
    let mut command = with_vars(server_command(Some(&runtime.url)), &vars);
    command.env("RUST_LOG", "info,skyoauth_service=debug");
    let mut server = Running::spawn(command);
    let admin = server.addr_of(ADMIN_LISTENING, Duration::from_secs(60));
    server.http_listening();

    // An anonymous client is refused at the handshake (a DEBUG line).
    let stream = TcpStream::connect(admin).await.unwrap();
    let anonymous = TlsConnector::from(AdminClient::config(false))
        .connect(ServerName::try_from("localhost").unwrap(), stream)
        .await;
    if let Ok(mut stream) = anonymous {
        let _ = stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
        let mut buffer = Vec::new();
        let _ = stream.read_to_end(&mut buffer).await;
        assert!(buffer.is_empty(), "no HTTP byte for an anonymous client");
    }
    server.wait_for_line(
        |line| line.contains("an admin TLS handshake was refused"),
        Duration::from_secs(30),
    );

    let mut lock = PgConnection::connect(&runtime.db.database_url())
        .await
        .unwrap();
    sqlx::raw_sql("BEGIN; LOCK TABLE admin_credential IN ACCESS EXCLUSIVE MODE")
        .execute(&mut lock)
        .await
        .unwrap();
    let mut a = AdminClient::connect(admin).await;
    a.send("/admin/v1/instance-identity").await;
    let a_pid = wait_for_waiters(&runtime.pool, &runtime.login, 1).await[0];
    let mut b = AdminClient::connect(admin).await;
    b.send("/admin/v1/instance-identity").await;
    let waiters = wait_for_waiters(&runtime.pool, &runtime.login, 2).await;
    let b_pid = *waiters.iter().find(|pid| **pid != a_pid).unwrap();

    let a_task = tokio::spawn(async move {
        let read = a.read_until_closed().await;
        (read, Instant::now())
    });
    let b_task = tokio::spawn(async move {
        let read = b.read_until_closed().await;
        (read, Instant::now())
    });
    let signalled = Instant::now();
    server.sigterm();
    tokio::time::sleep(Duration::from_secs(1)).await;
    run(&runtime.pool, &format!("SELECT pg_cancel_backend({b_pid})")).await;

    let (b_read, b_at) = b_task.await.unwrap();
    let b_answer = String::from_utf8_lossy(&b_read).into_owned();
    assert!(
        b_answer.starts_with("HTTP/1.1 "),
        "B is answered: {b_answer}"
    );
    assert!(
        b_at.duration_since(signalled) < Duration::from_secs(9),
        "B is answered within the grace: {:?}",
        b_at.duration_since(signalled)
    );
    let (a_read, a_at) = a_task.await.unwrap();
    let a_closed = a_at.duration_since(signalled);
    assert!(
        a_read.is_empty(),
        "A is not answered: {:?}",
        String::from_utf8_lossy(&a_read)
    );
    assert!(
        a_closed >= Duration::from_secs(9) && a_closed < Duration::from_secs(13),
        "A is closed at the grace: {a_closed:?}"
    );

    // The lock released, the server exits 0 and no backend of the login
    // is left: the pool closed after the drain.
    sqlx::raw_sql("COMMIT").execute(&mut lock).await.unwrap();
    assert_eq!(
        server.exit_within(EXIT_DEADLINE),
        Some(0),
        "{}",
        server.logs()
    );
    let start = Instant::now();
    loop {
        let left: i64 =
            sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE usename = $1")
                .bind(&runtime.login)
                .fetch_one(&runtime.pool)
                .await
                .unwrap();
        if left == 0 {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "{left} backends of the login left"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let logs = server.logs();
    files.assert_absent_from(&logs);
    let leaf =
        CertificateDer::from_pem_slice(fixture.certificate("client_ed25519").as_bytes()).unwrap();
    let parsed = ParsedCertificate::try_from(&leaf).unwrap();
    let identity = canonical_public_identity(parsed.subject_public_key_info().as_ref()).unwrap();
    assert!(
        !logs.contains(&identity),
        "the logs hold the client's identity"
    );
    lock.close().await.unwrap();
    runtime.drop().await;
}

/// A server with the admin listener of `files` on `127.0.0.1:0` and the
/// variables `extra`, once both listeners serve; the admin address.
fn probe_server(
    runtime: &RuntimeDb,
    files: &AdminFiles,
    extra: &[(&'static str, &str)],
) -> (Running, SocketAddr) {
    let mut vars = files.vars("127.0.0.1:0");
    vars.extend(
        extra
            .iter()
            .map(|(var, value)| (*var, OsString::from(value))),
    );
    let server = Running::spawn(with_vars(server_command(Some(&runtime.url)), &vars));
    let admin = server.addr_of(ADMIN_LISTENING, Duration::from_secs(60));
    server.http_listening();
    (server, admin)
}

/// A free port of `127.0.0.1` (bound, then released).
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The values of the `Retry-After` fields of `answer`'s head, in order.
fn retry_after(answer: &str) -> Vec<&str> {
    let head = answer.split("\r\n\r\n").next().unwrap_or_default();
    head.lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("retry-after"))
        .map(|(_, value)| value.trim())
        .collect()
}

/// An admin address overlapping the HTTP listener's (the wildcard on the
/// HTTP listener's port) exits 1, refused as the overlap with the HTTP
/// listener's bound address (not a bind error), before the mirror writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_admin_address_overlapping_the_http_listener_exits_1_as_the_overlap() {
    let runtime = RuntimeDb::create().await;
    let fixture = Fixture::load();
    let files = AdminFiles::new(&fixture);
    let port = free_port();
    let mut command = with_vars(
        server_command(Some(&runtime.url)),
        &files.vars(&format!("0.0.0.0:{port}")),
    );
    command.env("SKYOAUTH_ADDR", format!("127.0.0.1:{port}"));
    let text = refused(command);
    let refusal = text
        .lines()
        .find(|line| line.contains("the server refuses to start"))
        .unwrap();
    assert!(
        refusal.contains("SKYOAUTH_ADMIN_ADDR must not be the HTTP listener's address"),
        "{text}"
    );
    assert!(!refusal.contains("cannot listen"), "{text}");
    assert!(!refusal.contains(&port.to_string()), "{text}");
    assert!(text.contains("start checks passed"), "{text}");
    assert!(!text.contains("listening"), "{text}");
    assert!(!policy_row(&runtime.pool).await, "the mirror wrote nothing");
    files.assert_absent_from(&text);
    runtime.drop().await;
}

/// A pool of fewer than 3 connections refuses the admin listener's start
/// (`docs/proposals/s7-admin-listener.md`, 7.5 item 11, the lead's default
/// of 2026-12-17): exit 1 naming `SKYOAUTH_DATABASE_MAX_CONNECTIONS`,
/// before the server connects, so nothing is bound and the mirror writes
/// nothing. A pool of 3 serves (the in-flight cap's test below).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_pool_below_3_refuses_the_admin_listener() {
    let runtime = RuntimeDb::create().await;
    let fixture = Fixture::load();
    let files = AdminFiles::new(&fixture);
    for size in ["1", "2"] {
        let mut command = with_vars(
            server_command(Some(&runtime.url)),
            &files.vars("127.0.0.1:0"),
        );
        command.env(POOL_SIZE, size);
        let text = refused(command);
        let refusal = text
            .lines()
            .find(|line| line.contains("the server refuses to start"))
            .unwrap();
        assert!(refusal.contains(POOL_SIZE), "{size}: {text}");
        assert!(refusal.contains("at least 3"), "{size}: {text}");
        assert!(!text.contains("connecting"), "{size}: {text}");
        assert!(!text.contains("listening"), "{size}: {text}");
        files.assert_absent_from(&text);
    }
    assert!(!policy_row(&runtime.pool).await, "the mirror wrote nothing");
    runtime.drop().await;
}

/// The in-flight request cap follows the pool, its size less 2: with a
/// pool of 3 it is 1, so while a first request waits on a lock of
/// `admin_credential` a second is answered at once 503 with exactly one
/// `Retry-After: 1` (a cap of the default 8 would queue it on the lock).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_in_flight_cap_follows_the_pool() {
    let runtime = RuntimeDb::create().await;
    let fixture = Fixture::load();
    let files = AdminFiles::new(&fixture);
    let (mut server, admin) = probe_server(&runtime, &files, &[(POOL_SIZE, "3")]);
    let mut lock = PgConnection::connect(&runtime.db.database_url())
        .await
        .unwrap();
    sqlx::raw_sql("BEGIN; LOCK TABLE admin_credential IN ACCESS EXCLUSIVE MODE")
        .execute(&mut lock)
        .await
        .unwrap();
    let mut a = AdminClient::connect(admin).await;
    a.send(INSTANCE_IDENTITY).await;
    wait_for_waiters(&runtime.pool, &runtime.login, 1).await;
    let mut b = AdminClient::connect(admin).await;
    let answer = tokio::time::timeout(Duration::from_secs(5), b.get(INSTANCE_IDENTITY))
        .await
        .expect("B is answered at once, not queued behind A");
    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
    assert_eq!(retry_after(&answer), ["1"], "{answer}");
    sqlx::raw_sql("COMMIT").execute(&mut lock).await.unwrap();
    drop(a);
    server.sigterm();
    assert_eq!(
        server.exit_within(EXIT_DEADLINE),
        Some(0),
        "{}",
        server.logs()
    );
    files.assert_absent_from(&server.logs());
    lock.close().await.unwrap();
    runtime.drop().await;
}

/// Signature algorithm policy slice 4 on one connection that stays open: an
/// instance `security_admin` on `client_ed25519`'s key (anchor `ops-a`)
/// reads the instance identity, 200; then `ed25519` is blocked in the
/// policy row (the mirror's column, as a start of another replica would
/// write it); the next request on the same connection is 401
/// `unauthenticated`, with a WARN `signature_algorithm.blocked` naming the
/// credential, and the connection stays open: a third request is 401 too.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_block_refuses_the_next_request_on_an_open_connection() {
    let runtime = RuntimeDb::create().await;
    let fixture = Fixture::load();
    let files = AdminFiles::new(&fixture);
    let (mut server, admin) = probe_server(&runtime, &files, &[]);
    let leaf =
        CertificateDer::from_pem_slice(fixture.certificate("client_ed25519").as_bytes()).unwrap();
    let parsed = ParsedCertificate::try_from(&leaf).unwrap();
    let identity = canonical_public_identity(parsed.subject_public_key_info().as_ref()).unwrap();
    sqlx::query(
        "WITH i AS (INSERT INTO admin_identity (id, status) VALUES ('adm_ed', 'enabled')), \
         c AS (INSERT INTO admin_credential \
           (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) \
           VALUES ('crd_ed', 'adm_ed', $1, 'ed25519', 'ops-a', 'enabled')) \
         INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
           VALUES ('rb_ed', 'adm_ed', 'security_admin', NULL, 'enabled')",
    )
    .bind(&identity)
    .execute(&runtime.pool)
    .await
    .unwrap();

    let mut client = AdminClient::connect(admin).await;
    let before = client.exchange(INSTANCE_IDENTITY).await;
    assert!(before.starts_with("HTTP/1.1 200"), "{before}");
    run(
        &runtime.pool,
        "UPDATE instance_security_policy SET signature_algorithm_policy = \
         'ed25519=blocked,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed'",
    )
    .await;
    for _ in 0..2 {
        let after = client.exchange(INSTANCE_IDENTITY).await;
        assert_eq!(
            status_and_body(&after),
            (
                "HTTP/1.1 401 Unauthorized",
                "{\"error\":\"unauthenticated\"}"
            ),
            "{after}"
        );
    }
    server.wait_for_line(
        |line| {
            line.contains("alert=\"signature_algorithm.blocked\"")
                && line.contains("surface=\"admin_request\"")
                && line.contains("crd_ed")
        },
        Duration::from_secs(30),
    );
    drop(client);
    server.sigterm();
    assert_eq!(
        server.exit_within(EXIT_DEADLINE),
        Some(0),
        "{}",
        server.logs()
    );
    runtime.drop().await;
}

/// The status line and the body of `answer` (its head's fields left out:
/// `date` differs between two answers).
fn status_and_body(answer: &str) -> (&str, &str) {
    let (head, body) = answer.split_once("\r\n\r\n").unwrap_or((answer, ""));
    (head.lines().next().unwrap_or_default(), body)
}

/// Sends `first` on a new admin connection, signals SIGTERM 300 ms later,
/// sends `rest` 1 s after the signal and asserts that the request is then
/// answered as it is while the server serves, and the exit is 0. The
/// request holds no pool connection at the signal (its head or body is
/// still arriving), so the pool's close does not wait for it: only
/// `main`'s join of the admin listener's task keeps the process alive
/// until it is answered.
///
/// The control is the same request, `first` and `rest` sent at once, on
/// another connection before the signal: the probe's status line and body
/// must be the control's. So a server that answered the probe at the
/// signal with anything else, a 503 and a close among them, fails it, and
/// so does one whose connection is gone by the time `rest` is written (the
/// write must succeed). Mutants run by hand (S7b-4): `main` not joining
/// the admin listener's task (the write or the read fails), and the probe's
/// answer replaced in this helper by `HTTP/1.1 503 Service Unavailable`
/// with a `connection: close` and the 503's body (the comparison fails).
async fn partial_request_at_sigterm_is_answered(first: &[u8], rest: &[u8]) {
    let runtime = RuntimeDb::create().await;
    let fixture = Fixture::load();
    let files = AdminFiles::new(&fixture);
    let (mut server, admin) = probe_server(&runtime, &files, &[]);

    let mut control = AdminClient::connect(admin).await;
    control.write_raw(&[first, rest].concat()).await.unwrap();
    let control = tokio::time::timeout(Duration::from_secs(30), control.read_until_closed())
        .await
        .expect("the control is answered");
    let control = String::from_utf8_lossy(&control).into_owned();
    assert!(control.starts_with("HTTP/1.1 "), "{control:?}");
    assert!(!control.starts_with("HTTP/1.1 503"), "{control:?}");

    let mut client = AdminClient::connect(admin).await;
    client.write_raw(first).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    server.sigterm();
    tokio::time::sleep(Duration::from_secs(1)).await;
    client
        .write_raw(rest)
        .await
        .expect("the connection is still open 1 s into the drain");
    let answer = tokio::time::timeout(Duration::from_secs(30), client.read_until_closed())
        .await
        .expect("the connection ends within the grace");
    let answer = String::from_utf8_lossy(&answer).into_owned();
    assert_eq!(
        status_and_body(&answer),
        status_and_body(&control),
        "the request is answered as while serving: {answer:?}\n{}",
        server.logs()
    );
    assert_eq!(
        server.exit_within(EXIT_DEADLINE),
        Some(0),
        "{}",
        server.logs()
    );
    files.assert_absent_from(&server.logs());
    runtime.drop().await;
}

/// An HTTP client that pipelines requests and reads no answer does not hold
/// the exit on SIGTERM: the server cannot finish writing to it, and the
/// response write bound (10 s from the write that stalled, which came at
/// least the client's 1 s write timeout before the signal) drops the
/// connection before the drain's 10 s grace would abort it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_stalled_http_client_does_not_hold_the_exit() {
    let runtime = RuntimeDb::create().await;
    let mut server = Running::spawn(server_command(Some(&runtime.url)));
    let addr = server.addr_of("listening", EXIT_DEADLINE);
    let mut client = std::net::TcpStream::connect(addr).unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    // Until a write times out: the answers have filled the socket buffers
    // and the server has stopped reading.
    let requests = b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n".repeat(1024);
    let filling = Instant::now();
    let stalled = loop {
        if let Err(err) = std::io::Write::write_all(&mut client, &requests) {
            break err;
        }
        assert!(filling.elapsed() < EXIT_DEADLINE, "the server still reads");
    };
    // A write timeout, not a connection the server already dropped.
    assert!(
        matches!(
            stalled.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
        "{stalled:?}"
    );
    let asked = Instant::now();
    server.sigterm();
    assert_eq!(
        server.exit_within(EXIT_DEADLINE),
        Some(0),
        "{}",
        server.logs()
    );
    let waited = asked.elapsed();
    let logs = server.logs();
    // The write that stalled came after the filling began.
    let since_filling = filling.elapsed();
    assert!(
        since_filling >= Duration::from_secs(10),
        "{since_filling:?}\n{logs}"
    );
    assert!(waited < Duration::from_secs(13), "{waited:?}\n{logs}");
    assert!(
        !logs.contains("connections still open after the drain's grace were aborted"),
        "{waited:?}\n{logs}"
    );
    drop(client);
    runtime.drop().await;
}

/// A request head partly sent to the public listener at SIGTERM, never
/// completed, holds the exit for the drain's 10 s grace and no longer: the
/// connection is then aborted (its head bound is 60 s).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_partly_sent_public_head_is_aborted_at_the_drain_grace() {
    let runtime = RuntimeDb::create().await;
    let mut server = Running::spawn(server_command(Some(&runtime.url)));
    let addr = server.addr_of("listening", EXIT_DEADLINE);
    let mut client = std::net::TcpStream::connect(addr).unwrap();
    std::io::Write::write_all(&mut client, b"GET /healthz HTTP/1.1\r\n").unwrap();
    // A later connection answered: the first one has been accepted.
    let mut other = std::net::TcpStream::connect(addr).unwrap();
    other.set_read_timeout(Some(EXIT_DEADLINE)).unwrap();
    std::io::Write::write_all(
        &mut other,
        b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n",
    )
    .unwrap();
    let mut answer = [0; 12];
    std::io::Read::read_exact(&mut other, &mut answer).unwrap();
    assert_eq!(&answer, b"HTTP/1.1 200");

    let asked = Instant::now();
    server.sigterm();
    assert_eq!(
        server.exit_within(EXIT_DEADLINE),
        Some(0),
        "{}",
        server.logs()
    );
    let waited = asked.elapsed();
    let logs = server.logs();
    assert!(waited >= Duration::from_secs(9), "{waited:?}\n{logs}");
    assert!(waited < Duration::from_secs(13), "{waited:?}\n{logs}");
    assert!(
        logs.contains("connections still open after the drain's grace were aborted"),
        "{waited:?}\n{logs}"
    );
    drop(client);
    runtime.drop().await;
}

/// A request head partly sent at SIGTERM and completed 1 s later is
/// answered as while serving, and the exit is 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_request_head_partly_sent_at_sigterm_is_answered() {
    partial_request_at_sigterm_is_answered(
        b"GET /admin/v1/instance-identity HTTP/1.1\r\nhost: localhost\r\n",
        b"connection: close\r\n\r\n",
    )
    .await;
}

/// A request body partly sent at SIGTERM and completed 1 s later is
/// answered as while serving (the control sends the body whole), and the
/// exit is 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_request_body_partly_sent_at_sigterm_is_answered() {
    partial_request_at_sigterm_is_answered(
        b"POST /admin/v1/operators HTTP/1.1\r\nhost: localhost\r\n\
          content-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{",
        b"}",
    )
    .await;
}
