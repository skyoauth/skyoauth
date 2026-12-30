//! The audit sink in the server (slice D6c of
//! `docs/proposals/audit-sink-forwarder.md`): after the start checks the
//! server reads `SKYOAUTH_AUDIT_SINK_*`. No variable: one warning-level
//! alert and nothing else. A partial or invalid configuration never stops the
//! server: it serves, alerts with `audit_sink.config_invalid` naming the
//! variable, and forwards nothing. A configured sink: a background task,
//! spawned before the listener serves, validates the sink (a failure
//! alerts with
//! `audit_sink.validate_failed`, forwards nothing and is retried; the
//! server serves all along) and then forwards the audit events on the
//! runtime pool; SIGTERM stops it with the listener, and the forwarder
//! releases its cursor lease before the pool closes. A restart with another
//! sink hands the cursor over (D6d): the new sink's stream starts with the
//! mirror's sink-changed event, and the previous sink
//! (`SKYOAUTH_AUDIT_SINK_PREVIOUS_*`), when set, is drained through it.
//!
//! The sink here is a minimal TLS receiver of this file, with the
//! committed test-only certificates of
//! `tests/conformance/fixtures/_tls/tls.test-key.json`, read at run time
//! (the library's misbehaving acceptor is a unit-test module). The server
//! runs with the real clock, at which every good certificate of the set
//! is valid (2026-01-01 to 2126-01-01). The server's startup mirror (S8 of
//! `docs/proposals/mirror-revision-rule.md`) writes the policy row's sink
//! digest before the listener serves, and the forwarder records its
//! validation result in the row (a result whose write fails is kept and
//! written again after a backoff); a test that needs another row seeds it
//! by SQL before the start.
//!
//! The tests need `SKYOAUTH_IT_DATABASE_URL` with `CREATEROLE` (see
//! `common/mod.rs`); each creates and drops its own database and roles.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

#![cfg(unix)]

mod common;
mod runtime_server;

use std::{
    ffi::OsString,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

use runtime_server::{RuntimeDb, server_command};
use skyoauth_service::{
    audit_sink::{
        CA_FILE_VAR, ENDPOINT_VAR, PREVIOUS_CA_FILE_VAR, PREVIOUS_ENDPOINT_VAR, SERVER_NAME_VAR,
        SinkConfig,
    },
    persistence::{
        PgPool,
        registry::{AuditActor, NewAuditEvent, test_support::append_audit_event},
    },
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
    task::JoinHandle,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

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
        self.0["certificates"]
            .as_array()
            .expect("a certificate list")
            .iter()
            .find(|entry| entry["name"] == name)
            .unwrap_or_else(|| panic!("no fixture entry {name}"))
    }

    fn certificate(&self, name: &str) -> String {
        self.entry(name)["certificate"].as_str().unwrap().to_owned()
    }

    fn private_key(&self, name: &str) -> String {
        self.entry(name)["private_key"].as_str().unwrap().to_owned()
    }
}

/// A clean syslog-over-TLS receiver on `127.0.0.1` with the fixture's
/// `server_localhost` certificate: for each connection it reads to the
/// client's `close_notify`, answers with its own and its FIN, and keeps
/// what it read. Dropping it stops it.
struct Sink {
    address: SocketAddr,
    received: Arc<Mutex<Vec<u8>>>,
    task: JoinHandle<()>,
}

impl Sink {
    async fn start(fixture: &Fixture) -> Self {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let certificate =
            CertificateDer::from_pem_slice(fixture.certificate("server_localhost").as_bytes())
                .unwrap();
        let key = PrivateKeyDer::from_pem_slice(fixture.private_key("server_localhost").as_bytes())
            .unwrap();
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap();
        // Nothing but the closing exchange after the handshake.
        config.send_tls13_tickets = 0;
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&received);
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let (acceptor, kept) = (acceptor.clone(), Arc::clone(&kept));
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut data = Vec::new();
                    if tls.read_to_end(&mut data).await.is_err() {
                        return;
                    }
                    kept.lock().unwrap().extend_from_slice(&data);
                    // Our close_notify, then our FIN; then the client's FIN.
                    let _ = tls.shutdown().await;
                    let (mut tcp, _) = tls.into_inner();
                    let mut rest = Vec::new();
                    let _ =
                        tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut rest))
                            .await;
                });
            }
        });
        Self {
            address,
            received,
            task,
        }
    }

    /// The `sequence` of each event received, in order.
    fn sequences(&self) -> Vec<i64> {
        let data = self.received.lock().unwrap().clone();
        let text = String::from_utf8(data).unwrap();
        text.match_indices("\"sequence\":")
            .map(|(at, key)| {
                let digits: String = text[at + key.len()..]
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect();
                digits.parse().unwrap()
            })
            .collect()
    }
}

impl Drop for Sink {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A directory of its own for the CA file, removed when dropped.
struct CaFile {
    dir: PathBuf,
    path: PathBuf,
}

impl CaFile {
    fn new(pem: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "skyoauth-serve-audit-sink-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sink-ca.pem");
        std::fs::write(&path, pem).unwrap();
        Self { dir, path }
    }
}

impl Drop for CaFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The sink variables for `endpoint` and the CA file `ca`, the server
/// name defaulting to the endpoint's host.
fn sink_vars(endpoint: &str, ca: &CaFile) -> Vec<(&'static str, OsString)> {
    vec![
        (ENDPOINT_VAR, endpoint.into()),
        (CA_FILE_VAR, ca.path.clone().into_os_string()),
    ]
}

/// The digest of the configuration `vars` give, as the server computes it.
fn digest(vars: &[(&'static str, OsString)]) -> [u8; 32] {
    SinkConfig::from_lookup(|var| {
        vars.iter()
            .find(|(name, _)| *name == var)
            .map(|(_, value)| value.clone())
    })
    .unwrap()
    .unwrap()
    .digest()
}

/// A policy row from an earlier start: `digest` as its sink digest,
/// validated a minute ago.
async fn seed_validated(pool: &PgPool, digest: [u8; 32]) {
    sqlx::query(
        "INSERT INTO instance_security_policy \
         (instance_id, audit_sink_config_digest, audit_sink_validated_at) \
         VALUES ('019a9f3c-5b2e-7c41-9d8e-0123456789ab', $1, now() - interval '1 minute')",
    )
    .bind(digest.to_vec())
    .execute(pool)
    .await
    .unwrap();
}

/// The policy row's sink digest and whether it holds a validation time.
async fn policy_sink(pool: &PgPool) -> (Option<Vec<u8>>, bool) {
    sqlx::query_as(
        "SELECT audit_sink_config_digest, audit_sink_validated_at IS NOT NULL \
         FROM instance_security_policy",
    )
    .fetch_one(pool)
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

/// Appends an event through the chain's own writer.
async fn append(pool: &PgPool, id: &str) {
    let mut transaction = pool.begin().await.unwrap();
    append_audit_event(
        &mut transaction,
        &NewAuditEvent {
            id: id.into(),
            tenant_id: None,
            timestamp: SystemTime::now(),
            actor: AuditActor::System,
            action: "tenant.create".into(),
            object_id: "ten_a".into(),
            previous_revision: None,
            new_revision: Some(1),
            outcome: "success".into(),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
}

/// The cursor's `acked_sequence` and whether a lease is held.
async fn cursor(pool: &PgPool) -> (i64, bool) {
    sqlx::query_as(
        "SELECT acked_sequence, lease_owner IS NOT NULL OR lease_expires_at IS NOT NULL \
         FROM audit_sink_cursor",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// A running server whose output is read on a thread of its own into
/// [`Running::logs`]; killed when dropped while still running.
struct Running {
    child: Child,
    logs: Arc<Mutex<String>>,
    started: Instant,
}

impl Running {
    fn spawn(mut command: Command) -> Self {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let logs = Arc::new(Mutex::new(String::new()));
        for pipe in [
            Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>,
            Box::new(child.stderr.take().unwrap()),
        ] {
            let logs = Arc::clone(&logs);
            std::thread::spawn(move || {
                for line in BufReader::new(pipe).lines() {
                    let Ok(line) = line else { return };
                    let mut logs = logs.lock().unwrap();
                    logs.push_str(&line);
                    logs.push('\n');
                }
            });
        }
        Self {
            child,
            logs,
            started: Instant::now(),
        }
    }

    fn logs(&self) -> String {
        self.logs.lock().unwrap().clone()
    }

    /// Waits until the output holds `needle`, for at most `deadline`;
    /// returns the output then.
    fn wait_for(&self, needle: &str, deadline: Duration) -> String {
        let start = Instant::now();
        loop {
            let logs = self.logs();
            if logs.contains(needle) {
                return logs;
            }
            assert!(
                start.elapsed() < deadline,
                "no {needle:?} within {deadline:?}: {logs}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The address in the `listening` line.
    fn address(&self) -> String {
        let logs = self.wait_for("listening", Duration::from_secs(30));
        let line = logs
            .lines()
            .find(|line| line.contains("listening"))
            .unwrap();
        let (_, rest) = line.split_once("addr=").unwrap();
        rest.split_whitespace().next().unwrap().to_owned()
    }

    fn sigterm(&self) {
        let status = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
    }

    /// Waits for the exit, for at most `deadline`; returns the exit code
    /// and how long the wait took.
    fn exit_within(&mut self, deadline: Duration) -> (Option<i32>, Duration) {
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                // Let the reader threads take the last lines.
                std::thread::sleep(Duration::from_millis(100));
                return (status.code(), start.elapsed());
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

/// Polls `check` until it holds, for at most `deadline`.
async fn eventually<F: Future<Output = bool>>(deadline: Duration, mut check: impl FnMut() -> F) {
    let start = Instant::now();
    while !check().await {
        assert!(start.elapsed() < deadline, "not within {deadline:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The server forwards the committed events to a configured sink that
/// validates, keeps serving, and at SIGTERM stops the forwarder, which
/// releases its cursor lease before the pool closes; the exit is 0. The
/// startup mirror created the policy row with the sink's digest (event 3),
/// and the validation's pass wrote its time there (event 4), before the
/// first batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_configured_sink_receives_the_events_and_the_lease_is_released_at_sigterm() {
    let runtime = RuntimeDb::create().await;
    let fixture = Fixture::load();
    let sink = Sink::start(&fixture).await;
    let ca = CaFile::new(&fixture.certificate("server_ca"));
    let vars = sink_vars(&sink.address.to_string(), &ca);
    append(&runtime.pool, "aud_1").await;
    append(&runtime.pool, "aud_2").await;

    let mut command = server_command(Some(&runtime.url));
    command.envs(vars.iter().cloned());
    let mut server = Running::spawn(command);
    let address = server.address();
    let logs = server.logs();
    assert!(
        logs.contains("audit sink configured; validating it in the background"),
        "{logs}"
    );
    eventually(Duration::from_secs(30), || async {
        cursor(&runtime.pool).await.0 == 4
    })
    .await;
    assert_eq!(sink.sequences(), [1, 2, 3, 4]);
    assert_eq!(
        policy_sink(&runtime.pool).await,
        (Some(digest(&vars).to_vec()), true)
    );
    assert_eq!(
        policy_events(&runtime.pool).await,
        [
            "instance_security_policy.create",
            "instance_security_policy.change_sink"
        ]
    );
    // An event appended while the server runs goes too.
    append(&runtime.pool, "aud_3").await;
    eventually(Duration::from_secs(30), || async {
        cursor(&runtime.pool).await.0 == 5
    })
    .await;
    assert_eq!(sink.sequences(), [1, 2, 3, 4, 5]);
    assert!(get_healthz(&address).starts_with("HTTP/1.1 200 OK"));
    assert!(cursor(&runtime.pool).await.1, "the lease is held");

    server.sigterm();
    let (code, took) = server.exit_within(Duration::from_secs(30));
    assert_eq!(code, Some(0), "{}", server.logs());
    assert!(took < Duration::from_secs(10), "{took:?}");
    assert_eq!(
        cursor(&runtime.pool).await,
        (5, false),
        "the lease is released"
    );
    let logs = server.logs();
    assert!(logs.contains("audit sink validated; forwarding"), "{logs}");
    assert!(
        logs.contains("the validation time is recorded in the policy row"),
        "{logs}"
    );
    assert!(!logs.contains("audit_sink.validate_failed"), "{logs}");
    assert!(!logs.contains("audit_sink.not_mirrored"), "{logs}");
    assert!(!logs.contains("audit_sink.digest_mismatch"), "{logs}");
    assert!(!logs.contains("audit_sink.store_failed"), "{logs}");
    assert!(!logs.contains("audit_sink.stop_timeout"), "{logs}");
    assert!(!logs.contains(&sink.address.to_string()), "{logs}");
    runtime.drop().await;
}

/// At SIGTERM the server waits for the forwarder before it closes the
/// pool, so the lease release gets a connection even when it must wait for
/// one. With a pool of one connection, the forwarder's lease renewal holds
/// that connection while it waits for a cursor lock this test holds; the
/// stop signal drops the cycle, whose connection returns to the pool only
/// once its statement ends, which is when the test lets the lock go. The
/// release waits for it, then releases the lease. Were the pool closed
/// before the task ended, the release's wait would fail (the pool is
/// closed) and the lease would stay held.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_server_closes_the_pool_only_after_the_forwarder_released_its_lease() {
    let runtime = RuntimeDb::create().await;
    let fixture = Fixture::load();
    let sink = Sink::start(&fixture).await;
    let ca = CaFile::new(&fixture.certificate("server_ca"));
    let vars = sink_vars(&sink.address.to_string(), &ca);
    append(&runtime.pool, "aud_1").await;

    let mut command = server_command(Some(&runtime.url));
    command
        .envs(vars.iter().cloned())
        .env("SKYOAUTH_DATABASE_MAX_CONNECTIONS", "1");
    let mut server = Running::spawn(command);
    server.address();
    // `aud_1`, the mirror's `create` and the validation's `change_sink`.
    eventually(Duration::from_secs(30), || async {
        cursor(&runtime.pool).await == (3, true)
    })
    .await;

    // The cursor row locked; the next lease renewal (2 seconds apart) waits
    // for it on the server's only connection. Its lock wait is bounded at 5
    // seconds, so the lock is held well under that once it waits.
    let mut holder = runtime.pool.acquire().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *holder)
        .await
        .unwrap();
    sqlx::raw_sql("BEGIN; SELECT one FROM audit_sink_cursor FOR UPDATE")
        .execute(&mut *holder)
        .await
        .unwrap();
    eventually(Duration::from_secs(10), || async {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))",
        )
        .bind(holder_pid)
        .fetch_one(&runtime.pool)
        .await
        .unwrap()
    })
    .await;
    server.sigterm();
    tokio::time::sleep(Duration::from_secs(1)).await;
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *holder)
        .await
        .unwrap();
    drop(holder);

    let (code, took) = server.exit_within(Duration::from_secs(30));
    let logs = server.logs();
    assert_eq!(code, Some(0), "{logs}");
    assert!(took < Duration::from_secs(10), "{took:?}");
    assert_eq!(
        cursor(&runtime.pool).await,
        (3, false),
        "the lease is released: {logs}"
    );
    assert!(!logs.contains("audit_sink.store_failed"), "{logs}");
    assert!(!logs.contains("audit_sink.release_timeout"), "{logs}");
    assert!(!logs.contains("audit_sink.stop_timeout"), "{logs}");
    runtime.drop().await;
}

/// A sink whose certificate the CA file does not sign: the validation
/// fails (`certificate_untrusted`), which alerts and is retried, nothing
/// is forwarded although the policy row holds the digest, and the server
/// serves; SIGTERM stops it at once. The row held a validation time of an
/// earlier start for the same digest: the first failure clears it, with
/// one `change_sink` event and the `audit_sink.validation_cleared` alert;
/// the retries write nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_sink_that_fails_validation_alerts_forwards_nothing_and_the_server_serves() {
    let runtime = RuntimeDb::create().await;
    let fixture = Fixture::load();
    let sink = Sink::start(&fixture).await;
    let ca = CaFile::new(&fixture.certificate("unrelated_ca"));
    let vars = sink_vars(&sink.address.to_string(), &ca);
    seed_validated(&runtime.pool, digest(&vars)).await;
    append(&runtime.pool, "aud_1").await;

    let mut command = server_command(Some(&runtime.url));
    command.envs(vars.iter().cloned());
    let mut server = Running::spawn(command);
    let address = server.address();
    // The mirror leaves an unchanged digest and its time as they are (the
    // first failure, which may already have run, clears the time).
    let logs = server.logs();
    assert!(
        logs.contains("instance security policy row matches the deployment configuration"),
        "{logs}"
    );
    server.wait_for(
        "alert=\"audit_sink.validate_failed\" step=\"certificate_untrusted\" \
         consecutive_failures=1",
        Duration::from_secs(30),
    );
    // The retry, after the first backoff (1 second).
    let logs = server.wait_for("consecutive_failures=2", Duration::from_secs(30));
    assert!(logs.contains("ERROR"), "{logs}");
    assert!(get_healthz(&address).starts_with("HTTP/1.1 200 OK"));
    assert_eq!(cursor(&runtime.pool).await, (0, false));
    assert!(sink.sequences().is_empty());
    assert_eq!(
        policy_sink(&runtime.pool).await,
        (Some(digest(&vars).to_vec()), false)
    );
    assert_eq!(
        policy_events(&runtime.pool).await,
        ["instance_security_policy.change_sink"]
    );

    server.sigterm();
    let (code, took) = server.exit_within(Duration::from_secs(30));
    assert_eq!(code, Some(0), "{}", server.logs());
    assert!(took < Duration::from_secs(5), "{took:?}");
    let logs = server.logs();
    let cleared: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains("alert=\"audit_sink.validation_cleared\""))
        .collect();
    assert_eq!(cleared.len(), 1, "{logs}");
    assert!(cleared[0].contains(" WARN "), "{logs}");
    assert!(!logs.contains("audit sink validated"), "{logs}");
    assert!(!logs.contains(&sink.address.to_string()), "{logs}");
    runtime.drop().await;
}

/// A failed validation of a digest the start changed writes nothing: with
/// no row before the start, the mirror creates it with the sink's digest
/// and no validation time, and the failures that follow (the CA file does
/// not sign the sink's certificate) leave the time `NULL`, with no event
/// after the `create`, no `audit_sink.validation_cleared` alert and no
/// recorded time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_failed_validation_of_a_changed_digest_leaves_the_time_null() {
    let runtime = RuntimeDb::create().await;
    let fixture = Fixture::load();
    let sink = Sink::start(&fixture).await;
    let ca = CaFile::new(&fixture.certificate("unrelated_ca"));
    let vars = sink_vars(&sink.address.to_string(), &ca);

    let mut command = server_command(Some(&runtime.url));
    command.envs(vars.iter().cloned());
    let mut server = Running::spawn(command);
    server.address();
    let logs = server.logs();
    assert!(
        logs.contains("instance security policy row created from the deployment configuration"),
        "{logs}"
    );
    server.wait_for(
        "alert=\"audit_sink.validate_failed\" step=\"certificate_untrusted\" \
         consecutive_failures=2",
        Duration::from_secs(30),
    );
    assert_eq!(
        policy_sink(&runtime.pool).await,
        (Some(digest(&vars).to_vec()), false)
    );
    assert_eq!(
        policy_events(&runtime.pool).await,
        ["instance_security_policy.create"]
    );
    assert!(sink.sequences().is_empty());

    server.sigterm();
    let (code, _) = server.exit_within(Duration::from_secs(30));
    let logs = server.logs();
    assert_eq!(code, Some(0), "{logs}");
    assert!(!logs.contains("audit_sink.validation_cleared"), "{logs}");
    assert!(!logs.contains("recorded in the policy row"), "{logs}");
    assert!(!logs.contains("audit_sink.store_failed"), "{logs}");
    assert_eq!(
        policy_sink(&runtime.pool).await,
        (Some(digest(&vars).to_vec()), false)
    );
    runtime.drop().await;
}

/// The validation runs beside the listener, not before it: with a sink
/// that accepts the TCP connection and never answers the handshake, a
/// validation takes its whole 10-second connect deadline, and the server
/// listens and serves before it fails. A SIGTERM during the next
/// validation stops the server at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_server_listens_while_the_sink_validation_waits() {
    let runtime = RuntimeDb::create().await;
    let fixture = Fixture::load();
    // The kernel completes the TCP handshake; nothing ever reads.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let ca = CaFile::new(&fixture.certificate("server_ca"));
    let vars = sink_vars(&silent.local_addr().unwrap().to_string(), &ca);

    let mut command = server_command(Some(&runtime.url));
    command.envs(vars.iter().cloned());
    let mut server = Running::spawn(command);
    let address = server.address();
    let to_listen = server.started.elapsed();
    let logs = server.logs();
    assert!(to_listen < Duration::from_secs(8), "{to_listen:?}: {logs}");
    assert!(!logs.contains("audit_sink.validate_failed"), "{logs}");
    assert!(get_healthz(&address).starts_with("HTTP/1.1 200 OK"));
    server.wait_for(
        "alert=\"audit_sink.validate_failed\" step=\"timeout\"",
        Duration::from_secs(30),
    );
    assert!(get_healthz(&address).starts_with("HTTP/1.1 200 OK"));
    // The next validation waits on the silent sink again; the stop signal
    // ends it.
    std::thread::sleep(Duration::from_millis(1500));
    server.sigterm();
    let (code, took) = server.exit_within(Duration::from_secs(30));
    assert_eq!(code, Some(0), "{}", server.logs());
    assert!(took < Duration::from_secs(5), "{took:?}");
    drop(silent);
    runtime.drop().await;
}

/// A partial or invalid sink configuration never stops the server
/// (IR-053; A19): it starts, listens and serves, raises
/// `audit_sink.config_invalid` naming the variable (no value printed),
/// starts no forwarder and forwards nothing, even with a reachable sink
/// at the endpoint; SIGTERM stops it at once, exit 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_partial_or_invalid_sink_configuration_alerts_naming_the_variable_and_the_server_serves()
{
    let runtime = RuntimeDb::create().await;
    let fixture = Fixture::load();
    let sink = Sink::start(&fixture).await;
    let ca = CaFile::new(&fixture.certificate("server_ca"));
    append(&runtime.pool, "aud_1").await;
    let cases: [(Vec<(&str, OsString)>, &str); 3] = [
        // A reachable sink, but no CA file: a partial configuration.
        (
            vec![(ENDPOINT_VAR, sink.address.to_string().into())],
            CA_FILE_VAR,
        ),
        (
            vec![
                (ENDPOINT_VAR, "sink-value-7c1d.invalid:99999".into()),
                (CA_FILE_VAR, ca.path.clone().into_os_string()),
            ],
            ENDPOINT_VAR,
        ),
        (
            vec![(SERVER_NAME_VAR, "sink-value-7c1d.invalid".into())],
            ENDPOINT_VAR,
        ),
    ];
    for (vars, named) in cases {
        let mut command = server_command(Some(&runtime.url));
        command.envs(vars);
        let mut server = Running::spawn(command);
        let address = server.address();
        let logs = server.wait_for("audit_sink.config_invalid", Duration::from_secs(30));
        assert!(logs.contains("start checks passed"), "{logs}");
        let alert = logs
            .lines()
            .find(|line| line.contains("alert=\"audit_sink.config_invalid\""))
            .unwrap_or_else(|| panic!("no alert: {logs}"));
        assert!(alert.contains(" ERROR "), "{alert}");
        assert!(alert.contains(&format!("variable=\"{named}\"")), "{alert}");
        assert!(alert.contains("nothing is forwarded"), "{alert}");
        assert!(get_healthz(&address).starts_with("HTTP/1.1 200 OK"));
        // No forwarder: no validation, no lease, nothing sent.
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(cursor(&runtime.pool).await, (0, false));
        assert!(sink.sequences().is_empty());
        assert!(get_healthz(&address).starts_with("HTTP/1.1 200 OK"));

        server.sigterm();
        let (code, took) = server.exit_within(Duration::from_secs(30));
        let logs = server.logs();
        assert_eq!(code, Some(0), "{logs}");
        assert!(took < Duration::from_secs(5), "{took:?}");
        // Once at start; the next is a minute away.
        assert_eq!(
            logs.matches("audit_sink.config_invalid").count(),
            1,
            "{logs}"
        );
        assert!(!logs.contains("refuses to start"), "{logs}");
        assert!(!logs.contains("validating it in the background"), "{logs}");
        assert!(!logs.contains("audit_sink.validate_failed"), "{logs}");
        assert!(!logs.contains("sink-value-7c1d"), "{logs}");
        assert!(!logs.contains("sink-ca.pem"), "{logs}");
        assert!(!logs.contains(&sink.address.to_string()), "{logs}");
    }
    runtime.drop().await;
}

/// Without a sink variable, the server raises one warning-level alert about
/// the sink and serves as before.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn without_a_sink_the_server_logs_one_line_and_serves() {
    let runtime = RuntimeDb::create().await;
    let mut server = Running::spawn(server_command(Some(&runtime.url)));
    let address = server.address();
    assert!(get_healthz(&address).starts_with("HTTP/1.1 200 OK"));
    server.sigterm();
    let (code, _) = server.exit_within(Duration::from_secs(30));
    assert_eq!(code, Some(0));
    let logs = server.logs();
    let sink_lines: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains("audit sink") || line.contains("audit_sink"))
        .collect();
    assert_eq!(sink_lines.len(), 1, "{logs}");
    assert!(
        sink_lines[0].contains(" WARN ")
            && sink_lines[0].contains("audit_sink.not_configured")
            && sink_lines[0]
                .contains("no audit sink is configured (SKYOAUTH_AUDIT_SINK_ENDPOINT is not set)"),
        "{logs}"
    );
    assert_eq!(logs.matches("WARN").count(), 1, "{logs}");
    assert!(!logs.contains("ERROR"), "{logs}");
    runtime.drop().await;
}

/// With no sink and an enabled issuer key, a retired one here (it may still
/// be published), the start warns that the key's events go nowhere, and
/// serves.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn without_a_sink_a_published_issuer_key_is_alerted() {
    let runtime = RuntimeDb::create().await;
    sqlx::query(
        "INSERT INTO issuer_key_version (kid, algorithm, public_key, signing_key_reference, \
         published_at, activate_after, signing_state, status, revision) \
         VALUES ('ikey_1', 'ES256', '\\x01', 'issuer-1.pem', now(), \
         now() + interval '450 seconds', 'standby', 'enabled', 1)",
    )
    .execute(&runtime.pool)
    .await
    .unwrap();
    // A key starts as a standby.
    sqlx::query("UPDATE issuer_key_version SET signing_state = 'retired', revision = 2")
        .execute(&runtime.pool)
        .await
        .unwrap();
    let mut server = Running::spawn(server_command(Some(&runtime.url)));
    let address = server.address();
    assert!(get_healthz(&address).starts_with("HTTP/1.1 200 OK"));
    server.sigterm();
    let (code, _) = server.exit_within(Duration::from_secs(30));
    assert_eq!(code, Some(0));
    let logs = server.logs();
    let alerts: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains("alert=\"issuer_key.audit_sink_not_ready\""))
        .collect();
    assert_eq!(alerts.len(), 1, "{logs}");
    assert!(alerts[0].contains(" WARN "), "{logs}");
    runtime.drop().await;
}

/// Keys the JWKS no longer publishes, one retired and one past
/// `valid_until` for longer than the overlap, raise no alert at the start.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn without_a_sink_keys_past_the_overlap_are_not_alerted() {
    let runtime = RuntimeDb::create().await;
    let owner = runtime.db.pool().await;
    sqlx::raw_sql(
        "INSERT INTO issuer_key_version (kid, algorithm, public_key, signing_key_reference, \
         published_at, activate_after, signing_state, valid_until, status, revision) \
         VALUES ('retired', 'ES256', '\\x01', 'a.pem', now() - interval '2 days', \
         now() - interval '1 day', 'standby', NULL, 'enabled', 1), \
         ('expired', 'ES256', '\\x02', 'b.pem', now() - interval '2 days', \
         now() - interval '1 day', 'standby', now() - interval '421 seconds', 'enabled', 1); \
         UPDATE issuer_key_version SET signing_state = 'retired', revision = 2 \
         WHERE kid = 'retired'; \
         ALTER TABLE issuer_key_version DISABLE TRIGGER issuer_key_version_retirement; \
         UPDATE issuer_key_version SET retired_at = now() - interval '421 seconds', \
         revision = 3 WHERE kid = 'retired'; \
         ALTER TABLE issuer_key_version ENABLE ALWAYS TRIGGER issuer_key_version_retirement",
    )
    .execute(&owner)
    .await
    .unwrap();
    owner.close().await;
    let mut server = Running::spawn(server_command(Some(&runtime.url)));
    let address = server.address();
    assert!(get_healthz(&address).starts_with("HTTP/1.1 200 OK"));
    server.sigterm();
    let (code, _) = server.exit_within(Duration::from_secs(30));
    assert_eq!(code, Some(0));
    let logs = server.logs();
    assert!(!logs.contains("issuer_key."), "{logs}");
    runtime.drop().await;
}

/// Another replica's start (here, SQL) writes another sink digest into the
/// policy row while the server forwards: the forwarder's next cycle finds
/// the row's digest is not its configuration's, alerts with
/// `audit_sink.digest_mismatch` and forwards nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn another_replicas_digest_in_the_row_stops_the_forwarding() {
    let runtime = RuntimeDb::create().await;
    let fixture = Fixture::load();
    let sink = Sink::start(&fixture).await;
    let ca = CaFile::new(&fixture.certificate("server_ca"));
    let vars = sink_vars(&sink.address.to_string(), &ca);
    append(&runtime.pool, "aud_1").await;

    let mut command = server_command(Some(&runtime.url));
    command.envs(vars.iter().cloned());
    let mut server = Running::spawn(command);
    server.address();
    eventually(Duration::from_secs(30), || async {
        cursor(&runtime.pool).await.0 == 3
    })
    .await;
    // As the other replica's mirror writes it: the new digest, no time.
    sqlx::query(
        "UPDATE instance_security_policy \
         SET audit_sink_config_digest = $1, audit_sink_validated_at = NULL",
    )
    .bind([0x5a_u8; 32].to_vec())
    .execute(&runtime.pool)
    .await
    .unwrap();
    append(&runtime.pool, "aud_2").await;
    let logs = server.wait_for(
        "alert=\"audit_sink.digest_mismatch\"",
        Duration::from_secs(30),
    );
    assert!(logs.contains(" ERROR "), "{logs}");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(cursor(&runtime.pool).await.0, 3);
    assert_eq!(sink.sequences(), [1, 2, 3]);

    server.sigterm();
    let (code, _) = server.exit_within(Duration::from_secs(30));
    assert_eq!(code, Some(0), "{}", server.logs());
    runtime.drop().await;
}

/// A sink configuration the server cannot build mirrors as no sink: a row
/// that held a digest and its validation time from an earlier start is
/// cleared to no digest and no time, at the same revision, with one
/// `change_sink` event and one WARN naming both columns; the server serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_unbuildable_sink_configuration_mirrors_as_no_sink() {
    let runtime = RuntimeDb::create().await;
    let fixture = Fixture::load();
    let sink = Sink::start(&fixture).await;
    let ca = CaFile::new(&fixture.certificate("server_ca"));
    let vars = sink_vars(&sink.address.to_string(), &ca);
    seed_validated(&runtime.pool, digest(&vars)).await;

    let mut command = server_command(Some(&runtime.url));
    // The endpoint without its CA file.
    command.env(ENDPOINT_VAR, sink.address.to_string());
    let mut server = Running::spawn(command);
    let address = server.address();
    assert_eq!(policy_sink(&runtime.pool).await, (None, false));
    let revision: i64 = sqlx::query_scalar("SELECT revision FROM instance_security_policy")
        .fetch_one(&runtime.pool)
        .await
        .unwrap();
    assert_eq!(revision, 1);
    assert_eq!(
        policy_events(&runtime.pool).await,
        ["instance_security_policy.change_sink"]
    );
    assert!(get_healthz(&address).starts_with("HTTP/1.1 200 OK"));

    server.sigterm();
    let (code, _) = server.exit_within(Duration::from_secs(30));
    let logs = server.logs();
    assert_eq!(code, Some(0), "{logs}");
    let changed: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains("alert=\"policy_mirror.changed\""))
        .collect();
    assert_eq!(changed.len(), 1, "{logs}");
    assert!(changed[0].contains(" WARN "), "{logs}");
    assert!(
        changed[0].contains("columns=audit_sink_config_digest,audit_sink_validated_at"),
        "{logs}"
    );
    assert!(changed[0].contains("sink=\"absent\""), "{logs}");
    assert!(
        logs.contains("alert=\"audit_sink.config_invalid\""),
        "{logs}"
    );
    assert!(!logs.contains(&sink.address.to_string()), "{logs}");
    runtime.drop().await;
}

/// What a handover test sets of the previous sink's variables.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PreviousVars {
    None,
    /// D's endpoint and CA file.
    Sink,
    /// D's endpoint alone: partial.
    Partial,
}

/// D6d at the binary: a server forwards to sink D through 3 (`aud_1`, the
/// mirror's `create`, the validation's `change_sink`) and stops; `aud_2`
/// is appended (4); the server starts again with sink E. Its mirror's
/// digest change is event 5 (outcome `success`), E's validation event 6
/// (outcome `validated`), and E's stream starts at 5: the cursor is handed
/// over, with no restart and no refusal. Returns the server's second logs
/// and what D received.
async fn hand_over_from_d_to_e(previous: PreviousVars) -> (String, Vec<i64>) {
    let runtime = RuntimeDb::create().await;
    let fixture = Fixture::load();
    let d = Sink::start(&fixture).await;
    let e = Sink::start(&fixture).await;
    let ca = CaFile::new(&fixture.certificate("server_ca"));
    let d_vars = sink_vars(&d.address.to_string(), &ca);
    append(&runtime.pool, "aud_1").await;

    let mut command = server_command(Some(&runtime.url));
    command.envs(d_vars.iter().cloned());
    let mut server = Running::spawn(command);
    server.address();
    eventually(Duration::from_secs(30), || async {
        cursor(&runtime.pool).await.0 == 3
    })
    .await;
    server.sigterm();
    let (code, _) = server.exit_within(Duration::from_secs(30));
    assert_eq!(code, Some(0), "{}", server.logs());
    append(&runtime.pool, "aud_2").await;

    let mut command = server_command(Some(&runtime.url));
    command.envs(sink_vars(&e.address.to_string(), &ca));
    let previous_vars = [
        (PREVIOUS_ENDPOINT_VAR, OsString::from(d.address.to_string())),
        (PREVIOUS_CA_FILE_VAR, ca.path.clone().into_os_string()),
    ];
    match previous {
        PreviousVars::None => {}
        PreviousVars::Sink => {
            command.envs(previous_vars.iter().cloned());
        }
        PreviousVars::Partial => {
            command.envs(previous_vars[..1].iter().cloned());
        }
    }
    let mut server = Running::spawn(command);
    let address = server.address();
    eventually(Duration::from_secs(30), || async {
        cursor(&runtime.pool).await.0 == 6
    })
    .await;
    assert_eq!(e.sequences(), [5, 6]);
    let outcomes: Vec<String> = sqlx::query_scalar(
        "SELECT outcome FROM audit_event \
         WHERE action = 'instance_security_policy.change_sink' ORDER BY sequence",
    )
    .fetch_all(&runtime.pool)
    .await
    .unwrap();
    assert_eq!(outcomes, ["validated", "success", "validated"]);
    assert!(get_healthz(&address).starts_with("HTTP/1.1 200 OK"));
    server.sigterm();
    let (code, _) = server.exit_within(Duration::from_secs(30));
    let logs = server.logs();
    assert_eq!(code, Some(0), "{logs}");
    assert!(
        logs.contains("the sink changed and the cursor was handed over"),
        "{logs}"
    );
    assert!(logs.contains("anchor=5 from=3"), "{logs}");
    assert!(!logs.contains("audit_sink.sink_changed"), "{logs}");
    assert!(!logs.contains("audit_sink.previous_drain_failed"), "{logs}");
    for sink in [&d, &e] {
        assert!(!logs.contains(&sink.address.to_string()), "{logs}");
    }
    runtime.drop().await;
    (logs, d.sequences())
}

/// Without the previous sink's variables, nothing is drained: D got
/// nothing after its cursor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_changed_sink_is_handed_over_at_the_sink_changed_event() {
    let (logs, d) = hand_over_from_d_to_e(PreviousVars::None).await;
    assert!(logs.contains("drain=\"absent\""), "{logs}");
    assert_eq!(d, [1, 2, 3]);
}

/// With D as the previous sink, D is drained through the sink-changed
/// event before the handover.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_previous_sink_is_drained_through_the_sink_changed_event() {
    let (logs, d) = hand_over_from_d_to_e(PreviousVars::Sink).await;
    assert!(logs.contains("drain=\"done\""), "{logs}");
    assert_eq!(d, [1, 2, 3, 4, 5]);
}

/// A partial previous configuration alerts once, naming the variable,
/// and blocks neither the handover nor the server.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_partial_previous_configuration_alerts_and_the_handover_goes_on() {
    let (logs, d) = hand_over_from_d_to_e(PreviousVars::Partial).await;
    let alerts: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains("alert=\"audit_sink.previous_config_invalid\""))
        .collect();
    assert_eq!(alerts.len(), 1, "{logs}");
    assert!(alerts[0].contains(" ERROR "), "{logs}");
    assert!(
        alerts[0].contains(&format!("variable=\"{PREVIOUS_CA_FILE_VAR}\"")),
        "{logs}"
    );
    assert!(logs.contains("drain=\"absent\""), "{logs}");
    assert_eq!(d, [1, 2, 3]);
}
