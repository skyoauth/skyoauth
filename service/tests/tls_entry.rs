//! The database TLS default, proven at the real entry point.
//!
//! These tests run the built `skyoauth-service migrate` binary as a child
//! process, with `PGSSLMODE` set on the child only, against a fake server
//! that answers sqlx's `SSLRequest` with "no TLS". What the client does next
//! shows the SSL mode it ended up with:
//!
//! - `verify-full` (and `require`) give up; no startup message follows;
//! - `prefer` falls back to plaintext and sends the startup message;
//! - `disable` never sends an `SSLRequest` at all.
//!
//! No database is needed. The fake server listens on `127.0.0.1`; the URL
//! reaches it as `0.0.0.0`, which counts as a remote host (it is not
//! loopback) but connects to the local machine on Linux and macOS.
//!
//! One fake server answers the `SSLRequest` with "TLS" instead and reads
//! only the client's TLS ClientHello, to see the key exchange groups the
//! database client offers.
//!
//! The child's database settings come from the test alone: the ones it
//! would inherit from the test process are removed (`DATABASE_SETTINGS`).

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    process::{Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use tokio_rustls::rustls::{NamedGroup, server::Acceptor};

/// How long one `migrate` run may take before it is killed. Each run fails
/// within the 1-second acquire timeout; the margin is for slow CI machines.
const DEADLINE: Duration = Duration::from_secs(30);

/// The first eight bytes of a PostgreSQL `SSLRequest`.
const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
const SECRET: &str = "s3cr3t-pw-tls";

/// What one client connection did.
#[derive(Debug, Clone, Copy)]
struct Connection {
    /// The first packet was an `SSLRequest`.
    ssl_request: bool,
    /// More bytes (the startup message) arrived after the "no TLS" answer.
    startup_after_refusal: bool,
}

/// A fake PostgreSQL server that records what `handle` observes of each
/// client connection; [`FakeServer::start`]'s refuses TLS.
struct FakeServer<T = Connection> {
    port: u16,
    stop: Arc<AtomicBool>,
    seen: Arc<Mutex<Vec<T>>>,
    handle: thread::JoinHandle<()>,
}

impl FakeServer {
    fn start() -> Self {
        Self::start_with(serve)
    }
}

impl<T: Clone + Send + 'static> FakeServer<T> {
    fn start_with(handle_connection: fn(TcpStream) -> T) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let handle = {
            let (stop, seen) = (stop.clone(), seen.clone());
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let outcome = handle_connection(stream);
                            seen.lock().unwrap().push(outcome);
                        }
                        Err(_) => thread::sleep(Duration::from_millis(10)),
                    }
                }
            })
        };
        Self {
            port,
            stop,
            seen,
            handle,
        }
    }

    fn finish(self) -> Vec<T> {
        self.stop.store(true, Ordering::Relaxed);
        self.handle.join().unwrap();
        self.seen.lock().unwrap().clone()
    }
}

fn serve(mut stream: TcpStream) -> Connection {
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut first = [0u8; 8];
    if stream.read_exact(&mut first).is_err() {
        return Connection {
            ssl_request: false,
            startup_after_refusal: false,
        };
    }
    let ssl_request = first == SSL_REQUEST;
    let mut startup_after_refusal = false;
    if ssl_request {
        stream.write_all(b"N").unwrap();
        let mut more = [0u8; 16];
        startup_after_refusal = matches!(stream.read(&mut more), Ok(n) if n > 0);
    }
    Connection {
        ssl_request,
        startup_after_refusal,
    }
}

/// Answers the `SSLRequest` with "TLS" and reads the client's TLS
/// ClientHello, then closes the connection without a handshake. Returns the
/// key exchange groups the ClientHello offers, in its order; `None` when
/// no `SSLRequest` or no ClientHello arrived.
fn read_client_hello_groups(mut stream: TcpStream) -> Option<Vec<NamedGroup>> {
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut first = [0u8; 8];
    if stream.read_exact(&mut first).is_err() || first != SSL_REQUEST {
        return None;
    }
    stream.write_all(b"S").unwrap();
    let mut acceptor = Acceptor::default();
    loop {
        if acceptor.read_tls(&mut stream).ok()? == 0 {
            return None;
        }
        if let Some(accepted) = acceptor.accept().ok()? {
            return Some(accepted.client_hello().named_groups()?.to_vec());
        }
    }
}

/// Runs `skyoauth-service migrate` against `url`, with `pgsslmode` set on
/// the child only, and returns the fake server's observations and the output.
fn migrate_against_fake_server(
    url_for: impl Fn(u16) -> String,
    pgsslmode: Option<&str>,
) -> (Vec<Connection>, Output) {
    migrate_with_env(url_for, pgsslmode, None)
}

/// As [`migrate_against_fake_server`], also setting `PGHOSTADDR` on the child.
fn migrate_with_env(
    url_for: impl Fn(u16) -> String,
    pgsslmode: Option<&str>,
    pghostaddr: Option<&str>,
) -> (Vec<Connection>, Output) {
    let server = FakeServer::start();
    let output = run_migrate(&url_for(server.port), pgsslmode, pghostaddr);
    (server.finish(), output)
}

/// The database settings that the child would otherwise inherit from the
/// test process, each removed from its environment so that only the URL a
/// test supplies picks the server: `migrate` connects with
/// `SKYOAUTH_DATABASE_MIGRATE_URL` in preference to `SKYOAUTH_DATABASE_URL`
/// (with its runtime role, it would also grant privileges), and sqlx reads
/// the `PG*` variables for what the URL leaves out (`PGHOSTADDR` changes the
/// address it dials; the certificate and key files are read before the
/// ClientHello).
const DATABASE_SETTINGS: [&str; 18] = [
    "SKYOAUTH_DATABASE_URL",
    "SKYOAUTH_DATABASE_MIGRATE_URL",
    "SKYOAUTH_DATABASE_RUNTIME_ROLE",
    "SKYOAUTH_DATABASE_MAX_CONNECTIONS",
    "SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS",
    "PGHOST",
    "PGHOSTADDR",
    "PGPORT",
    "PGUSER",
    "PGPASSWORD",
    "PGPASSFILE",
    "PGDATABASE",
    "PGSSLMODE",
    "PGSSLROOTCERT",
    "PGSSLCERT",
    "PGSSLKEY",
    "PGAPPNAME",
    "PGOPTIONS",
];

/// Runs `skyoauth-service migrate` with `url`, and `pgsslmode` and
/// `pghostaddr` set on the child only, and returns its output.
fn run_migrate(url: &str, pgsslmode: Option<&str>, pghostaddr: Option<&str>) -> Output {
    let command = Command::new(env!("CARGO_BIN_EXE_skyoauth-service"));
    run_migrate_with(command, url, pgsslmode, pghostaddr)
}

/// [`run_migrate`] with `command` as the starting point, so a test can set
/// what an inherited environment would hold: every [`DATABASE_SETTINGS`]
/// variable is removed from it first.
fn run_migrate_with(
    mut command: Command,
    url: &str,
    pgsslmode: Option<&str>,
    pghostaddr: Option<&str>,
) -> Output {
    for var in DATABASE_SETTINGS {
        command.env_remove(var);
    }
    command
        .arg("migrate")
        .env("SKYOAUTH_DATABASE_URL", url)
        .env("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "1")
        .env("NO_COLOR", "1")
        .env("RUST_LOG", "info");
    if let Some(mode) = pgsslmode {
        command.env("PGSSLMODE", mode);
    }
    if let Some(address) = pghostaddr {
        command.env("PGHOSTADDR", address);
    }
    output_within(&mut command, DEADLINE)
}

/// Runs `command` to completion and collects its output, killing it if it
/// is still running after `deadline`. stdout and stderr are drained on their
/// own threads, so a chatty child cannot block on a full pipe.
fn output_within(command: &mut Command, deadline: Duration) -> Output {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let drain = |mut pipe: Box<dyn Read + Send>| {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            pipe.read_to_end(&mut bytes).unwrap();
            bytes
        })
    };
    let stdout = drain(Box::new(child.stdout.take().unwrap()));
    let stderr = drain(Box::new(child.stderr.take().unwrap()));
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            let (stdout, stderr) = (stdout.join().unwrap(), stderr.join().unwrap());
            panic!(
                "migrate did not finish within {deadline:?}:\n{}{}",
                String::from_utf8_lossy(&stdout),
                String::from_utf8_lossy(&stderr)
            );
        }
        thread::sleep(Duration::from_millis(20));
    };
    Output {
        status,
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    }
}

fn all_output(output: &Output) -> String {
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    text
}

/// The log lines carrying the weak-TLS WARN.
fn weak_tls_warnings(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| line.contains("weaker than verify-full"))
        .collect()
}

#[test]
fn a_remote_host_without_sslmode_ignores_pgsslmode_and_refuses_plaintext() {
    for pgsslmode in [
        None,
        Some("disable"),
        Some("allow"),
        Some("prefer"),
        Some("require"),
        Some("verify-ca"),
    ] {
        let (seen, output) = migrate_against_fake_server(
            |port| format!("postgres://skyoauth:{SECRET}@0.0.0.0:{port}/skyoauth"),
            pgsslmode,
        );
        assert_eq!(output.status.code(), Some(1), "{pgsslmode:?}");
        assert!(!seen.is_empty(), "{pgsslmode:?}: no connection was made");
        for connection in &seen {
            assert!(
                connection.ssl_request,
                "{pgsslmode:?}: the client skipped TLS: {connection:?}"
            );
            assert!(
                !connection.startup_after_refusal,
                "{pgsslmode:?}: the client fell back to plaintext: {connection:?}"
            );
        }
        let text = all_output(&output);
        assert!(!text.contains(SECRET), "{pgsslmode:?}: {text}");
        assert!(!text.contains("weaker than verify-full"), "{text}");
    }
}

#[test]
fn an_explicit_weaker_mode_for_a_remote_host_is_honored_with_a_warning() {
    let (seen, output) = migrate_against_fake_server(
        |port| format!("postgres://skyoauth:{SECRET}@0.0.0.0:{port}/skyoauth?sslmode=prefer"),
        Some("verify-full"),
    );
    assert!(
        seen.iter()
            .any(|c| c.ssl_request && c.startup_after_refusal),
        "the explicit prefer should fall back to plaintext: {seen:?}"
    );
    let text = all_output(&output);
    let warnings = weak_tls_warnings(&text);
    assert_eq!(warnings.len(), 1, "{text}");
    assert!(warnings[0].contains("WARN"), "{text}");
    assert!(warnings[0].contains("host=\"0.0.0.0\""), "{text}");
    assert!(!text.contains(SECRET), "{text}");
}

/// The WARN names the dialed `hostaddr` as well as the host name.
#[test]
fn the_warning_for_a_remote_hostaddr_names_the_address() {
    let (seen, output) = migrate_against_fake_server(
        |port| {
            format!(
                "postgres://skyoauth:{SECRET}@localhost:{port}/skyoauth?hostaddr=0.0.0.0&sslmode=prefer"
            )
        },
        None,
    );
    assert!(
        seen.iter()
            .any(|c| c.ssl_request && c.startup_after_refusal),
        "the explicit prefer should fall back to plaintext: {seen:?}"
    );
    let text = all_output(&output);
    let warnings = weak_tls_warnings(&text);
    assert_eq!(warnings.len(), 1, "{text}");
    assert!(warnings[0].contains("host=\"localhost\""), "{text}");
    assert!(warnings[0].contains("hostaddr=0.0.0.0"), "{text}");
    assert!(text.contains("hostaddr: Some(0.0.0.0)"), "{text}");
    assert!(!text.contains(SECRET), "{text}");
}

#[test]
fn a_loopback_host_without_sslmode_uses_prefer_whatever_pgsslmode_says() {
    for pgsslmode in [None, Some("disable"), Some("verify-full")] {
        let (seen, output) = migrate_against_fake_server(
            |port| format!("postgres://skyoauth:{SECRET}@127.0.0.1:{port}/skyoauth"),
            pgsslmode,
        );
        assert!(
            seen.iter()
                .any(|c| c.ssl_request && c.startup_after_refusal),
            "{pgsslmode:?}: expected an SSLRequest followed by plaintext: {seen:?}"
        );
        let text = all_output(&output);
        assert!(!text.contains("weaker than verify-full"), "{text}");
        assert!(!text.contains(SECRET), "{text}");
    }
}

/// sqlx dials `hostaddr` in preference to the host name, so the TLS default
/// follows the address: a loopback name with a non-loopback address is remote.
#[test]
fn a_loopback_name_with_a_remote_hostaddr_still_refuses_plaintext() {
    let by_url = |port: u16| {
        format!("postgres://skyoauth:{SECRET}@localhost:{port}/skyoauth?hostaddr=0.0.0.0")
    };
    let by_env = |port: u16| format!("postgres://skyoauth:{SECRET}@localhost:{port}/skyoauth");
    for (what, (seen, output)) in [
        ("hostaddr in the URL", migrate_with_env(by_url, None, None)),
        (
            "PGHOSTADDR in the environment",
            migrate_with_env(by_env, Some("disable"), Some("0.0.0.0")),
        ),
    ] {
        assert!(!seen.is_empty(), "{what}: the fixture was not dialed");
        for connection in &seen {
            assert!(connection.ssl_request, "{what}: {connection:?}");
            assert!(!connection.startup_after_refusal, "{what}: {connection:?}");
        }
        assert!(!all_output(&output).contains(SECRET), "{what}");
    }
}

/// The reverse: a remote-looking name whose address is loopback is local.
#[test]
fn a_remote_name_with_a_loopback_hostaddr_uses_prefer() {
    let (seen, output) = migrate_against_fake_server(
        |port| {
            format!("postgres://skyoauth:{SECRET}@db.example:{port}/skyoauth?hostaddr=127.0.0.1")
        },
        None,
    );
    assert!(
        seen.iter()
            .any(|c| c.ssl_request && c.startup_after_refusal),
        "{seen:?}"
    );
    let text = all_output(&output);
    assert!(!text.contains("weaker than verify-full"), "{text}");
    assert!(!text.contains(SECRET), "{text}");
}

/// An encoded `sslmode` key is still an explicit mode.
#[test]
fn an_encoded_sslmode_key_is_honored_on_a_loopback_host() {
    let (seen, _) = migrate_against_fake_server(
        |port| {
            format!("postgres://skyoauth:{SECRET}@127.0.0.1:{port}/skyoauth?ssl%6Dode=verify-full")
        },
        Some("disable"),
    );
    assert!(!seen.is_empty());
    for connection in &seen {
        assert!(connection.ssl_request, "{connection:?}");
        assert!(!connection.startup_after_refusal, "{connection:?}");
    }
}

/// The database client's TLS ClientHello offers the hybrid post-quantum
/// group X25519MLKEM768 first, then X25519. sqlx builds that client itself
/// from the `aws-lc-rs` default provider, whose order comes from `rustls`'s
/// `prefer-post-quantum` feature (`service/Cargo.toml`); this reads the
/// order off the wire of the built binary, so it also fails if sqlx used
/// another provider or order.
#[test]
fn the_database_client_hello_offers_the_hybrid_group_first() {
    let server = FakeServer::start_with(read_client_hello_groups);
    let url = format!(
        "postgres://skyoauth:{SECRET}@127.0.0.1:{}/skyoauth?sslmode=require",
        server.port
    );
    let output = run_migrate(&url, None, None);
    let seen = server.finish();
    assert_eq!(output.status.code(), Some(1), "{}", all_output(&output));
    assert!(!seen.is_empty(), "no connection was made");
    for groups in &seen {
        let groups = groups.as_deref().expect("a ClientHello with its groups");
        assert_eq!(
            groups.get(..2),
            Some(&[NamedGroup::X25519MLKEM768, NamedGroup::X25519][..]),
            "{groups:?}"
        );
    }
    assert!(!all_output(&output).contains(SECRET));
}

/// The child reaches only the server of the URL a test supplies, whatever
/// database settings the test process holds: a migrate URL (which `migrate`
/// prefers, and which here names a second fake server), a runtime role, a
/// `PGHOSTADDR` and certificate files are set on the command before the
/// shared builder runs, as an inherited environment would hold them, and
/// the supplied server still receives the ClientHello.
#[test]
fn inherited_database_settings_do_not_redirect_the_child() {
    let server = FakeServer::start_with(read_client_hello_groups);
    let decoy = FakeServer::start_with(read_client_hello_groups);
    let mut inherited = Command::new(env!("CARGO_BIN_EXE_skyoauth-service"));
    inherited
        .env(
            "SKYOAUTH_DATABASE_MIGRATE_URL",
            format!(
                "postgres://skyoauth:{SECRET}@127.0.0.1:{}/skyoauth?sslmode=require",
                decoy.port
            ),
        )
        .env("SKYOAUTH_DATABASE_RUNTIME_ROLE", "skyoauth_runtime")
        .env("PGHOSTADDR", "192.0.2.1")
        .env("PGSSLROOTCERT", "/nonexistent/root.pem")
        .env("PGSSLCERT", "/nonexistent/client.pem")
        .env("PGSSLKEY", "/nonexistent/client.key");
    let url = format!(
        "postgres://skyoauth:{SECRET}@127.0.0.1:{}/skyoauth?sslmode=require",
        server.port
    );
    let output = run_migrate_with(inherited, &url, None, None);
    let (seen, decoyed) = (server.finish(), decoy.finish());
    let text = all_output(&output);
    assert!(decoyed.is_empty(), "the migrate URL was used: {text}");
    assert!(!seen.is_empty(), "no connection was made: {text}");
    assert!(seen.iter().all(Option::is_some), "{seen:?}: {text}");
    assert!(!text.contains(SECRET));
}
