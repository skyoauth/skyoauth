//! The audit sink tests' TLS fixture reader and a minimal in-process TLS
//! acceptor that can misbehave.
//!
//! The certificates and keys are the committed test-only set of
//! `tests/conformance/fixtures/_tls/tls.test-key.json` (D6 "Test
//! certificates"), read at run time. Tests fix the clock of both sides at
//! the fixture's `clock` through `rustls`'s time provider, so no result
//! depends on the day a test runs.
//!
//! The acceptor accepts one connection and drives a `rustls` server
//! connection by hand over a `tokio` TCP stream, so a test can place a
//! `close_notify` or a reset exactly where it needs one.

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_rustls::rustls::{
    self, RootCertStore, ServerConfig, ServerConnection,
    pki_types::{CertificateDer, PrivateKeyDer, UnixTime, pem::PemObject},
    server::WebPkiClientVerifier,
    time_provider::TimeProvider,
};

/// The committed TLS fixture set.
pub(super) struct Fixture {
    json: serde_json::Value,
}

impl Fixture {
    pub(super) fn load() -> Self {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../tests/conformance/fixtures/_tls/tls.test-key.json"
        );
        let text = std::fs::read_to_string(path).expect("the TLS fixture is readable");
        Self {
            json: serde_json::from_str(&text).expect("the TLS fixture is JSON"),
        }
    }

    fn entry(&self, name: &str) -> &serde_json::Value {
        ["certificates", "key_files"]
            .iter()
            .flat_map(|list| self.json[*list].as_array().expect("a fixture list"))
            .find(|entry| entry["name"] == name)
            .unwrap_or_else(|| panic!("no fixture entry {name}"))
    }

    /// The PEM certificate of the entry `name`.
    pub(super) fn certificate(&self, name: &str) -> String {
        self.entry(name)["certificate"]
            .as_str()
            .expect("a certificate")
            .to_owned()
    }

    /// The PEM private key of the entry `name`.
    pub(super) fn private_key(&self, name: &str) -> String {
        self.entry(name)["private_key"]
            .as_str()
            .expect("a private key")
            .to_owned()
    }

    /// The subjectAltName of `server_sentinel`, which must appear in no
    /// output of the audit sink module.
    pub(super) fn sentinel(&self) -> String {
        self.json["sentinel_san"]
            .as_str()
            .expect("the sentinel")
            .to_owned()
    }

    /// The fixture's clock, at which every good certificate is valid.
    pub(super) fn clock(&self) -> Arc<dyn TimeProvider> {
        let seconds = self.json["clock_unix"].as_u64().expect("the clock");
        Arc::new(FixedClock(UnixTime::since_unix_epoch(Duration::from_secs(
            seconds,
        ))))
    }
}

#[derive(Debug)]
struct FixedClock(UnixTime);

impl TimeProvider for FixedClock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(self.0)
    }
}

/// What the acceptor does with its one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Behaviour {
    /// Completes the handshake, waits for the client's `close_notify` and
    /// FIN, answers with its own `close_notify` and closes with a FIN.
    Clean,
    /// Accepts the TCP connection and never reads or writes.
    Stall,
    /// Reads the first bytes of the client's handshake, then drops the
    /// connection.
    CloseInHandshake,
    /// Sends its `close_notify` in the same write as its handshake flight,
    /// before the client could send anything after the handshake.
    CloseEarly,
    /// Completes the handshake, reads the client's `close_notify`, and
    /// never answers it.
    NeverReplyToClose,
    /// Answers the client's `close_notify` with a FIN and no
    /// `close_notify`.
    NoCloseNotify,
    /// Answers the client's `close_notify` with its own, then resets the
    /// connection instead of a FIN.
    ResetAfterClose,
    /// Sends application data after the client's `close_notify`, then
    /// closes cleanly.
    DataAfterClose,
}

/// What the acceptor saw.
#[derive(Debug, Default, Clone)]
pub(super) struct Report {
    /// The handshake completed.
    pub(super) handshake: bool,
    /// The client presented a certificate (mutual TLS).
    pub(super) client_certificate: bool,
    /// The client's `close_notify` arrived.
    pub(super) client_close_notify: bool,
    /// The application data the client sent before its `close_notify`.
    pub(super) data: Vec<u8>,
}

/// A running acceptor; dropping it stops it.
pub(super) struct Acceptor {
    pub(super) address: SocketAddr,
    task: Option<JoinHandle<Report>>,
}

/// How long [`Behaviour::Stall`] and [`Behaviour::NeverReplyToClose`] hold
/// a connection of an [`Acceptor`].
const HOLD: Duration = Duration::from_secs(60);

/// How long they hold one of [`Acceptors`], so that its report arrives.
const SHORT_HOLD: Duration = Duration::from_secs(2);

/// A running acceptor of several connections in turn, one per behaviour;
/// dropping it stops it.
pub(super) struct Acceptors {
    pub(super) address: SocketAddr,
    task: Option<JoinHandle<Vec<Report>>>,
}

impl Acceptor {
    /// Listens on `127.0.0.1` with the fixture's `server` certificate and
    /// key and, if `client_ca` names a CA, requires a client certificate
    /// that chains to it.
    pub(super) async fn start(
        fixture: &Fixture,
        server: &str,
        client_ca: Option<&str>,
        behaviour: Behaviour,
    ) -> Self {
        let config = server_config(fixture, server, client_ca);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            serve(tcp, config, behaviour, HOLD).await
        });
        Self {
            address,
            task: Some(task),
        }
    }

    /// Waits for the acceptor to finish its connection.
    pub(super) async fn report(mut self) -> Report {
        let task = self.task.take().unwrap();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the acceptor finishes")
            .expect("the acceptor does not panic")
    }
}

impl Drop for Acceptor {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl Acceptors {
    /// As [`Acceptor::start`] without a client CA, but accepts one
    /// connection per behaviour, in turn, each served in a task of its own,
    /// and holds a stalled or silent connection for 2 seconds only.
    pub(super) async fn start(fixture: &Fixture, server: &str, behaviours: Vec<Behaviour>) -> Self {
        let config = server_config(fixture, server, None);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut served = Vec::new();
            for behaviour in behaviours {
                let (tcp, _) = listener.accept().await.unwrap();
                let config = Arc::clone(&config);
                served.push(tokio::spawn(serve(tcp, config, behaviour, SHORT_HOLD)));
            }
            let mut reports = Vec::new();
            for task in served {
                reports.push(task.await.unwrap());
            }
            reports
        });
        Self {
            address,
            task: Some(task),
        }
    }

    /// Waits for every connection to finish.
    pub(super) async fn reports(mut self) -> Vec<Report> {
        let task = self.task.take().unwrap();
        tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .expect("the acceptor finishes")
            .expect("the acceptor does not panic")
    }
}

impl Drop for Acceptors {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

/// The server configuration with the fixture's `server` certificate and
/// key, requiring a client certificate that chains to `client_ca` if given.
fn server_config(fixture: &Fixture, server: &str, client_ca: Option<&str>) -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_details(provider.clone(), fixture.clock())
        .with_safe_default_protocol_versions()
        .unwrap();
    let builder = match client_ca {
        None => builder.with_no_client_auth(),
        Some(ca) => {
            let mut roots = RootCertStore::empty();
            roots
                .add(CertificateDer::from_pem_slice(fixture.certificate(ca).as_bytes()).unwrap())
                .unwrap();
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .unwrap();
            builder.with_client_cert_verifier(verifier)
        }
    };
    let config = builder
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(fixture.certificate(server).as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(fixture.private_key(server).as_bytes()).unwrap(),
        )
        .unwrap();
    Arc::new(config)
}

async fn serve(
    mut tcp: TcpStream,
    config: Arc<ServerConfig>,
    behaviour: Behaviour,
    hold: Duration,
) -> Report {
    let mut report = Report::default();
    match behaviour {
        Behaviour::Stall => {
            tokio::time::sleep(hold).await;
            return report;
        }
        Behaviour::CloseInHandshake => {
            let mut buffer = [0u8; 16];
            // Dropping the connection closes it (a reset, with the rest
            // of the client's hello unread).
            let _ = tcp.read(&mut buffer).await;
            return report;
        }
        _ => {}
    }
    let mut conn = ServerConnection::new(config).unwrap();
    if handshake(&mut conn, &mut tcp, behaviour).await.is_err() {
        read_to_end(&mut tcp).await;
        return report;
    }
    report.handshake = true;
    report.client_certificate = conn.peer_certificates().is_some();
    if wait_for_close_notify(&mut conn, &mut tcp, &mut report.data)
        .await
        .is_err()
    {
        read_to_end(&mut tcp).await;
        return report;
    }
    report.client_close_notify = true;
    read_to_end(&mut tcp).await;
    match behaviour {
        Behaviour::NeverReplyToClose => {
            tokio::time::sleep(hold).await;
        }
        Behaviour::NoCloseNotify => {
            let _ = tcp.shutdown().await;
        }
        Behaviour::ResetAfterClose => {
            conn.send_close_notify();
            let _ = flush(&mut conn, &mut tcp).await;
            // Let the close_notify reach the client before the reset.
            tokio::time::sleep(Duration::from_millis(100)).await;
            tcp.set_zero_linger().unwrap();
        }
        Behaviour::DataAfterClose => {
            let _ = rustls_write(&mut conn, b"unexpected");
            conn.send_close_notify();
            let _ = flush(&mut conn, &mut tcp).await;
            let _ = tcp.shutdown().await;
        }
        _ => {
            conn.send_close_notify();
            let _ = flush(&mut conn, &mut tcp).await;
            let _ = tcp.shutdown().await;
        }
    }
    report
}

fn rustls_write(conn: &mut ServerConnection, data: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    conn.writer().write_all(data)
}

/// Writes everything `rustls` has queued, in one write.
async fn flush(conn: &mut ServerConnection, tcp: &mut TcpStream) -> io::Result<()> {
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out)?;
    }
    tcp.write_all(&out).await
}

/// Reads one chunk into `rustls`; `false` at the end of the stream. On a
/// TLS error, sends the alert `rustls` queued.
async fn receive(conn: &mut ServerConnection, tcp: &mut TcpStream) -> io::Result<bool> {
    let mut buffer = [0u8; 8192];
    let n = tcp.read(&mut buffer).await?;
    if n == 0 {
        return Ok(false);
    }
    let mut rest = &buffer[..n];
    while !rest.is_empty() {
        conn.read_tls(&mut rest)?;
        if let Err(error) = conn.process_new_packets() {
            let _ = flush(conn, tcp).await;
            return Err(io::Error::other(error));
        }
    }
    Ok(true)
}

async fn handshake(
    conn: &mut ServerConnection,
    tcp: &mut TcpStream,
    behaviour: Behaviour,
) -> io::Result<()> {
    while conn.is_handshaking() {
        if conn.wants_write() {
            if behaviour == Behaviour::CloseEarly {
                // The whole server flight is queued: append the close_notify.
                conn.send_close_notify();
                flush(conn, tcp).await?;
                return Err(io::Error::other("closed early"));
            }
            flush(conn, tcp).await?;
            continue;
        }
        if !receive(conn, tcp).await? {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    flush(conn, tcp).await
}

/// Reads until the client's `close_notify` arrives, keeping the
/// application data before it in `data`.
async fn wait_for_close_notify(
    conn: &mut ServerConnection,
    tcp: &mut TcpStream,
    data: &mut Vec<u8>,
) -> io::Result<()> {
    use std::io::Read as _;
    let mut buffer = [0u8; 512];
    loop {
        match conn.reader().read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => data.extend_from_slice(&buffer[..n]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if !receive(conn, tcp).await? {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
            Err(error) => return Err(error),
        }
    }
}

/// Reads and discards until the client's FIN, so that closing sends a FIN
/// and not a reset.
async fn read_to_end(tcp: &mut TcpStream) {
    let mut buffer = [0u8; 4096];
    let drain = async {
        while let Ok(n) = tcp.read(&mut buffer).await {
            if n == 0 {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(10), drain).await;
}
