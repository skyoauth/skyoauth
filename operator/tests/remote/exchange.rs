//! The instance read (`skyoauth_operator::remote::read_instance_identity`)
//! against in-process servers: `std` TCP listeners on 127.0.0.1, port 0,
//! each serving one connection (or a few in turn: `decisions`) on a
//! thread of its own, as a `rustls` TLS
//! 1.3 server with the shared TLS fixture's certificates
//! (`tests/conformance/fixtures/_tls/tls.test-key.json`) or as a plain
//! socket that answers canned bytes. Both sides run at the fixture's clock
//! (a time is always injected). Each server records what it saw: the
//! request's bytes, the client's certificates, and what a plain socket
//! read after its answer.
//!
//! - a good server answers the instance identity: the request is the
//!   client's fixed bytes, the steps come in order, the client's chain is
//!   sent as given (a garbage intermediate included, after a leaf its trust
//!   anchor issued);
//! - an `instance_id` that is not `--instance-id` is a refusal (exit 1);
//! - a server certificate of another CA, of another name, expired or not
//!   yet valid ends the handshake, nothing sent; `--server-name` names the
//!   name to check;
//! - a server of TLS 1.2 or 1.1 (a canned ServerHello: the `rustls` server
//!   here is built without TLS 1.2) gets a `protocol_version` alert and
//!   nothing else; a server that selects no ALPN protocol, or offers only
//!   `h2`, or asks for no client certificate, gets no request;
//! - a client certificate the server refuses ends the read (exit 6);
//! - the idle and the total wait, before and after the request is sent;
//!   waits too long for the clock to add;
//! - a stream that ends mid-response without `close_notify` is cut off;
//!   a response is read as it arrives, in pieces, up to its caps, and taken
//!   once complete on a stream left open;
//! - each malformed response, the header block at its cap and one byte
//!   over, each status the client never takes, each catalogue error with
//!   its status (a refusal) and every other error body (exit 6); and no
//!   error shows the endpoint, an instance ID or a byte of the response.
//!
//! Every wait of a test is bounded ([`TEST_WAIT`]).

use std::{
    fs,
    io::{self, Read as _, Write as _},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    os::unix::fs::PermissionsExt as _,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use rustls::{
    AlertDescription, DigitallySignedStruct, DistinguishedName, HandshakeKind, RootCertStore,
    ServerConfig, ServerConnection, SignatureScheme,
    client::danger::HandshakeSignatureValid,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, UnixTime, pem::PemObject as _},
    server::{
        WebPkiClientVerifier,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
    time_provider::TimeProvider,
    version::TLS13,
};
use serde_json::Value;
use skyoauth_operator::remote::{
    CertificateChain, ClientKey, ClientTls, CredentialFlag, Endpoint, Handshake, InstanceId,
    InstanceIdentity, Malformed, NotSent, ReadFailure, RemoteError, ServerName, Step, Waits,
    read_instance_identity,
};

use crate::support::fixtures_dir;

/// The bound of every wait of a test.
pub(crate) const TEST_WAIT: Duration = Duration::from_secs(10);

/// The fixture's clock (`clock_unix`), 2026-06-01T00:00:00Z.
const CLOCK: u64 = 1_780_272_000;

/// The `--instance-id` of every test.
pub(crate) const INSTANCE: &str = "0b5c8f2e-6a41-4c1d-9e73-2f8a5d0c9b14";

/// Another installation's `instance_id`.
pub(crate) const OTHER_INSTANCE: &str = "7d2e9a10-3f4b-4c8d-a1e6-5b0f2c9d8e73";

/// A DER SEQUENCE that is no certificate, as a PEM section.
const GARBAGE_PEM: &str = "-----BEGIN CERTIFICATE-----\nMAMCAQA=\n-----END CERTIFICATE-----\n";

/// Waits that never run out in a test that does not wait for them.
pub(crate) const LONG: Waits = Waits {
    total: TEST_WAIT,
    idle: TEST_WAIT,
};

/// The fixture's clock, for both sides.
#[derive(Debug)]
struct FixedTime;

impl TimeProvider for FixedTime {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(CLOCK)))
    }
}

/// A fresh directory under the system's temporary directory, removed when
/// dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "skyoauth-remote-exchange-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    /// Writes `text` to `name`, of mode 0600, and returns its path.
    fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The shared TLS fixture, parsed, its clock checked.
pub(crate) fn fixture() -> Value {
    let path = fixtures_dir().join("_tls/tls.test-key.json");
    let fixture: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(fixture["clock_unix"], CLOCK);
    fixture
}

/// The member `member` of the fixture's certificate entry `name`.
fn entry<'a>(fixture: &'a Value, name: &str, member: &str) -> &'a str {
    fixture["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == name)
        .and_then(|entry| entry[member].as_str())
        .unwrap_or_else(|| panic!("no {member} of {name}"))
}

/// The DER of the fixture's certificate `name`.
fn certificate(fixture: &Value, name: &str) -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(entry(fixture, name, "certificate").as_bytes()).unwrap()
}

/// The client of `cert` (PEM text, its chain) and `client`'s key,
/// trusting the server CA, at the fixture's clock.
fn client_of(fixture: &Value, cert: &str, client: &str) -> ClientTls {
    let dir = TempDir::new();
    let ca = CertificateChain::load(
        &dir.file("ca.pem", entry(fixture, "server_ca", "certificate")),
        CredentialFlag::Ca,
    )
    .unwrap();
    let cert = CertificateChain::load(&dir.file("cert.pem", cert), CredentialFlag::Cert).unwrap();
    let key = ClientKey::load(&dir.file("key.pem", entry(fixture, client, "private_key"))).unwrap();
    ClientTls::new(&ca, &cert, key, Arc::new(FixedTime)).unwrap()
}

/// The client of the fixture's `client`.
pub(crate) fn client(fixture: &Value, client: &str) -> ClientTls {
    client_of(fixture, entry(fixture, client, "certificate"), client)
}

/// How a TLS server asks for the client's certificate.
#[derive(Clone, Copy)]
pub(crate) enum ClientAuth {
    /// Required, chaining to the client CA.
    Required,
    /// Not asked for.
    None,
    /// Asked for, chaining to the client CA, with only RSA signature
    /// schemes offered (none an Ed25519 or P-256 key signs with); required
    /// or optional (an empty certificate taken).
    RsaSchemesOnly { required: bool },
}

/// A client certificate verifier that offers only RSA signature schemes,
/// otherwise `inner`'s.
#[derive(Debug)]
struct RsaSchemesOnly {
    inner: Arc<dyn ClientCertVerifier>,
    required: bool,
}

impl ClientCertVerifier for RsaSchemesOnly {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.required
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.inner
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

/// A TLS 1.3 server's configuration: `leaf` and its key, the client
/// authentication, the ALPN protocols; no tickets.
pub(crate) fn server_config(
    fixture: &Value,
    leaf: &str,
    auth: ClientAuth,
    alpn: &[&[u8]],
) -> Arc<ServerConfig> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_details(provider.clone(), Arc::new(FixedTime))
        .with_protocol_versions(&[&TLS13])
        .unwrap();
    let builder = match auth {
        ClientAuth::Required => {
            let mut roots = RootCertStore::empty();
            roots.add(certificate(fixture, "client_ca")).unwrap();
            builder.with_client_cert_verifier(
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                    .build()
                    .unwrap(),
            )
        }
        ClientAuth::None => builder.with_no_client_auth(),
        ClientAuth::RsaSchemesOnly { required } => {
            let mut roots = RootCertStore::empty();
            roots.add(certificate(fixture, "client_ca")).unwrap();
            let inner = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .allow_unauthenticated()
                .build()
                .unwrap();
            builder.with_client_cert_verifier(Arc::new(RsaSchemesOnly { inner, required }))
        }
    };
    let key =
        PrivateKeyDer::from_pem_slice(entry(fixture, leaf, "private_key").as_bytes()).unwrap();
    let mut config = builder
        .with_single_cert(vec![certificate(fixture, leaf)], key)
        .unwrap();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    config.send_tls13_tickets = 0;
    Arc::new(config)
}

/// The admin listener's configuration: the good server leaf, the client
/// CA, `http/1.1`.
pub(crate) fn good_server(fixture: &Value) -> Arc<ServerConfig> {
    server_config(
        fixture,
        "server_localhost",
        ClientAuth::Required,
        &[b"http/1.1"],
    )
}

/// [`good_server`]'s configuration, but offering two TLS 1.3 session
/// tickets on each connection (stateful, the server's session cache):
/// one configuration shared by two connections would resume the first's
/// session on the second, were the client to offer it.
pub(crate) fn ticket_server(fixture: &Value) -> Arc<ServerConfig> {
    let mut config = (*good_server(fixture)).clone();
    config.send_tls13_tickets = 2;
    Arc::new(config)
}

/// What a TLS server does once it has read the request.
pub(crate) enum Reply {
    /// Writes these bytes, then `close_notify`.
    Whole(Vec<u8>),
    /// Writes these bytes one at a time, this long apart.
    Trickle(Vec<u8>, Duration),
    /// Writes nothing.
    Stall,
    /// Writes these bytes, then ends the TCP stream without
    /// `close_notify`.
    Abrupt(Vec<u8>),
    /// Writes each piece in its own records, 100 ms apart, then neither
    /// `close_notify` nor an end: the stream stays open until the client
    /// closes it.
    Pieces(Vec<Vec<u8>>),
    /// Writes the first reply, then for each further reply reads the next
    /// request up to its empty line, and its body by its `Content-Length`,
    /// and writes it; then `close_notify`, and
    /// reads the client's stream to its end ([`Seen::close_notify`]).
    /// Every request read is kept in [`Seen::requests`].
    Exchanges(Vec<Vec<u8>>),
    /// As [`Reply::Exchanges`], then reads one more request whole (kept in
    /// [`Seen::requests`]) and answers nothing: no byte, no
    /// `close_notify`, until the client ends its stream.
    Unanswered(Vec<Vec<u8>>),
}

/// What a server does with its one connection.
pub(crate) enum Script {
    /// A TLS server of this configuration, and its reply.
    Tls(Arc<ServerConfig>, Reply),
    /// A plain socket: reads one TLS record (the ClientHello), writes these
    /// bytes.
    Raw(Vec<u8>),
    /// A plain socket that reads and never writes.
    Silent,
}

/// What a server saw.
#[derive(Debug, Default)]
pub(crate) struct Seen {
    /// Whether the TLS handshake completed.
    pub(crate) handshake: bool,
    /// Whether the handshake resumed an earlier session.
    pub(crate) resumed: bool,
    /// The client's certificates, as the TLS server received them.
    pub(crate) peer_certificates: Vec<Vec<u8>>,
    /// The request's bytes, as far as they came.
    pub(crate) request: Vec<u8>,
    /// For [`Reply::Exchanges`], each request read whole, in order.
    pub(crate) requests: Vec<Vec<u8>>,
    /// For [`Reply::Exchanges`], whether the client sent `close_notify`
    /// after the last reply, before the end of its stream.
    pub(crate) close_notify: bool,
    /// What a plain socket read after its answer.
    pub(crate) after: Vec<u8>,
}

/// A server of one connection, or of a few in turn, on 127.0.0.1.
pub(crate) struct Server {
    pub(crate) address: SocketAddr,
    thread: thread::JoinHandle<Vec<Seen>>,
    /// Set once the client is done: a connection not yet accepted is no
    /// longer waited for.
    done: Arc<AtomicBool>,
}

impl Server {
    pub(crate) fn start(script: Script) -> Self {
        Self::start_each(vec![script])
    }

    /// A server that serves `scripts` in turn, one connection each.
    pub(crate) fn start_each(scripts: Vec<Script>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&done);
        let thread = thread::spawn(move || {
            let mut seen_each = Vec::new();
            for script in scripts {
                let mut seen = Seen::default();
                let Some(mut socket) = accept_within(&listener, &stop) else {
                    seen_each.push(seen);
                    break;
                };
                serve(&mut socket, script, &mut seen);
                seen_each.push(seen);
            }
            seen_each
        });
        Self {
            address,
            thread,
            done,
        }
    }

    /// The endpoint's text.
    pub(crate) fn endpoint(&self) -> String {
        self.address.to_string()
    }

    /// What the server saw, once its connection ended.
    pub(crate) fn seen(self) -> Seen {
        self.seen_each().remove(0)
    }

    /// What the server saw on each connection, once they ended; a
    /// connection never made is seen as nothing.
    pub(crate) fn seen_each(self) -> Vec<Seen> {
        self.done.store(true, Ordering::Relaxed);
        self.thread.join().unwrap()
    }
}

/// Serves one connection of `script`.
fn serve(socket: &mut TcpStream, script: Script, seen: &mut Seen) {
    match script {
        Script::Tls(config, reply) => serve_tls(socket, config, reply, seen),
        Script::Raw(answer) => {
            let mut header = [0_u8; 5];
            if socket.read_exact(&mut header).is_ok() {
                let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
                let mut body = vec![0; length];
                if socket.read_exact(&mut body).is_ok() {
                    let _ = socket.write_all(&answer);
                }
            }
            seen.after = drain(socket);
        }
        Script::Silent => seen.after = drain(socket),
    }
}

/// The listener's next connection, within [`TEST_WAIT`] and until `stop`,
/// blocking with [`TEST_WAIT`] as its read and write timeouts.
fn accept_within(listener: &TcpListener, stop: &AtomicBool) -> Option<TcpStream> {
    listener.set_nonblocking(true).unwrap();
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false).unwrap();
                socket.set_read_timeout(Some(TEST_WAIT)).unwrap();
                socket.set_write_timeout(Some(TEST_WAIT)).unwrap();
                return Some(socket);
            }
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    && start.elapsed() < TEST_WAIT
                    && !stop.load(Ordering::Relaxed) =>
            {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return None,
        }
    }
}

/// Reads the socket to its end (or an error, or [`TEST_WAIT`]), so that
/// the server closes after the client: what it read.
fn drain(socket: &mut TcpStream) -> Vec<u8> {
    let mut read = Vec::new();
    let mut chunk = [0_u8; 4096];
    while let Ok(count) = socket.read(&mut chunk) {
        if count == 0 {
            break;
        }
        read.extend_from_slice(&chunk[..count]);
    }
    read
}

/// Writes every TLS byte the connection has waiting.
fn flush(connection: &mut ServerConnection, socket: &mut TcpStream) -> io::Result<()> {
    while connection.wants_write() {
        connection.write_tls(socket)?;
    }
    Ok(())
}

/// Serves one TLS connection: the handshake, the request up to its empty
/// line, then `reply`.
fn serve_tls(socket: &mut TcpStream, config: Arc<ServerConfig>, reply: Reply, seen: &mut Seen) {
    let mut connection = ServerConnection::new(config).unwrap();
    while connection.is_handshaking() {
        if connection.complete_io(socket).is_err() {
            drain(socket);
            return;
        }
    }
    seen.handshake = true;
    seen.resumed = connection.handshake_kind() == Some(HandshakeKind::Resumed);
    seen.peer_certificates = connection
        .peer_certificates()
        .unwrap_or_default()
        .iter()
        .map(|certificate| certificate.to_vec())
        .collect();
    if !read_head(&mut connection, socket, &mut seen.request) {
        drain(socket);
        return;
    }
    match reply {
        Reply::Whole(bytes) => {
            connection.writer().write_all(&bytes).unwrap();
            connection.send_close_notify();
            let _ = flush(&mut connection, socket);
        }
        Reply::Trickle(bytes, gap) => {
            for byte in bytes {
                connection.writer().write_all(&[byte]).unwrap();
                if flush(&mut connection, socket).is_err() {
                    break;
                }
                thread::sleep(gap);
            }
        }
        Reply::Stall => {}
        Reply::Abrupt(bytes) => {
            connection.writer().write_all(&bytes).unwrap();
            let _ = flush(&mut connection, socket);
            let _ = socket.shutdown(Shutdown::Write);
        }
        Reply::Pieces(pieces) => {
            for (at, piece) in pieces.iter().enumerate() {
                if at > 0 {
                    thread::sleep(Duration::from_millis(100));
                }
                connection.writer().write_all(piece).unwrap();
                if flush(&mut connection, socket).is_err() {
                    break;
                }
            }
        }
        Reply::Exchanges(replies) => {
            if exchanges(&mut connection, socket, seen, &replies) {
                connection.send_close_notify();
                let _ = flush(&mut connection, socket);
                seen.close_notify = closed_cleanly(&mut connection, socket);
            }
        }
        Reply::Unanswered(replies) => {
            if exchanges(&mut connection, socket, seen, &replies) {
                let mut request = Vec::new();
                read_head(&mut connection, socket, &mut request);
                read_content(&mut connection, socket, &mut request);
                if !request.is_empty() {
                    seen.requests.push(request);
                }
            }
        }
    }
    drain(socket);
}

/// Writes the first of `replies`, then for each further one reads the next
/// request whole and writes it, each request kept in [`Seen::requests`]:
/// whether every request came whole and every reply was written.
fn exchanges(
    connection: &mut ServerConnection,
    socket: &mut TcpStream,
    seen: &mut Seen,
    replies: &[Vec<u8>],
) -> bool {
    seen.requests.push(seen.request.clone());
    for (at, bytes) in replies.iter().enumerate() {
        if at > 0 {
            let mut request = Vec::new();
            let complete = read_head(connection, socket, &mut request)
                && read_content(connection, socket, &mut request);
            if !request.is_empty() {
                seen.requests.push(request);
            }
            if !complete {
                return false;
            }
        }
        if send(connection, socket, bytes).is_err() {
            return false;
        }
    }
    true
}

/// Reads the client's stream to its end: whether it ended with
/// `close_notify` (a clean end of the TLS stream), not with the end of TCP
/// alone or an error.
fn closed_cleanly(connection: &mut ServerConnection, socket: &mut TcpStream) -> bool {
    let mut chunk = [0_u8; 4096];
    loop {
        match rustls::Stream::new(connection, socket).read(&mut chunk) {
            Ok(0) => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
}

/// Writes `bytes`, as many records as they need (the connection buffers
/// a bounded amount of plaintext), each flushed.
fn send(connection: &mut ServerConnection, socket: &mut TcpStream, bytes: &[u8]) -> io::Result<()> {
    let mut rest = bytes;
    while !rest.is_empty() {
        let written = connection.writer().write(rest)?;
        flush(connection, socket)?;
        rest = &rest[written..];
    }
    Ok(())
}

/// Reads a request into `request` up to its empty line (a client sends no
/// byte of the next before this one's response): whether it came whole.
fn read_head(
    connection: &mut ServerConnection,
    socket: &mut TcpStream,
    request: &mut Vec<u8>,
) -> bool {
    let mut byte = [0_u8; 1];
    while !request.ends_with(b"\r\n\r\n") {
        match rustls::Stream::new(connection, socket).read(&mut byte) {
            Ok(0) | Err(_) => return false,
            Ok(_) => request.push(byte[0]),
        }
    }
    true
}

/// Reads the body of the request whose head is `request`, as long as its
/// `Content-Length` says (none without the field), onto `request`: whether
/// it came whole.
fn read_content(
    connection: &mut ServerConnection,
    socket: &mut TcpStream,
    request: &mut Vec<u8>,
) -> bool {
    let head = String::from_utf8_lossy(request).to_ascii_lowercase();
    let Some(length) = head
        .split("\r\n")
        .find_map(|line| line.strip_prefix("content-length: "))
        .and_then(|length| length.parse::<usize>().ok())
    else {
        return true;
    };
    let mut body = vec![0_u8; length];
    let whole = rustls::Stream::new(connection, socket)
        .read_exact(&mut body)
        .is_ok();
    request.extend_from_slice(&body);
    whole
}

/// A response of `status` (its line's rest) with a JSON `body`.
pub(crate) fn response(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// A response of `status` with a JSON `body` and no `Connection` field:
/// the answer to a request that is not the connection's last.
pub(crate) fn kept(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The good answer: `instance_id`.
pub(crate) fn identity(instance_id: &str) -> Vec<u8> {
    response("200 OK", &format!("{{\"instance_id\":\"{instance_id}\"}}"))
}

/// The good answer of an instance read that a request follows.
pub(crate) fn kept_identity(instance_id: &str) -> Vec<u8> {
    kept("200 OK", &format!("{{\"instance_id\":\"{instance_id}\"}}"))
}

/// The outcome of one read: its result, the steps it told and what the
/// server saw.
struct Run {
    result: Result<InstanceIdentity, RemoteError>,
    steps: Vec<Step>,
    seen: Seen,
    elapsed: Duration,
    /// The server's port.
    port: u16,
}

/// Reads the instance identity from a server of `script` with `tls`, at
/// the server's address (or `endpoint`, its `{port}` replaced) and
/// `server_name` (the endpoint's host by default), within `waits`.
fn run_with(
    tls: &ClientTls,
    script: Script,
    endpoint: Option<&str>,
    server_name: Option<&str>,
    waits: Waits,
) -> Run {
    let server = Server::start(script);
    let endpoint = endpoint.map_or_else(
        || server.endpoint(),
        |endpoint| endpoint.replace("{port}", &server.address.port().to_string()),
    );
    let endpoint = Endpoint::parse(&endpoint).unwrap();
    let server_name = server_name.map_or_else(
        || ServerName::of_host(endpoint.host()),
        |name| ServerName::parse(name).unwrap(),
    );
    let instance = InstanceId::parse(INSTANCE).unwrap();
    let mut steps = Vec::new();
    let start = Instant::now();
    let result = read_instance_identity(
        tls,
        &endpoint,
        &server_name,
        &instance,
        waits,
        &mut |step| steps.push(step),
    );
    let elapsed = start.elapsed();
    let port = server.address.port();
    let run = Run {
        result,
        steps,
        seen: server.seen(),
        elapsed,
        port,
    };
    let port = port.to_string();
    if let Err(err) = &run.result {
        // No error shows the endpoint, an instance ID or a byte of a
        // response.
        let shown = format!("{err} {err:?}");
        for needle in [
            port.as_str(),
            "127.0.0.1",
            "localhost",
            INSTANCE,
            OTHER_INSTANCE,
            "teapot",
            "invalid",
        ] {
            assert!(!shown.contains(needle), "{needle} in {shown}");
        }
    }
    run
}

/// Reads with `tls` from a server of `script` at its address.
fn run(tls: &ClientTls, script: Script) -> Run {
    run_with(tls, script, None, None, LONG)
}

/// The steps up to the response's status.
fn steps_to(status: u16) -> Vec<Step> {
    vec![
        Step::Resolve,
        Step::Connect,
        Step::Handshake,
        Step::Checks,
        Step::InstanceRead,
        Step::Response(status),
    ]
}

/// The request's bytes for `host`.
fn request(host: &str) -> Vec<u8> {
    format!(
        "GET /admin/v1/instance-identity HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\n\
         Connection: close\r\n\r\n"
    )
    .into_bytes()
}

// Mutants: another request line, field or order; a step skipped or out of
// order; the instance compared loosely; the client's chain not sent.
#[test]
fn a_good_server_answers_the_instance_identity() {
    let fixture = fixture();
    for name in ["client_ed25519", "client_p256"] {
        let tls = client(&fixture, name);
        let run = run(
            &tls,
            Script::Tls(good_server(&fixture), Reply::Whole(identity(INSTANCE))),
        );
        let identity = run.result.unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(identity.instance_id(), INSTANCE);
        assert_eq!(format!("{identity:?}"), "InstanceIdentity(..)");
        assert_eq!(run.steps, steps_to(200));
        assert!(run.seen.handshake);
        assert_eq!(
            run.seen.peer_certificates,
            [certificate(&fixture, name).to_vec()]
        );
    }
    // The request's bytes, the endpoint's address and port as `Host`.
    let tls = client(&fixture, "client_ed25519");
    let server = Server::start(Script::Tls(
        good_server(&fixture),
        Reply::Whole(identity(INSTANCE)),
    ));
    let endpoint = Endpoint::parse(&server.endpoint()).unwrap();
    read_instance_identity(
        &tls,
        &endpoint,
        &ServerName::of_host(endpoint.host()),
        &InstanceId::parse(INSTANCE).unwrap(),
        LONG,
        &mut |_| {},
    )
    .unwrap();
    let host = server.endpoint();
    assert_eq!(server.seen().request, request(&host));
}

// Mutants: a DNS endpoint not resolved, or only its first address tried;
// `Host` not the server name; `--server-name` ignored.
#[test]
fn a_dns_endpoint_and_a_server_name_are_used() {
    let fixture = fixture();
    let tls = client(&fixture, "client_ed25519");
    // `localhost` may resolve to `::1` first, where nothing listens.
    let run = run_with(
        &tls,
        Script::Tls(good_server(&fixture), Reply::Whole(identity(INSTANCE))),
        Some("localhost:{port}"),
        None,
        LONG,
    );
    assert_eq!(run.result.unwrap().instance_id(), INSTANCE);
    let text = String::from_utf8(run.seen.request).unwrap();
    assert!(text.contains("\r\nHost: localhost:"), "{text}");
    // The wrong-name leaf, its name given as `--server-name`.
    let wrong_name = server_config(
        &fixture,
        "server_wrong_name",
        ClientAuth::Required,
        &[b"http/1.1"],
    );
    let run = run_with(
        &tls,
        Script::Tls(wrong_name, Reply::Whole(identity(INSTANCE))),
        None,
        Some("wrong-name.skyoauth.invalid"),
        LONG,
    );
    assert_eq!(run.result.unwrap().instance_id(), INSTANCE);
    let text = String::from_utf8(run.seen.request).unwrap();
    assert!(
        text.contains("\r\nHost: wrong-name.skyoauth.invalid:"),
        "{text}"
    );
}

// Mutants: the instance not compared, or compared case-insensitively or
// as a prefix; a mismatch not a refusal.
#[test]
fn another_instance_is_refused() {
    let fixture = fixture();
    let tls = client(&fixture, "client_ed25519");
    for other in [OTHER_INSTANCE, &INSTANCE[..35], &format!("{INSTANCE}0")[..]] {
        let reply = if other.len() == INSTANCE.len() {
            identity(other)
        } else {
            response("200 OK", &format!("{{\"instance_id\":\"{other}\"}}"))
        };
        let run = run(
            &tls,
            Script::Tls(good_server(&fixture), Reply::Whole(reply)),
        );
        let expected = if other.len() == INSTANCE.len() {
            RemoteError::InstanceMismatch
        } else {
            // Not a UUID at all: not the instance identity's shape.
            RemoteError::ReadFailed(ReadFailure::Shape)
        };
        assert_eq!(run.result.unwrap_err(), expected, "{other}");
    }
    assert!(RemoteError::InstanceMismatch.is_refusal());
    let upper = INSTANCE.to_uppercase();
    let run = run(
        &tls,
        Script::Tls(good_server(&fixture), Reply::Whole(identity(&upper))),
    );
    assert_eq!(
        run.result.unwrap_err(),
        RemoteError::ReadFailed(ReadFailure::Shape)
    );
}

// Mutants: the server's certificate not checked against `--ca`, its name,
// or the time; a failure mapped to another class; a request sent after a
// failed handshake.
#[test]
fn a_server_certificate_the_client_refuses_ends_the_handshake() {
    let fixture = fixture();
    let tls = client(&fixture, "client_ed25519");
    for (leaf, class) in [
        ("server_unrelated_ca", Handshake::UnknownIssuer),
        ("server_wrong_name", Handshake::WrongName),
        ("server_sentinel", Handshake::WrongName),
        ("server_cn_only", Handshake::WrongName),
        ("server_expired", Handshake::Expired),
        ("server_not_yet_valid", Handshake::NotValidYet),
    ] {
        let config = server_config(&fixture, leaf, ClientAuth::Required, &[b"http/1.1"]);
        let run = run(&tls, Script::Tls(config, Reply::Whole(identity(INSTANCE))));
        let err = run.result.unwrap_err();
        assert_eq!(
            err,
            RemoteError::NotSent(NotSent::Handshake(class)),
            "{leaf}"
        );
        assert!(!err.is_refusal());
        assert!(!run.seen.handshake, "{leaf}");
        assert!(run.seen.request.is_empty(), "{leaf}");
        assert_eq!(run.steps, steps_to(0)[..3], "{leaf}");
        assert!(!format!("{err}").contains("sentinel"));
    }
}

/// A canned ServerHello of `version`: no extensions (so no
/// `supported_versions`), one cipher suite.
fn server_hello(version: [u8; 2]) -> Vec<u8> {
    let mut hello = vec![0x16, 0x03, 0x03, 0x00, 42, 0x02, 0x00, 0x00, 38];
    hello.extend(version);
    hello.extend([0x11; 32]);
    hello.extend([0x00, 0xc0, 0x2b, 0x00]);
    hello
}

// Mutants: TLS 1.2 (or 1.1) taken; the refusal not a handshake failure;
// anything but the alert sent after it.
#[test]
fn a_server_without_tls_1_3_gets_a_protocol_version_alert() {
    let fixture = fixture();
    let tls = client(&fixture, "client_ed25519");
    for version in [[0x03, 0x03], [0x03, 0x02]] {
        let run = run(&tls, Script::Raw(server_hello(version)));
        assert_eq!(
            run.result.unwrap_err(),
            RemoteError::NotSent(NotSent::Handshake(Handshake::Incompatible)),
            "{version:?}"
        );
        // One fatal `protocol_version` alert record, and nothing else.
        let after = run.seen.after;
        assert_eq!(after.len(), 7, "{after:?}");
        assert_eq!(after[0], 0x15);
        assert_eq!(after[5..], [2, 70]);
    }
}

// Mutants: the ALPN check left out or loosened; the certificate request
// not checked; a request sent before the checks.
#[test]
fn a_server_that_fails_a_check_gets_no_request() {
    let fixture = fixture();
    let tls = client(&fixture, "client_ed25519");
    let none = server_config(&fixture, "server_localhost", ClientAuth::Required, &[]);
    let run1 = run(&tls, Script::Tls(none, Reply::Whole(identity(INSTANCE))));
    assert_eq!(
        run1.result.unwrap_err(),
        RemoteError::NotSent(NotSent::Alpn)
    );
    assert!(run1.seen.handshake);
    assert!(run1.seen.request.is_empty());
    assert_eq!(run1.steps, steps_to(0)[..4]);
    let h2 = server_config(&fixture, "server_localhost", ClientAuth::Required, &[b"h2"]);
    let run2 = run(&tls, Script::Tls(h2, Reply::Whole(identity(INSTANCE))));
    assert_eq!(
        run2.result.unwrap_err(),
        RemoteError::NotSent(NotSent::Handshake(Handshake::Alert(
            AlertDescription::NoApplicationProtocol
        )))
    );
    assert!(run2.seen.request.is_empty());
    let anonymous = server_config(
        &fixture,
        "server_localhost",
        ClientAuth::None,
        &[b"http/1.1"],
    );
    let run3 = run(
        &tls,
        Script::Tls(anonymous, Reply::Whole(identity(INSTANCE))),
    );
    assert_eq!(
        run3.result.unwrap_err(),
        RemoteError::NotSent(NotSent::NoCertificateRequest)
    );
    assert!(run3.seen.handshake);
    assert!(run3.seen.request.is_empty());
}

// Mutants: the resolver's `choose_scheme` check skipped (an empty
// certificate sent, and the request with it, to a server that takes one);
// the scheme check of the client left out or after the request.
#[test]
fn a_request_offering_no_scheme_the_key_signs_with_gets_no_request() {
    let fixture = fixture();
    for name in ["client_ed25519", "client_p256"] {
        let tls = client(&fixture, name);
        for required in [false, true] {
            let config = server_config(
                &fixture,
                "server_localhost",
                ClientAuth::RsaSchemesOnly { required },
                &[b"http/1.1"],
            );
            let run = run(&tls, Script::Tls(config, Reply::Whole(identity(INSTANCE))));
            assert_eq!(
                run.result.unwrap_err(),
                RemoteError::NotSent(NotSent::NoUsableScheme),
                "{name} {required}"
            );
            assert_eq!(run.steps, steps_to(0)[..4], "{name} {required}");
            assert!(run.seen.peer_certificates.is_empty(), "{name} {required}");
            assert!(run.seen.request.is_empty(), "{name} {required}");
            if !required {
                // The server took the empty certificate: only the client's
                // check kept the request back.
                assert!(run.seen.handshake, "{name}");
            }
        }
    }
}

// Mutants: a server's alert after the handshake taken as a refusal or a
// success.
#[test]
fn a_client_certificate_the_server_refuses_ends_the_read() {
    let fixture = fixture();
    for client_name in ["client_unrelated_ca", "client_expired"] {
        let tls = client(&fixture, client_name);
        let run = run(
            &tls,
            Script::Tls(good_server(&fixture), Reply::Whole(identity(INSTANCE))),
        );
        let err = run.result.unwrap_err();
        assert!(
            matches!(err, RemoteError::ReadFailed(ReadFailure::Alert(_))),
            "{client_name}: {err:?}"
        );
        assert!(!err.is_refusal());
        assert!(!run.seen.handshake);
        assert!(run.seen.request.is_empty());
    }
}

// Mutants: an intermediate dropped, reordered or refused by the client
// (the server's chain check decides on it).
#[test]
fn the_chain_is_sent_as_given() {
    let fixture = fixture();
    let chain = format!(
        "{}{GARBAGE_PEM}",
        entry(&fixture, "client_ed25519", "certificate")
    );
    let tls = client_of(&fixture, &chain, "client_ed25519");
    let run = run(
        &tls,
        Script::Tls(good_server(&fixture), Reply::Whole(identity(INSTANCE))),
    );
    assert_eq!(run.result.unwrap().instance_id(), INSTANCE);
    assert_eq!(
        run.seen.peer_certificates,
        [
            certificate(&fixture, "client_ed25519").to_vec(),
            vec![0x30, 0x03, 0x02, 0x01, 0x00]
        ]
    );
}

// Mutants: the idle wait not set on a read; the total wait not checked;
// the two confused; a wait before the request taken for one after it.
#[test]
fn each_wait_ends_the_read_in_its_phase() {
    let fixture = fixture();
    let tls = client(&fixture, "client_ed25519");
    let short = Duration::from_millis(300);
    // Before the request: a server that never answers the ClientHello.
    let idle = Waits {
        total: TEST_WAIT,
        idle: short,
    };
    let run1 = run_with(&tls, Script::Silent, None, None, idle);
    assert_eq!(
        run1.result.unwrap_err(),
        RemoteError::NotSent(NotSent::IdleWait)
    );
    assert!(run1.elapsed >= short && run1.elapsed < TEST_WAIT);
    let total = Waits {
        total: short,
        idle: TEST_WAIT,
    };
    let run2 = run_with(&tls, Script::Silent, None, None, total);
    assert_eq!(
        run2.result.unwrap_err(),
        RemoteError::TotalWait { sent: false }
    );
    assert!(run2.elapsed >= short && run2.elapsed < TEST_WAIT);
    // After the request: a server that reads it and never answers.
    let run3 = run_with(
        &tls,
        Script::Tls(good_server(&fixture), Reply::Stall),
        None,
        None,
        Waits {
            total: TEST_WAIT,
            idle: Duration::from_secs(1),
        },
    );
    assert_eq!(
        run3.result.unwrap_err(),
        RemoteError::ReadFailed(ReadFailure::IdleWait)
    );
    assert_eq!(
        run3.seen.request,
        request(&format!("127.0.0.1:{}", run3.port))
    );
    // A server that answers a byte at a time, each within the idle wait.
    let run4 = run_with(
        &tls,
        Script::Tls(
            good_server(&fixture),
            Reply::Trickle(identity(INSTANCE), Duration::from_millis(50)),
        ),
        None,
        None,
        Waits {
            total: Duration::from_secs(2),
            idle: Duration::from_secs(1),
        },
    );
    assert_eq!(
        run4.result.unwrap_err(),
        RemoteError::TotalWait { sent: true }
    );
    assert!(run4.elapsed >= Duration::from_secs(2) && run4.elapsed < TEST_WAIT);
}

// Mutants: the deadline computed with `+` (a panic on a total wait the
// clock cannot add); a wait of `Duration::MAX` refused by a timeout's
// setter; no idle wait without a deadline.
#[test]
fn waits_too_long_for_the_clock_are_no_deadline() {
    let fixture = fixture();
    let tls = client(&fixture, "client_ed25519");
    let endless = Waits {
        total: Duration::MAX,
        idle: Duration::MAX,
    };
    let run1 = run_with(
        &tls,
        Script::Tls(good_server(&fixture), Reply::Whole(identity(INSTANCE))),
        None,
        None,
        endless,
    );
    assert_eq!(run1.result.unwrap().instance_id(), INSTANCE);
    assert_eq!(run1.steps, steps_to(200));
    // Without a deadline, the idle wait still ends a stalled read.
    let run2 = run_with(
        &tls,
        Script::Tls(good_server(&fixture), Reply::Stall),
        None,
        None,
        Waits {
            total: Duration::MAX,
            idle: Duration::from_millis(300),
        },
    );
    assert_eq!(
        run2.result.unwrap_err(),
        RemoteError::ReadFailed(ReadFailure::IdleWait)
    );
    assert!(run2.elapsed < TEST_WAIT);
}

// Mutants: an end of the stream without `close_notify` taken as a clean
// end (the bytes so far parsed as whole), or waited past.
#[test]
fn a_stream_cut_mid_response_without_close_notify_is_cut_off() {
    let fixture = fixture();
    let tls = client(&fixture, "client_ed25519");
    let whole = identity(INSTANCE);
    for end in [0, 20, whole.len() - 1] {
        let run = run(
            &tls,
            Script::Tls(good_server(&fixture), Reply::Abrupt(whole[..end].to_vec())),
        );
        assert_eq!(
            run.result.unwrap_err(),
            RemoteError::ReadFailed(ReadFailure::CutOff),
            "{end}"
        );
        assert!(run.elapsed < TEST_WAIT, "{end}");
    }
    // The whole response, then the stream's end without `close_notify`:
    // the response is complete before the end is looked at.
    let run = run(
        &tls,
        Script::Tls(good_server(&fixture), Reply::Abrupt(whole.clone())),
    );
    assert_eq!(run.result.unwrap().instance_id(), INSTANCE);
}

// Mutants: the header cap checked on what has arrived so far (a header
// block at its cap refused while its body is still on its way); the read
// stopped short of a whole response already received (then waiting on a
// stream that stays open); the end of the stream waited for once the
// body is complete.
#[test]
fn a_response_is_read_as_it_arrives_up_to_its_caps() {
    let fixture = fixture();
    let tls = client(&fixture, "client_ed25519");
    let waits = Waits {
        total: TEST_WAIT,
        idle: Duration::from_secs(2),
    };
    let at_cap = padded(8192);
    let over = padded(8193);
    for (name, pieces, expected) in [
        ("whole, the stream left open", vec![at_cap.clone()], Ok(())),
        (
            "the header block, then its body",
            vec![at_cap[..8192].to_vec(), at_cap[8192..].to_vec()],
            Ok(()),
        ),
        (
            "the header block but its last byte, then the rest",
            vec![at_cap[..8191].to_vec(), at_cap[8191..].to_vec()],
            Ok(()),
        ),
        (
            "a header block over its cap, then its body",
            vec![over[..8193].to_vec(), over[8193..].to_vec()],
            Err(RemoteError::ReadFailed(ReadFailure::Malformed(
                Malformed::HeaderTooLarge,
            ))),
        ),
    ] {
        let run = run_with(
            &tls,
            Script::Tls(good_server(&fixture), Reply::Pieces(pieces)),
            None,
            None,
            waits,
        );
        let result = run.result.map(|identity| {
            assert_eq!(identity.instance_id(), INSTANCE, "{name}");
        });
        assert_eq!(result, expected, "{name}");
        assert!(run.elapsed < Duration::from_secs(2), "{name}");
    }
}

// Mutants: a refused connection taken for another failure.
#[test]
fn a_closed_port_is_not_connected_to() {
    let fixture = fixture();
    let tls = client(&fixture, "client_ed25519");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let endpoint = Endpoint::parse(&address.to_string()).unwrap();
    let mut steps = Vec::new();
    let err = read_instance_identity(
        &tls,
        &endpoint,
        &ServerName::of_host(endpoint.host()),
        &InstanceId::parse(INSTANCE).unwrap(),
        LONG,
        &mut |step| steps.push(step),
    )
    .unwrap_err();
    assert_eq!(
        err,
        RemoteError::NotSent(NotSent::Connect(io::ErrorKind::ConnectionRefused))
    );
    assert_eq!(steps, [Step::Resolve, Step::Connect]);
}

/// The good answer, its header block (the empty line's CRLF included)
/// `block` bytes long: `X-Pad` fields of at most 1000 bytes each, within
/// the line and field caps.
fn padded(block: usize) -> Vec<u8> {
    let good = identity(INSTANCE);
    let end = good
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap()
        + 2;
    let mut out = good[..end].to_vec();
    let mut size = end + 2;
    while size < block {
        let left = block - size;
        let line = if left <= 1000 {
            left
        } else if left - 1000 < 9 {
            900
        } else {
            1000
        };
        // "X-Pad: " and its CRLF are 9 bytes.
        assert!(line >= 9);
        out.extend_from_slice(format!("X-Pad: {}\r\n", "a".repeat(line - 9)).as_bytes());
        size += line;
    }
    out.extend_from_slice(&good[end..]);
    assert_eq!(
        out.windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap()
            + 4,
        block
    );
    out
}

/// Each response a server may give, with the client's result: its
/// identity or its error.
fn responses() -> Vec<(&'static str, Vec<u8>, Result<(), RemoteError>)> {
    let read = |failure| Err(RemoteError::ReadFailed(failure));
    let malformed = |malformed| read(ReadFailure::Malformed(malformed));
    let error = |status: &str, code: &str| response(status, &format!("{{\"error\":\"{code}\"}}"));
    let good_cased = String::from_utf8(identity(INSTANCE))
        .unwrap()
        .replace(
            "Content-Type: application/json",
            "content-TYPE: Application/JSON",
        )
        .replace("Content-Length", "CONTENT-length")
        .into_bytes();
    vec![
        ("good", identity(INSTANCE), Ok(())),
        ("field names in any case", good_cased, Ok(())),
        // The whole block, over what the client reads in one go: past the
        // header cap less the body cap (7169 bytes), at the cap, and one
        // byte over.
        ("a header block of 7170 bytes", padded(7170), Ok(())),
        ("a header block at its cap", padded(8192), Ok(())),
        (
            "a header block one byte over its cap",
            padded(8193),
            malformed(Malformed::HeaderTooLarge),
        ),
        (
            "trailing bytes",
            [identity(INSTANCE), b"X".to_vec()].concat(),
            malformed(Malformed::TrailingBytes),
        ),
        (
            "cut off",
            identity(INSTANCE)[..60].to_vec(),
            read(ReadFailure::CutOff),
        ),
        (
            "redirect",
            b"HTTP/1.1 301 Moved\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n".to_vec(),
            malformed(Malformed::Status),
        ),
        (
            "no content",
            b"HTTP/1.1 204 No Content\r\n\r\n".to_vec(),
            malformed(Malformed::Status),
        ),
        (
            "HTTP/1.0",
            b"HTTP/1.0 200 OK\r\n\r\n".to_vec(),
            malformed(Malformed::Version),
        ),
        (
            "duplicate Content-Length",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\
              Content-Length: 2\r\n\r\n{}"
                .to_vec(),
            malformed(Malformed::ContentLength),
        ),
        (
            "duplicate Content-Type",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
              Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
                .to_vec(),
            malformed(Malformed::ContentType),
        ),
        (
            "chunked",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
              Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
                .to_vec(),
            malformed(Malformed::TransferEncoding),
        ),
        (
            "oversized body",
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1025\r\n\r\n{}",
                " ".repeat(1025)
            )
            .into_bytes(),
            malformed(Malformed::BodyTooLarge),
        ),
        (
            "oversized header",
            format!(
                "HTTP/1.1 200 OK\r\nX-Pad: {}\r\n\r\n",
                "a".repeat(4096)
            )
            .into_bytes(),
            malformed(Malformed::HeaderTooLarge),
        ),
        (
            "endless header",
            format!("HTTP/1.1 200 OK\r\n{}", "X-Pad: a\r\n".repeat(2000)).into_bytes(),
            malformed(Malformed::HeaderTooLarge),
        ),
        (
            "bare LF",
            b"HTTP/1.1 200 OK\nContent-Length: 0\n\n".to_vec(),
            malformed(Malformed::LineEnding),
        ),
        (
            "accepted",
            response("202 Accepted", &format!("{{\"instance_id\":\"{INSTANCE}\"}}")),
            read(ReadFailure::Shape),
        ),
        (
            "another member",
            response("200 OK", &format!("{{\"instance\":\"{INSTANCE}\"}}")),
            read(ReadFailure::Shape),
        ),
        (
            "a second member",
            response(
                "200 OK",
                &format!("{{\"instance_id\":\"{INSTANCE}\",\"x\":1}}"),
            ),
            read(ReadFailure::Shape),
        ),
        (
            "unauthenticated",
            error("401 Unauthorized", "unauthenticated"),
            Err(RemoteError::Refused("unauthenticated")),
        ),
        (
            "forbidden",
            error("403 Forbidden", "forbidden"),
            Err(RemoteError::Refused("forbidden")),
        ),
        (
            "not found",
            error("404 Not Found", "not_found"),
            Err(RemoteError::Refused("not_found")),
        ),
        (
            "widening not acknowledged",
            error("422 Unprocessable Content", "widening_not_acknowledged"),
            Err(RemoteError::Refused("widening_not_acknowledged")),
        ),
        (
            "server error",
            error("500 Internal Server Error", "server_error"),
            Err(RemoteError::Refused("server_error")),
        ),
        (
            "auth unavailable, with Retry-After",
            b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 5\r\n\
              Content-Type: application/json\r\nContent-Length: 28\r\n\r\n\
              {\"error\":\"auth_unavailable\"}"
                .to_vec(),
            Err(RemoteError::Refused("auth_unavailable")),
        ),
        (
            "mismatched pair",
            error("401 Unauthorized", "forbidden"),
            read(ReadFailure::MismatchedPair),
        ),
        (
            "outside the catalogue",
            error("418 Teapot", "teapot"),
            read(ReadFailure::OutsideCatalogue),
        ),
        (
            "an error of another shape",
            response("500 Internal Server Error", "{\"error\":\"server_error\",\"x\":1}"),
            read(ReadFailure::OutsideCatalogue),
        ),
        (
            "an error of another type",
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\n\
              Content-Length: 4\r\n\r\noops"
                .to_vec(),
            malformed(Malformed::ContentType),
        ),
        (
            "an error body over its cap",
            response("500 Internal Server Error", &" ".repeat(257)),
            malformed(Malformed::BodyTooLarge),
        ),
    ]
}

// Mutants: a check of the parser bypassed by the client; trailing bytes
// not looked at; a cut-off response taken; an error mapped to the wrong
// exit (a refusal for a malformed or uncatalogued error, or the other way
// round).
#[test]
fn each_response_has_its_outcome() {
    let fixture = fixture();
    let tls = client(&fixture, "client_ed25519");
    for (name, bytes, expected) in responses() {
        let run = run(
            &tls,
            Script::Tls(good_server(&fixture), Reply::Whole(bytes)),
        );
        let result = run.result.map(|identity| {
            assert_eq!(identity.instance_id(), INSTANCE, "{name}");
        });
        assert_eq!(result, expected, "{name}");
        if let Err(err) = result {
            assert_eq!(
                err.is_refusal(),
                matches!(err, RemoteError::Refused(_)),
                "{name}"
            );
        }
        assert_eq!(
            run.seen.request,
            request(&format!("127.0.0.1:{}", run.port)),
            "{name}"
        );
    }
}
