//! The loopback HTTP/1.1 server of the in-process provider mocks
//! (`github_oidc`, `token_review`), with optional TLS.
//!
//! The server binds port 0 on 127.0.0.1 (docs/testing/conformance-layout.md
//! §4, determinism rules) and serves each connection on its own thread:
//! one request per connection, answered with `Content-Length` and
//! `Connection: close`. It runs on plain threads, so a test of any tokio
//! runtime flavour, or of none, can use it, and a client that pools
//! connections only sees each one closed after its answer. Chunked request
//! bodies are not read (501): the mocks' clients send bodies of known size.
//!
//! What a test can observe and steer, with no sleep anywhere:
//! - every accepted TCP connection, counted by the accept loop before
//!   anything is read, so a bare connect, a failed TLS handshake or plain
//!   HTTP sent to a TLS mock counts too. **A "no contact" assertion (no
//!   fetch, no probe of a source that was not selected) checks
//!   `MockServer::contacts() == 0`**, which first waits until the accept
//!   loop has taken every connection already made (`connections` is the
//!   count as it stands, `wait_for_connections` a wait for a number). The
//!   kernel only queues a connection whose handshake completed, so zero also
//!   fits a client that never got that far (a wrong address, a connect given
//!   up): pair a "no contact" assertion with a positive control, the same
//!   client path reaching a mock that is expected to be contacted. A
//!   mock's own counters (the GitHub mock's `fetches`, the TokenReview
//!   mock's `calls`) see only requests that were parsed, or, for
//!   `fetches`, refused by the parser;
//! - every request, in arrival order (`MockServer::requests`), logged
//!   before the handler runs, so a request still held is already there;
//!   a request the parser refuses (400, 413, 431, 501) is logged too, with
//!   its status in `Logged::refused`, and never reaches the handler
//!   (`MockServer::refusals` counts them);
//! - how many requests are inside a handler now and at most so far
//!   (`in_flight`, `in_flight_peak`), and a wait, on a condition variable
//!   up to a deadline, until a given number are (`wait_for_in_flight`): the
//!   per-source cap on concurrent outbound calls of the M2 decision record
//!   ("Outbound calls (#589)") is tested with these and a [`Gate`];
//! - a [`Gate`] a handler blocks on until the test opens it (a held answer
//!   for a time-out test, or several held calls for a concurrency test),
//!   with a wait until a given number of requests are held on it, and a
//!   count of waits its deadline ended (`Gate::expired`).
//!
//! A mock that a component of the service talks to is started with TLS:
//! the service's discovery, JWKS and TokenReview clients reach HTTPS
//! destinations (design §5.4: a fixed HTTPS API endpoint for TokenReview).
//! Plain HTTP is for the mocks' own self-tests and for clients that are not
//! the service's.
//!
//! With TLS the server presents the fixture leaf `server_localhost`
//! (`_tls/tls.test-key.json`, SAN `localhost`, `127.0.0.1`, `::1`), which
//! chains to `server_ca`: a client trusts [`tls_server_ca`] (DER) or
//! [`tls_server_ca_pem`] (a CA bundle file's text). No client certificate is
//! asked for.

use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use rustls::{
    ServerConfig, ServerConnection, StreamOwned, crypto::aws_lc_rs, pki_types::CertificateDer,
};
use serde_json::Value;

use crate::fixtures;

/// How long a connection may wait for its request, a held [`Gate`] for
/// its opening and [`MockServer::wait_for_in_flight`] for its count.
pub const DEADLINE: Duration = Duration::from_secs(10);
/// The largest request head the server reads.
pub const MAX_HEAD: usize = 64 * 1024;
/// The largest request body the server reads.
pub const MAX_BODY: usize = 1024 * 1024;

/// One parsed request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    /// The request target as sent: path and query.
    pub target: String,
    /// Header names lowercased, values trimmed, in the order sent.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    /// The first value of header `name` (any case).
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }

    /// The target without its query.
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or_default()
    }
}

/// One answer. `Content-Length` and `Connection` are added when written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    /// `status` with an empty body.
    pub fn status(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// `status` with `body` of `content_type`.
    pub fn bytes(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        Self::status(status)
            .with_header("content-type", content_type)
            .with_body(body)
    }

    /// `status` with `value` as `application/json`.
    pub fn json(status: u16, value: &Value) -> Self {
        Self::bytes(
            status,
            "application/json",
            serde_json::to_vec(value).unwrap(),
        )
    }

    /// A redirect to `location` (no client of the mocks may follow one).
    pub fn redirect(status: u16, location: &str) -> Self {
        Self::status(status).with_header("location", location)
    }

    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }
}

/// What a mock does with a request to one of its endpoints.
#[derive(Clone, Debug, Default)]
pub enum Reply {
    /// The endpoint's normal answer.
    #[default]
    Serve,
    /// This answer instead (an error status, a redirect, an oversized or
    /// malformed body).
    Respond(Response),
    /// The normal answer once the gate opens (or its deadline passes).
    HoldThenServe(Arc<Gate>),
    /// This answer once the gate opens (or its deadline passes).
    HoldThenRespond(Arc<Gate>, Response),
}

impl Reply {
    /// Waits as the reply says, then returns the answer to give: `None`
    /// for the endpoint's normal one.
    pub fn resolve(self) -> Option<Response> {
        match self {
            Reply::Serve => None,
            Reply::Respond(response) => Some(response),
            Reply::HoldThenServe(gate) => {
                gate.wait();
                None
            }
            Reply::HoldThenRespond(gate, response) => {
                gate.wait();
                Some(response)
            }
        }
    }
}

/// A latch a handler waits on until the test opens it. A test that must
/// see a request held (and so whatever the mock counted on its arrival)
/// waits with [`Gate::wait_for_waiters`]: a request is counted before it
/// waits here, while [`MockServer::wait_for_in_flight`] can return before
/// the handler has counted anything.
#[derive(Debug)]
pub struct Gate {
    /// (open, requests waiting now, waits the deadline ended)
    state: Mutex<(bool, usize, usize)>,
    changed: Condvar,
    deadline: Duration,
}

impl Gate {
    /// A closed gate whose waits end after [`DEADLINE`].
    pub fn closed() -> Arc<Self> {
        Self::closed_with_deadline(DEADLINE)
    }

    /// A closed gate whose waits end after `deadline` (a test of the
    /// expiry itself; a held request should use [`Gate::closed`]).
    pub fn closed_with_deadline(deadline: Duration) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new((false, 0, 0)),
            changed: Condvar::new(),
            deadline,
        })
    }

    /// How many waits ended at the deadline with the gate still closed: a
    /// test whose held request must have been released by `open` asserts
    /// this is 0.
    pub fn expired(&self) -> usize {
        self.state.lock().unwrap().2
    }

    pub fn open(&self) {
        self.state.lock().unwrap().0 = true;
        self.changed.notify_all();
    }

    /// Blocks until the gate is open; `false` if the gate's deadline
    /// passed first (the request then goes on, so a failing test never
    /// hangs, and [`Gate::expired`] counts it).
    pub fn wait(&self) -> bool {
        let mut guard = self.state.lock().unwrap();
        guard.1 += 1;
        self.changed.notify_all();
        let (mut guard, _) = self
            .changed
            .wait_timeout_while(guard, self.deadline, |state| !state.0)
            .unwrap();
        guard.1 -= 1;
        if !guard.0 {
            guard.2 += 1;
        }
        self.changed.notify_all();
        guard.0
    }

    /// Waits until at least `count` requests wait on the gate; `false` if
    /// [`DEADLINE`] passed first.
    pub fn wait_for_waiters(&self, count: usize) -> bool {
        let guard = self.state.lock().unwrap();
        let (guard, _) = self
            .changed
            .wait_timeout_while(guard, DEADLINE, |state| state.1 < count)
            .unwrap();
        guard.1 >= count
    }
}

/// Answers the requests of a [`MockServer`].
pub trait Handler: Send + Sync + 'static {
    fn handle(&self, request: &Request) -> Response;
}

/// One logged request: what arrived, in order. For a request the parser
/// refused, `method` and `target` are what its request line held (empty
/// when it had none that could be read) and `refused` is the status sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Logged {
    pub method: String,
    pub target: String,
    pub refused: Option<u16>,
}

/// Everything the server counts, under one mutex with one condition
/// variable (std's `Condvar` may panic when used with more than one).
#[derive(Default)]
struct State {
    /// The peer address of each accepted connection, in accept order, and
    /// whether it was a marker of [`MockServer::contacts`].
    accepted: Vec<(SocketAddr, bool)>,
    /// The addresses of markers connected and not yet accepted. The accept
    /// loop classifies a connection as it counts it, so no reader ever sees
    /// a marker as a client's connection.
    markers: Vec<SocketAddr>,
    log: Vec<Logged>,
    in_flight: usize,
    peak: usize,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    changed: Condvar,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn wait_while(
        &self,
        condition: impl FnMut(&mut State) -> bool,
    ) -> std::sync::MutexGuard<'_, State> {
        let guard = self.lock();
        self.changed
            .wait_timeout_while(guard, DEADLINE, condition)
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .0
    }

    fn update(&self, change: impl FnOnce(&mut State)) {
        change(&mut self.lock());
        self.changed.notify_all();
    }

    /// Counts a request inside a handler until the guard drops, also when
    /// the handler panics.
    fn enter(&self) -> Inside<'_> {
        self.update(|state| {
            state.in_flight += 1;
            state.peak = state.peak.max(state.in_flight);
        });
        Inside(self)
    }
}

struct Inside<'a>(&'a Shared);

impl Drop for Inside<'_> {
    fn drop(&mut self) {
        self.0.update(|state| state.in_flight -= 1);
    }
}

/// A running loopback server; dropping it stops accepting connections.
pub struct MockServer {
    address: SocketAddr,
    tls: bool,
    shared: Arc<Shared>,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

impl MockServer {
    /// Serves `handler` over plain HTTP.
    pub fn start(handler: Arc<dyn Handler>) -> Self {
        Self::spawn(handler, None)
    }

    /// Serves `handler` over TLS with `config` ([`tls_server_config`] for
    /// the fixture leaf).
    pub fn start_tls(handler: Arc<dyn Handler>, config: Arc<ServerConfig>) -> Self {
        Self::spawn(handler, Some(config))
    }

    fn spawn(handler: Arc<dyn Handler>, tls: Option<Arc<ServerConfig>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
        let address = listener.local_addr().unwrap();
        let shared = Arc::new(Shared::default());
        let stop = Arc::new(AtomicBool::new(false));
        let is_tls = tls.is_some();
        let accept = {
            let (shared, stop) = (shared.clone(), stop.clone());
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(stream) = stream else { continue };
                    let peer = stream
                        .peer_addr()
                        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
                    let mut is_marker = false;
                    shared.update(|state| {
                        let marker = state.markers.iter().position(|&m| m == peer);
                        if let Some(index) = marker {
                            state.markers.swap_remove(index);
                        }
                        is_marker = marker.is_some();
                        state.accepted.push((peer, is_marker));
                    });
                    // A marker sends nothing, so there is nothing to serve.
                    if is_marker {
                        continue;
                    }
                    let (handler, shared, tls) = (handler.clone(), shared.clone(), tls.clone());
                    std::thread::spawn(move || serve(stream, tls, &*handler, &shared));
                }
            })
        };
        Self {
            address,
            tls: is_tls,
            shared,
            stop,
            accept: Some(accept),
        }
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// `http://127.0.0.1:<port>` or `https://127.0.0.1:<port>`.
    pub fn base_url(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        format!("{scheme}://{}", self.address)
    }

    /// The connections accepted so far, whether or not a request was read
    /// from them, after every connection a client made before this call
    /// has been accepted: the "no contact" assertion is `contacts() == 0`.
    ///
    /// A client's `connect` returns once the kernel has queued the
    /// connection, before the accept loop takes it, so a plain count could
    /// still miss a connection already made and closed. This connects a
    /// marker and waits until the accept loop has taken it; loopback
    /// connections are accepted in the order they were made, so every
    /// earlier one has been counted then. Markers are not counted. Panics
    /// if the marker is not connected or accepted within [`DEADLINE`].
    /// Only completed handshakes are counted, so a "no contact" assertion needs a positive control
    /// (the module documentation).
    pub fn contacts(&self) -> usize {
        let started = Instant::now();
        // Held from before the connect until the marker is registered, so the
        // accept loop cannot count the marker before it knows it is one.
        let mut state = self.shared.lock();
        // Only entries accepted after this point can be the marker, even if
        // the kernel gives it the client port of an earlier connection.
        let before = state.accepted.len();
        let marker = TcpStream::connect_timeout(&self.address, DEADLINE)
            .expect("connect the contact marker");
        let local = marker.local_addr().unwrap();
        state.markers.push(local);
        let state = self
            .shared
            .changed
            .wait_timeout_while(state, DEADLINE.saturating_sub(started.elapsed()), |state| {
                !state.accepted[before..].contains(&(local, true))
            })
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .0;
        assert!(
            state.accepted[before..].contains(&(local, true)),
            "the accept loop took the contact marker within the deadline"
        );
        drop(marker);
        state
            .accepted
            .iter()
            .filter(|(_, is_marker)| !is_marker)
            .count()
    }

    /// The connections accepted so far, as the accept loop has counted
    /// them now (no marker). For a "no contact" assertion use
    /// [`MockServer::contacts`]; this read can miss a connection the
    /// kernel queued but the loop has not taken yet.
    pub fn connections(&self) -> usize {
        self.shared
            .lock()
            .accepted
            .iter()
            .filter(|(_, is_marker)| !is_marker)
            .count()
    }

    /// Waits until at least `count` connections were accepted; `false` if
    /// [`DEADLINE`] passed first.
    pub fn wait_for_connections(&self, count: usize) -> bool {
        let count_of = |state: &State| state.accepted.iter().filter(|(_, m)| !m).count();
        count_of(&self.shared.wait_while(|state| count_of(state) < count)) >= count
    }

    /// Every request so far, in arrival order, refused ones included.
    pub fn requests(&self) -> Vec<Logged> {
        self.shared.lock().log.clone()
    }

    /// How many requests the parser refused (logged with `refused`).
    pub fn refusals(&self) -> u64 {
        self.shared
            .lock()
            .log
            .iter()
            .filter(|l| l.refused.is_some())
            .count() as u64
    }

    /// Requests inside a handler now.
    pub fn in_flight(&self) -> usize {
        self.shared.lock().in_flight
    }

    /// The most requests that were inside a handler at once.
    pub fn in_flight_peak(&self) -> usize {
        self.shared.lock().peak
    }

    /// Waits until at least `count` requests are inside a handler; `false`
    /// if [`DEADLINE`] passed first.
    pub fn wait_for_in_flight(&self, count: usize) -> bool {
        self.shared
            .wait_while(|state| state.in_flight < count)
            .in_flight
            >= count
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wakes the accept loop, which then sees the flag.
        let _ = TcpStream::connect(self.address);
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
    }
}

fn serve(
    stream: TcpStream,
    tls: Option<Arc<ServerConfig>>,
    handler: &dyn Handler,
    shared: &Shared,
) {
    let _ = stream.set_read_timeout(Some(DEADLINE));
    let _ = stream.set_write_timeout(Some(DEADLINE));
    match tls {
        None => {
            let mut stream = stream;
            exchange(&mut stream, handler, shared);
            let _ = stream.shutdown(Shutdown::Both);
        }
        Some(config) => {
            let Ok(connection) = ServerConnection::new(config) else {
                return;
            };
            let mut stream = StreamOwned::new(connection, stream);
            exchange(&mut stream, handler, shared);
            stream.conn.send_close_notify();
            let _ = stream.flush();
        }
    }
}

fn exchange(stream: &mut impl ReadWrite, handler: &dyn Handler, shared: &Shared) {
    let response = match read_request(stream) {
        Ok(request) => {
            shared.update(|state| {
                state.log.push(Logged {
                    method: request.method.clone(),
                    target: request.target.clone(),
                    refused: None,
                });
            });
            let _inside = shared.enter();
            handler.handle(&request)
        }
        Err(ReadError::Closed) => return,
        Err(ReadError::Refused { status, line }) => {
            let mut parts = line.split(' ');
            let logged = Logged {
                method: parts.next().unwrap_or_default().to_owned(),
                target: parts.next().unwrap_or_default().to_owned(),
                refused: Some(status),
            };
            shared.update(|state| state.log.push(logged));
            Response::status(status)
        }
    };
    let _ = write_response(stream, &response);
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// Why [`read_request`] returned no request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The connection ended, failed or timed out before a whole request:
    /// nothing is answered.
    Closed,
    /// The request is refused with `status`; `line` is its request line as
    /// far as it could be read (lossy, at most 256 bytes).
    Refused { status: u16, line: String },
}

/// The first line of `buffer`, lossily, at most 256 bytes.
fn first_line(buffer: &[u8]) -> String {
    let end = buffer
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(buffer.len())
        .min(256);
    String::from_utf8_lossy(&buffer[..end]).into_owned()
}

/// The server's request parser, public so its limits can be tested with a
/// reader that returns chosen chunks. The head, everything before the
/// first `CRLF CRLF`, may be at most [`MAX_HEAD`] bytes (431 otherwise),
/// whatever the reads return: body bytes read with the head do not count
/// toward it. A body is read by `Content-Length` up to [`MAX_BODY`] (413
/// otherwise); `Transfer-Encoding` is refused (501); anything else
/// malformed is 400.
pub fn read_request(stream: &mut impl Read) -> Result<Request, ReadError> {
    let started = Instant::now();
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    let too_large = |buffer: &[u8]| ReadError::Refused {
        status: 431,
        line: first_line(buffer),
    };
    let head_end = loop {
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            if end > MAX_HEAD {
                return Err(too_large(&buffer));
            }
            break end;
        }
        // With no `CRLF CRLF` yet, its earliest start is three bytes before
        // the end (a partial `CRLF CR` there), so the head is at least
        // `len - 3` bytes long.
        if buffer.len().saturating_sub(3) > MAX_HEAD {
            return Err(too_large(&buffer));
        }
        if started.elapsed() > DEADLINE {
            return Err(ReadError::Closed);
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return Err(ReadError::Closed),
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
        }
    };
    let line = first_line(&buffer[..head_end]);
    let refuse = |status: u16| ReadError::Refused {
        status,
        line: line.clone(),
    };
    let head = std::str::from_utf8(&buffer[..head_end]).map_err(|_| refuse(400))?;
    let mut lines = head.split("\r\n");
    let mut start = lines.next().unwrap_or_default().split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (start.next(), start.next(), start.next(), start.next())
    else {
        return Err(refuse(400));
    };
    if !version.starts_with("HTTP/1.") || method.is_empty() || !target.starts_with('/') {
        return Err(refuse(400));
    }
    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':').ok_or_else(|| refuse(400))?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    let mut request = Request {
        method: method.to_owned(),
        target: target.to_owned(),
        headers,
        body: Vec::new(),
    };
    if request.header("transfer-encoding").is_some() {
        return Err(refuse(501));
    }
    let length = match request.header("content-length") {
        None => 0,
        Some(value) => value.parse::<usize>().map_err(|_| refuse(400))?,
    };
    if length > MAX_BODY {
        return Err(refuse(413));
    }
    let mut body = buffer.split_off(head_end + 4);
    while body.len() < length {
        if started.elapsed() > DEADLINE {
            return Err(ReadError::Closed);
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return Err(ReadError::Closed),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(length);
    request.body = body;
    Ok(request)
}

fn write_response(stream: &mut impl Write, response: &Response) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n",
        response.status,
        reason(response.status)
    );
    for (name, value) in &response.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!(
        "content-length: {}\r\nconnection: close\r\n\r\n",
        response.body.len()
    ));
    stream.write_all(head.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        301 => "Moved Permanently",
        302 => "Found",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}

/// The server configuration of the fixture leaf `server_localhost`, on
/// the aws-lc-rs provider (with this package's `prefer-post-quantum`),
/// TLS 1.2 and 1.3, no client authentication.
pub fn tls_server_config() -> Arc<ServerConfig> {
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("the provider's protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![fixtures::tls_certificate("server_localhost")],
            fixtures::tls_private_key("server_localhost"),
        )
        .expect("the fixture leaf server_localhost and its key");
    Arc::new(config)
}

/// The CA a client of a TLS mock trusts: the fixture entry `server_ca`.
pub fn tls_server_ca() -> CertificateDer<'static> {
    fixtures::tls_certificate("server_ca")
}

/// The PEM text of `server_ca`, as a CA bundle file holds it.
pub fn tls_server_ca_pem() -> String {
    fixtures::tls_entry("server_ca")["certificate"]
        .as_str()
        .expect("a certificate PEM")
        .to_owned()
}
