//! The deadline's arithmetic, and the request's send over a stand-in
//! socket that fails, stalls or takes nothing: once the request is handed
//! to the TLS writer, every such failure is the read's. The connection's
//! handshake is done in memory with a TLS server of the shared fixture
//! (`tests/conformance/fixtures/_tls/tls.test-key.json`), at its clock.
//! A read command's session over a scripted socket, its reads given in
//! turn whatever the timing of a real network: a close delivered with the
//! instance read's response stops the command's request; one delivered in
//! a later read, once that request was sent, is the request's failure.
//! Each test names, in a comment, the mutants it kills.

use std::{cell::RefCell, collections::VecDeque, fs, ops::DerefMut as _, path::Path, sync::Arc};

use rustls::{
    ClientConfig, ConnectionCommon, RootCertStore, ServerConfig, ServerConnection,
    pki_types::{
        CertificateDer, PrivateKeyDer, ServerName as TlsName, UnixTime, pem::PemObject as _,
    },
    time_provider::TimeProvider,
};
use serde_json::Value;

use super::*;
use crate::remote::{MAX_WAIT, tls::provider};

/// The fixture's clock, at which its certificates are valid.
#[derive(Debug)]
struct FixtureTime(u64);

impl TimeProvider for FixtureTime {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(self.0)))
    }
}

/// The shared TLS fixture, parsed.
fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tests/conformance/fixtures/_tls/tls.test-key.json");
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

/// The PEM text `member` of the fixture's certificate entry `name`.
fn pem<'a>(fixture: &'a Value, name: &str, member: &str) -> &'a [u8] {
    fixture["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == name)
        .and_then(|entry| entry[member].as_str())
        .unwrap_or_else(|| panic!("no {member} of {name}"))
        .as_bytes()
}

/// Moves every TLS byte `from` has waiting into `to`.
fn pass<A, B>(from: &mut ConnectionCommon<A>, to: &mut ConnectionCommon<B>) -> bool {
    let mut bytes = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut bytes).unwrap();
    }
    let mut rest = &bytes[..];
    while !rest.is_empty() {
        to.read_tls(&mut rest).unwrap();
        to.process_new_packets().unwrap();
    }
    !bytes.is_empty()
}

/// A socket whose writes take `accept` bytes in all, then end with
/// `then`; it records each write timeout set, and refuses a zero one as
/// the system's does.
struct Socket {
    accept: usize,
    then: io::Result<usize>,
    written: Vec<u8>,
    write_waits: RefCell<Vec<Duration>>,
}

impl Socket {
    fn new(accept: usize, then: io::Result<usize>) -> Self {
        Self {
            accept,
            then,
            written: Vec::new(),
            write_waits: RefCell::new(Vec::new()),
        }
    }
}

impl io::Read for Socket {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::WouldBlock.into())
    }
}

impl io::Write for Socket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.accept == 0 {
            return match &self.then {
                Ok(count) => Ok(*count),
                Err(err) => Err(err.kind().into()),
            };
        }
        let count = bytes.len().min(self.accept);
        self.accept -= count;
        self.written.extend_from_slice(&bytes[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Transport for Socket {
    fn set_read_timeout(&self, wait: Option<Duration>) -> io::Result<()> {
        check_wait(wait)
    }

    fn set_write_timeout(&self, wait: Option<Duration>) -> io::Result<()> {
        check_wait(wait)?;
        self.write_waits.borrow_mut().extend(wait);
        Ok(())
    }
}

/// The system's refusal of a zero timeout.
fn check_wait(wait: Option<Duration>) -> io::Result<()> {
    if wait == Some(Duration::ZERO) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}

/// A client connection whose handshake is done, in memory, with a TLS 1.3
/// server of the fixture's `server_localhost`: nothing waits to be
/// written, so every byte a socket then takes is the request's.
fn connection() -> ClientConnection {
    pair().0
}

/// A client connection and its server, their handshake done in memory as
/// [`connection`]'s.
fn pair() -> (ClientConnection, ServerConnection) {
    let fixture = fixture();
    let clock = fixture["clock_unix"].as_u64().unwrap();
    let certificate = |name| CertificateDer::from_pem_slice(pem(&fixture, name, "certificate"));
    let mut roots = RootCertStore::empty();
    roots.add(certificate("server_ca").unwrap()).unwrap();
    let client = ClientConfig::builder_with_details(provider(), Arc::new(FixtureTime(clock)))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let key = PrivateKeyDer::from_pem_slice(pem(&fixture, "server_localhost", "private_key"));
    let mut server = ServerConfig::builder_with_details(provider(), Arc::new(FixtureTime(clock)))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate("server_localhost").unwrap()], key.unwrap())
        .unwrap();
    server.send_tls13_tickets = 0;
    let name = TlsName::try_from("localhost").unwrap();
    let mut client = ClientConnection::new(Arc::new(client), name).unwrap();
    let mut server = ServerConnection::new(Arc::new(server)).unwrap();
    while pass(client.deref_mut(), server.deref_mut())
        | pass(server.deref_mut(), client.deref_mut())
    {}
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert!(!client.wants_write() && !server.wants_write());
    (client, server)
}

/// A request of 64 KiB, the size of S9b's largest bodies.
fn large_request() -> Vec<u8> {
    vec![b'x'; 64 * 1024]
}

fn deadline(total: Duration, idle: Duration) -> Deadline {
    Deadline::new(Waits { total, idle })
}

// Mutants: the total wait given again to a transport made later; a deadline
// passed left with time.
#[test]
fn the_time_spent_before_the_transport_is_not_given_again() {
    let started = Instant::now();
    let seconds = Duration::from_secs;
    let command = CommandDeadline::starting(started, seconds(61), seconds(60));
    for (spent, left) in [(0, 61), (2, 59), (61, 0), (100, 0)] {
        assert_eq!(
            command.waits_at(started + seconds(spent)),
            Waits {
                total: seconds(left),
                idle: seconds(60),
            },
            "{spent}"
        );
    }
}

/// Sends `request`, the instance read's, over `socket` within `deadline`.
fn send(socket: &mut Socket, deadline: &Deadline, request: &[u8]) -> Result<(), RemoteError> {
    send_request(
        Phase::InstanceRead,
        &mut connection(),
        socket,
        deadline,
        request,
    )
}

// Mutants: `checked_add` replaced by `+` (a panic on a total wait the
// clock cannot add); no deadline taken for one that has run out.
#[test]
fn a_total_wait_too_long_for_the_clock_is_no_deadline() {
    let idle = Duration::from_secs(7);
    let endless = deadline(Duration::MAX, idle);
    assert_eq!(endless.end, None);
    assert_eq!(endless.left(), Some(Duration::MAX));
    assert_eq!(endless.wait(), Some(idle));
    assert_eq!(
        deadline(Duration::MAX, Duration::MAX).wait(),
        Some(Duration::MAX)
    );
    // The longest the command line takes is a point in time.
    let longest = deadline(MAX_WAIT, idle);
    assert!(longest.end.is_some());
    assert!(
        longest
            .left()
            .is_some_and(|left| left > MAX_WAIT - Duration::from_secs(60))
    );
    assert_eq!(longest.wait(), Some(idle));
    // A short one: the lesser of the idle wait and the time left.
    let short = deadline(Duration::from_secs(2), idle);
    assert!(
        short
            .wait()
            .is_some_and(|wait| wait <= Duration::from_secs(2))
    );
    // One that has run out leaves no time, never a zero wait.
    let over = deadline(Duration::ZERO, idle);
    assert_eq!(over.left(), None);
    assert_eq!(over.wait(), None);
}

// Mutants: a failed write after the request was handed on taken for
// "nothing was sent"; the error's kind lost.
#[test]
fn a_write_that_fails_after_the_request_is_handed_on_is_the_reads() {
    let wait = deadline(Duration::from_secs(60), Duration::from_secs(5));
    for (accept, kind) in [
        (0, io::ErrorKind::BrokenPipe),
        (0, io::ErrorKind::ConnectionReset),
        (100, io::ErrorKind::BrokenPipe),
        (4096, io::ErrorKind::ConnectionReset),
    ] {
        let mut socket = Socket::new(accept, Err(kind.into()));
        assert_eq!(
            send(&mut socket, &wait, &large_request()),
            Err(RemoteError::ReadFailed(ReadFailure::Io(kind))),
            "{accept} {kind:?}"
        );
        assert_eq!(socket.written.len(), accept);
    }
}

// Mutants: a stalled write taken for "nothing was sent", or for the total
// wait while time is left; a write timeout not set, or not the idle wait.
#[test]
fn a_write_that_stalls_is_the_reads_idle_wait() {
    let idle = Duration::from_secs(5);
    let wait = deadline(Duration::from_secs(60), idle);
    for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut] {
        let mut socket = Socket::new(200, Err(kind.into()));
        assert_eq!(
            send(&mut socket, &wait, &large_request()),
            Err(RemoteError::ReadFailed(ReadFailure::IdleWait)),
            "{kind:?}"
        );
        assert_eq!(socket.written.len(), 200);
        let waits = socket.write_waits.borrow();
        assert!(!waits.is_empty());
        assert!(waits.iter().all(|wait| *wait <= idle && !wait.is_zero()));
    }
    // A socket that takes none of the bytes waiting is no progress.
    let mut socket = Socket::new(300, Ok(0));
    assert_eq!(
        send(&mut socket, &wait, &large_request()),
        Err(RemoteError::ReadFailed(ReadFailure::Io(
            io::ErrorKind::WriteZero
        )))
    );
}

// Mutants: a write past the deadline taken for the idle wait, or for
// "nothing was sent".
#[test]
fn a_write_past_the_deadline_is_the_total_wait_after_the_send() {
    let over = deadline(Duration::ZERO, Duration::from_secs(5));
    let mut socket = Socket::new(usize::MAX, Ok(0));
    assert_eq!(
        send(&mut socket, &over, b"GET / HTTP/1.1\r\n\r\n"),
        Err(RemoteError::TotalWait { sent: true })
    );
    assert!(socket.written.is_empty());
    // A timeout once the deadline has run out is the total wait's.
    assert!(matches!(
        blocked_io(&io::ErrorKind::TimedOut.into(), &over),
        Blocked::Total
    ));
}

// Mutant: the send ended before every byte is written.
#[test]
fn a_whole_send_writes_every_byte_waiting() {
    let wait = deadline(Duration::from_secs(60), Duration::from_secs(5));
    let mut socket = Socket::new(usize::MAX, Ok(0));
    let mut connection = connection();
    let request = large_request();
    assert_eq!(
        send_request(
            Phase::InstanceRead,
            &mut connection,
            &mut socket,
            &wait,
            &request
        ),
        Ok(())
    );
    assert!(!connection.wants_write());
    // Application data records, the request and their overhead.
    assert_eq!(socket.written.first(), Some(&0x17));
    assert!(socket.written.len() > request.len());
}

/// What a [`Scripted`] socket's read gives.
enum Delivery {
    /// These TLS bytes, read whole.
    Bytes(Vec<u8>),
    /// The end of TCP.
    End,
}

/// A socket whose reads give its deliveries in turn, whatever was written
/// before, then time out as a blocking read does. It takes every write
/// and records how much had been written when each delivery was first
/// read.
struct Scripted {
    reads: VecDeque<Delivery>,
    /// The rest of the delivery being read.
    rest: Vec<u8>,
    written: Vec<u8>,
    /// `written.len()` when each delivery was first read.
    read_at: Vec<usize>,
}

impl Scripted {
    fn new(reads: Vec<Delivery>) -> Self {
        Self {
            reads: reads.into(),
            rest: Vec::new(),
            written: Vec::new(),
            read_at: Vec::new(),
        }
    }
}

impl io::Read for Scripted {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.rest.is_empty() {
            let Some(delivery) = self.reads.pop_front() else {
                return Err(io::ErrorKind::WouldBlock.into());
            };
            self.read_at.push(self.written.len());
            match delivery {
                Delivery::Bytes(bytes) => self.rest = bytes,
                Delivery::End => return Ok(0),
            }
        }
        let count = buffer.len().min(self.rest.len());
        buffer[..count].copy_from_slice(&self.rest[..count]);
        self.rest.drain(..count);
        Ok(count)
    }
}

impl io::Write for Scripted {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.written.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Transport for Scripted {
    fn set_read_timeout(&self, wait: Option<Duration>) -> io::Result<()> {
        check_wait(wait)
    }

    fn set_write_timeout(&self, wait: Option<Duration>) -> io::Result<()> {
        check_wait(wait)
    }
}

const INSTANCE: &str = "0b5c8f2e-6a41-4c1d-9e73-2f8a5d0c9b14";

/// A response of `status` with a JSON `body`, and `Connection: close` when
/// `close`.
fn http_response(status: &str, body: &str, close: bool) -> Vec<u8> {
    let connection = if close { "Connection: close\r\n" } else { "" };
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         {connection}\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The TLS records of `plaintext`, as `server` sends them.
fn records(server: &mut ServerConnection, plaintext: &[u8]) -> Vec<u8> {
    server.writer().write_all(plaintext).unwrap();
    let mut bytes = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut bytes).unwrap();
    }
    bytes
}

/// The `close_notify` alert, as `server` sends it.
fn close_notify(server: &mut ServerConnection) -> Vec<u8> {
    server.send_close_notify();
    let mut bytes = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut bytes).unwrap();
    }
    bytes
}

/// A read command's session (`read_route`'s, past the handshake) over a
/// socket of the deliveries `script` makes with the server: its result
/// and the socket.
fn read_scripted(
    script: impl FnOnce(&mut ServerConnection) -> Vec<Delivery>,
) -> (Result<Body, RemoteError>, Scripted) {
    let (connection, mut server) = pair();
    let mut session = Session {
        connection,
        socket: Scripted::new(script(&mut server)),
        deadline: deadline(Duration::from_secs(60), Duration::from_secs(5)),
        host: "localhost:8443".to_owned(),
    };
    let result = session.read_after_instance(
        &InstanceId::parse(INSTANCE).unwrap(),
        &Request::operations_list(None, None),
        &mut |_| {},
    );
    (result, session.socket)
}

/// The instance read's matching 200, no `Connection` field.
fn kept_identity() -> Vec<u8> {
    http_response(
        "200 OK",
        &format!("{{\"instance_id\":\"{INSTANCE}\"}}"),
        false,
    )
}

const PAGE: &str = r#"{"operations":[],"next":null}"#;

// Mutants: the stream's end after the instance read's response not taken
// (`|| response.ended` dropped, or `close_notify` read at the response's
// end, the reader's `Ok(0)`, not recorded as an end); the request sent
// after an observed close.
#[test]
fn a_close_read_with_the_instance_reads_response_stops_the_request() {
    // The response and `close_notify` in one read.
    let (result, socket) = read_scripted(|server| {
        let mut together = records(server, &kept_identity());
        together.extend(close_notify(server));
        vec![Delivery::Bytes(together)]
    });
    assert_eq!(
        result.unwrap_err(),
        RemoteError::ReadFailed(ReadFailure::Closed)
    );
    // The instance read was written before the response was read, and
    // nothing after: no request, no `close_notify`.
    assert_eq!(socket.read_at.len(), 1);
    assert!(socket.read_at[0] > 0);
    assert_eq!(socket.written.len(), socket.read_at[0]);
}

// Mutants: a close read after the request was sent taken for anything but
// that request's failure; a byte written once the close was read.
#[test]
fn a_close_read_after_the_request_was_sent_is_the_requests_failure() {
    for end in ["close_notify", "end of TCP"] {
        let (result, socket) = read_scripted(|server| {
            let response = records(server, &kept_identity());
            let later = if end == "close_notify" {
                Delivery::Bytes(close_notify(server))
            } else {
                Delivery::End
            };
            vec![Delivery::Bytes(response), later]
        });
        // The response was complete, the stream open as far as the client
        // had read: the request was sent; the close is its cut-off answer.
        assert_eq!(
            result.unwrap_err(),
            RemoteError::RequestFailed(ReadFailure::CutOff),
            "{end}"
        );
        assert_eq!(socket.read_at.len(), 2, "{end}");
        assert!(socket.read_at[1] > socket.read_at[0], "{end}");
        assert_eq!(socket.written.len(), socket.read_at[1], "{end}");
    }
}

// Mutant: the close check dropped from `Session::read` (`open` not called
// after a 200): a request that is not the connection's last, answered with
// `Connection: close` or with the stream's end, taken for an open
// connection.
#[test]
fn a_request_not_the_last_answered_with_a_close_is_its_failure() {
    for end in ["Connection: close", "close_notify"] {
        let (connection, mut server) = pair();
        let mut deliveries = vec![Delivery::Bytes(records(&mut server, &kept_identity()))];
        let mut answer = records(
            &mut server,
            &http_response("200 OK", PAGE, end == "Connection: close"),
        );
        if end == "close_notify" {
            answer.extend(close_notify(&mut server));
        }
        deliveries.push(Delivery::Bytes(answer));
        let mut session = Session {
            connection,
            socket: Scripted::new(deliveries),
            deadline: deadline(Duration::from_secs(60), Duration::from_secs(5)),
            host: "localhost:8443".to_owned(),
        };
        session
            .read_instance(&InstanceId::parse(INSTANCE).unwrap(), false, &mut |_| {})
            .unwrap();
        let result = session.read(&Request::operations_list(None, None), false, &mut |_| {});
        assert_eq!(
            result.unwrap_err(),
            RemoteError::RequestFailed(ReadFailure::Closed),
            "{end}"
        );
    }
}

// Mutant: the request not sent, or no `close_notify` after its answer,
// on a connection that stays open.
#[test]
fn an_open_connection_carries_the_request_then_the_clients_close() {
    let (result, socket) = read_scripted(|server| {
        let response = records(server, &kept_identity());
        let mut answer = records(server, &http_response("200 OK", PAGE, true));
        answer.extend(close_notify(server));
        vec![Delivery::Bytes(response), Delivery::Bytes(answer)]
    });
    assert_eq!(result.unwrap().as_bytes(), PAGE.as_bytes());
    assert_eq!(socket.read_at.len(), 2);
    assert!(socket.read_at[1] > socket.read_at[0]);
    // The client's `close_notify`, after the request's answer was read.
    assert!(socket.written.len() > socket.read_at[1]);
}

/// A socket for a write: its writes take `accept` bytes in all, then fail
/// with `then`; its reads find nothing until a byte was taken, then give
/// `answer` (the server's TLS bytes), then nothing.
struct Answering {
    accept: usize,
    then: io::ErrorKind,
    answer: Vec<u8>,
    written: Vec<u8>,
    /// Whether a read found the server's first byte before any write.
    early: bool,
    /// The first reads' errors, in turn, before anything else.
    read_errors: VecDeque<io::ErrorKind>,
    /// How long the first read waits before it is answered.
    first_read_delay: Option<Duration>,
    /// How many writes are interrupted (`Interrupted`) before the first
    /// that takes a byte.
    write_interrupts: usize,
    /// Whether setting a read timeout fails.
    refuse_read_timeout: bool,
}

impl Answering {
    fn new(accept: usize, then: io::ErrorKind, answer: Vec<u8>) -> Self {
        Self {
            accept,
            then,
            answer,
            written: Vec::new(),
            early: false,
            read_errors: VecDeque::new(),
            first_read_delay: None,
            write_interrupts: 0,
            refuse_read_timeout: false,
        }
    }
}

impl io::Read for Answering {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if let Some(delay) = self.first_read_delay.take() {
            std::thread::sleep(delay);
        }
        if let Some(kind) = self.read_errors.pop_front() {
            return Err(kind.into());
        }
        if (self.written.is_empty() && !self.early) || self.answer.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let count = buffer.len().min(self.answer.len());
        buffer[..count].copy_from_slice(&self.answer[..count]);
        self.answer.drain(..count);
        Ok(count)
    }
}

impl io::Write for Answering {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.write_interrupts > 0 {
            self.write_interrupts -= 1;
            return Err(io::ErrorKind::Interrupted.into());
        }
        if self.accept == 0 {
            return Err(self.then.into());
        }
        let count = bytes.len().min(self.accept);
        self.accept -= count;
        self.written.extend_from_slice(&bytes[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Transport for Answering {
    fn set_read_timeout(&self, wait: Option<Duration>) -> io::Result<()> {
        if self.refuse_read_timeout {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        check_wait(wait)
    }

    fn set_write_timeout(&self, wait: Option<Duration>) -> io::Result<()> {
        check_wait(wait)
    }
}

/// A write of `body` (`POST /admin/v1/operations/op_1/cancel`).
fn write_request(body: Vec<u8>) -> Request {
    Request::post(
        &[
            http::Segment::Fixed("operations"),
            http::Segment::Fixed("op_1"),
            http::Segment::Fixed("cancel"),
        ],
        body,
        1024,
    )
}

/// A write's result, its socket and its TLS server.
type Written = (
    Result<(u16, Body), RemoteError>,
    Answering,
    ServerConnection,
);

/// Writes `request` over `socket` within `deadline`, on a connection whose
/// server is returned: the write's result, the socket and the server.
fn write_over(
    socket: Answering,
    deadline: Deadline,
    request: &Request,
    server: impl FnOnce(&mut ServerConnection) -> Vec<u8>,
) -> Written {
    let (connection, mut tls_server) = pair();
    let mut socket = socket;
    socket.answer = server(&mut tls_server);
    let mut session = Session {
        connection,
        socket,
        deadline,
        host: "localhost:8443".to_owned(),
    };
    let result = session.write(request, &mut |_| {});
    (result, session.socket, tls_server)
}

/// The plaintext the server reads from the client's TLS `bytes`, taken as
/// it is decrypted (the server buffers a bounded amount).
fn plaintext(server: &mut ServerConnection, bytes: &[u8]) -> Vec<u8> {
    let mut rest = bytes;
    let mut read = Vec::new();
    let mut chunk = [0_u8; 4096];
    while !rest.is_empty() {
        server.read_tls(&mut rest).unwrap();
        server.process_new_packets().unwrap();
        while let Ok(count) = server.reader().read(&mut chunk) {
            if count == 0 {
                break;
            }
            read.extend_from_slice(&chunk[..count]);
        }
    }
    read
}

const CANCELLED: &str = r#"{"id":"op_1","outcome":"cancelled"}"#;

fn waits() -> Deadline {
    deadline(Duration::from_secs(60), Duration::from_secs(5))
}

// Mutants: the write handed over once (`rustls` takes 64 KiB of plaintext
// at a time, so the rest is never sent), or with `write_all` (refused once
// the buffer is full); a turn not flushed before the next; `Content-Length`
// or `Content-Type` left out; the answer not read.
#[test]
fn a_write_over_64_kib_goes_in_turns_and_is_answered() {
    for size in [0, 2, 64 * 1024 - 1, 64 * 1024 + 1, 300 * 1024] {
        let body: Vec<u8> = (0..size).map(|at| b"{}x"[at % 3]).collect();
        let request = write_request(body.clone());
        let (result, socket, mut server) = write_over(
            Answering::new(usize::MAX, io::ErrorKind::BrokenPipe, Vec::new()),
            waits(),
            &request,
            |server| records(server, &http_response("200 OK", CANCELLED, true)),
        );
        let (status, answer) = result.unwrap();
        assert_eq!((status, answer.as_bytes()), (200, CANCELLED.as_bytes()));
        let mut expected = format!(
            "POST /admin/v1/operations/op_1/cancel HTTP/1.1\r\nHost: localhost:8443\r\n\
             Accept: application/json\r\nContent-Type: application/json\r\n\
             Content-Length: {size}\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        expected.extend_from_slice(&body);
        let mut received = plaintext(&mut server, &socket.written);
        // The client's `close_notify` ends the stream after the answer.
        assert!(received.len() >= expected.len(), "{size}");
        received.truncate(expected.len());
        assert!(received == expected, "{size}");
    }
}

// Mutants: the sent boundary moved (sent from the hand-over to the TLS
// writer, or never), so a socket that takes no byte is exit 5, or one
// that took some is exit 6; a stall before the first byte taken for the
// total wait.
#[test]
fn a_write_is_sent_from_its_first_byte_taken() {
    let request = write_request(vec![b'x'; 100 * 1024]);
    for (accept, kind, outcome) in [
        (
            0,
            io::ErrorKind::BrokenPipe,
            RemoteError::WriteNotSent(NotSent::Io(io::ErrorKind::BrokenPipe)),
        ),
        (
            0,
            io::ErrorKind::WouldBlock,
            RemoteError::WriteNotSent(NotSent::Stalled),
        ),
        (
            1,
            io::ErrorKind::BrokenPipe,
            RemoteError::WriteFailed(ReadFailure::Io(io::ErrorKind::BrokenPipe)),
        ),
        (
            70 * 1024,
            io::ErrorKind::ConnectionReset,
            RemoteError::WriteFailed(ReadFailure::Io(io::ErrorKind::ConnectionReset)),
        ),
        (
            1,
            io::ErrorKind::TimedOut,
            RemoteError::WriteFailed(ReadFailure::IdleWait),
        ),
    ] {
        let (result, socket, _) = write_over(
            Answering::new(accept, kind, Vec::new()),
            waits(),
            &request,
            |_| Vec::new(),
        );
        assert_eq!(result.unwrap_err(), outcome, "{accept} {kind:?}");
        assert_eq!(socket.written.len(), accept);
        let unknown = matches!(outcome, RemoteError::WriteFailed(_));
        assert_eq!(outcome.is_unknown(), unknown);
        assert!(!outcome.is_refusal());
    }
}

// The conservative exception of the as-built "Sent" (lead, 2026-12-17,
// review of PR #417): the client's reply to the server's `KeyUpdate` is
// queued ahead of the request's first record, and a `write_tls` that took
// only part of that reply already counts as sent: a failure then is exit
// 5, not 6. No control traffic is told apart. Pins the documented
// behaviour; a mutant that tells it apart would fail here.
#[test]
fn a_write_that_sent_only_a_key_update_reply_is_sent() {
    let (mut connection, mut server) = pair();
    server.refresh_traffic_keys().unwrap();
    assert!(pass(server.deref_mut(), connection.deref_mut()));
    let mut session = Session {
        connection,
        socket: Answering::new(5, io::ErrorKind::BrokenPipe, Vec::new()),
        deadline: waits(),
        host: "localhost:8443".to_owned(),
    };
    let result = session.write(&write_request(b"{}".to_vec()), &mut |_| {});
    // The five bytes are the header of the reply's record (application
    // data, TLS 1.2 on the wire, 22 bytes: the `KeyUpdate` and its tag),
    // not of the request's.
    assert_eq!(session.socket.written, [0x17, 0x03, 0x03, 0x00, 0x16]);
    let error = result.unwrap_err();
    assert_eq!(
        error,
        RemoteError::WriteFailed(ReadFailure::Io(io::ErrorKind::BrokenPipe))
    );
    assert!(error.is_unknown());
}

// Mutants: the answer the server sent before it read the whole write (an
// early 503 or 400) not read after the write failed; such an answer read
// as exit 6; `auth_unavailable` with `Retry-After: 1` taken for unknown,
// or with another `Retry-After` (or none, or two) for not applied.
#[test]
fn an_early_answer_during_the_send_is_read_first() {
    let request = write_request(vec![b'x'; 100 * 1024]);
    let unavailable = |retry: &str| {
        format!(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n\
             Content-Length: 28\r\n{retry}Connection: close\r\n\r\n\
             {{\"error\":\"auth_unavailable\"}}"
        )
        .into_bytes()
    };
    for (answer, outcome) in [
        (unavailable("Retry-After: 1\r\n"), RemoteError::NotApplied),
        (
            unavailable(""),
            RemoteError::WriteAnswered("auth_unavailable"),
        ),
        (
            unavailable("Retry-After: 2\r\n"),
            RemoteError::WriteAnswered("auth_unavailable"),
        ),
        (
            unavailable("Retry-After: 1\r\nRetry-After: 1\r\n"),
            RemoteError::WriteAnswered("auth_unavailable"),
        ),
        (
            http_response("400 Bad Request", r#"{"error":"invalid_request"}"#, true),
            RemoteError::Refused("invalid_request"),
        ),
        (
            http_response(
                "500 Internal Server Error",
                r#"{"error":"server_error"}"#,
                true,
            ),
            RemoteError::WriteAnswered("server_error"),
        ),
        (
            http_response("400 Bad Request", r#"{"error":"teapot"}"#, true),
            RemoteError::WriteFailed(ReadFailure::OutsideCatalogue),
        ),
    ] {
        for kind in [io::ErrorKind::ConnectionReset, io::ErrorKind::WouldBlock] {
            let (result, _, _) = write_over(
                Answering::new(20 * 1024, kind, Vec::new()),
                waits(),
                &request,
                |server| records(server, &answer),
            );
            assert_eq!(result.unwrap_err(), outcome, "{kind:?}");
        }
        // The same answer to a write sent whole.
        let (result, _, _) = write_over(
            Answering::new(usize::MAX, io::ErrorKind::BrokenPipe, Vec::new()),
            waits(),
            &request,
            |server| records(server, &answer),
        );
        assert_eq!(result.unwrap_err(), outcome);
        let exit_1 = matches!(outcome, RemoteError::NotApplied | RemoteError::Refused(_));
        assert_eq!(outcome.is_refusal(), exit_1);
        assert_eq!(outcome.is_unknown(), !exit_1);
    }
    // The rest of the note's list (a write sent whole): the name in any
    // case and OWS around the one byte `1` is not applied; every other
    // value is unknown.
    let unknown = RemoteError::WriteAnswered("auth_unavailable");
    for (retry, outcome) in [
        ("retry-AFTER:  1 \r\n", RemoteError::NotApplied),
        ("Retry-After:\t1\t\r\n", RemoteError::NotApplied),
        ("Retry-After: 0\r\n", unknown),
        ("Retry-After: 01\r\n", unknown),
        ("Retry-After: 1.0\r\n", unknown),
        ("Retry-After: +1\r\n", unknown),
        ("Retry-After: 1 1\r\n", unknown),
        ("Retry-After: 1,1\r\n", unknown),
        ("Retry-After: Wed, 21 Oct 2026 07:28:00 GMT\r\n", unknown),
        ("Retry-After:\r\n", unknown),
        ("Retry-After: \r\n", unknown),
        ("Retry-After: one\r\n", unknown),
        ("Retry-After: 1\r\nretry-after: 1\r\n", unknown),
    ] {
        let (result, _, _) = write_over(
            Answering::new(usize::MAX, io::ErrorKind::BrokenPipe, Vec::new()),
            waits(),
            &request,
            |server| records(server, &unavailable(retry)),
        );
        assert_eq!(result.unwrap_err(), outcome, "{retry:?}");
    }
    // A partial answer is no answer: the failure of the send stands.
    let (result, _, _) = write_over(
        Answering::new(20 * 1024, io::ErrorKind::ConnectionReset, Vec::new()),
        waits(),
        &request,
        |server| records(server, &unavailable("Retry-After: 1\r\n")[..40]),
    );
    assert_eq!(
        result.unwrap_err(),
        RemoteError::WriteFailed(ReadFailure::Io(io::ErrorKind::ConnectionReset))
    );
}

// Mutants: a send that failed after the server began a 2xx answer (a
// partial 201 or 204) reported as no 2xx (a keyset write the service
// refuses would then give the lost answer's text, nothing written,
// instead of the contradiction's); a partial refusal reported as a 2xx; a
// partial 202 not reported as pending, or a 2xx cut before its digits tell
// (`20`) reported as one.
#[test]
fn a_failed_send_reports_a_partial_2xx() {
    let request = write_request(vec![b'x'; 100 * 1024]);
    let created = http_response("201 Created", CANCELLED, true);
    let queued = http_response("202 Accepted", CANCELLED, true);
    let empty = b"HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\n\
                  Content-Length: 0\r\nConnection: close\r\n\r\n";
    let refused = http_response(
        "422 Unprocessable Entity",
        r#"{"error":"widening_not_acknowledged"}"#,
        true,
    );
    let (other, success, pending) = (Seen::Other, Seen::Success, Seen::Pending);
    for kind in [io::ErrorKind::ConnectionReset, io::ErrorKind::WouldBlock] {
        let failure = if kind == io::ErrorKind::WouldBlock {
            ReadFailure::IdleWait
        } else {
            ReadFailure::Io(kind)
        };
        for (answer, seen) in [
            (&created[..30], success),
            (&created[..13], success),
            (&empty[..], success),
            (&empty[..20], success),
            // Cut inside the status, once its `2` came: no other class.
            (&created[..10], success),
            (&created[..11], success),
            // The 202 once its three digits came; before, any 2xx.
            (&queued[..30], pending),
            (&queued[..13], pending),
            (&queued[..12], pending),
            (&queued[..11], success),
            (&b"HTTP/1.1 202x"[..], other),
            (&refused[..30], other),
            (&refused[..10], other),
            // Cut before the status's first digit: any class.
            (&created[..9], other),
            (&b"HTTP/1.1 2x"[..], other),
            (&b"HTTP/1.1 2011"[..], other),
            (&b"HTTP/1.0 201 "[..], other),
        ] {
            let (connection, mut server) = pair();
            let mut socket = Answering::new(20 * 1024, kind, Vec::new());
            socket.answer = records(&mut server, answer);
            let mut session = Session {
                connection,
                socket,
                deadline: waits(),
                host: "localhost:8443".to_owned(),
            };
            let shown = String::from_utf8_lossy(answer).into_owned();
            let (error, received) = session.write_seen(&request, &mut |_| {}).unwrap_err();
            assert_eq!(received, seen, "{kind:?} {shown:?}");
            assert_eq!(
                error,
                RemoteError::WriteFailed(failure),
                "{kind:?} {shown:?}"
            );
            assert_eq!(session.socket.written.len(), 20 * 1024);
        }
    }
}

/// A dry run of `request` over `socket`, whose server sends `answer`: its
/// result and what the socket took.
fn dry_run_over(
    mut socket: Answering,
    request: &Request,
    answer: &[u8],
) -> (Result<(u16, Body), RemoteError>, Vec<u8>) {
    let (connection, mut server) = pair();
    socket.answer = records(&mut server, answer);
    let mut session = Session {
        connection,
        socket,
        deadline: waits(),
        host: "localhost:8443".to_owned(),
    };
    let result = session.dry_run(request, &mut |_| {});
    (result, session.socket.written)
}

// Mutants: a dry run handed to the TLS writer at once, as a read is (its
// first 64 KiB taken, the rest refused: never sent, but reported sent);
// one not sent reported as sent, or the other way round; a dry run not
// sent reported as a write.
#[test]
fn a_dry_run_goes_in_turns_and_says_whether_it_was_sent() {
    let size = 100 * 1024;
    let request = write_request(vec![b'x'; size]).dry_run();
    let answer = http_response("200 OK", CANCELLED, true);
    let (result, written) = dry_run_over(
        Answering::new(usize::MAX, io::ErrorKind::BrokenPipe, Vec::new()),
        &request,
        &answer,
    );
    let (status, body) = result.unwrap();
    assert_eq!((status, body.as_bytes()), (200, CANCELLED.as_bytes()));
    assert!(written.len() > size);
    for (accept, kind, outcome) in [
        (
            0,
            io::ErrorKind::BrokenPipe,
            RemoteError::RequestNotSent(NotSent::Io(io::ErrorKind::BrokenPipe)),
        ),
        (
            0,
            io::ErrorKind::WouldBlock,
            RemoteError::RequestNotSent(NotSent::Stalled),
        ),
        (
            1,
            io::ErrorKind::BrokenPipe,
            RemoteError::RequestFailed(ReadFailure::Io(io::ErrorKind::BrokenPipe)),
        ),
        (
            70 * 1024,
            io::ErrorKind::TimedOut,
            RemoteError::RequestFailed(ReadFailure::IdleWait),
        ),
    ] {
        let (result, written) =
            dry_run_over(Answering::new(accept, kind, Vec::new()), &request, b"");
        let error = result.unwrap_err();
        assert_eq!(error, outcome, "{accept} {kind:?}");
        assert_eq!(written.len(), accept);
        assert!(!error.is_unknown() && !error.is_refusal());
        let sent = if accept == 0 { "not sent" } else { "sent, but" };
        assert!(
            error
                .to_string()
                .starts_with(&format!("the request was {sent}")),
            "{error}"
        );
    }
}

// Mutants: a 201 or 202 cut off (sent whole, or answered before it was)
// reported as a lost dry run's answer (exit 6), not a write's (exit 5); a
// cut-off 200, a 204 or a status cut before its three digits taken for a
// write's.
#[test]
fn a_dry_runs_cut_off_answer_is_a_writes_by_its_status() {
    let request = write_request(vec![b'x'; 100 * 1024]).dry_run();
    let created = http_response("201 Created", CANCELLED, true);
    let queued = http_response("202 Accepted", CANCELLED, true);
    let previewed = http_response("200 OK", CANCELLED, true);
    let empty = b"HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\n\
                  Content-Length: 0\r\nConnection: close\r\n\r\n";
    for (accept, failure) in [
        (usize::MAX, ReadFailure::IdleWait),
        (20 * 1024, ReadFailure::Io(io::ErrorKind::ConnectionReset)),
    ] {
        for (answer, writes) in [
            (&created[..30], true),
            (&created[..12], true),
            (&queued[..30], true),
            (&queued[..12], true),
            (&created[..11], false),
            (&previewed[..30], false),
            (&previewed[..12], false),
            (&empty[..], false),
            (&empty[..20], false),
            (&b"HTTP/1.1 2011"[..], false),
        ] {
            let shown = String::from_utf8_lossy(answer).into_owned();
            let (result, _) = dry_run_over(
                Answering::new(accept, io::ErrorKind::ConnectionReset, Vec::new()),
                &request,
                answer,
            );
            let error = result.unwrap_err();
            if writes {
                assert_eq!(
                    error,
                    RemoteError::WriteFailed(ReadFailure::NotDryRun),
                    "{accept} {shown:?}"
                );
            } else if answer == &empty[..] && accept == usize::MAX {
                // Whole, and refused as no admin route answers.
                assert_eq!(
                    error,
                    RemoteError::RequestFailed(ReadFailure::Malformed(Malformed::Status)),
                    "{shown:?}"
                );
            } else {
                assert_eq!(
                    error,
                    RemoteError::RequestFailed(failure),
                    "{accept} {shown:?}"
                );
            }
        }
    }
}

// Mutants: the write sent with less time left than the idle wait, or
// after the server sent something since the last response.
#[test]
fn a_write_is_not_sent_without_its_wait_or_after_early_bytes() {
    let request = write_request(b"{}".to_vec());
    let (result, socket, _) = write_over(
        Answering::new(usize::MAX, io::ErrorKind::BrokenPipe, Vec::new()),
        deadline(Duration::from_secs(4), Duration::from_secs(5)),
        &request,
        |server| records(server, &http_response("200 OK", CANCELLED, true)),
    );
    assert_eq!(
        result.unwrap_err(),
        RemoteError::WriteNotSent(NotSent::TimeLeft)
    );
    assert!(socket.written.is_empty());
    let mut early = Answering::new(usize::MAX, io::ErrorKind::BrokenPipe, Vec::new());
    early.early = true;
    let (result, socket, _) = write_over(early, waits(), &request, |server| {
        records(server, &http_response("200 OK", CANCELLED, true))
    });
    assert_eq!(
        result.unwrap_err(),
        RemoteError::WriteNotSent(NotSent::EarlyBytes)
    );
    assert!(socket.written.is_empty());
    // An end of the stream since the last response is early too.
    let (connection, _) = pair();
    let mut session = Session {
        connection,
        socket: Scripted::new(vec![Delivery::End]),
        deadline: waits(),
        host: "localhost:8443".to_owned(),
    };
    assert_eq!(
        session.write(&request, &mut |_| {}).unwrap_err(),
        RemoteError::WriteNotSent(NotSent::EarlyBytes)
    );
    assert!(session.socket.written.is_empty());
}

// Mutants: the time left checked before the probe (or before the
// request's bytes) rather than just before the first write, so a probe
// that used up the margin leaves a write the client cannot wait out.
#[test]
fn the_time_left_is_checked_just_before_the_first_write() {
    let request = write_request(b"{}".to_vec());
    let idle = Duration::from_secs(5);
    let mut slow = Answering::new(usize::MAX, io::ErrorKind::BrokenPipe, Vec::new());
    // The probe's read takes longer than the margin over the idle wait.
    slow.first_read_delay = Some(Duration::from_millis(900));
    let (result, socket, _) = write_over(
        slow,
        deadline(idle + Duration::from_millis(400), idle),
        &request,
        |server| records(server, &http_response("200 OK", CANCELLED, true)),
    );
    assert_eq!(
        result.unwrap_err(),
        RemoteError::WriteNotSent(NotSent::TimeLeft)
    );
    assert!(socket.written.is_empty());
}

// Mutants: the probe's failure to set its timeout, or a read error other
// than a timeout, taken for a quiet connection; a read interrupted by a
// signal taken for the server's bytes (or not read again); a write
// interrupted by a signal taken for the socket's failure.
#[test]
fn the_probe_and_the_write_take_their_errors_as_they_are() {
    let request = write_request(b"{}".to_vec());
    let answered = |socket: Answering| {
        write_over(socket, waits(), &request, |server| {
            records(server, &http_response("200 OK", CANCELLED, true))
        })
    };
    let mut refused = Answering::new(usize::MAX, io::ErrorKind::BrokenPipe, Vec::new());
    refused.refuse_read_timeout = true;
    let mut reset = Answering::new(usize::MAX, io::ErrorKind::BrokenPipe, Vec::new());
    reset.read_errors = [io::ErrorKind::ConnectionReset].into();
    for socket in [refused, reset] {
        let (result, socket, _) = answered(socket);
        assert_eq!(
            result.unwrap_err(),
            RemoteError::WriteNotSent(NotSent::EarlyBytes)
        );
        assert!(socket.written.is_empty());
    }
    let mut interrupted = Answering::new(usize::MAX, io::ErrorKind::BrokenPipe, Vec::new());
    interrupted.read_errors = [io::ErrorKind::Interrupted, io::ErrorKind::Interrupted].into();
    interrupted.write_interrupts = 2;
    let (result, socket, _) = answered(interrupted);
    let (status, answer) = result.unwrap();
    assert_eq!((status, answer.as_bytes()), (200, CANCELLED.as_bytes()));
    assert!(!socket.written.is_empty());
}

// Mutant: each address given the whole time left, or none.
#[test]
fn each_address_connects_within_its_share_of_the_time_left() {
    let left = Duration::from_secs(12);
    assert_eq!(connect_budget(left, 3), Duration::from_secs(4));
    assert_eq!(connect_budget(left, 1), left);
    assert_eq!(connect_budget(left, 0), left);
    assert_eq!(
        connect_budget(Duration::from_micros(10), 2),
        Duration::from_millis(1)
    );
}
