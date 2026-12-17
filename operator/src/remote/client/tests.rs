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
