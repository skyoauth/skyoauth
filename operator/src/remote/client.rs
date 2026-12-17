//! The remote client's connection and its one read so far, the instance
//! identity (`docs/proposals/operator-cli-remote.md`, "Instance binding",
//! "Timeouts" and "Exit codes"): resolve, connect, handshake, the client's
//! checks, then `GET /admin/v1/instance-identity` with `Connection: close`,
//! its response read whole and bounded, and its `instance_id` compared byte
//! for byte with `--instance-id`.
//!
//! # Waits
//!
//! `--total-wait` is one deadline for the whole command, from before the
//! name is resolved to the last byte read. `--idle-wait` bounds each
//! blocking read and write: the socket's read and write timeouts are the
//! lesser of the idle wait and the time left. A DNS name is resolved on a
//! helper thread (the system's resolver has no timeout), waited for at most
//! the time left; on expiry the command gives up and leaves the thread to
//! end with the process. Each address is tried in order, each connect for
//! the time left. A total wait too long for the clock to add is no deadline
//! at all (the command line takes none over [`MAX_WAIT`](super::MAX_WAIT)).
//! Once the request is handed to the TLS writer it may be on the wire:
//! a write that then fails, stalls past the idle wait or is taken by none
//! of the socket is a failure of the read, not "nothing was sent".
//!
//! # The handshake and the checks
//!
//! The handshake is driven to its end before any request byte is handed to
//! the TLS writer. Then the client checks that the server asked for the
//! client's certificate, that it offered a signature scheme the client's
//! key can sign with (else the TLS stack sends an empty certificate, and a
//! server whose client authentication is optional would answer without
//! the credential), that TLS 1.3 was negotiated and that the ALPN
//! protocol is exactly `http/1.1` (none, or another, is refused). A refusal
//! of the client's certificate by the server arrives, in TLS 1.3, as an
//! alert after the client's last handshake flight: as a failure of the
//! read.
//!
//! # The response
//!
//! Read as [`http`](super::http) parses it, its 2xx body at most
//! [`MAX_INSTANCE_IDENTITY_BODY_BYTES`]. The client looks only at bytes it
//! has already received: a byte after the body is malformed, and it does
//! not wait for the end of the stream once the body is complete. A 200
//! must be exactly `{"instance_id":"<UUID>"}`, the UUID lowercase and
//! hyphenated; an error must be exactly `{"error":"<code>"}` with a code of
//! the catalogue and that code's status.
//!
//! # Outcomes
//!
//! A read changes nothing, so no outcome is unknown (never exit 5):
//!
//! - the instance read answered, its `instance_id` equal to
//!   `--instance-id`: [`InstanceIdentity`], exit 0;
//! - a catalogue error with its status ([`RemoteError::Refused`], every
//!   catalogue error after a read, `server_error` 500 and
//!   `auth_unavailable` 503 included, whatever their `Retry-After`) or an
//!   `instance_id` that is not `--instance-id`
//!   ([`RemoteError::InstanceMismatch`]): exit 1;
//! - every other failure, before the request ([`RemoteError::NotSent`]) or
//!   after it ([`RemoteError::ReadFailed`]): exit 6, nothing changed.
//!
//! No error holds a byte of the response, a certificate, a name, an
//! address or a value of the command line: each names the kind of its
//! failure, with an I/O error's kind or a TLS alert's name at most.

use std::{
    fmt,
    io::{self, Read as _, Write as _},
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs as _},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use rustls::{AlertDescription, CertificateError, ClientConnection, Error as TlsError};

use super::{
    config::{Endpoint, Host, InstanceId, ServerName},
    http::{
        self, ErrorBody, INSTANCE_IDENTITY_PATH, MAX_ERROR_BODY_BYTES, MAX_HEADER_BLOCK_BYTES,
        MAX_INSTANCE_IDENTITY_BODY_BYTES, Malformed,
    },
    tls::{ALPN_HTTP_1_1, ClientTls},
};

/// The command's waits: `--total-wait` and `--idle-wait`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Waits {
    /// The whole command's deadline.
    pub total: Duration,
    /// The bound of each blocking read and write.
    pub idle: Duration,
}

/// A step of the command, as `--verbose` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Step {
    /// The endpoint's host resolved.
    Resolve,
    /// The TCP connection.
    Connect,
    /// The TLS handshake.
    Handshake,
    /// The client's checks after the handshake.
    Checks,
    /// The instance read's request.
    InstanceRead,
    /// The response, of this status.
    Response(u16),
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Resolve => f.write_str("resolve"),
            Self::Connect => f.write_str("connect"),
            Self::Handshake => f.write_str("handshake"),
            Self::Checks => f.write_str("checks"),
            Self::InstanceRead => f.write_str("instance read"),
            Self::Response(status) => write!(f, "response {status}"),
        }
    }
}

/// The instance identity read, equal to `--instance-id`. `Debug` prints
/// the type's name only.
pub struct InstanceIdentity(String);

impl InstanceIdentity {
    /// The `instance_id` the server answered (the same bytes as
    /// `--instance-id`).
    #[must_use]
    pub fn instance_id(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for InstanceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InstanceIdentity(..)")
    }
}

/// Why nothing was sent: no request byte reached the TLS writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotSent {
    /// The endpoint's host could not be resolved (an I/O error of this
    /// kind).
    Resolve(io::ErrorKind),
    /// The endpoint's host resolved to no address.
    NoAddress,
    /// No address could be connected to (the last one's error kind).
    Connect(io::ErrorKind),
    /// The server closed the connection during the handshake.
    Closed,
    /// A read or write of the handshake waited `--idle-wait` in vain.
    IdleWait,
    /// The handshake failed (see [`Handshake`]).
    Handshake(Handshake),
    /// The server did not ask for the client's certificate.
    NoCertificateRequest,
    /// The server asked for the client's certificate, but offered no
    /// signature scheme the client's key can sign with: the TLS stack then
    /// sends an empty certificate, so the credential was not used.
    NoUsableScheme,
    /// Another protocol than TLS 1.3 was negotiated.
    NotTls13,
    /// The server selected no ALPN protocol, or another than `http/1.1`.
    Alpn,
    /// The socket failed (an I/O error of this kind).
    Io(io::ErrorKind),
}

/// Why a handshake failed, as a class: never the certificate, the name or
/// the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Handshake {
    /// The server's certificate does not chain to `--ca`.
    UnknownIssuer,
    /// The server's certificate does not hold the server name.
    WrongName,
    /// The server's certificate has expired.
    Expired,
    /// The server's certificate is not valid yet.
    NotValidYet,
    /// The server's certificate is refused for another reason.
    Certificate,
    /// The server offers no TLS 1.3, or no algorithm the client offers.
    Incompatible,
    /// The server ended the handshake with a fatal alert of this name.
    Alert(AlertDescription),
    /// Another failure of the handshake.
    Other,
}

/// Why the instance read failed after its request was sent (a read
/// changes nothing: exit 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReadFailure {
    /// The response is malformed.
    Malformed(Malformed),
    /// The stream ended before the response was complete.
    CutOff,
    /// A read or write waited `--idle-wait` in vain.
    IdleWait,
    /// The server ended the connection with a fatal alert of this name.
    Alert(AlertDescription),
    /// The connection's TLS failed otherwise.
    Tls,
    /// The socket failed (an I/O error of this kind).
    Io(io::ErrorKind),
    /// A 2xx other than 200, or a 200 that is not exactly
    /// `{"instance_id":"<UUID>"}`.
    Shape,
    /// An error body that is not `{"error":"<code>"}` with a code of the
    /// catalogue.
    OutsideCatalogue,
    /// A catalogue code with another status than its own.
    MismatchedPair,
}

/// Why `remote status` did not answer the instance identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RemoteError {
    /// `--total-wait` ran out, before the request was sent (`sent` false)
    /// or after: exit 6.
    TotalWait {
        /// Whether the request was sent.
        sent: bool,
    },
    /// Nothing was sent: exit 6.
    NotSent(NotSent),
    /// The read was sent and failed: exit 6.
    ReadFailed(ReadFailure),
    /// The server answered a catalogue error, its code: exit 1.
    Refused(&'static str),
    /// The server's `instance_id` is not `--instance-id`: exit 1.
    InstanceMismatch,
}

impl RemoteError {
    /// Whether the error is a refusal (exit 1), else nothing was changed
    /// (exit 6).
    #[must_use]
    pub const fn is_refusal(&self) -> bool {
        matches!(self, Self::Refused(_) | Self::InstanceMismatch)
    }
}

impl fmt::Display for Handshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownIssuer => f.write_str("the server's certificate does not chain to --ca"),
            Self::WrongName => {
                f.write_str("the server's certificate does not hold the server name")
            }
            Self::Expired => f.write_str("the server's certificate has expired"),
            Self::NotValidYet => f.write_str("the server's certificate is not valid yet"),
            Self::Certificate => f.write_str("the server's certificate is refused"),
            Self::Incompatible => {
                f.write_str("the server offers no TLS 1.3 or no algorithm the client offers")
            }
            Self::Alert(alert) => write!(f, "the server sent the TLS alert {alert:?}"),
            Self::Other => f.write_str("the TLS handshake failed"),
        }
    }
}

impl fmt::Display for RemoteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TotalWait { sent: false } => {
                f.write_str("--total-wait ran out before the instance read was sent")
            }
            Self::TotalWait { sent: true } => {
                f.write_str("--total-wait ran out before the instance read was answered")
            }
            Self::NotSent(not_sent) => {
                f.write_str("nothing was sent: ")?;
                match not_sent {
                    NotSent::Resolve(kind) => {
                        write!(f, "the endpoint's host cannot be resolved ({kind})")
                    }
                    NotSent::NoAddress => f.write_str("the endpoint's host has no address"),
                    NotSent::Connect(kind) => {
                        write!(f, "the endpoint cannot be connected to ({kind})")
                    }
                    NotSent::Closed => {
                        f.write_str("the server closed the connection during the handshake")
                    }
                    NotSent::IdleWait => f.write_str("the handshake waited --idle-wait in vain"),
                    NotSent::Handshake(handshake) => write!(f, "{handshake}"),
                    NotSent::NoCertificateRequest => {
                        f.write_str("the server did not ask for the client's certificate")
                    }
                    NotSent::NoUsableScheme => f.write_str(
                        "the server offered no signature scheme the client's key can sign with: \
                         the client's certificate was not sent",
                    ),
                    NotSent::NotTls13 => f.write_str("the connection is not TLS 1.3"),
                    NotSent::Alpn => f.write_str("the server did not select ALPN http/1.1"),
                    NotSent::Io(kind) => write!(f, "the connection failed ({kind})"),
                }
            }
            Self::ReadFailed(failure) => {
                f.write_str("the instance read was sent, but ")?;
                match failure {
                    ReadFailure::Malformed(malformed) => {
                        write!(f, "its response is malformed: {malformed}")
                    }
                    ReadFailure::CutOff => {
                        f.write_str("the connection ended before its response was complete")
                    }
                    ReadFailure::IdleWait => f.write_str("its response waited --idle-wait in vain"),
                    ReadFailure::Alert(alert) => write!(
                        f,
                        "the server ended the connection with the TLS alert {alert:?} (a refused \
                         client certificate ends so)"
                    ),
                    ReadFailure::Tls => f.write_str("the connection's TLS failed"),
                    ReadFailure::Io(kind) => write!(f, "the connection failed ({kind})"),
                    ReadFailure::Shape => {
                        f.write_str("its response is not the instance identity's shape")
                    }
                    ReadFailure::OutsideCatalogue => {
                        f.write_str("its error response is outside the error catalogue")
                    }
                    ReadFailure::MismatchedPair => {
                        f.write_str("its error code does not go with its status")
                    }
                }
            }
            Self::Refused(code) => write!(f, "refused by the server: {code}"),
            Self::InstanceMismatch => f.write_str(
                "the server's instance_id is not --instance-id: this endpoint is not the expected \
                 installation, or --instance-id is wrong",
            ),
        }
    }
}

impl std::error::Error for RemoteError {}

/// The command's deadline, and its idle wait.
struct Deadline {
    /// `None` when the total wait is too long for the clock to add (the
    /// command line takes none that long, [`MAX_WAIT`](super::MAX_WAIT)):
    /// no deadline, as the local client's.
    end: Option<Instant>,
    idle: Duration,
}

impl Deadline {
    fn new(waits: Waits) -> Self {
        Self {
            end: Instant::now().checked_add(waits.total),
            idle: waits.idle,
        }
    }

    /// The time left, if any: without a deadline, `Duration::MAX`.
    fn left(&self) -> Option<Duration> {
        match self.end {
            None => Some(Duration::MAX),
            Some(end) => end
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero()),
        }
    }

    /// The wait of the next blocking read or write: the lesser of the idle
    /// wait and the time left, if any.
    fn wait(&self) -> Option<Duration> {
        self.left().map(|left| left.min(self.idle))
    }
}

/// A connected stream with blocking waits: the TCP socket, or a unit
/// test's stand-in.
trait Transport: io::Read + io::Write {
    fn set_read_timeout(&self, wait: Option<Duration>) -> io::Result<()>;
    fn set_write_timeout(&self, wait: Option<Duration>) -> io::Result<()>;
}

impl Transport for TcpStream {
    fn set_read_timeout(&self, wait: Option<Duration>) -> io::Result<()> {
        Self::set_read_timeout(self, wait)
    }

    fn set_write_timeout(&self, wait: Option<Duration>) -> io::Result<()> {
        Self::set_write_timeout(self, wait)
    }
}

/// What a blocking socket operation can end with, before it is placed in
/// its phase.
enum Blocked {
    /// The total wait ran out.
    Total,
    /// The idle wait ran out.
    Idle,
    /// The peer ended the TCP stream.
    Eof,
    /// The TLS layer failed.
    Tls(TlsError),
    /// The socket failed.
    Io(io::ErrorKind),
}

/// Reads the instance identity at `endpoint` with `tls`, the server's
/// certificate checked for `server_name`, within `waits`, and compares its
/// `instance_id` with `instance_id`. `progress` is told each step as it
/// starts (`--verbose`).
///
/// # Errors
///
/// [`RemoteError`]: see the module docs for each outcome's exit code.
pub fn read_instance_identity(
    tls: &ClientTls,
    endpoint: &Endpoint,
    server_name: &ServerName,
    instance_id: &InstanceId,
    waits: Waits,
    progress: &mut dyn FnMut(Step),
) -> Result<InstanceIdentity, RemoteError> {
    let deadline = Deadline::new(waits);
    let other = RemoteError::NotSent(NotSent::Handshake(Handshake::Other));
    let name = tls_server_name(server_name).ok_or(other)?;
    progress(Step::Resolve);
    let addresses = resolve(endpoint, &deadline)?;
    progress(Step::Connect);
    let mut socket = connect(&addresses, &deadline)?;
    progress(Step::Handshake);
    let (config, requested) = tls.connection_config();
    let mut connection = ClientConnection::new(config, name).map_err(|_| other)?;
    handshake(&mut connection, &mut socket, &deadline)?;
    progress(Step::Checks);
    if !requested.asked() {
        return Err(RemoteError::NotSent(NotSent::NoCertificateRequest));
    }
    if !requested.usable() {
        return Err(RemoteError::NotSent(NotSent::NoUsableScheme));
    }
    if connection.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        return Err(RemoteError::NotSent(NotSent::NotTls13));
    }
    if connection.alpn_protocol() != Some(ALPN_HTTP_1_1) {
        return Err(RemoteError::NotSent(NotSent::Alpn));
    }
    progress(Step::InstanceRead);
    let request = http::get_request(
        &host_field(server_name, endpoint.port()),
        INSTANCE_IDENTITY_PATH,
        true,
    );
    send_request(&mut connection, &mut socket, &deadline, &request)?;
    let mut received = Vec::new();
    let (status, body) = receive(
        &mut connection,
        &mut socket,
        &deadline,
        &mut received,
        MAX_INSTANCE_IDENTITY_BODY_BYTES,
    )?;
    progress(Step::Response(status));
    let identity = answer(status, body)?;
    // Best effort: the response is complete, whatever happens to the close.
    connection.send_close_notify();
    if let Some(wait) = deadline.wait()
        && socket.set_write_timeout(Some(wait)).is_ok()
    {
        let _ = connection.write_tls(&mut socket);
    }
    if identity.as_bytes() == instance_id.as_str().as_bytes() {
        Ok(InstanceIdentity(identity))
    } else {
        Err(RemoteError::InstanceMismatch)
    }
}

/// The `instance_id` of a complete response of `status` with `body`.
fn answer(status: u16, body: &[u8]) -> Result<String, RemoteError> {
    let failed = RemoteError::ReadFailed;
    match status {
        200 => {
            let value = http::single_string_member(body, "instance_id")
                .and_then(|value| std::str::from_utf8(value).ok())
                .ok_or(failed(ReadFailure::Shape))?;
            // A lowercase hyphenated UUID, as `--instance-id` is.
            InstanceId::parse(value).map_err(|_| failed(ReadFailure::Shape))?;
            Ok(value.to_owned())
        }
        201..=299 => Err(failed(ReadFailure::Shape)),
        _ => match http::catalogue_error(status, body) {
            Ok(code) => Err(RemoteError::Refused(code)),
            Err(ErrorBody::Shape) => Err(failed(ReadFailure::OutsideCatalogue)),
            Err(ErrorBody::Status) => Err(failed(ReadFailure::MismatchedPair)),
        },
    }
}

/// The `Host` field's value: the server name (an IPv6 address in brackets)
/// and the port.
fn host_field(server_name: &ServerName, port: u16) -> String {
    match server_name {
        ServerName::Dns(name) => format!("{name}:{port}"),
        ServerName::Ip(IpAddr::V4(address)) => format!("{address}:{port}"),
        ServerName::Ip(IpAddr::V6(address)) => format!("[{address}]:{port}"),
    }
}

/// The server name as `rustls` takes it: a DNS name is sent as SNI and
/// checked against the certificate's DNS names, an IP address is checked
/// against its IP addresses. `None` for a DNS name `rustls` does not take
/// (none that [`ServerName::parse`] took).
fn tls_server_name(server_name: &ServerName) -> Option<rustls::pki_types::ServerName<'static>> {
    match server_name {
        ServerName::Dns(name) => rustls::pki_types::ServerName::try_from(name.clone()).ok(),
        ServerName::Ip(address) => {
            Some(rustls::pki_types::ServerName::IpAddress((*address).into()))
        }
    }
}

/// The endpoint's addresses: an address as given, a DNS name resolved on a
/// helper thread within the time left.
fn resolve(endpoint: &Endpoint, deadline: &Deadline) -> Result<Vec<SocketAddr>, RemoteError> {
    let port = endpoint.port();
    let name = match endpoint.host() {
        Host::Ipv4(address) => return Ok(vec![SocketAddr::from((*address, port))]),
        Host::Ipv6(address) => return Ok(vec![SocketAddr::from((*address, port))]),
        Host::Dns(name) => name.clone(),
    };
    let left = deadline
        .left()
        .ok_or(RemoteError::TotalWait { sent: false })?;
    let (sender, receiver) = mpsc::channel();
    thread::Builder::new()
        .name("remote-resolve".to_owned())
        .spawn(move || {
            let resolved = (name.as_str(), port)
                .to_socket_addrs()
                .map(Iterator::collect::<Vec<_>>)
                .map_err(|err| err.kind());
            let _ = sender.send(resolved);
        })
        .map_err(|err| RemoteError::NotSent(NotSent::Resolve(err.kind())))?;
    match receiver.recv_timeout(left) {
        Ok(Ok(addresses)) if addresses.is_empty() => Err(RemoteError::NotSent(NotSent::NoAddress)),
        Ok(Ok(addresses)) => Ok(addresses),
        Ok(Err(kind)) => Err(RemoteError::NotSent(NotSent::Resolve(kind))),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(RemoteError::TotalWait { sent: false }),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(RemoteError::NotSent(NotSent::Resolve(io::ErrorKind::Other)))
        }
    }
}

/// A TCP connection to the first of `addresses` that answers, each tried
/// for the time left.
fn connect(addresses: &[SocketAddr], deadline: &Deadline) -> Result<TcpStream, RemoteError> {
    let mut last = io::ErrorKind::NotFound;
    for address in addresses {
        let left = deadline
            .left()
            .ok_or(RemoteError::TotalWait { sent: false })?;
        match TcpStream::connect_timeout(address, left) {
            Ok(socket) => {
                let _ = socket.set_nodelay(true);
                return Ok(socket);
            }
            Err(err) => last = err.kind(),
        }
    }
    if deadline.left().is_none() {
        return Err(RemoteError::TotalWait { sent: false });
    }
    Err(RemoteError::NotSent(NotSent::Connect(last)))
}

/// Hands `request` to the TLS writer, then sends it. From the moment it is
/// handed on, the request may be on the wire: every failure after that,
/// a write that fails or stalls included, is the read's (sent).
fn send_request<S: Transport>(
    connection: &mut ClientConnection,
    socket: &mut S,
    deadline: &Deadline,
    request: &[u8],
) -> Result<(), RemoteError> {
    connection
        .writer()
        .write_all(request)
        .map_err(|err| RemoteError::NotSent(NotSent::Io(err.kind())))?;
    flush(connection, socket, deadline).map_err(read_failure)
}

/// Drives the handshake to its end and sends the client's last flight.
fn handshake<S: Transport>(
    connection: &mut ClientConnection,
    socket: &mut S,
    deadline: &Deadline,
) -> Result<(), RemoteError> {
    let not_sent = |blocked| match blocked {
        Blocked::Total => RemoteError::TotalWait { sent: false },
        Blocked::Idle => RemoteError::NotSent(NotSent::IdleWait),
        Blocked::Eof => RemoteError::NotSent(NotSent::Closed),
        Blocked::Tls(error) => RemoteError::NotSent(NotSent::Handshake(handshake_class(&error))),
        Blocked::Io(kind) => RemoteError::NotSent(NotSent::Io(kind)),
    };
    while connection.is_handshaking() {
        if connection.wants_write() {
            write_some(connection, socket, deadline).map_err(not_sent)?;
        } else {
            read_some(connection, socket, deadline).map_err(not_sent)?;
        }
    }
    flush(connection, socket, deadline).map_err(not_sent)
}

/// The class of a handshake's TLS error.
fn handshake_class(error: &TlsError) -> Handshake {
    match error {
        TlsError::InvalidCertificate(certificate) => match certificate {
            CertificateError::UnknownIssuer => Handshake::UnknownIssuer,
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                Handshake::WrongName
            }
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
                Handshake::Expired
            }
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                Handshake::NotValidYet
            }
            _ => Handshake::Certificate,
        },
        TlsError::PeerIncompatible(_) => Handshake::Incompatible,
        TlsError::AlertReceived(alert) => Handshake::Alert(*alert),
        _ => Handshake::Other,
    }
}

/// The failure of the read, of a blocked operation after the request may
/// have been sent.
fn read_failure(blocked: Blocked) -> RemoteError {
    match blocked {
        Blocked::Total => RemoteError::TotalWait { sent: true },
        Blocked::Idle => RemoteError::ReadFailed(ReadFailure::IdleWait),
        Blocked::Eof => RemoteError::ReadFailed(ReadFailure::CutOff),
        Blocked::Tls(TlsError::AlertReceived(alert)) => {
            RemoteError::ReadFailed(ReadFailure::Alert(alert))
        }
        Blocked::Tls(_) => RemoteError::ReadFailed(ReadFailure::Tls),
        Blocked::Io(kind) => RemoteError::ReadFailed(ReadFailure::Io(kind)),
    }
}

/// The class of a socket error: a timeout is the idle wait's, or the total
/// wait's once it ran out.
fn blocked_io(err: &io::Error, deadline: &Deadline) -> Blocked {
    match err.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut if deadline.left().is_none() => {
            Blocked::Total
        }
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Blocked::Idle,
        kind => Blocked::Io(kind),
    }
}

/// Writes some of the TLS bytes waiting, within the wait.
fn write_some<S: Transport>(
    connection: &mut ClientConnection,
    socket: &mut S,
    deadline: &Deadline,
) -> Result<(), Blocked> {
    let wait = deadline.wait().ok_or(Blocked::Total)?;
    socket
        .set_write_timeout(Some(wait))
        .map_err(|err| Blocked::Io(err.kind()))?;
    match connection.write_tls(socket) {
        // Bytes were waiting: a socket that takes none of them would be
        // asked again at once, until the total wait.
        Ok(0) => Err(Blocked::Io(io::ErrorKind::WriteZero)),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::Interrupted => Ok(()),
        Err(err) => Err(blocked_io(&err, deadline)),
    }
}

/// Writes every TLS byte waiting.
fn flush<S: Transport>(
    connection: &mut ClientConnection,
    socket: &mut S,
    deadline: &Deadline,
) -> Result<(), Blocked> {
    while connection.wants_write() {
        write_some(connection, socket, deadline)?;
    }
    Ok(())
}

/// Reads some TLS bytes, within the wait, and processes them; a TLS
/// failure's alert, if any, is sent at once.
fn read_some<S: Transport>(
    connection: &mut ClientConnection,
    socket: &mut S,
    deadline: &Deadline,
) -> Result<(), Blocked> {
    let wait = deadline.wait().ok_or(Blocked::Total)?;
    socket
        .set_read_timeout(Some(wait))
        .map_err(|err| Blocked::Io(err.kind()))?;
    match connection.read_tls(socket) {
        Ok(0) => return Err(Blocked::Eof),
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::Interrupted => return Ok(()),
        Err(err) => return Err(blocked_io(&err, deadline)),
    }
    if let Err(error) = connection.process_new_packets() {
        let _ = flush(connection, socket, deadline);
        return Err(Blocked::Tls(error));
    }
    Ok(())
}

/// Reads the response into `received`, bounded, until it is complete: its
/// status and body.
fn receive<'a, S: Transport>(
    connection: &mut ClientConnection,
    socket: &mut S,
    deadline: &Deadline,
    received: &'a mut Vec<u8>,
    success_cap: usize,
) -> Result<(u16, &'a [u8]), RemoteError> {
    let malformed = |malformed| RemoteError::ReadFailed(ReadFailure::Malformed(malformed));
    // The most a valid response can be (the whole header block, then the
    // larger body cap), and one byte more to tell: what is buffered is
    // never more than this and one chunk. The parser decides on any input
    // of that size, so no read goes on past it: a header block still
    // incomplete at its cap is refused, and a complete response with bytes
    // after it is refused as trailing bytes.
    let limit = MAX_HEADER_BLOCK_BYTES + success_cap.max(MAX_ERROR_BODY_BYTES) + 1;
    let mut ended = false;
    loop {
        let mut chunk = [0_u8; 4096];
        loop {
            match connection.reader().read(&mut chunk) {
                Ok(0) => {
                    ended = true;
                    break;
                }
                Ok(read) => {
                    received.extend_from_slice(&chunk[..read]);
                    if received.len() > limit {
                        break;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                    ended = true;
                    break;
                }
                Err(err) => return Err(RemoteError::ReadFailed(ReadFailure::Io(err.kind()))),
            }
        }
        match http::parse_response(received, success_cap).map_err(malformed)? {
            Some(response) if response.length < received.len() => {
                return Err(malformed(Malformed::TrailingBytes));
            }
            Some(_) => break,
            None if ended => return Err(RemoteError::ReadFailed(ReadFailure::CutOff)),
            None => match read_some(connection, socket, deadline) {
                Ok(()) => {}
                Err(Blocked::Eof) => ended = true,
                Err(blocked) => return Err(read_failure(blocked)),
            },
        }
    }
    let response = http::parse_response(received, success_cap)
        .map_err(malformed)?
        .ok_or(RemoteError::ReadFailed(ReadFailure::CutOff))?;
    Ok((response.status, response.body))
}

#[cfg(test)]
mod tests;
