//! The remote client's connection and its reads
//! (`docs/proposals/operator-cli-remote.md`, "Instance binding", "HTTP",
//! "Timeouts" and "Exit codes"): a [`Session`] resolves, connects, shakes
//! hands and makes the client's checks, then sends its requests one after
//! the other on that one connection, each response read whole and bounded
//! before the next request: first `GET /admin/v1/instance-identity`, its
//! `instance_id` compared byte for byte with `--instance-id`, then the
//! command's own request, the last with `Connection: close`.
//! [`read_instance_identity`] (`remote status`) sends the instance read
//! alone; [`read_route`] (the `list` and `get` commands) the instance read
//! and then one `GET`.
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
//! its share of the time left (the time left over the addresses not yet
//! tried, at least 1 ms), so one address that never answers leaves time
//! for the next. A total wait too long for the clock to add is no deadline
//! at all (the command line takes none over [`MAX_WAIT`](super::MAX_WAIT)).
//! Once the request is handed to the TLS writer it may be on the wire:
//! a write that then fails, stalls past the idle wait or is taken by none
//! of the socket is a failure of the read, not "nothing was sent".
//!
//! # Writes
//!
//! [`Session::write`] sends a decision, the connection's last request: a
//! `POST` with its `Content-Type` and `Content-Length`. It is sent only
//! when nothing has arrived on the connection since the last response (a
//! byte, an end or an error is [`NotSent::EarlyBytes`]; a read interrupted
//! by a signal is read again) and then, checked just before the first
//! write, the time left covers the idle wait. The request is handed to the
//! TLS writer in turns, as much as its buffer takes, each turn flushed to
//! the socket before the next; it counts as sent once the first TLS record
//! byte is taken by the socket. A failure before that is
//! [`RemoteError::WriteNotSent`] (exit 6); after it, the client first reads
//! what the server may already have answered (a refusal sent before the
//! body was read), and only when no complete answer is there is it
//! [`RemoteError::WriteFailed`] or [`RemoteError::WriteTotalWait`] (exit 5).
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
//! Read as [`http`](super::http) parses it, its 2xx body at most its
//! request's cap ([`MAX_INSTANCE_IDENTITY_BODY_BYTES`](super::MAX_INSTANCE_IDENTITY_BODY_BYTES)
//! for the instance read). The client looks only at bytes it has already
//! received: a byte after the body is malformed, and it does not wait for
//! the end of the stream once the body is complete. The response is
//! classified first: a refusal, or an instance read naming another
//! instance, is that outcome whatever the connection does after it. Only a
//! success that a request follows on the connection must not say
//! `Connection: close` (a token of the field's list), and the stream must
//! not have ended after it ([`ReadFailure::Closed`]), as far as the client
//! has observed when the response is complete (no read waits for a close):
//! a close that arrives only after the next request was sent cannot stop
//! that request, and is its failure. A 200 of the instance
//! read must be exactly `{"instance_id":"<UUID>"}`, the UUID lowercase and
//! hyphenated; a 200 of a later request is returned as its [`Body`], whose
//! shape the caller checks, and another 2xx is [`ReadFailure::Shape`]; an
//! error must be exactly `{"error":"<code>"}` with a code of the catalogue
//! and that code's status.
//!
//! # Outcomes
//!
//! A read changes nothing, so no outcome is unknown (never exit 5):
//!
//! - the reads answered, the `instance_id` equal to `--instance-id`:
//!   [`InstanceIdentity`] or the [`Body`], exit 0;
//! - a catalogue error with its status ([`RemoteError::Refused`], every
//!   catalogue error after a read, `server_error` 500 and
//!   `auth_unavailable` 503 included, whatever their `Retry-After`) or an
//!   `instance_id` that is not `--instance-id`
//!   ([`RemoteError::InstanceMismatch`]): exit 1;
//! - every other failure, before the instance read
//!   ([`RemoteError::NotSent`]) or after it ([`RemoteError::ReadFailed`],
//!   [`RemoteError::RequestFailed`], the total waits): exit 6, nothing
//!   changed.
//!
//! A write's answer is classified as such: a catalogue error is
//! [`RemoteError::Refused`] (exit 1), except `auth_unavailable` 503 with
//! exactly one `Retry-After: 1` ([`RemoteError::NotApplied`], exit 1), any
//! other `auth_unavailable` and `server_error`
//! ([`RemoteError::WriteAnswered`], exit 5); an answer outside the
//! catalogue or of the wrong shape is [`RemoteError::WriteFailed`] (exit 5).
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
    decide::Mismatch,
    http::{
        self, ErrorBody, MAX_ERROR_BODY_BYTES, MAX_HEADER_BLOCK_BYTES, Malformed, Request, Seen,
    },
    pkcs11::{SignerFailed, SignerTimedOut},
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

/// A command's one deadline (`--total-wait`), and its `--idle-wait`: the
/// [`Waits`] of each transport are taken from it as the transport starts.
#[derive(Debug, Clone, Copy)]
pub struct CommandDeadline {
    /// `None` when the clock cannot add the total wait: no deadline.
    end: Option<Instant>,
    total: Duration,
    idle: Duration,
}

impl CommandDeadline {
    /// The deadline of `total` from `now`.
    #[must_use]
    pub fn starting(now: Instant, total: Duration, idle: Duration) -> Self {
        Self {
            end: now.checked_add(total),
            total,
            idle,
        }
    }

    /// When the command gives up; `None` for no deadline.
    #[must_use]
    pub fn end(&self) -> Option<Instant> {
        self.end
    }

    /// The waits of a transport that starts now: what is left of the total
    /// wait, so that the time spent before it (the credential, the body) is
    /// not given again.
    #[must_use]
    pub fn waits(&self) -> Waits {
        self.waits_at(Instant::now())
    }

    /// [`Self::waits`] at `now`.
    pub(crate) fn waits_at(&self, now: Instant) -> Waits {
        Waits {
            total: self
                .end
                .map_or(self.total, |end| end.saturating_duration_since(now)),
            idle: self.idle,
        }
    }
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
    /// The command's own request, after the instance read.
    Request,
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
            Self::Request => f.write_str("request"),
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
    /// A write's second connection: the server's end-entity certificate is
    /// not, byte for byte, the one of the command's first connection.
    OtherCertificate,
    /// Less of `--total-wait` is left than the write's `--idle-wait`: the
    /// client might not wait for its answer, so it is not sent.
    TimeLeft,
    /// The server sent something (a byte, an end of stream, an alert, an
    /// error) after the response before the write, before the write was
    /// handed over.
    EarlyBytes,
    /// The socket took no byte of the write within `--idle-wait`.
    Stalled,
    /// A checker write's `--public-key` could not be checked as the
    /// service checks one (the provider could not run the P-256 point
    /// check): the write is not built, before any connection.
    KeyCheck,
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
    /// The PKCS#11 token did not sign the handshake (`--pkcs11-object`,
    /// `super::pkcs11`'s [`SignerFailed`](super::pkcs11::SignerFailed)).
    Signer,
    /// The PKCS#11 token did not sign the handshake within `--total-wait`
    /// (`--pkcs11-object`, `super::pkcs11`'s
    /// [`SignerTimedOut`](super::pkcs11::SignerTimedOut)): the signature
    /// was given up on.
    SignerTimedOut,
    /// Another failure of the handshake.
    Other,
}

/// Why a read failed after its request was sent (a read changes nothing:
/// exit 6).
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
    /// A 2xx other than 200, or a 200 that is not of the route's shape
    /// (for the instance read, exactly `{"instance_id":"<UUID>"}`).
    Shape,
    /// An error body that is not `{"error":"<code>"}` with a code of the
    /// catalogue.
    OutsideCatalogue,
    /// A catalogue code with another status than its own.
    MismatchedPair,
    /// A response to a request that is not the connection's last said
    /// `Connection: close`, or the stream ended after it: the next request
    /// could not follow on the connection.
    Closed,
    /// A 2xx (success) status to a write the service refuses without
    /// `acknowledge_widening` (a keyset version create or enable, a trust
    /// source create: `authorize_widening_write`,
    /// `service/src/trust/write.rs`; a principal binding create, delete, or
    /// update to `enabled`, S10b-8; a service grant create but a dormant
    /// impersonation grant's, delete, addition, or update to `enabled`,
    /// S10b-10; a trust keyset create), sent without it, whether or not the
    /// rest of the response came whole: the service never answers one so,
    /// so the answer contradicts it and the outcome is unknown (S9b PR 2b).
    Unacknowledged,
    /// The 202 (pending) status to a write sent without
    /// `acknowledge_widening` that the service applies or refuses but
    /// never queues without it (a trust source update, a principal binding
    /// or service grant full replace, a trust keyset update to `enabled`),
    /// whether or not
    /// the rest of the response came whole: the answer contradicts the
    /// service and the outcome is unknown (S9b PR 2b).
    UnacknowledgedPending,
    /// The 202 (pending) status to a write that is never gated and takes
    /// no `--acknowledge-widening` (an operator disable, a credential
    /// revocation, a trust source, keyset version, egress allowlist entry,
    /// role binding, principal binding or service grant disable, a trust
    /// keyset update to `disabled`, a removal
    /// from a service grant's lists, or the create of a dormant
    /// impersonation grant, which takes the flag but is never gated: the
    /// service applies each at once),
    /// whether or not the rest of the response came whole: as
    /// [`Self::UnacknowledgedPending`], its text naming no flag.
    NeverPending,
    /// A 2xx (success) status to a keyset version create whose body lacks
    /// a `status`, an `effective_at` or an `expires_at` in the form the
    /// service takes (`service/src/admin_http/keysets.rs`, `CreateBody`,
    /// each required), or holds a window the service refuses (its
    /// `window`: a time outside its range, an `expires_at` not after
    /// `effective_at`), whether or not the rest of the response came
    /// whole: the service refuses such a body (400), so the answer
    /// contradicts it and the outcome is unknown (S9b PR 2b).
    Unaccepted,
    /// As [`Self::Unaccepted`], for a resource server or a tenant
    /// assignment create or full update, or an action create or update,
    /// whose body lacks a member the service requires, holds one in a form
    /// it refuses or holds one it does not take
    /// (`service/src/admin_http/resource_servers.rs`,
    /// `service/src/admin_http/assignments.rs` and
    /// `service/src/admin_http/actions.rs`, `CreateBody` and `UpdateBody`,
    /// each member required, every other one refused, and for an action a
    /// value its table refuses), or a checker create or update whose key
    /// the service never takes (`service/src/identity.rs`,
    /// `check_accepted_key`), or a tenant create or update whose name the
    /// service never stores (empty, which the column's check refuses, or
    /// holding a NUL, which it refuses in any string of a body), or a
    /// principal create or update whose name the column never stores
    /// (empty, over 2048 bytes, or holding a control character), or a
    /// service identity create or full replace whose body lacks a member,
    /// holds one in another form or one it does not take, or a value the
    /// service or its tables refuse (`service/src/admin_http/services.rs`,
    /// `CreateBody` and `UpdateBody`), or a principal binding create or
    /// full replace of the same kind (`service/src/admin_http/bindings.rs`;
    /// a policy without a predicate its profile requires among the values
    /// it refuses), or a service grant create or full replace of the same
    /// kind (`service/src/admin_http/grants.rs`), or a trust keyset create
    /// or update whose name the column never stores (empty, over 2048
    /// bytes, or holding a space or a control character): the
    /// service never applies such a body as sent, so a 2xx (success)
    /// status to it contradicts it (S10b-1, S10b-2, S10b-3, S10b-4,
    /// S10b-5, S10b-6, S10b-7, S10b-8, S10b-10).
    UnacceptedBody,
    /// The answer to a dry run (public-api API-164) is not a dry run's: a
    /// 2xx other than 200 and 204 (a write's 201 or 202), whole or cut off
    /// once its three digits came, or a 200 whose body is
    /// not an object of the service's compact JSON whose first member is
    /// `"dry_run":true` (a write's own answer, say). The service answers
    /// every dry run 200 with such a body, so this one may be a write's
    /// and the write may have been applied ([`super::Preview`]).
    NotDryRun,
}

/// Why a remote read did not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RemoteError {
    /// `--total-wait` ran out, before the instance read was sent (`sent`
    /// false) or after: exit 6.
    TotalWait {
        /// Whether the instance read was sent.
        sent: bool,
    },
    /// Nothing was sent: exit 6.
    NotSent(NotSent),
    /// The instance read was sent and failed: exit 6.
    ReadFailed(ReadFailure),
    /// `--total-wait` ran out once the command's own request, after the
    /// instance read, may have been sent: exit 6.
    RequestTotalWait,
    /// The command's own request, after the instance read, failed: exit 6.
    RequestFailed(ReadFailure),
    /// A dry run's request, after the instance read, was not sent (no
    /// `write_tls` of it returned more than zero): exit 6.
    RequestNotSent(NotSent),
    /// The server answered a catalogue error, its code: exit 1.
    Refused(&'static str),
    /// The server's `instance_id` is not `--instance-id`: exit 1.
    InstanceMismatch,
    /// The operation read before a decision does not match what the
    /// decision requires (an approve's digest, revision or outcome): the
    /// decision is never sent, exit 1.
    Mismatch(Mismatch),
    /// The operation read before a decision could not be shown for review
    /// (its output failed, of this kind): the decision is never sent, exit
    /// 3, as an output that cannot be written.
    NotReviewed(io::ErrorKind),
    /// A write was not sent (no `write_tls` of it returned more than
    /// zero): exit 6.
    WriteNotSent(NotSent),
    /// A write was sent and failed before a complete response: its outcome
    /// is unknown, exit 5.
    WriteFailed(ReadFailure),
    /// `--total-wait` ran out once a write was sent: exit 5.
    WriteTotalWait,
    /// A write was answered `server_error` 500, or `auth_unavailable` 503
    /// without exactly one `Retry-After: 1`: it may have been applied,
    /// exit 5.
    WriteAnswered(&'static str),
    /// A write was answered `auth_unavailable` 503 with exactly one
    /// `Retry-After` field of value `1`: not applied, retry later, exit 1.
    NotApplied,
}

impl RemoteError {
    /// Whether the error is a refusal (exit 1); else, unless the outcome of
    /// a write is unknown ([`RemoteError::is_unknown`], exit 5) or a review
    /// could not be shown ([`RemoteError::NotReviewed`], exit 3), nothing
    /// was changed (exit 6).
    #[must_use]
    pub const fn is_refusal(&self) -> bool {
        matches!(
            self,
            Self::Refused(_) | Self::InstanceMismatch | Self::Mismatch(_) | Self::NotApplied
        )
    }

    /// Whether the error leaves a write's outcome unknown (exit 5): it was
    /// sent and no complete answer says what happened.
    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        matches!(
            self,
            Self::WriteFailed(_) | Self::WriteTotalWait | Self::WriteAnswered(_)
        )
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
            Self::Signer => {
                f.write_str("the TLS handshake failed: ")?;
                fmt::Display::fmt(&SignerFailed, f)
            }
            Self::SignerTimedOut => {
                f.write_str("the TLS handshake failed: ")?;
                fmt::Display::fmt(&SignerTimedOut, f)
            }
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
            Self::NotSent(not_sent) => write!(f, "nothing was sent: {not_sent}"),
            Self::ReadFailed(failure) => {
                f.write_str("the instance read was sent, but ")?;
                failure.describe(f, "the instance identity's shape")
            }
            Self::RequestTotalWait => {
                f.write_str("--total-wait ran out before the request was answered")
            }
            Self::RequestFailed(failure) => {
                f.write_str("the request was sent, but ")?;
                failure.describe(f, "of the route's shape")
            }
            Self::RequestNotSent(not_sent) => write!(f, "the request was not sent: {not_sent}"),
            Self::Refused(code) => write!(f, "refused by the server: {code}"),
            Self::InstanceMismatch => f.write_str(
                "the server's instance_id is not --instance-id: this endpoint is not the expected \
                 installation, or --instance-id is wrong",
            ),
            // The first connection's reads were sent: the decision was not.
            Self::Mismatch(mismatch) => write!(f, "the decision was not sent: {mismatch}"),
            Self::NotReviewed(kind) => write!(
                f,
                "the decision was not sent: its review cannot be written ({kind})"
            ),
            Self::WriteNotSent(not_sent) => write!(f, "the write was not sent: {not_sent}"),
            Self::WriteFailed(failure) => {
                f.write_str("the write was sent, but ")?;
                failure.describe(f, "of the route's shape")
            }
            Self::WriteTotalWait => {
                f.write_str("--total-wait ran out once the write was sent, before its answer")
            }
            Self::WriteAnswered(code) => write!(
                f,
                "the server answered {code} to the write, which may have been applied"
            ),
            Self::NotApplied => {
                f.write_str("refused by the server: auth_unavailable, not applied, retry later")
            }
        }
    }
}

impl fmt::Display for NotSent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Resolve(kind) => write!(f, "the endpoint's host cannot be resolved ({kind})"),
            Self::NoAddress => f.write_str("the endpoint's host has no address"),
            Self::Connect(kind) => write!(f, "the endpoint cannot be connected to ({kind})"),
            Self::Closed => f.write_str("the server closed the connection during the handshake"),
            Self::IdleWait => f.write_str("the handshake waited --idle-wait in vain"),
            Self::Handshake(handshake) => write!(f, "{handshake}"),
            Self::NoCertificateRequest => {
                f.write_str("the server did not ask for the client's certificate")
            }
            Self::NoUsableScheme => f.write_str(
                "the server offered no signature scheme the client's key can sign with: the \
                 client's certificate was not sent",
            ),
            Self::NotTls13 => f.write_str("the connection is not TLS 1.3"),
            Self::Alpn => f.write_str("the server did not select ALPN http/1.1"),
            Self::Io(kind) => write!(f, "the connection failed ({kind})"),
            Self::OtherCertificate => f.write_str(
                "the server's certificate on the second connection is not the first connection's",
            ),
            Self::TimeLeft => f.write_str(
                "less of --total-wait is left than --idle-wait, so its answer might not be \
                 waited for",
            ),
            Self::EarlyBytes => {
                f.write_str("the server sent something before the write was handed over")
            }
            Self::Stalled => f.write_str("the socket took none of it within --idle-wait"),
            Self::KeyCheck => f.write_str(
                "the --public-key file's key could not be checked as the service checks one (the \
                 cryptographic provider failed), so no connection was made",
            ),
        }
    }
}

impl std::error::Error for RemoteError {}

impl ReadFailure {
    /// The failure's text after "... was sent, but ", `shape` naming what
    /// a 200 must be.
    fn describe(self, f: &mut fmt::Formatter<'_>, shape: &str) -> fmt::Result {
        match self {
            Self::Malformed(malformed) => write!(f, "its response is malformed: {malformed}"),
            Self::CutOff => f.write_str("the connection ended before its response was complete"),
            Self::IdleWait => f.write_str("its response waited --idle-wait in vain"),
            Self::Alert(alert) => write!(
                f,
                "the server ended the connection with the TLS alert {alert:?} (a refused client \
                 certificate ends so)"
            ),
            Self::Tls => f.write_str("the connection's TLS failed"),
            Self::Io(kind) => write!(f, "the connection failed ({kind})"),
            Self::Shape => write!(f, "its response is not {shape}"),
            Self::OutsideCatalogue => {
                f.write_str("its error response is outside the error catalogue")
            }
            Self::MismatchedPair => f.write_str("its error code does not go with its status"),
            Self::Closed => f.write_str(
                "the server closed the connection, or said it would, after a response that was \
                 not the connection's last",
            ),
            Self::Unacknowledged => f.write_str(
                "it was answered with a 2xx (success) status without --acknowledge-widening, \
                 which the service never does",
            ),
            Self::UnacknowledgedPending => f.write_str(
                "it was answered with a pending (202) status without --acknowledge-widening, \
                 which the service never does for this write",
            ),
            Self::NeverPending => f.write_str(
                "it was answered with a pending (202) status, which the service never answers \
                 for this write",
            ),
            Self::Unaccepted => f.write_str(
                "it was answered with a 2xx (success) status although its body lacks a status, \
                 effective_at or expires_at in the form the service takes, or a window it \
                 refuses, which the service never accepts",
            ),
            Self::UnacceptedBody => f.write_str(
                "it was answered with a 2xx (success) status although its body lacks a member \
                 the service requires, or holds one in a form it refuses or one it does not \
                 take, which the service never accepts",
            ),
            Self::NotDryRun => f.write_str(
                "its answer is not a dry run's (a 2xx other than 200, or a 200 whose body does \
                 not begin with \"dry_run\":true): the server may have taken it as the write \
                 itself and applied it",
            ),
        }
    }
}

/// The command's deadline, and its idle wait: one for the whole command,
/// across both connections of a decision.
#[derive(Clone, Copy)]
pub(crate) struct Deadline {
    /// `None` when the total wait is too long for the clock to add (the
    /// command line takes none that long, [`MAX_WAIT`](super::MAX_WAIT)):
    /// no deadline, as the local client's.
    end: Option<Instant>,
    idle: Duration,
}

impl Deadline {
    pub(crate) fn new(waits: Waits) -> Self {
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
pub(crate) trait Transport: io::Read + io::Write {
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
/// `instance_id` with `instance_id`: one connection, one request, with
/// `Connection: close`. `progress` is told each step as it starts
/// (`--verbose`).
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
    let mut session = Session::connect(tls, endpoint, server_name, waits, progress)?;
    session.read_instance(instance_id, true, progress)
}

/// Reads `request` at `endpoint` as a read command does: one connection,
/// the instance read first (its `instance_id` compared with
/// `instance_id`), then `request` with `Connection: close`. Its 200's body,
/// at most the request's cap: the caller checks its shape.
///
/// # Errors
///
/// [`RemoteError`]: see the module docs for each outcome's exit code; a
/// 2xx other than 200 is [`ReadFailure::Shape`] of the request.
pub fn read_route(
    tls: &ClientTls,
    endpoint: &Endpoint,
    server_name: &ServerName,
    instance_id: &InstanceId,
    request: &Request,
    waits: Waits,
    progress: &mut dyn FnMut(Step),
) -> Result<Body, RemoteError> {
    let mut session = Session::connect(tls, endpoint, server_name, waits, progress)?;
    session.read_after_instance(instance_id, request, progress)
}

/// A 200's body, as received. `Debug` prints its length only.
pub struct Body(Vec<u8>);

impl Body {
    /// The body's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Body {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Body({} bytes)", self.0.len())
    }
}

/// One connection to the admin listener, its handshake done and the
/// client's checks passed: requests are sent on it one after the other,
/// never pipelined (no byte of a request is handed to the TLS writer
/// before the previous response was read whole and parsed), the
/// connection's last with `Connection: close`. A response to a request
/// that is not the last must not say `Connection: close`, and the stream
/// must not have ended once the response was read whole: a close the
/// client has observed before it reuses the connection stops the next
/// request, while one that arrives only after that request was sent is
/// that request's failure. `--total-wait` is one deadline for the whole
/// session. `Debug` prints the type's name only.
///
/// Not public: outside the crate, a connection is used only through
/// [`read_instance_identity`] and [`read_route`], so no request is sent on
/// it but after a matching instance read.
pub(crate) struct Session<S = TcpStream> {
    connection: ClientConnection,
    /// The TCP socket, or a unit test's stand-in.
    socket: S,
    deadline: Deadline,
    /// The `Host` field's value.
    host: String,
}

impl<S> fmt::Debug for Session<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Session(..)")
    }
}

impl Session<TcpStream> {
    /// Resolves `endpoint`, connects, completes the handshake with `tls`
    /// (the server's certificate checked for `server_name`) and makes the
    /// client's checks, within `waits`; nothing is sent yet. `progress` is
    /// told each step as it starts.
    ///
    /// # Errors
    ///
    /// [`RemoteError::NotSent`] or [`RemoteError::TotalWait`] (not sent):
    /// exit 6.
    pub fn connect(
        tls: &ClientTls,
        endpoint: &Endpoint,
        server_name: &ServerName,
        waits: Waits,
        progress: &mut dyn FnMut(Step),
    ) -> Result<Self, RemoteError> {
        Self::connect_within(tls, endpoint, server_name, Deadline::new(waits), progress)
    }

    /// [`Session::connect`] within `deadline`, a command's whose deadline
    /// spans more than this connection.
    ///
    /// # Errors
    ///
    /// As [`Session::connect`].
    pub(crate) fn connect_within(
        tls: &ClientTls,
        endpoint: &Endpoint,
        server_name: &ServerName,
        deadline: Deadline,
        progress: &mut dyn FnMut(Step),
    ) -> Result<Self, RemoteError> {
        let other = RemoteError::NotSent(NotSent::Handshake(Handshake::Other));
        let name = tls_server_name(server_name).ok_or(other)?;
        progress(Step::Resolve);
        let addresses = resolve(endpoint, &deadline)?;
        progress(Step::Connect);
        let mut socket = connect(&addresses, &deadline)?;
        progress(Step::Handshake);
        let (config, requested) = tls.connection_config(deadline.end);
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
        Ok(Self {
            connection,
            socket,
            deadline,
            host: host_field(server_name, endpoint.port()),
        })
    }
}

impl<S> Session<S> {
    /// The server's end-entity certificate, as the handshake received it
    /// (DER; resumption is off, so every connection shows it in full).
    pub(crate) fn end_entity(&self) -> Option<&[u8]> {
        self.connection
            .peer_certificates()
            .and_then(<[_]>::first)
            .map(AsRef::as_ref)
    }
}

impl<S: Transport> Session<S> {
    /// A read command's requests ([`read_route`]): the instance read, then
    /// `request`, the connection's last, only after a matching one whose
    /// connection stayed open.
    ///
    /// # Errors
    ///
    /// [`RemoteError`] of either request.
    fn read_after_instance(
        &mut self,
        instance_id: &InstanceId,
        request: &Request,
        progress: &mut dyn FnMut(Step),
    ) -> Result<Body, RemoteError> {
        self.read_instance(instance_id, false, progress)?;
        self.read(request, true, progress)
    }

    /// Sends the instance read, the connection's last request when `last`,
    /// and compares its `instance_id` with `instance_id`. The reply is
    /// classified first: a refusal or another instance is that outcome
    /// whatever the connection does after it; only a matching 200 to a read
    /// that is not the last must leave the connection open.
    ///
    /// # Errors
    ///
    /// [`RemoteError`] of the instance read: a refusal or
    /// [`RemoteError::InstanceMismatch`] (exit 1), else exit 6.
    pub fn read_instance(
        &mut self,
        instance_id: &InstanceId,
        last: bool,
        progress: &mut dyn FnMut(Step),
    ) -> Result<InstanceIdentity, RemoteError> {
        let phase = Phase::InstanceRead;
        progress(Step::InstanceRead);
        let request = Request::instance_identity();
        let mut received = Vec::new();
        let response = self.exchange(phase, &request, last, &mut received)?;
        progress(Step::Response(response.status));
        let identity = answer(response.status, response.body)?;
        if last {
            self.close();
        }
        if identity.as_bytes() != instance_id.as_str().as_bytes() {
            return Err(RemoteError::InstanceMismatch);
        }
        open(phase, last, &response)?;
        Ok(InstanceIdentity(identity))
    }

    /// Sends `request`, the connection's last when `last`: its 200's body,
    /// at most the request's cap.
    ///
    /// # Errors
    ///
    /// [`RemoteError`] of the request: a catalogue error (exit 1), else
    /// exit 6 (a 2xx other than 200 is [`ReadFailure::Shape`]).
    pub fn read(
        &mut self,
        request: &Request,
        last: bool,
        progress: &mut dyn FnMut(Step),
    ) -> Result<Body, RemoteError> {
        let phase = Phase::Request;
        progress(Step::Request);
        let mut received = Vec::new();
        let response = self.exchange(phase, request, last, &mut received)?;
        progress(Step::Response(response.status));
        match response.status {
            200 => {}
            201..=299 => return Err(phase.failed(ReadFailure::Shape)),
            status => return Err(refusal(phase, status, response.body)),
        }
        open(phase, last, &response)?;
        let body = Body(response.body.to_vec());
        if last {
            self.close();
        }
        Ok(body)
    }

    /// Sends the dry run `request` ([`Request::dry_run`], public-api
    /// API-164), the connection's last: its 2xx status and body, whose
    /// status and shape the caller checks ([`super::Preview`]). Its body
    /// may be as large as the write's (a keyset version's 128 KiB), so it
    /// is handed to the TLS writer in turns as a write is ([`send_write`]),
    /// and, as for a write, a complete answer the server sent before it
    /// read the whole request (an early 400 or 503) decides. A dry run
    /// changes nothing, so its failures are a read's: no probe before it
    /// and no check of the time left, a catalogue error a refusal (exit 1,
    /// a 503 `auth_unavailable` included, which a dry run answers when the
    /// object it read changed under it), a request not sent
    /// [`RemoteError::RequestNotSent`], one sent and then failed
    /// [`RemoteError::RequestFailed`] or [`RemoteError::RequestTotalWait`]
    /// (exit 6). But a 2xx status other than 200 and 204 received before
    /// the response failed (a 201 or 202 cut off) is a write's, never a dry
    /// run's: [`RemoteError::WriteFailed`] with [`ReadFailure::NotDryRun`]
    /// (exit 5), as the whole response would be.
    ///
    /// # Errors
    ///
    /// [`RemoteError`] of the request: a catalogue error (exit 1), a write's
    /// status (exit 5), else exit 6.
    pub(crate) fn dry_run(
        &mut self,
        request: &Request,
        progress: &mut dyn FnMut(Step),
    ) -> Result<(u16, Body), RemoteError> {
        let phase = Phase::Request;
        progress(Step::Request);
        let bytes = request.bytes(&self.host, true);
        let cap = request.success_cap();
        let mut received = Vec::new();
        let failed = |error, received: &[u8]| {
            if is_writes_status(received) {
                RemoteError::WriteFailed(ReadFailure::NotDryRun)
            } else {
                error
            }
        };
        let response = match send_write(
            &mut self.connection,
            &mut self.socket,
            &self.deadline,
            &bytes,
        ) {
            Ok(()) => match receive(
                phase,
                &mut self.connection,
                &mut self.socket,
                &self.deadline,
                &mut received,
                cap,
            ) {
                Ok(response) => response,
                Err(error) => return Err(failed(error, &received)),
            },
            Err(SendFailure::Unsent(blocked)) => {
                return Err(RemoteError::RequestNotSent(unsent(blocked)));
            }
            Err(SendFailure::Sent(blocked)) => {
                let answer = matches!(blocked, Blocked::Io(_) | Blocked::Idle)
                    .then(|| {
                        receive(
                            phase,
                            &mut self.connection,
                            &mut self.socket,
                            &self.deadline,
                            &mut received,
                            cap,
                        )
                        .ok()
                    })
                    .flatten();
                match answer {
                    Some(response) => response,
                    None => return Err(failed(phase.blocked(blocked), &received)),
                }
            }
        };
        progress(Step::Response(response.status));
        if !(200..300).contains(&response.status) {
            return Err(refusal(phase, response.status, response.body));
        }
        let answer = (response.status, Body(response.body.to_vec()));
        self.close();
        Ok(answer)
    }

    /// Sends the write `request`, the connection's last, after a response
    /// on it that left it open: its 2xx status and body, whose pair and
    /// shape the caller checks (any other is exit 5).
    ///
    /// Before any byte of it is handed over: one read of about a
    /// millisecond must find nothing from the server
    /// ([`NotSent::EarlyBytes`]), and then, just before the first write,
    /// the time left must be at least the idle wait (else
    /// [`NotSent::TimeLeft`]). Then it is handed to the TLS writer in
    /// turns ([`send_write`]): it is sent from the first `write_tls` of it
    /// that returns more than zero. A failure after that is exit 5, but
    /// for a socket error or a stalled write the client first reads any
    /// complete answer the server sent (an early 503 or 400 before it read
    /// the whole body), which decides as any complete answer does.
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteNotSent`] (exit 6), a refusal (exit 1:
    /// [`RemoteError::Refused`] for a catalogue 4xx,
    /// [`RemoteError::NotApplied`]), else exit 5.
    pub(crate) fn write(
        &mut self,
        request: &Request,
        progress: &mut dyn FnMut(Step),
    ) -> Result<(u16, Body), RemoteError> {
        self.write_seen(request, progress)
            .map_err(|(error, _)| error)
    }

    /// [`Self::write`], its error paired with what was received of the
    /// response's status before the error ([`http::seen_status`]): a 2xx
    /// (success) status, a 204 or a 2xx cut off, too large or otherwise
    /// malformed after its status line, and whether it is the 202
    /// (pending). Such a failure is still exit 5, but the server took the
    /// write as a success (or as pending), which a write the service
    /// refuses (or never queues) can never be ([`super::KeysetWrite`],
    /// [`super::SourceWrite`]).
    ///
    /// # Errors
    ///
    /// As [`Self::write`]'s.
    pub(crate) fn write_seen(
        &mut self,
        request: &Request,
        progress: &mut dyn FnMut(Step),
    ) -> Result<(u16, Body), (RemoteError, Seen)> {
        let phase = Phase::Write;
        progress(Step::Request);
        if !quiet(&mut self.connection, &mut self.socket, &self.deadline) {
            return Err((RemoteError::WriteNotSent(NotSent::EarlyBytes), Seen::Other));
        }
        let bytes = request.bytes(&self.host, true);
        // Checked last, after the probe and the request's bytes: the time
        // they took is not counted on.
        if self
            .deadline
            .left()
            .is_none_or(|left| left < self.deadline.idle)
        {
            return Err((RemoteError::WriteNotSent(NotSent::TimeLeft), Seen::Other));
        }
        let mut received = Vec::new();
        let cap = request.success_cap();
        let response = match send_write(
            &mut self.connection,
            &mut self.socket,
            &self.deadline,
            &bytes,
        ) {
            Ok(()) => match receive(
                phase,
                &mut self.connection,
                &mut self.socket,
                &self.deadline,
                &mut received,
                cap,
            ) {
                Ok(response) => response,
                Err(error) => return Err((error, http::seen_status(&received))),
            },
            Err(SendFailure::Unsent(blocked)) => {
                return Err((RemoteError::WriteNotSent(unsent(blocked)), Seen::Other));
            }
            Err(SendFailure::Sent(blocked)) => {
                let answer = matches!(blocked, Blocked::Io(_) | Blocked::Idle)
                    .then(|| {
                        receive(
                            phase,
                            &mut self.connection,
                            &mut self.socket,
                            &self.deadline,
                            &mut received,
                            cap,
                        )
                        .ok()
                    })
                    .flatten();
                match answer {
                    Some(response) => response,
                    None => {
                        return Err((phase.blocked(blocked), http::seen_status(&received)));
                    }
                }
            }
        };
        progress(Step::Response(response.status));
        if !(200..300).contains(&response.status) {
            return Err((write_refusal(&response), Seen::Other));
        }
        let answer = (response.status, Body(response.body.to_vec()));
        self.close();
        Ok(answer)
    }

    /// Sends `request` and reads its response whole into `received`; the
    /// caller classifies it, then checks with [`open`] that the connection
    /// stays open when a request follows.
    fn exchange<'a>(
        &mut self,
        phase: Phase,
        request: &Request,
        last: bool,
        received: &'a mut Vec<u8>,
    ) -> Result<Received<'a>, RemoteError> {
        send_request(
            phase,
            &mut self.connection,
            &mut self.socket,
            &self.deadline,
            &request.bytes(&self.host, last),
        )?;
        receive(
            phase,
            &mut self.connection,
            &mut self.socket,
            &self.deadline,
            received,
            request.success_cap(),
        )
    }

    /// Best effort: the last response is complete, whatever happens to the
    /// close.
    fn close(&mut self) {
        self.connection.send_close_notify();
        if let Some(wait) = self.deadline.wait()
            && self.socket.set_write_timeout(Some(wait)).is_ok()
        {
            let _ = self.connection.write_tls(&mut self.socket);
        }
    }
}

/// The request whose failure an error reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The instance read.
    InstanceRead,
    /// The command's own request, after the instance read.
    Request,
    /// A write, once sent ([`Session::write`]).
    Write,
}

impl Phase {
    /// The phase's failure after its request may have been sent.
    const fn failed(self, failure: ReadFailure) -> RemoteError {
        match self {
            Self::InstanceRead => RemoteError::ReadFailed(failure),
            Self::Request => RemoteError::RequestFailed(failure),
            Self::Write => RemoteError::WriteFailed(failure),
        }
    }

    /// The total wait run out once the phase's request may have been
    /// sent.
    const fn total(self) -> RemoteError {
        match self {
            Self::InstanceRead => RemoteError::TotalWait { sent: true },
            Self::Request => RemoteError::RequestTotalWait,
            Self::Write => RemoteError::WriteTotalWait,
        }
    }

    /// The TLS writer refused the request: for the instance read, nothing
    /// was sent; for a later request, the instance read was. (A write is
    /// handed over by [`send_write`], never here.)
    const fn not_handed(self, kind: io::ErrorKind) -> RemoteError {
        match self {
            Self::InstanceRead => RemoteError::NotSent(NotSent::Io(kind)),
            Self::Request => RemoteError::RequestFailed(ReadFailure::Io(kind)),
            Self::Write => RemoteError::WriteNotSent(NotSent::Io(kind)),
        }
    }

    /// The failure of the phase, of a blocked operation after its request
    /// may have been sent.
    fn blocked(self, blocked: Blocked) -> RemoteError {
        match blocked {
            Blocked::Total => self.total(),
            Blocked::Idle => self.failed(ReadFailure::IdleWait),
            Blocked::Eof => self.failed(ReadFailure::CutOff),
            Blocked::Tls(TlsError::AlertReceived(alert)) => self.failed(ReadFailure::Alert(alert)),
            Blocked::Tls(_) => self.failed(ReadFailure::Tls),
            Blocked::Io(kind) => self.failed(ReadFailure::Io(kind)),
        }
    }
}

/// A successful `response` to a request that is not the connection's last
/// (`last` false) must not say `Connection: close`, and the stream must not
/// have ended after it: a request follows on the same connection.
fn open(phase: Phase, last: bool, response: &Received<'_>) -> Result<(), RemoteError> {
    if !last && (response.close || response.ended) {
        return Err(phase.failed(ReadFailure::Closed));
    }
    Ok(())
}

/// The error of a complete response of `status`, not a 2xx, with `body`:
/// a catalogue error with its status is a refusal.
fn refusal(phase: Phase, status: u16, body: &[u8]) -> RemoteError {
    match http::catalogue_error(status, body) {
        Ok(code) => RemoteError::Refused(code),
        Err(ErrorBody::Shape) => phase.failed(ReadFailure::OutsideCatalogue),
        Err(ErrorBody::Status) => phase.failed(ReadFailure::MismatchedPair),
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
        _ => Err(refusal(Phase::InstanceRead, status, body)),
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
/// for its share of the time left: the time left divided by the addresses
/// not tried yet, so an address that hangs leaves the others theirs.
fn connect(addresses: &[SocketAddr], deadline: &Deadline) -> Result<TcpStream, RemoteError> {
    let mut last = io::ErrorKind::NotFound;
    for (at, address) in addresses.iter().enumerate() {
        let left = deadline
            .left()
            .ok_or(RemoteError::TotalWait { sent: false })?;
        match TcpStream::connect_timeout(address, connect_budget(left, addresses.len() - at)) {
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

/// One address's connect budget: `left` shared by the `untried` addresses
/// (this one included), at least a millisecond (`connect_timeout` refuses
/// zero).
fn connect_budget(left: Duration, untried: usize) -> Duration {
    let share = u32::try_from(untried).unwrap_or(u32::MAX).max(1);
    (left / share).max(Duration::from_millis(1))
}

/// Hands `request` to the TLS writer, then sends it. From the moment it is
/// handed on, the request may be on the wire: every failure after that,
/// a write that fails or stalls included, is the `phase`'s (sent).
fn send_request<S: Transport>(
    phase: Phase,
    connection: &mut ClientConnection,
    socket: &mut S,
    deadline: &Deadline,
    request: &[u8],
) -> Result<(), RemoteError> {
    connection
        .writer()
        .write_all(request)
        .map_err(|err| phase.not_handed(err.kind()))?;
    flush(connection, socket, deadline).map_err(|blocked| phase.blocked(blocked))
}

/// How a write failed: before it was sent, or after.
enum SendFailure {
    /// No `write_tls` of the write had returned more than zero.
    Unsent(Blocked),
    /// A `write_tls` of the write had returned more than zero.
    Sent(Blocked),
}

/// Hands the write `request` to the TLS writer in turns and sends it:
/// `rustls` takes at most its buffer's limit of plaintext at a time
/// (64 KiB), so the writer is given what is left, then what it took is
/// flushed (`write_tls` until nothing waits), until the whole request is
/// sent. It is sent from the first `write_tls` that returns more than
/// zero.
fn send_write<S: Transport>(
    connection: &mut ClientConnection,
    socket: &mut S,
    deadline: &Deadline,
    request: &[u8],
) -> Result<(), SendFailure> {
    let mut handed = 0;
    let mut sent = false;
    let failed = |sent, blocked| {
        if sent {
            SendFailure::Sent(blocked)
        } else {
            SendFailure::Unsent(blocked)
        }
    };
    while handed < request.len() {
        let took = connection
            .writer()
            .write(&request[handed..])
            .map_err(|err| failed(sent, Blocked::Io(err.kind())))?;
        if took == 0 && !connection.wants_write() {
            return Err(failed(sent, Blocked::Io(io::ErrorKind::WriteZero)));
        }
        handed += took;
        while connection.wants_write() {
            let written = write_some(connection, socket, deadline)
                .map_err(|blocked| failed(sent, blocked))?;
            sent |= written > 0;
        }
    }
    Ok(())
}

/// Why a request [`send_write`] could not send was not sent.
fn unsent(blocked: Blocked) -> NotSent {
    match blocked {
        Blocked::Total => NotSent::TimeLeft,
        Blocked::Idle => NotSent::Stalled,
        Blocked::Io(kind) => NotSent::Io(kind),
        Blocked::Eof | Blocked::Tls(_) => NotSent::Io(io::ErrorKind::Other),
    }
}

/// Whether `received`, a dry run's response read in part or whole before
/// it failed, shows the three digits of a 2xx status other than 200 (the
/// dry run's) and 204 (which no admin route answers, refused as
/// malformed): a write's 201 or 202, say ([`http::seen_status`]).
fn is_writes_status(received: &[u8]) -> bool {
    http::seen_status(received) != Seen::Other
        && received
            .get(9..12)
            .is_some_and(|digits| digits != b"200" && digits != b"204")
}

/// Whether the server has sent nothing since the last response was read:
/// one read of the socket, waiting about a millisecond, finds no byte, no
/// end of stream and no error. A read interrupted by a signal is no sign
/// of the server's: it is read again (as [`read_some`] does), until the
/// time left runs out, which the time-left check then refuses.
fn quiet<S: Transport>(
    connection: &mut ClientConnection,
    socket: &mut S,
    deadline: &Deadline,
) -> bool {
    if socket
        .set_read_timeout(Some(Duration::from_millis(1)))
        .is_err()
    {
        return false;
    }
    loop {
        match connection.read_tls(socket) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                if deadline.left().is_none() {
                    return true;
                }
            }
            Err(err) => {
                return matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                );
            }
            Ok(_) => return false,
        }
    }
}

/// The error of a complete response to a write, of `status` (not a 2xx):
/// a catalogue 4xx is a refusal; `auth_unavailable` 503 with exactly one
/// `Retry-After` field of value `1` is not applied; `server_error` 500,
/// another 503 and anything outside the catalogue leave the outcome
/// unknown.
fn write_refusal(response: &Received<'_>) -> RemoteError {
    match http::catalogue_error(response.status, response.body) {
        Ok("auth_unavailable") if response.retry_after == [b"1"] => RemoteError::NotApplied,
        Ok(code @ ("auth_unavailable" | "server_error")) => RemoteError::WriteAnswered(code),
        Ok(code) => RemoteError::Refused(code),
        Err(ErrorBody::Shape) => RemoteError::WriteFailed(ReadFailure::OutsideCatalogue),
        Err(ErrorBody::Status) => RemoteError::WriteFailed(ReadFailure::MismatchedPair),
    }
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
        TlsError::Other(other) if other.0.is::<SignerFailed>() => Handshake::Signer,
        TlsError::Other(other) if other.0.is::<SignerTimedOut>() => Handshake::SignerTimedOut,
        _ => Handshake::Other,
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

/// Writes some of the TLS bytes waiting, within the wait: how many the
/// socket took.
fn write_some<S: Transport>(
    connection: &mut ClientConnection,
    socket: &mut S,
    deadline: &Deadline,
) -> Result<usize, Blocked> {
    let wait = deadline.wait().ok_or(Blocked::Total)?;
    socket
        .set_write_timeout(Some(wait))
        .map_err(|err| Blocked::Io(err.kind()))?;
    match connection.write_tls(socket) {
        // Bytes were waiting: a socket that takes none of them would be
        // asked again at once, until the total wait.
        Ok(0) => Err(Blocked::Io(io::ErrorKind::WriteZero)),
        Ok(written) => Ok(written),
        Err(err) if err.kind() == io::ErrorKind::Interrupted => Ok(0),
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

/// A complete response, as [`receive`] read it.
struct Received<'a> {
    status: u16,
    body: &'a [u8],
    /// Whether a `Connection` field said `close`.
    close: bool,
    /// Whether the stream had ended (`close_notify` or the end of TCP)
    /// once the response was read.
    ended: bool,
    /// Every `Retry-After` value, as given, its OWS removed.
    retry_after: Vec<&'a [u8]>,
}

/// Reads the response into `received`, bounded, until it is complete: its
/// status, body, `Connection: close` and whether the stream had ended.
fn receive<'a, S: Transport>(
    phase: Phase,
    connection: &mut ClientConnection,
    socket: &mut S,
    deadline: &Deadline,
    received: &'a mut Vec<u8>,
    success_cap: usize,
) -> Result<Received<'a>, RemoteError> {
    let malformed = |malformed| phase.failed(ReadFailure::Malformed(malformed));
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
                Err(err) => return Err(phase.failed(ReadFailure::Io(err.kind()))),
            }
        }
        match http::parse_response(received, success_cap).map_err(malformed)? {
            Some(response) if response.length < received.len() => {
                return Err(malformed(Malformed::TrailingBytes));
            }
            Some(_) => break,
            None if ended => return Err(phase.failed(ReadFailure::CutOff)),
            None => match read_some(connection, socket, deadline) {
                Ok(()) => {}
                Err(Blocked::Eof) => ended = true,
                Err(blocked) => return Err(phase.blocked(blocked)),
            },
        }
    }
    let response = http::parse_response(received, success_cap)
        .map_err(malformed)?
        .ok_or(phase.failed(ReadFailure::CutOff))?;
    Ok(Received {
        status: response.status,
        body: response.body,
        close: response.close,
        ended,
        retry_after: response.retry_after,
    })
}

#[cfg(test)]
mod tests;
