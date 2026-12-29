//! The wire codec of the service's deployment-local bootstrap and recovery
//! transport (T13.4, T13.5; the service's `local_transport` module, whose
//! wire format is this module's contract): the request line the client
//! writes and the reply line it reads, for the five operations
//! `bootstrap`, `issue_challenge`, `preview`, `restore` and `status`.
//!
//! The codec turns a [`Request`] into the exact bytes to write
//! ([`Request::encode`]) and the bytes read back into a [`Reply`], a
//! refusal or an unknown outcome ([`parse_reply`]); [`LocalClient`]
//! exchanges one request for its reply over a connection, with its time
//! limits and the classification of its outcome (see its documentation).
//! The socket's path, owner, mode and directories are checked before
//! every connect by [`LocalClient::new`] ([`CheckedSocketPath`],
//! [`check_socket`]: the service's rules for its socket file, and a
//! stricter one for its own directory, pinned by
//! `tests/conformance/fixtures/_wire/socket_path.v1.json`), the client a
//! real caller uses; [`LocalClient::unchecked`] ([`SocketPath`]) connects
//! unchecked, for tests and bridges that check otherwise.
//!
//! # Framing
//!
//! One request per connection: the client writes **one JSON object on one
//! line, then the newline, then closes its write half**
//! (`shutdown(SHUT_WR)`); the server dispatches the request only once it
//! has read that end of the stream, so a well-formed line whose client
//! keeps its write half open is never dispatched or answered (the server's
//! idle timeout or deadline closes the connection). A request line is at
//! most [`MAX_REQUEST_BYTES`] (64 KiB) with its newline;
//! [`Request::encode`] refuses a longer one ([`NotSent::TooLarge`]), so it
//! is never written and no connection is made for it. The server answers
//! with one JSON object on one line and its newline, then closes the
//! connection.
//!
//! The server may answer before it has read the whole request: a peer it
//! refuses gets `forbidden` at once, before any read, and a line over
//! 64 KiB or a byte after the newline gets `invalid_request` as soon as it
//! is read. So the exchange ([`LocalClient`]) still reads the reply after
//! its write fails (`EPIPE`: the server answered and closed first), and
//! keeps the bytes it read before an `ECONNRESET` (the server closed with
//! request bytes unread).
//!
//! The wire format is inferred: the service's module docs say no contract
//! text fixes it. The fixture
//! `tests/conformance/fixtures/_wire/local_transport.v1.json` held its
//! golden lines before the recovery key cutover, which added the
//! algorithm members (`recovery_key_algorithm`,
//! `new_recovery_key_algorithm`, required) and the `status` members
//! `recovery_key_algorithm` and `recovery_key_identity`; its successor,
//! `local_transport.v2.json`, is TEST's to add (docs/proposals/recovery-hybrid-key.md,
//! section 9). This crate's `operator` test target and the service's side
//! (`tests/harness/local_transport_wire.rs` in `skyoauth-scenarios`) check
//! the same file.
//!
//! # Outcomes
//!
//! Every call ends in exactly one of four outcomes, a success or one of the
//! three kinds of [`CallError`]:
//!
//! - **a success**, the reply of the operation's own shape ([`Reply`]);
//! - **refused**, `{"error":"<code>"}` with a code of the closed set
//!   [`ErrorCode::ALL`] ([`CallError::Refused`]): the server answered, and
//!   its transaction was rolled back. One exception, from the service's
//!   docs ("Transactions"): a `COMMIT` that fails, or whose
//!   acknowledgement is lost, is answered as a store failure,
//!   [`ErrorCode::AuthUnavailable`] (a lost connection) or
//!   [`ErrorCode::ServerError`], and its outcome is then unknown, for each
//!   of the three operations that write: `bootstrap`, `issue_challenge`
//!   and `restore`. A rollback after which a repeat could still succeed
//!   can never be confirmed through this socket. The codec reports what
//!   the server sent: [`parse_reply`] returns `Refused(AuthUnavailable)`
//!   or `Refused(ServerError)` for these, for every operation. The
//!   client's call ([`LocalClient`]) reports these two codes as
//!   an unknown outcome ([`CallError::Unknown`], carrying the wire code)
//!   for `bootstrap`, `issue_challenge` and `restore`, and as
//!   [`CallError::Refused`] only for `preview` and `status`, which write
//!   nothing: after a write, reconcile first;
//! - **not sent** ([`CallError::NotSent`]): nothing was written to the
//!   server, so nothing happened there;
//! - **unknown** ([`CallError::Unknown`]): anything else. A missing,
//!   truncated, oversized or malformed reply, bytes after its newline, a
//!   second line, a refusal with a code outside the closed set: the
//!   request may or may not have been served, and a bootstrap, an issue or
//!   a restore may have committed. **Do not proceed: reconcile first**
//!   (see "Reconciling"), then decide.
//!
//! **The client never retries on its own**, after any outcome. Once a
//! first bootstrap committed, a repeat of it is answered `conflict`; once
//! a first restore of a challenge committed, a repeat of it is answered
//! `not_restorable` (the service's docs, "Transactions"): the repeat's
//! answer looks like a refusal and hides the first call's success. Once a
//! first issue committed, a repeat of it makes a second live challenge
//! (the first expires unused). No write is safe to repeat blindly
//! ([`Op::retry`]): a bootstrap or a restore is reconciled first; an
//! `issue_challenge` cannot be reconciled (the client never received its
//! operation ID), so after an unknown outcome the operator issues again,
//! and the first challenge, if it committed, expires unused (lead ruling,
//! Q5).
//!
//! # Reconciling
//!
//! The transport's `status` ([`LocalClient::status`]) changes no row and
//! reads what decides a write whose outcome is unknown
//! (`docs/proposals/local-read-operation.md`, "Finality, the 100 s wait,
//! and the reconcile procedure"). It is one more request with the same
//! bounds and cannot see the listen queue, where a request the client gave
//! up on may still wait, so only the operation states `not_found`,
//! `restored`, `revoked` and `retired` are final, and a recovery state
//! once reported (bootstrap closes once). The client still never retries
//! on its own; the operator follows this procedure:
//!
//! - **`restore`, outcome unknown:** `status` with its operation ID
//!   ([`StatusRequest::reconciling_restore`]), decided by
//!   [`RestoreVerdict::of`]. `restored`: it committed; the reply has the
//!   replacement's IDs, and the revoked IDs page by `revoked_after`
//!   ([`LocalClient::revoked_credential_ids`]). The verdict is decided by the state alone: the
//!   replacement's IDs are not part of the reconcile decision, they are
//!   reported, not checked. `retired`, `revoked`: it
//!   did not commit and never will; issue a new challenge. `issued`:
//!   repeat the same restore, which is single use: it restores, or is
//!   `not_restorable` because the first one committed, which the next
//!   `status` shows. `expiring`: ask again after `settles_at`. `expired`:
//!   it did not commit through this transport; issue a new challenge (the
//!   old one is not final: if it is restored after all, it rotates the
//!   epoch, so the new one's restore is `not_restorable` and `status` on
//!   the old one shows `restored`). `not_found`, or no state: do not
//!   proceed. **After any retry** (lead ruling (c)), a `conflict` from the
//!   new issue (a late restore has enrolled the replacement's key) or a
//!   `not_restorable` from the repeated or new restore means: query the
//!   **original** operation ID again and act on the state it reports; a
//!   late restore can commit after `expired` was seen.
//! - **`bootstrap`, outcome unknown** (lead rulings F4 and (b)): `status`
//!   with the bootstrap's mTLS key, the same DER bytes it sent
//!   ([`StatusRequest::reconciling_bootstrap`]), decided by
//!   [`BootstrapVerdict::of`]. The instance ID, the recovery public key,
//!   the mTLS key (enrolled, in any state) and the SHA-256 of the trust
//!   anchor reference (of the UTF-8 bytes of the value sent, not its
//!   escaped wire form) all equal the request's: the current state matches
//!   it, consistent with it having committed; do not repeat it. Which
//!   request won is not known, `status` shows neither the operator's
//!   status nor its role, and the key may have been enrolled by a later
//!   write: the credential is usable only when it is `enabled`. No
//!   recovery state (`recovery_key_epoch` and `recovery_public_key`
//!   `null`) and the instance ID `null` or the one sent: repeat the same
//!   bootstrap, which the database closes once. No recovery state and
//!   another instance ID ([`BootstrapVerdict::OtherInstance`]): bootstrap
//!   is still open, on the instance of the policy row the service holds
//!   (`status` reports it before bootstrap, and bootstrap adopts it and
//!   refuses another ID, as `conflict`); this bootstrap did not commit and
//!   cannot: check the instance ID `status` prints, then bootstrap with it
//!   (amended by the lead, 2026-12-03,
//!   `docs/proposals/local-socket-binding.md` section 6). Anything else:
//!   the current state does not match; do not claim the bootstrap
//!   committed, and stop (with an equal instance and another recovery key,
//!   the recovery key the operator holds cannot restore this instance).
//! - **`issue_challenge`, outcome unknown:** no reconcile possible: issue
//!   again. A stray challenge expires unused, and any restore retires the
//!   others. [`Op::retry`] stays [`Retry::ReconcileFirst`] for it (lead
//!   ruling, Q5): it writes a row and an audit event.
//!
//! A successful `restore` reply lists at most [`MAX_REVOKED_IDS_PER_REPLY`]
//! of the IDs it revoked, the first in byte order, with their count; the
//! list is complete exactly when its length equals the count, and
//! [`LocalClient::revoked_credential_ids`] reads the rest with `status`,
//! checking the pages against the count and each other; its list holds at
//! least the largest count seen in the walk and every ID of the restore
//! reply's list. The walk has no overall bound beyond each call's own time
//! limits: a hostile server on the already trusted socket could keep it
//! going.
//!
//! # Key material
//!
//! A `preview` or `restore` request carries only the operation ID and the
//! signature bytes, 64 or 4729 ([`ResponseRequest`]); nothing here holds or names a
//! private key. `Debug` of every request, reply and error type names its
//! kind only, and `Display` of every error is fixed text: no ID, key,
//! signature or challenge byte is shown.
//!
//! The client ([`LocalClient`], its connectors and the socket path checks)
//! is Unix only, like the service's transport. The codec (the types of
//! this module, [`Request::encode`] and [`parse_reply`]) has no I/O and is
//! built on every platform: the offline workstation, which may run macOS
//! or Windows, reads an `issue_challenge` reply carried to it as a file
//! (the `skyoauth-operator` binary's challenge artifact). On the host,
//! [`LocalClient::issue_challenge_verbatim`] gives that reply line exactly
//! as the server sent it, with its checked challenge, so the artifact is
//! the reply's own bytes.

// Off Unix, the links of these docs to the client's items have no target.
#![cfg_attr(not(unix), allow(rustdoc::broken_intra_doc_links))]

#[cfg(unix)]
mod exchange;
#[cfg(unix)]
mod path;
mod reconcile;
mod wire;

use std::{fmt, io};

#[cfg(unix)]
pub use exchange::{
    Connector, DEFAULT_IDLE_WAIT, DEFAULT_TOTAL_WAIT, HalfClose, IssuedChallenge, LocalClient,
    Retry, SocketPath, Timeouts,
};
#[cfg(unix)]
pub use path::{
    AncestorTrust, CheckedSocket, CheckedSocketPath, MAX_SOCKET_PATH_BYTES, MAX_SYMLINKS,
    PathError, PathProblem, SOCKET_MODE, SocketExpectations, check_socket,
};
pub use reconcile::{BootstrapVerdict, RestoreVerdict};
pub use wire::parse_reply;

use crate::recovery::RecoveryPublicKey;

/// The largest request line, its newline included: 64 KiB (the service's
/// `local_transport::MAX_REQUEST_BYTES`).
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// The largest reply line [`parse_reply`] reads, its newline included:
/// 4 MiB. The service bounds every reply: the one list a reply carries,
/// the revoked credential IDs of a `restore` or a `status`, holds at most
/// [`MAX_REVOKED_IDS_PER_REPLY`] IDs, and the largest reply the database
/// allows (IDs of 255 control characters, each written as a six-byte
/// escape, and the largest recovery key) is some 1.56 MB. The cap only
/// bounds what the client holds (it reads the whole reply before parsing
/// it) when the peer misbehaves. A reply over it is
/// [`UnknownOutcome::TooLarge`]: the request may have been served, a
/// restore may have committed, so reconcile first. A request line stays
/// at most [`MAX_REQUEST_BYTES`].
pub const MAX_REPLY_BYTES: usize = 4 * 1024 * 1024;

/// The most revoked credential IDs one reply lists, the service's page
/// size: a `restore` reply lists the first of them in byte order, a
/// `status` reply the next page after its request's `revoked_after`
/// (pinned by the fixture as `framing.max_revoked_ids_per_reply`).
/// [`parse_reply`] takes a longer list as malformed.
pub const MAX_REVOKED_IDS_PER_REPLY: usize = 1000;

/// An operation of the transport, by its request's `op` member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Op {
    /// `bootstrap`: the first operator and the recovery key of a new
    /// instance.
    Bootstrap,
    /// `issue_challenge`: a recovery challenge for a replacement operator.
    IssueChallenge,
    /// `preview`: what a signed response would restore; writes nothing.
    Preview,
    /// `restore`: the restoration a signed response authorizes.
    Restore,
    /// `status`: the recovery state, a recovery challenge's state and an
    /// mTLS key's enrollment, for reconciling; changes no row.
    Status,
}

impl Op {
    /// Every operation.
    pub const ALL: [Self; 5] = [
        Self::Bootstrap,
        Self::IssueChallenge,
        Self::Preview,
        Self::Restore,
        Self::Status,
    ];

    /// The value of the request's `op` member.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap",
            Self::IssueChallenge => "issue_challenge",
            Self::Preview => "preview",
            Self::Restore => "restore",
            Self::Status => "status",
        }
    }
}

/// The value of a refusal's one member, `error`: the closed set of the
/// service's `local_transport::ErrorCode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// The peer's UID is neither the service UID nor root.
    Forbidden,
    /// The request, or one of its values, is malformed.
    InvalidRequest,
    /// The stored state refuses the request: bootstrap is closed, the
    /// instance ID is not the stored one, no challenge can be issued, a
    /// value is already registered.
    Conflict,
    /// The signed response does not authorize a restoration.
    NotRestorable,
    /// The store was unavailable or the transaction was aborted
    /// (serialization failure, timeout); nothing was written, unless a
    /// failed `COMMIT` was answered this way: its outcome is then unknown,
    /// so reconcile before retrying a bootstrap, an issue or a restore (see
    /// the [module documentation](self), "Outcomes").
    AuthUnavailable,
    /// A server or data-integrity error; nothing was written, unless a
    /// failed `COMMIT` was answered this way: its outcome is then unknown,
    /// so reconcile first after a bootstrap, an issue or a restore (see the
    /// [module documentation](self), "Outcomes").
    ServerError,
}

impl ErrorCode {
    /// Every code, in the service's order.
    pub const ALL: [Self; 6] = [
        Self::Forbidden,
        Self::InvalidRequest,
        Self::Conflict,
        Self::NotRestorable,
        Self::AuthUnavailable,
        Self::ServerError,
    ];

    /// The wire value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Forbidden => "forbidden",
            Self::InvalidRequest => "invalid_request",
            Self::Conflict => "conflict",
            Self::NotRestorable => "not_restorable",
            Self::AuthUnavailable => "auth_unavailable",
            Self::ServerError => "server_error",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Forbidden => "forbidden: the caller's UID may not use the local transport",
            Self::InvalidRequest => {
                "invalid_request: the request or one of its values is malformed"
            }
            Self::Conflict => "conflict: the stored state refuses the request",
            Self::NotRestorable => {
                "not_restorable: the signed response does not authorize a restoration"
            }
            Self::AuthUnavailable => {
                "auth_unavailable: the store was unavailable or the transaction was aborted \
                 (serialization failure, timeout); reconcile before retrying a bootstrap, an \
                 issue or a restore"
            }
            Self::ServerError => "server_error: a server or data-integrity error",
        })
    }
}

/// Why a request was not sent: nothing was written to the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotSent {
    /// The request line is longer than [`MAX_REQUEST_BYTES`].
    TooLarge,
    /// [`Timeouts::total`] or [`Timeouts::idle`] is zero; nothing was
    /// connected.
    InvalidTimeouts,
    /// No connection was made, with the error's kind (a missing path, a
    /// path that is not a listening socket, a permission refused, ...), or
    /// the call's thread could not start.
    Connect(io::ErrorKind),
    /// [`Timeouts::total`] ran out before anything was written: while
    /// connecting or setting the first write's wait (a connection made
    /// later is dropped before anything is written to it).
    TimedOut,
    /// The connection refused the wait of the first write, with the error's
    /// kind ([`HalfClose::set_write_wait`]); nothing was written to it.
    Setup(io::ErrorKind),
    /// [`CheckedSocketPath`] refused the socket path, by its problem: before
    /// the connect, or after it when the path no longer held the checked
    /// socket ([`PathProblem::Changed`]; the connection is dropped before
    /// anything is written to it). Unix only, like the client.
    #[cfg(unix)]
    Path(PathProblem),
}

impl fmt::Display for NotSent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "the request line is larger than 64 KiB",
            Self::InvalidTimeouts => "a timeout of the client is zero",
            Self::Connect(_) => "no connection to the local transport could be made",
            Self::TimedOut => "the total wait ran out before anything was written",
            Self::Setup(_) => "the connection refused the time limit of the first write",
            #[cfg(unix)]
            Self::Path(_) => "the local socket's path, owner or mode was refused",
        })
    }
}

/// Why the outcome of a request is unknown: the server may or may not have
/// served it. Do not proceed; reconcile first (see the [module
/// documentation](self), "Outcomes").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnknownOutcome {
    /// The reply does not end with a newline: no byte at all, or a line cut
    /// short.
    Truncated,
    /// Bytes after the reply's first newline: a second line, or anything
    /// else.
    TrailingBytes,
    /// The reply is longer than [`MAX_REPLY_BYTES`].
    TooLarge,
    /// The reply line is not UTF-8.
    NotUtf8,
    /// The reply line is neither the success of the request's operation,
    /// exactly as the service writes it, nor a refusal: not a JSON object,
    /// an unknown, missing, repeated, reordered or mistyped member,
    /// whitespace, an escape the service does not write, a number that is
    /// not a 64-bit integer in its shortest form, or another operation's
    /// success.
    Malformed,
    /// A refusal whose code is not in [`ErrorCode::ALL`].
    UnknownCode,
    /// [`Timeouts::total`] or [`Timeouts::idle`] ran out once the request
    /// may have been written: while sending the request (a part of it
    /// written, maybe) or waiting for the reply, before its end.
    TimedOut,
    /// The connection failed, with the error's kind: a write or a reset
    /// after which what was read is not a refusal (the server did not read
    /// the whole request), or any other failed read (see [`LocalClient`]).
    ConnectionLost(io::ErrorKind),
    /// A write refused with a store failure, the code carried
    /// ([`ErrorCode::AuthUnavailable`] or [`ErrorCode::ServerError`]),
    /// which a failed `COMMIT` is also answered with (see [`LocalClient`]).
    UncertainCommit(ErrorCode),
    /// An issue's reply whose challenge
    /// [`parse_challenge_v2`](crate::recovery::parse_challenge_v2) refuses, or
    /// whose `operation_id`, `expires_at` or `expected_revision` is not its
    /// challenge's.
    ChallengeMismatch,
    /// The pages of a restore's revoked credential IDs do not hold
    /// together: a page of another length than its count leaves, an ID not
    /// after the one before, a count that changed after the one restart,
    /// a `status` that does not report the restore; or the list the walk
    /// ends with is shorter than the largest count seen in the walk (the
    /// restore reply's included), or lacks an ID of the restore reply's
    /// list ([`LocalClient::revoked_credential_ids`]).
    PageMismatch,
}

impl fmt::Display for UnknownOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "the reply does not end with a newline",
            Self::TrailingBytes => "the reply has bytes after its newline",
            Self::TooLarge => "the reply is larger than 4 MiB",
            Self::NotUtf8 => "the reply is not UTF-8",
            Self::Malformed => "the reply is not a reply of the request's operation",
            Self::UnknownCode => "the reply refuses with an unknown code",
            Self::TimedOut => "a wait ran out while sending the request or waiting for the reply",
            Self::ConnectionLost(_) => "the connection failed before a reply could be believed",
            Self::UncertainCommit(_) => "a write failed in the store, maybe in its commit",
            Self::ChallengeMismatch => "the issued reply does not match its challenge",
            Self::PageMismatch => "the pages of revoked credential IDs do not hold together",
        })
    }
}

/// A call that did not succeed: not sent, refused or of unknown outcome
/// (see the [module documentation](self), "Outcomes"). `Debug` names the
/// kind only, `Display` is fixed text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallError {
    /// Nothing was written to the server.
    NotSent(NotSent),
    /// The server refused the request with a code of the closed set; its
    /// transaction was rolled back. [`parse_reply`] gives this for every
    /// code and every operation, [`ErrorCode::AuthUnavailable`] and
    /// [`ErrorCode::ServerError`] included. Since a failed `COMMIT` is
    /// answered with one of these two, the client's call ([`LocalClient`])
    /// reports them as [`CallError::Unknown`], carrying the
    /// wire code, for `bootstrap`, `issue_challenge` and `restore`, and as
    /// a refusal only for `preview` and `status`: after a write, reconcile
    /// first (see the [module documentation](self), "Outcomes").
    Refused(ErrorCode),
    /// The request may or may not have been served: do not proceed;
    /// reconcile first. Never repeated by the client.
    Unknown(UnknownOutcome),
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSent(why) => write!(f, "the request was not sent: {why}"),
            Self::Refused(code) => write!(f, "the local transport refused the request: {code}"),
            Self::Unknown(why) => write!(
                f,
                "the outcome of the request is unknown ({why}): do not proceed; reconcile first"
            ),
        }
    }
}

impl std::error::Error for CallError {}

impl From<NotSent> for CallError {
    fn from(why: NotSent) -> Self {
        Self::NotSent(why)
    }
}

/// The values of a `bootstrap` request. The transport generates every ID
/// but the instance's and takes the time itself.
///
/// `Debug` prints `BootstrapRequest(..)`, none of the values.
#[derive(Clone, PartialEq, Eq)]
pub struct BootstrapRequest {
    /// The instance ID, a lowercase hyphenated UUIDv7 (the server checks
    /// it).
    pub instance_id: String,
    /// The DER `SubjectPublicKeyInfo` of the first operator's mTLS key,
    /// sent in lowercase hexadecimal.
    pub credential_spki: Vec<u8>,
    /// The first operator's trust anchor reference.
    pub trust_anchor_ref: String,
    /// The recovery public key, sent in lowercase hexadecimal (64 digits
    /// for Ed25519, 5390 for a pair), after its algorithm, which the
    /// request's `recovery_key_algorithm` member names
    /// ([`RecoveryPublicKey::algorithm`]).
    pub recovery_public_key: RecoveryPublicKey,
}

impl fmt::Debug for BootstrapRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BootstrapRequest(..)")
    }
}

/// The values of an `issue_challenge` request: the replacement operator a
/// restoration would enroll and the key it rotates to. The transport reads
/// the instance and the key epoch from its recovery state.
///
/// `Debug` prints `IssueChallengeRequest(..)`, none of the values.
#[derive(Clone, PartialEq, Eq)]
pub struct IssueChallengeRequest {
    /// The DER `SubjectPublicKeyInfo` of the replacement's mTLS key, sent
    /// in lowercase hexadecimal.
    pub credential_spki: Vec<u8>,
    /// The replacement's trust anchor reference.
    pub trust_anchor_ref: String,
    /// The recovery public key a restoration rotates to, sent as
    /// [`BootstrapRequest::recovery_public_key`] is, its algorithm in the
    /// request's `new_recovery_key_algorithm` member.
    pub new_recovery_public_key: RecoveryPublicKey,
}

impl fmt::Debug for IssueChallengeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssueChallengeRequest(..)")
    }
}

/// The values of a `preview` or `restore` request, the signed response:
/// the challenge's operation ID and the signature over its `M`. Nothing
/// else: no key, and nothing that signs.
///
/// `Debug` prints `ResponseRequest(..)`, none of the values.
#[derive(Clone, PartialEq, Eq)]
pub struct ResponseRequest {
    /// The challenge's operation ID.
    pub operation_id: String,
    /// The signature, sent in lowercase hexadecimal: 64 bytes of Ed25519
    /// or 4729 of a pair. Not checked here: the service refuses one that
    /// is not of its stored key's algorithm.
    pub signature: Vec<u8>,
}

impl fmt::Debug for ResponseRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResponseRequest(..)")
    }
}

/// The values of a `status` request, each optional (sent as `null` when
/// absent; every member is always written).
///
/// `Debug` prints `StatusRequest(..)`, none of the values.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct StatusRequest {
    /// A recovery challenge's operation ID, whose state to report.
    pub operation_id: Option<String>,
    /// The DER `SubjectPublicKeyInfo` of an mTLS key, sent in lowercase
    /// hexadecimal: the same bytes it was enrolled with (the public
    /// identity is per encoding).
    pub credential_spki: Option<Vec<u8>>,
    /// The last revoked credential ID already held: the reply lists the
    /// ones after it. Only with an `operation_id` (the server refuses it
    /// alone with `invalid_request`).
    pub revoked_after: Option<String>,
}

impl fmt::Debug for StatusRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StatusRequest(..)")
    }
}

/// A request, by operation.
///
/// `Debug` names the operation only, `Request::Restore(..)` say.
#[derive(Clone, PartialEq, Eq)]
pub enum Request {
    /// `bootstrap`.
    Bootstrap(BootstrapRequest),
    /// `issue_challenge`.
    IssueChallenge(IssueChallengeRequest),
    /// `preview`.
    Preview(ResponseRequest),
    /// `restore`.
    Restore(ResponseRequest),
    /// `status`.
    Status(StatusRequest),
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bootstrap(_) => "Request::Bootstrap(..)",
            Self::IssueChallenge(_) => "Request::IssueChallenge(..)",
            Self::Preview(_) => "Request::Preview(..)",
            Self::Restore(_) => "Request::Restore(..)",
            Self::Status(_) => "Request::Status(..)",
        })
    }
}

impl Request {
    /// The request's operation.
    pub const fn op(&self) -> Op {
        match self {
            Self::Bootstrap(_) => Op::Bootstrap,
            Self::IssueChallenge(_) => Op::IssueChallenge,
            Self::Preview(_) => Op::Preview,
            Self::Restore(_) => Op::Restore,
            Self::Status(_) => Op::Status,
        }
    }
}

/// The bytes of one request line, its newline included: what
/// [`Request::encode`] gives, to be written as is, followed by the end of
/// the client's write half.
///
/// `Debug` prints `RequestLine(..)`: the line holds the request's values.
#[derive(Clone, PartialEq, Eq)]
pub struct RequestLine(Vec<u8>);

impl fmt::Debug for RequestLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RequestLine(..)")
    }
}

impl RequestLine {
    /// The bytes to write.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The success of a `bootstrap`: what it wrote.
///
/// `Debug` prints `Bootstrapped(..)`, none of the values.
#[derive(Clone, PartialEq, Eq)]
pub struct Bootstrapped {
    pub instance_id: String,
    pub admin_id: String,
    pub credential_id: String,
    pub binding_id: String,
    pub recovery_key_epoch: i64,
}

impl fmt::Debug for Bootstrapped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Bootstrapped(..)")
    }
}

/// The success of an `issue_challenge`: the challenge to check and sign.
/// The codec checks the reply's shape only; `challenge` is still to be
/// read with [`parse_challenge_v2`](crate::recovery::parse_challenge_v2) and
/// checked against the other members and the operator's expectations.
///
/// `Debug` prints `Issued(..)`, none of the values.
#[derive(Clone, PartialEq, Eq)]
pub struct Issued {
    pub operation_id: String,
    /// Whole microseconds since the Unix epoch.
    pub expires_at: i64,
    pub expected_revision: i64,
    /// `M`, the bytes the recovery key signs (sent in lowercase
    /// hexadecimal).
    pub challenge: Vec<u8>,
}

impl fmt::Debug for Issued {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Issued(..)")
    }
}

/// The success of a `preview`: what the signed response would restore.
///
/// `Debug` prints `Previewed(..)`, none of the values.
#[derive(Clone, PartialEq, Eq)]
pub struct Previewed {
    pub admin_id: String,
    pub credential_id: String,
    pub binding_id: String,
    pub new_recovery_key_epoch: i64,
    /// Whole microseconds since the Unix epoch.
    pub expires_at: i64,
}

impl fmt::Debug for Previewed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Previewed(..)")
    }
}

/// The success of a `restore`: the replacement it enrolled and what it
/// revoked.
///
/// `Debug` prints `Restored(..)`, none of the values.
#[derive(Clone, PartialEq, Eq)]
pub struct Restored {
    pub admin_id: String,
    pub credential_id: String,
    pub binding_id: String,
    /// How many credentials the restore revoked (exact absent a tie: the
    /// service selects them by their `revoked_at`, the restore's time).
    pub revoked_credential_count: i64,
    /// The first of them in byte order, at most
    /// [`MAX_REVOKED_IDS_PER_REPLY`] (the parser checks the bound and the
    /// order, not the length against the count); the rest are read with
    /// `status`.
    pub revoked_credential_ids: Vec<String>,
    pub recovery_key_epoch: i64,
    pub recovery_state_revision: i64,
}

impl fmt::Debug for Restored {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Restored(..)")
    }
}

/// The state of a recovery challenge a `status` reports, in the order the
/// service decides it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationState {
    /// No recovery challenge has that ID (another kind of operation by that
    /// ID included). Final.
    NotFound,
    /// The challenge was consumed by a restore that committed. Final.
    Restored,
    /// The challenge was revoked unconsumed. Final.
    Revoked,
    /// Unconsumed, but the recovery state has moved on (another restore):
    /// it can never be restored. Final.
    Retired,
    /// Unconsumed and live: a restore of it may still succeed.
    Issued,
    /// Past its expiry, but a restore that read its time before the expiry
    /// may still be running: ask again after `settles_at`.
    Expiring,
    /// Past its expiry and the transport's transaction timeout: it did not
    /// commit through this transport. Not final (a writer with an earlier
    /// time may still consume it).
    Expired,
}

impl OperationState {
    /// Every state, in the service's order.
    pub const ALL: [Self; 7] = [
        Self::NotFound,
        Self::Restored,
        Self::Revoked,
        Self::Retired,
        Self::Issued,
        Self::Expiring,
        Self::Expired,
    ];

    /// The wire value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::Restored => "restored",
            Self::Revoked => "revoked",
            Self::Retired => "retired",
            Self::Issued => "issued",
            Self::Expiring => "expiring",
            Self::Expired => "expired",
        }
    }
}

/// The state of the credential with an mTLS key's public identity, as a
/// `status` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnrolledState {
    /// No credential has that public identity.
    NotFound,
    /// The credential is enabled.
    Enabled,
    /// The credential is disabled.
    Disabled,
    /// The credential is revoked.
    Revoked,
}

impl EnrolledState {
    /// Every state.
    pub const ALL: [Self; 4] = [Self::NotFound, Self::Enabled, Self::Disabled, Self::Revoked];

    /// The wire value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Revoked => "revoked",
        }
    }
}

/// The success of a `status`: every member, `None` where the service wrote
/// `null`. Times are whole microseconds since the Unix epoch. The codec
/// checks the reply's shape (the members, their types and nulls, the
/// state values, and a list of at most [`MAX_REVOKED_IDS_PER_REPLY`] IDs
/// in strictly increasing byte order) and the current recovery key against
/// itself (its algorithm, key and identity all `null` or all present, the
/// algorithm a known name, the key of its length, the identity the one
/// [`recovery_key_identity`](crate::recovery::recovery_key_identity)
/// gives), not how the other members agree with each other or with the
/// request.
///
/// `Debug` prints `Status(..)`, none of the values.
#[derive(Clone, PartialEq, Eq)]
pub struct Status {
    /// The transport's time, read after it waited for any restore in
    /// progress.
    pub server_time: i64,
    /// The recovery state's instance, else, before the bootstrap, the
    /// instance of the policy row the service holds (the ID a bootstrap
    /// must name); `None` when the service holds no instance yet.
    pub instance_id: Option<String>,
    pub recovery_key_epoch: Option<i64>,
    pub recovery_state_revision: Option<i64>,
    /// The current recovery key's algorithm, `ed25519` or `mldsa87+p384`,
    /// as the service stores it; any other name is refused by the codec.
    pub recovery_key_algorithm: Option<String>,
    /// The current recovery public key (sent in lowercase hexadecimal), of
    /// its algorithm's length.
    pub recovery_public_key: Option<Vec<u8>>,
    /// The current key's recovery identity, as the service's database
    /// generates it (docs/proposals/recovery-hybrid-key.md, section 3),
    /// equal to the one the codec computed from the algorithm and the key.
    pub recovery_key_identity: Option<String>,
    /// The challenge's state; `None` when no `operation_id` was asked.
    pub operation_state: Option<OperationState>,
    /// The challenge's expiry, when found.
    pub expires_at: Option<i64>,
    /// The expiry plus the transport's transaction timeout, when
    /// [`OperationState::Expiring`].
    pub settles_at: Option<i64>,
    /// The restore's time, when [`OperationState::Restored`].
    pub restored_at: Option<i64>,
    /// The replacement the restore enrolled, when
    /// [`OperationState::Restored`].
    pub admin_id: Option<String>,
    pub credential_id: Option<String>,
    pub binding_id: Option<String>,
    /// How many credentials the restore revoked, when
    /// [`OperationState::Restored`].
    pub revoked_credential_count: Option<i64>,
    /// The next page of them after the request's `revoked_after`, in byte
    /// order, when [`OperationState::Restored`].
    pub revoked_credential_ids: Option<Vec<String>>,
    /// The state of the credential with the asked key's public identity;
    /// `None` when no `credential_spki` was asked.
    pub enrolled_state: Option<EnrolledState>,
    /// That credential's operator and ID, when found.
    pub enrolled_admin_id: Option<String>,
    pub enrolled_credential_id: Option<String>,
    /// The SHA-256 of the UTF-8 bytes of that credential's trust anchor
    /// reference, when found (sent in lowercase hexadecimal).
    pub enrolled_trust_anchor_sha256: Option<Vec<u8>>,
}

impl fmt::Debug for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Status(..)")
    }
}

/// A success, by operation: [`parse_reply`] gives only the request's own.
///
/// `Debug` names the operation only, `Reply::Restored(..)` say.
#[derive(Clone, PartialEq, Eq)]
pub enum Reply {
    /// The success of a `bootstrap`.
    Bootstrapped(Bootstrapped),
    /// The success of an `issue_challenge`.
    Issued(Issued),
    /// The success of a `preview`.
    Previewed(Previewed),
    /// The success of a `restore`.
    Restored(Restored),
    /// The success of a `status` (boxed: by far the largest reply).
    Status(Box<Status>),
}

impl fmt::Debug for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bootstrapped(_) => "Reply::Bootstrapped(..)",
            Self::Issued(_) => "Reply::Issued(..)",
            Self::Previewed(_) => "Reply::Previewed(..)",
            Self::Restored(_) => "Reply::Restored(..)",
            Self::Status(_) => "Reply::Status(..)",
        })
    }
}

impl Reply {
    /// The operation this is the success of.
    pub const fn op(&self) -> Op {
        match self {
            Self::Bootstrapped(_) => Op::Bootstrap,
            Self::Issued(_) => Op::IssueChallenge,
            Self::Previewed(_) => Op::Preview,
            Self::Restored(_) => Op::Restore,
            Self::Status(_) => Op::Status,
        }
    }
}
