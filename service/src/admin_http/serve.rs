//! The admin listener's serve loop (S7a-4 of
//! `docs/proposals/s7-admin-listener.md`, sections 2(d) to 2(f)): the accept
//! loop, one task per connection in a [`JoinSet`], the per-connection
//! service that gives every request the connection's [`AdminPeer`], the
//! caps, the request deadline D of each route class, and the drain.
//!
//! The admin listener's entry (`admin_http::listen`, S7b-4, which `main`
//! calls) runs it through [`serve`], on the listeners it bound for each
//! address of `SKYOAUTH_ADMIN_ADDR`, with the rustls acceptor ([`tls`],
//! S7b-3), the one production implementor of [`Accepted`].
//! The unit tests run it over real sockets with a stub acceptor (`stub`,
//! `cfg(test)` only). The loop takes its streams through a private seam,
//! `AcceptSource` (the bound listeners in production, accepted on as one
//! source; in the tests also a single [`TcpListener`] and a listener that
//! fails on cue), and a test build counts the tasks its `JoinSet` holds
//! (`Held`, a gauge that is nothing outside a test build).

//! # The loop
//!
//! [`serve`] accepts on its bound [`TcpListener`]s, one loop for them all:
//! the caps below are the admin listener's, shared by its addresses, and
//! the drain is one. Before any handshake work,
//! the accepted stream takes one of the [`ServeLimits`]' connection slots
//! (a semaphore of `max_connections` permits, handshakes included, the
//! note's `SKYOAUTH_ADMIN_MAX_CONNECTIONS`); with none free, it is closed at
//! once. Otherwise a task of the loop's `JoinSet` runs the handshake (the
//! acceptor's, under the handshake timeout), then serves the connection
//! with `hyper`'s HTTP/1 server connection (`http1::Builder`: no HTTP/2,
//! and HTTP/1.0 refused below; `header_read_timeout`, whose timer starts
//! each time the connection waits for a request head, so it bounds a slow
//! head and an idle keep-alive alike; a read buffer of [`MAX_BUF_SIZE`]). The bodies keep the router's
//! own bounds (`WRITE_BODY_LIMIT`, `KEYSET_UPLOAD_BODY_LIMIT`), and their
//! read is bounded in time (the body read timeout, below). The slot is
//! freed when the task ends, and the loop reaps the ended task from its
//! `JoinSet` as it runs (a task that panicked is logged at WARN), so the
//! set holds only live connections.
//!
//! **A failed accept** (descriptors exhausted, say) is retried after
//! `ACCEPT_BACKOFF` (50 ms), so a persistent error does not spin. The
//! backoff yields to the shutdown future: one that resolves during it ends
//! the loop at once, and the drain starts without waiting the backoff out.
//!
//! **The handshake caps** (S7b-1, the note's 7.3). After its slot, the
//! stream's handshake takes a count of its source (the per-source handshake
//! cap, 4 handshakes in flight per source by default) and a permit of the
//! handshake sub-budget (`max(1, max_connections / 4)` handshakes in flight
//! from all sources, 16 by default; derived from the connection limit, not
//! a limit of its own). A source is the peer's IPv4 address, or the /64
//! prefix of its IPv6 one, the port ignored, an IPv4-mapped IPv6 address
//! read as IPv4 ([`source_of`]); only
//! the admission and the handshake's ticket (to give the count back) hold
//! it, never a request. Over either cap the stream is closed at once, as
//! over the connection limit: a stream waiting for its turn would hold a
//! slot. Both are given back at the handshake's end
//! (success, refusal, timeout or stop), not the connection's, and a source
//! with no handshake in flight has no entry left in the counts.
//!
//! **The in-flight request cap** (S7b-1, the note's 7.3; 8 requests in
//! flight across all connections by default). A request takes a permit of
//! it after the HTTP/1.1 check, the peer and the route class, before its
//! deadline starts, and holds it for its router call. With none free it is
//! answered at once 503 `auth_unavailable` with exactly one `Retry-After:
//! 1`, whatever its class, a write included: nothing of it was started (the
//! router never sees it, so no store access and no audit event), and a
//! later retry is safe (public-api API-162). Nothing waits for a permit.
//! The 503 adds `Connection: close` when the request's body may still be
//! on the wire ([`may_be_unreceived`]: a declared length over 8 KiB, or a
//! chunked body), since `hyper` then closes the connection after it; a
//! small body (sent with its head in practice) keeps the connection.
//!
//! **The body read timeout** (S7b-1, from the review of PR 364; 10 s by
//! default). `header_read_timeout` bounds the head only, so a body
//! trickled in (a byte every 500 ms) would hold its request's in-flight
//! permit up to the class's D. Each request's body is wrapped
//! ([`BodyReadBounded`]): the whole body must be read within the body read
//! timeout, counted from the first time the handler polls it (not an idle
//! bound per chunk). Past it the read fails; the router's one body reader
//! (`to_bytes` in `AdminWrite`) answers 400 `invalid_request` through the
//! error encoder, before the handler runs, the permit is freed as the
//! router call ends, and the service adds `Connection: close`. It adds it
//! to every answer the router gave without reading the body to its end (a
//! refusal before the body, the credential check's included).
//!
//! **HTTP/1.1 only.** `hyper`'s HTTP/1 parser also takes an HTTP/1.0
//! request; the connection's service answers any request whose version is
//! not HTTP/1.1 with 400 `invalid_request` (the closed error catalogue's
//! malformed-request code; it has no 505), `Cache-Control: no-store` and
//! `Connection: close`, before the peer or the router sees it, and the
//! connection closes after that answer.
//!
//! **Writes.** The request deadline ends when the handler answers; from
//! there the stream's response write timeout takes over: each write phase
//! (a response, head and body, from its first write to the flush of its
//! last byte, or the close) must end within it, or the connection is
//! dropped and its slot freed. So a client that stops reading cannot hold a
//! connection, a slot or a `JoinSet` task, at its lifetime or the drain
//! included, where `graceful_shutdown` leaves only the write to wait for.
//!
//! **The peer.** The connection's service holds the [`AdminPeer`] the
//! acceptor gave it and inserts a clone into every request's extensions
//! before it calls the router, replacing whatever the request held (an
//! extension of that type can come from nowhere else, and a header is never
//! read: D5, the note's item 6); it strips nothing else.
//!
//! **Closing between requests.** A connection serves at most
//! `max_requests` requests: the last one's answer carries `Connection:
//! close`, after which `hyper` closes it. At its lifetime the connection's
//! `graceful_shutdown` runs: an idle connection closes at once, and one with
//! a request in flight answers it (with `Connection: close`) and then
//! closes. Neither cuts a request. A connection that has sent no HTTP byte
//! is idle there (`hyper` closes a connection with no read or write yet at
//! `graceful_shutdown`), at its lifetime and at the drain alike; one whose
//! first head was partly read is answered if the head ends within
//! `header_read_timeout`, which otherwise closes it.
//!
//! # The request deadline D
//!
//! Outside the router, each request runs under the deadline of its route
//! class ([`RouteClass`]: each route of the admin router is registered with
//! its class, in the one route table the router is built from, `registered`
//! in the module root, and [`route_class`] gives a request the class of the
//! route the router matches, so this module keeps no route list of its
//! own), derived from the bounds the request's phases wait under, never
//! a constant under configurable bounds (lead ruling, 2026-12-12): a
//! *phase* is one pool acquisition and the transaction it opens, budgeted
//! as the pool's acquire timeout (`SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS`)
//! plus the statement bound (`SKYOAUTH_ADMIN_STATEMENT_TIMEOUT_MS`, which
//! covers the lock bound, at most the statement bound, as a lock wait is
//! part of a statement), and D is the class's phases times that, plus
//! [`DEADLINE_MARGIN`](super::DEADLINE_MARGIN) (10 s) once:
//!
//! | Class | Routes | Phases (from the handlers) | D by default | D at the bounds' maximum |
//! | --- | --- | --- | --- | --- |
//! | read | every `GET` | 1: the read's bounded transaction | 50 s | 610 s |
//! | write | every other write | 2: `authenticate` (before the body is read), then `run_write` | 90 s | 1210 s |
//! | keyset create | `POST .../keysets/{keyset}/versions` | 2: `authenticate`, then `run_write` (Stage A between them) | 90 s | 1210 s |
//! | approve | `POST .../operations/{operation}/approve` | 3: `authenticate`, `read_approval`, then `run_write` (Stage A before the last, for a keyset create's plan) | 130 s | 1810 s |
//!
//! Bounded waits that are not statements (the in-transaction parse permit,
//! `IN_TRANSACTION_WAIT`, 2 s, of a keyset write or an approve) fit in the
//! margin. The Stage A wait (a worker for an upload's or a keyset create
//! plan's parse) has no bound, so D bounds it: past D the answer is the
//! write's. [`Deadlines::of_state`] derives the table from the state the
//! router serves (its pool's acquire timeout, its statement bound), so the
//! deadlines cannot drift from the bounds in force.
//!
//! Past D, the request's future is dropped (its transaction, if any, rolls
//! back as its connection returns to the pool) and the answer is 503
//! `auth_unavailable`, `Cache-Control: no-store`, no `Allow`: for a read
//! with `Retry-After: 1` (a read writes nothing); for a write **without**
//! `Retry-After` (lead ruling, item 2: a `COMMIT` may have been in flight,
//! so the outcome is unknown, public-api API-162, and the client reads
//! before it writes again). The class is the route the router matches
//! (`matchit`'s rule: a `{parameter}` takes one segment, an empty one too,
//! but not an empty last segment), so a request with an empty middle
//! segment (`/admin/v1/tenants//trust-sources`) has its route's class. A
//! request no route matches (the router's fallback answers it, from the
//! peer alone, no store reached), a route's `HEAD` included, takes the
//! longest D and the write's answer.
//!
//! # The drain
//!
//! When the shutdown future resolves (during an accept's backoff too), the
//! loop stops accepting (the listener is dropped) and every connection's
//! `graceful_shutdown` runs: idle keep-alive connections, those that have
//! sent no HTTP byte and handshakes close at once, a request in flight may
//! be answered (with `Connection: close`). The loop waits for the `JoinSet`
//! to empty (reaping each task) for at most the drain grace (a
//! [`ServeLimits`] limit, 10 s by default, below a typical pod termination
//! grace, and at
//! most the longest D), then aborts the tasks left and joins them, so the
//! drain ends within the grace plus the abort. An aborted request's
//! connection is dropped unanswered: for a write that is an unknown
//! outcome (its transaction rolls back as the pool connection returns, or
//! had already committed; the client reconciles, public-api API-162). A
//! connection whose first request head was partly read when the drain
//! began is not idle to `hyper`, which keeps serving it; the abort at the
//! grace ends it too. The drain joins its tasks as the loop does (one
//! helper for both): a task that panicked, during the drain or before it
//! and not yet joined, is logged at WARN; a task aborted at the grace is
//! not, the abort having its own WARN line.
//!
//! Logging: a connection's end, a handshake past its timeout (a refused
//! or failed one is the acceptor's line, one per handshake), a stream
//! closed over a cap or a body not read within its bound at DEBUG, a
//! deadline passed at WARN, with its class only, and the requests over the
//! in-flight cap at WARN, in aggregate (one line with their count at most
//! every 10 s); never a peer identity, a source address or a request's
//! content.

use std::{
    collections::HashMap,
    convert::Infallible,
    fmt, io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    ops::RangeInclusive,
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    BoxError, Router,
    body::{Body, Bytes},
    extract::Request,
    http::{HeaderValue, Version, header},
    response::{IntoResponse, Response},
};
use hyper::{
    body::{Body as HttpBody, Frame, Incoming, SizeHint},
    server::conn::http1,
    service::{Service as _, service_fn},
};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::{JoinError, JoinSet},
    time::Sleep,
};

use super::{
    AdminHttpError, AdminPeer, AdminState, ErrorCode, admin_router, request_deadline,
    response_headers, route_class,
};

/// The seal of [`Accepted`]: a trait no code outside this module can name,
/// so no type outside it can implement [`Accepted`].
mod sealed {
    /// Implemented by the acceptors of this module only.
    pub trait Sealed {}
}

/// A connection the admin acceptor accepted: its verified peer and its
/// byte stream. Sealed: implemented only in this module, by the rustls
/// acceptor's connection ([`tls::TlsAccepted`]) and, in a test build, by
/// the stub acceptor's.
pub(crate) trait Accepted: sealed::Sealed + Send + 'static {
    /// The stream the HTTP connection runs on (TLS in production).
    type Io: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// The connection's verified peer, which every request of the
    /// connection carries (and no other).
    fn peer(&self) -> AdminPeer;

    /// The stream, once the handshake is done.
    fn into_io(self) -> Self::Io;
}

/// The read buffer of a connection and the largest request head, start line
/// included (the note's "Limits": 64 KiB, set explicitly): a larger head is
/// answered by `hyper` itself, 431 with no body (a transport answer, before
/// any request exists, outside the router's JSON error catalogue, as
/// `hyper`'s 400 for an unparsable head), and the connection closes.
pub(crate) const MAX_BUF_SIZE: usize = 64 * 1024;

/// How long the loop waits after a failed `accept` (descriptors exhausted,
/// say) before it accepts again, so a persistent error does not spin. The
/// wait yields to the shutdown future: one that resolves during it ends the
/// loop at once, without waiting the backoff out.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// Where the loop takes its streams from: the bound listeners in
/// production ([`Listeners`]), and in a test build also one
/// [`TcpListener`] and a test double that fails on cue. Private: the loop
/// that is generic over it, `serve_loop`, is too, [`serve`] takes the
/// bound [`TcpListener`]s and `serve_router` one.
trait AcceptSource {
    /// The next stream and its peer's address, or the error of a failed
    /// accept.
    fn accept(&self) -> impl Future<Output = io::Result<(TcpStream, SocketAddr)>> + Send;
}

impl AcceptSource for TcpListener {
    fn accept(&self) -> impl Future<Output = io::Result<(TcpStream, SocketAddr)>> + Send {
        Self::accept(self)
    }
}

/// The admin listener's bound listeners, one per address it resolved to,
/// accepted on as one source: each accept takes the first that is ready,
/// looking from the one after the listener that gave the last stream, so a
/// busy address does not starve another.
struct Listeners {
    listeners: Vec<TcpListener>,
    next: AtomicUsize,
}

impl AcceptSource for Listeners {
    fn accept(&self) -> impl Future<Output = io::Result<(TcpStream, SocketAddr)>> + Send {
        std::future::poll_fn(move |cx| {
            let count = self.listeners.len();
            let start = self.next.load(Ordering::Relaxed);
            for offset in 0..count {
                let at = (start + offset) % count;
                // Each listener polled registers the waker: a pending
                // accept wakes on any of them.
                if let Poll::Ready(accepted) = self.listeners[at].poll_accept(cx) {
                    self.next.store((at + 1) % count, Ordering::Relaxed);
                    return Poll::Ready(accepted);
                }
            }
            Poll::Pending
        })
    }
}

/// The test build's gauge of the tasks the loop's [`JoinSet`] holds: up by
/// one at each spawn, down by one at each task reaped (by the loop's
/// reaping arm or by the drain), observed by the unit tests through their
/// entry to `serve_loop`. `None` (what `serve_router` passes) counts
/// nothing.
#[cfg(test)]
struct Held(Option<Arc<std::sync::atomic::AtomicUsize>>);

#[cfg(test)]
impl Held {
    /// The gauge that counts nothing.
    fn none() -> Self {
        Self(None)
    }

    /// A task was spawned into the set.
    fn spawned(&self) {
        if let Some(count) = &self.0 {
            count.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// A task was reaped from the set.
    fn reaped(&self) {
        if let Some(count) = &self.0 {
            count.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// Outside a test build the gauge is nothing: no field, and its hooks do
/// nothing.
#[cfg(not(test))]
struct Held;

#[cfg(not(test))]
impl Held {
    /// The gauge, which is nothing outside a test build.
    fn none() -> Self {
        Self
    }

    /// Nothing outside a test build.
    fn spawned(&self) {}

    /// Nothing outside a test build.
    fn reaped(&self) {}
}

/// The bounds of [`ServeLimits::with_max_connections`]
/// (`local_transport`'s, the note's `SKYOAUTH_ADMIN_MAX_CONNECTIONS`).
const MAX_CONNECTIONS: RangeInclusive<usize> = 1..=1024;
/// The bounds of [`ServeLimits::with_max_requests`].
#[cfg(test)]
const MAX_REQUESTS: RangeInclusive<u32> = 1..=100_000;
/// The bounds of [`ServeLimits::with_lifetime`].
#[cfg(test)]
const LIFETIME: RangeInclusive<Duration> = Duration::from_millis(100)..=Duration::from_secs(3_600);
/// The bounds of [`ServeLimits::with_header_read_timeout`],
/// [`ServeLimits::with_handshake_timeout`],
/// [`ServeLimits::with_response_write_timeout`],
/// [`ServeLimits::with_drain_grace`] and
/// [`ServeLimits::with_body_read_timeout`].
#[cfg(test)]
const TIMEOUT: RangeInclusive<Duration> = Duration::from_millis(100)..=Duration::from_secs(60);
/// The bounds of [`ServeLimits::with_handshakes_per_source`].
#[cfg(test)]
const HANDSHAKES_PER_SOURCE: RangeInclusive<usize> = 1..=64;
/// The bounds of [`ServeLimits::with_requests_in_flight`] (at most the
/// connection limit's maximum).
const REQUESTS_IN_FLIGHT: RangeInclusive<usize> = 1..=1024;

/// The connection limits of the serve loop, each within its bounds; the
/// `Default` is the note's: 64 connections, 1000 requests a connection, a
/// lifetime of 300 s, a header read timeout, a handshake timeout, a
/// response write timeout, a drain grace and a body read timeout of 10 s
/// each, 4 handshakes in flight per source and 8 requests in flight. The
/// handshake sub-budget is derived from the connection limit
/// ([`ServeLimits::handshake_budget`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ServeLimits {
    max_connections: usize,
    max_requests: u32,
    lifetime: Duration,
    header_read_timeout: Duration,
    handshake_timeout: Duration,
    response_write_timeout: Duration,
    drain_grace: Duration,
    handshakes_per_source: usize,
    requests_in_flight: usize,
    body_read_timeout: Duration,
}

impl Default for ServeLimits {
    fn default() -> Self {
        Self {
            max_connections: 64,
            max_requests: 1_000,
            lifetime: Duration::from_secs(300),
            header_read_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(10),
            response_write_timeout: Duration::from_secs(10),
            drain_grace: Duration::from_secs(10),
            handshakes_per_source: 4,
            requests_in_flight: 8,
            body_read_timeout: Duration::from_secs(10),
        }
    }
}

/// A limit of [`ServeLimits`]. Only the connection limit
/// (`SKYOAUTH_ADMIN_MAX_CONNECTIONS`) and the in-flight cap (derived from
/// the pool) are set outside the unit tests; the other limits keep their
/// defaults there, and their setters are the tests' (`cfg(test)` only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServeLimit {
    MaxConnections,
    #[cfg(test)]
    MaxRequests,
    #[cfg(test)]
    Lifetime,
    #[cfg(test)]
    HeaderReadTimeout,
    #[cfg(test)]
    HandshakeTimeout,
    #[cfg(test)]
    ResponseWriteTimeout,
    #[cfg(test)]
    DrainGrace,
    #[cfg(test)]
    HandshakesPerSource,
    RequestsInFlight,
    #[cfg(test)]
    BodyReadTimeout,
}

/// A [`ServeLimits`] value outside its limit's bounds; it names the limit,
/// never the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OutOfBounds(pub(crate) ServeLimit);

impl fmt::Display for OutOfBounds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (limit, bounds) = match self.0 {
            ServeLimit::MaxConnections => ("the connection limit", "1 to 1024"),
            #[cfg(test)]
            ServeLimit::MaxRequests => ("the requests per connection", "1 to 100000"),
            #[cfg(test)]
            ServeLimit::Lifetime => ("the connection lifetime", "100 ms to 3600 s"),
            #[cfg(test)]
            ServeLimit::HeaderReadTimeout => ("the header read timeout", "100 ms to 60 s"),
            #[cfg(test)]
            ServeLimit::HandshakeTimeout => ("the handshake timeout", "100 ms to 60 s"),
            #[cfg(test)]
            ServeLimit::ResponseWriteTimeout => ("the response write timeout", "100 ms to 60 s"),
            #[cfg(test)]
            ServeLimit::DrainGrace => ("the drain grace", "100 ms to 60 s"),
            #[cfg(test)]
            ServeLimit::HandshakesPerSource => ("the handshakes per source", "1 to 64"),
            ServeLimit::RequestsInFlight => ("the requests in flight", "1 to 1024"),
            #[cfg(test)]
            ServeLimit::BodyReadTimeout => ("the body read timeout", "100 ms to 60 s"),
        };
        write!(f, "{limit} of the admin listener must be {bounds}")
    }
}

impl std::error::Error for OutOfBounds {}

/// `value` if `bounds` holds it, else the error naming `limit`.
fn within<T: PartialOrd>(
    value: T,
    bounds: &RangeInclusive<T>,
    limit: ServeLimit,
) -> Result<T, OutOfBounds> {
    if bounds.contains(&value) {
        Ok(value)
    } else {
        Err(OutOfBounds(limit))
    }
}

impl ServeLimits {
    /// Connections at once, handshakes included: 1 to 1024.
    pub(crate) fn with_max_connections(self, max: usize) -> Result<Self, OutOfBounds> {
        let max_connections = within(max, &MAX_CONNECTIONS, ServeLimit::MaxConnections)?;
        Ok(Self {
            max_connections,
            ..self
        })
    }

    #[cfg(test)]
    /// Requests a connection serves before it closes: 1 to 100000.
    pub(crate) fn with_max_requests(self, max: u32) -> Result<Self, OutOfBounds> {
        let max_requests = within(max, &MAX_REQUESTS, ServeLimit::MaxRequests)?;
        Ok(Self {
            max_requests,
            ..self
        })
    }

    #[cfg(test)]
    /// A connection's lifetime from the end of its handshake, after which
    /// it closes between requests: 100 ms to 3600 s.
    pub(crate) fn with_lifetime(self, lifetime: Duration) -> Result<Self, OutOfBounds> {
        let lifetime = within(lifetime, &LIFETIME, ServeLimit::Lifetime)?;
        Ok(Self { lifetime, ..self })
    }

    #[cfg(test)]
    /// `hyper`'s `header_read_timeout`: a request head, and an idle
    /// keep-alive, past it closes the connection: 100 ms to 60 s.
    pub(crate) fn with_header_read_timeout(self, timeout: Duration) -> Result<Self, OutOfBounds> {
        let header_read_timeout = within(timeout, &TIMEOUT, ServeLimit::HeaderReadTimeout)?;
        Ok(Self {
            header_read_timeout,
            ..self
        })
    }

    #[cfg(test)]
    /// The acceptor's handshake, past which the connection closes and its
    /// slot is freed: 100 ms to 60 s.
    pub(crate) fn with_handshake_timeout(self, timeout: Duration) -> Result<Self, OutOfBounds> {
        let handshake_timeout = within(timeout, &TIMEOUT, ServeLimit::HandshakeTimeout)?;
        Ok(Self {
            handshake_timeout,
            ..self
        })
    }

    #[cfg(test)]
    /// The bound of each write phase of a connection (see [`WriteBounded`]):
    /// from the first write after the stream was last flushed (a response
    /// the handler produced, `hyper`'s own error answer, the close) to the
    /// flush that hands its last byte to the transport, past which the
    /// connection is dropped and its slot freed: 100 ms to 60 s.
    pub(crate) fn with_response_write_timeout(
        self,
        timeout: Duration,
    ) -> Result<Self, OutOfBounds> {
        let response_write_timeout = within(timeout, &TIMEOUT, ServeLimit::ResponseWriteTimeout)?;
        Ok(Self {
            response_write_timeout,
            ..self
        })
    }

    #[cfg(test)]
    /// The drain's grace: how long requests in flight at the shutdown may
    /// take to be answered before the connections left are aborted: 100 ms
    /// to 60 s, and at most the longest D of the loop's deadlines (a longer
    /// grace is cut to it, [`ServeLimits::drain_grace`]).
    pub(crate) fn with_drain_grace(self, grace: Duration) -> Result<Self, OutOfBounds> {
        let drain_grace = within(grace, &TIMEOUT, ServeLimit::DrainGrace)?;
        Ok(Self {
            drain_grace,
            ..self
        })
    }

    #[cfg(test)]
    /// The per-source handshake cap: handshakes in flight at once from one
    /// source (see [`source_of`]), past which a new stream of the source is
    /// closed at once: 1 to 64.
    pub(crate) fn with_handshakes_per_source(self, max: usize) -> Result<Self, OutOfBounds> {
        let handshakes_per_source =
            within(max, &HANDSHAKES_PER_SOURCE, ServeLimit::HandshakesPerSource)?;
        Ok(Self {
            handshakes_per_source,
            ..self
        })
    }

    /// The in-flight request cap: requests in their router call at once,
    /// across all connections, past which a request is answered at once
    /// 503 `auth_unavailable` with `Retry-After: 1`: 1 to 1024.
    pub(crate) fn with_requests_in_flight(self, max: usize) -> Result<Self, OutOfBounds> {
        let requests_in_flight = within(max, &REQUESTS_IN_FLIGHT, ServeLimit::RequestsInFlight)?;
        Ok(Self {
            requests_in_flight,
            ..self
        })
    }

    #[cfg(test)]
    /// The bound of a request body's whole read (see [`BodyReadBounded`]):
    /// from the first time the body is polled to its end, past which the
    /// read fails, the request answers 400 `invalid_request` with
    /// `Connection: close` and its in-flight permit is freed: 100 ms to
    /// 60 s, as the other timeouts. The class's deadline D still bounds the
    /// whole request; a body read timeout above it is cut by D.
    pub(crate) fn with_body_read_timeout(self, timeout: Duration) -> Result<Self, OutOfBounds> {
        let body_read_timeout = within(timeout, &TIMEOUT, ServeLimit::BodyReadTimeout)?;
        Ok(Self {
            body_read_timeout,
            ..self
        })
    }

    /// The grace the drain waits under `deadlines`: the configured one, at
    /// most the longest D (no request in flight needs longer).
    fn drain_grace(&self, deadlines: &Deadlines) -> Duration {
        self.drain_grace.min(deadlines.longest())
    }

    /// The handshake sub-budget: handshakes in flight at once from all
    /// sources, `max(1, max_connections / 4)` (16 by default). Derived from
    /// the connection limit, not set on its own (the note's 7.3, pick), so
    /// it can never exceed it.
    fn handshake_budget(&self) -> usize {
        (self.max_connections / 4).max(1)
    }
}

/// A source of the per-source handshake cap: an IPv4 address, or the /64
/// prefix of an IPv6 one (its high 64 bits), so the addresses of one IPv6
/// host's /64 count as one source (the note's 7.3, ruled 2026-12-17).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Source {
    /// An IPv4 address, or an IPv4-mapped IPv6 one read as IPv4.
    V4(Ipv4Addr),
    /// The high 64 bits of any other IPv6 address.
    V6Prefix64(u64),
}

/// The source of a peer address for the per-source handshake cap: the
/// port ignored, an IPv4 address whole, an IPv4-mapped IPv6 address
/// (`::ffff:a.b.c.d`) read as the IPv4 address, and any other IPv6
/// address by its /64 prefix (an IPv4-compatible or NAT64 one included).
fn source_of(peer: SocketAddr) -> Source {
    match peer.ip().to_canonical() {
        IpAddr::V4(address) => Source::V4(address),
        IpAddr::V6(address) => {
            let [a, b, c, d, e, f, g, h, ..] = address.octets();
            Source::V6Prefix64(u64::from_be_bytes([a, b, c, d, e, f, g, h]))
        }
    }
}

/// The handshakes in flight by source: a count per source, taken in the
/// accept arm ([`HandshakeSources::enter`]) and given back when the
/// [`SourceHandshake`] it returned is dropped. A source is in the map only
/// while it has a handshake in flight.
#[derive(Clone)]
struct HandshakeSources {
    cap: usize,
    counts: Arc<Mutex<HashMap<Source, usize>>>,
}

impl HandshakeSources {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            counts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// One more handshake of `source`, or `None` when `cap` of its
    /// handshakes are already in flight.
    fn enter(&self, source: Source) -> Option<SourceHandshake> {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if counts.get(&source).copied().unwrap_or(0) >= self.cap {
            return None;
        }
        *counts.entry(source).or_insert(0) += 1;
        Some(SourceHandshake {
            counts: Arc::clone(&self.counts),
            source,
        })
    }

    /// The handshakes of `source` in flight, `None` when it has no entry.
    #[cfg(test)]
    fn count(&self, source: Source) -> Option<usize> {
        self.counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&source)
            .copied()
    }
}

/// One handshake's count of its source; dropping it gives the count back
/// and removes the source's entry at zero.
struct SourceHandshake {
    counts: Arc<Mutex<HashMap<Source, usize>>>,
    source: Source,
}

impl Drop for SourceHandshake {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.source) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.source);
            }
        }
    }
}

/// What a stream holds while its handshake runs: its source's count and a
/// permit of the handshake sub-budget, both given back when it is dropped
/// at the handshake's end (success, refusal, timeout or stop).
struct HandshakeTicket {
    _source: SourceHandshake,
    _budget: OwnedSemaphorePermit,
}

/// An admitted stream's connection slot, held until its task ends, and its
/// handshake ticket.
struct Admitted {
    slot: OwnedSemaphorePermit,
    handshake: HandshakeTicket,
}

/// The loop's admission caps: the connection slots, the per-source
/// handshake counts and the handshake sub-budget.
struct Admission {
    slots: Arc<Semaphore>,
    sources: HandshakeSources,
    budget: Arc<Semaphore>,
}

impl Admission {
    fn new(limits: &ServeLimits) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(limits.max_connections)),
            sources: HandshakeSources::new(limits.handshakes_per_source),
            budget: Arc::new(Semaphore::new(limits.handshake_budget())),
        }
    }

    /// A stream from `peer`'s slot and handshake ticket, taken in that
    /// order without waiting; `None` when one of them is not free (what
    /// was taken is given back at once, so the stream holds nothing).
    fn admit(&self, peer: SocketAddr) -> Option<Admitted> {
        let Ok(slot) = Arc::clone(&self.slots).try_acquire_owned() else {
            tracing::debug!("an admin connection over the limit was closed");
            return None;
        };
        let Some(source) = self.sources.enter(source_of(peer)) else {
            tracing::debug!("an admin connection over its source's handshake cap was closed");
            return None;
        };
        let Ok(budget) = Arc::clone(&self.budget).try_acquire_owned() else {
            tracing::debug!("an admin connection over the handshake sub-budget was closed");
            return None;
        };
        Some(Admitted {
            slot,
            handshake: HandshakeTicket {
                _source: source,
                _budget: budget,
            },
        })
    }
}

/// The route class of a request, which picks its deadline D and its answer
/// past it (see the module docs, "The request deadline D"). Each route is
/// registered with its class (`registered` in the module root), and a
/// request's class is that of the route the router matches
/// ([`route_class`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RouteClass {
    /// Every `GET`: one bounded read transaction.
    Read,
    /// Every write but the keyset version create and the approve: the
    /// bounded credential check (`authenticate`, before the body is read),
    /// then `run_write`.
    Write,
    /// The keyset version create: the bounded credential check
    /// (`authenticate`), the Stage A validation, then `run_write`.
    KeysetCreate,
    /// The approve: the bounded credential check (`authenticate`), the
    /// bounded approval reads (`read_approval`), the plan's parse (on
    /// Stage A for a keyset create), then `run_write`.
    Approve,
}

impl RouteClass {
    /// Every class, in the order of [`Deadlines`]' table.
    pub(crate) const ALL: [Self; 4] = [Self::Read, Self::Write, Self::KeysetCreate, Self::Approve];

    /// The class's phases: the pool acquisitions its handler makes one
    /// after the other, each opening a transaction bounded by the
    /// statement bound (read from the handlers, the S7 note's open item of
    /// 2(b)).
    pub(crate) const fn phases(self) -> u32 {
        match self {
            Self::Read => 1,
            Self::Write | Self::KeysetCreate => 2,
            Self::Approve => 3,
        }
    }

    /// Whether a 503 past D carries `Retry-After: 1`: a read's only (it
    /// writes nothing); a write's outcome is unknown.
    pub(crate) const fn retryable(self) -> bool {
        matches!(self, Self::Read)
    }

    /// The name logged when the class's deadline passes.
    const fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::KeysetCreate => "keyset_create",
            Self::Approve => "approve",
        }
    }
}

/// The request deadline D of each [`RouteClass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Deadlines([Duration; 4]);

impl Deadlines {
    /// The deadlines of the bounds `acquire_timeout` (the pool's) and
    /// `statement_bound` (the admin transactions'): for each class, its
    /// [`RouteClass::phases`] times both, plus
    /// [`DEADLINE_MARGIN`](super::DEADLINE_MARGIN) once
    /// ([`request_deadline`] of the multiplied bounds); saturating.
    pub(crate) fn derive(acquire_timeout: Duration, statement_bound: Duration) -> Self {
        Self(RouteClass::ALL.map(|class| {
            let phases = class.phases();
            request_deadline(
                acquire_timeout.saturating_mul(phases),
                statement_bound.saturating_mul(phases),
            )
        }))
    }

    /// The deadlines of the bounds `state` serves with: its pool's acquire
    /// timeout and its statement bound.
    pub(crate) fn of_state(state: &AdminState) -> Self {
        Self::derive(
            state.pool.options().get_acquire_timeout(),
            state.statement_timeout,
        )
    }

    /// D of `class`.
    pub(crate) fn of(&self, class: RouteClass) -> Duration {
        self.0[class as usize]
    }

    /// The longest D of the table: the drain's bound.
    pub(crate) fn longest(&self) -> Duration {
        self.0.into_iter().max().unwrap_or(Duration::ZERO)
    }

    /// Deadlines of a test's own, by class (the derived ones are at least
    /// [`DEADLINE_MARGIN`](super::DEADLINE_MARGIN) each).
    #[cfg(test)]
    pub(in crate::admin_http) fn fixed(by_class: [Duration; 4]) -> Self {
        Self(by_class)
    }
}

/// The answer to a request past its deadline: 503 `auth_unavailable`, with
/// `Retry-After: 1` for a read only (the error encoder's retryable 503; a
/// write's is the plain one), through the router's response layer
/// (`Cache-Control: no-store`, no `Allow`).
async fn past_deadline(class: Option<RouteClass>) -> Response {
    tracing::warn!(
        class = class.map_or("unrouted", RouteClass::name),
        "an admin request passed its deadline"
    );
    let refused = if class.is_some_and(RouteClass::retryable) {
        AdminHttpError::retry(ErrorCode::AuthUnavailable)
    } else {
        AdminHttpError::AUTH_UNAVAILABLE
    };
    response_headers(refused.into_response()).await
}

/// The answer to a request that finds the in-flight request cap full: 503
/// `auth_unavailable` with exactly one `Retry-After: 1` (the error
/// encoder's retryable 503), whatever its class, a write included (nothing
/// of it was started), through the router's response layer
/// (`Cache-Control: no-store`, no `Allow`); with `Connection: close` when
/// `close` (its body may not have been received whole, see
/// [`may_be_unreceived`]).
async fn in_flight_cap_full(close: bool) -> Response {
    let refused = AdminHttpError::retry(ErrorCode::AuthUnavailable);
    let mut response = response_headers(refused.into_response()).await;
    if close {
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

/// The largest declared body (its `Content-Length`, as the body's exact
/// size hint gives it) that a request answered unread by the full-cap 503
/// keeps its connection with: 8 KiB, sent with its head in practice.
const RECEIVED_BODY: u64 = 8 * 1024;

/// Whether `body`, answered unread, may still be partly on the wire: it is
/// not known to be empty, and its length is unknown (chunked) or above
/// [`RECEIVED_BODY`]. After the answer `hyper` drains a body it already
/// holds and keeps the connection, but closes the connection when the rest
/// is not there, with no `Connection: close` of its own; the answer then
/// carries it, so the client knows that answer is the connection's last
/// (the remote client reads the 503 before the close). What `hyper` has
/// buffered is not observable from the body, so the rule is the declared
/// length's: a body of at most 8 KiB still on the wire is closed by `hyper`
/// as before, without the field.
fn may_be_unreceived(body: &Body) -> bool {
    !body.is_end_stream()
        && body
            .size_hint()
            .exact()
            .is_none_or(|length| length > RECEIVED_BODY)
}

/// A request body whose whole read is bounded by the body read timeout
/// ([`ServeLimits::with_body_read_timeout`]): the bound starts the first
/// time the body is polled (when the handler starts to read it, not when
/// the head arrived) and covers the whole body, however its bytes trickle
/// in (not an idle bound per chunk). Past it every poll fails, so the
/// handler's read (`to_bytes` in `AdminWrite`, the one reader of an admin
/// body) fails and the router answers 400 `invalid_request` through its
/// error encoder; `timed_out` tells the connection's service, which adds
/// `Connection: close` to that answer. A body never polled (a `GET`'s, or
/// one past the full cap) starts no bound. Its end and size are the inner
/// body's.
struct BodyReadBounded<B> {
    body: B,
    timeout: Duration,
    deadline: Option<Pin<Box<Sleep>>>,
    timed_out: Arc<AtomicBool>,
    /// Set once the body has been read to its end.
    finished: Arc<AtomicBool>,
}

impl<B> BodyReadBounded<B> {
    fn new(
        body: B,
        timeout: Duration,
        timed_out: Arc<AtomicBool>,
        finished: Arc<AtomicBool>,
    ) -> Self {
        Self {
            body,
            timeout,
            deadline: None,
            timed_out,
            finished,
        }
    }
}

impl<B> HttpBody for BodyReadBounded<B>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        let timeout = this.timeout;
        let deadline = this
            .deadline
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
        // Checked first, so a steady trickle cannot outrun it; the poll
        // also registers the waker, so a stalled body fails at its bound.
        if deadline.as_mut().poll(cx).is_ready() {
            this.timed_out.store(true, Ordering::Relaxed);
            let late = io::Error::new(
                io::ErrorKind::TimedOut,
                "the request body was not read within its bound",
            );
            return Poll::Ready(Some(Err(late.into())));
        }
        let polled = Pin::new(&mut this.body).poll_frame(cx).map_err(Into::into);
        if matches!(polled, Poll::Ready(None))
            || (matches!(polled, Poll::Ready(Some(Ok(_)))) && this.body.is_end_stream())
        {
            this.finished.store(true, Ordering::Relaxed);
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// How often the refusals of a full in-flight cap are logged: one WARN with
/// their count per interval, never a line per request, so a flood of
/// requests cannot flood the log.
const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// The in-flight request cap all connections share: the permits and the
/// count of the requests refused for want of one, logged in aggregate.
struct InFlight {
    permits: Arc<Semaphore>,
    refused: AtomicU64,
    last_logged: Mutex<Option<tokio::time::Instant>>,
}

impl InFlight {
    fn new(permits: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(permits)),
            refused: AtomicU64::new(0),
            last_logged: Mutex::new(None),
        }
    }

    /// A permit, or `None` when the cap is full.
    fn try_acquire(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.permits).try_acquire_owned().ok()
    }

    /// Counts one refused request at `now`. The first one, and the first
    /// after [`REFUSAL_LOG_INTERVAL`] since the last line, gives the count
    /// of the refusals since that line (itself included) for one WARN; the
    /// others give `None` and log nothing.
    fn refusal(&self, now: tokio::time::Instant) -> Option<u64> {
        self.refused.fetch_add(1, Ordering::Relaxed);
        let mut last = self
            .last_logged
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if last.is_some_and(|at| now.saturating_duration_since(at) < REFUSAL_LOG_INTERVAL) {
            return None;
        }
        *last = Some(now);
        Some(self.refused.swap(0, Ordering::Relaxed))
    }
}

/// The service of one connection: the router, the connection's peer, the
/// deadlines, the in-flight request cap all connections share, the body
/// read timeout and the request count.
struct ConnectionService {
    router: Router,
    peer: AdminPeer,
    deadlines: Deadlines,
    in_flight: Arc<InFlight>,
    body_read_timeout: Duration,
    max_requests: u32,
    served: AtomicU32,
}

impl ConnectionService {
    /// Answers one request of the connection: the connection's peer in
    /// place of any the request holds, its body's read bounded
    /// ([`BodyReadBounded`]), a permit of the in-flight request cap (none
    /// free: the 503 of [`in_flight_cap_full`] at once, the router never
    /// called), the router under the request's deadline, and `Connection:
    /// close` on the connection's last request and on the router's answer
    /// to a body it did not read to its end (refused before or while
    /// reading, the body read bound included): the rest may never come, and
    /// `hyper` then closes the connection after that answer.
    async fn respond(&self, request: Request) -> Response {
        if request.version() != Version::HTTP_11 {
            return not_http_1_1().await;
        }
        let count = self
            .served
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let timed_out = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(request.body().is_end_stream()));
        let mut request = request.map(|body| {
            Body::new(BodyReadBounded::new(
                body,
                self.body_read_timeout,
                Arc::clone(&timed_out),
                Arc::clone(&finished),
            ))
        });
        // Overwritten, never kept: the connection's peer is the only one.
        request.extensions_mut().insert(self.peer.clone());
        let class = route_class(request.method(), request.uri().path());
        // Taken before the deadline starts, held for the router call.
        let mut response = match self.in_flight.try_acquire() {
            Some(_in_flight) => {
                let deadline =
                    class.map_or(self.deadlines.longest(), |class| self.deadlines.of(class));
                let router = TowerToHyperService::new(self.router.clone());
                let mut answer = match tokio::time::timeout(deadline, router.call(request)).await {
                    Ok(answered) => answered.unwrap_or_else(|never| match never {}),
                    Err(_elapsed) => past_deadline(class).await,
                };
                if !finished.load(Ordering::Relaxed) {
                    answer
                        .headers_mut()
                        .insert(header::CONNECTION, HeaderValue::from_static("close"));
                }
                answer
            }
            None => {
                if let Some(refused) = self.in_flight.refusal(tokio::time::Instant::now()) {
                    tracing::warn!(
                        refused,
                        "admin requests found the in-flight request cap full"
                    );
                }
                in_flight_cap_full(may_be_unreceived(request.body())).await
            }
        };
        if timed_out.load(Ordering::Relaxed) {
            tracing::debug!("an admin request body was not read within its bound");
            response
                .headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        if count >= self.max_requests {
            response
                .headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        response
    }
}

/// The answer to a request in another HTTP version than 1.1 (`hyper`'s
/// HTTP/1 parser also takes HTTP/1.0): 400 `invalid_request`, the closed
/// catalogue's malformed-request code (it has no 505), through the
/// router's response layer, with `Connection: close`, so the connection
/// closes after it. The router never sees the request. The answer is in
/// HTTP/1.0, the only other version the parser takes: to an HTTP/1.0
/// request asking for keep-alive, `hyper` would add `keep-alive` to an
/// HTTP/1.1 answer's `Connection` field (it still closes, on `close`).
async fn not_http_1_1() -> Response {
    tracing::debug!("an admin request in another HTTP version than 1.1 was refused");
    let mut response = response_headers(AdminHttpError::INVALID_REQUEST.into_response()).await;
    *response.version_mut() = Version::HTTP_10;
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
}

/// A connection's stream whose writes are bounded: a *write phase* opens at
/// the first write, flush or shutdown after the stream was last flushed (or
/// shut down), and must end, by a flush or a shutdown that completes, within
/// the response write timeout; past it every write, flush and shutdown
/// fails with `TimedOut`, so `hyper` drops the connection and its task ends,
/// freeing its slot. `hyper` flushes the stream only once its buffer is
/// written out, so a phase covers a whole response (head and body, the
/// router's bodies being in one piece), and a close is a phase of its own.
/// The request deadline ends when the handler answers; this bound takes
/// over from there, so a client that stops reading cannot hold the
/// connection, at its lifetime or the drain included. Reads are not
/// bounded here (`header_read_timeout` bounds the wait for a head).
struct WriteBounded<I> {
    io: I,
    timeout: Duration,
    phase: Option<Pin<Box<Sleep>>>,
}

impl<I> WriteBounded<I> {
    fn new(io: I, timeout: Duration) -> Self {
        Self {
            io,
            timeout,
            phase: None,
        }
    }
}

impl<I: AsyncWrite + Unpin> WriteBounded<I> {
    /// `operation` within the open phase, which it opens if none is;
    /// `ends_phase`: a completed flush or shutdown closes it.
    fn bounded<T>(
        &mut self,
        cx: &mut Context<'_>,
        ends_phase: bool,
        operation: impl FnOnce(Pin<&mut I>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let timed_out = || io::Error::new(io::ErrorKind::TimedOut, "the response write timed out");
        if let Some(phase) = self.phase.as_mut()
            && phase.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(Err(timed_out()));
        }
        let polled = operation(Pin::new(&mut self.io), cx);
        if polled.is_ready() && ends_phase {
            self.phase = None;
        } else if self.phase.is_none() {
            let mut phase = Box::pin(tokio::time::sleep(self.timeout));
            // Registers the waker, so a stalled phase wakes at its bound.
            if phase.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(timed_out()));
            }
            self.phase = Some(phase);
        }
        polled
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for WriteBounded<I> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for WriteBounded<I> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .bounded(cx, false, |io, cx| io.poll_write(cx, buf))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .bounded(cx, false, |io, cx| io.poll_write_vectored(cx, bufs))
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().bounded(cx, true, AsyncWrite::poll_flush)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().bounded(cx, true, AsyncWrite::poll_shutdown)
    }
}

/// Resolves once the loop is stopping (or has gone).
async fn stopping(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stopping| *stopping).await;
}

/// One connection's task: the handshake under its timeout, then the HTTP
/// connection until it closes, its lifetime, the request cap or the stop
/// closing it between requests. The admitted slot is freed when the task
/// ends, its handshake ticket when the handshake does (success, refusal,
/// timeout or stop).
async fn connection<A: Accepted>(
    handshake: impl Future<Output = Option<A>> + Send,
    admitted: Admitted,
    router: Router,
    in_flight: Arc<InFlight>,
    deadlines: Deadlines,
    limits: ServeLimits,
    mut stop: watch::Receiver<bool>,
) {
    let Admitted {
        slot: _slot,
        handshake: ticket,
    } = admitted;
    let accepted = tokio::select! {
        accepted = tokio::time::timeout(limits.handshake_timeout, handshake) => accepted,
        () = stopping(&mut stop) => return,
    };
    drop(ticket);
    let accepted = match accepted {
        Ok(Some(accepted)) => accepted,
        // The acceptor logged its refusal, with its reason class: one line
        // per refused handshake, never a second one here.
        Ok(None) => return,
        Err(_) => {
            tracing::debug!("an admin handshake timed out");
            return;
        }
    };
    let service = Arc::new(ConnectionService {
        router,
        peer: accepted.peer(),
        deadlines,
        in_flight,
        body_read_timeout: limits.body_read_timeout,
        max_requests: limits.max_requests,
        served: AtomicU32::new(0),
    });
    let io = TokioIo::new(WriteBounded::new(
        accepted.into_io(),
        limits.response_write_timeout,
    ));
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_read_timeout)
        .keep_alive(true)
        .max_buf_size(MAX_BUF_SIZE)
        .max_header_size(MAX_BUF_SIZE);
    let served = builder.serve_connection(
        io,
        service_fn(move |request: Request<Incoming>| {
            let service = Arc::clone(&service);
            async move { Ok::<_, Infallible>(service.respond(request.map(Body::new)).await) }
        }),
    );
    tokio::pin!(served);
    let lifetime = tokio::time::sleep(limits.lifetime);
    tokio::pin!(lifetime);
    let mut closing = false;
    loop {
        tokio::select! {
            ended = served.as_mut() => {
                if ended.is_err() {
                    tracing::debug!("an admin connection ended with an error");
                }
                return;
            }
            () = &mut lifetime, if !closing => {
                closing = true;
                served.as_mut().graceful_shutdown();
            }
            () = stopping(&mut stop), if !closing => {
                closing = true;
                served.as_mut().graceful_shutdown();
            }
        }
    }
}

/// Serves the admin router of `state` on `listeners`, all of them in one
/// loop with one set of caps, until `shutdown` resolves, then drains (see
/// the module docs). `handshake` is the
/// acceptor's: it turns an accepted TCP stream into an [`Accepted`]
/// connection, or `None` for a refused one, whose one DEBUG line (its
/// reason class) it has logged itself (the loop logs only a handshake past
/// its timeout); it is called only once the stream has a connection slot.
/// The deadlines are `state`'s
/// ([`Deadlines::of_state`]).
pub(crate) async fn serve<A, H, F>(
    listeners: Vec<TcpListener>,
    handshake: H,
    state: AdminState,
    limits: ServeLimits,
    shutdown: impl Future<Output = ()>,
) where
    A: Accepted,
    H: Fn(TcpStream) -> F,
    F: Future<Output = Option<A>> + Send + 'static,
{
    let deadlines = Deadlines::of_state(&state);
    let listeners = Listeners {
        listeners,
        next: AtomicUsize::new(0),
    };
    serve_loop(
        listeners,
        handshake,
        admin_router(state),
        deadlines,
        limits,
        shutdown,
        Held::none(),
    )
    .await;
}

/// [`serve`] of any router with `deadlines`, on one listener: the loop
/// (`serve_loop`) on `listener`. The unit tests' entry (`cfg(test)` only).
#[cfg(test)]
pub(in crate::admin_http) async fn serve_router<A, H, F>(
    listener: TcpListener,
    handshake: H,
    router: Router,
    deadlines: Deadlines,
    limits: ServeLimits,
    shutdown: impl Future<Output = ()>,
) where
    A: Accepted,
    H: Fn(TcpStream) -> F,
    F: Future<Output = Option<A>> + Send + 'static,
{
    serve_loop(
        listener,
        handshake,
        router,
        deadlines,
        limits,
        shutdown,
        Held::none(),
    )
    .await;
}

/// The loop itself, on any [`AcceptSource`]; `held` is the test build's
/// gauge of the tasks the `JoinSet` holds (nothing outside a test build).
async fn serve_loop<L, A, H, F>(
    listener: L,
    handshake: H,
    router: Router,
    deadlines: Deadlines,
    limits: ServeLimits,
    shutdown: impl Future<Output = ()>,
    held: Held,
) where
    L: AcceptSource,
    A: Accepted,
    H: Fn(TcpStream) -> F,
    F: Future<Output = Option<A>> + Send + 'static,
{
    let admission = Admission::new(&limits);
    let in_flight = Arc::new(InFlight::new(limits.requests_in_flight));
    let (stop, stopped) = watch::channel(false);
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            Some(ended) = connections.join_next() => joined(ended, &held),
            accepted = listener.accept() => match accepted {
                // The peer's address goes to the admission only: a ticket
                // keeps its source to give the count back, and no request
                // ever sees it.
                Ok((stream, peer)) => match admission.admit(peer) {
                    Some(admitted) => {
                        connections.spawn(connection(
                            handshake(stream),
                            admitted,
                            router.clone(),
                            Arc::clone(&in_flight),
                            deadlines,
                            limits,
                            stopped.clone(),
                        ));
                        held.spawned();
                    }
                    // Closed at once, holding nothing.
                    None => drop(stream),
                },
                Err(_) => {
                    tracing::debug!("the admin listener failed to accept");
                    // The backoff yields to the shutdown: one that resolves
                    // during it ends the loop at once.
                    tokio::select! {
                        biased;
                        () = &mut shutdown => break,
                        () = tokio::time::sleep(ACCEPT_BACKOFF) => {}
                    }
                }
            },
        }
    }
    drop(listener);
    stop.send_replace(true);
    let drained = tokio::time::timeout(limits.drain_grace(&deadlines), async {
        while let Some(ended) = connections.join_next().await {
            joined(ended, &held);
        }
    })
    .await;
    if drained.is_err() {
        tracing::warn!("admin connections still open after the drain's grace were aborted");
        connections.abort_all();
        while let Some(ended) = connections.join_next().await {
            joined(ended, &held);
        }
    }
}

/// One connection task joined from the loop's `JoinSet`, by the loop's
/// reaping arm or by the drain alike: the test build's gauge counts it out,
/// and a task that panicked is logged at WARN. A task aborted at the
/// drain's grace (cancelled) is not: the abort has its own line.
fn joined(ended: Result<(), JoinError>, held: &Held) {
    held.reaped();
    if ended.is_err_and(|err| err.is_panic()) {
        tracing::warn!("an admin connection task panicked");
    }
}

pub(in crate::admin_http) mod tls;

/// The stub acceptor of the tests (`cfg(test)` only) and their HTTP/1.1
/// client: real sockets, a handshake of one line naming the peer.
#[cfg(test)]
pub(in crate::admin_http) mod stub {
    use std::{
        collections::BTreeMap,
        net::{IpAddr, SocketAddr},
        pin::Pin,
        sync::Arc,
        time::Duration,
    };

    use axum::Router;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpSocket, TcpStream},
        sync::oneshot,
        task::JoinHandle,
    };

    use super::{Accepted, AdminPeer, Deadlines, ServeLimits, sealed, serve_router};

    /// A connection of the stub acceptor: the stream and the peer its
    /// handshake line named.
    pub(in crate::admin_http) struct Stub {
        stream: TcpStream,
        peer: AdminPeer,
    }

    impl sealed::Sealed for Stub {}

    impl Accepted for Stub {
        type Io = TcpStream;

        fn peer(&self) -> AdminPeer {
            self.peer.clone()
        }

        fn into_io(self) -> TcpStream {
            self.stream
        }
    }

    /// The handshake's future.
    pub(in crate::admin_http) type Handshaking = Pin<Box<dyn Future<Output = Option<Stub>> + Send>>;

    /// The stub's handshake: one line, up to `\n`, naming a peer of
    /// `peers`; a name not in it, or a line over 256 bytes, refuses the
    /// connection. Read byte by byte, so no HTTP byte is consumed.
    pub(in crate::admin_http) fn handshake(
        peers: BTreeMap<String, AdminPeer>,
    ) -> impl Fn(TcpStream) -> Handshaking + Clone {
        let peers = Arc::new(peers);
        move |mut stream: TcpStream| {
            let peers = Arc::clone(&peers);
            Box::pin(async move {
                let mut line = Vec::new();
                loop {
                    let byte = stream.read_u8().await.ok()?;
                    if byte == b'\n' {
                        break;
                    }
                    if line.len() == 256 {
                        return None;
                    }
                    line.push(byte);
                }
                let peer = peers.get(std::str::from_utf8(&line).ok()?)?.clone();
                Some(Stub { stream, peer })
            })
        }
    }

    /// A serve loop on `127.0.0.1:0`, run by a task.
    pub(in crate::admin_http) struct Served {
        pub(in crate::admin_http) addr: SocketAddr,
        stop: oneshot::Sender<()>,
        task: JoinHandle<()>,
    }

    impl Served {
        /// [`serve_router`] of `router` with the stub acceptor of `peers`.
        pub(in crate::admin_http) async fn spawn(
            router: Router,
            deadlines: Deadlines,
            limits: ServeLimits,
            peers: BTreeMap<String, AdminPeer>,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (stop, stopped) = oneshot::channel::<()>();
            let task = tokio::spawn(serve_router(
                listener,
                handshake(peers),
                router,
                deadlines,
                limits,
                async move {
                    let _ = stopped.await;
                },
            ));
            Self { addr, stop, task }
        }

        /// A loop run with a listener and a future of the caller's.
        pub(in crate::admin_http) fn of(
            addr: SocketAddr,
            stop: oneshot::Sender<()>,
            task: JoinHandle<()>,
        ) -> Self {
            Self { addr, stop, task }
        }

        /// Resolves the shutdown future: the loop's task, which ends once
        /// the drain does.
        pub(in crate::admin_http) fn shutdown(self) -> JoinHandle<()> {
            let _ = self.stop.send(());
            self.task
        }
    }

    /// One HTTP/1.1 answer: status, fields (names in lowercase) and body.
    #[derive(Debug)]
    pub(in crate::admin_http) struct Answer {
        pub(in crate::admin_http) status: u16,
        pub(in crate::admin_http) fields: Vec<(String, String)>,
        pub(in crate::admin_http) body: String,
    }

    impl Answer {
        /// The value of the field `name` (lowercase), if present.
        pub(in crate::admin_http) fn field(&self, name: &str) -> Option<&str> {
            self.fields
                .iter()
                .find(|(field, _)| field == name)
                .map(|(_, value)| value.as_str())
        }
    }

    /// An HTTP/1.1 client over one connection of the stub acceptor.
    pub(in crate::admin_http) struct Client {
        stream: TcpStream,
        buffered: Vec<u8>,
    }

    impl Client {
        /// A connection to `addr` whose handshake names `name`.
        pub(in crate::admin_http) async fn connect(addr: SocketAddr, name: &str) -> Self {
            let mut client = Self::open(addr).await;
            client.raw(format!("{name}\n").as_bytes()).await;
            client
        }

        /// A connection to `addr` from the local address `source` (its port
        /// the system's) whose handshake names `name`; `None` when `source`
        /// cannot be bound on this host.
        pub(in crate::admin_http) async fn connect_from(
            addr: SocketAddr,
            source: IpAddr,
            name: &str,
        ) -> Option<Self> {
            let socket = TcpSocket::new_v4().ok()?;
            socket.bind(SocketAddr::new(source, 0)).ok()?;
            let stream = socket.connect(addr).await.unwrap();
            stream.set_nodelay(true).unwrap();
            let mut client = Self {
                stream,
                buffered: Vec::new(),
            };
            client.raw(format!("{name}\n").as_bytes()).await;
            Some(client)
        }

        /// A connection to `addr` that has sent nothing.
        pub(in crate::admin_http) async fn open(addr: SocketAddr) -> Self {
            let stream = TcpStream::connect(addr).await.unwrap();
            Self::over(stream)
        }

        /// A client over `stream`, a connection of the caller's (to a
        /// test's own peer, say).
        pub(in crate::admin_http) fn over(stream: TcpStream) -> Self {
            stream.set_nodelay(true).unwrap();
            Self {
                stream,
                buffered: Vec::new(),
            }
        }

        /// Sends `bytes`; a write the server refused (the connection
        /// closed) is ignored.
        pub(in crate::admin_http) async fn raw(&mut self, bytes: &[u8]) {
            let _ = self.stream.write_all(bytes).await;
        }

        /// Sends one request, with `extra` lines (`Name: value`) and `body`
        /// as JSON.
        pub(in crate::admin_http) async fn send_with(
            &mut self,
            method: &str,
            target: &str,
            extra: &[&str],
            body: &str,
        ) {
            let mut head = format!(
                "{method} {target} HTTP/1.1\r\nHost: admin.test\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            );
            for line in extra {
                head.push_str(line);
                head.push_str("\r\n");
            }
            head.push_str("\r\n");
            head.push_str(body);
            self.raw(head.as_bytes()).await;
        }

        /// Sends one request with `body`.
        pub(in crate::admin_http) async fn send(&mut self, method: &str, target: &str, body: &str) {
            self.send_with(method, target, &[], body).await;
        }

        /// The next answer; panics if the connection closes first or none
        /// comes within 30 s.
        pub(in crate::admin_http) async fn answer(&mut self) -> Answer {
            tokio::time::timeout(Duration::from_secs(30), self.read_answer())
                .await
                .expect("an answer within 30 s")
                .expect("the connection closed before an answer")
        }

        /// The next answer, or `None` if the connection closes first.
        pub(in crate::admin_http) async fn try_answer(&mut self) -> Option<Answer> {
            self.read_answer().await
        }

        /// One request and its answer.
        pub(in crate::admin_http) async fn request(
            &mut self,
            method: &str,
            target: &str,
            body: &str,
        ) -> Answer {
            self.send(method, target, body).await;
            self.answer().await
        }

        async fn fill(&mut self) -> bool {
            let mut chunk = [0_u8; 4096];
            match self.stream.read(&mut chunk).await {
                Ok(0) | Err(_) => false,
                Ok(read) => {
                    self.buffered.extend_from_slice(&chunk[..read]);
                    true
                }
            }
        }

        /// Cancel-safe: the buffer is consumed only by [`Self::take_answer`],
        /// once a whole answer is in it, so a read dropped at its `await`
        /// (a caller's timeout) leaves every byte read so far for the next.
        async fn read_answer(&mut self) -> Option<Answer> {
            loop {
                if let Some(answer) = self.take_answer() {
                    return Some(answer);
                }
                if !self.fill().await {
                    let head = self.buffered.windows(4).any(|w| w == b"\r\n\r\n");
                    assert!(!head, "the connection closed inside a body");
                    return None;
                }
            }
        }

        /// The first answer of the buffer, head and body (its
        /// `Content-Length`, none meaning empty) taken together, if the
        /// buffer holds all of it; else nothing is taken.
        fn take_answer(&mut self) -> Option<Answer> {
            let end = self.buffered.windows(4).position(|w| w == b"\r\n\r\n")?;
            let head = String::from_utf8(self.buffered[..end].to_vec()).unwrap();
            let mut lines = head.split("\r\n");
            let status = lines.next().unwrap()[9..12].parse().unwrap();
            let fields: Vec<(String, String)> = lines
                .map(|line| {
                    let (name, value) = line.split_once(':').unwrap();
                    (name.to_ascii_lowercase(), value.trim().to_owned())
                })
                .collect();
            let length: usize = fields
                .iter()
                .find(|(name, _)| name == "content-length")
                .map_or(0, |(_, value)| value.parse().unwrap());
            let start = end + 4;
            if self.buffered.len() < start + length {
                return None;
            }
            let body = String::from_utf8(self.buffered[start..start + length].to_vec()).unwrap();
            self.buffered.drain(..start + length);
            Some(Answer {
                status,
                fields,
                body,
            })
        }

        /// The bytes the server sends before it closes the connection, if
        /// it closes it within `within`; `None` if it is still open then.
        pub(in crate::admin_http) async fn until_closed(
            &mut self,
            within: Duration,
        ) -> Option<Vec<u8>> {
            let closed = tokio::time::timeout(within, async { while self.fill().await {} }).await;
            closed.ok().map(|()| std::mem::take(&mut self.buffered))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, time::Instant};

    use axum::{
        extract::Path,
        http::Method,
        routing::{get, patch, post},
    };
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

    use super::stub::{Client, Served};
    use super::*;
    use crate::admin_http::test_support::with_admin_peer;
    use crate::admin_http::{
        AdminTimeouts, DEADLINE_MARGIN, DRY_RUN_KEYSET_VERSIONS, INSTANCE_APPROVE,
        INSTANCE_SECURITY_POLICY, KEYSET_VERSIONS, OPERATOR, OPERATOR_CREDENTIALS, OPERATORS,
        TENANT_APPROVE, TRUST_SOURCES, registered,
    };
    use crate::operation::SystemClock;
    use crate::persistence::{ACQUIRE_TIMEOUT_VAR, DATABASE_URL_VAR, DatabaseConfig, Purpose};
    use crate::trust::keyset::IN_TRANSACTION_WAIT;

    /// The fake acceptor's peer `identity` (unchecked: these tests reach
    /// no store).
    fn peer(identity: &str) -> AdminPeer {
        with_admin_peer(Request::new(Body::empty()), identity)
            .extensions()
            .get::<AdminPeer>()
            .cloned()
            .unwrap()
    }

    /// The stub acceptor's names `alpha` and `beta`, the peers `key-alpha`
    /// and `key-beta`.
    fn peers() -> BTreeMap<String, AdminPeer> {
        [("alpha", "key-alpha"), ("beta", "key-beta")]
            .into_iter()
            .map(|(name, identity)| (name.to_owned(), peer(identity)))
            .collect()
    }

    /// Sleeps for the sum of the path's numeric parameters, in
    /// milliseconds, then answers the request's peer identity.
    async fn slow(peer: AdminPeer, Path(parameters): Path<BTreeMap<String, String>>) -> String {
        let millis: u64 = parameters
            .values()
            .filter_map(|value| value.parse::<u64>().ok())
            .sum();
        tokio::time::sleep(Duration::from_millis(millis)).await;
        peer.public_identity().to_owned()
    }

    async fn who(peer: AdminPeer) -> String {
        peer.public_identity().to_owned()
    }

    /// A boxed handler future, so a handler with state can be named.
    type Answering = Pin<Box<dyn Future<Output = String> + Send>>;

    /// A handler that counts its calls in `calls`, then answers the peer's
    /// identity: called only once its extractors passed.
    fn counting(
        calls: &Arc<std::sync::atomic::AtomicUsize>,
    ) -> impl Fn(AdminPeer) -> Answering + Clone + Send + Sync + 'static {
        let calls = Arc::clone(calls);
        move |peer: AdminPeer| {
            calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { peer.public_identity().to_owned() })
        }
    }

    /// A request held in its handler until the test releases it: the
    /// handler signals `entered`, then waits for `release`; no sleep.
    #[derive(Clone, Default)]
    struct Hold {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    impl Hold {
        /// The holding handler.
        fn handler(&self) -> impl Fn(AdminPeer) -> Answering + Clone + Send + Sync + 'static {
            let hold = self.clone();
            move |peer: AdminPeer| {
                let hold = hold.clone();
                Box::pin(async move {
                    hold.entered.notify_one();
                    hold.release.notified().await;
                    peer.public_identity().to_owned()
                })
            }
        }

        /// Resolves once a request has entered the handler.
        async fn entered(&self) {
            tokio::time::timeout(Duration::from_secs(5), self.entered.notified())
                .await
                .expect("the held request enters its handler within 5 s");
        }

        /// Lets the held request answer.
        fn release(&self) {
            self.release.notify_one();
        }
    }

    /// The values of the `Retry-After` fields of `answer`, in order.
    fn retry_after(answer: &stub::Answer) -> Vec<&str> {
        answer
            .fields
            .iter()
            .filter(|(name, _)| name == "retry-after")
            .map(|(_, value)| value.as_str())
            .collect()
    }

    /// Never answers within a test.
    async fn stall() -> String {
        tokio::time::sleep(Duration::from_secs(30)).await;
        String::new()
    }

    /// An answer of as many KiB as the path's parameter names.
    async fn sized(Path(kib): Path<String>) -> String {
        "x".repeat(kib.parse::<usize>().unwrap_or(0) * 1024)
    }

    /// A router on real admin routes, one of each class, that answers the
    /// peer's identity, after the delay its path's numbers name.
    fn echo_router() -> Router {
        Router::new()
            .route(OPERATORS, get(who).post(who))
            .route(OPERATOR, get(slow).patch(slow))
            .route(KEYSET_VERSIONS, post(slow))
            .route(INSTANCE_APPROVE, post(slow))
            .route(INSTANCE_SECURITY_POLICY, patch(who))
    }

    /// Deadlines no test reaches unless it means to.
    fn long() -> Deadlines {
        Deadlines::fixed([Duration::from_secs(60); 4])
    }

    /// The default limits, but with a per-source handshake cap and an
    /// in-flight request cap at their maximum, which no test reaches unless
    /// it sets its own: every test client connects from the same loopback
    /// address (`the_limits_are_bounded` pins the defaults).
    fn limits() -> ServeLimits {
        ServeLimits::default()
            .with_handshakes_per_source(64)
            .and_then(|limits| limits.with_requests_in_flight(1_024))
            .unwrap()
    }

    /// A state on a pool that never connects (port 1).
    fn state(acquire: Duration) -> AdminState {
        let options = PgConnectOptions::new().host("127.0.0.1").port(1);
        let pool = PgPoolOptions::new()
            .acquire_timeout(acquire)
            .connect_lazy_with(options);
        AdminState::new(pool, Arc::new(SystemClock))
    }

    /// `route` with each parameter a segment of its own.
    fn filled(route: &str) -> String {
        route
            .split('/')
            .map(|segment| {
                if segment.starts_with('{') {
                    "x_1"
                } else {
                    segment
                }
            })
            .collect::<Vec<_>>()
            .join("/")
    }

    /// The first answer to `GET` of [`OPERATORS`] on a new connection named
    /// `name`, retried while connections are closed unanswered (a slot not
    /// yet freed), for at most 5 s.
    async fn first_answer(addr: std::net::SocketAddr, name: &str) -> stub::Answer {
        let start = Instant::now();
        loop {
            let mut client = Client::connect(addr, name).await;
            client.send("GET", OPERATORS, "").await;
            let attempt = tokio::time::timeout(Duration::from_secs(1), client.try_answer()).await;
            if let Ok(Some(answer)) = attempt {
                return answer;
            }
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "no slot was freed"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// The route registration the router is built from (`registered`, the
    /// one place a route and its class are given, so a route without a
    /// class does not compile) holds 131 routes, each method and path once,
    /// and every class has routes: 39 reads, 88 other writes (43 of them
    /// dry runs), the keyset version create and its dry run, and the two
    /// approves. Each route's filled path
    /// classifies as registered ([`route_class`], which reads the same
    /// registration); a path no route matches, a route's `HEAD` included,
    /// has no class; an empty middle segment is the route's (`matchit`
    /// routes it).
    #[test]
    fn the_registration_classes_every_route_once() {
        let mut routes: Vec<(String, String)> = registered()
            .into_iter()
            .map(|(method, route, _, _)| (method.to_string(), route.to_owned()))
            .collect();
        routes.sort();
        let mut once = routes.clone();
        once.dedup();
        assert_eq!(once, routes, "a route registered twice");
        assert_eq!(routes.len(), 131);
        let mut by_class: BTreeMap<&str, usize> = BTreeMap::new();
        for (method, route, class, _) in registered() {
            *by_class.entry(class.name()).or_default() += 1;
            assert_eq!(
                route_class(&method, &filled(route)),
                Some(class),
                "{method} {route}"
            );
        }
        assert_eq!(
            by_class,
            BTreeMap::from([
                ("approve", 2),
                ("keyset_create", 2),
                ("read", 39),
                ("write", 88)
            ])
        );
        for (method, target) in [
            (Method::HEAD, "/admin/v1/operators"),
            (Method::GET, "/admin/v1/operators/"),
            (Method::GET, "/admin/v1/operators/x/y"),
            (Method::GET, "/admin/v1/tenants/t/trust-sources/"),
            (Method::PUT, "/admin/v1/operators/x"),
            (Method::POST, "/admin/v1/operations/x/approve/"),
            (Method::GET, "/admin/v1/operations/x/approve"),
            (Method::GET, "/admin"),
            (Method::GET, "/admin/v1/instance-identity/"),
            (Method::POST, "/admin/v1/instance-identity"),
            (Method::PATCH, "/admin/v1/instance-identity"),
        ] {
            assert_eq!(route_class(&method, target), None, "{method} {target}");
        }
        assert_eq!(
            route_class(&Method::POST, "/admin/v1/tenants/t/operations/o/approve"),
            Some(RouteClass::Approve)
        );
        assert_eq!(
            route_class(&Method::POST, "/admin/v1/tenants/t/keysets/k/versions"),
            Some(RouteClass::KeysetCreate)
        );
        assert_eq!(
            route_class(&Method::PATCH, "/admin/v1/tenants/t/keysets/k/versions/v"),
            Some(RouteClass::Write)
        );
        assert_eq!(
            route_class(
                &Method::POST,
                "/admin/v1/dry-run/tenants/t/keysets/k/versions"
            ),
            Some(RouteClass::KeysetCreate)
        );
        assert_eq!(
            route_class(&Method::DELETE, "/admin/v1/dry-run/tenants/t/grants/g"),
            Some(RouteClass::Write)
        );
        assert_eq!(
            route_class(&Method::GET, "/admin/v1/dry-run/tenants/t/grants/g"),
            None
        );
        // An empty middle segment is the route's (`matchit` routes it).
        for (method, target, class) in [
            (
                Method::GET,
                "/admin/v1/tenants//trust-sources",
                RouteClass::Read,
            ),
            (
                Method::GET,
                "/admin/v1/operators//credentials",
                RouteClass::Read,
            ),
            (
                Method::POST,
                "/admin/v1/operations//approve",
                RouteClass::Approve,
            ),
            (
                Method::POST,
                "/admin/v1/tenants//keysets//versions",
                RouteClass::KeysetCreate,
            ),
        ] {
            assert_eq!(route_class(&method, target), Some(class), "{target}");
        }
    }

    /// Every `GET` route of the router is registered as a read, every other
    /// route as a write, but the keyset version create, its dry run and the
    /// two approves, which have classes of their own. Every write has the
    /// credential check before its write's transaction (the source check
    /// `the_pre_transaction_phases_are_the_tabled_ones` of
    /// `admin_http_private.rs` pins where those phases are called).
    #[test]
    fn each_route_has_the_class_of_its_phases() {
        let mut by_class: BTreeMap<&str, Vec<(String, String)>> = BTreeMap::new();
        for (method, route, class, _) in registered() {
            by_class
                .entry(class.name())
                .or_default()
                .push((method.to_string(), route.to_owned()));
        }
        let mut expected: BTreeMap<&str, Vec<(String, String)>> = BTreeMap::new();
        for (method, route, _, _) in registered() {
            let class = match (method.clone(), route) {
                (Method::GET, _) => RouteClass::Read,
                (Method::POST, KEYSET_VERSIONS | DRY_RUN_KEYSET_VERSIONS) => {
                    RouteClass::KeysetCreate
                }
                (Method::POST, INSTANCE_APPROVE | TENANT_APPROVE) => RouteClass::Approve,
                _ => RouteClass::Write,
            };
            expected
                .entry(class.name())
                .or_default()
                .push((method.to_string(), route.to_owned()));
        }
        for routes in by_class.values_mut().chain(expected.values_mut()) {
            routes.sort();
        }
        assert_eq!(by_class, expected);
        assert_eq!(
            expected["keyset_create"],
            [
                ("POST".to_owned(), DRY_RUN_KEYSET_VERSIONS.to_owned()),
                ("POST".to_owned(), KEYSET_VERSIONS.to_owned()),
            ]
        );
        assert_eq!(expected["approve"].len(), 2);
        for (method, route, _, _) in registered() {
            let class = route_class(&method, &filled(route)).unwrap();
            assert_eq!(class == RouteClass::Read, method == Method::GET, "{route}");
        }
    }

    /// The classifier matches what the router matches: for every route, its
    /// path with each parameter filled, with each one empty, with a
    /// trailing slash and with a doubled slash, under each method, a router
    /// of the same routes answers the request exactly when [`route_class`]
    /// names a class, and that route's registered class.
    #[tokio::test]
    async fn the_classifier_matches_as_the_router_does() {
        use axum::routing::{MethodFilter, on};
        use tower::ServiceExt as _;

        let probe =
            registered()
                .into_iter()
                .fold(Router::new(), |router, (method, route, _, _)| {
                    let filter = MethodFilter::try_from(method.clone()).unwrap();
                    let label = format!("{method} {route}");
                    let hit = move || {
                        let label = label.clone();
                        async move { label }
                    };
                    router.route(route, on(filter, hit))
                });
        let mut targets = Vec::new();
        for (_, route, _, _) in registered() {
            let segments: Vec<&str> = route.split('/').collect();
            targets.push(filled(route));
            targets.push(format!("{}/", filled(route)));
            targets.push(filled(route).replacen("/admin/", "/admin//", 1));
            for (at, segment) in segments.iter().enumerate() {
                if segment.starts_with('{') {
                    let mut with_empty = segments.clone();
                    with_empty[at] = "";
                    targets.push(filled(&with_empty.join("/")));
                }
            }
        }
        let mut routed = 0;
        for target in &targets {
            for method in [
                Method::GET,
                Method::POST,
                Method::PATCH,
                Method::PUT,
                Method::DELETE,
            ] {
                let request = axum::http::Request::builder()
                    .method(method.clone())
                    .uri(target.as_str())
                    .body(Body::empty())
                    .unwrap();
                let response = probe.clone().oneshot(request).await.unwrap();
                let class = route_class(&method, target);
                if response.status().is_success() {
                    routed += 1;
                    let body = axum::body::to_bytes(response.into_body(), 1024)
                        .await
                        .unwrap();
                    let body = String::from_utf8(body.to_vec()).unwrap();
                    let (_, route) = body.split_once(' ').unwrap();
                    let expected = registered()
                        .into_iter()
                        .find(|(m, r, _, _)| *m == method && *r == route)
                        .map(|(_, _, class, _)| class);
                    assert_eq!(class, expected, "{method} {target}");
                } else {
                    assert_eq!(class, None, "{method} {target}");
                }
            }
        }
        assert!(routed > 32, "{routed}");
    }

    /// The pool's acquire timeout as `DatabaseConfig` parses
    /// `SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS` (`""`: its default).
    fn acquire_timeout(secs: &str) -> Duration {
        DatabaseConfig::from_lookup(DATABASE_URL_VAR, Purpose::Runtime, |var| match var {
            DATABASE_URL_VAR => Some("postgres://localhost/skyoauth".to_owned()),
            ACQUIRE_TIMEOUT_VAR => Some(secs.to_owned()),
            _ => None,
        })
        .unwrap()
        .acquire_timeout()
    }

    /// The statement bound as `AdminTimeouts` parses `vars`.
    fn statement_bound(vars: &[(&str, &str)]) -> Duration {
        AdminTimeouts::from_lookup(|name| {
            vars.iter()
                .find(|(var, _)| *var == name)
                .map(|(_, value)| (*value).into())
        })
        .unwrap()
        .statement_timeout()
    }

    /// Each class's D is its phases times the acquire timeout and the
    /// statement bound, plus the margin once: at least the sum of its
    /// phases' bounds under non-default bounds, 50, 90, 90 and 130 s by
    /// default, and bounded at the bounds' maximum (610, 1210, 1210 and
    /// 1810 s). The phases are the routes' (read: 1; write, keyset
    /// create: 2; approve: 3), and the margin holds the in-transaction
    /// permit wait.
    #[test]
    fn each_class_budgets_its_phases() {
        let phases: Vec<u32> = RouteClass::ALL.map(RouteClass::phases).to_vec();
        assert_eq!(phases, [1, 2, 2, 3]);
        assert!(IN_TRANSACTION_WAIT < DEADLINE_MARGIN);
        for (acquire, statement) in [(7_000, 13_000), (1, 1), (300_000, 1), (1_000, 300_000)] {
            let (acquire, statement) = (
                Duration::from_millis(acquire),
                Duration::from_millis(statement),
            );
            let deadlines = Deadlines::derive(acquire, statement);
            for class in RouteClass::ALL {
                let phase_bounds = (acquire + statement) * class.phases();
                let deadline = deadlines.of(class);
                assert!(deadline >= phase_bounds + DEADLINE_MARGIN, "{class:?}");
                assert_eq!(deadline, phase_bounds + DEADLINE_MARGIN, "{class:?}");
            }
            assert_eq!(deadlines.longest(), deadlines.of(RouteClass::Approve));
        }
        let by_default = Deadlines::derive(acquire_timeout(""), statement_bound(&[]));
        let at_maximum = Deadlines::derive(
            acquire_timeout("300"),
            statement_bound(&[("SKYOAUTH_ADMIN_STATEMENT_TIMEOUT_MS", "300000")]),
        );
        for (class, default, maximum) in [
            (RouteClass::Read, 50, 610),
            (RouteClass::Write, 90, 1_210),
            (RouteClass::KeysetCreate, 90, 1_210),
            (RouteClass::Approve, 130, 1_810),
        ] {
            assert_eq!(by_default.of(class), Duration::from_secs(default));
            assert_eq!(at_maximum.of(class), Duration::from_secs(maximum));
        }
        assert_eq!(
            Deadlines::derive(Duration::MAX, Duration::MAX).longest(),
            Duration::MAX
        );
    }

    /// The deadlines follow the state's bounds: the statement bound
    /// (`SKYOAUTH_ADMIN_STATEMENT_TIMEOUT_MS`) and the pool's acquire
    /// timeout move every class's D by their phases; the lock bound
    /// (`SKYOAUTH_ADMIN_LOCK_TIMEOUT_MS`), at most the statement bound, is
    /// inside it and moves none.
    #[tokio::test]
    async fn the_configured_bounds_move_the_deadlines() {
        let parsed = |vars: &[(&str, &str)]| {
            AdminTimeouts::from_lookup(|name| {
                vars.iter()
                    .find(|(var, _)| *var == name)
                    .map(|(_, value)| (*value).into())
            })
            .unwrap()
        };
        let of = |acquire: u64, vars: &[(&str, &str)]| {
            Deadlines::of_state(&state(Duration::from_secs(acquire)).with_timeouts(parsed(vars)))
        };
        let base = of(10, &[]);
        assert_eq!(
            base,
            Deadlines::derive(Duration::from_secs(10), Duration::from_secs(30))
        );
        let statement = of(10, &[("SKYOAUTH_ADMIN_STATEMENT_TIMEOUT_MS", "45000")]);
        let acquire = of(25, &[]);
        let lock = of(10, &[("SKYOAUTH_ADMIN_LOCK_TIMEOUT_MS", "20000")]);
        for class in RouteClass::ALL {
            let moved = Duration::from_secs(15) * class.phases();
            assert_eq!(statement.of(class), base.of(class) + moved, "{class:?}");
            assert_eq!(acquire.of(class), base.of(class) + moved, "{class:?}");
            assert_eq!(lock.of(class), base.of(class), "{class:?}");
        }
    }

    /// Each limit is taken within its bounds and refused outside them,
    /// naming the limit only.
    #[test]
    fn the_limits_are_bounded() {
        let limits = ServeLimits::default();
        assert_eq!(
            limits,
            ServeLimits {
                max_connections: 64,
                max_requests: 1_000,
                lifetime: Duration::from_secs(300),
                header_read_timeout: Duration::from_secs(10),
                handshake_timeout: Duration::from_secs(10),
                response_write_timeout: Duration::from_secs(10),
                drain_grace: Duration::from_secs(10),
                handshakes_per_source: 4,
                requests_in_flight: 8,
                body_read_timeout: Duration::from_secs(10),
            }
        );
        assert_eq!(limits.handshake_budget(), 16);
        let ms = Duration::from_millis;
        for (ok, limit) in [
            (limits.with_max_connections(1), None),
            (limits.with_max_connections(1_024), None),
            (
                limits.with_max_connections(0),
                Some(ServeLimit::MaxConnections),
            ),
            (
                limits.with_max_connections(1_025),
                Some(ServeLimit::MaxConnections),
            ),
            (limits.with_max_requests(1), None),
            (limits.with_max_requests(100_000), None),
            (limits.with_max_requests(0), Some(ServeLimit::MaxRequests)),
            (
                limits.with_max_requests(100_001),
                Some(ServeLimit::MaxRequests),
            ),
            (limits.with_lifetime(ms(100)), None),
            (limits.with_lifetime(ms(3_600_000)), None),
            (limits.with_lifetime(ms(99)), Some(ServeLimit::Lifetime)),
            (
                limits.with_lifetime(ms(3_600_001)),
                Some(ServeLimit::Lifetime),
            ),
            (limits.with_header_read_timeout(ms(100)), None),
            (limits.with_header_read_timeout(ms(60_000)), None),
            (
                limits.with_header_read_timeout(ms(99)),
                Some(ServeLimit::HeaderReadTimeout),
            ),
            (
                limits.with_header_read_timeout(ms(60_001)),
                Some(ServeLimit::HeaderReadTimeout),
            ),
            (limits.with_handshake_timeout(ms(100)), None),
            (limits.with_handshake_timeout(ms(60_000)), None),
            (
                limits.with_handshake_timeout(ms(99)),
                Some(ServeLimit::HandshakeTimeout),
            ),
            (
                limits.with_handshake_timeout(Duration::ZERO),
                Some(ServeLimit::HandshakeTimeout),
            ),
            (limits.with_response_write_timeout(ms(100)), None),
            (limits.with_response_write_timeout(ms(60_000)), None),
            (
                limits.with_response_write_timeout(ms(99)),
                Some(ServeLimit::ResponseWriteTimeout),
            ),
            (
                limits.with_response_write_timeout(ms(60_001)),
                Some(ServeLimit::ResponseWriteTimeout),
            ),
            (limits.with_drain_grace(ms(100)), None),
            (limits.with_drain_grace(ms(60_000)), None),
            (
                limits.with_drain_grace(ms(99)),
                Some(ServeLimit::DrainGrace),
            ),
            (
                limits.with_drain_grace(ms(60_001)),
                Some(ServeLimit::DrainGrace),
            ),
            (limits.with_handshakes_per_source(1), None),
            (limits.with_handshakes_per_source(64), None),
            (
                limits.with_handshakes_per_source(0),
                Some(ServeLimit::HandshakesPerSource),
            ),
            (
                limits.with_handshakes_per_source(65),
                Some(ServeLimit::HandshakesPerSource),
            ),
            (limits.with_requests_in_flight(1), None),
            (limits.with_requests_in_flight(1_024), None),
            (
                limits.with_requests_in_flight(0),
                Some(ServeLimit::RequestsInFlight),
            ),
            (
                limits.with_requests_in_flight(1_025),
                Some(ServeLimit::RequestsInFlight),
            ),
            (limits.with_body_read_timeout(ms(100)), None),
            (limits.with_body_read_timeout(ms(60_000)), None),
            (
                limits.with_body_read_timeout(ms(99)),
                Some(ServeLimit::BodyReadTimeout),
            ),
            (
                limits.with_body_read_timeout(ms(60_001)),
                Some(ServeLimit::BodyReadTimeout),
            ),
        ] {
            assert_eq!(ok.err().map(|OutOfBounds(limit)| limit), limit);
        }
        let set = limits
            .with_max_connections(3)
            .and_then(|limits| limits.with_max_requests(4))
            .and_then(|limits| limits.with_lifetime(ms(500)))
            .and_then(|limits| limits.with_header_read_timeout(ms(600)))
            .and_then(|limits| limits.with_handshake_timeout(ms(700)))
            .and_then(|limits| limits.with_response_write_timeout(ms(800)))
            .and_then(|limits| limits.with_drain_grace(ms(900)))
            .and_then(|limits| limits.with_handshakes_per_source(5))
            .and_then(|limits| limits.with_requests_in_flight(6))
            .and_then(|limits| limits.with_body_read_timeout(ms(1_100)))
            .unwrap();
        assert_eq!(
            (
                set.max_connections,
                set.max_requests,
                set.lifetime,
                set.header_read_timeout,
                set.handshake_timeout,
                set.response_write_timeout,
                set.drain_grace,
                set.handshakes_per_source,
                set.requests_in_flight,
                set.body_read_timeout,
            ),
            (
                3,
                4,
                ms(500),
                ms(600),
                ms(700),
                ms(800),
                ms(900),
                5,
                6,
                ms(1_100)
            )
        );
        // The handshake sub-budget is a quarter of the connection limit,
        // at least 1.
        for (connections, budget) in [
            (1, 1),
            (3, 1),
            (4, 1),
            (7, 1),
            (8, 2),
            (64, 16),
            (1_024, 256),
        ] {
            let limits = ServeLimits::default()
                .with_max_connections(connections)
                .unwrap();
            assert_eq!(limits.handshake_budget(), budget, "{connections}");
        }
        // The drain waits its grace, at most the longest D.
        let deadlines = Deadlines::fixed([ms(300), ms(400), ms(500), ms(600)]);
        assert_eq!(set.drain_grace(&long()), ms(900));
        assert_eq!(set.drain_grace(&deadlines), ms(600));
        assert_eq!(
            ServeLimits::default().drain_grace(&Deadlines::derive(
                Duration::from_secs(10),
                Duration::from_secs(30)
            )),
            Duration::from_secs(10)
        );
        assert_eq!(
            OutOfBounds(ServeLimit::MaxConnections).to_string(),
            "the connection limit of the admin listener must be 1 to 1024"
        );
        assert_eq!(
            OutOfBounds(ServeLimit::HandshakesPerSource).to_string(),
            "the handshakes per source of the admin listener must be 1 to 64"
        );
        assert_eq!(
            OutOfBounds(ServeLimit::RequestsInFlight).to_string(),
            "the requests in flight of the admin listener must be 1 to 1024"
        );
        assert_eq!(
            OutOfBounds(ServeLimit::BodyReadTimeout).to_string(),
            "the body read timeout of the admin listener must be 100 ms to 60 s"
        );
        for limit in [
            ServeLimit::MaxRequests,
            ServeLimit::Lifetime,
            ServeLimit::HeaderReadTimeout,
            ServeLimit::HandshakeTimeout,
            ServeLimit::ResponseWriteTimeout,
            ServeLimit::DrainGrace,
            ServeLimit::HandshakesPerSource,
            ServeLimit::RequestsInFlight,
            ServeLimit::BodyReadTimeout,
        ] {
            assert!(
                OutOfBounds(limit)
                    .to_string()
                    .contains("of the admin listener must be")
            );
        }
    }

    /// Requests on two keep-alive connections with different peers,
    /// interleaved, each answer as their own connection's peer; a header
    /// naming another peer changes nothing.
    #[tokio::test]
    async fn each_connection_answers_as_its_own_peer() {
        let served = Served::spawn(echo_router(), long(), limits(), peers()).await;
        let mut alpha = Client::connect(served.addr, "alpha").await;
        let mut beta = Client::connect(served.addr, "beta").await;
        for _ in 0..3 {
            for (client, identity, other) in [
                (&mut alpha, "key-alpha", "key-beta"),
                (&mut beta, "key-beta", "key-alpha"),
            ] {
                client
                    .send_with(
                        "GET",
                        OPERATORS,
                        &[
                            &format!("X-Client-Cert: {other}"),
                            &format!("X-Forwarded-Client-Cert: {other}"),
                            &format!("Authorization: Bearer {other}"),
                        ],
                        "",
                    )
                    .await;
                let answer = client.answer().await;
                assert_eq!((answer.status, answer.body.as_str()), (200, identity));
                assert_eq!(answer.field("connection"), None);
            }
        }
        served.shutdown().await.unwrap();
    }

    /// The connection's peer replaces one a request already holds: the
    /// request's own extensions cannot set it.
    #[tokio::test]
    async fn the_connections_peer_replaces_the_requests() {
        let service = ConnectionService {
            router: echo_router(),
            peer: peer("key-alpha"),
            deadlines: long(),
            in_flight: Arc::new(InFlight::new(1)),
            body_read_timeout: Duration::from_secs(10),
            max_requests: 10,
            served: AtomicU32::new(0),
        };
        let mut request = axum::http::Request::builder()
            .uri(OPERATORS)
            .header("x-client-cert", "key-beta")
            .body(Body::empty())
            .unwrap();
        request.extensions_mut().insert(peer("key-beta"));
        let response = service.respond(request).await;
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(body, "key-alpha");
    }

    /// With a limit of two connections, a third is closed at once, unanswered,
    /// and once one of the two closes a new one is served. (The two are
    /// opened one after the other: the limit's handshake sub-budget is 1.)
    #[tokio::test]
    async fn connections_over_the_limit_are_closed_at_once() {
        let limits = limits().with_max_connections(2).unwrap();
        let served = Served::spawn(echo_router(), long(), limits, peers()).await;
        let mut first = Client::connect(served.addr, "alpha").await;
        assert_eq!(first.request("GET", OPERATORS, "").await.status, 200);
        let mut second = Client::connect(served.addr, "beta").await;
        assert_eq!(second.request("GET", OPERATORS, "").await.status, 200);
        let mut third = Client::connect(served.addr, "alpha").await;
        third.send("GET", OPERATORS, "").await;
        assert_eq!(
            third.until_closed(Duration::from_secs(2)).await,
            Some(Vec::new()),
            "the third connection is closed, unanswered"
        );
        // Both first connections are still served.
        assert_eq!(second.request("GET", OPERATORS, "").await.body, "key-beta");
        drop(first);
        assert_eq!(first_answer(served.addr, "alpha").await.body, "key-alpha");
        served.shutdown().await.unwrap();
    }

    /// A handshake that does not finish within its timeout closes the
    /// connection and frees its slot, with the loop's one DEBUG line; one
    /// that names no peer is refused, and its line is the acceptor's (the
    /// stub's: none), never the loop's.
    #[tokio::test]
    async fn a_stalled_handshake_closes_at_its_bound() {
        let capture = crate::audit_sink::test_logs::Capture::start();
        let limits = limits()
            .with_max_connections(1)
            .and_then(|limits| limits.with_handshake_timeout(Duration::from_millis(300)))
            .unwrap();
        let served = Served::spawn(echo_router(), long(), limits, peers()).await;
        let mut stalled = Client::open(served.addr).await;
        let start = Instant::now();
        let mut refused = Client::connect(served.addr, "alpha").await;
        assert_eq!(
            refused.until_closed(Duration::from_millis(250)).await,
            Some(Vec::new()),
            "the one slot is the stalled handshake's"
        );
        assert_eq!(
            stalled.until_closed(Duration::from_secs(2)).await,
            Some(Vec::new())
        );
        assert!(start.elapsed() >= Duration::from_millis(250));
        let mut unknown = Client::connect(served.addr, "gamma").await;
        assert_eq!(
            unknown.until_closed(Duration::from_secs(2)).await,
            Some(Vec::new())
        );
        assert_eq!(first_answer(served.addr, "alpha").await.status, 200);
        served.shutdown().await.unwrap();
        let logs = capture.logs();
        let handshakes: Vec<&str> = logs
            .lines()
            .filter(|line| {
                line.contains("an admin handshake") || line.contains("an admin TLS handshake")
            })
            .collect();
        assert_eq!(
            handshakes.len(),
            1,
            "the stalled handshake's line only: {logs}"
        );
        assert!(handshakes[0].contains("DEBUG"), "{logs}");
        assert!(
            handshakes[0].contains("an admin handshake timed out"),
            "{logs}"
        );
    }

    /// `header_read_timeout` closes a connection whose head does not
    /// arrive in time (a slow head) and an idle keep-alive one, but never
    /// a request whose handler takes longer.
    #[tokio::test]
    async fn the_header_read_timeout_closes_slow_heads_and_idle_connections() {
        let bound = Duration::from_millis(500);
        let limits = limits().with_header_read_timeout(bound).unwrap();
        let served = Served::spawn(echo_router(), long(), limits, peers()).await;

        let mut slow_head = Client::connect(served.addr, "alpha").await;
        slow_head
            .raw(b"GET /admin/v1/operators HTTP/1.1\r\nHost: admin.test\r\n")
            .await;
        let start = Instant::now();
        assert!(
            slow_head
                .until_closed(Duration::from_secs(3))
                .await
                .is_some(),
            "a slow head closes the connection"
        );
        let elapsed = start.elapsed();
        assert!(elapsed >= bound && elapsed < bound * 4, "{elapsed:?}");

        let mut idle = Client::connect(served.addr, "alpha").await;
        assert_eq!(idle.request("GET", OPERATORS, "").await.status, 200);
        let start = Instant::now();
        assert_eq!(
            idle.until_closed(Duration::from_secs(3)).await,
            Some(Vec::new()),
            "an idle keep-alive connection closes"
        );
        let elapsed = start.elapsed();
        assert!(elapsed >= bound - Duration::from_millis(50), "{elapsed:?}");

        let mut slow_handler = Client::connect(served.addr, "beta").await;
        let answer = slow_handler
            .request("GET", "/admin/v1/operators/1500", "")
            .await;
        assert_eq!((answer.status, answer.body.as_str()), (200, "key-beta"));
        served.shutdown().await.unwrap();
    }

    /// The last request a connection may serve is answered, then the
    /// connection closes: its answer carries `Connection: close`, a slow
    /// one included; the ones before keep the connection open.
    #[tokio::test]
    async fn the_request_cap_closes_after_the_last_answer() {
        let limits = limits().with_max_requests(3).unwrap();
        let served = Served::spawn(echo_router(), long(), limits, peers()).await;
        let mut client = Client::connect(served.addr, "alpha").await;
        for _ in 0..2 {
            let answer = client.request("GET", OPERATORS, "").await;
            assert_eq!((answer.status, answer.field("connection")), (200, None));
        }
        let answer = client.request("GET", "/admin/v1/operators/700", "").await;
        assert_eq!(answer.status, 200);
        assert_eq!(answer.body, "key-alpha");
        assert_eq!(answer.field("connection"), Some("close"));
        assert_eq!(
            client.until_closed(Duration::from_secs(2)).await,
            Some(Vec::new())
        );
        served.shutdown().await.unwrap();
    }

    /// At its lifetime an idle connection closes at once and one with a
    /// request in flight answers it, with `Connection: close`, and then
    /// closes: the lifetime never cuts a request.
    #[tokio::test]
    async fn the_lifetime_closes_between_requests() {
        let lifetime = Duration::from_millis(600);
        let limits = limits().with_lifetime(lifetime).unwrap();
        let served = Served::spawn(echo_router(), long(), limits, peers()).await;
        let start = Instant::now();
        let mut idle = Client::connect(served.addr, "alpha").await;
        let mut busy = Client::connect(served.addr, "beta").await;
        assert_eq!(idle.request("GET", OPERATORS, "").await.status, 200);
        busy.send("GET", "/admin/v1/operators/1500", "").await;
        assert_eq!(
            idle.until_closed(Duration::from_secs(3)).await,
            Some(Vec::new())
        );
        let closed = start.elapsed();
        assert!(
            closed >= lifetime && closed < Duration::from_millis(1_400),
            "{closed:?}"
        );
        let answer = busy.answer().await;
        assert_eq!((answer.status, answer.body.as_str()), (200, "key-beta"));
        assert_eq!(answer.field("connection"), Some("close"));
        assert!(start.elapsed() >= Duration::from_millis(1_500));
        assert_eq!(
            busy.until_closed(Duration::from_secs(2)).await,
            Some(Vec::new())
        );
        served.shutdown().await.unwrap();
    }

    /// A connection that has sent no HTTP byte is idle to the drain: on
    /// shutdown it closes at once, with no byte, and so does one still in
    /// its handshake (no byte at all), long before the header read
    /// timeout, the handshake timeout or the grace (all 5 s here); the
    /// drain ends with them.
    #[tokio::test]
    async fn a_connection_that_sent_no_request_closes_at_once_on_stop() {
        let bound = Duration::from_secs(5);
        let limits = limits()
            .with_header_read_timeout(bound)
            .and_then(|limits| limits.with_handshake_timeout(bound))
            .and_then(|limits| limits.with_drain_grace(bound))
            .unwrap();
        let served = Served::spawn(echo_router(), long(), limits, peers()).await;
        let mut untouched = Client::connect(served.addr, "alpha").await;
        let mut silent = Client::open(served.addr).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let start = Instant::now();
        let task = served.shutdown();
        for (case, client) in [("untouched", &mut untouched), ("silent", &mut silent)] {
            assert_eq!(
                client.until_closed(Duration::from_millis(500)).await,
                Some(Vec::new()),
                "the {case} connection closes at once, with no byte"
            );
        }
        tokio::time::timeout(Duration::from_millis(500), task)
            .await
            .expect("the drain ends at once")
            .unwrap();
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");
    }

    /// A connection that has sent no HTTP byte closes at its lifetime, with
    /// no byte, before the header read timeout would close it, and its slot
    /// is free then.
    #[tokio::test]
    async fn a_connection_that_sent_no_request_closes_at_its_lifetime() {
        let lifetime = Duration::from_millis(600);
        let limits = limits()
            .with_lifetime(lifetime)
            .and_then(|limits| limits.with_header_read_timeout(Duration::from_secs(5)))
            .and_then(|limits| limits.with_max_connections(1))
            .unwrap();
        let served = Served::spawn(echo_router(), long(), limits, peers()).await;
        let start = Instant::now();
        let mut untouched = Client::connect(served.addr, "alpha").await;
        assert_eq!(
            untouched.until_closed(Duration::from_secs(3)).await,
            Some(Vec::new()),
            "the untouched connection closes with no byte"
        );
        let closed = start.elapsed();
        assert!(
            closed >= lifetime && closed < lifetime + Duration::from_millis(400),
            "{closed:?}"
        );
        let answer = first_answer(served.addr, "beta").await;
        assert_eq!((answer.status, answer.body.as_str()), (200, "key-beta"));
        served.shutdown().await.unwrap();
    }

    /// At its lifetime a connection whose first head was partly read is not
    /// idle to `hyper` and is not closed: a head finished within the header
    /// read timeout is answered, with `Connection: close`, and the
    /// connection then closes; one never finished is closed by the header
    /// read timeout, with no byte.
    #[tokio::test]
    async fn at_its_lifetime_a_partly_read_head_is_answered_or_timed_out() {
        let ms = Duration::from_millis;
        let (lifetime, head_bound) = (ms(600), ms(1_500));
        let limits = limits()
            .with_lifetime(lifetime)
            .and_then(|limits| limits.with_header_read_timeout(head_bound))
            .unwrap();
        let served = Served::spawn(echo_router(), long(), limits, peers()).await;
        let start = Instant::now();
        let mut finished = Client::connect(served.addr, "alpha").await;
        let mut abandoned = Client::connect(served.addr, "beta").await;
        let part = b"GET /admin/v1/operators HTTP/1.1\r\nHost: admin.test\r\n";
        finished.raw(part).await;
        abandoned.raw(part).await;
        tokio::time::sleep_until((start + ms(1_000)).into()).await;
        finished.raw(b"\r\n").await;
        let answer = finished.answer().await;
        assert_eq!((answer.status, answer.body.as_str()), (200, "key-alpha"));
        assert_eq!(answer.field("connection"), Some("close"));
        assert_eq!(finished.until_closed(ms(500)).await, Some(Vec::new()));
        assert_eq!(
            abandoned.until_closed(ms(3_000)).await,
            Some(Vec::new()),
            "the abandoned head is closed with no byte"
        );
        let closed = start.elapsed();
        assert!(
            closed >= head_bound && closed < head_bound + ms(600),
            "{closed:?}"
        );
        served.shutdown().await.unwrap();
    }

    /// Past its class's D a request answers 503 `auth_unavailable` with
    /// `no-store` and no `Allow`: a read with `Retry-After: 1`, a write, a
    /// keyset create and an approve without; within it, as the router
    /// does. Each class has its own D: a handler slower than one class's D
    /// and faster than the next answers differently by class, so each
    /// class's D lies between the two delays it is probed with, and no
    /// class takes another's.
    #[tokio::test]
    async fn past_its_deadline_a_request_answers_by_its_class() {
        let ms = Duration::from_millis;
        let deadlines = Deadlines::fixed([ms(400), ms(900), ms(1_400), ms(1_900)]);
        let served = Served::spawn(echo_router(), deadlines, limits(), peers()).await;
        // Per class: its method and target with a delay, its D and its
        // answer past D's `Retry-After`; each probed 200 ms below and
        // above D, on a connection of its own, all at once.
        let classes = [
            ("GET", "/admin/v1/operators/{delay}", 400, Some("1")),
            ("PATCH", "/admin/v1/operators/{delay}", 900, None),
            (
                "POST",
                "/admin/v1/tenants/{delay}/keysets/k/versions",
                1_400,
                None,
            ),
            ("POST", "/admin/v1/operations/{delay}/approve", 1_900, None),
        ];
        let mut probes = JoinSet::new();
        for (method, target, deadline, retry) in classes {
            for delay in [deadline - 200, deadline + 200] {
                let addr = served.addr;
                probes.spawn(async move {
                    let mut client = Client::connect(addr, "alpha").await;
                    let target = target.replace("{delay}", &delay.to_string());
                    let answer = client.request(method, &target, "{}").await;
                    (method, target, deadline, delay, retry, answer)
                });
            }
        }
        let mut answered = 0;
        while let Some(probe) = probes.join_next().await {
            let (method, target, deadline, delay, retry, answer) = probe.unwrap();
            let past = delay > deadline;
            let case = format!("{method} {target} (D {deadline} ms)");
            assert_eq!(answer.field("allow"), None, "{case}");
            if past {
                assert_eq!(answer.status, 503, "{case}");
                assert_eq!(answer.field("cache-control"), Some("no-store"), "{case}");
                assert_eq!(answer.body, "{\"error\":\"auth_unavailable\"}");
                // Exactly one `Retry-After: 1` on a read, none on a write.
                assert_eq!(
                    retry_after(&answer),
                    Vec::from_iter(retry),
                    "{case}: its `Retry-After` fields"
                );
            } else {
                assert_eq!(
                    (answer.status, answer.body.as_str()),
                    (200, "key-alpha"),
                    "{case}"
                );
                assert_eq!(answer.field("retry-after"), None, "{case}");
            }
            answered += 1;
        }
        assert_eq!(answered, 8);
        served.shutdown().await.unwrap();
    }

    /// On shutdown the loop stops accepting, an idle keep-alive connection
    /// closes at once, a request in flight that ends within the drain's
    /// grace is answered (with `Connection: close`), and the loop ends once
    /// it is, well before the longest D.
    #[tokio::test]
    async fn the_drain_answers_requests_in_flight_and_closes_idle_connections() {
        let limits = limits().with_drain_grace(Duration::from_secs(3)).unwrap();
        let served = Served::spawn(echo_router(), long(), limits, peers()).await;
        let addr = served.addr;
        let mut idle = Client::connect(addr, "alpha").await;
        assert_eq!(idle.request("GET", OPERATORS, "").await.status, 200);
        let mut busy = Client::connect(addr, "beta").await;
        busy.send("GET", "/admin/v1/operators/1200", "").await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let start = Instant::now();
        let task = served.shutdown();
        assert_eq!(
            idle.until_closed(Duration::from_millis(500)).await,
            Some(Vec::new()),
            "an idle connection closes at once"
        );
        let answer = busy.answer().await;
        assert_eq!((answer.status, answer.body.as_str()), (200, "key-beta"));
        assert_eq!(answer.field("connection"), Some("close"));
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("the drain ends within its grace")
            .unwrap();
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        assert!(
            TcpStream::connect(addr).await.is_err(),
            "the listener is closed"
        );
    }

    /// A request still in flight at the end of the drain's grace is
    /// aborted: its connection is dropped unanswered and the loop ends at
    /// the grace, not at the request's D (60 s here) nor at its handler's
    /// end (5 s).
    #[tokio::test]
    async fn the_drain_aborts_a_request_held_past_its_grace() {
        let grace = Duration::from_millis(500);
        let limits = limits().with_drain_grace(grace).unwrap();
        let served = Served::spawn(echo_router(), long(), limits, peers()).await;
        let mut held = Client::connect(served.addr, "alpha").await;
        held.send("GET", "/admin/v1/operators/5000", "").await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let start = Instant::now();
        let task = served.shutdown();
        tokio::time::timeout(grace + Duration::from_secs(1), task)
            .await
            .expect("the drain ends at its grace")
            .unwrap();
        let elapsed = start.elapsed();
        assert!(elapsed >= grace, "{elapsed:?}");
        assert_eq!(
            held.until_closed(Duration::from_millis(500)).await,
            Some(Vec::new()),
            "the held request's connection is dropped, unanswered"
        );
    }

    /// A client that sends a request and never reads its (large) answer
    /// holds its connection only for the response write timeout, the
    /// connection's lifetime passing meanwhile: then the connection is
    /// dropped and its slot freed, so the one-connection limit admits a
    /// new connection.
    #[tokio::test]
    async fn a_stalled_response_write_frees_its_slot_at_its_bound() {
        let bound = Duration::from_millis(800);
        let limits = limits()
            .with_max_connections(1)
            .and_then(|limits| limits.with_lifetime(Duration::from_millis(200)))
            .and_then(|limits| limits.with_response_write_timeout(bound))
            .unwrap();
        // More than the socket buffers of both ends hold.
        let large = || async { "x".repeat(64 << 20) };
        let router = Router::new()
            .route(OPERATORS, get(who))
            .route(OPERATOR, get(large));
        let served = Served::spawn(router, long(), limits, peers()).await;
        let mut stalled = Client::connect(served.addr, "alpha").await;
        stalled.send("GET", "/admin/v1/operators/large", "").await;
        let start = Instant::now();
        // The stalled connection holds the one slot until its bound.
        tokio::time::sleep(Duration::from_millis(400)).await;
        let mut refused = Client::connect(served.addr, "beta").await;
        refused.send("GET", OPERATORS, "").await;
        assert_eq!(
            refused.until_closed(Duration::from_secs(2)).await,
            Some(Vec::new()),
            "the slot is the stalled connection's"
        );
        let answer = first_answer(served.addr, "beta").await;
        assert_eq!((answer.status, answer.body.as_str()), (200, "key-beta"));
        let freed = start.elapsed();
        assert!(freed >= bound, "{freed:?}");
        let rest = stalled
            .until_closed(Duration::from_secs(10))
            .await
            .expect("the stalled connection is closed");
        assert!(rest.len() < 64 << 20, "the answer was cut");
        served.shutdown().await.unwrap();
    }

    /// Pipelined requests whose answers are never read cannot hold the
    /// connection past the response write timeout either: each answer's
    /// write phase ends once the stream takes it, and the first one the
    /// stream cannot take ends the connection at the bound.
    #[tokio::test]
    async fn pipelined_answers_never_read_free_their_slot_at_the_bound() {
        let bound = Duration::from_millis(800);
        let limits = limits()
            .with_max_connections(1)
            .and_then(|limits| limits.with_response_write_timeout(bound))
            .unwrap();
        let router = Router::new()
            .route(OPERATORS, get(who))
            .route(OPERATOR, get(sized));
        let served = Served::spawn(router, long(), limits, peers()).await;
        let mut pipelined = Client::connect(served.addr, "alpha").await;
        let one = "GET /admin/v1/operators/256 HTTP/1.1\r\nHost: admin.test\r\n\r\n";
        pipelined.raw(one.repeat(400).as_bytes()).await;
        let start = Instant::now();
        tokio::time::sleep(Duration::from_millis(400)).await;
        let mut refused = Client::connect(served.addr, "beta").await;
        refused.send("GET", OPERATORS, "").await;
        assert_eq!(
            refused.until_closed(Duration::from_secs(2)).await,
            Some(Vec::new()),
            "the slot is the pipelining connection's"
        );
        let answer = first_answer(served.addr, "beta").await;
        assert_eq!((answer.status, answer.body.as_str()), (200, "key-beta"));
        assert!(start.elapsed() >= bound, "{:?}", start.elapsed());
        served.shutdown().await.unwrap();
    }

    /// A request with an empty middle segment is served by its route, and
    /// held to its route's D: a read past it answers 503 with
    /// `Retry-After: 1`, and an approve with an empty operation ID at the
    /// approve's D (here below the longest, the keyset create's) without.
    #[tokio::test]
    async fn an_empty_middle_segment_is_held_to_its_routes_deadline() {
        let ms = Duration::from_millis;
        let deadlines = Deadlines::fixed([ms(300), ms(600), ms(3_000), ms(1_000)]);
        let router = Router::new()
            .route(TRUST_SOURCES, get(stall))
            .route(OPERATOR_CREDENTIALS, get(stall))
            .route(INSTANCE_APPROVE, post(stall));
        let served = Served::spawn(router, deadlines, limits(), peers()).await;
        for (method, target, retry, deadline, next) in [
            (
                "GET",
                "/admin/v1/tenants//trust-sources",
                Some("1"),
                300,
                1_000,
            ),
            (
                "GET",
                "/admin/v1/operators//credentials",
                Some("1"),
                300,
                1_000,
            ),
            ("POST", "/admin/v1/operations//approve", None, 1_000, 3_000),
        ] {
            let mut client = Client::connect(served.addr, "alpha").await;
            let start = Instant::now();
            let answer = client.request(method, target, "{}").await;
            let elapsed = start.elapsed();
            assert_eq!(answer.status, 503, "{target}");
            assert_eq!(answer.body, "{\"error\":\"auth_unavailable\"}");
            assert_eq!(retry_after(&answer), Vec::from_iter(retry), "{target}");
            assert!(
                elapsed >= ms(deadline) && elapsed < ms(next),
                "{target} {elapsed:?}"
            );
        }
        served.shutdown().await.unwrap();
    }

    /// A connection whose request head was partly sent before the drain
    /// began (not idle to `hyper`, which keeps serving it) is aborted at
    /// the grace: the rest of its head, sent 1 s later, is never answered,
    /// the client sees the connection close with no byte, and the drain
    /// ends at the grace.
    #[tokio::test]
    async fn the_drain_aborts_a_partly_read_head_at_its_grace() {
        let grace = Duration::from_millis(500);
        let limits = limits().with_drain_grace(grace).unwrap();
        let served = Served::spawn(echo_router(), long(), limits, peers()).await;
        let mut partial = Client::connect(served.addr, "alpha").await;
        partial
            .raw(b"GET /admin/v1/operators HTTP/1.1\r\nHost: admin.test\r\n")
            .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let start = Instant::now();
        let task = served.shutdown();
        let drained = tokio::spawn(async move {
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("the drain ends")
                .unwrap();
            start.elapsed()
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        partial.raw(b"\r\n").await;
        assert_eq!(
            partial.until_closed(Duration::from_secs(2)).await,
            Some(Vec::new()),
            "the connection closes with no byte"
        );
        let elapsed = drained.await.unwrap();
        assert!(
            elapsed >= grace && elapsed < grace + Duration::from_millis(400),
            "{elapsed:?}"
        );
    }

    /// A request head over 64 KiB, start line included, is answered 431
    /// with no body by `hyper` and the connection closes; one just under it
    /// is served.
    #[tokio::test]
    async fn a_request_head_over_64_kib_answers_431_and_closes() {
        let served = Served::spawn(echo_router(), long(), limits(), peers()).await;
        let head = |pad: usize| {
            format!(
                "GET {OPERATORS} HTTP/1.1\r\nHost: admin.test\r\nX-Pad: {}\r\n\r\n",
                "a".repeat(pad)
            )
        };
        for kib in [66, 70, 200] {
            let mut client = Client::connect(served.addr, "alpha").await;
            client.raw(head(kib * 1024).as_bytes()).await;
            let answer = client.try_answer().await.expect("an answer");
            assert_eq!(
                (answer.status, answer.body.as_str()),
                (431, ""),
                "{kib} KiB"
            );
            assert!(
                client.until_closed(Duration::from_secs(2)).await.is_some(),
                "{kib} KiB: the connection closes"
            );
        }
        let mut client = Client::connect(served.addr, "alpha").await;
        client.raw(head(60 * 1024).as_bytes()).await;
        let answer = client.answer().await;
        assert_eq!((answer.status, answer.body.as_str()), (200, "key-alpha"));
        served.shutdown().await.unwrap();
    }

    /// A request in HTTP/1.0 answers 400 `invalid_request` with `no-store`
    /// and `Connection: close`, also when it asks to be kept alive, and the
    /// connection closes; the router never sees it. HTTP/1.1 is served.
    #[tokio::test]
    async fn a_request_not_in_http_1_1_is_refused_and_closes_its_connection() {
        let served = Served::spawn(echo_router(), long(), limits(), peers()).await;
        for extra in ["", "Connection: keep-alive\r\n"] {
            let mut client = Client::connect(served.addr, "alpha").await;
            client
                .raw(
                    format!("GET {OPERATORS} HTTP/1.0\r\nHost: admin.test\r\n{extra}\r\n")
                        .as_bytes(),
                )
                .await;
            let answer = client.answer().await;
            assert_eq!(answer.status, 400, "{extra:?}");
            assert_eq!(answer.body, "{\"error\":\"invalid_request\"}");
            assert_eq!(answer.field("connection"), Some("close"));
            assert_eq!(answer.field("cache-control"), Some("no-store"));
            assert_eq!(
                client.until_closed(Duration::from_secs(2)).await,
                Some(Vec::new()),
                "the connection closes after the answer"
            );
        }
        let mut client = Client::connect(served.addr, "alpha").await;
        for _ in 0..2 {
            let answer = client.request("GET", OPERATORS, "").await;
            assert_eq!((answer.status, answer.body.as_str()), (200, "key-alpha"));
            assert_eq!(answer.field("connection"), None);
        }
        served.shutdown().await.unwrap();
    }

    /// A source is the peer's IPv4 address or its IPv6 address's /64, the
    /// port ignored, an IPv4-mapped IPv6 address read as the IPv4 one, any
    /// other IPv6 address by its /64 (an IPv4-compatible or NAT64 one
    /// included). Mutant "the mapped address not folded" (`peer.ip()` for
    /// `peer.ip().to_canonical()` in [`source_of`]) fails this test and
    /// [`the_addresses_of_one_source_share_its_cap`].
    #[test]
    fn a_source_is_the_peers_address_and_a_mapped_one_reads_as_ipv4() {
        let of = |peer: &str| source_of(peer.parse().unwrap());
        let v4 = Source::V4("192.0.2.7".parse().unwrap());
        for peer in [
            "192.0.2.7:443",
            "192.0.2.7:50000",
            "[::ffff:192.0.2.7]:443",
            "[::ffff:c000:207]:1",
        ] {
            assert_eq!(of(peer), v4, "{peer}");
        }
        assert_ne!(of("192.0.2.7:1"), of("192.0.2.8:1"), "IPv4 whole");
        for (kept, prefix) in [
            ("2001:db8::7", 0x2001_0db8_0000_0000),
            ("2001:db8:1:2:3:4:5:6", 0x2001_0db8_0001_0002),
            ("::1", 0),
            ("fe80::1", 0xfe80_0000_0000_0000),
            ("::192.0.2.7", 0),
            ("64:ff9b::c000:207", 0x0064_ff9b_0000_0000),
        ] {
            assert!(kept.parse::<IpAddr>().unwrap().is_ipv6());
            assert_eq!(
                of(&format!("[{kept}]:443")),
                Source::V6Prefix64(prefix),
                "{kept}"
            );
            assert_eq!(
                of(&format!("[{kept}]:1")),
                Source::V6Prefix64(prefix),
                "{kept}"
            );
        }
    }

    /// The /64 is the IPv6 source: the addresses of one /64 are one source
    /// (here differing in all of the low 64 bits), and an address differing
    /// in bit 64 (the lowest of the prefix) or in its /48 is another.
    /// Mutant "keyed by the full /128" (the whole address the key) fails
    /// "the same /64"; mutant "keyed by the /48" (the prefix's low 16 bits
    /// zeroed) fails "bit 64 differs". Both fail
    /// [`the_addresses_of_one_source_share_its_cap`] too.
    #[test]
    fn an_ipv6_source_is_its_64_prefix() {
        let of = |peer: &str| source_of(peer.parse().unwrap());
        let host = of("[2001:db8:1:2::7]:443");
        assert_eq!(of("[2001:db8:1:2::8]:1"), host, "the same /64");
        assert_eq!(
            of("[2001:db8:1:2:ffff:ffff:ffff:ffff]:1"),
            host,
            "the same /64, every low bit set"
        );
        assert_ne!(of("[2001:db8:1:3::7]:443"), host, "bit 64 differs");
        assert_ne!(of("[2001:db8:1:2::7]:443"), of("[2001:db8:1:1::7]:443"));
        assert_ne!(of("[2001:db8:2:2::7]:443"), host, "another /48");
        assert_ne!(of("[2001:db8:1:2::7]:443"), of("[::ffff:192.0.2.7]:443"));
    }

    /// The refusals of a full in-flight cap are logged in aggregate: the
    /// first at once with a count of one, the others silent until the
    /// interval has passed since that line, then one line with the count of
    /// all since. The clock is the argument, so no test sleeps.
    #[test]
    fn the_refusals_of_a_full_cap_are_logged_once_per_interval() {
        let cap = InFlight::new(1);
        let start = tokio::time::Instant::now();
        let at = |seconds: u64| start + Duration::from_secs(seconds);
        assert_eq!(cap.refusal(at(0)), Some(1), "the first is logged at once");
        for second in 1..10 {
            assert_eq!(cap.refusal(at(second)), None, "second {second} is silent");
        }
        assert_eq!(
            cap.refusal(at(10)),
            Some(10),
            "the first past the interval counts the nine silent ones and itself"
        );
        assert_eq!(cap.refusal(at(19)), None, "the interval restarts at 10");
        assert_eq!(cap.refusal(at(20)), Some(2));
        assert_eq!(cap.refusal(at(500)), Some(1), "a quiet spell logs one");
        let held = cap.try_acquire().expect("the only permit is free");
        assert!(cap.try_acquire().is_none(), "the cap is full");
        drop(held);
        assert!(cap.try_acquire().is_some(), "a freed permit is taken again");
    }

    /// A source's count rises with each handshake up to its cap, past which
    /// a handshake is refused and takes nothing; each guard dropped gives
    /// one back, sources count apart, and a source's entry is removed when
    /// its last handshake ends, so the map holds only sources mid-handshake.
    #[test]
    fn a_sources_entry_is_removed_when_its_last_handshake_ends() {
        let sources = HandshakeSources::new(2);
        let one = Source::V4("192.0.2.1".parse().unwrap());
        let two = Source::V4("192.0.2.2".parse().unwrap());
        let first = sources.enter(one).unwrap();
        let second = sources.enter(one).unwrap();
        assert_eq!(sources.count(one), Some(2));
        assert!(sources.enter(one).is_none(), "past the cap");
        assert_eq!(sources.count(one), Some(2), "a refusal takes nothing");
        let other = sources.enter(two).expect("another source counts apart");
        assert_eq!(sources.count(two), Some(1));
        drop(first);
        assert_eq!(sources.count(one), Some(1));
        let third = sources.enter(one).expect("a count given back is free");
        assert_eq!(sources.count(one), Some(2));
        drop(second);
        drop(third);
        assert_eq!(sources.count(one), None, "removed at zero");
        assert_eq!(sources.count(two), Some(1));
        drop(other);
        assert!(
            sources
                .counts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
        );
    }

    /// The cap counts a source as [`source_of`] reads it: two addresses of
    /// one /64 share its slots and one of another /64 does not, an
    /// IPv4-mapped address shares the IPv4 address's, and a /64 whose last
    /// handshake ends has its entry removed.
    #[test]
    fn the_addresses_of_one_source_share_its_cap() {
        let sources = HandshakeSources::new(2);
        let enter = |peer: &str| sources.enter(source_of(peer.parse().unwrap()));
        let first = enter("[2001:db8:1:2::7]:443").unwrap();
        let second = enter("[2001:db8:1:2::8]:443").expect("the /64 has a slot left");
        assert!(
            enter("[2001:db8:1:2::9]:443").is_none(),
            "the /64 is at its cap"
        );
        let other = enter("[2001:db8:1:3::7]:443").expect("another /64 counts apart");
        let v4 = enter("192.0.2.7:443").unwrap();
        let mapped = enter("[::ffff:192.0.2.7]:1").expect("the IPv4 address has a slot left");
        assert!(
            enter("192.0.2.7:2").is_none(),
            "mapped and IPv4 are one source"
        );
        assert!(
            enter("[::ffff:192.0.2.7]:3").is_none(),
            "and the cap holds both ways"
        );
        let prefix = source_of("[2001:db8:1:2::1]:1".parse().unwrap());
        assert_eq!(sources.count(prefix), Some(2));
        drop(first);
        drop(second);
        assert_eq!(
            sources.count(prefix),
            None,
            "the /64's entry is removed at zero"
        );
        let again = enter("[2001:db8:1:2::9]:443").expect("the /64's slots are free again");
        assert_eq!(sources.count(prefix), Some(1));
        drop((again, other, v4, mapped));
        assert!(
            sources
                .counts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
        );
    }

    /// Over its per-source handshake cap (here 2) a source's new stream is
    /// closed at once, unanswered, long before the handshake timeout (10 s),
    /// and holds no slot: more such streams than the connection limit (12)
    /// leave a slot for another source, whose handshake proceeds meanwhile.
    /// Once one of the source's handshakes ends, its next one is served.
    /// The other source is `127.0.0.2`: on a host where it cannot be bound,
    /// that part is skipped, saying so.
    #[tokio::test]
    async fn a_source_past_its_cap_is_closed_at_once_while_another_proceeds() {
        let limits = limits()
            .with_handshakes_per_source(2)
            .and_then(|limits| limits.with_max_connections(12))
            .unwrap();
        let served = Served::spawn(echo_router(), long(), limits, peers()).await;
        let stalled = Client::open(served.addr).await;
        let _held = Client::open(served.addr).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let start = Instant::now();
        for attempt in 0..16 {
            let mut probe = Client::connect(served.addr, "alpha").await;
            probe.send("GET", OPERATORS, "").await;
            assert_eq!(
                probe.until_closed(Duration::from_secs(1)).await,
                Some(Vec::new()),
                "probe {attempt} is closed at once, unanswered"
            );
        }
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
        let other: IpAddr = "127.0.0.2".parse().unwrap();
        let second = Client::connect_from(served.addr, other, "beta").await;
        // Linux routes the whole 127/8 to loopback, so there the second
        // source must bind and a failure to is a failure of the test;
        // elsewhere (macOS, say, with 127.0.0.1 alone) this part is
        // skipped, saying so.
        let second = if cfg!(target_os = "linux") {
            Some(second.expect(
                "127.0.0.2 cannot be bound on this Linux host, so the handshake of a \
                 second source while the first is at its cap was not tested",
            ))
        } else {
            second
        };
        match second {
            Some(mut client) => {
                let answer = client.request("GET", OPERATORS, "").await;
                assert_eq!((answer.status, answer.body.as_str()), (200, "key-beta"));
            }
            None => {
                eprintln!(
                    "skipped: 127.0.0.2 cannot be bound on this host, so the handshake of a \
                     second source while the first is at its cap is not tested here"
                );
            }
        }
        drop(stalled);
        assert_eq!(first_answer(served.addr, "alpha").await.body, "key-alpha");
        served.shutdown().await.unwrap();
    }

    /// A handshake's end gives back its source's count and its sub-budget
    /// permit, whether it succeeds (its connection still open), is refused
    /// or times out: under a cap of one, the per-source cap and then the
    /// sub-budget (a connection limit of 7), each end lets the next
    /// handshake through, and while one is in flight a new stream is closed
    /// at once.
    #[tokio::test]
    async fn a_handshakes_end_frees_its_count_and_its_budget() {
        let timeout = Duration::from_millis(500);
        for (case, limits) in [
            ("per-source cap", limits().with_handshakes_per_source(1)),
            ("sub-budget", limits().with_max_connections(7)),
        ] {
            let limits = limits
                .and_then(|limits| limits.with_handshake_timeout(timeout))
                .unwrap();
            let served = Served::spawn(echo_router(), long(), limits, peers()).await;
            // Success: the first connection stays open, its handshake over.
            let mut first = Client::connect(served.addr, "alpha").await;
            assert_eq!(first.request("GET", OPERATORS, "").await.status, 200);
            let mut second = Client::connect(served.addr, "beta").await;
            let answer = second.request("GET", OPERATORS, "").await;
            assert_eq!(answer.body, "key-beta", "{case}: after a success");
            let answer = first.request("GET", OPERATORS, "").await;
            assert_eq!(answer.body, "key-alpha", "{case}");
            // A handshake in flight holds the cap until it times out.
            let mut stalled = Client::open(served.addr).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            let mut probe = Client::connect(served.addr, "alpha").await;
            probe.send("GET", OPERATORS, "").await;
            assert_eq!(
                probe.until_closed(Duration::from_millis(200)).await,
                Some(Vec::new()),
                "{case}: closed at once while a handshake is in flight"
            );
            assert_eq!(
                stalled.until_closed(Duration::from_secs(2)).await,
                Some(Vec::new()),
                "{case}: the stalled handshake times out"
            );
            let answer = first_answer(served.addr, "alpha").await;
            assert_eq!(answer.body, "key-alpha", "{case}: after a timeout");
            // A refused handshake.
            let mut refused = Client::connect(served.addr, "gamma").await;
            assert_eq!(
                refused.until_closed(Duration::from_secs(2)).await,
                Some(Vec::new()),
                "{case}: refused"
            );
            let answer = first_answer(served.addr, "beta").await;
            assert_eq!(answer.body, "key-beta", "{case}: after a refusal");
            served.shutdown().await.unwrap();
        }
    }

    /// Past the handshake sub-budget (2, a quarter of a connection limit of
    /// 8) a new stream is closed at once, unanswered, though slots and the
    /// source's cap are free; connections past their handshake do not
    /// count, and once a handshake ends the next stream is served.
    #[tokio::test]
    async fn past_the_handshake_sub_budget_a_new_stream_is_closed_at_once() {
        let limits = limits().with_max_connections(8).unwrap();
        let served = Served::spawn(echo_router(), long(), limits, peers()).await;
        let mut alpha = Client::connect(served.addr, "alpha").await;
        let mut beta = Client::connect(served.addr, "beta").await;
        for client in [&mut alpha, &mut beta] {
            assert_eq!(client.request("GET", OPERATORS, "").await.status, 200);
        }
        let stalled = Client::open(served.addr).await;
        let _held = Client::open(served.addr).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut probe = Client::connect(served.addr, "alpha").await;
        probe.send("GET", OPERATORS, "").await;
        assert_eq!(
            probe.until_closed(Duration::from_secs(1)).await,
            Some(Vec::new()),
            "the third handshake is closed at once, unanswered"
        );
        assert_eq!(alpha.request("GET", OPERATORS, "").await.body, "key-alpha");
        assert_eq!(beta.request("GET", OPERATORS, "").await.body, "key-beta");
        drop(stalled);
        assert_eq!(first_answer(served.addr, "alpha").await.body, "key-alpha");
        served.shutdown().await.unwrap();
    }

    /// A request that finds the in-flight request cap full (here 1, held in
    /// its handler on another connection until the test releases it) is
    /// answered at once 503 `auth_unavailable`, `no-store`, no `Allow`,
    /// with exactly one `Retry-After` field, of value `1`, whatever its
    /// class, the writes included, and nothing of it is started: no handler
    /// of the router is called (so no store access and no audit event). Its
    /// connection stays open (its body, `{}`, was received), and once the
    /// permit is freed its next request, a write, is served.
    #[tokio::test]
    async fn a_full_in_flight_cap_answers_503_at_once_and_starts_nothing() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = counting(&calls);
        let hold = Hold::default();
        let router = Router::new()
            .route(OPERATORS, get(counted.clone()).post(counted.clone()))
            .route(OPERATOR, get(hold.handler()).patch(counted.clone()))
            .route(KEYSET_VERSIONS, post(counted.clone()))
            .route(INSTANCE_APPROVE, post(counted.clone()))
            .route(INSTANCE_SECURITY_POLICY, patch(counted));
        let limits = limits().with_requests_in_flight(1).unwrap();
        let served = Served::spawn(router, long(), limits, peers()).await;
        let mut holder = Client::connect(served.addr, "alpha").await;
        holder.send("GET", "/admin/v1/operators/held", "").await;
        hold.entered().await;
        let mut client = Client::connect(served.addr, "beta").await;
        for (method, target) in [
            ("GET", OPERATORS),
            ("POST", OPERATORS),
            ("PATCH", "/admin/v1/operators/x"),
            ("PATCH", INSTANCE_SECURITY_POLICY),
            ("POST", "/admin/v1/tenants/t/keysets/k/versions"),
            ("POST", "/admin/v1/operations/o/approve"),
            ("GET", "/admin/v1/unknown"),
        ] {
            let case = format!("{method} {target}");
            let start = Instant::now();
            let answer = client.request(method, target, "{}").await;
            let elapsed = start.elapsed();
            assert_eq!(answer.status, 503, "{case}");
            assert_eq!(answer.body, "{\"error\":\"auth_unavailable\"}", "{case}");
            assert_eq!(answer.field("cache-control"), Some("no-store"), "{case}");
            assert_eq!(answer.field("allow"), None, "{case}");
            assert_eq!(
                retry_after(&answer),
                ["1"],
                "{case}: exactly one `Retry-After: 1`"
            );
            assert_eq!(answer.field("connection"), None, "{case}");
            assert!(elapsed < Duration::from_millis(500), "{case}: {elapsed:?}");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0, "no handler was called");
        hold.release();
        let answer = holder.answer().await;
        assert_eq!((answer.status, answer.body.as_str()), (200, "key-alpha"));
        let answer = client.request("POST", OPERATORS, "{}").await;
        assert_eq!((answer.status, answer.body.as_str()), (200, "key-beta"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        served.shutdown().await.unwrap();
    }

    /// Under a full cap, a request whose body may not have been received
    /// whole (a declared length over 8 KiB, here a 120 KiB `POST`, or a
    /// chunked body) gets the same 503, exactly one `Retry-After: 1`, with
    /// `Connection: close`, and its connection closes after it; one with a
    /// small body (`{}`) keeps its connection, which is served once the
    /// permit is freed.
    #[tokio::test]
    async fn a_full_cap_closes_after_its_503_when_the_body_may_be_unread() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hold = Hold::default();
        let router = Router::new()
            .route(OPERATORS, post(counting(&calls)))
            .route(OPERATOR, get(hold.handler()));
        let limits = limits().with_requests_in_flight(1).unwrap();
        let served = Served::spawn(router, long(), limits, peers()).await;
        let mut holder = Client::connect(served.addr, "alpha").await;
        holder.send("GET", "/admin/v1/operators/held", "").await;
        hold.entered().await;
        let chunked = "POST /admin/v1/operators HTTP/1.1\r\nHost: admin.test\r\n\
                       Content-Type: application/json\r\n\
                       Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n";
        for (case, large) in [("120 KiB", true), ("chunked", false)] {
            let mut client = Client::connect(served.addr, "beta").await;
            if large {
                let body = format!("{{\"pad\":\"{}\"}}", "x".repeat(120 * 1024));
                client.send("POST", OPERATORS, &body).await;
            } else {
                client.raw(chunked.as_bytes()).await;
            }
            let answer = client.answer().await;
            assert_eq!(answer.status, 503, "{case}");
            assert_eq!(answer.body, "{\"error\":\"auth_unavailable\"}", "{case}");
            assert_eq!(retry_after(&answer), ["1"], "{case}");
            assert_eq!(answer.field("connection"), Some("close"), "{case}");
            assert!(
                client.until_closed(Duration::from_secs(2)).await.is_some(),
                "{case}: the connection closes after the 503"
            );
        }
        let mut small = Client::connect(served.addr, "beta").await;
        let answer = small.request("POST", OPERATORS, "{}").await;
        assert_eq!((answer.status, retry_after(&answer)), (503, vec!["1"]));
        assert_eq!(answer.field("connection"), None);
        assert_eq!(calls.load(Ordering::SeqCst), 0, "no handler was called");
        hold.release();
        assert_eq!(holder.answer().await.status, 200);
        let answer = small.request("POST", OPERATORS, "{}").await;
        assert_eq!((answer.status, answer.body.as_str()), (200, "key-beta"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        served.shutdown().await.unwrap();
    }

    /// The HTTP/1.1 check comes before the in-flight cap: under a full cap
    /// a request in HTTP/1.0 still answers 400 `invalid_request` with
    /// `Connection: close`, not the cap's 503.
    #[tokio::test]
    async fn under_a_full_cap_a_request_not_in_http_1_1_is_still_400() {
        let hold = Hold::default();
        let router = Router::new()
            .route(OPERATORS, get(who))
            .route(OPERATOR, get(hold.handler()));
        let limits = limits().with_requests_in_flight(1).unwrap();
        let served = Served::spawn(router, long(), limits, peers()).await;
        let mut holder = Client::connect(served.addr, "alpha").await;
        holder.send("GET", "/admin/v1/operators/held", "").await;
        hold.entered().await;
        let mut client = Client::connect(served.addr, "beta").await;
        client
            .raw(format!("GET {OPERATORS} HTTP/1.0\r\nHost: admin.test\r\n\r\n").as_bytes())
            .await;
        let answer = client.answer().await;
        assert_eq!(answer.status, 400);
        assert_eq!(answer.body, "{\"error\":\"invalid_request\"}");
        assert_eq!(answer.field("retry-after"), None);
        assert_eq!(answer.field("connection"), Some("close"));
        hold.release();
        assert_eq!(holder.answer().await.status, 200);
        served.shutdown().await.unwrap();
    }

    /// A request past its deadline gives its in-flight permit back: under a
    /// cap of one, a read held past its D (300 ms) answers 503 with
    /// `Retry-After: 1`, and the next request is served.
    #[tokio::test]
    async fn the_permit_is_freed_past_the_deadline() {
        let ms = Duration::from_millis;
        let deadlines = Deadlines::fixed([ms(300), ms(60_000), ms(60_000), ms(60_000)]);
        let router = Router::new()
            .route(OPERATORS, get(who))
            .route(OPERATOR, get(stall));
        let limits = limits().with_requests_in_flight(1).unwrap();
        let served = Served::spawn(router, deadlines, limits, peers()).await;
        let mut client = Client::connect(served.addr, "alpha").await;
        let answer = client
            .request("GET", "/admin/v1/operators/stalled", "")
            .await;
        assert_eq!((answer.status, retry_after(&answer)), (503, vec!["1"]));
        assert_eq!(answer.body, "{\"error\":\"auth_unavailable\"}");
        for name in ["alpha", "beta"] {
            let mut next = Client::connect(served.addr, name).await;
            let answer = next.request("GET", OPERATORS, "").await;
            assert_eq!(answer.status, 200, "{name}: the permit was freed");
        }
        served.shutdown().await.unwrap();
    }

    /// A body that trickles in (one byte every 500 ms) cannot hold the
    /// in-flight permit past the body read timeout (300 ms here, D 60 s):
    /// the body's read fails there, the request answers 400
    /// `invalid_request` with `Connection: close` (the router's own reader,
    /// `AdminWrite`, refuses it before the handler is called) and its
    /// connection closes; the permit, held meanwhile (another request gets
    /// the cap's 503), is freed, and the next request is served at once.
    #[tokio::test]
    async fn a_trickling_body_frees_its_permit_at_the_body_read_timeout() {
        let bound = Duration::from_millis(300);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let written = {
            let calls = Arc::clone(&calls);
            move |write: crate::admin_http::write::AdminWrite<serde_json::Value>| {
                calls.fetch_add(1, Ordering::SeqCst);
                async move { write.peer.public_identity().to_owned() }
            }
        };
        let router = Router::new().route(OPERATORS, get(who).post(written));
        let limits = limits()
            .with_requests_in_flight(1)
            .and_then(|limits| limits.with_body_read_timeout(bound))
            .unwrap();
        let served = Served::spawn(router, long(), limits, peers()).await;
        let addr = served.addr;
        let trickle = tokio::spawn(async move {
            let mut client = Client::connect(addr, "alpha").await;
            client
                .raw(
                    format!(
                        "POST {OPERATORS} HTTP/1.1\r\nHost: admin.test\r\n\
                         Content-Type: application/json\r\nContent-Length: 16\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await;
            let start = Instant::now();
            for _ in 0..16 {
                client.raw(b" ").await;
                let wait = tokio::time::timeout(Duration::from_millis(500), client.try_answer());
                if let Ok(answer) = wait.await {
                    let answered = start.elapsed();
                    let closed = client.until_closed(Duration::from_secs(2)).await;
                    return (answer, answered, closed);
                }
            }
            panic!("the trickling body was never answered");
        });
        // The cap is the trickle's: polled until its 503, then until a
        // request is served again, each within its own bound.
        let mut probe = Client::connect(addr, "beta").await;
        let start = Instant::now();
        let mut held = false;
        let served_again = loop {
            let answer = probe.request("GET", OPERATORS, "").await;
            match answer.status {
                503 => held = true,
                200 if held => break start.elapsed(),
                200 => {}
                other => panic!("unexpected {other}"),
            }
            assert!(
                start.elapsed() < Duration::from_secs(3),
                "the permit was not freed (held: {held})"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert!(served_again < Duration::from_secs(2), "{served_again:?}");
        let (answer, answered, closed) = trickle.await.unwrap();
        let answer = answer.expect("the trickling request is answered");
        assert_eq!(answer.status, 400);
        assert_eq!(answer.body, "{\"error\":\"invalid_request\"}");
        assert_eq!(answer.field("connection"), Some("close"));
        assert!(
            answered >= bound && answered < Duration::from_millis(1_500),
            "{answered:?}"
        );
        assert!(closed.is_some(), "the trickling connection closes");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "its handler was never called"
        );
        let answer = probe.request("POST", OPERATORS, "{}").await;
        assert_eq!((answer.status, answer.body.as_str()), (200, "key-beta"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        served.shutdown().await.unwrap();
    }

    /// The body read timeout bounds the whole body, from its first read,
    /// not the wait for each frame: a body whose bytes keep coming every
    /// 100 ms, faster than its 300 ms bound, but would take 2 s in all, is
    /// still answered 400 `invalid_request` with `Connection: close` at the
    /// bound (well before the trickle ends, which a timer restarted by each
    /// frame would wait for), and its handler is never called.
    #[tokio::test]
    async fn a_body_arriving_faster_than_its_bound_is_cut_at_the_bound() {
        let bound = Duration::from_millis(300);
        let gap = Duration::from_millis(100);
        let frames = 20;
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let written = {
            let calls = Arc::clone(&calls);
            move |write: crate::admin_http::write::AdminWrite<serde_json::Value>| {
                calls.fetch_add(1, Ordering::SeqCst);
                async move { write.peer.public_identity().to_owned() }
            }
        };
        let router = Router::new().route(OPERATORS, post(written));
        let limits = limits().with_body_read_timeout(bound).unwrap();
        let served = Served::spawn(router, long(), limits, peers()).await;
        let mut client = Client::connect(served.addr, "alpha").await;
        // Timed from before the head: the bound starts no earlier than
        // the body's first read, after the head is in.
        let start = Instant::now();
        client
            .raw(
                format!(
                    "POST {OPERATORS} HTTP/1.1\r\nHost: admin.test\r\n\
                     Content-Type: application/json\r\nContent-Length: {frames}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await;
        let mut answered = None;
        for _ in 0..frames {
            client.raw(b" ").await;
            if let Ok(answer) = tokio::time::timeout(gap, client.try_answer()).await {
                answered = Some((answer, start.elapsed()));
                break;
            }
        }
        let (answer, elapsed) = answered.expect("the body is cut before its last frame");
        let answer = answer.expect("the request is answered");
        assert_eq!(answer.status, 400);
        assert_eq!(answer.body, "{\"error\":\"invalid_request\"}");
        assert_eq!(answer.field("connection"), Some("close"));
        assert!(
            elapsed >= bound && elapsed < Duration::from_millis(700),
            "cut at {elapsed:?}, not at the bound counted from the first read"
        );
        let closed = client.until_closed(Duration::from_secs(2)).await;
        assert!(closed.is_some(), "the connection closes");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "its handler was never called"
        );
        served.shutdown().await.unwrap();
    }

    /// The test client's reader is cancel-safe, as the tests that read
    /// under a timeout need: an answer split at any point (inside the
    /// head, at the head's end, inside the body), whose read is cancelled
    /// while only its first part is in, is read whole by the next call,
    /// and the answer after it too, from a peer of the test's own.
    #[tokio::test]
    async fn the_clients_read_survives_a_cancel_inside_an_answer() {
        use tokio::io::AsyncWriteExt;
        let first: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 27\r\n\
                             Connection: close\r\n\r\n{\"error\":\"invalid_request\"}";
        let head_end = first.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        for (case, split) in [
            ("inside the head", 20),
            ("at the head's end", head_end),
            ("inside the body", head_end + 10),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mut client = Client::over(TcpStream::connect(addr).await.unwrap());
            let (mut peer, _) = listener.accept().await.unwrap();
            peer.write_all(&first[..split]).await.unwrap();
            let cancelled =
                tokio::time::timeout(Duration::from_millis(100), client.try_answer()).await;
            assert!(cancelled.is_err(), "{case}: no answer from a part");
            peer.write_all(&first[split..]).await.unwrap();
            peer.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
            drop(peer);
            let answer = client.try_answer().await.expect(case);
            assert_eq!(answer.status, 400, "{case}");
            assert_eq!(answer.field("connection"), Some("close"), "{case}");
            assert_eq!(answer.body, "{\"error\":\"invalid_request\"}", "{case}");
            let next = client.try_answer().await.expect(case);
            assert_eq!((next.status, next.body.as_str()), (204, ""), "{case}");
            assert!(
                client.try_answer().await.is_none(),
                "{case}: then the close"
            );
        }
    }

    /// `serve` serves the admin router of its state on each of its
    /// listeners, again and again on each (none starved): an unknown path
    /// is the router's 404 with `no-store`, reached without the store.
    #[tokio::test]
    async fn serve_serves_the_admin_router() {
        let mut listeners = Vec::new();
        for _ in 0..2 {
            listeners.push(TcpListener::bind("127.0.0.1:0").await.unwrap());
        }
        let addrs: Vec<SocketAddr> = listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap())
            .collect();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(serve(
            listeners,
            stub::handshake(peers()),
            state(Duration::from_secs(1)),
            limits(),
            async move {
                let _ = stopped.await;
            },
        ));
        let served = Served::of(addrs[0], stop, task);
        for addr in [addrs[1], addrs[0], addrs[1], addrs[1], addrs[0]] {
            let mut client = Client::connect(addr, "alpha").await;
            let answer = client.request("GET", "/admin/v1/unknown", "").await;
            assert_eq!(answer.status, 404, "{addr}");
            assert_eq!(answer.body, "{\"error\":\"not_found\"}");
            assert_eq!(answer.field("cache-control"), Some("no-store"));
        }
        served.shutdown().await.unwrap();
    }

    /// The accept rotates across the listeners: with streams waiting on
    /// both, a busy first listener (three streams queued) does not starve
    /// the second, whose one stream is the second accepted, and the third
    /// accept is the first listener's again.
    #[tokio::test]
    async fn the_accept_rotates_across_the_listeners() {
        let mut listeners = Vec::new();
        for _ in 0..2 {
            listeners.push(TcpListener::bind("127.0.0.1:0").await.unwrap());
        }
        let addrs: Vec<SocketAddr> = listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap())
            .collect();
        let mut clients = Vec::new();
        for addr in [addrs[0], addrs[0], addrs[0], addrs[1]] {
            clients.push(TcpStream::connect(addr).await.unwrap());
        }
        // Every stream reaches its listener's queue before the first accept.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let source = Listeners {
            listeners,
            next: AtomicUsize::new(0),
        };
        let mut sources = Vec::new();
        for _ in 0..4 {
            let (stream, _) = source.accept().await.unwrap();
            sources.push(stream.local_addr().unwrap());
        }
        assert_eq!(sources, [addrs[0], addrs[1], addrs[0], addrs[0]]);
    }

    /// The (virtual, in a paused test) times of a [`Scripted`] listener's
    /// accept calls.
    type Calls = Arc<Mutex<Vec<tokio::time::Instant>>>;

    /// The number of accept calls past which a [`Scripted`] listener never
    /// returns: a loop that spins without its backoff stops there, so its
    /// test fails on the count instead of the loop starving the test.
    const SPIN_GUARD: usize = 1_000;

    /// A listener whose accepts fail on cue: the first `failures` calls fail
    /// (`usize::MAX`: every call), the later ones accept on the real
    /// listener. Each call's time is recorded when it is first polled.
    struct Scripted {
        listener: TcpListener,
        failures: std::sync::atomic::AtomicUsize,
        calls: Calls,
    }

    impl Scripted {
        /// A listener on `127.0.0.1:0` whose first `failures` accepts
        /// fail, its address and its record of calls.
        async fn bind(failures: usize) -> (Self, SocketAddr, Calls) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let calls = Calls::default();
            let scripted = Self {
                listener,
                failures: failures.into(),
                calls: Arc::clone(&calls),
            };
            (scripted, addr, calls)
        }
    }

    impl AcceptSource for Scripted {
        async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
            let made = {
                let mut calls = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
                calls.push(tokio::time::Instant::now());
                calls.len()
            };
            if made > SPIN_GUARD {
                std::future::pending::<()>().await;
            }
            let failing = self
                .failures
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                })
                .is_ok();
            if failing {
                return Err(io::Error::other("a scripted accept failure"));
            }
            self.listener.accept().await
        }
    }

    /// The times of the accept calls so far.
    fn calls_of(calls: &Calls) -> Vec<tokio::time::Instant> {
        calls.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// The test-only entry to the loop: `serve_loop` over `source` (whose
    /// address is `addr`) with `handshake`, [`echo_router`], [`long`]
    /// deadlines and `limits`, run by a task, counting the tasks its
    /// `JoinSet` holds in `gauge`.
    fn spawn_loop<L, H>(
        source: L,
        addr: SocketAddr,
        handshake: H,
        limits: ServeLimits,
        gauge: &Arc<std::sync::atomic::AtomicUsize>,
    ) -> Served
    where
        L: AcceptSource + Send + Sync + 'static,
        H: Fn(TcpStream) -> stub::Handshaking + Send + 'static,
    {
        spawn_loop_with(echo_router(), source, addr, handshake, limits, gauge)
    }

    /// [`spawn_loop`] with `router` in place of [`echo_router`].
    fn spawn_loop_with<L, H>(
        router: Router,
        source: L,
        addr: SocketAddr,
        handshake: H,
        limits: ServeLimits,
        gauge: &Arc<std::sync::atomic::AtomicUsize>,
    ) -> Served
    where
        L: AcceptSource + Send + Sync + 'static,
        H: Fn(TcpStream) -> stub::Handshaking + Send + 'static,
    {
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(serve_loop(
            source,
            handshake,
            router,
            long(),
            limits,
            async move {
                let _ = stopped.await;
            },
            Held(Some(Arc::clone(gauge))),
        ));
        Served::of(addr, stop, task)
    }

    /// Waits, for at most 5 s of real time, until `gauge` reads `count`;
    /// panics if it does not.
    async fn until_held(gauge: &std::sync::atomic::AtomicUsize, count: usize) {
        let start = Instant::now();
        loop {
            let held = gauge.load(Ordering::SeqCst);
            if held == count {
                return;
            }
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "the loop holds {held} tasks, not {count}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// A failed accept is retried after the backoff and no sooner: over a
    /// window of twenty backoffs of virtual time, a listener whose every
    /// accept fails is called once at the start and once per backoff (20
    /// or 21 calls, the window's end and the last backoff's tying), never
    /// more, each call at least `ACCEPT_BACKOFF` after the one before.
    #[tokio::test(start_paused = true)]
    async fn a_failing_accept_is_retried_after_the_backoff_and_never_spins() {
        let (source, addr, calls) = Scripted::bind(usize::MAX).await;
        let gauge = Arc::default();
        let served = spawn_loop(source, addr, stub::handshake(peers()), limits(), &gauge);
        let window = ACCEPT_BACKOFF * 20;
        tokio::time::sleep(window).await;
        let made = calls_of(&calls);
        assert!(
            (20..=21).contains(&made.len()),
            "{} accept calls in {window:?}",
            made.len()
        );
        for pair in made.windows(2) {
            let gap = pair[1] - pair[0];
            assert!(gap >= ACCEPT_BACKOFF, "an accept {gap:?} after the last");
        }
        tokio::time::timeout(Duration::from_secs(5), served.shutdown())
            .await
            .expect("the loop ends at its shutdown")
            .unwrap();
    }

    /// After three failed accepts, each a backoff after the last, the
    /// loop accepts a connection (queued before it ran) and serves it. The
    /// call times are virtual, read once the fourth accept has started;
    /// the answer is then awaited in real time (a paused clock would jump
    /// to the next timer while the runtime idles on the socket).
    #[tokio::test(start_paused = true)]
    async fn after_failed_accepts_the_loop_serves_the_next_connection() {
        const FAILURES: u32 = 3;
        let (source, addr, calls) = Scripted::bind(FAILURES as usize).await;
        // No timer is pending yet, so this real I/O cannot advance the clock.
        let mut client = Client::connect(addr, "alpha").await;
        client.send("GET", OPERATORS, "").await;
        let start = tokio::time::Instant::now();
        let gauge = Arc::default();
        let served = spawn_loop(source, addr, stub::handshake(peers()), limits(), &gauge);
        // Steps of virtual time, bounded, until the fourth accept starts.
        while calls_of(&calls).len() <= FAILURES as usize {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "{} accept calls in 5 s of virtual time",
                calls_of(&calls).len()
            );
            tokio::time::sleep(ACCEPT_BACKOFF / 5).await;
        }
        let made = calls_of(&calls);
        tokio::time::resume();
        let answer = client.answer().await;
        assert_eq!((answer.status, answer.body.as_str()), (200, "key-alpha"));
        assert!(
            made.len() > FAILURES as usize,
            "{} accept calls",
            made.len()
        );
        for (index, at) in (0..=FAILURES).zip(&made) {
            let after = *at - start;
            assert!(
                after >= ACCEPT_BACKOFF * index,
                "accept call {index} at {after:?}"
            );
        }
        for pair in made[..=FAILURES as usize].windows(2) {
            let gap = pair[1] - pair[0];
            assert!(
                gap >= ACCEPT_BACKOFF,
                "an accept {gap:?} after a failed one"
            );
        }
        tokio::time::timeout(Duration::from_secs(5), served.shutdown())
            .await
            .expect("the loop ends at its shutdown")
            .unwrap();
    }

    /// A shutdown that resolves while the loop waits out an accept's
    /// backoff ends the loop at once, in less virtual time than the
    /// backoff, the listener still failing, and no accept follows it.
    #[tokio::test(start_paused = true)]
    async fn a_shutdown_during_the_backoff_ends_the_loop_at_once() {
        let (source, addr, calls) = Scripted::bind(usize::MAX).await;
        let gauge = Arc::default();
        let served = spawn_loop(source, addr, stub::handshake(peers()), limits(), &gauge);
        // No virtual time passes while this task stays runnable: the loop
        // makes its first call and enters the backoff.
        for _ in 0..100 {
            if !calls_of(&calls).is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(calls_of(&calls).len(), 1, "the loop is in its backoff");
        let start = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(5), served.shutdown())
            .await
            .expect("the loop ends at its shutdown")
            .unwrap();
        let elapsed = start.elapsed();
        assert!(elapsed < ACCEPT_BACKOFF, "the loop ended {elapsed:?} after");
        assert_eq!(calls_of(&calls).len(), 1, "no accept after the shutdown");
    }

    /// A shutdown is taken before a ready accept: a loop whose shutdown has
    /// resolved before its first poll, over a listener whose every accept
    /// is ready at once (failing), ends with no accept call. Run 32 times,
    /// so a loop that picked its branch at random would make a call in one
    /// of them all but surely.
    #[tokio::test]
    async fn a_ready_source_is_not_accepted_from_after_the_shutdown() {
        for round in 0..32 {
            let (source, addr, calls) = Scripted::bind(usize::MAX).await;
            let gauge = Arc::default();
            let served = spawn_loop(source, addr, stub::handshake(peers()), limits(), &gauge);
            // The loop's task has not run yet (one thread): the shutdown
            // resolves before its first poll.
            tokio::time::timeout(Duration::from_secs(5), served.shutdown())
                .await
                .expect("the loop ends at its shutdown")
                .unwrap();
            assert_eq!(calls_of(&calls).len(), 0, "round {round}: no accept");
        }
    }

    /// A source of streams accepted beforehand: each accept hands out the
    /// next, in order, and once none is left it opens `drained` and never
    /// returns. Each call's time is recorded when it is first polled.
    struct Queued {
        streams: Mutex<std::collections::VecDeque<(TcpStream, SocketAddr)>>,
        calls: Calls,
        drained: watch::Sender<bool>,
    }

    impl AcceptSource for Queued {
        async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
            self.calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(tokio::time::Instant::now());
            let next = self
                .streams
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front();
            match next {
                Some(accepted) => Ok(accepted),
                None => {
                    self.drained.send_replace(true);
                    std::future::pending().await
                }
            }
        }
    }

    /// Accepting is not throttled: three streams accepted beforehand are
    /// taken back to back with no virtual time passing, the third refused
    /// at its admission (the handshake sub-budget of a limit of 8
    /// connections is 2, held by the first two, whose handshakes wait until
    /// the source has run dry), and the accept after that refusal is made
    /// at once too. Then, in real time, the first two are served and the
    /// third is closed unanswered. Every wait is bounded: a handshake that
    /// is never let through refuses its connection, which fails the test.
    #[tokio::test(start_paused = true)]
    async fn queued_connections_are_accepted_without_a_backoff() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut clients = Vec::new();
        let mut streams = std::collections::VecDeque::new();
        for _ in 0..3 {
            let mut client = Client::connect(addr, "alpha").await;
            client.send("GET", OPERATORS, "").await;
            clients.push(client);
            streams.push_back(listener.accept().await.unwrap());
        }
        let calls = Calls::default();
        let (drained, mut dry) = watch::channel(false);
        let source = Queued {
            streams: Mutex::new(streams),
            calls: Arc::clone(&calls),
            drained,
        };
        // Each handshake waits until the source has run dry, so no
        // handshake ends, and no sub-budget permit is freed, before the
        // third stream's admission.
        let inner = stub::handshake(peers());
        let gate = dry.clone();
        let handshake = move |stream: TcpStream| -> stub::Handshaking {
            let inner = inner.clone();
            let mut gate = gate.clone();
            Box::pin(async move {
                let open = tokio::time::timeout(Duration::from_secs(5), gate.wait_for(|dry| *dry));
                open.await.ok()?.ok()?;
                inner(stream).await
            })
        };
        let limits = limits().with_max_connections(8).unwrap();
        let start = tokio::time::Instant::now();
        let gauge = Arc::default();
        let served = spawn_loop(source, addr, handshake, limits, &gauge);
        tokio::time::timeout(Duration::from_secs(5), dry.wait_for(|dry| *dry))
            .await
            .expect("the source runs dry")
            .unwrap();
        let made = calls_of(&calls);
        assert_eq!(made.len(), 4, "three streams and the call that ran dry");
        for (index, at) in made.iter().enumerate() {
            assert_eq!(*at, start, "accept call {index} after {:?}", *at - start);
        }
        tokio::time::resume();
        let [first, second, third] = &mut clients[..] else {
            unreachable!("three clients");
        };
        assert_eq!(first.answer().await.body, "key-alpha");
        assert_eq!(second.answer().await.body, "key-alpha");
        assert_eq!(
            third.until_closed(Duration::from_secs(5)).await,
            Some(Vec::new()),
            "the third is refused at its admission, unanswered"
        );
        tokio::time::timeout(Duration::from_secs(5), served.shutdown())
            .await
            .expect("the loop ends at its shutdown")
            .unwrap();
    }

    /// With no shutdown, the loop reaps each ended connection task as it
    /// runs: one connection held open counts one task, twelve opened and
    /// closed one after the other (six times the limit of two, so each
    /// freed its slot) leave that one, and once it closes the gauge reads
    /// zero, the loop still serving the next connection.
    #[tokio::test]
    async fn the_loop_reaps_ended_connections_while_it_runs() {
        let limits = limits().with_max_connections(2).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let gauge = Arc::default();
        let served = spawn_loop(listener, addr, stub::handshake(peers()), limits, &gauge);
        let mut open = Client::connect(addr, "beta").await;
        assert_eq!(open.request("GET", OPERATORS, "").await.body, "key-beta");
        until_held(&gauge, 1).await;
        for _ in 0..12 {
            assert_eq!(first_answer(addr, "alpha").await.body, "key-alpha");
        }
        until_held(&gauge, 1).await;
        drop(open);
        until_held(&gauge, 0).await;
        assert_eq!(first_answer(addr, "alpha").await.body, "key-alpha");
        until_held(&gauge, 0).await;
        tokio::time::timeout(Duration::from_secs(5), served.shutdown())
            .await
            .expect("the loop ends at its shutdown")
            .unwrap();
    }

    /// A connection task that panics (here in its handshake, on a first
    /// byte `!`) is reaped like any other, its panic logged at WARN, and
    /// the loop serves the next connection.
    #[tokio::test]
    async fn a_panicking_connection_task_is_reaped_and_the_loop_serves_on() {
        let capture = crate::audit_sink::test_logs::Capture::start();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let inner = stub::handshake(peers());
        let handshake = move |stream: TcpStream| -> stub::Handshaking {
            let inner = inner.clone();
            Box::pin(async move {
                let mut first = [0_u8; 1];
                let _ = stream.peek(&mut first).await;
                if first == *b"!" {
                    panic!("a scripted panic of an admin connection task");
                }
                inner(stream).await
            })
        };
        let gauge = Arc::default();
        let served = spawn_loop(listener, addr, handshake, limits(), &gauge);
        let mut panicking = Client::open(addr).await;
        panicking.raw(b"!\n").await;
        assert_eq!(
            panicking.until_closed(Duration::from_secs(5)).await,
            Some(Vec::new()),
            "the panicking task's connection closes, unanswered"
        );
        until_held(&gauge, 0).await;
        let logs = capture.logs();
        assert!(logs.contains("WARN"), "{logs}");
        assert!(logs.contains("an admin connection task panicked"), "{logs}");
        assert_eq!(first_answer(addr, "alpha").await.body, "key-alpha");
        until_held(&gauge, 0).await;
        tokio::time::timeout(Duration::from_secs(5), served.shutdown())
            .await
            .expect("the loop ends at its shutdown")
            .unwrap();
    }

    /// The drain reaps every task: an idle connection, closed at once, and
    /// a request held in its handler (never released) past the drain's
    /// grace, aborted at it; the gauge reads zero once the loop has ended.
    #[tokio::test]
    async fn the_drain_reaps_every_task() {
        let capture = crate::audit_sink::test_logs::Capture::start();
        let grace = Duration::from_millis(300);
        let limits = limits().with_drain_grace(grace).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hold = Hold::default();
        let router = Router::new()
            .route(OPERATORS, get(who))
            .route(OPERATOR, get(hold.handler()));
        let gauge = Arc::default();
        let handshake = stub::handshake(peers());
        let served = spawn_loop_with(router, listener, addr, handshake, limits, &gauge);
        let mut idle = Client::connect(addr, "alpha").await;
        assert_eq!(idle.request("GET", OPERATORS, "").await.status, 200);
        let mut held = Client::connect(addr, "beta").await;
        held.send("GET", "/admin/v1/operators/x_1", "").await;
        hold.entered().await;
        until_held(&gauge, 2).await;
        let start = Instant::now();
        tokio::time::timeout(grace + Duration::from_secs(5), served.shutdown())
            .await
            .expect("the drain ends at its grace")
            .unwrap();
        let elapsed = start.elapsed();
        assert!(
            elapsed >= grace,
            "the held request was aborted at {elapsed:?}"
        );
        assert_eq!(gauge.load(Ordering::SeqCst), 0, "every task reaped");
        let logs = capture.logs();
        assert!(logs.contains("were aborted"), "{logs}");
        assert!(
            !logs.contains("panicked"),
            "a task aborted at the grace is not a panic: {logs}"
        );
        assert_eq!(
            held.until_closed(Duration::from_secs(2)).await,
            Some(Vec::new()),
            "the held request's connection is dropped, unanswered"
        );
        assert!(idle.until_closed(Duration::from_secs(2)).await.is_some());
    }

    /// Waits for `held` (a [`Hold`] handler's answer, given once the test
    /// releases it), then panics: the connection task's panic, at a time
    /// of the test's choosing.
    async fn panic_after(held: Answering) -> String {
        let _ = held.await;
        panic!("a scripted panic of an admin request during the drain");
    }

    /// A connection task that panics during the drain is joined by the
    /// drain, which logs its panic at WARN exactly once, and the gauge
    /// reads zero. The request is in its handler when the shutdown is sent
    /// and panics only once released after it, so the loop has left its
    /// reaping arm (its shutdown arm is polled first) and the drain, not
    /// the loop, joins the task.
    #[tokio::test]
    async fn a_task_that_panics_in_the_drain_is_logged_once() {
        let capture = crate::audit_sink::test_logs::Capture::start();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hold = Hold::default();
        let held = hold.handler();
        let handler = move |peer: AdminPeer| -> Answering { Box::pin(panic_after(held(peer))) };
        let router = Router::new().route(OPERATOR, get(handler));
        let gauge = Arc::default();
        let handshake = stub::handshake(peers());
        let served = spawn_loop_with(router, listener, addr, handshake, limits(), &gauge);
        let mut client = Client::connect(addr, "alpha").await;
        client.send("GET", "/admin/v1/operators/x_1", "").await;
        hold.entered().await;
        until_held(&gauge, 1).await;
        let task = served.shutdown();
        hold.release();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the drain ends once the task has panicked")
            .unwrap();
        assert_eq!(gauge.load(Ordering::SeqCst), 0, "the task is joined");
        let logs = capture.logs();
        assert_eq!(
            logs.matches("an admin connection task panicked").count(),
            1,
            "{logs}"
        );
        assert!(
            !logs.contains("were aborted"),
            "joined before the grace: {logs}"
        );
        assert_eq!(
            client.until_closed(Duration::from_secs(2)).await,
            Some(Vec::new()),
            "the panicked request's connection is dropped, unanswered"
        );
    }
}
