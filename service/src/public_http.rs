//! The public listener's serve loop: HTTP/1 on a bound [`TcpListener`],
//! with the bounds `axum::serve` lacks, so that no client can hold a
//! connection, a task or the process past them. They are the listener's,
//! applied outside the router to every request, so a route added later
//! cannot leave one out.
//!
//! - **Head.** A request head must be read within 60 s. `hyper`'s timer
//!   starts each time the connection waits for a head, so an idle
//!   keep-alive connection is closed after 60 s too. A gateway that pools
//!   connections to this listener keeps its upstream idle timeout below
//!   that, or it may send a request on a connection this side is closing.
//! - **Body.** A request body is at most 64 KiB and must be read whole
//!   within 10 s, counted from the handler's first read of it: one deadline
//!   for the whole body, however its bytes trickle in, not an idle bound per
//!   chunk. A request that declares a longer `Content-Length` is answered
//!   413 at once, the router never called. A body of unknown length
//!   (chunked) that grows past 64 KiB, or one not read within its time,
//!   fails the handler's read, and the router answers as its extractor does
//!   (`axum`'s answer 400). An answer given before the body was read to its
//!   end carries `Connection: close`, and the connection closes after it.
//! - **Handler.** The router must answer within 30 s, the body's read
//!   included. Past it the request's future is dropped and the answer is
//!   503 with `Cache-Control: no-store` and no `Retry-After`: the outcome of
//!   a write would be unknown. A route whose own bounded waits add up to
//!   more lengthens it.
//! - **Writes.** Each write phase, a response from its first write to the
//!   flush of its last byte (the router's bodies are in one piece), or the
//!   close, must end within 10 s, or the connection is dropped. A total
//!   deadline per response, not a no-progress one: a client that reads a
//!   byte now and then cannot stretch it, and a write it stalls by reading
//!   nothing is cut after 10 s, during the drain too. A response that fits
//!   the socket buffers is written whether or not the client reads it, and
//!   the connection then waits for its next head, under the head bound.
//!   The write and the body's time are bounded as on the admin listener, by
//!   the same code.
//! - **Connections.** At most 512 connections are served at once. Past
//!   them, at most 16 more are taken as probe connections: a probe
//!   connection serves one request, whose head must come within 5 s, and
//!   closes after it (`Connection: close`). A `GET` or `HEAD` of the health
//!   probe (`/healthz`) is answered there by the router as anywhere; any
//!   other request 503 with `Retry-After: 1`, the router never called. A
//!   connection past both is closed at once, unanswered. So a probe is
//!   still answered while the listener holds its 512 connections, and fails
//!   as any request does once the 16 probe connections are taken too. That
//!   covers load, not a hostile client: one that keeps reopening
//!   connections can hold all 528, so liveness is protected from it only by
//!   the network in front. A gateway keeps its connections to one instance,
//!   summed over the gateway's replicas, at 512 or fewer: past that its
//!   requests are refused.
//! - **Drain.** Once the shutdown future resolves, the listener closes,
//!   idle connections close at once, and a request in flight has 10 s to be
//!   answered; a connection still open then is aborted.
//!
//! A failed accept is retried after 50 ms, a wait the shutdown cuts short,
//! and is logged at ERROR, at most once in 10 s; the connections closed
//! past both caps are logged at WARN, in aggregate the same way. A request
//! past the handler's bound is logged at WARN, one line each, and a body
//! not read within its time at DEBUG.

use std::{
    convert::Infallible,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use axum::{
    BoxError, Router,
    body::{Body, Bytes},
    extract::Request,
    http::{HeaderValue, Method, StatusCode, Version, header},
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
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::{JoinError, JoinSet},
    time::Instant,
};

use crate::http_bounds::{BodyReadBounded, Throttled, WriteBounded};

/// The bounds of the loop (see the module docs).
#[derive(Debug, Clone, Copy)]
struct Bounds {
    /// A request head, and an idle keep-alive connection.
    header_read_timeout: Duration,
    /// The drain, after which the connections left are aborted.
    drain_grace: Duration,
    /// A request body's size, in bytes.
    max_body: u64,
    /// A request body's whole read, from its first poll.
    body_read_timeout: Duration,
    /// The router's answer to a request, the body's read included.
    handler_timeout: Duration,
    /// Each write phase of a connection.
    response_write_timeout: Duration,
    /// The connections served at once, the probe connections not counted.
    max_connections: usize,
    /// The probe connections past `max_connections`.
    probe_connections: usize,
    /// A probe connection's one request head.
    probe_header_read_timeout: Duration,
}

/// The bounds [`serve`] applies. 512 connections, with the probe
/// connections, the admin listener's and the database pool's, stay below
/// a soft descriptor limit of 1024 at the default admin connection limit
/// and pool size; raised ones can need a higher limit.
const BOUNDS: Bounds = Bounds {
    header_read_timeout: Duration::from_secs(60),
    drain_grace: Duration::from_secs(10),
    max_body: 64 * 1024,
    body_read_timeout: Duration::from_secs(10),
    handler_timeout: Duration::from_secs(30),
    response_write_timeout: Duration::from_secs(10),
    max_connections: 512,
    probe_connections: 16,
    probe_header_read_timeout: Duration::from_secs(5),
};

/// The wait after a failed accept, so a persistent error does not spin.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// What an admitted connection is served as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Admitted {
    /// Within `max_connections`: every request, keep-alive.
    Full,
    /// Past it: one request, answered only if it is the health probe.
    Probe,
}

/// The connection caps: a slot of `max_connections`, else of
/// `probe_connections`, held until the connection's task ends.
struct Admission {
    slots: Arc<Semaphore>,
    probe_slots: Arc<Semaphore>,
}

impl Admission {
    fn new(bounds: &Bounds) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(bounds.max_connections)),
            probe_slots: Arc::new(Semaphore::new(bounds.probe_connections)),
        }
    }

    /// A slot and what it serves, without waiting; `None` past both caps.
    fn admit(&self) -> Option<(OwnedSemaphorePermit, Admitted)> {
        if let Ok(slot) = Arc::clone(&self.slots).try_acquire_owned() {
            return Some((slot, Admitted::Full));
        }
        let slot = Arc::clone(&self.probe_slots).try_acquire_owned().ok()?;
        Some((slot, Admitted::Probe))
    }
}

/// Serves `router` on `listener` until `shutdown` resolves, then drains:
/// see the module documentation.
pub async fn serve(listener: TcpListener, router: Router, shutdown: impl Future<Output = ()>) {
    serve_bounded(listener, router, BOUNDS, shutdown).await;
}

/// [`serve`] under `bounds`.
async fn serve_bounded(
    listener: TcpListener,
    router: Router,
    bounds: Bounds,
    shutdown: impl Future<Output = ()>,
) {
    let admission = Admission::new(&bounds);
    let (stop, stopped) = watch::channel(false);
    let mut connections = JoinSet::new();
    let mut accept_errors = Throttled::default();
    let mut past_caps = Throttled::default();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            Some(ended) = connections.join_next() => joined(ended),
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => match admission.admit() {
                    Some((slot, admitted)) => {
                        connections.spawn(connection(
                            stream,
                            slot,
                            admitted,
                            router.clone(),
                            bounds,
                            stopped.clone(),
                        ));
                    }
                    None => {
                        drop(stream);
                        if let Some(unlogged) = past_caps.note(Instant::now()) {
                            tracing::warn!(
                                unlogged,
                                "a connection past the listener's caps was closed"
                            );
                        }
                    }
                },
                Err(err) => {
                    if let Some(unlogged) = accept_errors.note(Instant::now()) {
                        tracing::error!(%err, unlogged, "the listener failed to accept");
                    }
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
    let drained = tokio::time::timeout(bounds.drain_grace, async {
        while let Some(ended) = connections.join_next().await {
            joined(ended);
        }
    })
    .await;
    if drained.is_err() {
        tracing::warn!("connections still open after the drain's grace were aborted");
        connections.shutdown().await;
    }
}

/// The service of one connection: the router under the body and handler
/// bounds, and on a probe connection the health probe only.
struct ConnectionService {
    router: Router,
    bounds: Bounds,
    admitted: Admitted,
}

impl ConnectionService {
    /// Answers one request: on a probe connection, a request other than
    /// the health probe 503 at once; a declared body over the size bound
    /// 413 at once; otherwise the router, its body bounded in size and time,
    /// under the handler bound. `Connection: close` on a probe connection's
    /// answer and on one given before the body was read to its end.
    async fn respond(&self, request: Request<Incoming>) -> Response {
        let version = request.version();
        if self.admitted == Admitted::Probe && !is_probe(&request) {
            let mut refused = closing(bare(StatusCode::SERVICE_UNAVAILABLE), version);
            refused
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            return refused;
        }
        let max_body = self.bounds.max_body;
        if request
            .body()
            .size_hint()
            .exact()
            .is_some_and(|length| length > max_body)
        {
            tracing::debug!("a request body over the size bound was refused");
            return closing(bare(StatusCode::PAYLOAD_TOO_LARGE), version);
        }
        let timed_out = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(request.body().is_end_stream()));
        let request = request.map(|body| {
            Body::new(SizeBounded {
                body: BodyReadBounded::new(
                    body,
                    self.bounds.body_read_timeout,
                    Arc::clone(&timed_out),
                    Arc::clone(&finished),
                ),
                left: max_body,
            })
        });
        let router = TowerToHyperService::new(self.router.clone());
        let mut response =
            match tokio::time::timeout(self.bounds.handler_timeout, router.call(request)).await {
                Ok(answered) => answered.unwrap_or_else(|never| match never {}),
                Err(_elapsed) => {
                    tracing::warn!("a request passed the public listener's handler bound");
                    bare(StatusCode::SERVICE_UNAVAILABLE)
                }
            };
        if timed_out.load(Ordering::Relaxed) {
            tracing::debug!("a request body was not read within its bound");
        }
        if self.admitted == Admitted::Probe || !finished.load(Ordering::Relaxed) {
            response = closing(response, version);
        }
        response
    }
}

/// Whether `request` is the health probe: a `GET` or `HEAD` of its path.
fn is_probe(request: &Request<Incoming>) -> bool {
    matches!(*request.method(), Method::GET | Method::HEAD)
        && request.uri().path() == crate::HEALTH_PATH
}

/// An answer of the listener's own: `status`, no body, `Cache-Control:
/// no-store`.
fn bare(status: StatusCode) -> Response {
    let mut response = status.into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `response` with `Connection: close`, after which `hyper` closes the
/// connection, in the request's `version`: to an HTTP/1.0 request asking for
/// keep-alive, `hyper` would add `keep-alive` to an HTTP/1.1 answer's
/// `Connection` field.
fn closing(mut response: Response, version: Version) -> Response {
    *response.version_mut() = version;
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
}

/// A request body cut at its size bound: once more than `left` bytes have
/// come, its read fails, so a body of unknown length (chunked) is bounded
/// as one that declares its length is. Its end and size are the inner
/// body's.
struct SizeBounded<B> {
    body: B,
    left: u64,
}

impl<B> HttpBody for SizeBounded<B>
where
    B: HttpBody<Data = Bytes, Error = BoxError> + Unpin,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        let polled = ready!(Pin::new(&mut this.body).poll_frame(cx));
        if let Some(Ok(frame)) = &polled
            && let Some(data) = frame.data_ref()
        {
            let length = u64::try_from(data.len()).unwrap_or(u64::MAX);
            let Some(left) = this.left.checked_sub(length) else {
                let over = io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the request body is over its size bound",
                );
                return Poll::Ready(Some(Err(over.into())));
            };
            this.left = left;
        }
        Poll::Ready(polled)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// Serves one connection to its end, under the bounds of what it was
/// `admitted` as, asking it to finish once `stopped` changes; its `slot`
/// is freed when it ends.
async fn connection(
    stream: TcpStream,
    _slot: OwnedSemaphorePermit,
    admitted: Admitted,
    router: Router,
    bounds: Bounds,
    mut stopped: watch::Receiver<bool>,
) {
    let service = Arc::new(ConnectionService {
        router,
        bounds,
        admitted,
    });
    let header_read_timeout = match admitted {
        Admitted::Full => bounds.header_read_timeout,
        Admitted::Probe => bounds.probe_header_read_timeout,
    };
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(header_read_timeout)
        .keep_alive(admitted == Admitted::Full);
    let connection = builder.serve_connection(
        TokioIo::new(WriteBounded::new(stream, bounds.response_write_timeout)),
        service_fn(move |request: Request<Incoming>| {
            let service = Arc::clone(&service);
            async move { Ok::<_, Infallible>(service.respond(request).await) }
        }),
    );
    tokio::pin!(connection);
    // An error ends the one connection and says nothing of the server.
    tokio::select! {
        _ = connection.as_mut() => {}
        _ = stopped.changed() => {
            connection.as_mut().graceful_shutdown();
            let _ = connection.await;
        }
    }
}

/// One connection task joined from the loop's `JoinSet`: one that panicked
/// is logged at WARN.
fn joined(ended: Result<(), JoinError>) {
    if ended.is_err_and(|err| err.is_panic()) {
        tracing::warn!("a connection task panicked");
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use axum::routing::{get, post};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::oneshot,
        task::JoinHandle,
        time::{Instant, timeout},
    };

    use super::*;

    const HALF_A_HEAD: &[u8] = b"GET / HTTP/1.1\r\nhost: localhost\r\n";
    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nhost: localhost\r\n\r\n";
    const PROBE: &[u8] = b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n";
    /// Far past any bound a test sets.
    const LONG: Duration = Duration::from_secs(60);
    const DEADLINE: Duration = Duration::from_secs(20);
    /// A short bound a test sets.
    const SHORT: Duration = Duration::from_millis(200);
    /// The size of `/large`'s answer: far more than the loopback's socket
    /// buffers hold.
    const LARGE: usize = 64 * 1024 * 1024;

    /// Bounds no test reaches but the one it sets.
    const LOOSE: Bounds = Bounds {
        header_read_timeout: LONG,
        drain_grace: LONG,
        max_body: 1024 * 1024,
        body_read_timeout: LONG,
        handler_timeout: LONG,
        response_write_timeout: LONG,
        max_connections: 64,
        probe_connections: 64,
        probe_header_read_timeout: LONG,
    };

    /// `/` answers `served`, the health probe `healthy`, `POST /echo` the
    /// length of its body, `/stall` never, and `/large` [`LARGE`] bytes.
    fn router() -> Router {
        Router::new()
            .route("/", get(|| async { "served" }))
            .route(crate::HEALTH_PATH, get(|| async { "healthy" }))
            .route(
                "/echo",
                post(|body: Bytes| async move { body.len().to_string() }),
            )
            .route("/stall", get(std::future::pending::<&'static str>))
            .route("/large", get(|| async { vec![b'x'; LARGE] }))
            .route("/panic", get(panicking))
    }

    async fn panicking() -> &'static str {
        panic!("the test handler panics")
    }

    /// Connects until a connection is served as a full one, keep-alive: the
    /// slot of the one before is free. A slot not freed fails the deadline.
    async fn full_connection(addr: SocketAddr) -> TcpStream {
        let asked = Instant::now();
        loop {
            let mut client = TcpStream::connect(addr).await.unwrap();
            let _ = client.write_all(REQUEST).await;
            // The whole answer, so that none of it is left for the caller.
            let mut answer = Vec::new();
            let mut buffer = [0; 256];
            while !answer.ends_with(b"served") {
                match timeout(DEADLINE, client.read(&mut buffer)).await {
                    Ok(Ok(n @ 1..)) => answer.extend_from_slice(&buffer[..n]),
                    _ => break,
                }
            }
            let answer = String::from_utf8_lossy(&answer);
            if answer.starts_with("HTTP/1.1 200")
                && answer.ends_with("served")
                && !answer.contains("connection: close")
            {
                return client;
            }
            assert!(asked.elapsed() < DEADLINE, "the slot was not freed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The bounds [`serve`] applies are the documented ones.
    #[test]
    fn the_bounds_are_the_documented_ones() {
        let Bounds {
            header_read_timeout,
            drain_grace,
            max_body,
            body_read_timeout,
            handler_timeout,
            response_write_timeout,
            max_connections,
            probe_connections,
            probe_header_read_timeout,
        } = BOUNDS;
        assert_eq!(header_read_timeout, Duration::from_secs(60));
        assert_eq!(drain_grace, Duration::from_secs(10));
        assert_eq!(max_body, 64 * 1024);
        assert_eq!(body_read_timeout, Duration::from_secs(10));
        assert_eq!(handler_timeout, Duration::from_secs(30));
        assert_eq!(response_write_timeout, Duration::from_secs(10));
        assert_eq!(max_connections, 512);
        assert_eq!(probe_connections, 16);
        assert_eq!(probe_header_read_timeout, Duration::from_secs(5));
    }

    /// A connection's slot is freed however it ends: closed by the client,
    /// by the server at a bound, or by a handler's panic. Probe slots too.
    #[tokio::test]
    async fn a_connections_slot_is_freed_however_it_ends() {
        let bounds = Bounds {
            max_connections: 1,
            probe_connections: 1,
            header_read_timeout: SHORT,
            ..LOOSE
        };
        let (addr, _stop, _server) = started(bounds).await;
        // Closed by the client.
        drop(full_connection(addr).await);
        // By the server, at the head bound.
        let mut client = full_connection(addr).await;
        client.write_all(HALF_A_HEAD).await.unwrap();
        closed(&mut client).await;
        // By a panic.
        let mut client = full_connection(addr).await;
        client
            .write_all(b"GET /panic HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(until_closed(&mut client).await, "");
        // The same listener serves again: the panic freed the slot.
        drop(full_connection(addr).await);

        // The one probe slot, past a held connection: one probe after another.
        let bounds = Bounds {
            max_connections: 1,
            probe_connections: 1,
            ..LOOSE
        };
        let (addr, _stop, _server) = started(bounds).await;
        let _full = full_connection(addr).await;
        for request in [PROBE, REQUEST, PROBE] {
            let asked = Instant::now();
            loop {
                let mut probe = TcpStream::connect(addr).await.unwrap();
                let _ = probe.write_all(request).await;
                if !until_closed(&mut probe).await.is_empty() {
                    break;
                }
                assert!(asked.elapsed() < DEADLINE, "the probe slot was not freed");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    async fn started(bounds: Bounds) -> (SocketAddr, oneshot::Sender<()>, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        let server = tokio::spawn(serve_bounded(listener, router(), bounds, async {
            let _ = stopped.await;
        }));
        (addr, stop, server)
    }

    /// Reads one answer's head, through its blank line.
    async fn head(client: &mut TcpStream) -> String {
        let mut read = Vec::new();
        while !read.ends_with(b"\r\n\r\n") {
            let mut byte = [0; 1];
            let n = timeout(DEADLINE, client.read(&mut byte))
                .await
                .expect("an answer")
                .unwrap();
            assert!(n > 0, "closed before the answer: {read:?}");
            read.push(byte[0]);
        }
        String::from_utf8(read).unwrap()
    }

    /// Everything read until the server closes the connection, by FIN or
    /// reset.
    async fn until_closed(client: &mut TcpStream) -> String {
        let mut read = Vec::new();
        let mut buffer = [0; 4096];
        loop {
            match timeout(DEADLINE, client.read(&mut buffer))
                .await
                .expect("the server closes the connection")
            {
                Ok(0) | Err(_) => break,
                Ok(n) => read.extend_from_slice(&buffer[..n]),
            }
        }
        String::from_utf8_lossy(&read).into_owned()
    }

    /// Reads until the answer to [`REQUEST`] is whole.
    async fn answered(client: &mut TcpStream) {
        let mut read = Vec::new();
        while !read.ends_with(b"served") {
            let mut buffer = [0; 256];
            let n = timeout(DEADLINE, client.read(&mut buffer))
                .await
                .expect("an answer")
                .unwrap();
            assert!(n > 0, "closed before the answer");
            read.extend_from_slice(&buffer[..n]);
        }
        assert!(read.starts_with(b"HTTP/1.1 200"));
    }

    /// Reads until the server closes the connection, by FIN or reset.
    async fn closed(client: &mut TcpStream) {
        until_closed(client).await;
    }

    #[tokio::test]
    async fn a_head_not_read_in_time_closes_the_connection() {
        let bounds = Bounds {
            header_read_timeout: SHORT,
            ..LOOSE
        };
        let (addr, _stop, _server) = started(bounds).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(HALF_A_HEAD).await.unwrap();
        closed(&mut client).await;
    }

    /// A partly sent head holds the drain to its grace and no longer, and
    /// not less: the request may still be completed within it.
    #[tokio::test]
    async fn a_partly_sent_head_holds_the_exit_no_longer_than_the_grace() {
        let grace = Duration::from_millis(500);
        let bounds = Bounds {
            drain_grace: grace,
            ..LOOSE
        };
        let (addr, stop, server) = started(bounds).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(HALF_A_HEAD).await.unwrap();
        // A later connection answered: the first one has been accepted.
        let mut other = TcpStream::connect(addr).await.unwrap();
        other.write_all(REQUEST).await.unwrap();
        answered(&mut other).await;

        let asked = Instant::now();
        stop.send(()).unwrap();
        timeout(DEADLINE, server).await.expect("it exits").unwrap();
        let waited = asked.elapsed();
        assert!(waited >= grace, "{waited:?}");
        // A ceiling near the grace, with slack for a busy machine.
        assert!(waited < grace + Duration::from_secs(5), "{waited:?}");
        closed(&mut client).await;
    }

    /// An idle keep-alive connection closes at once on shutdown, and the
    /// listener with it.
    #[tokio::test]
    async fn an_idle_connection_does_not_hold_the_exit() {
        let (addr, stop, server) = started(LOOSE).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(REQUEST).await.unwrap();
        answered(&mut client).await;

        stop.send(()).unwrap();
        timeout(DEADLINE, server).await.expect("it exits").unwrap();
        closed(&mut client).await;
        assert!(TcpStream::connect(addr).await.is_err());
    }

    /// A body within the size bound is the router's; one that declares a
    /// longer `Content-Length` is 413 at once, the router never called,
    /// and the connection closes after it.
    #[tokio::test]
    async fn a_declared_body_over_the_size_bound_is_413_and_closes() {
        let bounds = Bounds {
            max_body: 16,
            ..LOOSE
        };
        let (addr, _stop, _server) = started(bounds).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        let within = b"POST /echo HTTP/1.1\r\nhost: localhost\r\ncontent-length: 16\r\n\r\n";
        client.write_all(within).await.unwrap();
        client.write_all(&[b'x'; 16]).await.unwrap();
        let answer = head(&mut client).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        let mut length = [0; 2];
        client.read_exact(&mut length).await.unwrap();
        assert_eq!(&length, b"16");

        let over = b"POST /echo HTTP/1.1\r\nhost: localhost\r\ncontent-length: 17\r\n\r\n";
        client.write_all(over).await.unwrap();
        let answer = until_closed(&mut client).await;
        assert!(answer.starts_with("HTTP/1.1 413"), "{answer}");
        assert!(answer.contains("connection: close\r\n"), "{answer}");

        // An HTTP/1.0 request asking for keep-alive is told `close` alone.
        let mut client = TcpStream::connect(addr).await.unwrap();
        let old = b"POST /echo HTTP/1.0\r\nconnection: keep-alive\r\ncontent-length: 17\r\n\r\n";
        client.write_all(old).await.unwrap();
        let answer = until_closed(&mut client).await;
        assert!(answer.starts_with("HTTP/1.0 413"), "{answer}");
        assert!(answer.contains("connection: close\r\n"), "{answer}");
        assert!(!answer.contains("keep-alive"), "{answer}");
    }

    /// A chunked body that grows past the size bound fails the handler's
    /// read: the router's answer is not the handler's, and the connection
    /// closes after it.
    #[tokio::test]
    async fn a_chunked_body_over_the_size_bound_fails_its_read_and_closes() {
        let bounds = Bounds {
            max_body: 16,
            ..LOOSE
        };
        let (addr, _stop, _server) = started(bounds).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(
                b"POST /echo HTTP/1.1\r\nhost: localhost\r\ntransfer-encoding: chunked\r\n\r\n\
                  11\r\nxxxxxxxxxxxxxxxxx\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
        let answer = until_closed(&mut client).await;
        assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
        assert!(answer.contains("connection: close\r\n"), "{answer}");
    }

    /// A body that does not come whole within its time fails the handler's
    /// read, and the connection closes after the answer.
    #[tokio::test]
    async fn a_body_not_read_in_time_fails_its_read_and_closes() {
        let bounds = Bounds {
            body_read_timeout: SHORT,
            ..LOOSE
        };
        let (addr, _stop, _server) = started(bounds).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"POST /echo HTTP/1.1\r\nhost: localhost\r\ncontent-length: 10\r\n\r\nx")
            .await
            .unwrap();
        let answer = until_closed(&mut client).await;
        assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
        assert!(answer.contains("connection: close\r\n"), "{answer}");
    }

    /// A handler that does not answer within its bound is answered 503,
    /// `Cache-Control: no-store`, no `Retry-After`, and the connection
    /// serves on.
    #[tokio::test]
    async fn a_handler_past_its_bound_is_503() {
        let bounds = Bounds {
            handler_timeout: SHORT,
            ..LOOSE
        };
        let (addr, _stop, _server) = started(bounds).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /stall HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .await
            .unwrap();
        let answer = head(&mut client).await;
        assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
        assert!(answer.contains("cache-control: no-store\r\n"), "{answer}");
        assert!(!answer.contains("retry-after"), "{answer}");
        assert!(!answer.contains("connection: close"), "{answer}");
        client.write_all(REQUEST).await.unwrap();
        answered(&mut client).await;
    }

    /// A client that reads no more of a response than its status is dropped
    /// at the write bound: at the shutdown, with a drain's grace far
    /// longer, the server exits once the bound has passed, and the client
    /// then reads a cut response.
    #[tokio::test]
    async fn a_client_that_does_not_read_is_dropped_at_the_write_bound() {
        let bounds = Bounds {
            response_write_timeout: SHORT,
            ..LOOSE
        };
        let (addr, stop, server) = started(bounds).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        let asked = Instant::now();
        client
            .write_all(b"GET /large HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut status = [0; 12];
        timeout(DEADLINE, client.read_exact(&mut status))
            .await
            .expect("an answer")
            .unwrap();
        assert_eq!(&status, b"HTTP/1.1 200");

        stop.send(()).unwrap();
        timeout(DEADLINE, server)
            .await
            .expect("the stalled write does not hold the exit")
            .unwrap();
        // Dropped at the bound given, not before it and not at the default.
        let waited = asked.elapsed();
        assert!(waited >= SHORT, "{waited:?}");
        assert!(waited < SHORT + Duration::from_secs(5), "{waited:?}");
        let mut read = status.len();
        let mut buffer = vec![0; 64 * 1024];
        while let Ok(Ok(n @ 1..)) = timeout(DEADLINE, client.read(&mut buffer)).await {
            read += n;
        }
        assert!(read < LARGE, "{read} bytes read");
    }

    /// Past the connection cap, a probe connection answers the health
    /// probe and closes, refuses any other request with 503 and
    /// `Retry-After: 1`, and past the probe connections too a connection is
    /// closed at once, unanswered.
    #[tokio::test]
    async fn past_the_connection_cap_only_the_probe_is_answered() {
        let bounds = Bounds {
            max_connections: 1,
            probe_connections: 2,
            ..LOOSE
        };
        let (addr, _stop, _server) = started(bounds).await;
        // Holds the one connection slot, idle.
        let mut full = TcpStream::connect(addr).await.unwrap();
        full.write_all(REQUEST).await.unwrap();
        answered(&mut full).await;
        // Accepted in order: the two probe connections, then one past both.
        let mut refused = TcpStream::connect(addr).await.unwrap();
        let mut probe = TcpStream::connect(addr).await.unwrap();
        let mut past = TcpStream::connect(addr).await.unwrap();
        let _ = past.write_all(REQUEST).await;
        assert_eq!(until_closed(&mut past).await, "");

        refused.write_all(REQUEST).await.unwrap();
        let answer = until_closed(&mut refused).await;
        assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
        assert!(answer.contains("retry-after: 1\r\n"), "{answer}");
        assert!(answer.contains("connection: close\r\n"), "{answer}");

        probe.write_all(PROBE).await.unwrap();
        let answer = until_closed(&mut probe).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.contains("connection: close\r\n"), "{answer}");
        assert!(answer.ends_with("healthy"), "{answer}");

        // The full connection still serves.
        full.write_all(REQUEST).await.unwrap();
        answered(&mut full).await;
    }

    /// A probe connection's head has its own, shorter bound.
    #[tokio::test]
    async fn a_probe_connections_head_is_bounded() {
        let bounds = Bounds {
            max_connections: 1,
            probe_connections: 1,
            probe_header_read_timeout: SHORT,
            ..LOOSE
        };
        let (addr, _stop, _server) = started(bounds).await;
        let mut full = TcpStream::connect(addr).await.unwrap();
        full.write_all(REQUEST).await.unwrap();
        answered(&mut full).await;
        let mut probe = TcpStream::connect(addr).await.unwrap();
        probe.write_all(HALF_A_HEAD).await.unwrap();
        closed(&mut probe).await;
    }
}
