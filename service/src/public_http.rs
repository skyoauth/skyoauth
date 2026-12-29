//! The public listener's serve loop: HTTP/1 on a bound [`TcpListener`],
//! with the two bounds `axum::serve` lacks, so that a stalled client can
//! keep neither a connection waiting for a head nor the process from
//! exiting.
//!
//! - A request head must be read within 10 s. `hyper`'s timer starts each
//!   time the connection waits for a head, so an idle keep-alive connection
//!   is closed after 10 s too.
//! - Once the shutdown future resolves, the listener closes, idle
//!   connections close at once, and a request in flight has 10 s to be
//!   answered; a connection still open then is aborted.
//!
//! A failed accept is retried after 50 ms, a wait the shutdown cuts short.

use std::{future::Future, time::Duration};

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
    task::{JoinError, JoinSet},
};

/// The bounds of the loop.
#[derive(Debug, Clone, Copy)]
struct Bounds {
    header_read_timeout: Duration,
    drain_grace: Duration,
}

/// The bounds [`serve`] applies.
const BOUNDS: Bounds = Bounds {
    header_read_timeout: Duration::from_secs(10),
    drain_grace: Duration::from_secs(10),
};

/// The wait after a failed accept, so a persistent error does not spin.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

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
    let (stop, stopped) = watch::channel(false);
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            Some(ended) = connections.join_next() => joined(ended),
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    connections.spawn(connection(stream, router.clone(), bounds, stopped.clone()));
                }
                Err(_) => {
                    tracing::debug!("the listener failed to accept");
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

/// Serves one connection to its end, asking it to finish once `stopped`
/// changes.
async fn connection(
    stream: TcpStream,
    router: Router,
    bounds: Bounds,
    mut stopped: watch::Receiver<bool>,
) {
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(bounds.header_read_timeout)
        .serve_connection(TokioIo::new(stream), TowerToHyperService::new(router));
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

    use axum::routing::get;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::oneshot,
        task::JoinHandle,
        time::{Instant, timeout},
    };

    use super::*;

    const HALF_A_HEAD: &[u8] = b"GET / HTTP/1.1\r\nhost: localhost\r\n";
    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nhost: localhost\r\n\r\n";
    /// Far past any bound a test sets.
    const LONG: Duration = Duration::from_secs(60);
    const DEADLINE: Duration = Duration::from_secs(20);

    async fn started(bounds: Bounds) -> (SocketAddr, oneshot::Sender<()>, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new().route("/", get(|| async { "served" }));
        let (stop, stopped) = oneshot::channel();
        let server = tokio::spawn(serve_bounded(listener, router, bounds, async {
            let _ = stopped.await;
        }));
        (addr, stop, server)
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
        let mut rest = Vec::new();
        let _ = timeout(DEADLINE, client.read_to_end(&mut rest))
            .await
            .expect("the server closes the connection");
    }

    #[tokio::test]
    async fn a_head_not_read_in_time_closes_the_connection() {
        let bounds = Bounds {
            header_read_timeout: Duration::from_millis(200),
            drain_grace: LONG,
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
            header_read_timeout: LONG,
            drain_grace: grace,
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
        assert!(asked.elapsed() >= grace);
        closed(&mut client).await;
    }

    /// An idle keep-alive connection closes at once on shutdown, and the
    /// listener with it.
    #[tokio::test]
    async fn an_idle_connection_does_not_hold_the_exit() {
        let bounds = Bounds {
            header_read_timeout: LONG,
            drain_grace: LONG,
        };
        let (addr, stop, server) = started(bounds).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(REQUEST).await.unwrap();
        answered(&mut client).await;

        stop.send(()).unwrap();
        timeout(DEADLINE, server).await.expect("it exits").unwrap();
        closed(&mut client).await;
        assert!(TcpStream::connect(addr).await.is_err());
    }
}
