//! The bounds both HTTP listeners put around a connection, outside their
//! routers: a request body's read in time ([`BodyReadBounded`]), each
//! response's write ([`WriteBounded`]), and the log lines of a repeated
//! failure ([`Throttled`]). The admin listener's serve loop sets their
//! durations from its limits, the public listener's (`public_http`) from
//! its constants.

use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use axum::{BoxError, body::Bytes};
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, Sleep},
};

/// A request body whose whole read is bounded by `timeout`: the bound
/// starts the first time the body is polled (when the handler starts to
/// read it, not when the head arrived) and covers the whole body, however
/// its bytes trickle in (not an idle bound per chunk). Past it every poll
/// fails, so the handler's read fails and the router answers as its reader
/// does (the admin router: 400 `invalid_request` through its error
/// encoder); `timed_out` tells the connection's service, which adds
/// `Connection: close` to that answer. A body never polled (a `GET`'s, or
/// one refused before the router) starts no bound. Its end and size are
/// the inner body's.
pub(crate) struct BodyReadBounded<B> {
    body: B,
    timeout: Duration,
    deadline: Option<Pin<Box<Sleep>>>,
    timed_out: Arc<AtomicBool>,
    /// Set once the body has been read to its end.
    finished: Arc<AtomicBool>,
}

impl<B> BodyReadBounded<B> {
    pub(crate) fn new(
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

/// A connection's stream whose writes are bounded: a *write phase* opens at
/// the first write, flush or shutdown after the stream was last flushed (or
/// shut down), and must end, by a flush or a shutdown that completes, within
/// `timeout`; past it every write, flush and shutdown fails with
/// `TimedOut`, so `hyper` drops the connection and its task ends, freeing
/// its slot. `hyper` flushes the stream only once its buffer is written
/// out, so a phase covers a whole response (head and body, the routers'
/// bodies being in one piece), and a close is a phase of its own. It is a
/// total deadline per phase, not a no-progress one: a client that reads a
/// byte now and then cannot stretch it. The request deadline ends when the
/// handler answers; this bound takes over from there, so a client that
/// stops reading cannot hold the connection, at its lifetime or the drain
/// included. Reads are not bounded here (`header_read_timeout` bounds the
/// wait for a head).
pub(crate) struct WriteBounded<I> {
    io: I,
    timeout: Duration,
    phase: Option<Pin<Box<Sleep>>>,
}

impl<I> WriteBounded<I> {
    pub(crate) fn new(io: I, timeout: Duration) -> Self {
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

/// The least time between two log lines of a repeated failure: a failed
/// accept, or a connection closed past the public listener's caps.
pub(crate) const LOG_INTERVAL: Duration = Duration::from_secs(10);

/// The occurrences of a repeated failure, for one log line at most per
/// [`LOG_INTERVAL`], so a persistent failure does not flood the log.
#[derive(Default)]
pub(crate) struct Throttled {
    logged: Option<Instant>,
    unlogged: u64,
}

impl Throttled {
    /// Counts an occurrence at `now`. When it is to be logged, the number
    /// of occurrences since the last line that got none.
    pub(crate) fn note(&mut self, now: Instant) -> Option<u64> {
        if self
            .logged
            .is_some_and(|logged| now.duration_since(logged) < LOG_INTERVAL)
        {
            self.unlogged = self.unlogged.saturating_add(1);
            return None;
        }
        self.logged = Some(now);
        Some(std::mem::take(&mut self.unlogged))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One log line per interval, and it counts the occurrences without
    /// one.
    #[test]
    fn a_repeated_failure_is_logged_once_per_interval() {
        let mut errors = Throttled::default();
        let start = Instant::now();
        assert_eq!(errors.note(start), Some(0));
        assert_eq!(errors.note(start), None);
        let almost = start + LOG_INTERVAL - Duration::from_millis(1);
        assert_eq!(errors.note(almost), None);
        assert_eq!(errors.note(start + LOG_INTERVAL), Some(2));
    }
}
