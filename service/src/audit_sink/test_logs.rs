//! A `tracing` capture for the audit sink's unit tests (and the admin serve
//! loop's) that holds under parallel test threads.
//!
//! A scoped subscriber (`tracing::subscriber::set_default`) is not enough:
//! `tracing` caches each callsite's interest process-wide, and a callsite
//! first reached on a thread with no subscriber (another test running in
//! parallel) can be cached as never enabled, so the capturing test sees
//! nothing. Here one global subscriber is installed once for the whole
//! test binary. Its filter is dynamic (it never caches `never`): it passes
//! the events of this crate on a thread that is capturing (or of every
//! target, [`Capture::all_targets`]), and its writer appends them to that
//! thread's buffer. The subscriber is installed with `try_init`, which also
//! routes the `log` records of the dependencies that use `log` rather than
//! `tracing` into it, as the server's own `init` does. A test captures what
//! is logged on its own thread, so it runs on a `current_thread` runtime.

use std::{
    cell::{Cell, RefCell},
    io,
    sync::Once,
};

use tracing_subscriber::{
    Layer as _, filter::dynamic_filter_fn, layer::SubscriberExt as _, util::SubscriberInitExt as _,
};

thread_local! {
    /// This thread's captured lines while a [`Capture`] is alive.
    static BUFFER: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
    /// Whether this thread's [`Capture`] takes every target, not only this
    /// crate's.
    static ALL_TARGETS: Cell<bool> = const { Cell::new(false) };
}

/// Captures, until dropped, every line this crate logs on the current
/// thread.
pub(crate) struct Capture {
    /// A capture belongs to its thread.
    _thread: std::marker::PhantomData<*const ()>,
}

impl Capture {
    /// Captures this crate's lines only (a test's own `sqlx` statements
    /// stay out).
    pub(crate) fn start() -> Self {
        Self::begin(false)
    }

    /// Captures every line logged on this thread, whatever its target:
    /// `rustls`'s, `tokio-rustls`'s or `sqlx`'s as well as this crate's.
    pub(super) fn all_targets() -> Self {
        Self::begin(true)
    }

    fn begin(all: bool) -> Self {
        install();
        ALL_TARGETS.with(|flag| flag.set(all));
        BUFFER.with(|buffer| *buffer.borrow_mut() = Some(Vec::new()));
        Self {
            _thread: std::marker::PhantomData,
        }
    }

    /// The lines captured so far.
    pub(crate) fn logs(&self) -> String {
        let bytes = BUFFER.with(|buffer| buffer.borrow().clone().unwrap_or_default());
        String::from_utf8(bytes).expect("the log lines are UTF-8")
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        let _ = BUFFER.try_with(|buffer| *buffer.borrow_mut() = None);
        let _ = ALL_TARGETS.try_with(|flag| flag.set(false));
    }
}

/// Whether a line of `target` is captured on this thread.
fn capturing(target: &str) -> bool {
    BUFFER
        .try_with(|buffer| buffer.borrow().is_some())
        .unwrap_or(false)
        && (ALL_TARGETS.try_with(Cell::get).unwrap_or(false)
            || target.starts_with("skyoauth_service"))
}

/// Appends to the current thread's buffer, if it is capturing.
struct ThreadWriter;

impl io::Write for ThreadWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let _ = BUFFER.try_with(|buffer| {
            if let Some(buffer) = buffer.borrow_mut().as_mut() {
                buffer.extend_from_slice(bytes);
            }
        });
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Installs the global subscriber, once per test binary. No other unit
/// test of the crate installs a global one.
fn install() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let layer = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(|| ThreadWriter)
            // A dynamic filter: its interest is `sometimes`, never cached
            // as `always` or `never` (`filter_fn`'s would be).
            .with_filter(dynamic_filter_fn(|metadata, _| {
                capturing(metadata.target())
            }));
        tracing_subscriber::registry()
            .with(layer)
            .try_init()
            .expect("no other global subscriber in the unit tests");
    });
}
