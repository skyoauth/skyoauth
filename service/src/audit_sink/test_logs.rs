//! A `tracing` capture for the audit sink's unit tests that holds under
//! parallel test threads.
//!
//! A scoped subscriber (`tracing::subscriber::set_default`) is not enough:
//! `tracing` caches each callsite's interest process-wide, and a callsite
//! first reached on a thread with no subscriber (another test running in
//! parallel) can be cached as never enabled, so the capturing test sees
//! nothing. Here one global subscriber is installed once for the whole
//! test binary. Its filter is dynamic (it never caches `never`): it passes
//! the events of this crate on a thread that is capturing, and its writer
//! appends them to that thread's buffer. A test captures what is logged on
//! its own thread, so it runs on a `current_thread` runtime.

use std::{cell::RefCell, io, sync::Once};

use tracing_subscriber::{Layer as _, filter::dynamic_filter_fn, layer::SubscriberExt as _};

thread_local! {
    /// This thread's captured lines while a [`Capture`] is alive.
    static BUFFER: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

/// Captures, until dropped, every line this crate logs on the current
/// thread.
pub(super) struct Capture {
    /// A capture belongs to its thread.
    _thread: std::marker::PhantomData<*const ()>,
}

impl Capture {
    pub(super) fn start() -> Self {
        install();
        BUFFER.with(|buffer| *buffer.borrow_mut() = Some(Vec::new()));
        Self {
            _thread: std::marker::PhantomData,
        }
    }

    /// The lines captured so far.
    pub(super) fn logs(&self) -> String {
        let bytes = BUFFER.with(|buffer| buffer.borrow().clone().unwrap_or_default());
        String::from_utf8(bytes).expect("the log lines are UTF-8")
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        let _ = BUFFER.try_with(|buffer| *buffer.borrow_mut() = None);
    }
}

fn capturing() -> bool {
    BUFFER
        .try_with(|buffer| buffer.borrow().is_some())
        .unwrap_or(false)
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
                capturing() && metadata.target().starts_with("skyoauth_service")
            }));
        tracing::subscriber::set_global_default(tracing_subscriber::registry().with(layer))
            .expect("no other global subscriber in the unit tests");
    });
}
