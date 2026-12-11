//! The WARN lines a test thread logs, captured in memory, for the tests of
//! the signature algorithm policy's WARN lines
//! (`docs/proposals/signature-algorithm-policy.md`, section 4; slice 2).
//!
//! The capture is the thread's default subscriber, so it sees what a
//! `#[tokio::test]` logs on its one thread, never another test's lines.

use std::sync::{Arc, Mutex};

use tracing::subscriber::DefaultGuard;
use tracing_subscriber::fmt::MakeWriter;

/// One parsed WARN line: its `alert`, `surface`, `object_id` (if any) and
/// `key` fields.
pub type Warn = (String, String, Option<String>, String);

/// Log output captured in memory.
#[derive(Clone, Default)]
pub struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Captured {
    type Writer = Self;

    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

impl Captured {
    /// Captures every WARN and ERROR of this thread until the guard drops.
    pub fn start() -> (Self, DefaultGuard) {
        let logs = Self::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish();
        (logs.clone(), tracing::subscriber::set_default(subscriber))
    }

    /// The lines captured so far, then cleared. Each line is a WARN, and
    /// none holds any of `secrets` (a key's bytes, coordinates or
    /// identity hash).
    pub fn take(&self, secrets: &[&str]) -> Vec<Warn> {
        let bytes = std::mem::take(&mut *self.0.lock().unwrap());
        let field = |line: &str, name: &str| {
            let start = line.find(&format!(" {name}="))? + name.len() + 2;
            let value = line[start..].split(' ').next()?;
            Some(value.trim_matches('"').to_owned())
        };
        String::from_utf8(bytes)
            .unwrap()
            .lines()
            .map(|line| {
                assert!(line.contains(" WARN "), "{line}");
                for secret in secrets {
                    assert!(!line.contains(secret), "{line}");
                }
                (
                    field(line, "alert").unwrap_or_default(),
                    field(line, "surface").unwrap_or_default(),
                    field(line, "object_id"),
                    field(line, "key").unwrap_or_default(),
                )
            })
            .collect()
    }
}

/// One expected line of [`Captured::take`]: the alert
/// `signature_algorithm.<state>` on `surface`, for `object_id`, of `key`.
pub fn warn(state: &str, surface: &str, object_id: Option<&str>, key: &str) -> Warn {
    (
        format!("signature_algorithm.{state}"),
        surface.into(),
        object_id.map(Into::into),
        key.into(),
    )
}
