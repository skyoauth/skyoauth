//! What a log must not hold: a credential a test sent, in any encoding
//! `secret_scan` knows, and two shapes for what a test cannot know in
//! advance (a token a service or a mock made): a compact JWS and a PEM
//! private key (tasks T20.6, "never JWT/key bytes").
//!
//! A scan of nothing passes nothing: [`assert_clean`] refuses an empty log.
//! A caller still has to show that the log covers what it judges, for
//! example by waiting for a line about its own request.

use std::thread::sleep;
use std::time::{Duration, Instant};

use crate::secret_scan;

/// The shapes of secrets `log` holds, each named once.
pub fn shapes(log: &[u8]) -> Vec<&'static str> {
    let mut found = Vec::new();
    if (0..log.len()).any(|at| is_compact_jws(&log[at..])) {
        found.push("a compact JWS");
    }
    if secret_scan::holds(log, b"PRIVATE KEY-----") {
        found.push("a PEM private key");
    }
    found
}

/// Whether `text` starts with a JWS header and payload: two base64url
/// segments that open a JSON object (`eyJ`), each followed by a dot. The
/// signature is not asked for, so an unsigned or a cut-off token is found
/// too.
fn is_compact_jws(text: &[u8]) -> bool {
    let segment = |text: &[u8]| {
        // The prefix first: counting from every offset of a long run of
        // these characters would take quadratic time.
        if !text.starts_with(b"eyJ") {
            return None;
        }
        let length = (text.iter())
            .take_while(|b| b.is_ascii_alphanumeric() || **b == b'-' || **b == b'_')
            .count();
        (text.get(length) == Some(&b'.')).then_some(length + 1)
    };
    segment(text).is_some_and(|header| segment(&text[header..]).is_some())
}

/// Takes a snapshot of a log, `pause` apart, until one holds `marker`, and
/// returns that one. The marker names one request: it must be new for it
/// and delimited, so that no line about another request holds it. Panics
/// after `patience`.
pub fn wait_for_marker(
    marker: &str,
    patience: Duration,
    pause: Duration,
    mut snapshot: impl FnMut() -> Vec<u8>,
) -> Vec<u8> {
    let deadline = Instant::now() + patience;
    loop {
        let log = snapshot();
        if secret_scan::holds(&log, marker.as_bytes()) {
            return log;
        }
        assert!(
            Instant::now() < deadline,
            "no line with {marker} in the log"
        );
        sleep(pause);
    }
}

/// Panics if the log `log` of `what` is empty, or holds one of `secrets`
/// (name, bytes) or a shape of [`shapes`]. The message names what was
/// found, never its bytes.
pub fn assert_clean(what: &str, log: &[u8], secrets: &[(String, Vec<u8>)]) {
    assert!(
        !log.is_empty(),
        "{what}: an empty log, so nothing was scanned"
    );
    let mut found = secret_scan::found(log, secrets);
    found.extend(shapes(log).into_iter().map(str::to_owned));
    assert!(found.is_empty(), "{what} holds {}", found.join(", "));
}
