//! Self-test of `skyoauth_scenarios::log_scan`: each way a secret could
//! show in a log is refused, so a scan that passes a leg's log has looked
//! for it. Not a scenario.

use std::panic::{AssertUnwindSafe, catch_unwind};

use skyoauth_scenarios::log_scan::{assert_clean, shapes};
use skyoauth_scenarios::secret_scan::encodings;

const CANARY: &[u8] = b"canary-7f2c9a41-credential";

fn canary() -> [(String, Vec<u8>); 1] {
    [("the canary".to_owned(), CANARY.to_vec())]
}

/// The panic message of `assert_clean` on `log`, if it panics.
fn refusal(log: &[u8]) -> Option<String> {
    catch_unwind(AssertUnwindSafe(|| assert_clean("a log", log, &canary())))
        .err()
        .map(|panic| *panic.downcast::<String>().expect("a message"))
}

#[test]
fn a_log_without_the_secret_passes() {
    let log = b"GET /v1/items 200 user-agent=smoke authorization=<redacted> eyJ.x";
    assert_eq!(refusal(log), None);
}

#[test]
fn an_empty_log_is_refused() {
    assert_eq!(
        refusal(b"").as_deref(),
        Some("a log: an empty log, so nothing was scanned")
    );
}

#[test]
fn each_encoding_of_a_secret_is_refused_and_not_repeated() {
    for (encoding, needle) in encodings(CANARY) {
        let log = [b"before ", needle.as_slice(), b" after"].concat();
        let message = refusal(&log).unwrap_or_else(|| panic!("{encoding} passed"));
        assert!(message.contains("the canary as "), "{encoding}: {message}");
        assert!(
            !message.contains(std::str::from_utf8(&needle).expect("ASCII")),
            "{encoding}: the message repeats the secret"
        );
    }
}

#[test]
fn a_token_or_a_private_key_nobody_named_is_refused() {
    // Header {"alg":"ES256"}, payload {"sub":"a"}: signed, unsigned, and
    // cut off after the payload's dot.
    for token in [
        "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhIn0.c2ln",
        "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhIn0.",
        r#"{"token":"eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhIn0.c2"#,
    ] {
        assert_eq!(shapes(token.as_bytes()), ["a compact JWS"], "{token}");
        assert!(refusal(token.as_bytes()).is_some(), "{token}");
    }
    let pem = b"-----BEGIN EC PRIVATE KEY-----";
    assert_eq!(shapes(pem), ["a PEM private key"]);
    for not_a_token in [
        "eyJhbGciOiJFUzI1NiJ9",
        "a.b.c",
        "eyJ.abc.def",
        "PUBLIC KEY-----",
    ] {
        assert!(shapes(not_a_token.as_bytes()).is_empty(), "{not_a_token}");
    }
}
