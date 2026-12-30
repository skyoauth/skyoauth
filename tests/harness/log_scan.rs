//! Self-test of `skyoauth_scenarios::log_scan`: each way a secret could
//! show in a log is refused, so a scan that passes a leg's log has looked
//! for it. Not a scenario.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use skyoauth_scenarios::log_scan::{assert_clean, shapes, wait_for_marker};
use skyoauth_scenarios::secret_scan::{encodings, holds};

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
    // Bytes whose base64 has `+` and `/` where base64url has `-` and `_`,
    // and padding. The forms are written out here, so that one the scanner
    // loses fails this test.
    let secret: &[u8] = &[0xfb, 0xef, 0xbe, 0xfb, 0xff, 0xfa, 0xff];
    let forms: [(&str, &[u8]); 7] = [
        ("raw", secret),
        ("lowercase hex", b"fbefbefbfffaff"),
        ("uppercase hex", b"FBEFBEFBFFFAFF"),
        ("base64", b"+++++//6/w=="),
        ("unpadded base64", b"+++++//6/w"),
        ("base64url", b"-----__6_w=="),
        ("unpadded base64url", b"-----__6_w"),
    ];
    let scanned = encodings(secret);
    let scanned: Vec<(&str, &[u8])> = (scanned.iter())
        .map(|(name, needle)| (*name, needle.as_slice()))
        .collect();
    assert_eq!(scanned, forms);
    // The raw form above is not UTF-8, so no message could repeat it: a
    // text canary shows that the message names it and no more.
    assert_eq!(
        refusal(CANARY).as_deref(),
        Some("a log holds the canary as raw")
    );
    let secrets = [("the secret".to_owned(), secret.to_vec())];
    for (encoding, needle) in forms {
        let log = [b"before ", needle, b" after"].concat();
        let panic = catch_unwind(AssertUnwindSafe(|| assert_clean("a log", &log, &secrets)))
            .expect_err(encoding);
        let message = panic.downcast::<String>().expect("a message");
        assert!(message.contains("the secret as "), "{encoding}: {message}");
        assert!(
            !holds(message.as_bytes(), needle),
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
    assert_eq!(
        refusal(pem).as_deref(),
        Some("a log holds a PEM private key")
    );
    for not_a_token in [
        "eyJhbGciOiJFUzI1NiJ9",
        "a.b.c",
        "eyJ.abc.def",
        "PUBLIC KEY-----",
    ] {
        assert!(shapes(not_a_token.as_bytes()).is_empty(), "{not_a_token}");
    }
}

#[test]
fn a_stale_snapshot_keeps_the_wait_going_until_the_request_shows() {
    // Another request's line, whose ID starts like this one's.
    let stale = b"user-agent=\"[log-scan-00000000000001230]\"".to_vec();
    let current = [&stale[..], b"\nuser-agent=\"[log-scan-0000000000000123]\""].concat();
    let mut snapshots = [stale.clone(), stale, current.clone()].into_iter();
    let log = wait_for_marker(
        "[log-scan-0000000000000123]",
        Duration::from_secs(60),
        Duration::ZERO,
        || snapshots.next().expect("no further snapshot"),
    );
    assert_eq!(log, current);
}

#[test]
#[should_panic(expected = "no line with [log-scan-1] in the log")]
fn the_wait_gives_up_on_a_log_that_never_names_the_request() {
    wait_for_marker("[log-scan-1]", Duration::ZERO, Duration::ZERO, || {
        b"another line".to_vec()
    });
}
