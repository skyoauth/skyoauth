//! How minkgw calls an external-auth service: over mTLS, on every route of a
//! listener with the filter, and refusing the request when the call fails.
//! The service is a stand-in (`tests/integration/backend/check.ts`), so these
//! tests show the gateway's behaviour only: nothing here is evidence about
//! SkyOAuth's Check, and no conformance scenario rests on them. The listeners
//! are those of `tests/integration/env/gateways/minkgw/check.yaml`.

use std::thread::sleep;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::http::{request, request_as};

pub(crate) const PATH: &str = "/skyoauth.test.v1.EchoService/Echo";
const MESSAGE: &str = r#"{"message":"skyoauth-check"}"#;
pub(crate) const MARKER: &str = "x-skyoauth-check";

/// Calls the backend through the listener of `case`, asking the stand-in for
/// `answer`, and returns the response and the marker that names the call.
pub(crate) fn call(case: &str, answer: Option<&str>) -> ((u16, String), String) {
    let marker = format!(
        "{case}-{}-{}",
        answer.unwrap_or("allow"),
        std::process::id()
    );
    let host = format!("{case}.check.test");
    let mut headers = vec![
        ("Content-Type", "application/json"),
        ("Authorization", "Bearer standin-token"),
        (MARKER, marker.as_str()),
    ];
    if let Some(answer) = answer {
        headers.push(("x-check-standin", answer));
    }
    let response = request_as(
        "SKYOAUTH_IT_GATEWAY",
        Some(&host),
        "POST",
        PATH,
        &headers,
        MESSAGE,
    );
    (response, marker)
}

/// A JSON array the stand-in or the backend's capture serves.
pub(crate) fn list(variable: &str, path: &str) -> Vec<Value> {
    let (status, body) = request(variable, "GET", path, &[], "");
    assert_eq!(status, 200, "{path}");
    serde_json::from_str(&body).expect("a JSON array")
}

/// What the stand-in was asked about the call `marker` names, if it was.
pub(crate) fn asked(marker: &str) -> Option<Value> {
    list("SKYOAUTH_IT_CHECK", "/checks")
        .into_iter()
        .find(|check| check["headers"][MARKER] == marker)
}

pub(crate) fn reached_backend(marker: &str) -> bool {
    list("SKYOAUTH_IT_CAPTURE", "/streams")
        .iter()
        .any(|stream| stream.as_str().expect("a string").contains(marker))
}

// The control of every refusal below: the same call, allowed, is asked about
// and reaches the backend.
#[test]
#[ignore = "needs the minkgw environment"]
fn minkgw_check_an_allowed_call_is_asked_about_over_mtls_and_forwarded() {
    let (response, marker) = call("allow", None);
    assert_eq!(response, (200, MESSAGE.to_owned()));
    let check = asked(&marker).expect("the stand-in was asked");
    assert_eq!(check["client"], "skyoauth-gateway", "{check}");
    assert_eq!(check["method"], "POST", "{check}");
    assert_eq!(check["path"], PATH, "{check}");
    assert_eq!(check["host"], "allow.check.test", "{check}");
    assert_eq!(
        check["headers"]["authorization"], "Bearer standin-token",
        "{check}"
    );
    // Which key exchange the pinned minkgw negotiates is recorded, not
    // required: the job prints the stand-in's log of each handshake.
    assert!(check["handshake"]["offered"].is_array(), "{check}");
    assert!(check["handshake"]["selected"].is_string(), "{check}");
    // What the TLS policy blocks is not even offered.
    let offered = check["handshake"]["offered"].to_string();
    assert!(
        !offered.to_ascii_lowercase().contains("secp256r1"),
        "{check}"
    );
    assert!(reached_backend(&marker));
}

#[test]
#[ignore = "needs the minkgw environment"]
fn minkgw_check_a_denial_is_the_answer_and_the_backend_is_not_called() {
    let (response, marker) = call("allow", Some("deny"));
    assert_eq!(response, (403, "standin-denied".to_owned()));
    assert!(asked(&marker).is_some());
    assert!(!reached_backend(&marker));
}

/// Waits until the stand-in has answered the call it delayed, and a moment
/// more, in which a gateway that acted on the late answer would forward.
fn wait_for_the_late_answer(marker: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while asked(marker).is_none_or(|check| check["waited"] != true) {
        assert!(Instant::now() < deadline, "the delay never ended");
        sleep(Duration::from_millis(100));
    }
    sleep(Duration::from_secs(1));
}

#[test]
#[ignore = "needs the minkgw environment"]
fn minkgw_check_a_late_broken_or_failed_answer_refuses_the_call() {
    for (answer, status) in [("sleep", 504), ("malformed", 502), ("error", 502)] {
        let (response, marker) = call("allow", Some(answer));
        assert_eq!(response.0, status, "{answer}: {}", response.1);
        assert!(asked(&marker).is_some(), "{answer}: not asked");
        if answer == "sleep" {
            wait_for_the_late_answer(&marker);
        }
        assert!(!reached_backend(&marker), "{answer}: forwarded");
    }
}

#[test]
#[ignore = "needs the minkgw environment"]
fn minkgw_check_a_service_that_cannot_be_reached_as_required_refuses_the_call() {
    for (case, status) in [
        ("no-endpoints", 500),
        ("wrong-ca", 502),
        ("plaintext", 502),
        ("other-client-ca", 502),
        // A P-256 key, which the TLS policy blocks. `check.sh` saw the same
        // listener answered before it enforced the policy.
        ("p256", 502),
    ] {
        let (response, marker) = call(case, None);
        assert_eq!(response.0, status, "{case}: {}", response.1);
        assert!(asked(&marker).is_none(), "{case}: asked");
        assert!(!reached_backend(&marker), "{case}: forwarded");
    }
}

#[test]
#[ignore = "needs the minkgw environment"]
fn minkgw_check_the_filter_covers_another_route_of_the_listener() {
    let smoke = |answer: &str| {
        let headers = [("x-check-standin", answer)];
        let host = Some("allow.check.test");
        request_as("SKYOAUTH_IT_GATEWAY", host, "GET", "/smoke", &headers, "")
    };
    assert_eq!(smoke("allow"), (200, "skyoauth-gateway-smoke".to_owned()));
    assert_eq!(smoke("deny"), (403, "standin-denied".to_owned()));
}
