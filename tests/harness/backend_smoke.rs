//! Smoke test of the reference backend behind the gateway
//! (`tests/integration/backend`): a ConnectRPC call reaches it, and its
//! capture holds the bytes the gateway sent. Not a conformance scenario.

use crate::http::request;

#[test]
fn backend_smoke_a_call_is_answered_and_captured_as_sent() {
    let path = "/skyoauth.test.v1.EchoService/Echo";
    let message = r#"{"message":"skyoauth-backend-smoke"}"#;
    let marker = format!("smoke-{}", std::process::id());
    let answer = request(
        "SKYOAUTH_IT_GATEWAY",
        "POST",
        path,
        &[
            ("Content-Type", "application/json"),
            ("X-Skyoauth-Smoke", &marker),
        ],
        message,
    );
    assert_eq!(answer, (200, message.to_owned()));

    let (status, streams) = request("SKYOAUTH_IT_CAPTURE", "GET", "/streams", &[], "");
    assert_eq!(status, 200);
    let streams: Vec<String> = serde_json::from_str(&streams).expect("an array of streams");
    // Header names are case-insensitive, and a gateway may keep the client's;
    // the value is compared as sent.
    let sent = streams
        .iter()
        .find(|stream| {
            stream.split("\r\n").any(|line| {
                line.split_once(": ").is_some_and(|(name, value)| {
                    name.eq_ignore_ascii_case("x-skyoauth-smoke") && value == marker
                })
            })
        })
        .unwrap_or_else(|| panic!("no stream has the marked request: {streams:?}"));
    assert!(
        sent.contains(&format!("POST {path} HTTP/1.1\r\n")),
        "{sent}"
    );
    assert!(sent.contains(message), "{sent}");
}
