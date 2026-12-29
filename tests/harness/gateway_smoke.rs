//! Smoke test of the `envoy-k3s` environment: the gateway that
//! `tests/integration/env/up.sh` installed serves its routes. It holds for any
//! gateway behind that script's seam. Not a conformance scenario: no registry
//! entry lists it.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// Sends `GET path` to the gateway and returns the status code and the body.
fn get(path: &str) -> (u16, String) {
    let address = std::env::var("SKYOAUTH_IT_GATEWAY")
        .expect("SKYOAUTH_IT_GATEWAY is not set: run tests/integration/env/up.sh");
    let mut stream = TcpStream::connect(&address).expect("connect to the gateway");
    let limit = Some(Duration::from_secs(10));
    stream
        .set_read_timeout(limit)
        .expect("set the read timeout");
    stream
        .set_write_timeout(limit)
        .expect("set the write timeout");
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
    )
    .expect("send the request");
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .expect("read the response");
    let (head, body) = response
        .split_once("\r\n\r\n")
        .expect("a response with a header section");
    let status = head
        .strip_prefix("HTTP/1.1 ")
        .and_then(|rest| rest.get(..3))
        .and_then(|code| code.parse().ok())
        .expect("an HTTP/1.1 status line");
    (status, body.to_owned())
}

#[test]
fn gateway_smoke_direct_response_through_the_gateway() {
    assert_eq!(get("/smoke"), (200, "skyoauth-gateway-smoke".to_owned()));
}

// The control of the test above: the answer comes from the route, not from
// whatever listens on the port.
#[test]
fn gateway_smoke_a_path_with_no_route_is_not_found() {
    assert_eq!(get("/no-such-route").0, 404);
}
