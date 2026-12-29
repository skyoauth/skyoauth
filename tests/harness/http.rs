//! A blocking HTTP/1.1 client for the `envoy_k3s` tests: one request per
//! connection, plain TCP, no dependency.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// Sends one request to the address the variable `variable` holds (one that
/// `tests/integration/env/up.sh` prints) and returns the status and the body.
pub fn request(
    variable: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    request_as(variable, None, method, path, headers, body)
}

/// [`request`], naming `host` in the `Host` header where it is given, and the
/// address connected to where it is not.
pub fn request_as(
    variable: &str,
    host: Option<&str>,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let address = std::env::var(variable).unwrap_or_else(|_| {
        panic!("{variable} is not set: run tests/integration/env/up.sh");
    });
    let mut stream = TcpStream::connect(&address).expect("connect");
    let limit = Some(Duration::from_secs(10));
    stream
        .set_read_timeout(limit)
        .expect("set the read timeout");
    stream
        .set_write_timeout(limit)
        .expect("set the write timeout");
    let host = host.unwrap_or(&address);
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));
    stream
        .write_all(request.as_bytes())
        .expect("send the request");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .expect("read the response");
    let response = String::from_utf8(response).expect("a UTF-8 response");
    let (head, body) = response
        .split_once("\r\n\r\n")
        .expect("a response with a header section");
    let status = head
        .strip_prefix("HTTP/1.1 ")
        .and_then(|rest| rest.get(..3))
        .and_then(|code| code.parse().ok())
        .expect("an HTTP/1.1 status line");
    (
        status,
        if is_chunked(head) {
            unchunk(body)
        } else {
            body.to_owned()
        },
    )
}

/// Whether the header section `head` declares a chunked body.
fn is_chunked(head: &str) -> bool {
    head.split("\r\n").skip(1).any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("transfer-encoding")
                && value.trim().eq_ignore_ascii_case("chunked")
        })
    })
}

/// The data of a chunked body.
fn unchunk(mut body: &str) -> String {
    let mut data = String::new();
    loop {
        let (size, rest) = body.split_once("\r\n").expect("a chunk size line");
        // A chunk extension follows the size after `;` (RFC 9112 §7.1.1).
        let size = size.split(';').next().unwrap_or(size).trim_end();
        let size = usize::from_str_radix(size, 16).expect("a chunk size");
        if size == 0 {
            return data;
        }
        data.push_str(&rest[..size]);
        body = &rest[size + 2..];
    }
}

#[test]
fn http_a_chunked_body_is_decoded() {
    assert_eq!(unchunk("7\r\nskyoaut\r\n1\r\nh\r\n0\r\n\r\n"), "skyoauth");
}

#[test]
fn http_a_chunked_header_needs_no_space_and_a_chunk_may_have_an_extension() {
    assert!(is_chunked("HTTP/1.1 200 OK\r\nTransfer-Encoding:chunked"));
    assert!(!is_chunked(
        "HTTP/1.1 200 OK\r\nX-Transfer-Encoding: chunked"
    ));
    assert_eq!(unchunk("1;a=b\r\nh\r\n0;c\r\n\r\n"), "h");
}
