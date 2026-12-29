//! A blocking HTTP/1.1 client for the self-tests of the provider mocks
//! (`harness::github_oidc_mock`, `harness::token_review_mock`): one request
//! per connection to a URL the mock gives, plain or over TLS trusting the
//! fixture CA `server_ca` (`mock_http::tls_server_ca`). It reads the answer
//! to the end, as the mock closes each connection after it, and parses
//! `Content-Length` framing only, the mock's. Not a client of the service.

use std::{
    io::{Read, Write},
    net::TcpStream,
    sync::Arc,
};

use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned, crypto::aws_lc_rs};
use serde_json::Value;
use skyoauth_scenarios::mock_http::{DEADLINE, tls_server_ca};

/// An answer: status, headers (names lowercased) and body.
#[derive(Debug)]
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl Answer {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("a JSON body")
    }
}

/// `GET url`.
pub(crate) fn get(url: &str) -> Answer {
    request("GET", url, &[], b"")
}

/// `method url` with `headers` and `body` (sent with `Content-Length`).
pub(crate) fn request(method: &str, url: &str, headers: &[(&str, &str)], body: &[u8]) -> Answer {
    let (tls, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        panic!("not an http(s) URL: {url}");
    };
    let (authority, target) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let target = if target.is_empty() { "/" } else { target };
    let mut message = format!("{method} {target} HTTP/1.1\r\nhost: {authority}\r\n");
    for (name, value) in headers {
        message.push_str(&format!("{name}: {value}\r\n"));
    }
    message.push_str(&format!(
        "content-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    ));
    let mut bytes = message.into_bytes();
    bytes.extend_from_slice(body);

    let stream = TcpStream::connect(authority).expect("connect to the mock");
    stream.set_read_timeout(Some(DEADLINE)).unwrap();
    stream.set_write_timeout(Some(DEADLINE)).unwrap();
    let raw = if tls {
        let mut roots = RootCertStore::empty();
        roots.add(tls_server_ca()).unwrap();
        let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let host = authority.rsplit_once(':').unwrap().0;
        let name = host.to_owned().try_into().expect("a server name");
        let connection = ClientConnection::new(Arc::new(config), name).unwrap();
        exchange(StreamOwned::new(connection, stream), &bytes)
    } else {
        exchange(stream, &bytes)
    };
    parse(&raw)
}

fn exchange(mut stream: impl Read + Write, bytes: &[u8]) -> Vec<u8> {
    stream.write_all(bytes).expect("send the request");
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read the answer");
    raw
}

fn parse(raw: &[u8]) -> Answer {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("an answer head");
    let head = std::str::from_utf8(&raw[..end]).expect("a UTF-8 head");
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .expect("a status line");
    let headers: Vec<(String, String)> = lines
        .map(|line| {
            let (name, value) = line.split_once(':').expect("a header line");
            (name.trim().to_ascii_lowercase(), value.trim().to_owned())
        })
        .collect();
    let body = raw[end + 4..].to_vec();
    let length: usize = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .map(|(_, v)| v.parse().unwrap())
        .expect("a content-length");
    assert_eq!(body.len(), length, "the body has its declared length");
    Answer {
        status,
        headers,
        body,
    }
}
