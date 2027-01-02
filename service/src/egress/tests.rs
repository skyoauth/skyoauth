//! Requests to a TLS server of the test's own, with the committed test-only
//! certificates (`tests/conformance/fixtures/_tls`).

use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
    sync::mpsc,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

use super::*;
use crate::audit_sink::test_acceptor::Fixture;

/// A server that answers every request with `answer`, and the requests it
/// read.
struct Server {
    port: u16,
    requests: mpsc::UnboundedReceiver<String>,
    connections: Arc<AtomicUsize>,
    _accepting: JoinSet<()>,
}

async fn server(certificate: &str, answer: Vec<u8>) -> Server {
    let fixture = Fixture::load();
    let chain = CertificateDer::from_pem_slice(fixture.certificate(certificate).as_bytes());
    let key = PrivateKeyDer::from_pem_slice(fixture.private_key(certificate).as_bytes());
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![chain.unwrap()], key.unwrap())
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (read, requests) = mpsc::unbounded_channel();
    let connections = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&connections);
    let mut accepting = JoinSet::new();
    accepting.spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            counted.fetch_add(1, Ordering::SeqCst);
            let Ok(mut stream) = acceptor.accept(stream).await else {
                continue;
            };
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                match stream.read_u8().await {
                    Ok(byte) => request.push(byte),
                    Err(_) => break,
                }
            }
            let _ = read.send(String::from_utf8(request).unwrap());
            let _ = stream.write_all(&answer).await;
            let _ = stream.shutdown().await;
        }
    });
    Server {
        port,
        requests,
        connections,
        _accepting: accepting,
    }
}

/// Requests that trust the fixtures' server CA and may connect to `private`.
fn egress(private: &str) -> Egress {
    let pem = Fixture::load().certificate("server_ca");
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(pem.as_bytes()).unwrap())
        .unwrap();
    Egress::new(roots, PrivateNetworks::parse(private).unwrap())
}

const LOOPBACK: &str = "127.0.0.0/8,::1/128";

fn ok(head: &str, body: &[u8]) -> Vec<u8> {
    let length = body.len();
    let mut answer =
        format!("HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n{head}\r\n").into_bytes();
    answer.extend_from_slice(body);
    answer
}

/// The outcome of one request to a server that answers with `answer`.
async fn answered(answer: Vec<u8>) -> Result<Fetched, EgressError> {
    let server = server("server_localhost", answer).await;
    let url = format!("https://127.0.0.1:{}/", server.port);
    egress(LOOPBACK).get(&url).await
}

#[tokio::test]
async fn a_permitted_destination_is_read() {
    let answer = ok("cache-control: public, max-age=90\r\n", b"{}");
    let mut server = server("server_localhost", answer).await;
    let url = format!("https://localhost:{}/a%20b?c=d", server.port);
    let fetched = egress(LOOPBACK).get(&url).await.unwrap();
    assert_eq!(fetched.body, b"{}");
    assert_eq!(fetched.max_age, Some(Duration::from_secs(90)));
    let request = server.requests.recv().await.unwrap();
    assert!(
        request.starts_with("GET /a%20b?c=d HTTP/1.1\r\n"),
        "{request}"
    );
    let host = format!("host: localhost:{}\r\n", server.port);
    assert!(request.contains(&host), "{request}");
    let accept = "accept: application/json, application/jwk-set+json\r\n";
    assert!(request.contains(accept), "{request}");
}

/// Asserts that `server` took no connection before this call, which makes
/// one: connections are accepted in the order they were made, so one made
/// earlier has been counted when this one is answered.
async fn assert_not_connected_to(server: &Server) {
    let url = format!("https://127.0.0.1:{}/", server.port);
    egress(LOOPBACK).get(&url).await.unwrap();
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_address_that_is_not_permitted_is_not_connected_to() {
    let server = server("server_localhost", ok("", b"{}")).await;
    for host in ["127.0.0.1", "localhost", "[::ffff:127.0.0.1]"] {
        let url = format!("https://{host}:{}/", server.port);
        let refused = egress("").get(&url).await.unwrap_err();
        assert_eq!(refused, EgressError::Address, "{host}");
    }
    assert_not_connected_to(&server).await;
}

#[tokio::test]
async fn one_address_that_is_not_permitted_refuses_the_whole_answer() {
    let server = server("server_localhost", ok("", b"{}")).await;
    let permitted = SocketAddr::from(([127, 0, 0, 1], server.port));
    let refused = SocketAddr::from(([10, 0, 0, 1], server.port));
    for answer in [[permitted, refused], [refused, permitted]] {
        let outcome = egress(LOOPBACK).connect(&answer).await.unwrap_err();
        assert_eq!(outcome, EgressError::Address, "{answer:?}");
    }
    assert_not_connected_to(&server).await;
}

#[test]
fn a_destination_that_gave_no_answer_is_told_from_a_refusal() {
    for (error, unanswered) in [
        (EgressError::Url, false),
        (EgressError::Address, false),
        (EgressError::Resolve, true),
        (EgressError::Connect, true),
        (EgressError::Tls, true),
        (EgressError::Http, true),
        (EgressError::Deadline, true),
        (EgressError::TooLarge, false),
    ] {
        assert_eq!(error.unanswered(), unanswered, "{error}");
    }
}

#[tokio::test]
async fn a_certificate_the_roots_or_the_host_do_not_match_is_refused() {
    for certificate in ["server_wrong_name", "server_unrelated_ca", "server_expired"] {
        let mut server = server(certificate, ok("", b"{}")).await;
        let url = format!("https://127.0.0.1:{}/", server.port);
        let refused = egress(LOOPBACK).get(&url).await.unwrap_err();
        assert_eq!(refused, EgressError::Tls, "{certificate}");
        assert!(server.requests.try_recv().is_err(), "{certificate}");
    }
}

#[tokio::test]
async fn only_a_200_is_an_answer() {
    for (status, unanswered) in [
        (204, false),
        (302, false),
        (404, false),
        (429, true),
        (503, true),
    ] {
        let answer = format!(
            "HTTP/1.1 {status} X\r\nlocation: https://127.0.0.1/\r\ncontent-length: 0\r\n\r\n"
        );
        let refused = answered(answer.into_bytes()).await.unwrap_err();
        let code = StatusCode::from_u16(status).unwrap();
        assert_eq!(refused, EgressError::Status(code));
        assert_eq!(refused.unanswered(), unanswered, "{status}");
    }
}

#[tokio::test]
async fn the_response_is_bounded() {
    let longest = vec![b'a'; MAX_BODY_BYTES];
    assert_eq!(answered(ok("", &longest)).await.unwrap().body, longest);
    let longer = vec![b'a'; MAX_BODY_BYTES + 1];
    let refused = answered(ok("", &longer)).await.unwrap_err();
    assert_eq!(refused, EgressError::TooLarge);
    assert!(!refused.unanswered());
    // The same with no declared length.
    let mut undeclared = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    undeclared.extend_from_slice(&longer);
    let refused = answered(undeclared).await.unwrap_err();
    assert_eq!(refused, EgressError::TooLarge);
    let head = format!("x-long: {}\r\n", "a".repeat(MAX_HEAD_BYTES));
    let refused = answered(ok(&head, b"{}")).await.unwrap_err();
    assert_eq!(refused, EgressError::TooLarge);
    let short = b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nab".to_vec();
    let refused = answered(short).await.unwrap_err();
    assert_eq!(refused, EgressError::Http);
    assert!(refused.unanswered());
}

#[tokio::test(start_paused = true)]
async fn a_destination_that_does_not_answer_is_given_up_on() {
    // Accepts no TLS handshake: nothing reads the connection.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/", listener.local_addr().unwrap());
    let refused = egress(LOOPBACK).get(&url).await.unwrap_err();
    assert_eq!(refused, EgressError::Deadline);
    assert!(refused.unanswered());
}

#[tokio::test]
async fn a_url_that_is_not_https_is_refused() {
    for url in [
        "http://127.0.0.1/",
        "https://user@127.0.0.1/",
        "https://:secret@127.0.0.1/",
        "file:///etc/passwd",
        "127.0.0.1",
    ] {
        let refused = egress(LOOPBACK).get(url).await.unwrap_err();
        assert_eq!(refused, EgressError::Url, "{url}");
    }
}

#[tokio::test]
async fn a_lookup_counts_until_it_returns() {
    let permits = Arc::new(Semaphore::new(1));
    let address: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let (answer, answered) = tokio::sync::oneshot::channel::<()>();
    let (done, returned) = tokio::sync::oneshot::channel();
    let slow = counted(&permits, async move {
        answered.await.unwrap();
        done.send(()).unwrap();
        Ok(vec![address])
    });
    // The caller gives up; the lookup goes on.
    assert!(timeout(Duration::from_millis(10), slow).await.is_err());
    let over = counted(&permits, async move { Ok(vec![address]) }).await;
    assert_eq!(over, Err(EgressError::Resolve));
    answer.send(()).unwrap();
    returned.await.unwrap();
    // The permit is given back just after.
    drop(permits.acquire().await.unwrap());
    let next = counted(&permits, async move { Ok(vec![address]) }).await;
    assert_eq!(next, Ok(vec![address]));
    let failed = counted(&permits, async { Err(io::ErrorKind::NotFound.into()) }).await;
    assert_eq!(failed, Err(EgressError::Resolve));
}

#[test]
fn the_kept_time_is_max_age_or_none_to_keep() {
    for (values, seconds) in [
        (&[][..], None),
        (&["public"][..], None),
        (&["public, MAX-AGE=60"][..], Some(60)),
        (&["max-age=60", "no-store"][..], Some(0)),
        (&["no-cache, max-age=60"][..], Some(0)),
        (&["max-age=x"][..], None),
        (&["max-age="][..], None),
        (&["max-age=0"][..], Some(0)),
        (&["max-age=18446744073709551615"][..], Some(86_400)),
        (&["max-age=99999999999999999999"][..], Some(86_400)),
        (&["max-age=\"60\""][..], Some(60)),
        (&["max-age=\"600"][..], None),
        (&["max-age=600\""][..], None),
        (&["no-cache=\"set-cookie\""][..], Some(0)),
        // A comma in a quoted string ends no directive.
        (&["max-age=0, ext=\"a, max-age=600, b\""][..], Some(0)),
        (&["ext=\"a\\\", no-store, b\", max-age=60"][..], Some(60)),
        // The shortest of several.
        (&["max-age=0", "max-age=600"][..], Some(0)),
        (&["max-age=600, max-age=60"][..], Some(60)),
    ] {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(CACHE_CONTROL, value.parse().unwrap());
        }
        let expected = seconds.map(Duration::from_secs);
        assert_eq!(max_age(&headers), expected, "{values:?}");
    }
}
