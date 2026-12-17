//! The reads' session (`skyoauth_operator::remote::read_route`, S9b PR
//! 1a) against `exchange`'s in-process TLS server: the instance read
//! without `Connection: close`, then the command's one `GET` on the same
//! connection, with it.
//!
//! - each route's request bytes exactly: its path (the instance's or the
//!   tenant's), `after` alone as its query, never a `limit`;
//! - the steps, `request` and its response after the instance read's;
//! - a matching instance read answered with `Connection: close` (a token
//!   of the field's list), or after which the stream ended, is exit 6 and
//!   the command's request is never sent; one answered for another
//!   instance, or refused, is exit 1 whether or not it closes, the request
//!   never sent;
//! - the client ends the connection with `close_notify` after the last
//!   response;
//! - the page cap, 1 MiB, taken and one byte over refused (exit 6);
//! - the catalogue's errors after the request are refusals (exit 1),
//!   `server_error` and `auth_unavailable` included; another 2xx, an
//!   uncatalogued error and bytes after the body are exit 6.
//!
//! Each test names, in a comment, the mutants it kills.

use std::time::Instant;

use skyoauth_operator::remote::{
    Body, Endpoint, InstanceId, MAX_OBJECT_BODY_BYTES, MAX_PAGE_BODY_BYTES, Malformed, PathValue,
    ReadFailure, RemoteError, Request, ServerName, Step, read_route,
};

use super::exchange::{
    INSTANCE, LONG, OTHER_INSTANCE, Reply, Script, Seen, Server, TEST_WAIT, client, fixture,
    good_server, identity, kept, kept_identity, response,
};

/// The outcome of one read: its result, its steps and what the server
/// saw.
struct Read {
    result: Result<Body, RemoteError>,
    steps: Vec<Step>,
    seen: Seen,
    host: String,
}

/// Runs `request` against a server that answers `replies` in turn.
fn read(request: &Request, replies: Vec<Vec<u8>>) -> Read {
    read_from(request, Reply::Exchanges(replies))
}

/// Runs `request` against a server that answers with `reply`.
fn read_from(request: &Request, reply: Reply) -> Read {
    let fixture = fixture();
    let tls = client(&fixture, "client_ed25519");
    let server = Server::start(Script::Tls(good_server(&fixture), reply));
    let host = server.endpoint();
    let endpoint = Endpoint::parse(&host).unwrap();
    let mut steps = Vec::new();
    let start = Instant::now();
    let result = read_route(
        &tls,
        &endpoint,
        &ServerName::of_host(endpoint.host()),
        &InstanceId::parse(INSTANCE).unwrap(),
        request,
        LONG,
        &mut |step| steps.push(step),
    );
    assert!(start.elapsed() < TEST_WAIT);
    let seen = server.seen();
    if let Err(err) = &result {
        let shown = format!("{err} {err:?}");
        for needle in [
            host.as_str(),
            "127.0.0.1",
            INSTANCE,
            OTHER_INSTANCE,
            "sentinel",
        ] {
            assert!(!shown.contains(needle), "{needle} in {shown}");
        }
    }
    Read {
        result,
        steps,
        seen,
        host,
    }
}

fn id(value: &str) -> PathValue {
    PathValue::parse(value).unwrap()
}

/// The instance read's bytes when a request follows it.
fn instance_read(host: &str) -> Vec<u8> {
    format!("GET /admin/v1/instance-identity HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\n\r\n")
        .into_bytes()
}

/// The command's request bytes: `target`, the connection's last.
fn last(host: &str, target: &str) -> Vec<u8> {
    format!(
        "GET {target} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nConnection: \
         close\r\n\r\n"
    )
    .into_bytes()
}

const PAGE: &str = r#"{"operations":[],"next":null}"#;

// Mutants: the path built wrong (the tenant's for the instance's or the
// other way round, a segment left out); `after` not sent, sent as another
// name or with a `limit`; the instance read sent with `Connection: close`
// or the request without; a step left out or out of order; the body not
// returned as received; no `close_notify` after the last response
// (`Session::close` a no-op).
#[test]
fn each_read_sends_the_instance_read_then_its_request() {
    let tenant = id("ten_a");
    let after = id("op_9-x");
    let cases = [
        (Request::operations_list(None, None), "/admin/v1/operations"),
        (
            Request::operations_list(None, Some(&after)),
            "/admin/v1/operations?after=op_9-x",
        ),
        (
            Request::operations_list(Some(&tenant), None),
            "/admin/v1/tenants/ten_a/operations",
        ),
        (
            Request::operations_list(Some(&tenant), Some(&after)),
            "/admin/v1/tenants/ten_a/operations?after=op_9-x",
        ),
        (
            Request::operation(None, &id("op_1")),
            "/admin/v1/operations/op_1",
        ),
        (
            Request::operation(Some(&tenant), &id("op_1")),
            "/admin/v1/tenants/ten_a/operations/op_1",
        ),
        (
            Request::trust_sources_list(&tenant, None),
            "/admin/v1/tenants/ten_a/trust-sources",
        ),
        (
            Request::trust_sources_list(&tenant, Some(&id("src_9"))),
            "/admin/v1/tenants/ten_a/trust-sources?after=src_9",
        ),
        (
            Request::trust_source(&tenant, &id("src_1")),
            "/admin/v1/tenants/ten_a/trust-sources/src_1",
        ),
    ];
    for (request, target) in &cases {
        let run = read(
            request,
            vec![kept_identity(INSTANCE), response("200 OK", PAGE)],
        );
        let body = run.result.unwrap();
        assert_eq!(body.as_bytes(), PAGE.as_bytes(), "{target}");
        assert_eq!(
            run.seen.requests,
            [instance_read(&run.host), last(&run.host, target)],
            "{target}"
        );
        assert!(
            !run.seen.requests.concat().windows(5).any(|w| w == b"limit"),
            "{target}"
        );
        // The connection ends with the client's `close_notify`, not the
        // end of TCP alone.
        assert!(run.seen.close_notify, "{target}");
        assert_eq!(
            run.steps,
            [
                Step::Resolve,
                Step::Connect,
                Step::Handshake,
                Step::Checks,
                Step::InstanceRead,
                Step::Response(200),
                Step::Request,
                Step::Response(200),
            ],
            "{target}"
        );
    }
}

// Mutants: `Connection: close` on the instance read's response taken (the
// request then sent on a connection the server closes); the stream's end
// after it taken (`|| response.ended` dropped, or a clean end of the TLS
// stream not recorded as an end); the field compared whole, not as a token
// list; another instance taken, or the request sent before the comparison;
// the close checked before the reply is classified (a refusal or another
// instance that closes then reported as exit 6).
#[test]
fn the_request_is_never_sent_after_a_closing_or_other_instance_read() {
    let request = Request::operations_list(None, None);
    let page = response("200 OK", PAGE);
    let saying = |connection: &str| {
        let body = format!("{{\"instance_id\":\"{INSTANCE}\"}}");
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: {connection}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    };
    for connection in ["close", "Close", "keep-alive, close", "upgrade,CLOSE"] {
        let run = read(&request, vec![saying(connection), page.clone()]);
        assert_eq!(
            run.result.unwrap_err(),
            RemoteError::ReadFailed(ReadFailure::Closed),
            "{connection}"
        );
        assert_eq!(run.seen.requests.len(), 1, "{connection}");
    }
    // A token that only contains `close` is not `close`.
    for connection in ["keep-alive, closed", "keep-alive"] {
        let run = read(&request, vec![saying(connection), page.clone()]);
        assert!(run.result.is_ok(), "{connection}");
        assert_eq!(run.seen.requests.len(), 2, "{connection}");
    }
    // `identity` says `Connection: close`: never on a read that a request
    // follows.
    let run = read(&request, vec![identity(INSTANCE), page.clone()]);
    assert_eq!(
        run.result.unwrap_err(),
        RemoteError::ReadFailed(ReadFailure::Closed)
    );
    // The matching response, no `Connection` field, then `close_notify` in
    // the same flush: the stream has ended, the request is never sent.
    let run = read_from(&request, Reply::Whole(kept_identity(INSTANCE)));
    assert_eq!(
        run.result.unwrap_err(),
        RemoteError::ReadFailed(ReadFailure::Closed)
    );
    assert_eq!(run.seen.request, instance_read(&run.host));
    let run = read(&request, vec![kept_identity(OTHER_INSTANCE), page.clone()]);
    assert_eq!(run.result.unwrap_err(), RemoteError::InstanceMismatch);
    assert_eq!(run.seen.requests.len(), 1);

    // The reply is classified before the close is looked at: a refusal or
    // another instance stays exit 1 whether it says `Connection: close`,
    // ends the stream, or both.
    let refused = |status: &str, code: &str| {
        let body = format!("{{\"error\":\"{code}\"}}");
        [response(status, &body), kept(status, &body)]
    };
    for (status, code) in [
        ("401 Unauthorized", "unauthenticated"),
        ("503 Service Unavailable", "auth_unavailable"),
    ] {
        let [closing, open] = refused(status, code);
        let run = read(&request, vec![closing.clone(), page.clone()]);
        assert_eq!(run.result.unwrap_err(), RemoteError::Refused(code));
        assert_eq!(run.seen.requests.len(), 1, "{code}");
        for reply in [closing, open] {
            let run = read_from(&request, Reply::Whole(reply));
            assert_eq!(run.result.unwrap_err(), RemoteError::Refused(code));
            assert_eq!(run.seen.request, instance_read(&run.host), "{code}");
        }
    }
    let run = read(&request, vec![identity(OTHER_INSTANCE), page]);
    assert_eq!(run.result.unwrap_err(), RemoteError::InstanceMismatch);
    assert_eq!(run.seen.requests.len(), 1);
    for reply in [identity(OTHER_INSTANCE), kept_identity(OTHER_INSTANCE)] {
        let run = read_from(&request, Reply::Whole(reply));
        assert_eq!(run.result.unwrap_err(), RemoteError::InstanceMismatch);
        assert_eq!(run.seen.request, instance_read(&run.host));
    }
}

/// A body of `length` bytes (not JSON: the session does not parse it).
fn body_of(length: usize) -> String {
    "x".repeat(length)
}

// Mutants: the page or the object cap off by one, or the instance read's
// cap used for the request.
#[test]
fn a_body_over_its_cap_is_refused() {
    assert_eq!(MAX_PAGE_BODY_BYTES, 1024 * 1024);
    assert_eq!(MAX_OBJECT_BODY_BYTES, 1024 * 1024);
    let tenant = id("ten_a");
    for request in [
        Request::operations_list(None, None),
        Request::trust_sources_list(&tenant, None),
        Request::operation(None, &id("op_1")),
        Request::trust_source(&tenant, &id("src_1")),
    ] {
        let at_cap = read(
            &request,
            vec![
                kept_identity(INSTANCE),
                response("200 OK", &body_of(MAX_PAGE_BODY_BYTES)),
            ],
        );
        assert_eq!(at_cap.result.unwrap().as_bytes().len(), MAX_PAGE_BODY_BYTES);
        let over = read(
            &request,
            vec![
                kept_identity(INSTANCE),
                response("200 OK", &body_of(MAX_PAGE_BODY_BYTES + 1)),
            ],
        );
        assert_eq!(
            over.result.unwrap_err(),
            RemoteError::RequestFailed(ReadFailure::Malformed(Malformed::BodyTooLarge))
        );
    }
}

// Mutants: a catalogue error after the request mapped to exit 6, or 500
// and 503 to anything but a refusal; another 2xx taken; an uncatalogued
// error or a mismatched pair taken as a refusal; bytes after the last
// body ignored.
#[test]
fn each_answer_to_the_request_has_its_outcome() {
    let request = Request::operation(None, &id("op_1"));
    let error = |status: &str, code: &str| response(status, &format!("{{\"error\":\"{code}\"}}"));
    let cases = [
        (
            error("400 Bad Request", "invalid_request"),
            RemoteError::Refused("invalid_request"),
        ),
        (
            error("401 Unauthorized", "unauthenticated"),
            RemoteError::Refused("unauthenticated"),
        ),
        (
            error("403 Forbidden", "forbidden"),
            RemoteError::Refused("forbidden"),
        ),
        (
            error("404 Not Found", "not_found"),
            RemoteError::Refused("not_found"),
        ),
        (
            error("409 Conflict", "tenant_disabled"),
            RemoteError::Refused("tenant_disabled"),
        ),
        (
            error("500 Internal Server Error", "server_error"),
            RemoteError::Refused("server_error"),
        ),
        (
            error("503 Service Unavailable", "auth_unavailable"),
            RemoteError::Refused("auth_unavailable"),
        ),
        (
            error("418 Teapot", "teapot"),
            RemoteError::RequestFailed(ReadFailure::OutsideCatalogue),
        ),
        (
            error("404 Not Found", "forbidden"),
            RemoteError::RequestFailed(ReadFailure::MismatchedPair),
        ),
        (
            response("201 Created", PAGE),
            RemoteError::RequestFailed(ReadFailure::Shape),
        ),
        (
            [response("200 OK", PAGE), b"X".to_vec()].concat(),
            RemoteError::RequestFailed(ReadFailure::Malformed(Malformed::TrailingBytes)),
        ),
    ];
    for (answer, expected) in cases {
        let run = read(&request, vec![kept_identity(INSTANCE), answer]);
        let err = run.result.unwrap_err();
        assert_eq!(err, expected);
        assert_eq!(err.is_refusal(), matches!(err, RemoteError::Refused(_)));
        assert_eq!(run.seen.requests.len(), 2);
    }
    // The request's own answer may keep the connection open.
    let run = read(
        &request,
        vec![kept_identity(INSTANCE), kept("200 OK", PAGE)],
    );
    assert!(run.result.is_ok());
}
