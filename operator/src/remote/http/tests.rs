//! The HTTP/1.1 request bytes and the response parser: each cap at both
//! sides of its boundary, each refusal of the grammar, and every prefix of
//! a valid response incomplete. Each test names, in a comment, the mutants
//! it kills. The error catalogue's codes and statuses come from the shared
//! fixture `tests/conformance/fixtures/_wire/errors.v1.json`, read at test
//! time.

use std::{fs, path::Path};

use serde_json::Value;

use super::*;

/// A response of `status` with `fields` (each a whole line without its
/// CRLF) and `body`, `Content-Type` and `Content-Length` first.
fn response(status: &str, fields: &[&str], body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for field in fields {
        out.push_str(field);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    out
}

/// A response with exactly the header `head` (CRLFs included) and `body`.
fn raw(head: &str, body: &[u8]) -> Vec<u8> {
    [head.as_bytes(), body].concat()
}

const BODY: &[u8] = br#"{"instance_id":"019a9f3c-5b2e-7c41-9d8e-0000000c1001"}"#;

fn parse(input: &[u8]) -> Result<Option<Response<'_>>, Malformed> {
    parse_response(input, MAX_INSTANCE_IDENTITY_BODY_BYTES)
}

// Mutants: a header in another order or another spelling; `Connection:
// close` on a request that is not the last, or missing on the last.
#[test]
fn a_request_is_the_fixed_bytes() {
    assert_eq!(
        get_request("localhost:8443", INSTANCE_IDENTITY_PATH, true),
        b"GET /admin/v1/instance-identity HTTP/1.1\r\nHost: localhost:8443\r\nAccept: \
          application/json\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(
        get_request("[::1]:1", "/x", false),
        b"GET /x HTTP/1.1\r\nHost: [::1]:1\r\nAccept: application/json\r\n\r\n"
    );
}

// Mutants: the body not delimited by `Content-Length`; a header name
// compared case-sensitively; the OWS not removed; `Connection` and
// `Retry-After` not kept.
#[test]
fn a_well_formed_response_is_read_whole() {
    let input = response("200 OK", &[], BODY);
    let parsed = parse(&input).unwrap().unwrap();
    assert_eq!(parsed.status, 200);
    assert_eq!(parsed.body, BODY);
    assert_eq!(parsed.length, input.len());
    assert!(!parsed.close);
    // Names in any case, OWS around values, an empty reason, other fields
    // ignored, `Connection` and `Retry-After` kept.
    let input = raw(
        "HTTP/1.1 503 \r\ncOnTeNt-TyPe:\t Application/JSON \r\nCONTENT-LENGTH:   24\r\nX-Other: \
         a b\r\nconnection: Close\r\nRetry-After: 1\r\nretry-after:  2 \r\n\r\n",
        br#"{"error":"auth_unavailable"}"#,
    );
    // 24 bytes of the 28-byte body: the parser reads what Content-Length says.
    let parsed = parse(&input).unwrap().unwrap();
    assert_eq!(parsed.status, 503);
    assert_eq!(parsed.body, &br#"{"error":"auth_unavailable"}"#[..24]);
    assert_eq!(parsed.length, input.len() - 4);
    assert!(parsed.close);
    assert_eq!(parsed.retry_after, [&b"1"[..], b"2"]);
}

// Mutants: the `Connection` value compared whole (`keep-alive, close`
// missed); compared case-sensitively; a token taken by its prefix or
// suffix (`closed`, `x-close`); the OWS around a token not removed.
#[test]
fn a_connection_field_is_a_token_list() {
    for (value, close) in [
        ("close", true),
        ("Close", true),
        ("CLOSE", true),
        ("keep-alive, close", true),
        ("keep-alive,close", true),
        ("close, keep-alive", true),
        ("keep-alive ,\tclose\t, upgrade", true),
        (",close,", true),
        ("keep-alive", false),
        ("closed", false),
        ("x-close", false),
        ("close-x", false),
        ("keep-alive, upgrade", false),
        ("", false),
        ("c lose", false),
    ] {
        let input = response("200 OK", &[&format!("Connection: {value}")], BODY);
        assert_eq!(parse(&input).unwrap().unwrap().close, close, "{value:?}");
    }
    // Every field is read: a second `Connection` field's `close` counts.
    let input = response(
        "200 OK",
        &["Connection: keep-alive", "Connection: close"],
        BODY,
    );
    assert!(parse(&input).unwrap().unwrap().close);
}

// Mutants: the prefix, a segment's `/`, a value's text, the query's `?`
// and `&` or a name's `=` built otherwise; the cap not the one given.
#[test]
fn a_request_target_is_built_from_its_segments_and_query() {
    let tenant = PathValue::parse("ten_a").unwrap();
    let after = PathValue::parse("op-9").unwrap();
    let request = Request::get(
        &[
            Segment::Fixed("tenants"),
            Segment::Value(&tenant),
            Segment::Fixed("x"),
        ],
        &[("after", &after), ("b", &tenant)],
        77,
    );
    assert_eq!(
        request.target,
        "/admin/v1/tenants/ten_a/x?after=op-9&b=ten_a"
    );
    assert_eq!(request.success_cap(), 77);
    assert_eq!(request.method(), Method::Get);
    assert_eq!(
        request.bytes("h:1", false),
        b"GET /admin/v1/tenants/ten_a/x?after=op-9&b=ten_a HTTP/1.1\r\nHost: h:1\r\nAccept: \
          application/json\r\n\r\n"
    );
    assert_eq!(Request::get(&[], &[], 1).target, "/admin/v1");
    let identity = Request::instance_identity();
    assert_eq!(identity.target, INSTANCE_IDENTITY_PATH);
    assert_eq!(identity.success_cap(), MAX_INSTANCE_IDENTITY_BODY_BYTES);
    assert_eq!(
        identity.bytes("localhost:8443", true),
        get_request("localhost:8443", INSTANCE_IDENTITY_PATH, true)
    );
}

// Mutant: a response taken, or refused, before it is complete.
#[test]
fn every_prefix_of_a_response_is_incomplete() {
    for input in [
        response("200 OK", &[], BODY),
        response("404 Not Found", &["X: y"], br#"{"error":"not_found"}"#),
        response("200 OK", &[], b""),
    ] {
        for end in 0..input.len() {
            assert_eq!(parse(&input[..end]), Ok(None), "{end}");
        }
        assert!(parse(&input).unwrap().is_some());
    }
}

// Mutants: each status refusal dropped (a redirect followed, a 1xx or 204
// taken); another version taken; the status line's grammar loosened.
#[test]
fn a_status_line_is_http_1_1_and_a_status_the_client_takes() {
    for status in [
        "100 Continue",
        "101 Switching Protocols",
        "199 X",
        "204 No Content",
        "300 X",
        "301 Moved Permanently",
        "302 Found",
        "304 Not Modified",
        "307 Temporary Redirect",
        "308 Permanent Redirect",
        "399 X",
    ] {
        assert_eq!(
            parse(&response(status, &[], b"")),
            Err(Malformed::Status),
            "{status}"
        );
    }
    // Each digit's place: the status is the number the line gives.
    for (status, number) in [
        ("200 OK", 200),
        ("201 X", 201),
        ("299 X", 299),
        ("400 X", 400),
        ("418 X", 418),
        ("422 X", 422),
        ("500 X", 500),
        ("587 X", 587),
        ("999 X", 999),
    ] {
        assert_eq!(
            parse(&response(status, &[], b""))
                .unwrap()
                .map(|parsed| parsed.status),
            Some(number),
            "{status}"
        );
    }
    for line in ["HTTP/1.0 200 OK", "HTTP/2 200 OK", "HTTP/1.10 200 OK"] {
        assert_eq!(
            parse(&raw(&format!("{line}\r\n\r\n"), b"")),
            Err(Malformed::Version),
            "{line}"
        );
    }
    for line in [
        "http/1.1 200 OK",
        "HTTP/1.1 200",
        "HTTP/1.1  200 OK",
        "HTTP/1.1 20 OK",
        "HTTP/1.1 2000 OK",
        "HTTP/1.1 099 OK",
        "HTTP/1.1 2x0 OK",
        "HTTP/1.1 200 O\u{7f}K",
        "HTTP/1.1 200 O\0K",
        " HTTP/1.1 200 OK",
        "",
    ] {
        assert_eq!(
            parse(&raw(&format!("{line}\r\n\r\n"), b"")),
            Err(Malformed::StatusLine),
            "{line:?}"
        );
    }
}

// Mutants: each cap off by one or dropped: the status line, a header line,
// the field count, the block, the 2xx body cap and the error body cap; an
// incomplete line over its cap waited for.
#[test]
fn each_cap_is_taken_at_its_bound_and_refused_above() {
    // The status line: "HTTP/1.1 200 " is 13 bytes, CRLF 2.
    let status_line = |total: usize| format!("HTTP/1.1 200 {}\r\n", "r".repeat(total - 15));
    let fields = "Content-Type: application/json\r\nContent-Length: 0\r\n\r\n";
    assert!(parse(&raw(&format!("{}{fields}", status_line(256)), b"")).is_ok_and(|r| r.is_some()));
    assert_eq!(
        parse(&raw(&format!("{}{fields}", status_line(257)), b"")),
        Err(Malformed::HeaderTooLarge)
    );
    // Without its end: refused once 256 bytes came without a LF.
    let partial = status_line(300);
    assert_eq!(parse(&partial.as_bytes()[..255]), Ok(None));
    assert_eq!(
        parse(&partial.as_bytes()[..256]),
        Err(Malformed::HeaderTooLarge)
    );

    // A header line: "X: " is 3 bytes, CRLF 2.
    let field = |total: usize| format!("X: {}", "v".repeat(total - 5));
    assert!(parse(&response("200 OK", &[&field(1024)], b"")).is_ok_and(|r| r.is_some()));
    assert_eq!(
        parse(&response("200 OK", &[&field(1025)], b"")),
        Err(Malformed::HeaderTooLarge)
    );
    let partial = format!("HTTP/1.1 200 OK\r\n{}", field(1100));
    assert_eq!(parse(&partial.as_bytes()[..17 + 1023]), Ok(None));
    assert_eq!(
        parse(&partial.as_bytes()[..17 + 1024]),
        Err(Malformed::HeaderTooLarge)
    );

    // The field count: Content-Type and Content-Length are two of them.
    let many = |count: usize| -> Vec<String> { (0..count).map(|n| format!("X-{n}: y")).collect() };
    let thirty = many(30);
    let thirty: Vec<&str> = thirty.iter().map(String::as_str).collect();
    assert!(parse(&response("200 OK", &thirty, b"")).is_ok_and(|r| r.is_some()));
    let thirty_one = many(31);
    let thirty_one: Vec<&str> = thirty_one.iter().map(String::as_str).collect();
    assert_eq!(
        parse(&response("200 OK", &thirty_one, b"")),
        Err(Malformed::HeaderTooLarge)
    );

    // The block: fill to exactly 8192 bytes with fields of 1000 bytes.
    let block = |total: usize| {
        let head = response("200 OK", &[], b"");
        let mut fields = Vec::new();
        let mut size = head.len();
        while size + 1000 <= total {
            fields.push(field(1000));
            size += 1000;
        }
        if size < total {
            fields.push(field(total - size));
        }
        let fields: Vec<&str> = fields.iter().map(String::as_str).collect();
        response("200 OK", &fields, b"")
    };
    let at_cap = block(8192);
    assert_eq!(at_cap.len(), 8192);
    assert!(parse(&at_cap).is_ok_and(|r| r.is_some()));
    let over = block(8193);
    assert_eq!(over.len(), 8193);
    assert_eq!(parse(&over), Err(Malformed::HeaderTooLarge));

    // The bodies, refused on the Content-Length before the body comes.
    assert!(parse(&response("200 OK", &[], &[b'x'; 1024])).is_ok_and(|r| r.is_some()));
    for status in ["200 OK", "201 X"] {
        let over = response(status, &[], &[b'x'; 1025]);
        assert_eq!(parse(&over), Err(Malformed::BodyTooLarge));
        assert_eq!(
            parse(&over[..over.len() - 1025]),
            Err(Malformed::BodyTooLarge)
        );
    }
    assert!(parse(&response("403 X", &[], &[b'x'; 256])).is_ok_and(|r| r.is_some()));
    assert_eq!(
        parse(&response("403 X", &[], &[b'x'; 257])),
        Err(Malformed::BodyTooLarge)
    );
    assert_eq!(
        parse_response(&response("200 OK", &[], &[b'x'; 2]), 1),
        Err(Malformed::BodyTooLarge)
    );
}

// Mutants: a duplicate, missing or loose `Content-Length` or `Content-Type`
// taken; a parameter taken; chunked framing or an encoding taken.
#[test]
fn the_framing_fields_are_exact() {
    let head = |fields: &str| raw(&format!("HTTP/1.1 200 OK\r\n{fields}\r\n"), b"");
    let ct = "Content-Type: application/json\r\n";
    let cl = "Content-Length: 0\r\n";
    for (fields, refusal) in [
        (ct.to_owned(), Malformed::ContentLength),
        (format!("{ct}{cl}{cl}"), Malformed::ContentLength),
        (
            format!("{ct}Content-Length: \r\n"),
            Malformed::ContentLength,
        ),
        (
            format!("{ct}Content-Length: +0\r\n"),
            Malformed::ContentLength,
        ),
        (
            format!("{ct}Content-Length: -0\r\n"),
            Malformed::ContentLength,
        ),
        (
            format!("{ct}Content-Length: 0,0\r\n"),
            Malformed::ContentLength,
        ),
        (
            format!("{ct}Content-Length: 0 0\r\n"),
            Malformed::ContentLength,
        ),
        (
            format!("{ct}Content-Length: 0x0\r\n"),
            Malformed::ContentLength,
        ),
        (
            format!("{ct}Content-Length: 99999999999999999999999\r\n"),
            Malformed::ContentLength,
        ),
        (cl.to_owned(), Malformed::ContentType),
        (format!("{cl}{ct}{ct}"), Malformed::ContentType),
        (
            format!("{cl}Content-Type: text/plain\r\n"),
            Malformed::ContentType,
        ),
        (
            format!("{cl}Content-Type: application/json; charset=utf-8\r\n"),
            Malformed::ContentType,
        ),
        (
            format!("{cl}Content-Type: application/problem+json\r\n"),
            Malformed::ContentType,
        ),
        (
            format!("{ct}{cl}Transfer-Encoding: chunked\r\n"),
            Malformed::TransferEncoding,
        ),
        (
            format!("{ct}Transfer-Encoding: identity\r\n"),
            Malformed::TransferEncoding,
        ),
        (
            format!("{ct}{cl}Content-Encoding: gzip\r\n"),
            Malformed::ContentEncoding,
        ),
    ] {
        assert_eq!(parse(&head(&fields)), Err(refusal), "{fields:?}");
    }
    // Leading zeros are digits.
    assert!(parse(&head(&format!("{ct}Content-Length: 000\r\n"))).is_ok_and(|r| r.is_some()));
}

// Mutants: obs-fold, a bare LF, a bare CR, a NUL or a byte over 0x7e
// taken; a name that is not a token taken; a line with no colon taken.
#[test]
fn a_header_line_is_strict() {
    let with = |line: &str| {
        raw(
            &format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{line}Content-Length: \
                 0\r\n\r\n"
            ),
            b"",
        )
    };
    for (line, refusal) in [
        ("X: a\r\n b\r\n", Malformed::ObsFold),
        ("X: a\r\n\tb\r\n", Malformed::ObsFold),
        ("X: a\n", Malformed::LineEnding),
        ("X: a\rb\r\n", Malformed::LineEnding),
        ("X: a\0b\r\n", Malformed::HeaderLine),
        ("X: caf\u{e9}\r\n", Malformed::HeaderLine),
        ("X: a\x01\r\n", Malformed::HeaderLine),
        ("X a\r\n", Malformed::HeaderLine),
        (": a\r\n", Malformed::HeaderLine),
        ("X Y: a\r\n", Malformed::HeaderLine),
        ("X(Y): a\r\n", Malformed::HeaderLine),
        ("X : a\r\n", Malformed::HeaderLine),
    ] {
        assert_eq!(parse(&with(line)), Err(refusal), "{line:?}");
    }
    assert_eq!(
        parse(b"HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n"),
        Err(Malformed::LineEnding)
    );
    assert_eq!(
        parse(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Type: application/json\r\n\n"),
        Err(Malformed::LineEnding)
    );
    // An empty value and a value of every visible byte are taken.
    let visible: String = (b'!'..=b'~').map(char::from).collect();
    for line in ["X:\r\n".to_owned(), format!("X-Y.z~!: {visible}\r\n")] {
        assert!(parse(&with(&line)).is_ok_and(|r| r.is_some()), "{line:?}");
    }
}

/// The admin API's error catalogue as the shared fixture
/// (`tests/conformance/fixtures/_wire/errors.v1.json`) gives it: each code
/// with its one HTTP status, read at test time, never from the parser's
/// own table.
fn fixture_catalogue() -> Vec<(String, u16)> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tests/conformance/fixtures/_wire/errors.v1.json");
    let fixture: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let errors = fixture["errors"].as_object().unwrap();
    let catalogue: Vec<(String, u16)> = errors
        .iter()
        .map(|(code, entry)| {
            let status = entry["http_status"].as_u64().unwrap();
            (code.clone(), u16::try_from(status).unwrap())
        })
        .collect();
    assert!(!catalogue.is_empty());
    catalogue
}

// Mutants: an entry dropped from `ERROR_CODES`, added to it, or given
// another status: the parser's table is the fixture's, entry for entry.
#[test]
fn the_parser_catalogue_is_the_fixture_catalogue() {
    let fixture = fixture_catalogue();
    let mut expected: Vec<(&str, u16)> = fixture
        .iter()
        .map(|(code, status)| (code.as_str(), *status))
        .collect();
    expected.sort_unstable();
    let mut table = ERROR_CODES.to_vec();
    table.sort_unstable();
    assert_eq!(table, expected);
}

// Mutants: a body of another shape taken; an escape in a value taken; a
// code outside the catalogue taken; a code with another status taken; an
// entry dropped from `ERROR_CODES` (its fixture code then refused).
#[test]
fn an_error_body_is_one_catalogue_code_with_its_status() {
    let catalogue = fixture_catalogue();
    for (code, status) in &catalogue {
        let body = format!(r#"{{"error":"{code}"}}"#);
        assert_eq!(
            catalogue_error(*status, body.as_bytes()),
            Ok(code.as_str()),
            "{code}"
        );
        // Every status the fixture gives another code, and one it gives
        // none, is not this code's.
        for other in catalogue
            .iter()
            .map(|(_, other)| *other)
            .chain([418])
            .filter(|other| other != status)
        {
            assert_eq!(
                catalogue_error(other, body.as_bytes()),
                Err(ErrorBody::Status),
                "{code} {other}"
            );
        }
    }
    for body in [
        &br#"{"error":"teapot"}"#[..],
        br#"{"error":"forbidden","x":1}"#,
        br#"{"error": "forbidden"}"#,
        br#" {"error":"forbidden"}"#,
        br#"{"error":"forbidden"} "#,
        br#"{"Error":"forbidden"}"#,
        br#"{"error":"forbidde\n"}"#,
        br#"{"error":"forbid\"den"}"#,
        br#"{"error":"FORBIDDEN"}"#,
        b"",
    ] {
        assert_eq!(
            catalogue_error(403, body),
            Err(ErrorBody::Shape),
            "{body:?}"
        );
    }
    assert_eq!(
        single_string_member(br#"{"instance_id":"a"}"#, "instance_id"),
        Some(&b"a"[..])
    );
    assert_eq!(
        single_string_member(br#"{"instance_id":"a\"b"}"#, "instance_id"),
        None
    );
    assert_eq!(
        single_string_member(br#"{"instance_id":"a\\"}"#, "instance_id"),
        None
    );
}

// Mutants: `Debug` derived again, or printing the body or a field value.
#[test]
fn a_response_debug_shows_its_status_and_length_only() {
    let input = raw(
        "HTTP/1.1 503 \r\nContent-Type: application/json\r\nContent-Length: 27\r\nRetry-After: \
         sentinel-7f3a\r\n\r\n",
        br#"{"error":"sentinel_7f3a_x"}"#,
    );
    let parsed = parse(&input).unwrap().unwrap();
    assert_eq!(parsed.body, br#"{"error":"sentinel_7f3a_x"}"#);
    assert_eq!(parsed.retry_after, [&b"sentinel-7f3a"[..]]);
    assert_eq!(
        format!("{parsed:?}"),
        "Response(status 503, body of 27 bytes)"
    );
    assert_eq!(
        format!("{parsed:#?}"),
        "Response(status 503, body of 27 bytes)"
    );
}

#[test]
fn no_malformed_response_shows_a_byte() {
    for malformed in [
        Malformed::StatusLine,
        Malformed::Version,
        Malformed::Status,
        Malformed::HeaderLine,
        Malformed::ObsFold,
        Malformed::LineEnding,
        Malformed::HeaderTooLarge,
        Malformed::ContentLength,
        Malformed::BodyTooLarge,
        Malformed::ContentType,
        Malformed::TransferEncoding,
        Malformed::ContentEncoding,
        Malformed::TrailingBytes,
    ] {
        assert!(!malformed.to_string().is_empty());
    }
}

// Mutants: a 2xx status not seen once its `2` came (whole, or cut inside
// it); another class, a cut before the status's first digit, another
// version or a status not of three digits and a space seen as one.
#[test]
fn a_2xx_status_is_seen_from_its_first_digit() {
    for received in [
        "HTTP/1.1 2",
        "HTTP/1.1 20",
        "HTTP/1.1 201",
        "HTTP/1.1 201 ",
        "HTTP/1.1 204 No Content\r\n",
        "HTTP/1.1 299 X\r\nContent-Length: 9",
    ] {
        assert!(success_status(received.as_bytes()), "{received:?}");
    }
    for received in [
        "",
        "HTTP/1.1",
        "HTTP/1.1 ",
        "HTTP/1.1 1",
        "HTTP/1.1 3",
        "HTTP/1.1 422 ",
        "HTTP/1.1 2x",
        "HTTP/1.1 20x",
        "HTTP/1.1 2011",
        "HTTP/1.1  201 ",
        "HTTP/1.0 201 ",
        "http/1.1 201 ",
    ] {
        assert!(!success_status(received.as_bytes()), "{received:?}");
    }
}

// Mutants: the 202 not seen as pending once its three digits came (whole,
// or with what follows); a 2xx cut before they tell (`2`, `20`), another
// 2xx, a status of other digits after `202`, or another class seen as
// pending; a whole status's class other than its own.
#[test]
fn the_202_is_seen_from_its_third_digit() {
    for (received, seen) in [
        ("HTTP/1.1 202", Seen::Pending),
        ("HTTP/1.1 202 ", Seen::Pending),
        ("HTTP/1.1 202 Accepted\r\nContent-Length: 9", Seen::Pending),
        ("HTTP/1.1 2", Seen::Success),
        ("HTTP/1.1 20", Seen::Success),
        ("HTTP/1.1 200 ", Seen::Success),
        ("HTTP/1.1 201", Seen::Success),
        ("HTTP/1.1 2022", Seen::Other),
        ("HTTP/1.1 202x", Seen::Other),
        ("HTTP/1.1 422 ", Seen::Other),
        ("HTTP/1.0 202 ", Seen::Other),
        ("HTTP/1.1 ", Seen::Other),
        ("", Seen::Other),
    ] {
        assert_eq!(seen_status(received.as_bytes()), seen, "{received:?}");
    }
    for (status, seen) in [
        (202, Seen::Pending),
        (200, Seen::Success),
        (201, Seen::Success),
        (204, Seen::Success),
        (299, Seen::Success),
        (199, Seen::Other),
        (300, Seen::Other),
        (422, Seen::Other),
    ] {
        assert_eq!(Seen::of(status), seen, "{status}");
    }
}
