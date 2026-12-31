//! The reads' session (`skyoauth_operator::remote::read_route`, S9b PR
//! 1a) against `exchange`'s in-process TLS server: the instance read
//! without `Connection: close`, then the command's one `GET` on the same
//! connection, with it.
//!
//! - each route's request bytes exactly: its path (the instance's or the
//!   tenant's), `after` alone as its query, never a `limit`;
//! - the steps, `request` and its response after the instance read's;
//! - a matching instance read answered with `Connection: close` (a token
//!   of the field's list) is exit 6 and the command's request is never
//!   sent (a stream that ends after it, `client`'s unit tests, over a
//!   scripted socket); one answered for another
//!   instance, or refused, is exit 1 whether or not it closes, the request
//!   never sent;
//! - the client ends the connection with `close_notify` after the last
//!   response;
//! - the page cap, 1 MiB, taken and one byte over refused (exit 6);
//! - the catalogue's errors after the request are refusals (exit 1),
//!   `server_error` and `auth_unavailable` included; another 2xx, an
//!   uncatalogued error and bytes after the body are exit 6;
//! - the service's own bodies (`tests/fixtures/admin_bodies.v1.json`, which
//!   the service's serializer writes byte for byte) are read, each value as
//!   written.
//!
//! Each test names, in a comment, the mutants it kills.

use std::time::Instant;

use skyoauth_operator::remote::{
    Body, Endpoint, InstanceId, MAX_OBJECT_BODY_BYTES, MAX_PAGE_BODY_BYTES, Malformed, Object,
    Page, PathValue, ReadFailure, RemoteError, Request, ServerName, Step, Value, read_route,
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
        (
            Request::keyset_versions_list(&tenant, &id("kset_1"), None),
            "/admin/v1/tenants/ten_a/keysets/kset_1/versions",
        ),
        (
            Request::keyset_versions_list(&tenant, &id("kset_1"), Some(&id("kver_9"))),
            "/admin/v1/tenants/ten_a/keysets/kset_1/versions?after=kver_9",
        ),
        (
            Request::keyset_version(&tenant, &id("kset_1"), &id("kver_1")),
            "/admin/v1/tenants/ten_a/keysets/kset_1/versions/kver_1",
        ),
        (
            Request::instance_security_policy(),
            "/admin/v1/instance-security-policy",
        ),
        (
            Request::egress_allowlist_list(None),
            "/admin/v1/egress-allowlist",
        ),
        (
            Request::egress_allowlist_list(Some(&id("egr_9"))),
            "/admin/v1/egress-allowlist?after=egr_9",
        ),
        (
            Request::egress_allowlist_entry(&id("egr_1")),
            "/admin/v1/egress-allowlist/egr_1",
        ),
        (
            Request::tenant_egress_allowlist_list(&tenant, None),
            "/admin/v1/tenants/ten_a/egress-allowlist",
        ),
        (
            Request::tenant_egress_allowlist_list(&tenant, Some(&id("egr_9"))),
            "/admin/v1/tenants/ten_a/egress-allowlist?after=egr_9",
        ),
        (Request::operators_list(None), "/admin/v1/operators"),
        (
            Request::operators_list(Some(&id("adm_9"))),
            "/admin/v1/operators?after=adm_9",
        ),
        (Request::operator(&id("adm_1")), "/admin/v1/operators/adm_1"),
        (
            Request::credentials_list(&id("adm_1"), Some(&id("crd_9"))),
            "/admin/v1/operators/adm_1/credentials?after=crd_9",
        ),
        (
            Request::credential(&id("adm_1"), &id("crd_1")),
            "/admin/v1/operators/adm_1/credentials/crd_1",
        ),
        (
            Request::operator_roles_list(None),
            "/admin/v1/operator-roles",
        ),
        (
            Request::operator_role(&id("arb_1")),
            "/admin/v1/operator-roles/arb_1",
        ),
        (
            Request::resource_servers_list(None),
            "/admin/v1/resource-servers",
        ),
        (
            Request::resource_servers_list(Some(&id("rsrv_9"))),
            "/admin/v1/resource-servers?after=rsrv_9",
        ),
        (
            Request::resource_server(&id("rsrv_1")),
            "/admin/v1/resource-servers/rsrv_1",
        ),
        (
            Request::tenant_assignments_list(&id("rsrv_1"), None),
            "/admin/v1/resource-servers/rsrv_1/tenant-assignments",
        ),
        (
            Request::tenant_assignments_list(&id("rsrv_1"), Some(&id("ata_9"))),
            "/admin/v1/resource-servers/rsrv_1/tenant-assignments?after=ata_9",
        ),
        (
            Request::tenant_assignment(&id("rsrv_1"), &id("ata_1")),
            "/admin/v1/resource-servers/rsrv_1/tenant-assignments/ata_1",
        ),
        (
            Request::actions_list(&id("rsrv_1"), None),
            "/admin/v1/resource-servers/rsrv_1/actions",
        ),
        (
            Request::actions_list(&id("rsrv_1"), Some(&id("act_9"))),
            "/admin/v1/resource-servers/rsrv_1/actions?after=act_9",
        ),
        (
            Request::action(&id("rsrv_1"), &id("act_1")),
            "/admin/v1/resource-servers/rsrv_1/actions/act_1",
        ),
        (
            Request::checkers_list(&id("rsrv_1"), None),
            "/admin/v1/resource-servers/rsrv_1/checker-identities",
        ),
        (
            Request::checkers_list(&id("rsrv_1"), Some(&id("chk_9"))),
            "/admin/v1/resource-servers/rsrv_1/checker-identities?after=chk_9",
        ),
        (
            Request::checker(&id("rsrv_1"), &id("chk_1")),
            "/admin/v1/resource-servers/rsrv_1/checker-identities/chk_1",
        ),
        (Request::tenants_list(None), "/admin/v1/tenants"),
        (
            Request::tenants_list(Some(&id("ten_9"))),
            "/admin/v1/tenants?after=ten_9",
        ),
        (Request::tenant(&id("ten_1")), "/admin/v1/tenants/ten_1"),
        (
            Request::principals_list(&id("ten_1"), None),
            "/admin/v1/tenants/ten_1/principals",
        ),
        (
            Request::principals_list(&id("ten_1"), Some(&id("wld_9"))),
            "/admin/v1/tenants/ten_1/principals?after=wld_9",
        ),
        (
            Request::principal(&id("ten_1"), &id("wld_1")),
            "/admin/v1/tenants/ten_1/principals/wld_1",
        ),
        (
            Request::grants_list(&id("ten_1"), None),
            "/admin/v1/tenants/ten_1/grants",
        ),
        (
            Request::grants_list(&id("ten_1"), Some(&id("grnt_9"))),
            "/admin/v1/tenants/ten_1/grants?after=grnt_9",
        ),
        (
            Request::grant(&id("ten_1"), &id("grnt_1")),
            "/admin/v1/tenants/ten_1/grants/grnt_1",
        ),
        (
            Request::keysets_list(&id("ten_1"), None),
            "/admin/v1/tenants/ten_1/keysets",
        ),
        (
            Request::keysets_list(&id("ten_1"), Some(&id("kset_9"))),
            "/admin/v1/tenants/ten_1/keysets?after=kset_9",
        ),
        (
            Request::keyset(&id("ten_1"), &id("kset_1")),
            "/admin/v1/tenants/ten_1/keysets/kset_1",
        ),
        (Request::issuer_keys_list(None), "/admin/v1/issuer-keys"),
        (
            Request::issuer_keys_list(Some(&id("isk_9"))),
            "/admin/v1/issuer-keys?after=isk_9",
        ),
        (
            Request::issuer_key(&id("isk_1")),
            "/admin/v1/issuer-keys/isk_1",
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
// request then sent on a connection the server closes); the field compared
// whole, not as a token list; another instance taken, or the request sent
// before the comparison; the close checked before the reply is classified
// (a refusal or another instance that closes then reported as exit 6).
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
    // A matching response without the field whose stream then ends is
    // left to the scripted socket of `client`'s unit tests: here, whether
    // `close_notify` arrives with the response or in a later read is the
    // network's timing.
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
        Request::keyset_versions_list(&tenant, &id("kset_1"), None),
        Request::keyset_version(&tenant, &id("kset_1"), &id("kver_1")),
        Request::egress_allowlist_list(None),
        Request::egress_allowlist_entry(&id("egr_1")),
        Request::tenant_egress_allowlist_list(&tenant, None),
        Request::operators_list(None),
        Request::operator(&id("adm_1")),
        Request::credentials_list(&id("adm_1"), None),
        Request::credential(&id("adm_1"), &id("crd_1")),
        Request::operator_roles_list(None),
        Request::operator_role(&id("arb_1")),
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

/// The body `name` of the shared fixture, the exact text the service's
/// serializer writes (its unit test in `service/src/admin_http/
/// operations.rs` compares it byte for byte).
pub(super) fn shared_body(name: &str) -> String {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/admin_bodies.v1.json"
    ))
    .unwrap();
    let fixture: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(fixture["fixture_version"], 1);
    fixture["bodies"][name].as_str().unwrap().to_owned()
}

/// The member `name` of `object`.
fn member<'a>(object: &'a Object, name: &str) -> &'a Value {
    &object
        .members()
        .iter()
        .find(|(member, _)| member == name)
        .unwrap()
        .1
}

fn text(value: &str) -> Value {
    Value::String(value.to_owned())
}

// Mutants: the client's reader or shapes drifting from what the service
// writes (a member renamed, reordered or of another type, a string escape
// read wrong, an integer past 2^53 refused); the tenant's operation taken
// on the instance's routes or the other way round.
#[test]
fn the_services_own_bodies_are_read() {
    let tenant = id("ten_a");
    let body = shared_body("operation_instance");
    let run = read(
        &Request::operation(None, &id("op_instance_1")),
        vec![kept_identity(INSTANCE), response("200 OK", &body)],
    );
    let received = run.result.unwrap();
    let instance = Object::operation(received.as_bytes(), None, &id("op_instance_1")).unwrap();
    assert_eq!(
        *member(&instance, "plan"),
        text(r#"{"requester_credential_id":"crd_1","widening_second_approver":true}"#)
    );
    assert_eq!(*member(&instance, "tenant_id"), Value::Null);
    assert!(Object::operation(body.as_bytes(), Some(&tenant), &id("op_instance_1")).is_err());

    let body = shared_body("operation_tenant");
    let operation = Object::operation(body.as_bytes(), Some(&tenant), &id("op_tenant_1")).unwrap();
    assert_eq!(operation.members().len(), 10);
    assert_eq!(
        *member(&operation, "plan"),
        text(
            "{\"list\":[1,-2,null,false,{\"a\":[],\"z\":\"\"}],\"max\":9223372036854775807,\
             \"name\":\"a\\\"b\\\\c\\u0001\u{e9}\\n/\",\"source_id\":\"tsrc_1\"}"
        )
    );
    assert_eq!(*member(&operation, "outcome"), text("pending"));
    assert_eq!(
        *member(&operation, "expires_at"),
        Value::Number("1790086400123456".to_owned())
    );
    assert!(Object::operation(body.as_bytes(), None, &id("op_tenant_1")).is_err());

    let body = shared_body("trust_source");
    let source = Object::trust_source(body.as_bytes(), &tenant, &id("tsrc_1")).unwrap();
    assert_eq!(source.members().len(), 21);
    assert_eq!(*member(&source, "name"), text("jwks \u{e9}\t\"q\""));
    assert_eq!(
        *member(&source, "audiences"),
        Value::Array(vec![text("aud_a"), text("aud\u{1f}b")])
    );
    assert_eq!(
        *member(&source, "proof_bounds"),
        Value::Object(vec![
            ("max_age_s".to_owned(), Value::Number("60".to_owned())),
            ("n".to_owned(), Value::Array(vec![Value::Bool(true)])),
            ("ratio".to_owned(), Value::Number("1.5".to_owned())),
        ])
    );

    // The keyset versions, each read as a get's object and as a page's
    // element (members in the service's order, byte for byte).
    let keyset = id("tks_1");
    let expiring = shared_body("keyset_version");
    let version =
        Object::keyset_version(expiring.as_bytes(), &tenant, &keyset, &id("tkv_1")).unwrap();
    assert_eq!(version.members().len(), 9);
    assert_eq!(
        *member(&version, "expires_at"),
        Value::Number("1798761600123456".to_owned())
    );
    assert_eq!(
        *member(&version, "provenance"),
        Value::Object(vec![
            ("by".to_owned(), text("operator \u{e9}")),
            (
                "n".to_owned(),
                Value::Array(vec![
                    Value::Number("1.5".to_owned()),
                    Value::Null,
                    Value::Object(Vec::new()),
                ])
            ),
        ])
    );
    let open = shared_body("keyset_version_open");
    let version = Object::keyset_version(open.as_bytes(), &tenant, &keyset, &id("tkv_2")).unwrap();
    assert_eq!(*member(&version, "expires_at"), Value::Null);
    assert_eq!(
        *member(&version, "effective_at"),
        Value::Number("-5".to_owned())
    );
    let page = format!(r#"{{"versions":[{expiring},{open}],"next":"tkv_2"}}"#);
    let listed = Page::keyset_versions(page.as_bytes(), &tenant, &keyset, None).unwrap();
    assert_eq!(listed.objects().len(), 2);
    assert!(Page::keyset_versions(page.as_bytes(), &tenant, &keyset, Some(&id("tkv_1"))).is_err());
    assert!(
        Object::keyset_version(expiring.as_bytes(), &tenant, &id("tks_2"), &id("tkv_1")).is_err()
    );

    // The pending toggle to `false`: an instance operation.
    let body = shared_body("policy_open");
    let toggle = Object::operation(body.as_bytes(), None, &id("op_policy_1")).unwrap();
    assert_eq!(
        *member(&toggle, "plan"),
        text(r#"{"requester_credential_id":"crd_2","widening_second_approver":false}"#)
    );
}

/// The instance of the shared fixture's `policy`: the CLI tests'.
const POLICY_INSTANCE: &str = "019a9f3c-5b2e-7c41-9d8e-0000000c1001";

// Mutants: the policy's shape drifting from the service's (a member
// renamed, reordered, missing or one more; a bool taken for `null` or a
// string; the digest of upper case, odd length or empty taken; a
// `revision` of 0 taken); its `instance_id` not compared with
// `--instance-id`.
#[test]
fn the_policy_is_read_of_its_exact_shape() {
    let instance = InstanceId::parse(POLICY_INSTANCE).unwrap();
    let body = shared_body("policy");
    let run = read(
        &Request::instance_security_policy(),
        vec![kept_identity(INSTANCE), response("200 OK", &body)],
    );
    let received = run.result.unwrap();
    let policy = Object::policy(received.as_bytes(), &instance).unwrap();
    assert_eq!(
        policy
            .members()
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        [
            "instance_id",
            "widening_second_approver",
            "single_actor_mode",
            "audit_sink_config_digest",
            "audit_sink_validated_at",
            "revision",
        ]
    );
    assert_eq!(
        *member(&policy, "widening_second_approver"),
        Value::Bool(true)
    );
    assert_eq!(*member(&policy, "audit_sink_config_digest"), text("0a1bff"));
    assert_eq!(*member(&policy, "revision"), Value::Number("8".to_owned()));
    // Another instance's policy is not this one's.
    let other = InstanceId::parse(INSTANCE).unwrap();
    assert_eq!(
        Object::policy(body.as_bytes(), &other).unwrap_err(),
        RemoteError::RequestFailed(ReadFailure::Shape)
    );
    let unset = body.replace(
        r#""audit_sink_config_digest":"0a1bff","audit_sink_validated_at":1790086400123456"#,
        r#""audit_sink_config_digest":null,"audit_sink_validated_at":null"#,
    );
    assert_ne!(unset, body);
    assert!(Object::policy(unset.as_bytes(), &instance).is_ok());
    // A configured sink not validated yet; one validated at either bound
    // of a stored time (`service/migrations/0007_registry_shape.sql`).
    for good in [
        body.replace("1790086400123456", "null"),
        body.replace("1790086400123456", "-210866803200000000"),
        body.replace("1790086400123456", "9223372036854775806"),
    ] {
        assert_ne!(good, body);
        assert!(Object::policy(good.as_bytes(), &instance).is_ok(), "{good}");
    }
    for bad in [
        // Validated without a digest (only a configured sink can have been
        // validated), or at a time the store refuses.
        body.replace(r#""0a1bff""#, "null"),
        body.replace("1790086400123456", "-210866803200000001"),
        body.replace("1790086400123456", "9223372036854775807"),
        body.replace(r#""single_actor_mode":true"#, r#""single_actor_mode":null"#),
        body.replace(
            r#""widening_second_approver":true"#,
            r#""widening_second_approver":"true""#,
        ),
        body.replace(r#""0a1bff""#, r#""0A1BFF""#),
        body.replace(r#""0a1bff""#, r#""a1bff""#),
        body.replace(r#""0a1bff""#, r#""""#),
        body.replace(r#""0a1bff""#, r#""0g""#),
        body.replace("1790086400123456", "1.5"),
        body.replace(r#""revision":8"#, r#""revision":0"#),
        body.replace(r#","revision":8"#, ""),
        body.replace(r#""revision":8"#, r#""revision":8,"x":1"#),
        body.replace("single_actor_mode", "single_actor"),
        body.replace(
            r#""widening_second_approver":true,"single_actor_mode":true"#,
            r#""single_actor_mode":true,"widening_second_approver":true"#,
        ),
        "[]".to_owned(),
    ] {
        assert_ne!(bad, body);
        assert!(Object::policy(bad.as_bytes(), &instance).is_err(), "{bad}");
    }
}

// Mutants: the entry's shape drifting from the service's (a member given
// another name, reordered, missing or one more; a purpose the service writes
// refused); the destination not read as received (its escapes, its
// non-ASCII character); the page's array named otherwise, or its `next`
// (the last entry's ID, as the service writes a full page) refused.
#[test]
fn the_services_egress_bodies_are_read() {
    let body = shared_body("egress_entry");
    let run = read(
        &Request::egress_allowlist_entry(&id("egr_1")),
        vec![kept_identity(INSTANCE), response("200 OK", &body)],
    );
    let received = run.result.unwrap();
    let entry = Object::egress_entry(received.as_bytes(), &id("egr_1")).unwrap();
    assert_eq!(
        entry
            .members()
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        ["id", "purpose", "exact_destination", "status", "revision"]
    );
    assert_eq!(*member(&entry, "purpose"), text("jwks"));
    assert_eq!(
        *member(&entry, "exact_destination"),
        text("https://jwks.example/k\u{e9}ys?a=\"b\"&c=\\d")
    );
    assert_eq!(*member(&entry, "revision"), Value::Number("3".to_owned()));
    assert!(Object::egress_entry(body.as_bytes(), &id("egr_2")).is_err());

    let body = shared_body("egress_page");
    let run = read(
        &Request::egress_allowlist_list(None),
        vec![kept_identity(INSTANCE), response("200 OK", &body)],
    );
    let received = run.result.unwrap();
    let page = Page::egress_allowlist(received.as_bytes(), None).unwrap();
    assert_eq!(page.name(), "egress_allowlist");
    assert_eq!(page.objects().len(), 2);
    assert_eq!(page.next().map(PathValue::as_str), Some("egr_2"));
    assert_eq!(
        *member(&page.objects()[0], "purpose"),
        text("oidc_discovery")
    );
    assert_eq!(*member(&page.objects()[0], "status"), text("disabled"));
    assert_eq!(*member(&page.objects()[1], "purpose"), text("token_review"));
    // Past its first entry, the page repeats the cursor's.
    assert!(Page::egress_allowlist(body.as_bytes(), Some(&id("egr_1"))).is_err());
    assert!(Page::egress_allowlist(body.as_bytes(), Some(&id("egr_0"))).is_ok());
    // The instance page is not the tenant view's.
    assert!(Page::tenant_egress_allowlist(body.as_bytes(), None).is_err());

    // The tenant view: the same entries without their revisions.
    let body = shared_body("tenant_egress_page");
    let run = read(
        &Request::tenant_egress_allowlist_list(&id("ten_a"), None),
        vec![kept_identity(INSTANCE), response("200 OK", &body)],
    );
    let received = run.result.unwrap();
    let page = Page::tenant_egress_allowlist(received.as_bytes(), None).unwrap();
    assert_eq!(page.name(), "egress_allowlist");
    assert_eq!(page.objects().len(), 2);
    assert_eq!(page.next().map(PathValue::as_str), Some("egr_2"));
    assert_eq!(
        page.objects()[0]
            .members()
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        ["id", "purpose", "exact_destination", "status"]
    );
    assert_eq!(*member(&page.objects()[1], "status"), text("enabled"));
    assert!(Page::egress_allowlist(body.as_bytes(), None).is_err());
}

/// The shared body `name`, received as the answer to `request`.
fn received(request: &Request, name: &str) -> String {
    let body = shared_body(name);
    let run = read(
        request,
        vec![kept_identity(INSTANCE), response("200 OK", &body)],
    );
    let received = run.result.unwrap();
    assert_eq!(received.as_bytes(), body.as_bytes(), "{name}");
    body
}

/// The names of `object`'s members.
fn names(object: &Object) -> Vec<&str> {
    object
        .members()
        .iter()
        .map(|(name, _)| name.as_str())
        .collect()
}

// Mutants: an operator's, a credential's or a role binding's shape
// drifting from the service's (a member given another name, reordered,
// missing or one more; a status, a role or a scope the service writes
// refused; a time the service writes refused); the credential's public
// identity or trust anchor reference not read as received; a revoked
// credential refused; a page's array named otherwise, or its `next` (the
// last element's ID, as the service writes a full page) refused.
#[test]
fn the_services_operator_bodies_are_read() {
    let (adm, crd, arb) = (id("adm_1"), id("crd_1"), id("arb_1"));
    let body = received(&Request::operator(&adm), "operator");
    let operator = Object::operator(body.as_bytes(), &adm).unwrap();
    assert_eq!(names(&operator), ["id", "status", "created_at"]);
    assert_eq!(
        *member(&operator, "created_at"),
        Value::Number("1790000000123456".to_owned())
    );

    let body = received(&Request::operators_list(None), "operators_page");
    let page = Page::operators(body.as_bytes(), None).unwrap();
    assert_eq!(page.name(), "operators");
    assert_eq!(page.next().map(PathValue::as_str), Some("adm_2"));
    assert_eq!(*member(&page.objects()[1], "status"), text("disabled"));
    assert!(Page::operators(body.as_bytes(), Some(&adm)).is_err());

    let body = received(&Request::credential(&adm, &crd), "credential");
    let credential = Object::credential(body.as_bytes(), &adm, &crd).unwrap();
    assert_eq!(
        names(&credential),
        [
            "id",
            "admin_id",
            "public_identity",
            "trust_anchor_ref",
            "status",
            "revoked_at"
        ]
    );
    assert_eq!(
        *member(&credential, "public_identity"),
        text("spki-sha256:280292eab9838fde657039d990410c3525af3bcf2882b2cbee438d905d6e877f")
    );
    assert_eq!(
        *member(&credential, "trust_anchor_ref"),
        text("deployment/operator-c\u{e9}a?a=\"b\"&c=\\d")
    );
    assert_eq!(*member(&credential, "status"), text("disabled"));
    assert!(Object::credential(body.as_bytes(), &id("adm_2"), &crd).is_err());

    let body = received(&Request::credentials_list(&adm, None), "credentials_page");
    let page = Page::credentials(body.as_bytes(), &adm, None).unwrap();
    assert_eq!(page.name(), "credentials");
    assert_eq!(page.objects().len(), 2);
    assert_eq!(page.next(), None);
    assert_eq!(
        names(&page.objects()[0]),
        ["id", "admin_id", "status", "revoked_at"]
    );
    assert_eq!(*member(&page.objects()[1], "revoked_at"), Value::Null);

    for (name, role, tenant) in [
        ("role_binding_instance", "security_admin", Value::Null),
        ("role_binding_tenant", "trust_admin", text("ten_a")),
    ] {
        let asked = if tenant == Value::Null {
            &arb
        } else {
            &id("arb_2")
        };
        let body = received(&Request::operator_role(asked), name);
        let binding = Object::operator_role(body.as_bytes(), asked).unwrap();
        assert_eq!(
            names(&binding),
            ["id", "admin_id", "role", "tenant_id", "status", "revision"]
        );
        assert_eq!(*member(&binding, "role"), text(role));
        assert_eq!(*member(&binding, "tenant_id"), tenant);
    }

    let body = received(&Request::operator_roles_list(None), "operator_roles_page");
    let page = Page::operator_roles(body.as_bytes(), None).unwrap();
    assert_eq!(page.name(), "operator_roles");
    assert_eq!(page.next().map(PathValue::as_str), Some("arb_3"));
    assert_eq!(*member(&page.objects()[1], "role"), text("auditor"));
}

// Mutants: a resource server's shape drifting from the service's (a member
// given another name, reordered, missing or one more; a profile, a scope or
// a status the service writes refused; a number with an exponent, or the
// short disable's `null` versions, refused); its name not read as
// received (its escapes, its non-ASCII character).
#[test]
fn the_services_resource_server_bodies_are_read() {
    let server = id("rsrv_1");
    for (name, status, revision, versions) in [
        ("resource_server", "enabled", "1", 3),
        ("resource_server_disabled", "disabled", "2", 0),
    ] {
        let body = received(&Request::resource_server(&server), name);
        let object = Object::resource_server(body.as_bytes(), &server).unwrap();
        assert_eq!(
            names(&object),
            [
                "id",
                "audience",
                "name",
                "allowed_profiles",
                "scopes",
                "constraint_versions",
                "status",
                "revision"
            ],
            "{name}"
        );
        assert_eq!(*member(&object, "name"), text("API \"one\" \u{e9}"));
        assert_eq!(*member(&object, "status"), text(status));
        assert_eq!(
            *member(&object, "revision"),
            Value::Number(revision.to_owned())
        );
        let held = match member(&object, "constraint_versions") {
            Value::Array(versions) => versions.len(),
            Value::Null => 0,
            other => panic!("{name}: {other:?}"),
        };
        assert_eq!(held, versions, "{name}");
        assert!(Object::resource_server(body.as_bytes(), &id("rsrv_2")).is_err());
        let page = format!(r#"{{"resource_servers":[{body}],"next":null}}"#);
        let read = Page::resource_servers(page.as_bytes(), None).unwrap();
        assert_eq!(read.name(), "resource_servers");
        assert_eq!(read.objects().len(), 1);
    }
}

// Mutants: a tenant assignment's shape drifting from the service's (a
// member given another name, reordered, missing or one more; a duplicate
// in a list, a number with a fraction, or the short disable's `null`
// versions, refused); its `resource_server_id` not compared with the one
// asked for.
#[test]
fn the_services_tenant_assignment_bodies_are_read() {
    let server = id("rsrv_1");
    let assignment = id("ata_1");
    for (name, status, revision, versions) in [
        ("tenant_assignment", "enabled", "1", 3),
        ("tenant_assignment_disabled", "disabled", "2", 0),
    ] {
        let body = received(&Request::tenant_assignment(&server, &assignment), name);
        let object = Object::tenant_assignment(body.as_bytes(), &server, &assignment).unwrap();
        assert_eq!(
            names(&object),
            [
                "id",
                "resource_server_id",
                "tenant_id",
                "allowed_profiles",
                "allowed_scopes",
                "constraint_versions",
                "status",
                "revision"
            ],
            "{name}"
        );
        assert_eq!(*member(&object, "tenant_id"), text("ten_a"));
        assert_eq!(
            *member(&object, "allowed_scopes"),
            Value::Array(vec![text("write:all"), text("read"), text("read")])
        );
        assert_eq!(*member(&object, "status"), text(status));
        assert_eq!(
            *member(&object, "revision"),
            Value::Number(revision.to_owned())
        );
        let held = match member(&object, "constraint_versions") {
            Value::Array(versions) => versions.len(),
            Value::Null => 0,
            other => panic!("{name}: {other:?}"),
        };
        assert_eq!(held, versions, "{name}");
        assert!(Object::tenant_assignment(body.as_bytes(), &id("rsrv_2"), &assignment).is_err());
        assert!(Object::tenant_assignment(body.as_bytes(), &server, &id("ata_2")).is_err());
        let page = format!(r#"{{"tenant_assignments":[{body}],"next":null}}"#);
        let read = Page::tenant_assignments(page.as_bytes(), &server, None).unwrap();
        assert_eq!(read.name(), "tenant_assignments");
        assert_eq!(read.objects().len(), 1);
        assert!(Page::tenant_assignments(page.as_bytes(), &id("rsrv_2"), None).is_err());
    }
}

// Mutants: an action's shape drifting from the service's (a member given
// another name, reordered, missing or one more; a duplicate in a list, a
// profile the service writes, `live_check_required` or `stream_capable` as a
// boolean, or a stream duration or session lease in its range, refused); its
// `action_name` not read as received (its escape, its non-ASCII character);
// its `resource_server_id` or its `id` not compared with the one asked for.
#[test]
fn the_services_action_bodies_are_read() {
    let server = id("rsrv_1");
    let action = id("act_1");
    let body = received(&Request::action(&server, &action), "action");
    let object = Object::action(body.as_bytes(), &server, &action).unwrap();
    assert_eq!(
        names(&object),
        [
            "id",
            "resource_server_id",
            "action_name",
            "required_scopes",
            "accepted_profiles",
            "required_resource_dimensions",
            "live_check_required",
            "stream_capable",
            "max_stream_duration_seconds",
            "max_session_lease_seconds",
            "status",
            "revision"
        ]
    );
    assert_eq!(
        *member(&object, "action_name"),
        text("invoices.read\"\u{e9}")
    );
    assert_eq!(
        *member(&object, "accepted_profiles"),
        Value::Array(vec![text("human_cli"), text("wif"), text("human_cli")])
    );
    assert_eq!(
        *member(&object, "required_resource_dimensions"),
        Value::Array(vec![text("tenant"), text("region"), text("tenant")])
    );
    assert_eq!(*member(&object, "live_check_required"), Value::Bool(true));
    assert_eq!(*member(&object, "stream_capable"), Value::Bool(true));
    assert_eq!(
        *member(&object, "max_stream_duration_seconds"),
        Value::Number("3600".to_owned())
    );
    assert_eq!(
        *member(&object, "max_session_lease_seconds"),
        Value::Number("7".to_owned())
    );
    assert_eq!(*member(&object, "status"), text("enabled"));
    assert_eq!(*member(&object, "revision"), Value::Number("1".to_owned()));
    assert!(Object::action(body.as_bytes(), &id("rsrv_2"), &action).is_err());
    assert!(Object::action(body.as_bytes(), &server, &id("act_2")).is_err());
    let page = format!(r#"{{"actions":[{body}],"next":null}}"#);
    let read = Page::actions(page.as_bytes(), &server, None).unwrap();
    assert_eq!(read.name(), "actions");
    assert_eq!(read.objects().len(), 1);
    assert!(Page::actions(page.as_bytes(), &id("rsrv_2"), None).is_err());
}

// Mutants: a checker's shape drifting from the service's (a member given
// another name, reordered, missing or one more; an algorithm the service
// writes, an empty tenant set or a sorted one refused); its
// `resource_server_id` or its `id` not compared with the one asked for;
// a page not read under `checker_identities`, or of another resource
// server taken.
#[test]
fn the_services_checker_bodies_are_read() {
    let server = id("rsrv_1");
    let checker = id("chk_1");
    for name in ["checker", "checker_tenants"] {
        let body = received(&Request::checker(&server, &checker), name);
        let object = Object::checker(body.as_bytes(), &server, &checker).unwrap();
        assert_eq!(
            names(&object),
            [
                "id",
                "resource_server_id",
                "public_mtls_identity",
                "key_algorithm",
                "allowed_tenant_ids",
                "status",
                "revision"
            ],
            "{name}"
        );
        assert!(Object::checker(body.as_bytes(), &id("rsrv_2"), &checker).is_err());
        assert!(Object::checker(body.as_bytes(), &server, &id("chk_2")).is_err());
        let page = format!(r#"{{"checker_identities":[{body}],"next":null}}"#);
        let read = Page::checkers(page.as_bytes(), &server, None).unwrap();
        assert_eq!(read.name(), "checker_identities");
        assert_eq!(read.objects().len(), 1);
        assert!(Page::checkers(page.as_bytes(), &id("rsrv_2"), None).is_err());
    }
    let body = shared_body("checker");
    let created = Object::checker(body.as_bytes(), &server, &checker).unwrap();
    assert_eq!(*member(&created, "key_algorithm"), text("ed25519"));
    assert_eq!(
        *member(&created, "allowed_tenant_ids"),
        Value::Array(vec![])
    );
    assert_eq!(*member(&created, "status"), text("enabled"));
    let body = shared_body("checker_tenants");
    let listed = Object::checker(body.as_bytes(), &server, &checker).unwrap();
    assert_eq!(
        *member(&listed, "public_mtls_identity"),
        text("spki-sha256:5a7a78cca4a0f420d9bc62bb669c3c2759e39f723d3ae10dcbe0f0815a07ecd4")
    );
    assert_eq!(*member(&listed, "key_algorithm"), text("p256"));
    assert_eq!(
        *member(&listed, "allowed_tenant_ids"),
        Value::Array(vec![text("ten_a"), text("ten_b")])
    );
    assert_eq!(*member(&listed, "status"), text("disabled"));
    assert_eq!(*member(&listed, "revision"), Value::Number("4".to_owned()));
}

// Mutants: a tenant's shape drifting from the service's (a member given
// another name, reordered, missing or one more; a mirror or a time of
// another type); its name's escapes read wrong; its `id` not compared with
// the one asked for; a page not read under `tenants`.
#[test]
fn the_services_tenant_bodies_are_read() {
    let tenant = id("ten_1");
    for name in ["tenant", "tenant_disabled"] {
        let body = received(&Request::tenant(&tenant), name);
        let object = Object::tenant(body.as_bytes(), &tenant).unwrap();
        assert_eq!(
            names(&object),
            [
                "id",
                "name",
                "secret_namespace",
                "status",
                "created_at",
                "revision",
                "single_actor_mode",
                "widening_second_approver"
            ],
            "{name}"
        );
        assert!(Object::tenant(body.as_bytes(), &id("ten_2")).is_err());
        let page = format!(r#"{{"tenants":[{body}],"next":null}}"#);
        let read = Page::tenants(page.as_bytes(), None).unwrap();
        assert_eq!(read.name(), "tenants");
        assert_eq!(read.objects().len(), 1);
        let other = format!(r#"{{"resource_servers":[{body}],"next":null}}"#);
        assert!(Page::tenants(other.as_bytes(), None).is_err());
    }
    let body = shared_body("tenant");
    let created = Object::tenant(body.as_bytes(), &tenant).unwrap();
    assert_eq!(*member(&created, "name"), text("Tenant \"A\" \u{e9}"));
    assert_eq!(
        *member(&created, "secret_namespace"),
        text("tns-0123456789abcdefghjkmnpqrs")
    );
    assert_eq!(*member(&created, "status"), text("enabled"));
    assert_eq!(
        *member(&created, "created_at"),
        Value::Number("1790000000123456".to_owned())
    );
    assert_eq!(*member(&created, "revision"), Value::Number("1".to_owned()));
    assert_eq!(*member(&created, "single_actor_mode"), Value::Bool(false));
    assert_eq!(
        *member(&created, "widening_second_approver"),
        Value::Bool(true)
    );
    let body = shared_body("tenant_disabled");
    let disabled = Object::tenant(body.as_bytes(), &tenant).unwrap();
    assert_eq!(*member(&disabled, "name"), text("Tenant B"));
    assert_eq!(*member(&disabled, "status"), text("disabled"));
    assert_eq!(
        *member(&disabled, "revision"),
        Value::Number("3".to_owned())
    );
    assert_eq!(*member(&disabled, "single_actor_mode"), Value::Bool(true));
}

// Mutants: a principal's shape drifting from the service's (a member given
// another name, reordered, missing or one more; a kind or a time of another
// type); its name's escapes read wrong; its `id` or `tenant_id` not
// compared with the one asked for; a page not read under `principals`.
#[test]
fn the_services_principal_bodies_are_read() {
    let tenant = id("ten_a");
    for (name, principal) in [("principal", "wld_1"), ("principal_service", "svc_1")] {
        let principal = id(principal);
        let body = received(&Request::principal(&tenant, &principal), name);
        let object = Object::principal(body.as_bytes(), &tenant, &principal).unwrap();
        assert_eq!(
            names(&object),
            [
                "id",
                "tenant_id",
                "kind",
                "name",
                "status",
                "created_at",
                "revision"
            ],
            "{name}"
        );
        assert!(Object::principal(body.as_bytes(), &tenant, &id("wld_2")).is_err());
        assert!(Object::principal(body.as_bytes(), &id("ten_b"), &principal).is_err());
        let page = format!(r#"{{"principals":[{body}],"next":null}}"#);
        let read = Page::principals(page.as_bytes(), &tenant, None).unwrap();
        assert_eq!(read.name(), "principals");
        assert_eq!(read.objects().len(), 1);
        assert!(Page::principals(page.as_bytes(), &id("ten_b"), None).is_err());
        let other = format!(r#"{{"tenants":[{body}],"next":null}}"#);
        assert!(Page::principals(other.as_bytes(), &tenant, None).is_err());
    }
    let body = shared_body("principal");
    let created = Object::principal(body.as_bytes(), &tenant, &id("wld_1")).unwrap();
    assert_eq!(*member(&created, "tenant_id"), text("ten_a"));
    assert_eq!(*member(&created, "kind"), text("workload"));
    assert_eq!(*member(&created, "name"), text("deployer \"A\" \u{e9}"));
    assert_eq!(*member(&created, "status"), text("enabled"));
    assert_eq!(
        *member(&created, "created_at"),
        Value::Number("1790000000123456".to_owned())
    );
    assert_eq!(*member(&created, "revision"), Value::Number("1".to_owned()));
    let body = shared_body("principal_service");
    let disabled = Object::principal(body.as_bytes(), &tenant, &id("svc_1")).unwrap();
    assert_eq!(*member(&disabled, "kind"), text("service"));
    assert_eq!(*member(&disabled, "name"), text("billing"));
    assert_eq!(*member(&disabled, "status"), text("disabled"));
    assert_eq!(
        *member(&disabled, "revision"),
        Value::Number("3".to_owned())
    );
}

// Mutants: a service identity's shape drifting from the service's (a
// member given another name, reordered, missing or one more; constraints
// `null` refused, or numbers read otherwise than written); its `id` or
// `tenant_id` not compared with the one asked for; a page not read under
// `services`.
#[test]
fn the_services_service_identity_bodies_are_read() {
    let tenant = id("ten_a");
    let service = id("svc_1");
    for name in ["service", "service_unrendered"] {
        let body = received(&Request::service(&tenant, &service), name);
        let object = Object::service(body.as_bytes(), &tenant, &service).unwrap();
        assert_eq!(
            names(&object),
            [
                "id",
                "tenant_id",
                "name",
                "max_scopes",
                "max_resource_constraints",
                "resource_server_ids",
                "status",
                "revision"
            ],
            "{name}"
        );
        assert!(Object::service(body.as_bytes(), &tenant, &id("svc_2")).is_err());
        assert!(Object::service(body.as_bytes(), &id("ten_b"), &service).is_err());
        let page = format!(r#"{{"services":[{body}],"next":null}}"#);
        let read = Page::services(page.as_bytes(), &tenant, None).unwrap();
        assert_eq!(read.name(), "services");
        assert_eq!(read.objects().len(), 1);
        assert!(Page::services(page.as_bytes(), &id("ten_b"), None).is_err());
        let other = format!(r#"{{"principals":[{body}],"next":null}}"#);
        assert!(Page::services(other.as_bytes(), &tenant, None).is_err());
    }
    let body = shared_body("service");
    let created = Object::service(body.as_bytes(), &tenant, &service).unwrap();
    assert_eq!(*member(&created, "name"), text("billing"));
    assert_eq!(
        *member(&created, "max_scopes"),
        Value::Array(vec![text("orders:read"), text("orders:write")])
    );
    let Value::Object(constraints) = member(&created, "max_resource_constraints") else {
        panic!("constraints not an object");
    };
    let numbers: Vec<(&str, &Value)> = constraints
        .iter()
        .map(|(name, value)| (name.as_str(), value))
        .filter(|(_, value)| matches!(value, Value::Number(_)))
        .collect();
    assert_eq!(
        numbers,
        [
            ("limit", &Value::Number("1.5".to_owned())),
            ("n", &Value::Number("100".to_owned()))
        ]
    );
    assert_eq!(
        *member(&created, "resource_server_ids"),
        Value::Array(vec![text("rsrv_1"), text("rsrv_2")])
    );
    assert_eq!(*member(&created, "status"), text("enabled"));
    assert_eq!(*member(&created, "revision"), Value::Number("1".to_owned()));
    let body = shared_body("service_unrendered");
    let disabled = Object::service(body.as_bytes(), &tenant, &service).unwrap();
    assert_eq!(*member(&disabled, "max_resource_constraints"), Value::Null);
    assert_eq!(
        *member(&disabled, "resource_server_ids"),
        Value::Array(Vec::new())
    );
    assert_eq!(*member(&disabled, "status"), text("disabled"));
    assert_eq!(
        *member(&disabled, "revision"),
        Value::Number("4".to_owned())
    );
}

// Mutants: a service grant's member left out, added or out of order; a
// value read as another (`target_service_id`, `default_scopes`,
// `resource_constraints` or `valid_until` `null` refused, `valid_until`'s
// sign lost, numbers read otherwise than written); its `id` or `tenant_id`
// not compared with the one asked for; a page not read under `grants`.
#[test]
fn the_services_grant_bodies_are_read() {
    let tenant = id("ten_a");
    for (name, grant) in [
        ("grant", "grnt_1"),
        ("grant_unrendered", "grnt_2"),
        ("grant_dormant", "grnt_3"),
    ] {
        let grant = id(grant);
        let body = received(&Request::grant(&tenant, &grant), name);
        let object = Object::grant(body.as_bytes(), &tenant, &grant).unwrap();
        assert_eq!(
            names(&object),
            [
                "id",
                "tenant_id",
                "name",
                "actor_principal_id",
                "target_service_id",
                "mode",
                "scopes",
                "default_scopes",
                "resource_constraints",
                "max_ttl",
                "valid_until",
                "status",
                "activation_state",
                "allowed_binding_ids",
                "resource_server_ids",
                "revision"
            ],
            "{name}"
        );
        assert!(Object::grant(body.as_bytes(), &tenant, &id("grnt_9")).is_err());
        assert!(Object::grant(body.as_bytes(), &id("ten_b"), &grant).is_err());
        let page = format!(r#"{{"grants":[{body}],"next":null}}"#);
        let read = Page::grants(page.as_bytes(), &tenant, None).unwrap();
        assert_eq!(read.name(), "grants");
        assert_eq!(read.objects().len(), 1);
        assert!(Page::grants(page.as_bytes(), &id("ten_b"), None).is_err());
        let other = format!(r#"{{"services":[{body}],"next":null}}"#);
        assert!(Page::grants(other.as_bytes(), &tenant, None).is_err());
    }
    // The three as one page: their IDs increase and their names differ.
    let bodies = ["grant", "grant_unrendered", "grant_dormant"].map(shared_body);
    let page = format!(
        r#"{{"grants":[{},{},{}],"next":"grnt_3"}}"#,
        bodies[0], bodies[1], bodies[2]
    );
    let read = Page::grants(page.as_bytes(), &tenant, None).unwrap();
    assert_eq!(read.objects().len(), 3);
    assert_eq!(read.next().map(PathValue::as_str), Some("grnt_3"));
    let grant = id("grnt_1");
    let body = shared_body("grant");
    let delegation = Object::grant(body.as_bytes(), &tenant, &grant).unwrap();
    assert_eq!(*member(&delegation, "name"), text("billing-delegate"));
    assert_eq!(*member(&delegation, "actor_principal_id"), text("wld_1"));
    assert_eq!(*member(&delegation, "target_service_id"), text("svc_1"));
    assert_eq!(*member(&delegation, "mode"), text("delegation"));
    assert_eq!(
        *member(&delegation, "scopes"),
        Value::Array(vec![text("orders:read"), text("orders:write")])
    );
    assert_eq!(
        *member(&delegation, "default_scopes"),
        Value::Array(vec![text("orders:read")])
    );
    let Value::Object(constraints) = member(&delegation, "resource_constraints") else {
        panic!("constraints not an object");
    };
    let numbers: Vec<(&str, &Value)> = constraints
        .iter()
        .map(|(name, value)| (name.as_str(), value))
        .filter(|(_, value)| matches!(value, Value::Number(_)))
        .collect();
    assert_eq!(
        numbers,
        [
            ("limit", &Value::Number("1.5".to_owned())),
            ("n", &Value::Number("100".to_owned()))
        ]
    );
    assert_eq!(
        *member(&delegation, "max_ttl"),
        Value::Number("300".to_owned())
    );
    assert_eq!(
        *member(&delegation, "valid_until"),
        Value::Number("1798761600123456".to_owned())
    );
    assert_eq!(*member(&delegation, "status"), text("enabled"));
    assert_eq!(
        *member(&delegation, "activation_state"),
        text("not_required")
    );
    assert_eq!(
        *member(&delegation, "allowed_binding_ids"),
        Value::Array(vec![text("bnd_1"), text("bnd_9")])
    );
    assert_eq!(
        *member(&delegation, "resource_server_ids"),
        Value::Array(vec![text("rsrv_1"), text("rsrv_2")])
    );
    assert_eq!(
        *member(&delegation, "revision"),
        Value::Number("1".to_owned())
    );
    let grant = id("grnt_2");
    let body = shared_body("grant_unrendered");
    let direct = Object::grant(body.as_bytes(), &tenant, &grant).unwrap();
    assert_eq!(*member(&direct, "target_service_id"), Value::Null);
    assert_eq!(*member(&direct, "mode"), text("direct"));
    assert_eq!(*member(&direct, "default_scopes"), Value::Null);
    assert_eq!(*member(&direct, "resource_constraints"), Value::Null);
    assert_eq!(*member(&direct, "max_ttl"), Value::Number("1".to_owned()));
    assert_eq!(
        *member(&direct, "valid_until"),
        Value::Number("-5".to_owned())
    );
    assert_eq!(*member(&direct, "status"), text("disabled"));
    assert_eq!(
        *member(&direct, "resource_server_ids"),
        Value::Array(Vec::new())
    );
    assert_eq!(*member(&direct, "revision"), Value::Number("4".to_owned()));
    let grant = id("grnt_3");
    let body = shared_body("grant_dormant");
    let dormant = Object::grant(body.as_bytes(), &tenant, &grant).unwrap();
    assert_eq!(*member(&dormant, "mode"), text("impersonation"));
    assert_eq!(
        *member(&dormant, "resource_constraints"),
        Value::Object(Default::default())
    );
    assert_eq!(*member(&dormant, "valid_until"), Value::Null);
    assert_eq!(*member(&dormant, "status"), text("disabled"));
    assert_eq!(
        *member(&dormant, "activation_state"),
        text("requires_reapproval")
    );
}

// Mutants: a trust keyset's shape drifting from the service's (a member
// given another name, reordered, missing or one more; a status of another
// type); its name's escapes read wrong; its `id` or `tenant_id` not
// compared with the one asked for; a page not read under `keysets`; a
// pending keyset operation's plan read otherwise than written.
#[test]
fn the_services_keyset_bodies_are_read() {
    let tenant = id("ten_a");
    for (name, keyset) in [("keyset", "kset_1"), ("keyset_disabled", "kset_2")] {
        let keyset = id(keyset);
        let body = received(&Request::keyset(&tenant, &keyset), name);
        let object = Object::keyset(body.as_bytes(), &tenant, &keyset).unwrap();
        assert_eq!(
            names(&object),
            ["id", "tenant_id", "name", "status", "revision"],
            "{name}"
        );
        assert!(Object::keyset(body.as_bytes(), &tenant, &id("kset_3")).is_err());
        assert!(Object::keyset(body.as_bytes(), &id("ten_b"), &keyset).is_err());
        let page = format!(r#"{{"keysets":[{body}],"next":null}}"#);
        let read = Page::keysets(page.as_bytes(), &tenant, None).unwrap();
        assert_eq!(read.name(), "keysets");
        assert_eq!(read.objects().len(), 1);
        assert!(Page::keysets(page.as_bytes(), &id("ten_b"), None).is_err());
        let other = format!(r#"{{"principals":[{body}],"next":null}}"#);
        assert!(Page::keysets(other.as_bytes(), &tenant, None).is_err());
    }
    let body = shared_body("keyset");
    let created = Object::keyset(body.as_bytes(), &tenant, &id("kset_1")).unwrap();
    assert_eq!(*member(&created, "tenant_id"), text("ten_a"));
    assert_eq!(*member(&created, "name"), text("partner-\"keys\"-\u{e9}"));
    assert_eq!(*member(&created, "status"), text("enabled"));
    assert_eq!(*member(&created, "revision"), Value::Number("1".to_owned()));
    let body = shared_body("keyset_disabled");
    let disabled = Object::keyset(body.as_bytes(), &tenant, &id("kset_2")).unwrap();
    assert_eq!(*member(&disabled, "name"), text("legacy"));
    assert_eq!(*member(&disabled, "status"), text("disabled"));
    assert_eq!(
        *member(&disabled, "revision"),
        Value::Number("3".to_owned())
    );
    // The page of both, in the service's order and with its cursor.
    let both = format!(
        r#"{{"keysets":[{},{}],"next":"kset_2"}}"#,
        shared_body("keyset"),
        shared_body("keyset_disabled")
    );
    let page = Page::keysets(both.as_bytes(), &tenant, None).unwrap();
    assert_eq!(page.objects().len(), 2);
    assert!(Page::keysets(both.as_bytes(), &tenant, Some(&id("kset_1"))).is_err());
    for (name, operation, kind, plan) in [
        (
            "operation_keyset_create",
            "op_keyset_1",
            "trust_keyset_create",
            "{\"keyset_id\":\"kset_1\",\"name\":\"partner-\\\"keys\\\"-\u{e9}\",\
             \"requester_credential_id\":\"crd_1\",\"status\":\"enabled\"}",
        ),
        (
            "operation_keyset_enable",
            "op_keyset_2",
            "trust_keyset_enable",
            "{\"keyset_id\":\"kset_2\",\"name\":\"legacy-2\",\"prior_name\":\"legacy\",\
             \"requester_credential_id\":\"crd_1\"}",
        ),
    ] {
        let operation = id(operation);
        let body = received(&Request::operation(Some(&tenant), &operation), name);
        let read = Object::operation(body.as_bytes(), Some(&tenant), &operation).unwrap();
        assert_eq!(*member(&read, "kind"), text(kind), "{name}");
        assert_eq!(*member(&read, "plan"), text(plan), "{name}");
        assert!(Object::operation(body.as_bytes(), None, &operation).is_err());
    }
}

// Mutants: an issuer key's shape drifting from the service's (a member
// given another name, reordered, missing, one more or `null` where the
// service never writes it; a signing state or a status the service never
// writes taken); its `id` not compared with the one asked for; a key the
// table never stores taken (an `activate_after` less than 420 seconds
// after its `published_at`, a `valid_until` not after its
// `activate_after`); a page not read under `issuer_keys`, or one that does
// not advance past `--after` taken.
#[test]
fn the_services_issuer_key_bodies_are_read() {
    let kid = id("isk_1");
    for name in ["issuer_key", "issuer_key_active"] {
        let body = received(&Request::issuer_key(&kid), name);
        let object = Object::issuer_key(body.as_bytes(), &kid).unwrap();
        assert_eq!(
            names(&object),
            [
                "id",
                "algorithm",
                "public_key_der",
                "signing_key_reference",
                "published_at",
                "activate_after",
                "valid_until",
                "signing_state",
                "status",
                "revision",
            ],
            "{name}"
        );
        assert!(Object::issuer_key(body.as_bytes(), &id("isk_2")).is_err());
        let page = format!(r#"{{"issuer_keys":[{body}],"next":null}}"#);
        let read = Page::issuer_keys(page.as_bytes(), None).unwrap();
        assert_eq!(read.name(), "issuer_keys");
        assert_eq!(read.objects().len(), 1);
        assert!(Page::issuer_keys(page.as_bytes(), Some(&id("isk_1"))).is_err());
        let other = format!(r#"{{"keysets":[{body}],"next":null}}"#);
        assert!(Page::issuer_keys(other.as_bytes(), None).is_err());
    }
    let body = shared_body("issuer_key");
    let standby = Object::issuer_key(body.as_bytes(), &kid).unwrap();
    assert_eq!(*member(&standby, "algorithm"), text("ES256"));
    assert_eq!(
        *member(&standby, "signing_key_reference"),
        text("issuer-2.pem")
    );
    assert_eq!(
        *member(&standby, "valid_until"),
        Value::Number("1797776000123456".to_owned())
    );
    assert_eq!(*member(&standby, "signing_state"), text("standby"));
    assert_eq!(*member(&standby, "status"), text("enabled"));
    assert_eq!(*member(&standby, "revision"), Value::Number("1".to_owned()));
    let active_body = shared_body("issuer_key_active");
    let active = Object::issuer_key(active_body.as_bytes(), &kid).unwrap();
    assert_eq!(*member(&active, "valid_until"), Value::Null);
    assert_eq!(*member(&active, "signing_state"), text("active"));
    assert_eq!(*member(&active, "revision"), Value::Number("2".to_owned()));
    // What the table stores: the publication wait to the microsecond, an
    // end after the activation; every other change refused.
    let activate = r#""activate_after":1790000450123456"#;
    let end = r#""valid_until":1797776000123456"#;
    for (changed, taken) in [
        (
            body.replace(activate, r#""activate_after":1790000420123456"#),
            true,
        ),
        (
            body.replace(activate, r#""activate_after":1790000420123455"#),
            false,
        ),
        (body.replace(end, r#""valid_until":1790000450123457"#), true),
        (
            body.replace(end, r#""valid_until":1790000450123456"#),
            false,
        ),
        (
            body.replace(end, r#""valid_until":"1797776000123456""#),
            false,
        ),
        (body.replace(r#""standby""#, r#""pending""#), false),
        (body.replace(r#""enabled""#, r#""revoked""#), false),
        (body.replace(r#""ES256""#, "null"), false),
        (body.replace(r#""issuer-2.pem""#, r#""""#), false),
        (body.replace(r#""revision":1"#, r#""revision":0"#), false),
        (body.replace(r#","revision":1"#, ""), false),
        (
            body.replace(r#""revision":1"#, r#""revision":1,"x":1"#),
            false,
        ),
        (
            body.replace(
                r#""signing_state":"standby","status":"enabled""#,
                r#""status":"enabled","signing_state":"standby""#,
            ),
            false,
        ),
    ] {
        assert_ne!(changed, body);
        assert_eq!(
            Object::issuer_key(changed.as_bytes(), &kid).is_ok(),
            taken,
            "{changed}"
        );
    }
    // A page of two, in the service's order and with its cursor.
    let second_id = active_body.replace(r#""id":"isk_1""#, r#""id":"isk_2""#);
    let second = second_id.replace(r#""public_key_der":""#, r#""public_key_der":"B"#);
    assert_ne!(second, second_id);
    let both = format!(r#"{{"issuer_keys":[{body},{second}],"next":"isk_2"}}"#);
    let page = Page::issuer_keys(both.as_bytes(), None).unwrap();
    assert_eq!(page.objects().len(), 2);
    assert!(Page::issuer_keys(both.as_bytes(), Some(&id("isk_1"))).is_err());
    let reversed = format!(r#"{{"issuer_keys":[{second},{body}],"next":"isk_1"}}"#);
    assert!(Page::issuer_keys(reversed.as_bytes(), None).is_err());
    // Two IDs for one public key, and two active keys: the table holds
    // neither.
    let other_key = active_body.replace(r#""public_key_der":""#, r#""public_key_der":"C"#);
    for (first, second) in [(&body, &second_id), (&other_key, &second)] {
        let page = format!(r#"{{"issuer_keys":[{first},{second}],"next":"isk_2"}}"#);
        assert!(
            matches!(
                Page::issuer_keys(page.as_bytes(), None),
                Err(RemoteError::RequestFailed(ReadFailure::Shape))
            ),
            "{page}"
        );
    }
}
