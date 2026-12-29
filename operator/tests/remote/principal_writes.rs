//! The principal writes (`skyoauth_operator::remote::write_principal`,
//! S10b-6) against `exchange`'s in-process TLS servers, one connection
//! each:
//!
//! - the instance read, then `POST /admin/v1/tenants/{tenant}/principals`
//!   (a create) with `{"name":N,"status":S}`,
//!   `PATCH /admin/v1/tenants/{tenant}/principals/{principal}` (an update)
//!   with `{"name":N,"status":S,"expected_revision":R}` or the same `PATCH`
//!   (a disable) with `{"status":"disabled","expected_revision":R}`, `N` the
//!   name as the service writes a JSON string, each with
//!   `Connection: close`, the connection ended with `close_notify`;
//! - the principal the write applied, of the `--tenant`: a create's a
//!   workload principal with the name and status sent at revision 1; an
//!   update's the `--principal` at the next revision with the name and
//!   status sent; a disable's the `--principal` at the next revision,
//!   disabled;
//! - a 202, whole or failed after its status line, exit 5 of that
//!   contradiction: no principal write is ever gated;
//! - a name the column never stores (empty, over 2048 bytes, a control
//!   character) still sent, its 400 exit 1, any 2xx to it exit 5 of that
//!   contradiction; the longest stored name leaves room for the widest
//!   update;
//! - another instance sends no write; after the write was sent, an error
//!   of the catalogue is exit 1, `server_error` or a cut-off exit 5.
//!
//! The service's own principals (`tests/fixtures/admin_bodies.v1.json`,
//! `principal` and `principal_service`) are the serializer's bytes; the
//! other answers are built here. Each test names, in a comment, the
//! mutants it kills.

use std::time::{Duration, Instant};

use skyoauth_operator::remote::{
    Endpoint, ExpectedRevision, InstanceId, PathValue, PrincipalBodyTooLarge, PrincipalVerb,
    PrincipalWrite, ReadFailure, Remote, RemoteError, ServerName, Step, Waits, Written,
    write_principal,
};

use super::{
    exchange::{
        INSTANCE, OTHER_INSTANCE, Reply, Script, Seen, Server, TEST_WAIT, client, fixture,
        good_server, kept_identity, response,
    },
    reads::shared_body,
};

const WAITS: Waits = Waits {
    total: TEST_WAIT,
    idle: Duration::from_secs(5),
};

/// The tenant `ten_a`'s principals.
const PRINCIPALS: &str = "/admin/v1/tenants/ten_a/principals";

/// The `principal` fixture's name.
const NAME: &str = "deployer \"A\" \u{e9}";

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

fn id(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

/// The create of [`NAME`] in `ten_a`, enabled: the `principal` fixture.
fn create() -> PrincipalWrite {
    PrincipalWrite::create(id("ten_a"), NAME, true).unwrap()
}

/// The update of `svc_1` of `ten_a` at 2 to `billing`, disabled: the
/// `principal_service` fixture.
fn update() -> PrincipalWrite {
    PrincipalWrite::update(id("ten_a"), id("svc_1"), "billing", false, revision("2")).unwrap()
}

/// The disable of `svc_1` of `ten_a` at 2.
fn disable() -> PrincipalWrite {
    PrincipalWrite::disable(id("ten_a"), id("svc_1"), revision("2"))
}

struct Wrote {
    result: Result<Written, RemoteError>,
    steps: Vec<Step>,
    seen: Seen,
    host: String,
}

/// Runs `write` for [`INSTANCE`] against a server answering the instance
/// read of `served`, then `answer`. No error shows the endpoint, an
/// instance ID, the tenant, the principal or the name.
fn write_to(write: &PrincipalWrite, served: &str, answer: Vec<u8>) -> Wrote {
    let fixture = fixture();
    let tls = client(&fixture, "client_ed25519");
    let server = Server::start(Script::Tls(
        good_server(&fixture),
        Reply::Exchanges(vec![kept_identity(served), answer]),
    ));
    let host = server.endpoint();
    let endpoint = Endpoint::parse(&host).unwrap();
    let server_name = ServerName::of_host(endpoint.host());
    let instance_id = InstanceId::parse(INSTANCE).unwrap();
    let remote = Remote {
        tls: &tls,
        endpoint: &endpoint,
        server_name: &server_name,
        instance_id: &instance_id,
        waits: WAITS,
    };
    let mut steps = Vec::new();
    let start = Instant::now();
    let result = write_principal(&remote, write, &mut |step| steps.push(step));
    assert!(start.elapsed() < TEST_WAIT);
    let seen = server.seen();
    if let Err(err) = &result {
        let shown = format!("{err} {err:?} {write:?}");
        for needle in [
            host.as_str(),
            "127.0.0.1",
            INSTANCE,
            OTHER_INSTANCE,
            "ten_a",
            "svc_1",
            "deployer",
            "billing",
        ] {
            assert!(!shown.contains(needle), "{needle} in {shown}");
        }
    }
    Wrote {
        result,
        steps,
        seen,
        host,
    }
}

fn write_answered(write: &PrincipalWrite, answer: Vec<u8>) -> Wrote {
    write_to(write, INSTANCE, answer)
}

fn applied(object: &str) -> String {
    format!(r#"{{"result":"applied","object":{object}}}"#)
}

/// The fixture's workload principal as a create answers it (revision 1).
fn created() -> Vec<u8> {
    response("201 Created", &applied(&shared_body("principal")))
}

/// The fixture's service principal `svc_1` at revision 3: `billing`,
/// disabled.
fn at_3() -> Vec<u8> {
    response("200 OK", &applied(&shared_body("principal_service")))
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const NEVER_PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);

// Mutants: a create not a `POST` of the tenant's principals, its body not
// the name and status, or its name not escaped as the service writes it;
// an update not a `PATCH` of its principal with the name, status and
// revision; a disable not a `PATCH` with the status and revision alone;
// the tenant or the principal left out of the path; the write sent before
// the instance read, on another connection, or without
// `Connection: close`; no `close_notify` after the answer; the service's
// own answers not taken.
#[test]
fn each_write_is_sent_after_the_instance_read_on_one_connection() {
    let one = format!("{PRINCIPALS}/svc_1");
    for (write, verb, method, target, body, answer, status) in [
        (
            create(),
            PrincipalVerb::Create,
            "POST",
            PRINCIPALS,
            "{\"name\":\"deployer \\\"A\\\" \u{e9}\",\"status\":\"enabled\"}",
            created(),
            201,
        ),
        (
            update(),
            PrincipalVerb::Update,
            "PATCH",
            one.as_str(),
            r#"{"name":"billing","status":"disabled","expected_revision":2}"#,
            at_3(),
            200,
        ),
        (
            disable(),
            PrincipalVerb::Disable,
            "PATCH",
            one.as_str(),
            r#"{"status":"disabled","expected_revision":2}"#,
            at_3(),
            200,
        ),
    ] {
        assert_eq!(write.verb(), verb);
        assert!(!write.sends_unaccepted_body());
        let wrote = write_answered(&write, answer);
        let host = wrote.host.as_str();
        assert_eq!(
            wrote.steps,
            [
                Step::Resolve,
                Step::Connect,
                Step::Handshake,
                Step::Checks,
                Step::InstanceRead,
                Step::Response(200),
                Step::Request,
                Step::Response(status),
            ],
            "{body}"
        );
        let Ok(Written::Applied(object)) = wrote.result else {
            panic!("{body}: not applied");
        };
        assert_eq!(object.members().len(), 7);
        let instance_read = format!(
            "GET /admin/v1/instance-identity HTTP/1.1\r\nHost: {host}\r\nAccept: \
             application/json\r\n\r\n"
        );
        let sent = format!(
            "{method} {target} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n\
             {body}",
            body.len()
        );
        assert_eq!(
            wrote.seen.requests,
            [instance_read.into_bytes(), sent.into_bytes()],
            "{body}"
        );
        assert!(wrote.seen.close_notify, "{body}");
    }
}

// Mutants: a create's answer of another tenant, kind, name or status, or
// at another revision, taken; an update's answer of another tenant,
// principal, name or status, or at another revision, taken; a disable's
// answer enabled, of another tenant or principal or at another revision
// taken; a created answer's status code swapped with an update's; a
// member's shape not checked in an applied answer (a human kind among
// them).
#[test]
fn an_answer_of_another_principal_or_state_is_exit_5() {
    let first = shared_body("principal");
    let last = shared_body("principal_service");
    let answered = |status: &str, object: &str| response(status, &applied(object));
    let created = |from: &str, to: &str| answered("201 Created", &first.replace(from, to));
    let updated = |from: &str, to: &str| answered("200 OK", &last.replace(from, to));
    for (write, answer) in [
        (create(), answered("200 OK", &first)),
        (create(), created("deployer \\\"A\\\"", "deployer A")),
        (create(), created(r#""enabled""#, r#""disabled""#)),
        (create(), created(r#""revision":1"#, r#""revision":2"#)),
        (
            create(),
            created(r#""kind":"workload""#, r#""kind":"service""#),
        ),
        (
            create(),
            created(r#""kind":"workload""#, r#""kind":"human""#),
        ),
        (
            create(),
            created(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
        ),
        (
            create(),
            created(r#""created_at":1790000000123456"#, r#""created_at":"1""#),
        ),
        (update(), answered("201 Created", &last)),
        (update(), answered("200 OK", &first)),
        (update(), updated(r#""id":"svc_1""#, r#""id":"svc_2""#)),
        (
            update(),
            updated(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
        ),
        (update(), updated("billing", "Billing")),
        (update(), updated(r#""disabled""#, r#""enabled""#)),
        (update(), updated(r#""revision":3"#, r#""revision":4"#)),
        (
            update(),
            updated(r#""kind":"service""#, r#""kind":"human""#),
        ),
        (disable(), updated(r#""disabled""#, r#""enabled""#)),
        (disable(), updated(r#""id":"svc_1""#, r#""id":"svc_2""#)),
        (
            disable(),
            updated(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
        ),
        (disable(), updated(r#""revision":3"#, r#""revision":2"#)),
        (disable(), answered("201 Created", &last)),
    ] {
        let wrote = write_answered(&write, answer);
        assert_eq!(wrote.result.unwrap_err(), SHAPE, "{write:?}");
        assert_eq!(wrote.seen.requests.len(), 2);
    }
    // A disable keeps the stored name, whatever it is; an update or a
    // disable of a workload principal is taken as of a service one.
    for write in [disable(), update()] {
        let other = if write.verb() == PrincipalVerb::Disable {
            last.replace("billing", "other")
        } else {
            last.replace(r#""kind":"service""#, r#""kind":"workload""#)
        };
        let wrote = write_answered(&write, answered("200 OK", &other));
        assert!(
            matches!(wrote.result, Ok(Written::Applied(_))),
            "{:?}",
            wrote.result
        );
    }
}

// Mutants: the name's bound or its control characters read otherwise than
// the column's (2048 bytes, `char::is_control`), so that a stored name is
// refused, or its widest update (the status `disabled`, at 2^63 - 1, every
// byte of the name escaped) larger than the route's bound; the bound on the
// body dropped.
#[test]
fn the_longest_name_the_column_stores_can_be_disabled_and_enabled_again() {
    // 2048 bytes, each escaped to two.
    let longest = "\"".repeat(2048);
    let escaped = "\\\"".repeat(2048);
    let with = |object: &str, name: &str| object.replacen(name, &escaped, 1);
    let first = with(&shared_body("principal"), "deployer \\\"A\\\" \u{e9}");
    let wrote = write_answered(
        &PrincipalWrite::create(id("ten_a"), &longest, true).unwrap(),
        response("201 Created", &applied(&first)),
    );
    assert!(matches!(wrote.result, Ok(Written::Applied(_))));
    let disabled = with(&shared_body("principal_service"), "billing")
        .replace(r#""revision":3"#, r#""revision":9223372036854775807"#);
    let enable = PrincipalWrite::update(
        id("ten_a"),
        id("svc_1"),
        &longest,
        true,
        revision("9223372036854775806"),
    )
    .unwrap();
    let enabled = disabled.replace(r#""disabled""#, r#""enabled""#);
    let wrote = write_answered(&enable, response("200 OK", &applied(&enabled)));
    assert!(matches!(wrote.result, Ok(Written::Applied(_))));
    assert!(!enable.sends_unaccepted_body());
    let sent = &wrote.seen.requests[1];
    let at = sent.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(sent.len() - at, 4096 + 70);
    let widest = PrincipalWrite::update(
        id("ten_a"),
        id("svc_1"),
        &longest,
        false,
        revision("9223372036854775807"),
    );
    assert!(widest.is_ok());
    // One byte more, or a control character, is a name the column never
    // stores: still built, sent and refused by the answer's check.
    let over = format!("{longest}n");
    let write = PrincipalWrite::update(id("ten_a"), id("svc_1"), &over, true, revision("2"));
    assert!(write.unwrap().sends_unaccepted_body());
    for name in ["a\u{85}b", "\u{1f}", "\u{7f}"] {
        let write = PrincipalWrite::create(id("ten_a"), name, true).unwrap();
        assert!(write.sends_unaccepted_body(), "{name:?}");
    }
    // A body over the route's bound is refused before any connection.
    let huge = "n".repeat(65_536);
    assert_eq!(
        PrincipalWrite::create(id("ten_a"), &huge, true).err(),
        Some(PrincipalBodyTooLarge)
    );
    assert_eq!(
        PrincipalWrite::update(id("ten_a"), id("svc_1"), &huge, false, revision("2")).err(),
        Some(PrincipalBodyTooLarge)
    );
}

/// Answers of `status` (a 2xx) that fail after their status line.
fn failed_after(status: &str, body: &str) -> [Vec<u8>; 2] {
    let mut cut = response(status, body);
    cut.truncate(cut.len() - 5);
    let over = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: \
         1048577\r\nConnection: close\r\n\r\n{{"
    )
    .into_bytes();
    [cut, over]
}

// Mutants: a 202 to any principal write, whole or failed after its status
// line, not taken for the contradiction (or taken as pending); a 2xx that
// fails after its status line taken for it; a cut-off before the status's
// digits taken for it.
#[test]
fn a_202_to_a_principal_write_contradicts_the_service() {
    let queued = format!(
        r#"{{"result":"pending","operation":{}}}"#,
        shared_body("operation_binding_enable")
    );
    let cut_off = RemoteError::WriteFailed(ReadFailure::CutOff);
    for (write, status, applied) in [
        (create(), "201 Created", applied(&shared_body("principal"))),
        (
            update(),
            "200 OK",
            applied(&shared_body("principal_service")),
        ),
        (
            disable(),
            "200 OK",
            applied(&shared_body("principal_service")),
        ),
    ] {
        let wrote = write_answered(&write, response("202 Accepted", &queued));
        assert_eq!(wrote.result.unwrap_err(), NEVER_PENDING, "{write:?}");
        for answer in failed_after("202 Accepted", &queued) {
            let wrote = write_answered(&write, answer);
            assert_eq!(wrote.result.unwrap_err(), NEVER_PENDING, "{write:?}");
        }
        let [cut, _] = failed_after(status, &applied);
        assert_eq!(write_answered(&write, cut).result.unwrap_err(), cut_off);
        let accepted = response("202 Accepted", &queued);
        for at in [9, 10, 11] {
            let wrote = write_answered(&write, accepted[..at].to_vec());
            assert_eq!(wrote.result.unwrap_err(), cut_off, "{at}");
        }
    }
}

// Mutants: an empty name (or one with a NUL, or over 2048 bytes) not sent
// as given (or not sent); its 400 not exit 1; a 2xx (success) to it, whole
// or failed after its status line, taken as applied, or as another
// failure; a name the column stores classed with it.
#[test]
fn a_success_to_a_name_the_service_refuses_is_exit_5() {
    let unaccepted = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);
    let refused = response("400 Bad Request", r#"{"error":"invalid_request"}"#);
    let long = "n".repeat(2049);
    let long_body = format!(r#"{{"name":"{long}","status":"enabled"}}"#);
    for (write, status, answer, body) in [
        (
            PrincipalWrite::create(id("ten_a"), "", true).unwrap(),
            "201 Created",
            applied(&shared_body("principal")),
            r#"{"name":"","status":"enabled"}"#,
        ),
        (
            PrincipalWrite::create(id("ten_a"), "a\0b", true).unwrap(),
            "201 Created",
            applied(&shared_body("principal")),
            r#"{"name":"a\u0000b","status":"enabled"}"#,
        ),
        (
            PrincipalWrite::create(id("ten_a"), &long, true).unwrap(),
            "201 Created",
            applied(&shared_body("principal")),
            long_body.as_str(),
        ),
        (
            PrincipalWrite::update(id("ten_a"), id("svc_1"), "", false, revision("2")).unwrap(),
            "200 OK",
            applied(&shared_body("principal_service")),
            r#"{"name":"","status":"disabled","expected_revision":2}"#,
        ),
    ] {
        assert!(write.sends_unaccepted_body());
        let wrote = write_answered(&write, refused.clone());
        assert_eq!(
            wrote.result.unwrap_err(),
            RemoteError::Refused("invalid_request")
        );
        assert!(wrote.seen.requests[1].ends_with(body.as_bytes()), "{body}");
        let mut answers = vec![response(status, &answer), response("202 Accepted", &answer)];
        answers.extend(failed_after(status, &answer));
        for answer in answers {
            let wrote = write_answered(&write, answer);
            assert_eq!(wrote.result.unwrap_err(), unaccepted);
            assert!(unaccepted.is_unknown());
        }
    }
    for write in [
        PrincipalWrite::create(id("ten_a"), " ", true).unwrap(),
        PrincipalWrite::update(id("ten_a"), id("svc_1"), "\u{a0}", true, revision("2")).unwrap(),
        disable(),
    ] {
        assert!(!write.sends_unaccepted_body(), "{write:?}");
    }
}

// Mutants: the 1-vs-5 mapping of a principal write's answers inverted or
// merged (the service's `conflict`, `stale_revision`, `not_found` and
// `tenant_disabled` included); the write sent after an instance read of
// another instance.
#[test]
fn each_answer_to_a_principal_write_has_its_exit() {
    let error = |status: &str, code: &str| response(status, &format!("{{\"error\":\"{code}\"}}"));
    for write in [create(), update(), disable()] {
        for (answer, outcome) in [
            (
                error("409 Conflict", "conflict"),
                RemoteError::Refused("conflict"),
            ),
            (
                error("409 Conflict", "stale_revision"),
                RemoteError::Refused("stale_revision"),
            ),
            (
                error("409 Conflict", "tenant_disabled"),
                RemoteError::Refused("tenant_disabled"),
            ),
            (
                error("404 Not Found", "not_found"),
                RemoteError::Refused("not_found"),
            ),
            (
                error("400 Bad Request", "invalid_request"),
                RemoteError::Refused("invalid_request"),
            ),
            (
                error("403 Forbidden", "forbidden"),
                RemoteError::Refused("forbidden"),
            ),
            (
                error("500 Internal Server Error", "server_error"),
                RemoteError::WriteAnswered("server_error"),
            ),
        ] {
            let wrote = write_answered(&write, answer);
            let error = wrote.result.unwrap_err();
            assert_eq!(error, outcome);
            assert_eq!(error.is_unknown(), !error.is_refusal(), "{outcome:?}");
            assert_eq!(wrote.seen.requests.len(), 2);
        }
        let wrote = write_to(&write, OTHER_INSTANCE, created());
        assert!(!wrote.result.unwrap_err().is_unknown());
        assert_eq!(wrote.seen.requests.len(), 1);
    }
}
