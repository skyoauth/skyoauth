//! The tenant writes (`skyoauth_operator::remote::write_tenant`, S10b-5)
//! against `exchange`'s in-process TLS servers, one connection each:
//!
//! - the instance read, then `POST /admin/v1/tenants` (a create) with
//!   `{"name":N,"status":S}`, `PATCH /admin/v1/tenants/{tenant}` (an
//!   update) with `{"name":N,"status":S,"expected_revision":R}` or the same
//!   `PATCH` (a disable) with `{"status":"disabled","expected_revision":R}`,
//!   `N` the name as the service writes a JSON string, each with
//!   `Connection: close`, the connection ended with `close_notify`;
//! - the tenant the write applied: a create's with the name and status sent
//!   at revision 1; an update's the `--tenant` at the next revision with
//!   the name and status sent; a disable's the `--tenant` at the next
//!   revision, disabled;
//! - a 202, whole or failed after its status line, exit 5 of that
//!   contradiction: no tenant write is ever gated;
//! - an empty name still sent, its 400 exit 1, any 2xx to it exit 5 of
//!   that contradiction;
//! - another instance sends no write; after the write was sent, an error
//!   of the catalogue is exit 1, `server_error` or a cut-off exit 5.
//!
//! The service's own tenants (`tests/fixtures/admin_bodies.v1.json`,
//! `tenant` and `tenant_disabled`) are the serializer's bytes; the other
//! answers are built here. Each test names, in a comment, the mutants it
//! kills.

use std::time::{Duration, Instant};

use skyoauth_operator::remote::{
    Endpoint, ExpectedRevision, InstanceId, PathValue, ReadFailure, Remote, RemoteError,
    ServerName, Step, TenantBodyTooLarge, TenantVerb, TenantWrite, Waits, Written, write_tenant,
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

/// The instance's tenants.
const TENANTS: &str = "/admin/v1/tenants";

/// The `tenant` fixture's name.
const NAME: &str = "Tenant \"A\" \u{e9}";

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

fn id(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

/// The create of [`NAME`], enabled: the `tenant` fixture.
fn create() -> TenantWrite {
    TenantWrite::create(NAME, true).unwrap()
}

/// The update of `ten_1` at 2 to `Tenant B`, disabled: the
/// `tenant_disabled` fixture.
fn update() -> TenantWrite {
    TenantWrite::update(id("ten_1"), "Tenant B", false, revision("2")).unwrap()
}

/// The disable of `ten_1` at 2.
fn disable() -> TenantWrite {
    TenantWrite::disable(id("ten_1"), revision("2"))
}

struct Wrote {
    result: Result<Written, RemoteError>,
    steps: Vec<Step>,
    seen: Seen,
    host: String,
}

/// Runs `write` for [`INSTANCE`] against a server answering the instance
/// read of `served`, then `answer`. No error shows the endpoint, an
/// instance ID, the tenant or the name.
fn write_to(write: &TenantWrite, served: &str, answer: Vec<u8>) -> Wrote {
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
    let result = write_tenant(&remote, write, &mut |step| steps.push(step));
    assert!(start.elapsed() < TEST_WAIT);
    let seen = server.seen();
    if let Err(err) = &result {
        let shown = format!("{err} {err:?} {write:?}");
        for needle in [
            host.as_str(),
            "127.0.0.1",
            INSTANCE,
            OTHER_INSTANCE,
            "ten_1",
            "Tenant ",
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

fn write_answered(write: &TenantWrite, answer: Vec<u8>) -> Wrote {
    write_to(write, INSTANCE, answer)
}

fn applied(object: &str) -> String {
    format!(r#"{{"result":"applied","object":{object}}}"#)
}

/// The fixture's tenant as a create answers it (revision 1).
fn created() -> Vec<u8> {
    response("201 Created", &applied(&shared_body("tenant")))
}

/// The fixture's tenant at revision 3: `Tenant B`, disabled.
fn at_3() -> Vec<u8> {
    response("200 OK", &applied(&shared_body("tenant_disabled")))
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const NEVER_PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);

// Mutants: a create not a `POST` of the instance's tenants, its body not
// the name and status, or its name not escaped as the service writes it;
// an update not a `PATCH` of its tenant with the name, status and
// revision; a disable not a `PATCH` with the status and revision alone;
// the write sent before the instance read, on another connection, or
// without `Connection: close`; no `close_notify` after the answer; the
// service's own answers not taken.
#[test]
fn each_write_is_sent_after_the_instance_read_on_one_connection() {
    let one = format!("{TENANTS}/ten_1");
    for (write, verb, method, target, body, answer, status) in [
        (
            create(),
            TenantVerb::Create,
            "POST",
            TENANTS,
            "{\"name\":\"Tenant \\\"A\\\" \u{e9}\",\"status\":\"enabled\"}",
            created(),
            201,
        ),
        (
            update(),
            TenantVerb::Update,
            "PATCH",
            one.as_str(),
            r#"{"name":"Tenant B","status":"disabled","expected_revision":2}"#,
            at_3(),
            200,
        ),
        (
            disable(),
            TenantVerb::Disable,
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
        assert_eq!(object.members().len(), 8);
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

// Mutants: a create's answer of another name or status, or at another
// revision, taken; an update's answer of another tenant, name or status,
// or at another revision, taken; a disable's answer enabled, of another
// tenant or at another revision taken; a created answer's status code
// swapped with an update's; a member's shape not checked in an applied
// answer.
#[test]
fn an_answer_of_another_tenant_or_state_is_exit_5() {
    let first = shared_body("tenant");
    let last = shared_body("tenant_disabled");
    let answered = |status: &str, object: &str| response(status, &applied(object));
    for (write, answer) in [
        (create(), answered("200 OK", &first)),
        (
            create(),
            answered(
                "201 Created",
                &first.replace("Tenant \\\"A\\\"", "Tenant A"),
            ),
        ),
        (
            create(),
            answered(
                "201 Created",
                &first.replace(r#""enabled""#, r#""disabled""#),
            ),
        ),
        (
            create(),
            answered(
                "201 Created",
                &first.replace(r#""revision":1"#, r#""revision":2"#),
            ),
        ),
        (
            create(),
            answered(
                "201 Created",
                &first.replace(r#""single_actor_mode":false"#, r#""single_actor_mode":0"#),
            ),
        ),
        (update(), answered("201 Created", &last)),
        (update(), answered("200 OK", &first)),
        (
            update(),
            answered(
                "200 OK",
                &last.replace(r#""id":"ten_1""#, r#""id":"ten_2""#),
            ),
        ),
        (
            update(),
            answered("200 OK", &last.replace("Tenant B", "Tenant b")),
        ),
        (
            update(),
            answered("200 OK", &last.replace(r#""disabled""#, r#""enabled""#)),
        ),
        (
            update(),
            answered(
                "200 OK",
                &last.replace(r#""revision":3"#, r#""revision":4"#),
            ),
        ),
        (
            disable(),
            answered("200 OK", &last.replace(r#""disabled""#, r#""enabled""#)),
        ),
        (
            disable(),
            answered(
                "200 OK",
                &last.replace(r#""id":"ten_1""#, r#""id":"ten_2""#),
            ),
        ),
        (
            disable(),
            answered(
                "200 OK",
                &last.replace(r#""revision":3"#, r#""revision":2"#),
            ),
        ),
        (disable(), answered("201 Created", &last)),
    ] {
        let wrote = write_answered(&write, answer);
        assert_eq!(wrote.result.unwrap_err(), SHAPE, "{write:?}");
        assert_eq!(wrote.seen.requests.len(), 2);
    }
    // A disable keeps the stored name, whatever it is.
    let renamed = last.replace("Tenant B", "Other");
    let wrote = write_answered(&disable(), answered("200 OK", &renamed));
    assert!(
        matches!(wrote.result, Ok(Written::Applied(_))),
        "{:?}",
        wrote.result
    );
}

// Mutants: the guard of a create dropped, or its widest update narrower
// than the service's (the status `enabled`, a shorter revision), so that a
// name the create takes leaves a tenant no update can enable again; the
// guard applied to an enabling update, so that the enable of the stored
// name is refused.
#[test]
fn the_longest_name_a_create_takes_can_be_disabled_and_enabled_again() {
    // The widest update around a name: `disabled`, at 2^63 - 1.
    let widest = r#"{"name":"","status":"disabled","expected_revision":9223372036854775807}"#;
    let longest = "n".repeat(65_536 - widest.len());
    let with = |object: &str, name: &str| object.replacen(name, &longest, 1);
    let first = with(&shared_body("tenant"), "Tenant \\\"A\\\" \u{e9}");
    let wrote = write_answered(
        &TenantWrite::create(&longest, true).unwrap(),
        response("201 Created", &applied(&first)),
    );
    assert!(matches!(wrote.result, Ok(Written::Applied(_))));
    let disabled = with(&shared_body("tenant_disabled"), "Tenant B")
        .replace(r#""revision":3"#, r#""revision":9223372036854775806"#);
    let wrote = write_answered(
        &TenantWrite::disable(id("ten_1"), revision("9223372036854775805")),
        response("200 OK", &applied(&disabled)),
    );
    assert!(matches!(wrote.result, Ok(Written::Applied(_))));
    // The enable: an update carrying the stored name at the widest revision
    // one can apply at, its body within the service's 64 KiB.
    let enable =
        TenantWrite::update(id("ten_1"), &longest, true, revision("9223372036854775806")).unwrap();
    let enabled = disabled.replace(r#""disabled""#, r#""enabled""#).replace(
        r#""revision":9223372036854775806"#,
        r#""revision":9223372036854775807"#,
    );
    let wrote = write_answered(&enable, response("200 OK", &applied(&enabled)));
    assert!(matches!(wrote.result, Ok(Written::Applied(_))));
    let sent = &wrote.seen.requests[1];
    let at = sent.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert!(sent.len() - at <= 65_536, "{}", sent.len() - at);
    // A name one longer is refused before any connection, a create or a
    // disabling update; an enabling update of it is still built.
    let over = format!("{longest}n");
    assert_eq!(
        TenantWrite::create(&over, true).err(),
        Some(TenantBodyTooLarge::Enable)
    );
    assert_eq!(
        TenantWrite::update(id("ten_1"), &over, false, revision("2")).err(),
        Some(TenantBodyTooLarge::Enable)
    );
    assert!(TenantWrite::update(id("ten_1"), &over, true, revision("2")).is_ok());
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

// Mutants: a 202 to any tenant write, whole or failed after its status
// line, not taken for the contradiction (or taken as pending); a 2xx that
// fails after its status line taken for it; a cut-off before the status's
// digits taken for it.
#[test]
fn a_202_to_a_tenant_write_contradicts_the_service() {
    let queued = format!(
        r#"{{"result":"pending","operation":{}}}"#,
        shared_body("operation_binding_enable")
    );
    let cut_off = RemoteError::WriteFailed(ReadFailure::CutOff);
    for (write, status, applied) in [
        (create(), "201 Created", applied(&shared_body("tenant"))),
        (update(), "200 OK", applied(&shared_body("tenant_disabled"))),
        (
            disable(),
            "200 OK",
            applied(&shared_body("tenant_disabled")),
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

// Mutants: an empty name (or one with a NUL) not sent as given (or not
// sent); its 400 not exit 1; a 2xx (success) to it, whole or failed after
// its status line, taken as applied, or as another failure; a name the
// service stores classed with it.
#[test]
fn a_success_to_a_name_the_service_refuses_is_exit_5() {
    let unaccepted = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);
    let refused = response("400 Bad Request", r#"{"error":"invalid_request"}"#);
    for (write, status, answer, body) in [
        (
            TenantWrite::create("", true).unwrap(),
            "201 Created",
            applied(&shared_body("tenant")),
            r#"{"name":"","status":"enabled"}"#,
        ),
        (
            TenantWrite::create("a\0b", true).unwrap(),
            "201 Created",
            applied(&shared_body("tenant")),
            r#"{"name":"a\u0000b","status":"enabled"}"#,
        ),
        (
            TenantWrite::update(id("ten_1"), "", false, revision("2")).unwrap(),
            "200 OK",
            applied(&shared_body("tenant_disabled")),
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
        TenantWrite::create(" ", true).unwrap(),
        TenantWrite::update(id("ten_1"), "\u{7f}", true, revision("2")).unwrap(),
        disable(),
    ] {
        assert!(!write.sends_unaccepted_body(), "{write:?}");
    }
}

// Mutants: the 1-vs-5 mapping of a tenant write's answers inverted or
// merged (the service's `conflict`, `stale_revision`, `not_found` and
// `tenant_disabled` included); the write sent after an instance read of
// another instance.
#[test]
fn each_answer_to_a_tenant_write_has_its_exit() {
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
