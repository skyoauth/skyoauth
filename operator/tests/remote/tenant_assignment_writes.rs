//! The tenant assignment writes
//! (`skyoauth_operator::remote::write_tenant_assignment`, S10b-2) against
//! `exchange`'s in-process TLS servers, one connection each:
//!
//! - the instance read, then `POST
//!   /admin/v1/resource-servers/{rs}/tenant-assignments` (a create) with the
//!   `--body` file as given, or `PATCH
//!   /admin/v1/resource-servers/{rs}/tenant-assignments/{id}` (an update,
//!   the file with `"expected_revision":N` appended; a disable, exactly the
//!   short body), with `Connection: close`, the connection ended with
//!   `close_notify`;
//! - the tenant assignment the write applied, of the `--resource-server`: a
//!   create's of the tenant, status and lists sent (order and duplicates
//!   kept) and as many versions at revision 1, an update's or a disable's
//!   of the ID sent at the next revision (a full update's of the status,
//!   lists and number of versions sent);
//! - a 202, whole or failed after its status line, exit 5 of that
//!   contradiction: no tenant assignment write is ever gated;
//! - a create or full update whose body the service refuses still sent,
//!   its 400 exit 1, any 2xx to it exit 5 of that contradiction;
//! - another instance sends no write; after the write was sent, an error
//!   of the catalogue is exit 1, `server_error` or a cut-off exit 5.
//!
//! The service's own tenant assignment, as a create and as the short
//! disable answer it (`tests/fixtures/admin_bodies.v1.json`,
//! `tenant_assignment`, `tenant_assignment_disabled`), are the serializer's
//! bytes; the other answers are built here. Each test names, in a comment,
//! the mutants it kills.

use std::time::{Duration, Instant};

use skyoauth_operator::remote::{
    AssignmentWrite, Endpoint, ExpectedRevision, InstanceId, PathValue, ReadFailure, Remote,
    RemoteError, ServerName, Step, Waits, Written, write_tenant_assignment,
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

/// A create's file of the fixture's tenant assignment: its tenant (escaped
/// otherwise than the service writes it), its lists (duplicates kept), its
/// status and its three versions.
const CREATE: &str = r#"{"tenant_id":"ten\u005fa","allowed_profiles":["wif","human_session","wif"],"allowed_scopes":["write:all","read","read"],"constraint_versions":[{"v":2},[],-1.5],"status":"enabled"}"#;

/// An update's file: the fixture's lists (a scope escaped otherwise than
/// the service writes it) and status, and three versions, the other member
/// the service replaces (each version's own JSON not compared).
const UPDATE: &str = r#"{"allowed_profiles":["wif","human_session","wif"],"allowed_scopes":["write:\u0061ll","read","read"],"constraint_versions":[1,2,3],"status":"enabled"}"#;

/// The short disable, as sent.
const DISABLE: &str = r#"{"status":"disabled","expected_revision":1}"#;

/// The tenant assignments of the fixture's resource server.
const ASSIGNMENTS: &str = "/admin/v1/resource-servers/rsrv_1/tenant-assignments";

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

fn id(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn create() -> AssignmentWrite {
    AssignmentWrite::create(id("rsrv_1"), CREATE.as_bytes()).unwrap()
}

fn update(file: &str) -> AssignmentWrite {
    AssignmentWrite::update(id("rsrv_1"), id("ata_1"), file.as_bytes(), revision("1")).unwrap()
}

fn disable() -> AssignmentWrite {
    AssignmentWrite::disable(id("rsrv_1"), id("ata_1"), revision("1"))
}

struct Wrote {
    result: Result<Written, RemoteError>,
    steps: Vec<Step>,
    seen: Seen,
    host: String,
}

/// Runs `write` for [`INSTANCE`] against a server answering the instance
/// read of `served`, then `answer`. No error shows the endpoint, an
/// instance ID, the resource server or the tenant.
fn write_to(write: &AssignmentWrite, served: &str, answer: Vec<u8>) -> Wrote {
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
    let result = write_tenant_assignment(&remote, write, &mut |step| steps.push(step));
    assert!(start.elapsed() < TEST_WAIT);
    let seen = server.seen();
    if let Err(err) = &result {
        let shown = format!("{err} {err:?} {write:?}");
        for needle in [
            host.as_str(),
            "127.0.0.1",
            INSTANCE,
            OTHER_INSTANCE,
            "rsrv_1",
            "ata_1",
            "ten_a",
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

fn write_answered(write: &AssignmentWrite, answer: Vec<u8>) -> Wrote {
    write_to(write, INSTANCE, answer)
}

fn applied(object: &str) -> String {
    format!(r#"{{"result":"applied","object":{object}}}"#)
}

/// The fixture's tenant assignment as a create answers it (revision 1).
fn created() -> Vec<u8> {
    response("201 Created", &applied(&shared_body("tenant_assignment")))
}

/// The fixture's tenant assignment as an update answers it (revision 2).
fn updated() -> Vec<u8> {
    let object = shared_body("tenant_assignment").replace(r#""revision":1"#, r#""revision":2"#);
    response("200 OK", &applied(&object))
}

/// The fixture's tenant assignment as the short disable answers it
/// (revision 2, its versions unrendered).
fn disabled() -> Vec<u8> {
    response(
        "200 OK",
        &applied(&shared_body("tenant_assignment_disabled")),
    )
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const NEVER_PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);

// Mutants: a create not a `POST` of the resource server's tenant
// assignments, its body not the file as given; an update not a `PATCH` of
// its assignment, its revision not appended; a disable not exactly the
// short body; the write sent before the instance read, on another
// connection, or without `Connection: close`; no `close_notify` after the
// answer; the service's own answers not taken.
#[test]
fn each_write_is_sent_after_the_instance_read_on_one_connection() {
    let full = UPDATE.replacen(r#""enabled"}"#, r#""enabled","expected_revision":1}"#, 1);
    let one = format!("{ASSIGNMENTS}/ata_1");
    for (write, method, target, body, answer, status) in [
        (
            create(),
            "POST",
            ASSIGNMENTS,
            CREATE.to_owned(),
            created(),
            201,
        ),
        (update(UPDATE), "PATCH", one.as_str(), full, updated(), 200),
        (
            update(r#"{"status":"disabled"}"#),
            "PATCH",
            one.as_str(),
            DISABLE.to_owned(),
            disabled(),
            200,
        ),
        (
            disable(),
            "PATCH",
            one.as_str(),
            DISABLE.to_owned(),
            disabled(),
            200,
        ),
    ] {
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

// Mutants: an answer of another resource server taken (for each write); a
// create's answer of another tenant or status, or at another revision,
// taken; an update's or a disable's answer of another assignment, or at
// another revision, taken; a disable's enabled answer taken; a full
// replace's `null` versions taken; a created answer's status code swapped
// with an update's; a create's or a full update's answer of other lists
// than those sent (reordered, one element dropped or repeated), or of
// another number of versions, taken.
#[test]
fn an_answer_of_another_assignment_or_state_is_exit_5() {
    let object = shared_body("tenant_assignment");
    let answered = |status: &str, object: &str| response(status, &applied(object));
    let other_assignment = |object: &str| object.replace(r#""id":"ata_1""#, r#""id":"ata_2""#);
    let other_server = |object: &str| {
        object.replace(
            r#""resource_server_id":"rsrv_1""#,
            r#""resource_server_id":"rsrv_2""#,
        )
    };
    let disabled_object = shared_body("tenant_assignment_disabled");
    let at_2 = object.replace(r#""revision":1"#, r#""revision":2"#);
    let profiles = r#""allowed_profiles":["wif","human_session","wif"]"#;
    let scopes = r#""allowed_scopes":["write:all","read","read"]"#;
    let versions = r#""constraint_versions":[{"v":2},[],-1.5]"#;
    for (from, to) in [
        (
            profiles,
            r#""allowed_profiles":["human_session","wif","wif"]"#,
        ),
        (profiles, r#""allowed_profiles":["wif","human_session"]"#),
        (scopes, r#""allowed_scopes":["write:all","read"]"#),
        (scopes, r#""allowed_scopes":["read","write:all","read"]"#),
        (
            scopes,
            r#""allowed_scopes":["write:all","read","read","read"]"#,
        ),
        (versions, r#""constraint_versions":[{"v":2},[]]"#),
        (versions, r#""constraint_versions":[{"v":2},[],-1.5,1]"#),
        (versions, r#""constraint_versions":[]"#),
    ] {
        assert!(object.contains(from), "{from}");
        let listed = object.replace(from, to);
        let wrote = write_answered(&create(), answered("201 Created", &listed));
        assert_eq!(wrote.result.unwrap_err(), SHAPE, "{to}");
        let listed = listed.replace(r#""revision":1"#, r#""revision":2"#);
        let wrote = write_answered(&update(UPDATE), answered("200 OK", &listed));
        assert_eq!(wrote.result.unwrap_err(), SHAPE, "{to}");
    }
    for (write, answer) in [
        (
            create(),
            answered("201 Created", &object.replace("ten_a", "ten_b")),
        ),
        (
            create(),
            answered(
                "201 Created",
                &object.replace(r#""enabled""#, r#""disabled""#),
            ),
        ),
        (create(), answered("201 Created", &at_2)),
        (create(), answered("201 Created", &other_server(&object))),
        (create(), answered("200 OK", &object)),
        (update(UPDATE), answered("200 OK", &object)),
        (update(UPDATE), answered("201 Created", &at_2)),
        (update(UPDATE), answered("200 OK", &other_assignment(&at_2))),
        (update(UPDATE), answered("200 OK", &other_server(&at_2))),
        (update(UPDATE), answered("200 OK", &disabled_object)),
        (
            update(UPDATE),
            answered("200 OK", &at_2.replace(r#""enabled""#, r#""disabled""#)),
        ),
        (disable(), updated()),
        (
            disable(),
            answered(
                "200 OK",
                &disabled_object.replace(r#""revision":2"#, r#""revision":3"#),
            ),
        ),
        (
            disable(),
            answered("200 OK", &other_assignment(&disabled_object)),
        ),
        (
            disable(),
            answered("200 OK", &other_server(&disabled_object)),
        ),
        (
            update(r#"{"status":"disabled"}"#),
            answered(
                "200 OK",
                &disabled_object.replace(r#""disabled""#, r#""enabled""#),
            ),
        ),
    ] {
        let wrote = write_answered(&write, answer);
        assert_eq!(wrote.result.unwrap_err(), SHAPE, "{write:?}");
        assert_eq!(wrote.seen.requests.len(), 2);
    }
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

// Mutants: a 202 to any tenant assignment write, whole or failed after its
// status line, not taken for the contradiction (or taken as pending); a
// 2xx that fails after its status line taken for it; a cut-off before the
// status's digits taken for it.
#[test]
fn a_202_to_a_tenant_assignment_write_contradicts_the_service() {
    let queued = format!(
        r#"{{"result":"pending","operation":{}}}"#,
        shared_body("operation_binding_enable")
    );
    let cut_off = RemoteError::WriteFailed(ReadFailure::CutOff);
    for (write, status, applied) in [
        (
            create(),
            "201 Created",
            applied(&shared_body("tenant_assignment")),
        ),
        (
            disable(),
            "200 OK",
            applied(&shared_body("tenant_assignment_disabled")),
        ),
        (
            update(UPDATE),
            "200 OK",
            applied(&shared_body("tenant_assignment")),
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

// Mutants: a create or full update whose body the service refuses (a
// member missing, an extra one) not sent as given (or not sent); its 400
// not exit 1; a 2xx (success) to it, whole or failed after its status
// line, taken as applied, or as another failure.
#[test]
fn a_success_to_a_body_the_service_refuses_is_exit_5() {
    let unaccepted = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);
    let without_scopes = CREATE.replace(r#""allowed_scopes":["write:all","read","read"],"#, "");
    let enable = r#"{"status":"enabled"}"#;
    let with_tenant = UPDATE.replacen('{', r#"{"tenant_id":"ten_a","#, 1);
    let applied_created = applied(&shared_body("tenant_assignment"));
    let applied_updated =
        applied(&shared_body("tenant_assignment").replace(r#""revision":1"#, r#""revision":2"#));
    for (write, body, status, answer) in [
        (
            AssignmentWrite::create(id("rsrv_1"), without_scopes.as_bytes()).unwrap(),
            without_scopes.clone(),
            "201 Created",
            applied_created.clone(),
        ),
        (
            update(enable),
            r#"{"status":"enabled","expected_revision":1}"#.to_owned(),
            "200 OK",
            applied_updated.clone(),
        ),
        (
            update(&with_tenant),
            with_tenant.replacen(r#""enabled"}"#, r#""enabled","expected_revision":1}"#, 1),
            "200 OK",
            applied_updated.clone(),
        ),
    ] {
        let refused = response("400 Bad Request", r#"{"error":"invalid_request"}"#);
        let wrote = write_answered(&write, refused);
        assert_eq!(
            wrote.result.unwrap_err(),
            RemoteError::Refused("invalid_request")
        );
        assert!(wrote.seen.requests[1].ends_with(body.as_bytes()), "{body}");
        let mut answers = vec![response(status, &answer), response("202 Accepted", &answer)];
        answers.extend(failed_after(status, &answer));
        for answer in answers {
            let wrote = write_answered(&write, answer);
            assert_eq!(wrote.result.unwrap_err(), unaccepted, "{body}");
            assert!(unaccepted.is_unknown());
        }
    }
}

// Mutants: the 1-vs-5 mapping of a tenant assignment write's answers
// inverted or merged (the service's `tenant_disabled` and `conflict`
// included); the write sent after an instance read of another instance.
#[test]
fn each_answer_to_a_tenant_assignment_write_has_its_exit() {
    let error = |status: &str, code: &str| response(status, &format!("{{\"error\":\"{code}\"}}"));
    for write in [create(), update(UPDATE), disable()] {
        for (answer, outcome) in [
            (
                error("409 Conflict", "conflict"),
                RemoteError::Refused("conflict"),
            ),
            (
                error("409 Conflict", "tenant_disabled"),
                RemoteError::Refused("tenant_disabled"),
            ),
            (
                error("409 Conflict", "stale_revision"),
                RemoteError::Refused("stale_revision"),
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
