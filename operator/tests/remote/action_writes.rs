//! The action writes (`skyoauth_operator::remote::write_action`, S10b-3)
//! against `exchange`'s in-process TLS servers, one connection each:
//!
//! - the instance read, then `POST /admin/v1/resource-servers/{rs}/actions`
//!   (a create) with the `--body` file as given, or `PATCH
//!   /admin/v1/resource-servers/{rs}/actions/{id}` (an update, the file
//!   with `"expected_revision":N` appended), with `Connection: close`, the
//!   connection ended with `close_notify`;
//! - the action the write applied, of the `--resource-server`: a create's
//!   of the `action_name`, status, `live_check_required`, stream settings
//!   and lists sent (order and duplicates kept) at revision 1, an update's
//!   of the ID sent at the next revision, of the status,
//!   `live_check_required`, stream settings and lists sent (a disable is
//!   such an update: the service serves no short one);
//! - a 202, whole or failed after its status line, exit 5 of that
//!   contradiction: no action write is ever gated;
//! - a create or full update whose body the service refuses (the status
//!   alone among them) still sent, its 400 exit 1, any 2xx to it exit 5 of
//!   that contradiction;
//! - another instance sends no write; after the write was sent, an error
//!   of the catalogue is exit 1, `server_error` or a cut-off exit 5.
//!
//! The service's own action, as a create answers it
//! (`tests/fixtures/admin_bodies.v1.json`, `action`), is the serializer's
//! bytes; the other answers are built here. Each test names, in a comment,
//! the mutants it kills.

use std::time::{Duration, Instant};

use skyoauth_operator::remote::{
    ActionWrite, Endpoint, ExpectedRevision, InstanceId, PathValue, ReadFailure, Remote,
    RemoteError, ServerName, Step, Waits, Written, write_action,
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

/// A create's file of the fixture's action: its `action_name` (escaped
/// otherwise than the service writes it), its lists (duplicates kept, out
/// of order), its `live_check_required`, its stream settings (spaced
/// otherwise than the service writes them) and its status.
const CREATE: &str = r#"{"action_name":"invoices.read\"\u00e9","required_scopes":["write:all","read","read"],"accepted_profiles":["human_cli","wif","human_cli"],"required_resource_dimensions":["tenant","region","tenant"],"live_check_required":true,"stream_capable" : true,"max_stream_duration_seconds" : 3600,"max_session_lease_seconds" : 7,"status":"enabled"}"#;

/// An update's file: the fixture's lists (a scope escaped otherwise than
/// the service writes it), `live_check_required`, stream settings and
/// status, the eight members the service replaces.
const UPDATE: &str = r#"{"required_scopes":["write:\u0061ll","read","read"],"accepted_profiles":["human_cli","wif","human_cli"],"required_resource_dimensions":["tenant","region","tenant"],"live_check_required":true,"stream_capable":true,"max_stream_duration_seconds":3600,"max_session_lease_seconds":7,"status":"enabled"}"#;

/// The actions of the fixture's resource server.
const ACTIONS: &str = "/admin/v1/resource-servers/rsrv_1/actions";

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

fn id(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn create() -> ActionWrite {
    ActionWrite::create(id("rsrv_1"), CREATE.as_bytes()).unwrap()
}

fn update(file: &str) -> ActionWrite {
    ActionWrite::update(id("rsrv_1"), id("act_1"), file.as_bytes(), revision("1")).unwrap()
}

/// [`UPDATE`] with the status `disabled`: the disable of an action.
fn disabling() -> String {
    UPDATE.replace(r#""enabled""#, r#""disabled""#)
}

struct Wrote {
    result: Result<Written, RemoteError>,
    steps: Vec<Step>,
    seen: Seen,
    host: String,
}

/// Runs `write` for [`INSTANCE`] against a server answering the instance
/// read of `served`, then `answer`. No error shows the endpoint, an
/// instance ID, the resource server, the action or a value of the body.
fn write_to(write: &ActionWrite, served: &str, answer: Vec<u8>) -> Wrote {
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
    let result = write_action(&remote, write, &mut |step| steps.push(step));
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
            "act_1",
            "invoices",
            "region",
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

fn write_answered(write: &ActionWrite, answer: Vec<u8>) -> Wrote {
    write_to(write, INSTANCE, answer)
}

fn applied(object: &str) -> String {
    format!(r#"{{"result":"applied","object":{object}}}"#)
}

/// The fixture's action at revision 2, as an update at 1 answers it.
fn at_2() -> String {
    shared_body("action").replace(r#""revision":1"#, r#""revision":2"#)
}

/// The fixture's action as a create answers it (revision 1).
fn created() -> Vec<u8> {
    response("201 Created", &applied(&shared_body("action")))
}

/// The fixture's action as an update answers it (revision 2).
fn updated() -> Vec<u8> {
    response("200 OK", &applied(&at_2()))
}

/// The fixture's action as the disabling update answers it (revision 2,
/// disabled).
fn disabled() -> Vec<u8> {
    response(
        "200 OK",
        &applied(&at_2().replace(r#""enabled""#, r#""disabled""#)),
    )
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const NEVER_PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);

/// `file` with `"expected_revision":1` appended, as an update sends it.
fn with_revision(file: &str) -> String {
    format!("{},\"expected_revision\":1}}", &file[..file.len() - 1])
}

// Mutants: a create not a `POST` of the resource server's actions, its
// body not the file as given; an update not a `PATCH` of its action, its
// revision not appended; the write sent before the instance read, on
// another connection, or without `Connection: close`; no `close_notify`
// after the answer; the service's own answer not taken; the disabling
// update not taken.
#[test]
fn each_write_is_sent_after_the_instance_read_on_one_connection() {
    let one = format!("{ACTIONS}/act_1");
    let disabling = disabling();
    for (write, method, target, body, answer, status) in [
        (create(), "POST", ACTIONS, CREATE.to_owned(), created(), 201),
        (
            update(UPDATE),
            "PATCH",
            one.as_str(),
            with_revision(UPDATE),
            updated(),
            200,
        ),
        (
            update(&disabling),
            "PATCH",
            one.as_str(),
            with_revision(&disabling),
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
        assert_eq!(object.members().len(), 12);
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
// create's answer of another `action_name`, status, `live_check_required`
// or stream setting, or at another revision, taken; an update's answer of
// another action, status, `live_check_required` or stream setting, or at
// another revision, taken; a created answer's status code swapped with an
// update's; a create's or an update's answer of other lists than those
// sent (reordered, one element dropped or repeated) taken.
#[test]
fn an_answer_of_another_action_or_state_is_exit_5() {
    let object = shared_body("action");
    let answered = |status: &str, object: &str| response(status, &applied(object));
    let other_action = |object: &str| object.replace(r#""id":"act_1""#, r#""id":"act_2""#);
    let other_server = |object: &str| {
        object.replace(
            r#""resource_server_id":"rsrv_1""#,
            r#""resource_server_id":"rsrv_2""#,
        )
    };
    let at_2 = at_2();
    let scopes = r#""required_scopes":["write:all","read","read"]"#;
    let profiles = r#""accepted_profiles":["human_cli","wif","human_cli"]"#;
    let dimensions = r#""required_resource_dimensions":["tenant","region","tenant"]"#;
    for (from, to) in [
        (scopes, r#""required_scopes":["write:all","read"]"#),
        (scopes, r#""required_scopes":["read","write:all","read"]"#),
        (
            scopes,
            r#""required_scopes":["write:all","read","read","read"]"#,
        ),
        (
            profiles,
            r#""accepted_profiles":["wif","human_cli","human_cli"]"#,
        ),
        (profiles, r#""accepted_profiles":["human_cli","wif"]"#),
        (
            dimensions,
            r#""required_resource_dimensions":["tenant","region"]"#,
        ),
        (
            dimensions,
            r#""required_resource_dimensions":["region","tenant","tenant"]"#,
        ),
        (
            r#""live_check_required":true"#,
            r#""live_check_required":false"#,
        ),
        (r#""stream_capable":true"#, r#""stream_capable":false"#),
        (
            r#""max_stream_duration_seconds":3600"#,
            r#""max_stream_duration_seconds":null"#,
        ),
        (
            r#""max_stream_duration_seconds":3600"#,
            r#""max_stream_duration_seconds":3599"#,
        ),
        (
            r#""max_session_lease_seconds":7"#,
            r#""max_session_lease_seconds":15"#,
        ),
        (
            r#""max_session_lease_seconds":7"#,
            r#""max_session_lease_seconds":1"#,
        ),
        (r#""enabled""#, r#""disabled""#),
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
            answered(
                "201 Created",
                &object.replace("invoices.read", "invoices.list"),
            ),
        ),
        (create(), answered("201 Created", &at_2)),
        (create(), answered("201 Created", &other_server(&object))),
        (create(), answered("200 OK", &object)),
        (update(UPDATE), answered("200 OK", &object)),
        (update(UPDATE), answered("201 Created", &at_2)),
        (update(UPDATE), answered("200 OK", &other_action(&at_2))),
        (update(UPDATE), answered("200 OK", &other_server(&at_2))),
        (
            update(UPDATE),
            answered(
                "200 OK",
                &at_2.replace(r#""revision":2"#, r#""revision":3"#),
            ),
        ),
        (update(&disabling()), updated()),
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

// Mutants: a 202 to any action write, whole or failed after its status
// line, not taken for the contradiction (or taken as pending); a 2xx that
// fails after its status line taken for it; a cut-off before the status's
// digits taken for it.
#[test]
fn a_202_to_an_action_write_contradicts_the_service() {
    let queued = format!(
        r#"{{"result":"pending","operation":{}}}"#,
        shared_body("operation_binding_enable")
    );
    let cut_off = RemoteError::WriteFailed(ReadFailure::CutOff);
    for (write, status, applied) in [
        (create(), "201 Created", applied(&shared_body("action"))),
        (update(UPDATE), "200 OK", applied(&at_2())),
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
// member missing, an extra one, the status alone, `live_check_required`
// as a string, a lease or a duration out of its range, a duration without
// `stream_capable`) not sent as given (or not sent); its 400 not exit 1; a
// 2xx (success) to it, whole or failed after its status line, taken as
// applied, or as another failure.
#[test]
fn a_success_to_a_body_the_service_refuses_is_exit_5() {
    let unaccepted = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);
    let without_scopes = CREATE.replace(r#""required_scopes":["write:all","read","read"],"#, "");
    let as_text = CREATE.replace(
        r#""live_check_required":true"#,
        r#""live_check_required":"true""#,
    );
    let status_alone = r#"{"status":"disabled"}"#;
    let with_name = UPDATE.replacen('{', r#"{"action_name":"invoices.read","#, 1);
    let applied_created = applied(&shared_body("action"));
    let applied_updated = applied(&at_2());
    let long_lease = CREATE.replace(
        r#""max_session_lease_seconds" : 7"#,
        r#""max_session_lease_seconds" : 16"#,
    );
    let long_stream = CREATE.replace(": 3600,", ": 3601,");
    let no_lease = UPDATE.replace(
        r#""max_session_lease_seconds":7"#,
        r#""max_session_lease_seconds":0"#,
    );
    let unstreamed = UPDATE.replace(r#""stream_capable":true"#, r#""stream_capable":false"#);
    for refused in [&long_lease, &long_stream] {
        assert_ne!(refused, CREATE);
    }
    for refused in [&no_lease, &unstreamed] {
        assert_ne!(refused, UPDATE);
    }
    for (write, body, status, answer) in [
        (
            ActionWrite::create(id("rsrv_1"), long_lease.as_bytes()).unwrap(),
            long_lease.clone(),
            "201 Created",
            applied_created.clone(),
        ),
        (
            ActionWrite::create(id("rsrv_1"), long_stream.as_bytes()).unwrap(),
            long_stream.clone(),
            "201 Created",
            applied_created.clone(),
        ),
        (
            update(&no_lease),
            with_revision(&no_lease),
            "200 OK",
            applied_updated.clone(),
        ),
        (
            update(&unstreamed),
            with_revision(&unstreamed),
            "200 OK",
            applied_updated.clone(),
        ),
        (
            ActionWrite::create(id("rsrv_1"), without_scopes.as_bytes()).unwrap(),
            without_scopes.clone(),
            "201 Created",
            applied_created.clone(),
        ),
        (
            ActionWrite::create(id("rsrv_1"), as_text.as_bytes()).unwrap(),
            as_text.clone(),
            "201 Created",
            applied_created.clone(),
        ),
        (
            update(status_alone),
            with_revision(status_alone),
            "200 OK",
            applied_updated.clone(),
        ),
        (
            update(&with_name),
            with_revision(&with_name),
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

// Mutants: the 1-vs-5 mapping of an action write's answers inverted or
// merged (the service's `conflict` and `stale_revision` included); the
// write sent after an instance read of another instance.
#[test]
fn each_answer_to_an_action_write_has_its_exit() {
    let error = |status: &str, code: &str| response(status, &format!("{{\"error\":\"{code}\"}}"));
    for write in [create(), update(UPDATE)] {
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
