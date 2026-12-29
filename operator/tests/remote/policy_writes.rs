//! The instance security policy's toggle
//! (`skyoauth_operator::remote::write_policy`, S9b PR 3) against
//! `exchange`'s in-process TLS servers, one connection each:
//!
//! - the instance read, then `PATCH /admin/v1/instance-security-policy`
//!   with exactly the client's body (the acknowledgement appended for its
//!   flag) and `Connection: close`, the connection ended with
//!   `close_notify`;
//! - the policy of the `--instance-id`, of the value written, at the
//!   successor of `--expected-revision`, is the applied `object`; the
//!   service's pending instance operation of the toggle, its plan of the
//!   value written, is pending, either value, either flag;
//! - a 2xx to the toggle to `false` without the acknowledgement, whole or
//!   failed after its status line, exit 5 of that contradiction; the
//!   toggle to `true` never;
//! - another instance sends no write; after the write was sent, an error
//!   of the catalogue is exit 1, `server_error` or a cut-off exit 5.
//!
//! The applied answer is the service's own policy
//! (`tests/fixtures/admin_bodies.v1.json`, `policy`) and its pending toggle
//! to `false` (`policy_open`), the serializer's bytes; the other answers
//! are the service's shapes, built here. Each test names, in a comment, the
//! mutants it kills.

use std::time::{Duration, Instant};

use skyoauth_operator::remote::{
    Endpoint, ExpectedRevision, InstanceId, Object, POLICY_UPDATE_KIND, PathValue, PolicyWrite,
    ReadFailure, Remote, RemoteError, ServerName, Step, Waits, Written, recomputed_digest,
    write_policy,
};

use super::{
    exchange::{
        INSTANCE, OTHER_INSTANCE, Reply, Script, Seen, Server, TEST_WAIT, client, fixture,
        good_server, kept_identity, response,
    },
    reads::shared_body,
};

/// The instance of the shared fixture's `policy` (the CLI tests').
const POLICY_INSTANCE: &str = "019a9f3c-5b2e-7c41-9d8e-0000000c1001";

const TARGET: &str = "/admin/v1/instance-security-policy";

/// Waits with room for the write: its idle wait under the time left.
const WAITS: Waits = Waits {
    total: TEST_WAIT,
    idle: Duration::from_secs(5),
};

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

/// The outcome of one write: its result, its steps, what the server saw
/// and the `Host` field's value.
struct Wrote {
    result: Result<Written, RemoteError>,
    steps: Vec<Step>,
    seen: Seen,
    host: String,
}

/// Runs `write` for `--instance-id` `instance` against a server answering
/// the instance read of `served`, then `answer`. No error shows the
/// endpoint or an instance ID.
fn write_to(write: &PolicyWrite, instance: &str, served: &str, answer: Vec<u8>) -> Wrote {
    let fixture = fixture();
    let tls = client(&fixture, "client_ed25519");
    let server = Server::start(Script::Tls(
        good_server(&fixture),
        Reply::Exchanges(vec![kept_identity(served), answer]),
    ));
    let host = server.endpoint();
    let endpoint = Endpoint::parse(&host).unwrap();
    let server_name = ServerName::of_host(endpoint.host());
    let instance_id = InstanceId::parse(instance).unwrap();
    let remote = Remote {
        tls: &tls,
        endpoint: &endpoint,
        server_name: &server_name,
        instance_id: &instance_id,
        waits: WAITS,
    };
    let mut steps = Vec::new();
    let start = Instant::now();
    let result = write_policy(&remote, write, &mut |step| steps.push(step));
    assert!(start.elapsed() < TEST_WAIT);
    let seen = server.seen();
    if let Err(err) = &result {
        let shown = format!("{err} {err:?} {write:?}");
        for needle in [
            host.as_str(),
            "127.0.0.1",
            INSTANCE,
            OTHER_INSTANCE,
            POLICY_INSTANCE,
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

/// Runs `write` of [`INSTANCE`], answered `answer`.
fn write_answered(write: &PolicyWrite, answer: Vec<u8>) -> Wrote {
    write_to(write, INSTANCE, INSTANCE, answer)
}

/// The instance read's `GET`, not the connection's last.
fn instance_read(host: &str) -> Vec<u8> {
    format!(
        "GET /admin/v1/instance-identity HTTP/1.1\r\nHost: {host}\r\nAccept: \
         application/json\r\n\r\n"
    )
    .into_bytes()
}

/// The toggle with `body`, the connection's last.
fn sent(host: &str, body: &str) -> Vec<u8> {
    format!(
        "PATCH {TARGET} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The policy of [`INSTANCE`] as the service writes it, of `widening` at
/// `revision`, under single actor mode.
fn policy(widening: bool, revision: i64) -> String {
    format!(
        concat!(
            r#"{{"instance_id":"{}","widening_second_approver":{},"single_actor_mode":true,"#,
            r#""audit_sink_config_digest":null,"audit_sink_validated_at":null,"revision":{}}}"#
        ),
        INSTANCE, widening, revision
    )
}

/// The service's pending toggle of the instance to `widening` at
/// `expected_revision`, its digest recomputed.
fn operation(widening: bool, expected_revision: i64) -> String {
    let plan = serde_json::json!({
        "requester_credential_id": "crd_1",
        "widening_second_approver": widening,
    })
    .to_string();
    let at = |digest: &str| {
        format!(
            concat!(
                r#"{{"id":"op_1","tenant_id":null,"actor_id":"adm_requester","kind":"{}","#,
                r#""request_digest":"{}","expected_revision":{},"#,
                r#""expires_at":1790086400123456,"plan":{},"outcome":"pending","revision":1}}"#
            ),
            POLICY_UPDATE_KIND,
            digest,
            expected_revision,
            serde_json::Value::String(plan.clone())
        )
    };
    let placeholder = at("KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI");
    let id = PathValue::parse("op_1").unwrap();
    let read = Object::operation(placeholder.as_bytes(), None, &id).unwrap();
    at(&recomputed_digest(&read).unwrap())
}

fn applied(object: &str) -> String {
    format!(r#"{{"result":"applied","object":{object}}}"#)
}

fn pending(operation: &str) -> String {
    format!(r#"{{"result":"pending","operation":{operation}}}"#)
}

/// The steps of one connection up to the write's response of `status`.
fn steps(status: u16) -> Vec<Step> {
    vec![
        Step::Resolve,
        Step::Connect,
        Step::Handshake,
        Step::Checks,
        Step::InstanceRead,
        Step::Response(200),
        Step::Request,
        Step::Response(status),
    ]
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const UNACKNOWLEDGED: RemoteError = RemoteError::WriteFailed(ReadFailure::Unacknowledged);

// Mutants: the toggle not a `PATCH` of the policy's path; its value fixed;
// the acknowledgement appended without its flag or dropped with it; the
// write sent before the instance read, on another connection, or without
// `Connection: close`; no `close_notify` after the answer; the service's
// own policy, of the `--instance-id`, not taken as applied.
#[test]
fn the_toggle_is_sent_after_the_instance_read_on_one_connection() {
    // The service's own policy (true at 8): the toggle to `true` at 7.
    let own = shared_body("policy");
    for flag in [false, true] {
        let body = if flag {
            r#"{"widening_second_approver":true,"expected_revision":7,"acknowledge_widening":true}"#
        } else {
            r#"{"widening_second_approver":true,"expected_revision":7}"#
        };
        let write = PolicyWrite::update(true, revision("7"), flag);
        let wrote = write_to(
            &write,
            POLICY_INSTANCE,
            POLICY_INSTANCE,
            response("200 OK", &applied(&own)),
        );
        let host = wrote.host.as_str();
        assert_eq!(wrote.steps, steps(200), "{body}");
        let Ok(Written::Applied(object)) = wrote.result else {
            panic!("{body}: not applied");
        };
        assert_eq!(object.members().len(), 6);
        assert_eq!(
            wrote.seen.requests,
            [instance_read(host), sent(host, body)],
            "{body}"
        );
        assert!(wrote.seen.close_notify, "{body}");
    }
    // The toggle to `false`, acknowledged or not, is sent as it is.
    for (flag, body) in [
        (
            true,
            r#"{"widening_second_approver":false,"expected_revision":1,"acknowledge_widening":true}"#,
        ),
        (
            false,
            r#"{"widening_second_approver":false,"expected_revision":1}"#,
        ),
    ] {
        let write = PolicyWrite::update(false, revision("1"), flag);
        let wrote = write_answered(&write, response("200 OK", &applied(&policy(false, 2))));
        let host = wrote.host.as_str();
        assert_eq!(
            wrote.seen.requests,
            [instance_read(host), sent(host, body)],
            "{body}"
        );
        if flag {
            assert!(matches!(wrote.result, Ok(Written::Applied(_))), "{body}");
        } else {
            assert_eq!(wrote.result.unwrap_err(), UNACKNOWLEDGED);
        }
    }
}

// Mutants: the applied policy's `instance_id` not the `--instance-id`, its
// value not the one written, its revision not the successor; a 202 taken
// as applied or a 200 as pending; the pending operation's kind, its
// tenant, its expected revision or its plan's value not checked; a 202 to
// the toggle on, or to an acknowledged toggle off, taken for a
// contradiction.
#[test]
fn an_answer_is_the_toggles_own() {
    for (widening, flag) in [(true, false), (true, true), (false, true)] {
        let write = PolicyWrite::update(widening, revision("7"), flag);
        let wrote = write_answered(&write, response("200 OK", &applied(&policy(widening, 8))));
        assert!(matches!(wrote.result, Ok(Written::Applied(_))));
        let queued = pending(&operation(widening, 7));
        let wrote = write_answered(&write, response("202 Accepted", &queued));
        assert_eq!(wrote.steps, steps(202));
        let Ok(Written::Pending(queued_operation)) = wrote.result else {
            panic!("{widening} {flag}: not pending");
        };
        assert_eq!(queued_operation.members().len(), 10);
        for (status, answer) in [
            ("200 OK", applied(&policy(!widening, 8))),
            ("200 OK", applied(&policy(widening, 7))),
            (
                "200 OK",
                applied(&policy(widening, 8).replace(INSTANCE, OTHER_INSTANCE)),
            ),
            ("202 Accepted", applied(&policy(widening, 8))),
            ("200 OK", queued.clone()),
            ("202 Accepted", pending(&operation(!widening, 7))),
            ("202 Accepted", pending(&operation(widening, 6))),
            (
                "202 Accepted",
                pending(&operation(widening, 7).replace(POLICY_UPDATE_KIND, "operator_enroll")),
            ),
            ("201 Created", applied(&policy(widening, 8))),
        ] {
            let wrote = write_answered(&write, response(status, &answer));
            assert_eq!(wrote.result.unwrap_err(), SHAPE, "{status} {answer}");
        }
    }
    // The service's own pending toggle to `false` (at 7, `policy_open`).
    let write = PolicyWrite::update(false, revision("7"), true);
    let own = pending(&shared_body("policy_open"));
    let wrote = write_answered(&write, response("202 Accepted", &own));
    assert!(matches!(wrote.result, Ok(Written::Pending(_))));
    let write = PolicyWrite::update(true, revision("7"), true);
    let wrote = write_answered(&write, response("202 Accepted", &own));
    assert_eq!(wrote.result.unwrap_err(), SHAPE);
}

/// Answers of `status` (a 2xx) that fail after their status line: `body`
/// cut off, a `Content-Length` over the write's 1 MiB cap, and a 204.
fn failed_after(status: &str, body: &str) -> [Vec<u8>; 3] {
    let mut cut = response(status, body);
    cut.truncate(cut.len() - 5);
    let over = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: \
         1048577\r\nConnection: close\r\n\r\n{{"
    )
    .into_bytes();
    let empty = b"HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\nContent-Length: \
                  0\r\nConnection: close\r\n\r\n"
        .to_vec();
    [cut, over, empty]
}

// Mutants: a 2xx, whole or failed after its status line, to the toggle to
// `false` without the acknowledgement not taken for the contradiction, or
// taken for it to the toggle to `true` or to an acknowledged toggle off;
// a cut-off before the status's first digit taken for it.
#[test]
fn only_a_2xx_to_the_unacknowledged_toggle_off_contradicts_the_service() {
    let off = PolicyWrite::update(false, revision("7"), false);
    for (status, body) in [
        ("200 OK", applied(&policy(false, 8))),
        ("202 Accepted", pending(&operation(false, 7))),
    ] {
        let wrote = write_answered(&off, response(status, &body));
        assert_eq!(wrote.result.unwrap_err(), UNACKNOWLEDGED, "{status}");
        for answer in failed_after(status, &body) {
            let wrote = write_answered(&off, answer);
            assert_eq!(wrote.result.unwrap_err(), UNACKNOWLEDGED, "{status}");
            assert_eq!(wrote.seen.requests.len(), 2);
        }
    }
    let cut_off = RemoteError::WriteFailed(ReadFailure::CutOff);
    let refused = response(
        "422 Unprocessable Entity",
        r#"{"error":"widening_not_acknowledged"}"#,
    );
    for at in [9, 10, 13] {
        let wrote = write_answered(&off, refused[..at].to_vec());
        assert_eq!(wrote.result.unwrap_err(), cut_off, "{at}");
    }
    let wrote = write_answered(&off, refused.clone());
    assert_eq!(
        wrote.result.unwrap_err(),
        RemoteError::Refused("widening_not_acknowledged")
    );
    for write in [
        PolicyWrite::update(true, revision("7"), false),
        PolicyWrite::update(true, revision("7"), true),
        PolicyWrite::update(false, revision("7"), true),
    ] {
        for status in ["200 OK", "202 Accepted"] {
            let [cut, ..] = failed_after(status, &applied(&policy(true, 8)));
            assert_eq!(write_answered(&write, cut).result.unwrap_err(), cut_off);
        }
    }
}

// Mutants: the 1-vs-5 mapping of the toggle's answers inverted or merged;
// the write sent after an instance read of another instance.
#[test]
fn each_answer_to_the_toggle_has_its_exit() {
    let error = |status: &str, code: &str| response(status, &format!("{{\"error\":\"{code}\"}}"));
    let write = PolicyWrite::update(true, revision("3"), false);
    for (answer, outcome) in [
        (
            error("409 Conflict", "stale_revision"),
            RemoteError::Refused("stale_revision"),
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
    let wrote = write_to(
        &write,
        INSTANCE,
        OTHER_INSTANCE,
        response("200 OK", &applied(&policy(true, 4))),
    );
    assert!(!wrote.result.unwrap_err().is_unknown());
    assert_eq!(wrote.seen.requests.len(), 1);
}
