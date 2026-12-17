//! The decisions (`skyoauth_operator::remote::decide`, S9b PR 1b-a)
//! against `exchange`'s in-process TLS servers, one listener serving the
//! command's two connections in turn:
//!
//! - an approve, a cancel and a reject: on the first connection the
//!   instance read and the operation read (the last, with `Connection:
//!   close`), the operation shown for review; on the second the instance
//!   read, then the `POST` with its exact body (`approve`: the digest and
//!   the expected revision, no other member; `cancel`, `reject`: `{}`),
//!   with `Connection: close`; each connection ended with `close_notify`;
//! - the service's own operations (`tests/fixtures/admin_bodies.v1.json`)
//!   carry the digest the client recomputes;
//! - a review that does not match (the read's digest not its envelope's,
//!   the flags not the read's, the operation not pending) never makes the
//!   second connection;
//! - a second connection whose server shows another end-entity
//!   certificate is exit 6, nothing sent after its handshake;
//! - after the write was sent, an error of the catalogue is exit 1
//!   (`auth_unavailable` with `Retry-After: 1` included), `server_error`,
//!   another `auth_unavailable`, a cut-off or a wrong answer exit 5; too
//!   little time left for it is exit 6, nothing sent.
//!
//! Each test names, in a comment, the mutants it kills.

use std::time::{Duration, Instant};

use skyoauth_operator::remote::{
    Decision, DecisionKind, Endpoint, ExpectedRevision, InstanceId, Mismatch, NotSent, Object,
    PathValue, ReadFailure, Remote, RemoteError, RequestDigest, ServerName, Step, Value, Waits,
    decide, recomputed_digest,
};

use super::{
    exchange::{
        ClientAuth, INSTANCE, OTHER_INSTANCE, Reply, Script, Seen, Server, TEST_WAIT, client,
        fixture, good_server, kept_identity, response, server_config,
    },
    reads::shared_body,
};

/// Waits with room for the write: its idle wait under the time left.
const WAITS: Waits = Waits {
    total: TEST_WAIT,
    idle: Duration::from_secs(5),
};

/// The instance's pending operation, as the service writes it.
fn instance_operation() -> String {
    shared_body("operation_instance")
}

/// The tenant's pending operation, as the service writes it.
fn tenant_operation() -> String {
    shared_body("operation_tenant")
}

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

/// The approve of `op_instance_1` with `digest` and `revision`.
fn approve(digest: &str, revision: &str) -> Decision {
    Decision {
        tenant: None,
        operation: value("op_instance_1"),
        kind: DecisionKind::Approve {
            request_digest: RequestDigest::parse(digest).unwrap(),
            expected_revision: ExpectedRevision::parse(revision).unwrap(),
        },
    }
}

/// The approve the instance operation's review asks for.
fn good_approve() -> Decision {
    approve("ADLXFPdej2fUMHet8yKrWYW7ghkwLoSe-DV2TB3L8x0", "7")
}

/// The outcome of one decision: its result, the review it showed (as JSON
/// text), its steps, what the server saw on each connection, and the
/// `Host` field's value.
struct Decided {
    result: Result<Object, RemoteError>,
    reviewed: Vec<Vec<u8>>,
    steps: Vec<Step>,
    seen: Vec<Seen>,
    host: String,
}

/// Runs `decision` within `waits` against a server whose connections are
/// served by `scripts` in turn.
fn decide_with(decision: &Decision, waits: Waits, scripts: Vec<Script>) -> Decided {
    let fixture = fixture();
    let tls = client(&fixture, "client_ed25519");
    let server = Server::start_each(scripts);
    let host = server.endpoint();
    let endpoint = Endpoint::parse(&host).unwrap();
    let server_name = ServerName::of_host(endpoint.host());
    let instance_id = InstanceId::parse(INSTANCE).unwrap();
    let remote = Remote {
        tls: &tls,
        endpoint: &endpoint,
        server_name: &server_name,
        instance_id: &instance_id,
        waits,
    };
    let mut reviewed = Vec::new();
    let mut steps = Vec::new();
    let start = Instant::now();
    let result = decide(
        &remote,
        decision,
        &mut |operation| reviewed.push(text_of(operation)),
        &mut |step| steps.push(step),
    );
    assert!(start.elapsed() < TEST_WAIT);
    let seen = server.seen_each();
    if let Err(err) = &result {
        let shown = format!("{err} {err:?}");
        for needle in [host.as_str(), "127.0.0.1", INSTANCE, OTHER_INSTANCE, "op_"] {
            assert!(!shown.contains(needle), "{needle} in {shown}");
        }
    }
    Decided {
        result,
        reviewed,
        steps,
        seen,
        host,
    }
}

/// Runs `decision` with the first connection answering `operation` and the
/// second `answers` (after its instance read).
fn decide_on(decision: &Decision, operation: &str, answers: Vec<Vec<u8>>) -> Decided {
    let fixture = fixture();
    let mut second = vec![kept_identity(INSTANCE)];
    second.extend(answers);
    decide_with(
        decision,
        WAITS,
        vec![
            Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![kept_identity(INSTANCE), response("200 OK", operation)]),
            ),
            Script::Tls(good_server(&fixture), Reply::Exchanges(second)),
        ],
    )
}

/// The members of `object` as JSON text, to read them back.
fn text_of(object: &Object) -> Vec<u8> {
    let mut text = String::from("{");
    for (at, (name, value)) in object.members().iter().enumerate() {
        if at > 0 {
            text.push(',');
        }
        text.push_str(&format!("\"{name}\":{}", json(value)));
    }
    text.push('}');
    text.into_bytes()
}

/// A value as JSON text (the fixtures' strings need no escape but `"` and
/// `\`, written back as read).
fn json(value: &Value) -> String {
    match value {
        Value::String(text) => serde_json::to_string(text).unwrap(),
        Value::Number(text) => text.clone(),
        Value::Null => "null".to_owned(),
        Value::Bool(flag) => flag.to_string(),
        Value::Array(items) => {
            format!("[{}]", items.iter().map(json).collect::<Vec<_>>().join(","))
        }
        Value::Object(members) => format!(
            "{{{}}}",
            members
                .iter()
                .map(|(name, value)| format!("\"{name}\":{}", json(value)))
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

/// A `GET` of `target` for `host`, with `Connection: close` when `last`.
fn get(target: &str, host: &str, last: bool) -> Vec<u8> {
    let close = if last { "Connection: close\r\n" } else { "" };
    format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\n{close}\r\n")
        .into_bytes()
}

/// The `POST` of `target` with `body`, the connection's last.
fn post(target: &str, host: &str, body: &str) -> Vec<u8> {
    format!(
        "POST {target} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The steps of the first connection, then the second's up to the write's
/// response of `status`.
fn steps(status: u16) -> Vec<Step> {
    let connection = [Step::Resolve, Step::Connect, Step::Handshake, Step::Checks];
    let mut steps = connection.to_vec();
    steps.extend([
        Step::InstanceRead,
        Step::Response(200),
        Step::Request,
        Step::Response(200),
    ]);
    steps.extend(connection);
    steps.extend([
        Step::InstanceRead,
        Step::Response(200),
        Step::Request,
        Step::Response(status),
    ]);
    steps
}

// Mutants: a member of the approve's body left out, renamed, reordered or
// quoted, or `acknowledge_widening` added; a cancel's or a reject's body
// other than `{}`; the write sent on the first connection, or without
// `Connection: close`, or before the second instance read; the operation
// read without `Connection: close`; the review not shown; `result` shown
// in the answer; no `close_notify` after the answer.
#[test]
fn each_decision_is_reviewed_then_sent_on_a_second_connection() {
    let instance = instance_operation();
    let tenant = tenant_operation();
    let identity_path = "/admin/v1/instance-identity";
    let cases = [
        (
            good_approve(),
            instance.as_str(),
            "/admin/v1/operations/op_instance_1",
            r#"{"request_digest":"ADLXFPdej2fUMHet8yKrWYW7ghkwLoSe-DV2TB3L8x0","expected_revision":7}"#,
            r#"{"result":"applied","operation_id":"op_instance_1","object":{"a":1}}"#,
        ),
        (
            Decision {
                tenant: Some(value("ten_a")),
                operation: value("op_tenant_1"),
                kind: DecisionKind::Approve {
                    request_digest: RequestDigest::parse(
                        "d7cLac5vpSjuqL2BMEMEdit0j_oRufgYL8-_rTIna54",
                    )
                    .unwrap(),
                    expected_revision: ExpectedRevision::parse("7").unwrap(),
                },
            },
            tenant.as_str(),
            "/admin/v1/tenants/ten_a/operations/op_tenant_1",
            r#"{"request_digest":"d7cLac5vpSjuqL2BMEMEdit0j_oRufgYL8-_rTIna54","expected_revision":7}"#,
            r#"{"result":"applied","operation_id":"op_tenant_1","object":{}}"#,
        ),
        (
            Decision {
                tenant: None,
                operation: value("op_instance_1"),
                kind: DecisionKind::Cancel,
            },
            instance.as_str(),
            "/admin/v1/operations/op_instance_1",
            "{}",
            r#"{"id":"op_instance_1","outcome":"cancelled"}"#,
        ),
        (
            Decision {
                tenant: Some(value("ten_a")),
                operation: value("op_tenant_1"),
                kind: DecisionKind::Reject,
            },
            tenant.as_str(),
            "/admin/v1/tenants/ten_a/operations/op_tenant_1",
            "{}",
            r#"{"id":"op_tenant_1","outcome":"rejected"}"#,
        ),
    ];
    for (decision, operation, target, body, answer) in cases {
        let action = match decision.kind {
            DecisionKind::Approve { .. } => "approve",
            DecisionKind::Cancel => "cancel",
            DecisionKind::Reject => "reject",
        };
        let decided = decide_on(&decision, operation, vec![response("200 OK", answer)]);
        let shown = decided.result.unwrap();
        let host = decided.host.as_str();
        assert_eq!(decided.steps, steps(200), "{action}");
        // The review: the operation as read.
        assert_eq!(decided.reviewed, [operation.as_bytes()], "{action}");
        // The answer, an approve's `result` left out.
        let expected = if action == "approve" {
            answer.replacen(r#""result":"applied","#, "", 1)
        } else {
            answer.to_owned()
        };
        assert_eq!(text_of(&shown), expected.as_bytes(), "{action}");
        let [first, second] = decided.seen.as_slice() else {
            panic!("{action}: not two connections");
        };
        assert_eq!(
            first.requests,
            [get(identity_path, host, false), get(target, host, true)],
            "{action}"
        );
        assert_eq!(
            second.requests,
            [
                get(identity_path, host, false),
                post(&format!("{target}/{action}"), host, body)
            ],
            "{action}"
        );
        assert!(first.close_notify && second.close_notify, "{action}");
    }
}

// Mutant: the recomputed digest of another preimage than the service's
// (`recomputed_digest` checked here against the service's own output).
#[test]
fn the_services_operations_carry_the_digest_the_client_recomputes() {
    for (body, tenant, id, digest) in [
        (
            instance_operation(),
            None,
            "op_instance_1",
            "ADLXFPdej2fUMHet8yKrWYW7ghkwLoSe-DV2TB3L8x0",
        ),
        (
            tenant_operation(),
            Some(value("ten_a")),
            "op_tenant_1",
            "d7cLac5vpSjuqL2BMEMEdit0j_oRufgYL8-_rTIna54",
        ),
    ] {
        let operation = Object::operation(body.as_bytes(), tenant.as_ref(), &value(id)).unwrap();
        assert_eq!(recomputed_digest(&operation).as_deref(), Some(digest));
    }
}

// Mutants: each comparison of the review dropped (the recomputed digest
// against the read's, against `--request-digest`, `expected_revision`
// against `--expected-revision`, `outcome` against `pending`); the second
// connection made, or the write sent, after a mismatch.
#[test]
fn a_review_that_does_not_match_never_sends() {
    let instance = instance_operation();
    let other = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let cases = [
        (
            approve(other, "7"),
            instance.replace("ADLXFPdej2fUMHet8yKrWYW7ghkwLoSe-DV2TB3L8x0", other),
            Mismatch::Digest,
        ),
        (
            approve(other, "7"),
            instance.clone(),
            Mismatch::RequestDigest,
        ),
        (
            approve("ADLXFPdej2fUMHet8yKrWYW7ghkwLoSe-DV2TB3L8x0", "1"),
            instance.clone(),
            Mismatch::ExpectedRevision,
        ),
        (
            good_approve(),
            instance.replace("\"pending\"", "\"applied\""),
            Mismatch::Outcome,
        ),
    ];
    for (decision, operation, mismatch) in cases {
        let decided = decide_on(&decision, &operation, vec![response("200 OK", "{}")]);
        let error = decided.result.unwrap_err();
        assert_eq!(error, RemoteError::Mismatch(mismatch));
        assert!(error.is_refusal() && !error.is_unknown());
        // Shown for review, then nothing more: no second connection.
        assert_eq!(decided.reviewed.len(), 1);
        assert_eq!(decided.seen[0].requests.len(), 2);
        assert!(!decided.seen[1].handshake, "{mismatch:?}");
    }
}

// Mutants: the certificates of the two connections not compared, or
// compared by anything but their bytes (another leaf of the same CA, for
// the same names, is taken); the write sent before the comparison.
#[test]
fn another_certificate_on_the_second_connection_is_never_written_to() {
    let fixture = fixture();
    let other = server_config(
        &fixture,
        "server_localhost_ed25519",
        ClientAuth::Required,
        &[b"http/1.1"],
    );
    let decided = decide_with(
        &good_approve(),
        WAITS,
        vec![
            Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![
                    kept_identity(INSTANCE),
                    response("200 OK", &instance_operation()),
                ]),
            ),
            Script::Tls(
                other,
                Reply::Exchanges(vec![kept_identity(INSTANCE), response("200 OK", "{}")]),
            ),
        ],
    );
    let error = decided.result.unwrap_err();
    assert_eq!(error, RemoteError::WriteNotSent(NotSent::OtherCertificate));
    assert!(!error.is_refusal() && !error.is_unknown());
    assert!(decided.seen[1].handshake);
    assert!(decided.seen[1].request.is_empty());
}

// Mutants: the 5-vs-6 mapping inverted or merged (an answer after the
// write taken for "nothing changed", a failure before it for unknown);
// `auth_unavailable` with `Retry-After: 1` taken for unknown; the write
// sent with less time left than its idle wait.
#[test]
fn each_answer_to_a_write_has_its_exit() {
    let instance = instance_operation();
    let unavailable_once = format!(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n\
         Content-Length: 28\r\nRetry-After: 1\r\nConnection: close\r\n\r\n{}",
        r#"{"error":"auth_unavailable"}"#
    )
    .into_bytes();
    let applied = r#"{"result":"applied","operation_id":"op_instance_1","object":{}}"#;
    let mut cut = response("200 OK", applied);
    cut.truncate(cut.len() - 5);
    let cases = [
        (unavailable_once, RemoteError::NotApplied),
        (
            response("409 Conflict", r#"{"error":"not_approvable"}"#),
            RemoteError::Refused("not_approvable"),
        ),
        (
            response("409 Conflict", r#"{"error":"stale_revision"}"#),
            RemoteError::Refused("stale_revision"),
        ),
        (
            response("503 Service Unavailable", r#"{"error":"auth_unavailable"}"#),
            RemoteError::WriteAnswered("auth_unavailable"),
        ),
        (
            response("500 Internal Server Error", r#"{"error":"server_error"}"#),
            RemoteError::WriteAnswered("server_error"),
        ),
        (
            response("409 Conflict", r#"{"error":"teapot"}"#),
            RemoteError::WriteFailed(ReadFailure::OutsideCatalogue),
        ),
        (
            response("201 Created", applied),
            RemoteError::WriteFailed(ReadFailure::Shape),
        ),
        (cut, RemoteError::WriteFailed(ReadFailure::CutOff)),
    ];
    for (answer, outcome) in cases {
        let decided = decide_on(&good_approve(), &instance, vec![answer]);
        let error = decided.result.unwrap_err();
        assert_eq!(error, outcome);
        let refused = matches!(outcome, RemoteError::NotApplied | RemoteError::Refused(_));
        assert_eq!(error.is_refusal(), refused, "{outcome:?}");
        assert_eq!(error.is_unknown(), !refused, "{outcome:?}");
        // The write was sent.
        assert_eq!(decided.seen[1].requests.len(), 2, "{outcome:?}");
    }

    // (A close after the second instance read is early bytes only when it
    // arrives before the write: `client`'s unit tests, over a scripted
    // socket.) An idle wait the time left does not cover: never written
    // to, exit 6.
    let fixture = fixture();
    let decided = decide_with(
        &good_approve(),
        Waits {
            total: TEST_WAIT,
            idle: TEST_WAIT,
        },
        vec![
            Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![kept_identity(INSTANCE), response("200 OK", &instance)]),
            ),
            Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![kept_identity(INSTANCE), response("200 OK", applied)]),
            ),
        ],
    );
    assert_eq!(
        decided.result.unwrap_err(),
        RemoteError::WriteNotSent(NotSent::TimeLeft)
    );
    assert_eq!(decided.seen[1].requests.len(), 1);
}
