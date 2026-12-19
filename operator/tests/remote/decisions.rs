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
//!   second connection, nor does another instance, a `Connection: close`
//!   on the instance read or an operation read of another shape on the
//!   first, nor does a review that cannot be shown (exit 3);
//! - on the second connection: another end-entity certificate, a silent
//!   server or one without ALPN is exit 6, nothing sent; its instance
//!   read's refusal or another instance is exit 1, its `Connection: close`
//!   or a cut-off exit 6, no `POST`; no session of the first connection
//!   is resumed, though the server offers tickets;
//! - after the write was sent, an error of the catalogue is exit 1
//!   (`auth_unavailable` with `Retry-After: 1` included), `server_error`,
//!   another `auth_unavailable`, a mismatched pair, a cut-off, no answer
//!   within the idle wait or a wrong answer exit 5 (an approve's `object`
//!   checked by the operation's kind); too little time left for it is
//!   exit 6, nothing sent.
//!
//! Each test names, in a comment, the mutants it kills.

use std::{
    io,
    time::{Duration, Instant},
};

use skyoauth_operator::remote::{
    Decision, DecisionKind, Endpoint, ExpectedRevision, InstanceId, KEYSET_VERSION_KINDS, Mismatch,
    NotSent, Object, PathValue, ReadFailure, Remote, RemoteError, RequestDigest, ServerName, Step,
    TRUST_SOURCE_KINDS, Value, Waits, decide, recomputed_digest,
};

use super::{
    exchange::{
        ClientAuth, INSTANCE, OTHER_INSTANCE, Reply, Script, Seen, Server, TEST_WAIT, client,
        fixture, good_server, identity, kept_identity, response, server_config, ticket_server,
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

/// The approve the tenant operation's review asks for (a
/// `trust_source_update`).
fn tenant_approve() -> Decision {
    Decision {
        tenant: Some(value("ten_a")),
        operation: value("op_tenant_1"),
        kind: DecisionKind::Approve {
            request_digest: RequestDigest::parse("d7cLac5vpSjuqL2BMEMEdit0j_oRufgYL8-_rTIna54")
                .unwrap(),
            expected_revision: ExpectedRevision::parse("7").unwrap(),
        },
    }
}

/// The trust source the tenant operation's approve leaves: the service's
/// own body, at the revision the update leaves from the operation's
/// `expected_revision` 7.
fn updated_source() -> String {
    let source = shared_body("trust_source");
    assert!(source.ends_with(r#","revision":4}"#));
    source.replace(r#","revision":4}"#, r#","revision":8}"#)
}

/// `source` (the shared fixture's trust source) with its `proof_bounds`
/// `null`, as a read answers bounds it cannot render.
fn unbounded(source: &str) -> String {
    let bounds = r#""proof_bounds":{"max_age_s":60,"n":[true],"ratio":1.5}"#;
    assert!(source.contains(bounds));
    source.replace(bounds, r#""proof_bounds":null"#)
}

/// The policy the instance operation's approve leaves (S9b PR 3): the
/// service's own body, `widening_second_approver` `true` as the
/// operation's plan, at revision 8, one past its `expected_revision` 7,
/// of the instance the servers here answer (`INSTANCE`), not the shared
/// body's own.
fn toggled_policy() -> String {
    let policy = shared_body("policy");
    let shared = r#""instance_id":"019a9f3c-5b2e-7c41-9d8e-0000000c1001""#;
    assert!(policy.contains(shared));
    policy.replace(shared, &format!(r#""instance_id":"{INSTANCE}""#))
}

/// An approve's answer of `operation` with `object`.
fn applied(operation: &str, object: &str) -> String {
    format!(r#"{{"result":"applied","operation_id":"{operation}","object":{object}}}"#)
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
    decide_reviewing(decision, waits, scripts, None)
}

/// As [`decide_with`], the review failing with `review_error` when given
/// (after it was recorded).
fn decide_reviewing(
    decision: &Decision,
    waits: Waits,
    scripts: Vec<Script>,
    review_error: Option<io::ErrorKind>,
) -> Decided {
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
        &mut |operation| {
            reviewed.push(text_of(operation));
            review_error.map_or(Ok(()), |kind| Err(RemoteError::NotReviewed(kind)))
        },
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
    // An `instance_security_policy_update`'s approve answers the policy.
    let policy_applied = applied("op_instance_1", &toggled_policy());
    // A `trust_source_update`'s approve answers the trust source.
    let source_applied = applied("op_tenant_1", &updated_source());
    let cases = [
        (
            good_approve(),
            instance.as_str(),
            "/admin/v1/operations/op_instance_1",
            r#"{"request_digest":"ADLXFPdej2fUMHet8yKrWYW7ghkwLoSe-DV2TB3L8x0","expected_revision":7}"#,
            policy_applied.as_str(),
        ),
        (
            tenant_approve(),
            tenant.as_str(),
            "/admin/v1/tenants/ten_a/operations/op_tenant_1",
            r#"{"request_digest":"d7cLac5vpSjuqL2BMEMEdit0j_oRufgYL8-_rTIna54","expected_revision":7}"#,
            source_applied.as_str(),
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
// `auth_unavailable` with `Retry-After: 1` taken for unknown; a code with
// another status than its own taken as a refusal; the write sent with less
// time left than its idle wait.
#[test]
fn each_answer_to_a_write_has_its_exit() {
    let instance = instance_operation();
    let unavailable_once = format!(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n\
         Content-Length: 28\r\nRetry-After: 1\r\nConnection: close\r\n\r\n{}",
        r#"{"error":"auth_unavailable"}"#
    )
    .into_bytes();
    let applied = applied("op_instance_1", &toggled_policy());
    let mut cut = response("200 OK", &applied);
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
            response("404 Not Found", r#"{"error":"conflict"}"#),
            RemoteError::WriteFailed(ReadFailure::MismatchedPair),
        ),
        (
            response("201 Created", &applied),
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
                Reply::Exchanges(vec![kept_identity(INSTANCE), response("200 OK", &applied)]),
            ),
        ],
    );
    assert_eq!(
        decided.result.unwrap_err(),
        RemoteError::WriteNotSent(NotSent::TimeLeft)
    );
    assert_eq!(decided.seen[1].requests.len(), 1);
}

/// Waits whose idle wait (1 s) a server that never answers runs out.
const SHORT_IDLE: Waits = Waits {
    total: TEST_WAIT,
    idle: Duration::from_secs(1),
};

/// Asserts that `error` is exit 6: neither a refusal nor unknown.
fn unchanged(error: &RemoteError) {
    assert!(!error.is_refusal() && !error.is_unknown(), "{error:?}");
}

// Mutants: the keyset version's members read in another order than the
// service writes them; an enable's answer taken at another revision than
// one past the expected one, or disabled; a create's at another revision
// than 1.
#[test]
fn an_approves_keyset_version_is_the_services_own() {
    let shape = Err(RemoteError::WriteFailed(ReadFailure::Shape));
    let [create, enable] = KEYSET_VERSION_KINDS;
    // The shared versions: enabled at 2 (an enable approved at expected
    // revision 1), and disabled at 1 (a create's new row).
    let expiring = shared_body("keyset_version");
    let open = shared_body("keyset_version_open");
    let approve_at = |revision: &str| Decision {
        tenant: Some(value("ten_a")),
        operation: value("op_tenant_1"),
        kind: DecisionKind::Approve {
            request_digest: RequestDigest::parse("d7cLac5vpSjuqL2BMEMEdit0j_oRufgYL8-_rTIna54")
                .unwrap(),
            expected_revision: ExpectedRevision::parse(revision).unwrap(),
        },
    };
    // Each kind's plan of the version answered (`tkv_1` enabled, `tkv_2`
    // created), as the service writes it.
    let check = |revision: &str, kind: &str, object: &str| {
        let version = if object.contains(r#""id":"tkv_1""#) {
            "tkv_1"
        } else {
            "tkv_2"
        };
        approve_at(revision)
            .answer_planned(
                kind,
                &keyset_plan(kind, version, "tks_1"),
                200,
                applied("op_tenant_1", object).as_bytes(),
            )
            .map(|_| ())
    };
    assert_eq!(check("1", enable, &expiring), Ok(()));
    assert_eq!(check("2", enable, &expiring), shape);
    assert_eq!(check("0", enable, &open), shape);
    assert_eq!(check("0", create, &open), Ok(()));
    assert_eq!(check("0", create, &expiring), shape);
    // Another tenant's.
    assert_eq!(
        check("0", create, &open.replace("\"ten_a\"", "\"ten_b\"")),
        shape
    );
}

/// The plan text of a keyset version operation of `kind` of the version
/// `version` of the keyset `keyset`, as the service writes it
/// (`service/src/operation/keyset_plan.rs`, its members in their canonical
/// order).
fn keyset_plan(kind: &str, version: &str, keyset: &str) -> String {
    let requester = r#""requester_credential_id":"crd_1""#;
    if kind == KEYSET_VERSION_KINDS[1] {
        return format!(
            r#"{{"fingerprint":"fp_1","keyset_id":"{keyset}",{requester},"version_id":"{version}"}}"#
        );
    }
    let window = r#""effective_at_us":-5,"expires_at_us":null,"fingerprint":"fp_1""#;
    let texts = r#""provenance":"{}","public_jwks":"{\"keys\":[]}""#;
    format!(
        r#"{{"allowed_algorithms":["EdDSA"],{window},"keyset_id":"{keyset}",{texts},{requester},"status":"disabled","version_id":"{version}"}}"#
    )
}

/// The tenant's pending operation `op_tenant_1` of `kind` at
/// `expected_revision` with `plan`, its `request_digest` its envelope's,
/// as the service writes it: the operation and the digest.
fn keyset_operation(kind: &str, expected_revision: &str, plan: &str) -> (String, String) {
    let placeholder = "d7cLac5vpSjuqL2BMEMEdit0j_oRufgYL8-_rTIna54";
    let operation = format!(
        "{{\"id\":\"op_tenant_1\",\"tenant_id\":\"ten_a\",\"actor_id\":\"adm_requester\",\
         \"kind\":\"{kind}\",\"request_digest\":\"{placeholder}\",\
         \"expected_revision\":{expected_revision},\"expires_at\":1790086400123456,\
         \"plan\":{},\"outcome\":\"pending\",\"revision\":1}}",
        serde_json::to_string(plan).unwrap()
    );
    let read = Object::operation(
        operation.as_bytes(),
        Some(&value("ten_a")),
        &value("op_tenant_1"),
    )
    .unwrap();
    let digest = recomputed_digest(&read).unwrap();
    (operation.replace(placeholder, &digest), digest)
}

// Mutants: a keyset version approve's plan not carried from the reviewed
// operation into the answer's check (every answer refused), or not
// compared (another version or keyset taken); a plan of another shape
// taken; the decision not sent after a plan the answer refuses.
#[test]
fn a_keyset_version_approve_answers_the_version_of_its_plan() {
    let [create, enable] = KEYSET_VERSION_KINDS;
    let expiring = shared_body("keyset_version");
    let open = shared_body("keyset_version_open");
    for (kind, expected_revision, version, good) in [
        (create, "0", "tkv_2", &open),
        (enable, "1", "tkv_1", &expiring),
    ] {
        let plan = keyset_plan(kind, version, "tks_1");
        let decide_planned = |plan: &str, object: &str| {
            let (operation, digest) = keyset_operation(kind, expected_revision, plan);
            let decision = Decision {
                tenant: Some(value("ten_a")),
                operation: value("op_tenant_1"),
                kind: DecisionKind::Approve {
                    request_digest: RequestDigest::parse(&digest).unwrap(),
                    expected_revision: ExpectedRevision::parse(expected_revision).unwrap(),
                },
            };
            let answer = applied("op_tenant_1", object);
            let decided = decide_on(&decision, &operation, vec![response("200 OK", &answer)]);
            // The decision was sent whatever its answer.
            assert_eq!(decided.seen[1].requests.len(), 2, "{kind} {plan} {object}");
            decided.result.map(|_| ())
        };
        assert_eq!(decide_planned(&plan, good), Ok(()), "{kind}");
        let other_version = if version == "tkv_1" { "tkv_2" } else { "tkv_1" };
        for (plan, object) in [
            (plan.clone(), good.replace(version, other_version)),
            (plan.clone(), good.replace("\"tks_1\"", "\"tks_2\"")),
            (keyset_plan(kind, other_version, "tks_1"), good.clone()),
            (keyset_plan(kind, version, "tks_2"), good.clone()),
            (plan.replace("\"crd_1\"", "\"crd_1\",\"x\":1"), good.clone()),
            (
                plan.replace(",\"requester_credential_id\":\"crd_1\"", ""),
                good.clone(),
            ),
            ("{}".to_owned(), good.clone()),
        ] {
            let result = decide_planned(&plan, &object);
            assert_eq!(
                result,
                Err(RemoteError::WriteFailed(ReadFailure::Shape)),
                "{kind} {plan} {object}"
            );
            assert!(result.unwrap_err().is_unknown(), "{kind} {plan}");
        }
    }
}

// Mutants: the operation's kind not carried into the answer's check (the
// direct write's object of a trust source kind taken as any object); a
// policy of another instance than `--instance-id` taken; a trust source
// other than its plan's taken; an
// approve's answer of another shape taken; an approved source's
// `proof_bounds` `null` taken.
#[test]
fn an_approves_answer_is_checked_by_the_operations_kind() {
    let shape = RemoteError::WriteFailed(ReadFailure::Shape);
    let source = updated_source();
    // The cases follow the code's list of the kinds with a read: the
    // tenant operation's kind is one, the instance operation's is not.
    let of_kinds = |operation: String| {
        TRUST_SOURCE_KINDS
            .iter()
            .any(|kind| operation.contains(&format!(r#""kind":"{kind}""#)))
    };
    assert!(of_kinds(tenant_operation()));
    assert!(!of_kinds(instance_operation()));
    for (decision, operation, answer, outcome) in [
        // A policy change: not the approve's answer at all.
        (
            good_approve(),
            instance_operation(),
            r#"{"a":1}"#.to_owned(),
            Err(shape),
        ),
        // A policy change (S9b PR 3): the policy of the plan's value, one
        // revision past the operation's 7, of the `--instance-id`.
        (
            good_approve(),
            instance_operation(),
            applied("op_instance_1", "{}"),
            Err(shape),
        ),
        (
            good_approve(),
            instance_operation(),
            applied("op_instance_1", &toggled_policy()),
            Ok(()),
        ),
        // The service's own body, of another instance than the one both
        // connections' instance reads answered.
        (
            good_approve(),
            instance_operation(),
            applied("op_instance_1", &shared_body("policy")),
            Err(shape),
        ),
        (
            good_approve(),
            instance_operation(),
            applied(
                "op_instance_1",
                &toggled_policy().replace(
                    r#""widening_second_approver":true"#,
                    r#""widening_second_approver":false"#,
                ),
            ),
            Err(shape),
        ),
        (
            good_approve(),
            instance_operation(),
            applied(
                "op_instance_1",
                &toggled_policy().replace(r#""revision":8"#, r#""revision":7"#),
            ),
            Err(shape),
        ),
        // Validated without a digest: the store holds no such policy.
        (
            good_approve(),
            instance_operation(),
            applied(
                "op_instance_1",
                &toggled_policy().replace(r#""0a1bff""#, "null"),
            ),
            Err(shape),
        ),
        // A trust source update: its object a trust source of the tenant.
        (
            tenant_approve(),
            tenant_operation(),
            applied("op_tenant_1", "{}"),
            Err(shape),
        ),
        (
            tenant_approve(),
            tenant_operation(),
            applied("op_tenant_1", &source.replace("\"ten_a\"", "\"ten_b\"")),
            Err(shape),
        ),
        (
            tenant_approve(),
            tenant_operation(),
            applied("op_tenant_1", &source),
            Ok(()),
        ),
        // Another source than the plan's `source_id`.
        (
            tenant_approve(),
            tenant_operation(),
            applied(
                "op_tenant_1",
                &source.replace(r#""id":"tsrc_1""#, r#""id":"tsrc_2""#),
            ),
            Err(shape),
        ),
        // The service's body as it is, at revision 4: not what an update
        // at 7 leaves.
        (
            tenant_approve(),
            tenant_operation(),
            applied("op_tenant_1", &shared_body("trust_source")),
            Err(shape),
        ),
        // Bounds the service could not render: a read's `null`, never an
        // approved update's.
        (
            tenant_approve(),
            tenant_operation(),
            applied("op_tenant_1", &unbounded(&source)),
            Err(shape),
        ),
    ] {
        let decided = decide_on(&decision, &operation, vec![response("200 OK", &answer)]);
        let result = decided.result.map(|_| ());
        assert_eq!(result, outcome, "{answer}");
        if let Err(error) = result {
            assert!(error.is_unknown(), "{answer}");
        }
        assert_eq!(decided.seen[1].requests.len(), 2, "{answer}");
    }
}

// Mutants: a trust source approve's plan naming a source ID the store
// cannot hold (empty, or over the column's 255 bytes) taken when the
// answer names that ID too (the read's shape takes any text); one of 255
// bytes refused.
#[test]
fn a_trust_source_approves_plan_names_a_stored_source() {
    let [create, update] = TRUST_SOURCE_KINDS;
    let shared = shared_body("trust_source");
    assert!(shared.contains(r#""id":"tsrc_1""#));
    for (kind, member, expected_revision, revision) in
        [(create, "id", "0", "1"), (update, "source_id", "7", "8")]
    {
        let source = shared.replace(r#","revision":4}"#, &format!(r#","revision":{revision}}}"#));
        let decision = Decision {
            tenant: Some(value("ten_a")),
            operation: value("op_tenant_1"),
            kind: DecisionKind::Approve {
                request_digest: RequestDigest::parse("d7cLac5vpSjuqL2BMEMEdit0j_oRufgYL8-_rTIna54")
                    .unwrap(),
                expected_revision: ExpectedRevision::parse(expected_revision).unwrap(),
            },
        };
        let check = |id: &str| {
            let plan =
                format!(r#"{{"name":"n","{member}":"{id}","requester_credential_id":"crd_1"}}"#);
            let object = source.replace(r#""id":"tsrc_1""#, &format!(r#""id":"{id}""#));
            decision
                .answer_planned(kind, &plan, 200, applied("op_tenant_1", &object).as_bytes())
                .map(|_| ())
        };
        assert_eq!(check(&"i".repeat(255)), Ok(()), "{kind}");
        for id in [String::new(), "i".repeat(256)] {
            assert_eq!(
                check(&id),
                Err(RemoteError::WriteFailed(ReadFailure::Shape)),
                "{kind} {id}"
            );
        }
    }
}

// Mutants: the first connection's instance mismatch or malformed
// operation read not ending the command (the second connection made, the
// review shown); a malformed read taken for a refusal; an operation's
// empty or malformed `request_digest` taken by an approve, a cancel or a
// reject.
#[test]
fn a_first_connection_that_fails_never_makes_the_second() {
    let fixture = fixture();
    for (first, outcome) in [
        (
            vec![
                kept_identity(OTHER_INSTANCE),
                response("200 OK", &instance_operation()),
            ],
            RemoteError::InstanceMismatch,
        ),
        (
            vec![
                identity(INSTANCE),
                response("200 OK", &instance_operation()),
            ],
            RemoteError::ReadFailed(ReadFailure::Closed),
        ),
        (
            vec![kept_identity(INSTANCE), response("200 OK", "{}")],
            RemoteError::RequestFailed(ReadFailure::Shape),
        ),
        (
            vec![
                kept_identity(INSTANCE),
                response("200 OK", &tenant_operation()),
            ],
            RemoteError::RequestFailed(ReadFailure::Shape),
        ),
    ] {
        let decided = decide_with(
            &good_approve(),
            WAITS,
            vec![
                Script::Tls(good_server(&fixture), Reply::Exchanges(first)),
                Script::Tls(
                    good_server(&fixture),
                    Reply::Exchanges(vec![kept_identity(INSTANCE), response("200 OK", "{}")]),
                ),
            ],
        );
        let error = decided.result.unwrap_err();
        assert_eq!(error, outcome);
        assert_eq!(
            error.is_refusal(),
            outcome == RemoteError::InstanceMismatch,
            "{outcome:?}"
        );
        assert!(!error.is_unknown());
        assert!(decided.reviewed.is_empty(), "{outcome:?}");
        assert!(!decided.seen[1].handshake, "{outcome:?}");
    }
    // An operation whose `request_digest` is empty or malformed (a
    // character short, a noncanonical last character) is of another shape
    // for every decision: nothing reviewed, no second connection.
    let digest = "ADLXFPdej2fUMHet8yKrWYW7ghkwLoSe-DV2TB3L8x0";
    let operation = instance_operation();
    assert!(operation.contains(digest));
    let noncanonical = format!("{}1", &digest[..42]);
    let decision = |kind| Decision {
        tenant: None,
        operation: value("op_instance_1"),
        kind,
    };
    for decision in [
        good_approve(),
        decision(DecisionKind::Cancel),
        decision(DecisionKind::Reject),
    ] {
        for off in ["", &digest[..42], &noncanonical] {
            let decided = decide_with(
                &decision,
                WAITS,
                vec![
                    Script::Tls(
                        good_server(&fixture),
                        Reply::Exchanges(vec![
                            kept_identity(INSTANCE),
                            response("200 OK", &operation.replace(digest, off)),
                        ]),
                    ),
                    Script::Tls(
                        good_server(&fixture),
                        Reply::Exchanges(vec![kept_identity(INSTANCE), response("200 OK", "{}")]),
                    ),
                ],
            );
            let error = decided.result.unwrap_err();
            assert_eq!(
                error,
                RemoteError::RequestFailed(ReadFailure::Shape),
                "{off}"
            );
            assert!(!error.is_refusal() && !error.is_unknown(), "{off}");
            assert!(decided.reviewed.is_empty(), "{off}");
            assert!(!decided.seen[1].handshake, "{off}");
        }
    }
}

// Mutants: the review's error ignored (the second connection made, the
// decision sent), or taken as another error than the review's.
#[test]
fn a_review_that_cannot_be_shown_never_makes_the_second() {
    let fixture = fixture();
    let cancel = Decision {
        tenant: None,
        operation: value("op_instance_1"),
        kind: DecisionKind::Cancel,
    };
    for decision in [good_approve(), cancel] {
        let decided = decide_reviewing(
            &decision,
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
                    good_server(&fixture),
                    Reply::Exchanges(vec![kept_identity(INSTANCE), response("200 OK", "{}")]),
                ),
            ],
            Some(io::ErrorKind::BrokenPipe),
        );
        let error = decided.result.unwrap_err();
        assert_eq!(error, RemoteError::NotReviewed(io::ErrorKind::BrokenPipe));
        assert!(!error.is_refusal() && !error.is_unknown());
        assert_eq!(
            error.to_string(),
            "the decision was not sent: its review cannot be written (broken pipe)"
        );
        assert_eq!(decided.reviewed.len(), 1);
        assert!(!decided.seen[1].handshake);
    }
}

// Mutants: the second connection's instance read not made, or its refusal
// or mismatch mapped to exit 6 (or 5), its other failures to 1 or 5; a
// `Connection: close` on it, or its answer cut off, not stopping the write.
#[test]
fn the_second_instance_read_decides_before_the_write() {
    let fixture = fixture();
    let applied_answer = response("200 OK", &applied("op_instance_1", "{}"));
    let mut cut = kept_identity(INSTANCE);
    cut.truncate(40);
    for (replies, outcome) in [
        (
            vec![kept_identity(OTHER_INSTANCE), applied_answer.clone()],
            RemoteError::InstanceMismatch,
        ),
        (
            vec![
                response("403 Forbidden", r#"{"error":"forbidden"}"#),
                applied_answer.clone(),
            ],
            RemoteError::Refused("forbidden"),
        ),
        (
            vec![identity(INSTANCE), applied_answer.clone()],
            RemoteError::ReadFailed(ReadFailure::Closed),
        ),
        // Cut off by the server's `close_notify`.
        (vec![cut], RemoteError::ReadFailed(ReadFailure::CutOff)),
    ] {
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
                Script::Tls(good_server(&fixture), Reply::Exchanges(replies)),
            ],
        );
        let error = decided.result.unwrap_err();
        assert_eq!(error, outcome);
        let refused = matches!(
            outcome,
            RemoteError::InstanceMismatch | RemoteError::Refused(_)
        );
        assert_eq!(error.is_refusal(), refused, "{outcome:?}");
        assert!(!error.is_unknown(), "{outcome:?}");
        // The instance read only: no `POST`.
        assert_eq!(decided.seen[1].requests.len(), 1, "{outcome:?}");
    }
}

// Mutants: a failed handshake or client check on the second connection
// mapped to anything but "the write was not sent" (exit 6).
#[test]
fn a_second_connection_that_fails_its_handshake_is_not_written_to() {
    let fixture = fixture();
    let no_alpn = server_config(&fixture, "server_localhost", ClientAuth::Required, &[]);
    for (second, outcome) in [
        (Script::Silent, NotSent::IdleWait),
        (
            Script::Tls(
                no_alpn,
                Reply::Exchanges(vec![kept_identity(INSTANCE), response("200 OK", "{}")]),
            ),
            NotSent::Alpn,
        ),
    ] {
        let decided = decide_with(
            &good_approve(),
            SHORT_IDLE,
            vec![
                Script::Tls(
                    good_server(&fixture),
                    Reply::Exchanges(vec![
                        kept_identity(INSTANCE),
                        response("200 OK", &instance_operation()),
                    ]),
                ),
                second,
            ],
        );
        let error = decided.result.unwrap_err();
        assert_eq!(error, RemoteError::WriteNotSent(outcome));
        unchanged(&error);
        assert!(decided.seen[1].requests.is_empty(), "{outcome:?}");
    }
}

// Mutants: a write the server read and never answered taken for "nothing
// changed", or waited for past the idle wait.
#[test]
fn a_write_left_unanswered_is_unknown() {
    let fixture = fixture();
    let decided = decide_with(
        &good_approve(),
        SHORT_IDLE,
        vec![
            Script::Tls(
                good_server(&fixture),
                Reply::Exchanges(vec![
                    kept_identity(INSTANCE),
                    response("200 OK", &instance_operation()),
                ]),
            ),
            Script::Tls(
                good_server(&fixture),
                Reply::Unanswered(vec![kept_identity(INSTANCE)]),
            ),
        ],
    );
    let error = decided.result.unwrap_err();
    assert_eq!(error, RemoteError::WriteFailed(ReadFailure::IdleWait));
    assert!(error.is_unknown());
    // The server read the whole `POST`.
    assert_eq!(decided.seen[1].requests.len(), 2);
    assert!(decided.seen[1].requests[1].ends_with(b",\"expected_revision\":7}"));
}

// Mutant: a session of the first connection resumed on the second (its
// server certificate then not shown afresh). The server offers tickets on
// both connections, from one session cache.
#[test]
fn no_session_is_resumed_on_the_second_connection() {
    let fixture = fixture();
    let config = ticket_server(&fixture);
    let decided = decide_with(
        &good_approve(),
        WAITS,
        vec![
            Script::Tls(
                config.clone(),
                Reply::Exchanges(vec![
                    kept_identity(INSTANCE),
                    response("200 OK", &instance_operation()),
                ]),
            ),
            Script::Tls(
                config,
                Reply::Exchanges(vec![
                    kept_identity(INSTANCE),
                    response("200 OK", &applied("op_instance_1", &toggled_policy())),
                ]),
            ),
        ],
    );
    decided.result.unwrap();
    assert_eq!(decided.seen.len(), 2);
    for seen in &decided.seen {
        assert!(seen.handshake && !seen.resumed);
    }
}
