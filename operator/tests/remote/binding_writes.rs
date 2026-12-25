//! The principal binding writes (`skyoauth_operator::remote::write_binding`,
//! S10b-8) against `exchange`'s in-process TLS servers, one connection
//! each:
//!
//! - the instance read, then `POST /admin/v1/tenants/{tenant}/bindings` (a
//!   create) with the `--body` file as given,
//!   `PATCH /admin/v1/tenants/{tenant}/bindings/{binding}` (an update) with
//!   the file and `"expected_revision":R` appended, the same `PATCH` (a
//!   disable) with `{"status":"disabled","expected_revision":R}` and
//!   `DELETE .../bindings/{binding}` (a delete) with
//!   `{"expected_revision":R}`, each with `"acknowledge_widening":true`
//!   for the flag, `Connection: close`, the connection ended with
//!   `close_notify`;
//! - the binding the write applied, or (only with the flag) the pending
//!   operation of the write's kind;
//! - a 202 to the disable, any 2xx to a create or a delete sent without
//!   the flag, whole or failed after its status line: exit 5 of that
//!   contradiction;
//! - a body the service refuses still sent, its 400 exit 1, any 2xx to it
//!   exit 5 of that contradiction;
//! - another instance sends no write; after the write was sent, an error
//!   of the catalogue is exit 1, `server_error` or a cut-off exit 5.
//!
//! The answers are built here, each a binding the service can store (a
//! `generic_production` binding holds its required `sub`), but for the
//! pending create, the service's own (`tests/fixtures/admin_bodies.v1.json`,
//! `operation_principal_binding_create`: its plan's stored trust source and
//! workload principal complete); a plan with those rows cut short, of
//! another tenant or naming a service principal is never taken. Each test
//! names, in a comment, the mutants it kills.

use std::time::{Duration, Instant};

use skyoauth_operator::remote::{
    BINDING_CREATE_KIND, BINDING_DELETE_KIND, BINDING_UPDATE_KIND, BindingVerb, BindingWrite,
    Endpoint, ExpectedRevision, InstanceId, PathValue, ReadFailure, Remote, RemoteError,
    ServerName, Step, Waits, Written, write_binding,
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

/// The tenant `ten_a`'s bindings.
const BINDINGS: &str = "/admin/v1/tenants/ten_a/bindings";

/// A create's file: its policy's claims unsorted.
const CREATE_FILE: &str = r#"{"name":"deploy-main","trust_source_id":"tsrc_1","profile":"generic_production","claim_match_policy":{"sub":"repo:o/r","aud":"x"},"workload_principal_id":"wld_1","status":"enabled"}"#;

/// An update's file: the full replace, enabling.
const UPDATE_FILE: &str = r#"{"name":"deploy-2","profile":"generic_production","claim_match_policy":{"sub":"s2"},"status":"enabled"}"#;

/// The policy [`CREATE_FILE`] sends, as the service stores it.
const POLICY: &str = r#"{"aud":"x","sub":"repo:o/r"}"#;

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

fn id(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

/// The create of [`CREATE_FILE`] in `ten_a`.
fn create(acknowledge_widening: bool) -> BindingWrite {
    BindingWrite::create(id("ten_a"), CREATE_FILE.as_bytes(), acknowledge_widening).unwrap()
}

/// The update of `bnd_1` of `ten_a` at 3 to [`UPDATE_FILE`].
fn update(acknowledge_widening: bool) -> BindingWrite {
    BindingWrite::update(
        id("ten_a"),
        id("bnd_1"),
        UPDATE_FILE.as_bytes(),
        revision("3"),
        acknowledge_widening,
    )
    .unwrap()
}

/// The disable of `bnd_1` of `ten_a` at 3.
fn disable() -> BindingWrite {
    BindingWrite::disable(id("ten_a"), id("bnd_1"), revision("3"))
}

/// The delete of `bnd_1` of `ten_a` at 3.
fn delete(acknowledge_widening: bool) -> BindingWrite {
    BindingWrite::delete(
        id("ten_a"),
        id("bnd_1"),
        revision("3"),
        acknowledge_widening,
    )
}

/// A `generic_production` binding of `ten_a`.
fn binding(id: &str, name: &str, status: &str, policy: &str, revision: u32) -> String {
    format!(
        r#"{{"id":"{id}","tenant_id":"ten_a","name":"{name}","trust_source_id":"tsrc_1","profile":"generic_production","claim_match_policy":{policy},"workload_principal_id":"wld_1","status":"{status}","revision":{revision}}}"#
    )
}

fn applied(object: &str) -> String {
    format!(r#"{{"result":"applied","object":{object}}}"#)
}

/// A pending operation of `ten_a` of `kind` at `expected_revision`, its
/// plan `plan` (no control character).
fn operation(kind: &str, expected_revision: u32, plan: &str) -> String {
    let plan = plan.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "{{\"result\":\"pending\",\"operation\":{{\"id\":\"op_1\",\"tenant_id\":\"ten_a\",\
         \"actor_id\":\"adm_1\",\"kind\":\"{kind}\",\
         \"request_digest\":\"KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI\",\
         \"expected_revision\":{expected_revision},\"expires_at\":1790086400123456,\
         \"plan\":\"{plan}\",\"outcome\":\"pending\",\"revision\":1}}}}"
    )
}

/// The service's own pending create of [`CREATE_FILE`]'s values: the
/// shared fixture's (`tests/fixtures/admin_bodies.v1.json`,
/// `operation_principal_binding_create`, its serializer's text), its plan
/// with the stored trust source and workload principal complete.
fn shared_create() -> String {
    shared_body("operation_principal_binding_create")
}

/// The plan of [`shared_create`], its canonical text.
fn create_plan() -> String {
    let operation: serde_json::Value = serde_json::from_str(&shared_create()).unwrap();
    operation["plan"].as_str().unwrap().to_owned()
}

/// A create's plan with its stored rows cut to their ids and revisions:
/// one the service never writes and cannot approve.
const ABBREVIATED_CREATE_PLAN: &str = r#"{"binding_id":"bnd_9","claim_match_policy":{"aud":"x","sub":"repo:o/r"},"name":"deploy-main","profile":"generic_production","requester_credential_id":"crd_1","status":"enabled","trust_source":{"id":"tsrc_1","revision":4},"trust_source_id":"tsrc_1","workload_principal":{"id":"wld_1","revision":1},"workload_principal_id":"wld_1"}"#;

/// The plan of [`UPDATE_FILE`]'s pending update of `bnd_1`.
const UPDATE_PLAN: &str = r#"{"binding_id":"bnd_1","changed":["claim_match_policy","name"],"claim_match_policy":{"sub":"s2"},"name":"deploy-2","prior":{"claim_match_policy":{"aud":"x","sub":"repo:o/r"},"name":"deploy-main"},"profile":"generic_production","requester_credential_id":"crd_1","status":"enabled"}"#;

/// The plan of the pending delete of `bnd_1` at revision 3.
const DELETE_PLAN: &str = r#"{"binding":{"claim_match_policy":{"aud":"x","sub":"repo:o/r"},"id":"bnd_1","name":"deploy-main","profile":"generic_production","revision":3,"status":"disabled","tenant_id":"ten_a","trust_source_id":"tsrc_1","workload_principal_id":"wld_1"},"binding_id":"bnd_1","requester_credential_id":"crd_1"}"#;

struct Wrote {
    result: Result<Written, RemoteError>,
    steps: Vec<Step>,
    seen: Seen,
    host: String,
}

/// Runs `write` for [`INSTANCE`] against a server answering the instance
/// read of `served`, then `answer`. No error shows the endpoint, an
/// instance ID, the tenant, the binding or a value sent.
fn write_to(write: &BindingWrite, served: &str, answer: Vec<u8>) -> Wrote {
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
    let result = write_binding(&remote, write, &mut |step| steps.push(step));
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
            "bnd_",
            "tsrc_",
            "wld_",
            "deploy",
            "repo:",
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

fn write_answered(write: &BindingWrite, answer: Vec<u8>) -> Wrote {
    write_to(write, INSTANCE, answer)
}

/// Every write that the service applies, with its verb, method, target,
/// body sent, and the status and object of its applied answer.
fn applied_writes() -> Vec<(
    BindingWrite,
    BindingVerb,
    &'static str,
    String,
    String,
    u16,
    String,
)> {
    let one = format!("{BINDINGS}/bnd_1");
    let open = |file: &str| file[..file.len() - 1].to_owned();
    let disabled = binding("bnd_1", "deploy-main", "disabled", POLICY, 4);
    vec![
        (
            create(true),
            BindingVerb::Create,
            "POST",
            BINDINGS.to_owned(),
            format!("{},\"acknowledge_widening\":true}}", open(CREATE_FILE)),
            201,
            binding("bnd_9", "deploy-main", "enabled", POLICY, 1),
        ),
        (
            update(true),
            BindingVerb::Update,
            "PATCH",
            one.clone(),
            format!(
                "{},\"expected_revision\":3,\"acknowledge_widening\":true}}",
                open(UPDATE_FILE)
            ),
            200,
            binding("bnd_1", "deploy-2", "enabled", r#"{"sub":"s2"}"#, 4),
        ),
        (
            disable(),
            BindingVerb::Disable,
            "PATCH",
            one.clone(),
            r#"{"status":"disabled","expected_revision":3}"#.to_owned(),
            200,
            disabled,
        ),
        (
            delete(true),
            BindingVerb::Delete,
            "DELETE",
            one,
            r#"{"expected_revision":3,"acknowledge_widening":true}"#.to_owned(),
            200,
            binding("bnd_1", "deploy-main", "disabled", POLICY, 3),
        ),
    ]
}

fn status_line(status: u16) -> &'static str {
    match status {
        200 => "200 OK",
        201 => "201 Created",
        _ => "202 Accepted",
    }
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);

// Mutants: a create not a `POST` of the tenant's bindings, its body not the
// file as given with the acknowledgement; an update not a `PATCH` of its
// binding with the file, the revision and the acknowledgement; a disable
// not a `PATCH` with the status and revision alone; a delete not a
// `DELETE` of the revision and the acknowledgement; the tenant or the
// binding left out of the path; the write sent before the instance read,
// on another connection, or without `Connection: close`; no
// `close_notify` after the answer; an applied answer of the write's
// binding refused.
#[test]
fn each_write_is_sent_after_the_instance_read_on_one_connection() {
    for (write, verb, method, target, body, status, object) in applied_writes() {
        assert_eq!(write.verb(), verb);
        assert!(!write.sends_unaccepted_body());
        let wrote = write_answered(&write, response(status_line(status), &applied(&object)));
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
        let Ok(Written::Applied(applied)) = wrote.result else {
            panic!("{body}: not applied");
        };
        assert_eq!(applied.members().len(), 9);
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

// Mutants: an applied answer of another tenant, binding, name, policy,
// status or revision taken; a pending answer to a write sent with the flag
// refused, or one of another kind, revision or plan taken.
#[test]
fn an_answer_is_the_binding_or_the_operation_of_the_write() {
    for (write, verb, _, _, _, status, object) in applied_writes() {
        let mut others = vec![
            object.replace("ten_a", "ten_b"),
            object.replace(r#""revision":"#, r#""revision":1"#),
        ];
        // A create's id is the service's own.
        if verb != BindingVerb::Create {
            others.push(object.replace(r#""id":"bnd_"#, r#""id":"bnd_7"#));
        }
        for other in others {
            let wrote = write_answered(&write, response(status_line(status), &applied(&other)));
            assert_eq!(wrote.result.unwrap_err(), SHAPE, "{other}");
            assert_eq!(wrote.seen.requests.len(), 2);
        }
    }
    let other_name = binding("bnd_9", "deploy-mai", "enabled", POLICY, 1);
    let wrote = write_answered(
        &create(true),
        response("201 Created", &applied(&other_name)),
    );
    assert_eq!(wrote.result.unwrap_err(), SHAPE);
    // Each plan with a value of another write: a create's name, an update's
    // policy, a delete's binding at another revision.
    for (write, kind, expected, plan, (from, to)) in [
        (
            create(true),
            BINDING_CREATE_KIND,
            0,
            create_plan(),
            ("deploy-main", "deploy-maim"),
        ),
        (
            update(true),
            BINDING_UPDATE_KIND,
            3,
            UPDATE_PLAN.to_owned(),
            (r#""sub":"s2""#, r#""sub":"s3""#),
        ),
        (
            delete(true),
            BINDING_DELETE_KIND,
            3,
            DELETE_PLAN.to_owned(),
            (r#""revision":3"#, r#""revision":2"#),
        ),
    ] {
        let plan = plan.as_str();
        let wrote = write_answered(
            &write,
            response("202 Accepted", &operation(kind, expected, plan)),
        );
        assert!(
            matches!(wrote.result, Ok(Written::Pending(_))),
            "{kind}: {:?}",
            wrote.result
        );
        for answer in [
            operation(kind, expected + 1, plan),
            operation(
                BINDING_UPDATE_KIND.replace("update", "x").as_str(),
                expected,
                plan,
            ),
            operation(kind, expected, &plan.replace(from, to)),
        ] {
            let wrote = write_answered(&write, response("202 Accepted", &answer));
            assert_eq!(wrote.result.unwrap_err(), SHAPE, "{answer}");
        }
    }
    // The service's own pending create, byte for byte, is the create's; its
    // plan with the stored rows cut short, or naming a service principal or
    // a row of another tenant, is a plan the service never writes.
    let shared = format!(r#"{{"result":"pending","operation":{}}}"#, shared_create());
    let wrote = write_answered(&create(true), response("202 Accepted", &shared));
    assert!(
        matches!(wrote.result, Ok(Written::Pending(_))),
        "{:?}",
        wrote.result
    );
    let plan = create_plan();
    for plan in [
        ABBREVIATED_CREATE_PLAN.to_owned(),
        plan.replace(r#""kind":"workload""#, r#""kind":"service""#),
        plan.replace(
            r#""tenant_id":"ten_a"},"workload_principal_id""#,
            r#""tenant_id":"ten_b"},"workload_principal_id""#,
        ),
        plan.replace(
            r#""tenant_id":"ten_a","token_review_endpoint""#,
            r#""tenant_id":"ten_b","token_review_endpoint""#,
        ),
    ] {
        let answer = operation(BINDING_CREATE_KIND, 0, &plan);
        let wrote = write_answered(&create(true), response("202 Accepted", &answer));
        assert_eq!(wrote.result.unwrap_err(), SHAPE, "{answer}");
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

// Mutants: a 2xx to a create or a delete sent without the flag, or a 202 to
// an update sent without it, taken (whole or failed after its status line);
// a 202 to a disable taken; a cut-off before the status's digits taken for
// a contradiction.
#[test]
fn a_status_the_service_never_answers_contradicts_it() {
    let unacknowledged = RemoteError::WriteFailed(ReadFailure::Unacknowledged);
    let never_pending = RemoteError::WriteFailed(ReadFailure::NeverPending);
    let cut_off = RemoteError::WriteFailed(ReadFailure::CutOff);
    let object = binding("bnd_1", "deploy-main", "disabled", POLICY, 3);
    let queued = operation(BINDING_DELETE_KIND, 3, DELETE_PLAN);
    for (write, status, answer, outcome) in [
        (
            create(false),
            "201 Created",
            applied(&object),
            unacknowledged,
        ),
        (delete(false), "200 OK", applied(&object), unacknowledged),
        (
            create(false),
            "202 Accepted",
            queued.clone(),
            unacknowledged,
        ),
        (
            update(false),
            "202 Accepted",
            queued.clone(),
            unacknowledged,
        ),
        (disable(), "202 Accepted", queued.clone(), never_pending),
    ] {
        let wrote = write_answered(&write, response(status, &answer));
        assert_eq!(wrote.result.unwrap_err(), outcome, "{status}");
        for cut in failed_after(status, &answer) {
            let wrote = write_answered(&write, cut);
            assert_eq!(wrote.result.unwrap_err(), outcome, "{status}");
        }
        // Cut before the status's first digit, nothing is contradicted; cut
        // after it, a `2` contradicts a write the service refuses whatever
        // its 2xx, and only the whole `202` a disable.
        let whole = response(status, &answer);
        for at in [9, 10, 11] {
            let wrote = write_answered(&write, whole[..at].to_vec());
            let expected = if at > 9 && outcome == unacknowledged {
                outcome
            } else {
                cut_off
            };
            assert_eq!(wrote.result.unwrap_err(), expected, "{at}");
        }
    }
}

// Mutants: a body the service refuses (a name with a space, a profile it
// does not know, a required claim missing, a member more) not sent as
// given (or not sent); its 400 not exit 1; a 2xx to it, whole or failed
// after its status line, taken as applied, or as another failure.
#[test]
fn a_success_to_a_body_the_service_refuses_is_exit_5() {
    let unaccepted = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);
    let refused = response("400 Bad Request", r#"{"error":"invalid_request"}"#);
    let object = binding("bnd_9", "deploy-main", "enabled", POLICY, 1);
    for file in [
        CREATE_FILE.replace("deploy-main", "deploy main"),
        CREATE_FILE.replace("generic_production", "other_profile"),
        CREATE_FILE.replace(r#""sub":"repo:o/r","#, ""),
        CREATE_FILE.replace(r#""status":"enabled""#, r#""status":"enabled","x":1"#),
    ] {
        let write = BindingWrite::create(id("ten_a"), file.as_bytes(), true).unwrap();
        assert!(write.sends_unaccepted_body(), "{file}");
        let wrote = write_answered(&write, refused.clone());
        assert_eq!(
            wrote.result.unwrap_err(),
            RemoteError::Refused("invalid_request")
        );
        let sent = format!(
            "{},\"acknowledge_widening\":true}}",
            &file[..file.len() - 1]
        );
        assert!(wrote.seen.requests[1].ends_with(sent.as_bytes()), "{file}");
        let answer = applied(&object);
        let mut answers = vec![
            response("201 Created", &answer),
            response("202 Accepted", &answer),
        ];
        answers.extend(failed_after("201 Created", &answer));
        for answer in answers {
            let wrote = write_answered(&write, answer);
            assert_eq!(wrote.result.unwrap_err(), unaccepted, "{file}");
            assert!(unaccepted.is_unknown());
        }
    }
}

// Mutants: the 1-vs-5 mapping of a binding write's answers inverted or
// merged (the service's `conflict`, `stale_revision`, `not_found`,
// `tenant_disabled` and `widening_not_acknowledged` included); the write
// sent after an instance read of another instance.
#[test]
fn each_answer_to_a_binding_write_has_its_exit() {
    let error = |status: &str, code: &str| response(status, &format!("{{\"error\":\"{code}\"}}"));
    for (write, _, _, _, _, status, object) in applied_writes() {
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
                error("422 Unprocessable Entity", "widening_not_acknowledged"),
                RemoteError::Refused("widening_not_acknowledged"),
            ),
            (
                error("404 Not Found", "not_found"),
                RemoteError::Refused("not_found"),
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
        let answer = response(status_line(status), &applied(&object));
        let wrote = write_to(&write, OTHER_INSTANCE, answer);
        assert!(!wrote.result.unwrap_err().is_unknown());
        assert_eq!(wrote.seen.requests.len(), 1);
    }
}
