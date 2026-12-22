//! The role binding writes (`skyoauth_operator::remote::write_role`, S9b
//! PR 5b) against `exchange`'s in-process TLS servers, one connection each:
//!
//! - the instance read, then `POST /admin/v1/operator-roles` (a create) or
//!   `PATCH /admin/v1/operator-roles/{binding}` (an enable, a disable) with
//!   exactly the client's body and `Connection: close`, the connection
//!   ended with `close_notify`;
//! - the binding the write applied, and the service's pending instance
//!   operation of a create or an enable, its plan the service's five
//!   members of what was sent;
//! - a 2xx to a create or an enable without the acknowledgement, or a 202
//!   to a disable, whole or failed after its status line, exit 5 of that
//!   contradiction;
//! - another instance sends no write; after the write was sent, an error
//!   of the catalogue is exit 1, `server_error` or a cut-off exit 5.
//!
//! The service's own bindings (`tests/fixtures/admin_bodies.v1.json`,
//! `role_binding_instance`, `role_binding_tenant`) and its pending create
//! and enable (`operation_binding_create`, `operation_binding_enable`) are
//! the serializer's bytes; the other answers are built here. Each test
//! names, in a comment, the mutants it kills.

use std::time::{Duration, Instant};

use skyoauth_operator::remote::{
    Endpoint, ExpectedRevision, InstanceId, OperatorRole, PathValue, ReadFailure, Remote,
    RemoteError, RoleWrite, ServerName, Step, Waits, Written, write_role,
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

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

fn id(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

/// The create of the fixture's pending create: `adm_1` as the instance's
/// `security_admin`.
fn create(acknowledge_widening: bool) -> RoleWrite {
    RoleWrite::create(
        id("adm_1"),
        OperatorRole::SecurityAdmin,
        None,
        acknowledge_widening,
    )
}

struct Wrote {
    result: Result<Written, RemoteError>,
    steps: Vec<Step>,
    seen: Seen,
    host: String,
}

/// Runs `write` for [`INSTANCE`] against a server answering the instance
/// read of `served`, then `answer`. No error shows the endpoint or an
/// instance ID.
fn write_to(write: &RoleWrite, served: &str, answer: Vec<u8>) -> Wrote {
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
    let result = write_role(&remote, write, &mut |step| steps.push(step));
    assert!(start.elapsed() < TEST_WAIT);
    let seen = server.seen();
    if let Err(err) = &result {
        let shown = format!("{err} {err:?} {write:?}");
        for needle in [host.as_str(), "127.0.0.1", INSTANCE, OTHER_INSTANCE] {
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

fn write_answered(write: &RoleWrite, answer: Vec<u8>) -> Wrote {
    write_to(write, INSTANCE, answer)
}

fn instance_read(host: &str) -> Vec<u8> {
    format!(
        "GET /admin/v1/instance-identity HTTP/1.1\r\nHost: {host}\r\nAccept: \
         application/json\r\n\r\n"
    )
    .into_bytes()
}

/// The write `method` of `target` with `body`, the connection's last.
fn sent(host: &str, method: &str, target: &str, body: &str) -> Vec<u8> {
    format!(
        "{method} {target} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// A binding of `adm_1` as the service writes it, `tenant` a JSON value.
fn binding(id: &str, role: &str, tenant: &str, status: &str, revision: i64) -> String {
    format!(
        r#"{{"id":"{id}","admin_id":"adm_1","role":"{role}","tenant_id":{tenant},"status":"{status}","revision":{revision}}}"#
    )
}

fn applied(object: &str) -> String {
    format!(r#"{{"result":"applied","object":{object}}}"#)
}

fn pending(operation: &str) -> String {
    format!(r#"{{"result":"pending","operation":{operation}}}"#)
}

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
const NEVER_PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);

// Mutants: a create not a `POST` of the bindings, its body not the flags'
// (the scope dropped, `null` not sent for the instance's, the
// acknowledgement dropped or always added); an enable or a disable not a
// `PATCH` of `--binding`; the write sent before the instance read, on
// another connection, or without `Connection: close`; no `close_notify`
// after the answer.
#[test]
fn each_write_is_sent_after_the_instance_read_on_one_connection() {
    for (write, method, target, body, answer) in [
        (
            create(true),
            "POST",
            "/admin/v1/operator-roles",
            r#"{"admin_id":"adm_1","role":"security_admin","tenant_id":null,"acknowledge_widening":true}"#,
            // The service's own instance binding: `arb_1`, enabled at 1.
            response(
                "201 Created",
                &applied(&shared_body("role_binding_instance")),
            ),
        ),
        (
            RoleWrite::create(id("adm_1"), OperatorRole::Auditor, Some(id("ten_a")), true),
            "POST",
            "/admin/v1/operator-roles",
            r#"{"admin_id":"adm_1","role":"auditor","tenant_id":"ten_a","acknowledge_widening":true}"#,
            response(
                "201 Created",
                &applied(&binding("arb_9", "auditor", r#""ten_a""#, "enabled", 1)),
            ),
        ),
        (
            RoleWrite::enable(id("arb_2"), revision("4"), true),
            "PATCH",
            "/admin/v1/operator-roles/arb_2",
            r#"{"status":"enabled","expected_revision":4,"acknowledge_widening":true}"#,
            response(
                "200 OK",
                &applied(&binding("arb_2", "trust_admin", r#""ten_a""#, "enabled", 5)),
            ),
        ),
        (
            RoleWrite::disable(id("arb_2"), revision("3")),
            "PATCH",
            "/admin/v1/operator-roles/arb_2",
            r#"{"status":"disabled","expected_revision":3}"#,
            // The service's own tenant binding: `arb_2`, disabled at 4.
            response("200 OK", &applied(&shared_body("role_binding_tenant"))),
        ),
    ] {
        let wrote = write_answered(&write, answer);
        let host = wrote.host.as_str();
        let status = if method == "POST" { 201 } else { 200 };
        assert_eq!(wrote.steps, steps(status), "{body}");
        let Ok(Written::Applied(object)) = wrote.result else {
            panic!("{body}: not applied");
        };
        assert_eq!(object.members().len(), 6);
        assert_eq!(
            wrote.seen.requests,
            [instance_read(host), sent(host, method, target, body)],
            "{body}"
        );
        assert!(wrote.seen.close_notify, "{body}");
    }
}

// Mutants: the service's own pending create or enable not taken (its plan
// read in another form, its null scope taken for a string); a pending
// answer to another write taken; the applied create's operator, role or
// scope not compared with those sent.
#[test]
fn the_services_pending_create_and_enable_are_taken() {
    let queued = pending(&shared_body("operation_binding_create"));
    let wrote = write_answered(&create(true), response("202 Accepted", &queued));
    assert_eq!(wrote.steps, steps(202));
    let Ok(Written::Pending(operation)) = wrote.result else {
        panic!("not pending");
    };
    assert_eq!(operation.members().len(), 10);
    // Another operator, role or scope sent: not this operation.
    for other in [
        RoleWrite::create(id("adm_2"), OperatorRole::SecurityAdmin, None, true),
        RoleWrite::create(id("adm_1"), OperatorRole::Auditor, None, true),
        RoleWrite::create(
            id("adm_1"),
            OperatorRole::SecurityAdmin,
            Some(id("ten_a")),
            true,
        ),
    ] {
        let wrote = write_answered(&other, response("202 Accepted", &queued));
        assert_eq!(wrote.result.unwrap_err(), SHAPE);
        let wrote = write_answered(
            &other,
            response(
                "201 Created",
                &applied(&shared_body("role_binding_instance")),
            ),
        );
        assert_eq!(wrote.result.unwrap_err(), SHAPE);
    }
    let enabled = pending(&shared_body("operation_binding_enable"));
    let enable = RoleWrite::enable(id("arb_2"), revision("4"), true);
    let wrote = write_answered(&enable, response("202 Accepted", &enabled));
    assert!(matches!(wrote.result, Ok(Written::Pending(_))));
    for other in [
        RoleWrite::enable(id("arb_1"), revision("4"), true),
        RoleWrite::enable(id("arb_2"), revision("3"), true),
    ] {
        let wrote = write_answered(&other, response("202 Accepted", &enabled));
        assert_eq!(wrote.result.unwrap_err(), SHAPE);
    }
    // Each kind's operation is not the other write's.
    let wrote = write_answered(&create(true), response("202 Accepted", &enabled));
    assert_eq!(wrote.result.unwrap_err(), SHAPE);
    let wrote = write_answered(&enable, response("202 Accepted", &queued));
    assert_eq!(wrote.result.unwrap_err(), SHAPE);
    for object in [
        binding("arb_9", "security_admin", "null", "disabled", 1),
        binding("arb_9", "security_admin", "null", "enabled", 2),
        binding("arb_9", "security_admin", r#""ten_a""#, "enabled", 1),
        // An egress allowlist entry is not a binding.
        shared_body("egress_entry"),
    ] {
        let wrote = write_answered(&create(true), response("201 Created", &applied(&object)));
        assert_eq!(wrote.result.unwrap_err(), SHAPE, "{object}");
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

// Mutants: a 2xx, whole or failed after its status line, to a create or an
// enable without the acknowledgement not taken for the contradiction; a
// 202 to a disable not taken for its own; either taken for an
// acknowledged write; a cut-off before the status's digits taken for it.
#[test]
fn a_2xx_to_an_unacknowledged_widening_or_a_202_to_a_disable_contradicts_the_service() {
    let tenant = RoleWrite::create(
        id("adm_1"),
        OperatorRole::TrustAdmin,
        Some(id("ten_a")),
        false,
    );
    let enable = RoleWrite::enable(id("arb_2"), revision("4"), false);
    for write in [create(false), tenant, enable] {
        for (status, body) in [
            (
                "201 Created",
                applied(&shared_body("role_binding_instance")),
            ),
            (
                "200 OK",
                applied(&binding("arb_2", "trust_admin", r#""ten_a""#, "enabled", 5)),
            ),
            (
                "202 Accepted",
                pending(&shared_body("operation_binding_create")),
            ),
        ] {
            let wrote = write_answered(&write, response(status, &body));
            assert_eq!(wrote.result.unwrap_err(), UNACKNOWLEDGED, "{status}");
            for answer in failed_after(status, &body) {
                let wrote = write_answered(&write, answer);
                assert_eq!(wrote.result.unwrap_err(), UNACKNOWLEDGED, "{status}");
            }
        }
    }
    let disable = RoleWrite::disable(id("arb_2"), revision("3"));
    let queued = pending(&shared_body("operation_binding_enable"));
    let wrote = write_answered(&disable, response("202 Accepted", &queued));
    assert_eq!(wrote.result.unwrap_err(), NEVER_PENDING);
    for answer in failed_after("202 Accepted", &queued) {
        let wrote = write_answered(&disable, answer);
        assert_eq!(wrote.result.unwrap_err(), NEVER_PENDING);
    }
    let cut_off = RemoteError::WriteFailed(ReadFailure::CutOff);
    let refused = response(
        "422 Unprocessable Entity",
        r#"{"error":"widening_not_acknowledged"}"#,
    );
    for at in [9, 10, 13] {
        let wrote = write_answered(&create(false), refused[..at].to_vec());
        assert_eq!(wrote.result.unwrap_err(), cut_off, "{at}");
    }
    let wrote = write_answered(&create(false), refused);
    assert_eq!(
        wrote.result.unwrap_err(),
        RemoteError::Refused("widening_not_acknowledged")
    );
    let [cut, _] = failed_after(
        "201 Created",
        &applied(&shared_body("role_binding_instance")),
    );
    assert_eq!(
        write_answered(&create(true), cut).result.unwrap_err(),
        cut_off
    );
    let [cut, _] = failed_after("200 OK", &applied(&shared_body("role_binding_tenant")));
    assert_eq!(write_answered(&disable, cut).result.unwrap_err(), cut_off);
}

// Mutants: the 1-vs-5 mapping of a write's answers inverted or merged; the
// write sent after an instance read of another instance. Each answer is one
// the service can give to the write it answers: a `stale_revision` and a
// `tenant_disabled` to the enable of a tenant binding (a create has no
// revision, and the instance `security_admin` create reads no tenant), an
// `invalid_request` to the create of a role in a scope it does not take.
#[test]
fn each_answer_to_a_role_binding_write_has_its_exit() {
    let error = |status: &str, code: &str| response(status, &format!("{{\"error\":\"{code}\"}}"));
    let create = create(true);
    let enable = RoleWrite::enable(id("arb_2"), revision("4"), true);
    let unscoped = RoleWrite::create(id("adm_1"), OperatorRole::TrustAdmin, None, true);
    for (write, answer, outcome) in [
        (
            &create,
            error("409 Conflict", "conflict"),
            RemoteError::Refused("conflict"),
        ),
        (
            &enable,
            error("409 Conflict", "stale_revision"),
            RemoteError::Refused("stale_revision"),
        ),
        (
            &enable,
            error("409 Conflict", "tenant_disabled"),
            RemoteError::Refused("tenant_disabled"),
        ),
        (
            &create,
            error("404 Not Found", "not_found"),
            RemoteError::Refused("not_found"),
        ),
        (
            &unscoped,
            error("400 Bad Request", "invalid_request"),
            RemoteError::Refused("invalid_request"),
        ),
        (
            &create,
            error("500 Internal Server Error", "server_error"),
            RemoteError::WriteAnswered("server_error"),
        ),
    ] {
        let wrote = write_answered(write, answer);
        let error = wrote.result.unwrap_err();
        assert_eq!(error, outcome);
        assert_eq!(error.is_unknown(), !error.is_refusal(), "{outcome:?}");
        assert_eq!(wrote.seen.requests.len(), 2);
    }
    let wrote = write_to(
        &create,
        OTHER_INSTANCE,
        response(
            "201 Created",
            &applied(&shared_body("role_binding_instance")),
        ),
    );
    assert!(!wrote.result.unwrap_err().is_unknown());
    assert_eq!(wrote.seen.requests.len(), 1);
}
