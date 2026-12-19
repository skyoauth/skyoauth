//! The operator and credential narrowings
//! (`skyoauth_operator::remote::write_operator`, S9b PR 5c) against
//! `exchange`'s in-process TLS servers, one connection each (two with the
//! re-read):
//!
//! - the instance read, then `PATCH /admin/v1/operators/{admin}` (an
//!   operator disable) or `PATCH .../operators/{admin}/credentials/
//!   {credential}` (a revocation) with exactly `{"status":"disabled"}` and
//!   `Connection: close`, the connection ended with `close_notify`;
//! - the operator disabled, or the credential revoked, of the IDs sent;
//! - a 202, whole or failed after its status line, exit 5 of that
//!   contradiction: neither write is ever gated;
//! - another instance sends no write; after the write was sent, an error
//!   of the catalogue is exit 1, `server_error` or a cut-off exit 5;
//! - after a `stale_revision`, the re-read (`reread_operator`): a `GET` of
//!   the row on a second connection, never a second `PATCH`.
//!
//! The service's own disabled operator and revoked credential
//! (`tests/fixtures/admin_bodies.v1.json`, `operator_disabled`,
//! `credential`) are the serializer's bytes; the other answers are built
//! here. Each test names, in a comment, the mutants it kills.

use std::time::{Duration, Instant};

use skyoauth_operator::remote::{
    Endpoint, InstanceId, OperatorWrite, PathValue, ReadFailure, Remote, RemoteError, Reread,
    ServerName, Step, Waits, Written, reread_operator, write_operator,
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

fn id(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

/// The disable of the fixture's operator `adm_1`.
fn disable() -> OperatorWrite {
    OperatorWrite::disable(id("adm_1"))
}

/// The revocation of the fixture's credential `crd_1` of `adm_1`.
fn revoke() -> OperatorWrite {
    OperatorWrite::revoke(id("adm_1"), id("crd_1"))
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
fn write_to(write: &OperatorWrite, served: &str, answer: Vec<u8>) -> Wrote {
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
    let result = write_operator(&remote, write, &mut |step| steps.push(step));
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

fn write_answered(write: &OperatorWrite, answer: Vec<u8>) -> Wrote {
    write_to(write, INSTANCE, answer)
}

fn applied(object: &str) -> String {
    format!(r#"{{"result":"applied","object":{object}}}"#)
}

/// The fixture's disabled operator, as the disable answers it.
fn disabled() -> Vec<u8> {
    response("200 OK", &applied(&shared_body("operator_disabled")))
}

/// The fixture's revoked credential, as the revocation answers it.
fn revoked() -> Vec<u8> {
    response("200 OK", &applied(&shared_body("credential")))
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::UnacknowledgedPending);

// Mutants: either write not a `PATCH` of its row (the credential not under
// its operator, or dropped), its body not exactly `{"status":"disabled"}`;
// the write sent before the instance read, on another connection, or
// without `Connection: close`; no `close_notify` after the answer; the
// service's own answers not taken.
#[test]
fn each_narrowing_is_sent_after_the_instance_read_on_one_connection() {
    for (write, target, answer, members) in [
        (disable(), "/admin/v1/operators/adm_1", disabled(), 3),
        (
            revoke(),
            "/admin/v1/operators/adm_1/credentials/crd_1",
            revoked(),
            6,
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
                Step::Response(200),
            ],
            "{target}"
        );
        let Ok(Written::Applied(object)) = wrote.result else {
            panic!("{target}: not applied");
        };
        assert_eq!(object.members().len(), members);
        let body = r#"{"status":"disabled"}"#;
        let instance_read = format!(
            "GET /admin/v1/instance-identity HTTP/1.1\r\nHost: {host}\r\nAccept: \
             application/json\r\n\r\n"
        );
        let sent = format!(
            "PATCH {target} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n\
             {body}",
            body.len()
        );
        assert_eq!(
            wrote.seen.requests,
            [instance_read.into_bytes(), sent.into_bytes()],
            "{target}"
        );
        assert!(wrote.seen.close_notify, "{target}");
    }
}

// Mutants: an answer of another operator, another credential or another
// credential's operator taken; an enabled operator, or an unrevoked
// credential, taken; one write's row taken for the other's.
#[test]
fn an_answer_of_another_row_or_state_is_exit_5() {
    for (write, answer) in [
        (OperatorWrite::disable(id("adm_2")), disabled()),
        (
            disable(),
            response("200 OK", &applied(&shared_body("operator"))),
        ),
        (disable(), revoked()),
        (OperatorWrite::revoke(id("adm_1"), id("crd_2")), revoked()),
        (OperatorWrite::revoke(id("adm_2"), id("crd_1")), revoked()),
        (revoke(), disabled()),
        (
            revoke(),
            response(
                "200 OK",
                &applied(&shared_body("credential").replace(
                    r#""disabled","revoked_at":1790000000654321"#,
                    r#""enabled","revoked_at":null"#,
                )),
            ),
        ),
        (
            revoke(),
            response(
                "200 OK",
                &applied(&shared_body("credential").replace("1790000000654321", "null")),
            ),
        ),
        (
            disable(),
            response("201 Created", &applied(&shared_body("operator_disabled"))),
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

// Mutants: a 202 to either narrowing, whole or failed after its status
// line, not taken for the contradiction; a 200 that fails after its status
// line taken for it; a cut-off before the status's digits taken for it.
#[test]
fn a_202_to_a_narrowing_contradicts_the_service() {
    let queued = format!(
        r#"{{"result":"pending","operation":{}}}"#,
        shared_body("operation_binding_enable")
    );
    let cut_off = RemoteError::WriteFailed(ReadFailure::CutOff);
    for (write, applied) in [
        (disable(), applied(&shared_body("operator_disabled"))),
        (revoke(), applied(&shared_body("credential"))),
    ] {
        let wrote = write_answered(&write, response("202 Accepted", &queued));
        assert_eq!(wrote.result.unwrap_err(), PENDING, "{write:?}");
        for answer in failed_after("202 Accepted", &queued) {
            let wrote = write_answered(&write, answer);
            assert_eq!(wrote.result.unwrap_err(), PENDING, "{write:?}");
        }
        let [cut, _] = failed_after("200 OK", &applied);
        assert_eq!(write_answered(&write, cut).result.unwrap_err(), cut_off);
        let accepted = response("202 Accepted", &queued);
        for at in [9, 10, 11] {
            let wrote = write_answered(&write, accepted[..at].to_vec());
            assert_eq!(wrote.result.unwrap_err(), cut_off, "{at}");
        }
    }
}

// Mutants: the 1-vs-5 mapping of a narrowing's answers inverted or merged;
// the write sent after an instance read of another instance.
#[test]
fn each_answer_to_a_narrowing_has_its_exit() {
    let error = |status: &str, code: &str| response(status, &format!("{{\"error\":\"{code}\"}}"));
    for write in [disable(), revoke()] {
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
                error("403 Forbidden", "forbidden"),
                RemoteError::Refused("forbidden"),
            ),
            (
                error("401 Unauthorized", "unauthenticated"),
                RemoteError::Refused("unauthenticated"),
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
        let wrote = write_to(&write, OTHER_INSTANCE, disabled());
        assert!(!wrote.result.unwrap_err().is_unknown());
        assert_eq!(wrote.seen.requests.len(), 1);
    }
}

// Mutants: the re-read after a `stale_revision` sent on the write's
// connection, or as a second `PATCH`; not a `GET` of the write's own row;
// its instance read skipped; a refusal of the re-read taken for a row.
#[test]
fn a_reread_is_a_get_of_the_row_on_a_second_connection() {
    let stale = response("409 Conflict", r#"{"error":"stale_revision"}"#);
    let unauthenticated = response("401 Unauthorized", r#"{"error":"unauthenticated"}"#);
    for (write, row, path) in [
        (
            disable(),
            shared_body("operator_disabled"),
            "/admin/v1/operators/adm_1",
        ),
        (
            revoke(),
            shared_body("credential"),
            "/admin/v1/operators/adm_1/credentials/crd_1",
        ),
    ] {
        for (answer, read) in [
            (response("200 OK", &row), Ok(Reread::Narrowed)),
            (
                unauthenticated.clone(),
                Err(RemoteError::Refused("unauthenticated")),
            ),
        ] {
            let fixture = fixture();
            let tls = client(&fixture, "client_ed25519");
            let server = Server::start_each(vec![
                Script::Tls(
                    good_server(&fixture),
                    Reply::Exchanges(vec![kept_identity(INSTANCE), stale.clone()]),
                ),
                Script::Tls(
                    good_server(&fixture),
                    Reply::Exchanges(vec![kept_identity(INSTANCE), answer]),
                ),
            ]);
            let endpoint = Endpoint::parse(&server.endpoint()).unwrap();
            let server_name = ServerName::of_host(endpoint.host());
            let instance_id = InstanceId::parse(INSTANCE).unwrap();
            let remote = Remote {
                tls: &tls,
                endpoint: &endpoint,
                server_name: &server_name,
                instance_id: &instance_id,
                waits: WAITS,
            };
            let wrote = write_operator(&remote, &write, &mut |_| {});
            assert_eq!(wrote.unwrap_err(), RemoteError::Refused("stale_revision"));
            let reread = reread_operator(&remote, &write, &mut |_| {});
            assert_eq!(reread.map(|(_, state)| state), read);
            let seen = server.seen_each();
            assert_eq!(seen.len(), 2);
            assert_eq!(seen[0].requests.len(), 2);
            assert_eq!(seen[1].requests.len(), 2);
            let get = String::from_utf8(seen[1].requests[1].clone()).unwrap();
            assert!(
                get.starts_with(&format!("GET {path} HTTP/1.1\r\n")),
                "{get}"
            );
            let patches = seen
                .iter()
                .flat_map(|seen| &seen.requests)
                .filter(|request| request.starts_with(b"PATCH "))
                .count();
            assert_eq!(patches, 1);
        }
    }
}
