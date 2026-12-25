//! The checker identity writes (`skyoauth_operator::remote::write_checker`,
//! S10b-4) against `exchange`'s in-process TLS servers, one connection
//! each:
//!
//! - the instance read, then `POST
//!   /admin/v1/resource-servers/{rs}/checker-identities` (a create) with
//!   `{"public_key_der":K,"status":S}`, `PATCH .../{checker}` (an update)
//!   with `{"public_key_der":K|null,"status":S,"expected_revision":N}`,
//!   `POST .../{checker}/tenants` (a tenant add) with
//!   `{"tenant_id":T,"expected_revision":N}` or `DELETE
//!   .../{checker}/tenants/{tenant}` (a removal) with
//!   `{"expected_revision":N}`, `K` the `--public-key` file's DER as
//!   unpadded base64url, each with `Connection: close`, the connection
//!   ended with `close_notify`;
//! - the checker the write applied, of the `--resource-server`: a create's
//!   with the key's identity and algorithm, the status sent, no tenant and
//!   revision 1; an update's the `--checker` at the next revision with the
//!   status sent (and a rotation's key); a tenant write's holding the
//!   tenant (add) or not (removal);
//! - a 202, whole or failed after its status line, exit 5 of that
//!   contradiction: no checker write is ever gated;
//! - a key the service never takes still sent, its 400 exit 1, any 2xx to
//!   it exit 5 of that contradiction;
//! - another instance sends no write; after the write was sent, an error
//!   of the catalogue is exit 1, `server_error` or a cut-off exit 5.
//!
//! The service's own checkers (`tests/fixtures/admin_bodies.v1.json`,
//! `checker` and `checker_tenants`) are the serializer's bytes, of RFC
//! 8032's first Ed25519 test key and RFC 6979's P-256 key; the other
//! answers are built here. Each test names, in a comment, the mutants it
//! kills.

use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

use skyoauth_operator::remote::{
    CheckerWrite, Endpoint, ExpectedRevision, InstanceId, PathValue, PublicKey, ReadFailure,
    Remote, RemoteError, ServerName, Step, Waits, Written, read_public_key, write_checker,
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

/// RFC 8032's first Ed25519 test key as a DER `SubjectPublicKeyInfo`: the
/// `checker` fixture's key.
const ED25519: [u8; 44] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0xd7, 0x5a, 0x98, 0x01,
    0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3,
    0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

/// [`ED25519`] as the body sends it: canonical unpadded base64url.
const ED25519_TEXT: &str = "MCowBQYDK2VwAyEA11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

/// RFC 6979's P-256 key (appendix A.2.5) as the 91-byte
/// `SubjectPublicKeyInfo` the service takes: the `checker_tenants`
/// fixture's key.
const P256: [u8; 91] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x60, 0xfe, 0xd4, 0xba, 0x25,
    0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d, 0x68, 0xc0, 0x49, 0xb8, 0x92, 0x3b,
    0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2, 0x9f, 0xb6, 0x79, 0x03, 0xfe, 0x10, 0x08,
    0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56, 0x28, 0xbc, 0x64, 0xf2, 0xf1, 0xb2, 0x0c, 0x2d,
    0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46, 0x22, 0x99,
];

/// [`P256`] as the body sends it.
const P256_TEXT: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEYP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Z5A_4QCLi8maQa6elWKLxk8vGyDC1-n1F3o8KU1EYimQ";

/// The checkers of the fixture's resource server.
const CHECKERS: &str = "/admin/v1/resource-servers/rsrv_1/checker-identities";

/// A fresh directory under the system's temporary directory, removed when
/// dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "skyoauth-remote-checker-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The key of a `--public-key` file holding `der`.
fn key_of(der: &[u8]) -> PublicKey {
    let dir = TempDir::new();
    let path = dir.0.join("key");
    fs::write(&path, der).unwrap();
    read_public_key(&path).unwrap()
}

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

fn id(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn create() -> CheckerWrite {
    CheckerWrite::create(id("rsrv_1"), &key_of(&ED25519), true).unwrap()
}

/// The rotation of `chk_1` at 3 to [`P256`], disabled.
fn rotate() -> CheckerWrite {
    CheckerWrite::update(
        id("rsrv_1"),
        id("chk_1"),
        Some(&key_of(&P256)),
        false,
        revision("3"),
    )
    .unwrap()
}

/// The disable of `chk_1` at 3: an update that keeps its key.
fn disable() -> CheckerWrite {
    CheckerWrite::update(id("rsrv_1"), id("chk_1"), None, false, revision("3")).unwrap()
}

/// The add (`added`) or removal of `tenant` to or from `chk_1` at 3.
fn tenant(tenant: &str, added: bool) -> CheckerWrite {
    CheckerWrite::tenant(id("rsrv_1"), id("chk_1"), id(tenant), added, revision("3"))
}

struct Wrote {
    result: Result<Written, RemoteError>,
    steps: Vec<Step>,
    seen: Seen,
    host: String,
}

/// Runs `write` for [`INSTANCE`] against a server answering the instance
/// read of `served`, then `answer`. No error shows the endpoint, an
/// instance ID, the resource server, the checker, the tenant or the key.
fn write_to(write: &CheckerWrite, served: &str, answer: Vec<u8>) -> Wrote {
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
    let result = write_checker(&remote, write, &mut |step| steps.push(step));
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
            "chk_1",
            "ten_",
            ED25519_TEXT,
            P256_TEXT,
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

fn write_answered(write: &CheckerWrite, answer: Vec<u8>) -> Wrote {
    write_to(write, INSTANCE, answer)
}

fn applied(object: &str) -> String {
    format!(r#"{{"result":"applied","object":{object}}}"#)
}

/// The fixture's checker as a create answers it (revision 1).
fn created() -> Vec<u8> {
    response("201 Created", &applied(&shared_body("checker")))
}

/// The fixture's checker at revision 4: [`P256`]'s, disabled, its tenants
/// `ten_a` and `ten_b`.
fn at_4() -> Vec<u8> {
    response("200 OK", &applied(&shared_body("checker_tenants")))
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const NEVER_PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);

// Mutants: a create not a `POST` of the resource server's checkers, its
// body not the key and status; an update not a `PATCH` of its checker, its
// key not `null` when kept; a tenant add not a `POST` of the checker's
// tenants with the tenant in its body; a removal not a `DELETE` of the
// tenant's path with the revision alone; the write sent before the
// instance read, on another connection, or without `Connection: close`;
// no `close_notify` after the answer; the service's own answers not taken.
#[test]
fn each_write_is_sent_after_the_instance_read_on_one_connection() {
    let one = format!("{CHECKERS}/chk_1");
    let tenants = format!("{one}/tenants");
    let ten_c = format!("{tenants}/ten_c");
    for (write, method, target, body, answer, status) in [
        (
            create(),
            "POST",
            CHECKERS,
            format!(r#"{{"public_key_der":"{ED25519_TEXT}","status":"enabled"}}"#),
            created(),
            201,
        ),
        (
            rotate(),
            "PATCH",
            one.as_str(),
            format!(
                r#"{{"public_key_der":"{P256_TEXT}","status":"disabled","expected_revision":3}}"#
            ),
            at_4(),
            200,
        ),
        (
            disable(),
            "PATCH",
            one.as_str(),
            r#"{"public_key_der":null,"status":"disabled","expected_revision":3}"#.to_owned(),
            at_4(),
            200,
        ),
        (
            tenant("ten_b", true),
            "POST",
            tenants.as_str(),
            r#"{"tenant_id":"ten_b","expected_revision":3}"#.to_owned(),
            at_4(),
            200,
        ),
        (
            tenant("ten_c", false),
            "DELETE",
            ten_c.as_str(),
            r#"{"expected_revision":3}"#.to_owned(),
            at_4(),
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

// Mutants: an answer of another resource server taken (for each write); a
// create's answer of another key, algorithm or status, with a tenant, or
// at another revision, taken; an update's answer of another checker or
// status, or at another revision, taken; a rotation's of another key
// taken; a tenant add's answer without the tenant, or a removal's with
// it, taken; a created answer's status code swapped with an update's.
#[test]
fn an_answer_of_another_checker_or_state_is_exit_5() {
    let first = shared_body("checker");
    let last = shared_body("checker_tenants");
    let answered = |status: &str, object: &str| response(status, &applied(object));
    let other_server = |object: &str| {
        object.replace(
            r#""resource_server_id":"rsrv_1""#,
            r#""resource_server_id":"rsrv_2""#,
        )
    };
    for (write, answer) in [
        (create(), answered("201 Created", &other_server(&first))),
        (create(), answered("200 OK", &first)),
        (
            create(),
            answered("201 Created", &first.replace("06e3fd8f", "06e3fd8e")),
        ),
        (
            create(),
            answered("201 Created", &first.replace(r#""ed25519""#, r#""p256""#)),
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
            answered("201 Created", &first.replace("[]", r#"["ten_a"]"#)),
        ),
        (
            create(),
            answered(
                "201 Created",
                &first.replace(r#""revision":1"#, r#""revision":2"#),
            ),
        ),
        (rotate(), answered("200 OK", &other_server(&last))),
        (rotate(), answered("201 Created", &last)),
        (rotate(), answered("200 OK", &first)),
        (
            rotate(),
            answered("200 OK", &last.replace(r#""p256""#, r#""ed25519""#)),
        ),
        (
            rotate(),
            answered(
                "200 OK",
                &last.replace(r#""revision":4"#, r#""revision":5"#),
            ),
        ),
        (
            disable(),
            answered(
                "200 OK",
                &last.replace(r#""id":"chk_1""#, r#""id":"chk_2""#),
            ),
        ),
        (
            disable(),
            answered("200 OK", &last.replace(r#""disabled""#, r#""enabled""#)),
        ),
        (tenant("ten_c", true), at_4()),
        (tenant("ten_a", false), at_4()),
        (
            tenant("ten_b", true),
            answered("200 OK", &other_server(&last)),
        ),
        (
            tenant("ten_b", true),
            answered(
                "200 OK",
                &last.replace(r#""revision":4"#, r#""revision":3"#),
            ),
        ),
        (
            tenant("ten_b", true),
            answered(
                "200 OK",
                &last.replace(r#"["ten_a","ten_b"]"#, r#"["ten_b","ten_a"]"#),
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

// Mutants: a 202 to any checker write, whole or failed after its status
// line, not taken for the contradiction (or taken as pending); a 2xx that
// fails after its status line taken for it; a cut-off before the status's
// digits taken for it.
#[test]
fn a_202_to_a_checker_write_contradicts_the_service() {
    let queued = format!(
        r#"{{"result":"pending","operation":{}}}"#,
        shared_body("operation_binding_enable")
    );
    let cut_off = RemoteError::WriteFailed(ReadFailure::CutOff);
    for (write, status, applied) in [
        (create(), "201 Created", applied(&shared_body("checker"))),
        (rotate(), "200 OK", applied(&shared_body("checker_tenants"))),
        (
            tenant("ten_c", false),
            "200 OK",
            applied(&shared_body("checker_tenants")),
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

// Mutants: a key the service never takes (an Ed25519 point of small
// order, a compressed P-256 point) not sent as read (or not sent); its 400
// not exit 1; a 2xx (success) to it, whole or failed after its status
// line, taken as applied, or as another failure.
#[test]
fn a_success_to_a_key_the_service_refuses_is_exit_5() {
    let unaccepted = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);
    let mut small_order = ED25519;
    small_order[12..].copy_from_slice(&[0; 32]);
    small_order[12] = 1;
    // P256's point compressed: 59 bytes, its x alone.
    let mut compressed = vec![
        0x30, 0x39, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x22, 0x00, 0x02,
    ];
    compressed.extend_from_slice(&P256[27..59]);
    let refused = response("400 Bad Request", r#"{"error":"invalid_request"}"#);
    for (der, text) in [
        (
            &small_order[..],
            "MCowBQYDK2VwAyEAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ),
        (
            &compressed,
            "MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgACYP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y",
        ),
    ] {
        let key = key_of(der);
        assert_eq!(key.der(), der);
        for (write, status, answer, body) in [
            (
                CheckerWrite::create(id("rsrv_1"), &key, true).unwrap(),
                "201 Created",
                applied(&shared_body("checker")),
                format!(r#"{{"public_key_der":"{text}","status":"enabled"}}"#),
            ),
            (
                CheckerWrite::update(id("rsrv_1"), id("chk_1"), Some(&key), false, revision("3"))
                    .unwrap(),
                "200 OK",
                applied(&shared_body("checker_tenants")),
                format!(
                    r#"{{"public_key_der":"{text}","status":"disabled","expected_revision":3}}"#
                ),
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
    }
}

// Mutants: the 1-vs-5 mapping of a checker write's answers inverted or
// merged (the service's `conflict`, `stale_revision`, `not_found` and
// `tenant_disabled` included); the write sent after an instance read of
// another instance.
#[test]
fn each_answer_to_a_checker_write_has_its_exit() {
    let error = |status: &str, code: &str| response(status, &format!("{{\"error\":\"{code}\"}}"));
    for write in [
        create(),
        rotate(),
        tenant("ten_b", true),
        tenant("ten_a", false),
    ] {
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
