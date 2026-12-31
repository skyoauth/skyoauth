//! The issuer key writes (`skyoauth_operator::remote::write_issuer_key`,
//! the M2 decision record, "Operator CLI commands for issuer keys")
//! against `exchange`'s in-process TLS servers, one connection each:
//!
//! - the instance read, then `POST /admin/v1/issuer-keys` (an enrollment)
//!   with `{"algorithm":A,"public_key_der":K,<reference>:R}` and, with a
//!   `valid_until`, that member last, or `PATCH
//!   /admin/v1/issuer-keys/{kid}` with
//!   `{"signing_state":"active"|"retired","expected_revision":N}` (a
//!   promotion, a retirement) or `{"status":"disabled","expected_revision":N}`
//!   (a disable), `K` the `--public-key` file's DER as unpadded base64url,
//!   each with `Connection: close`, the connection ended with
//!   `close_notify`;
//! - the key the write applied: an enrollment's with the algorithm, key,
//!   file name and end sent, an enabled standby at revision 1; a change's
//!   the `--kid` at the next revision in the state it sets;
//! - a 202, whole or failed after its status line, exit 5 of that
//!   contradiction: no issuer key write is ever gated;
//! - an enrollment the service never takes still sent, its 400 exit 1, any
//!   2xx to it exit 5 of that contradiction;
//! - another instance sends no write; after the write was sent, an error
//!   of the catalogue is exit 1, `server_error` or a cut-off exit 5.
//!
//! The service's own keys (`tests/fixtures/admin_bodies.v1.json`,
//! `issuer_key` and `issuer_key_active`) are the serializer's bytes, of RFC
//! 6979's P-256 key; the other answers are built here. Each test names, in
//! a comment, the mutants it kills.

use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

use skyoauth_operator::remote::{
    Endpoint, ExpectedRevision, InstanceId, IssuerAlgorithm, IssuerKeyVerb, IssuerKeyWrite,
    KeyReference, PathValue, PublicKey, ReadFailure, Remote, RemoteError, ServerName, Step, Waits,
    Written, read_public_key, write_issuer_key,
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

/// RFC 6979's P-256 key (appendix A.2.5) as the 91-byte
/// `SubjectPublicKeyInfo` the service takes for `ES256`: the `issuer_key`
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

/// The fixture's private key file name.
const REFERENCE: &str = "issuer-2.pem";

/// The fixture's `valid_until`.
const END: i64 = 1_797_776_000_123_456;

const KEYS: &str = "/admin/v1/issuer-keys";
const KEY: &str = "/admin/v1/issuer-keys/isk_1";

/// A fresh directory under the system's temporary directory, removed when
/// dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "skyoauth-remote-issuer-key-{}-{}",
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

/// The enrollment of [`P256`] as `ES256`, its file [`REFERENCE`], valid
/// until `end`.
fn enroll(end: Option<i64>) -> IssuerKeyWrite {
    IssuerKeyWrite::enroll(
        IssuerAlgorithm::Es256,
        &key_of(&P256),
        KeyReference::parse(REFERENCE).unwrap(),
        end,
    )
}

fn promote() -> IssuerKeyWrite {
    IssuerKeyWrite::promote(id("isk_1"), revision("1"))
}

fn retire() -> IssuerKeyWrite {
    IssuerKeyWrite::retire(id("isk_1"), revision("1"))
}

fn disable() -> IssuerKeyWrite {
    IssuerKeyWrite::disable(id("isk_1"), revision("1"))
}

struct Wrote {
    result: Result<Written, RemoteError>,
    steps: Vec<Step>,
    seen: Seen,
    host: String,
}

/// Runs `write` for [`INSTANCE`] against a server answering the instance
/// read of `served`, then `answer`. No error shows the endpoint, an
/// instance ID, the kid, the key or the file name.
fn write_to(write: &IssuerKeyWrite, served: &str, answer: Vec<u8>) -> Wrote {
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
    let result = write_issuer_key(&remote, write, &mut |step| steps.push(step));
    assert!(start.elapsed() < TEST_WAIT);
    let seen = server.seen();
    if let Err(err) = &result {
        let shown = format!("{err} {err:?} {write:?}");
        for needle in [
            host.as_str(),
            "127.0.0.1",
            INSTANCE,
            OTHER_INSTANCE,
            "isk_",
            P256_TEXT,
            REFERENCE,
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

fn write_answered(write: &IssuerKeyWrite, answer: Vec<u8>) -> Wrote {
    write_to(write, INSTANCE, answer)
}

fn applied(object: &str) -> String {
    format!(r#"{{"result":"applied","object":{object}}}"#)
}

/// The fixture's key as an enrollment answers it.
fn enrolled() -> Vec<u8> {
    response("201 Created", &applied(&shared_body("issuer_key")))
}

/// The fixture's key at revision 2 in the state `state` (`state` replaces
/// the enrolled key's `"signing_state":"standby","status":"enabled"`).
fn changed(state: &str) -> Vec<u8> {
    let body = shared_body("issuer_key")
        .replace(r#""signing_state":"standby","status":"enabled""#, state)
        .replace(r#""revision":1"#, r#""revision":2"#);
    response("200 OK", &applied(&body))
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const NEVER_PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);

// Mutants: an enrollment not a `POST` of the issuer keys, its body not the
// algorithm, key and file name with the end last when given; a promotion,
// a retirement or a disable not a `PATCH` of the kid with its state and
// revision; the write sent before the instance read, on another
// connection, or without `Connection: close`; no `close_notify` after the
// answer; the service's own answers not taken.
#[test]
fn each_write_is_sent_after_the_instance_read_on_one_connection() {
    let enrolled_open = response(
        "201 Created",
        &applied(
            &shared_body("issuer_key")
                .replace(r#""valid_until":1797776000123456"#, r#""valid_until":null"#),
        ),
    );
    for (write, verb, method, target, body, answer, status) in [
        (
            enroll(Some(END)),
            IssuerKeyVerb::Enroll,
            "POST",
            KEYS,
            format!(
                r#"{{"algorithm":"ES256","public_key_der":"{P256_TEXT}","signing_key_reference":"{REFERENCE}","valid_until":{END}}}"#
            ),
            enrolled(),
            201,
        ),
        (
            enroll(None),
            IssuerKeyVerb::Enroll,
            "POST",
            KEYS,
            format!(
                r#"{{"algorithm":"ES256","public_key_der":"{P256_TEXT}","signing_key_reference":"{REFERENCE}"}}"#
            ),
            enrolled_open,
            201,
        ),
        (
            promote(),
            IssuerKeyVerb::Promote,
            "PATCH",
            KEY,
            r#"{"signing_state":"active","expected_revision":1}"#.to_owned(),
            response("200 OK", &applied(&shared_body("issuer_key_active"))),
            200,
        ),
        (
            retire(),
            IssuerKeyVerb::Retire,
            "PATCH",
            KEY,
            r#"{"signing_state":"retired","expected_revision":1}"#.to_owned(),
            changed(r#""signing_state":"retired","status":"enabled""#),
            200,
        ),
        (
            disable(),
            IssuerKeyVerb::Disable,
            "PATCH",
            KEY,
            r#"{"status":"disabled","expected_revision":1}"#.to_owned(),
            changed(r#""signing_state":"standby","status":"disabled""#),
            200,
        ),
    ] {
        assert_eq!(write.verb(), verb);
        assert!(!write.sends_unaccepted_body(), "{body}");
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
        assert_eq!(object.members().len(), 10);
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

// Mutants: an enrollment's answer of another algorithm, key, file name or
// end, of an end where none was sent, not an enabled standby, at another
// revision or with a 200, taken; a change's answer of another kid, in
// another state, at another revision or with a 201, taken; an answer of a
// key the table never stores taken.
#[test]
fn an_answer_of_another_key_or_state_is_exit_5() {
    let first = shared_body("issuer_key");
    let answered = |status: &str, object: &str| response(status, &applied(object));
    let other_kid = |answer: &str| answer.replace(r#""id":"isk_1""#, r#""id":"isk_2""#);
    let at_2 = |state: &str| {
        first
            .replace(r#""signing_state":"standby","status":"enabled""#, state)
            .replace(r#""revision":1"#, r#""revision":2"#)
    };
    let active = r#""signing_state":"active","status":"enabled""#;
    let retired = r#""signing_state":"retired","status":"enabled""#;
    let disabled = r#""signing_state":"standby","status":"disabled""#;
    for (write, answer) in [
        (enroll(Some(END)), answered("200 OK", &first)),
        (
            enroll(Some(END)),
            answered("201 Created", &first.replace(r#""ES256""#, r#""ES384""#)),
        ),
        (
            enroll(Some(END)),
            answered("201 Created", &first.replace("YimQ", "YimA")),
        ),
        (
            enroll(Some(END)),
            answered(
                "201 Created",
                &first.replace(r#""issuer-2.pem""#, r#""issuer-3.pem""#),
            ),
        ),
        (enroll(Some(END + 1)), answered("201 Created", &first)),
        (enroll(None), answered("201 Created", &first)),
        (
            enroll(Some(END)),
            answered(
                "201 Created",
                &first.replace(r#""valid_until":1797776000123456"#, r#""valid_until":null"#),
            ),
        ),
        (
            enroll(Some(END)),
            answered("201 Created", &first.replace(r#""standby""#, r#""active""#)),
        ),
        (
            enroll(Some(END)),
            answered(
                "201 Created",
                &first.replace(r#""enabled""#, r#""disabled""#),
            ),
        ),
        (
            enroll(Some(END)),
            answered(
                "201 Created",
                &first.replace(r#""revision":1"#, r#""revision":2"#),
            ),
        ),
        (
            enroll(Some(END)),
            answered(
                "201 Created",
                &first.replace(
                    r#""activate_after":1790000450123456"#,
                    r#""activate_after":1790000300123456"#,
                ),
            ),
        ),
        (promote(), answered("200 OK", &other_kid(&at_2(active)))),
        (promote(), answered("201 Created", &at_2(active))),
        (promote(), answered("200 OK", &at_2(retired))),
        (
            promote(),
            answered(
                "200 OK",
                &at_2(r#""signing_state":"active","status":"disabled""#),
            ),
        ),
        (
            promote(),
            answered(
                "200 OK",
                &at_2(active).replace(r#""revision":2"#, r#""revision":3"#),
            ),
        ),
        (retire(), answered("200 OK", &other_kid(&at_2(retired)))),
        (retire(), answered("200 OK", &at_2(active))),
        (retire(), answered("200 OK", &first)),
        (disable(), answered("200 OK", &other_kid(&at_2(disabled)))),
        (disable(), answered("200 OK", &at_2(retired))),
        (disable(), answered("201 Created", &at_2(disabled))),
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

// Mutants: a 202 to any issuer key write, whole or failed after its status
// line, not taken for the contradiction (or taken as pending); a 2xx that
// fails after its status line taken for it; a cut-off before the status's
// digits taken for it.
#[test]
fn a_202_to_an_issuer_key_write_contradicts_the_service() {
    let queued = format!(
        r#"{{"result":"pending","operation":{}}}"#,
        shared_body("operation_binding_enable")
    );
    let cut_off = RemoteError::WriteFailed(ReadFailure::CutOff);
    for (write, status, applied) in [
        (
            enroll(Some(END)),
            "201 Created",
            applied(&shared_body("issuer_key")),
        ),
        (
            promote(),
            "200 OK",
            applied(&shared_body("issuer_key_active")),
        ),
        (retire(), "200 OK", applied(&shared_body("issuer_key"))),
        (disable(), "200 OK", applied(&shared_body("issuer_key"))),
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

// Mutants: an enrollment the service never takes (a P-256 key sent as
// ES384, its point compressed or off the curve, an end out of the
// registry's range) not sent as built (or not sent); its 400 not exit 1; a
// 2xx (success) to it, whole or failed after its status line, taken as
// applied, or as another failure.
#[test]
fn a_success_to_an_enrollment_the_service_refuses_is_exit_5() {
    let unaccepted = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);
    // P256's point compressed: 59 bytes, its x alone.
    let mut compressed = vec![
        0x30, 0x39, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x22, 0x00, 0x02,
    ];
    compressed.extend_from_slice(&P256[27..59]);
    let mut off_curve = P256;
    off_curve[90] ^= 1;
    let reference = || KeyReference::parse(REFERENCE).unwrap();
    let refused = response("400 Bad Request", r#"{"error":"invalid_request"}"#);
    let answer = applied(&shared_body("issuer_key"));
    for write in [
        IssuerKeyWrite::enroll(IssuerAlgorithm::Es384, &key_of(&P256), reference(), None),
        IssuerKeyWrite::enroll(
            IssuerAlgorithm::Es256,
            &key_of(&compressed),
            reference(),
            None,
        ),
        IssuerKeyWrite::enroll(
            IssuerAlgorithm::Es256,
            &key_of(&off_curve),
            reference(),
            None,
        ),
        IssuerKeyWrite::enroll(
            IssuerAlgorithm::Es256,
            &key_of(&P256),
            reference(),
            Some(i64::MAX),
        ),
        IssuerKeyWrite::enroll(
            IssuerAlgorithm::Es256,
            &key_of(&P256),
            reference(),
            Some(-210_866_803_200_000_001),
        ),
    ] {
        assert!(write.sends_unaccepted_body(), "{write:?}");
        let wrote = write_answered(&write, refused.clone());
        assert_eq!(
            wrote.result.unwrap_err(),
            RemoteError::Refused("invalid_request")
        );
        assert!(
            wrote.seen.requests[1].starts_with(b"POST /admin/v1/issuer-keys HTTP/1.1\r\n"),
            "{write:?}"
        );
        let mut answers = vec![
            response("201 Created", &answer),
            response("200 OK", &answer),
            response("202 Accepted", &answer),
        ];
        answers.extend(failed_after("201 Created", &answer));
        for answer in answers {
            let wrote = write_answered(&write, answer);
            assert_eq!(wrote.result.unwrap_err(), unaccepted);
            assert!(unaccepted.is_unknown());
        }
    }
    // The range's bounds are taken: the registry's least time and the
    // greatest it stores.
    for end in [-210_866_803_200_000_000, i64::MAX - 1] {
        let write = IssuerKeyWrite::enroll(
            IssuerAlgorithm::Es256,
            &key_of(&P256),
            reference(),
            Some(end),
        );
        assert!(!write.sends_unaccepted_body(), "{end}");
    }
}

// Mutants: the 1-vs-5 mapping of an issuer key write's answers inverted or
// merged (the service's `conflict`, `stale_revision`, `not_found` and
// `invalid_request` included); the write sent after an instance read of
// another instance.
#[test]
fn each_answer_to_an_issuer_key_write_has_its_exit() {
    let error = |status: &str, code: &str| response(status, &format!("{{\"error\":\"{code}\"}}"));
    for write in [enroll(Some(END)), promote(), retire(), disable()] {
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
        let wrote = write_to(&write, OTHER_INSTANCE, enrolled());
        assert!(!wrote.result.unwrap_err().is_unknown());
        assert_eq!(wrote.seen.requests.len(), 1);
    }
}
