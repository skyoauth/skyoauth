//! The enrollment and the credential add
//! (`skyoauth_operator::remote::write_enroll`, S9b PR 5d) against
//! `exchange`'s in-process TLS servers, one connection each, and the
//! `--public-key` file they send (`read_public_key`):
//!
//! - the file: DER, or exactly one `PUBLIC KEY` PEM section, one key either
//!   way; a private key's section, two sections, text around the section,
//!   another label, a body not base64, a DER that is not a key's outline,
//!   an empty file, a file over 64 KiB and a directory each refused (exit
//!   3) with a fixed text that shows no byte, no base64 and no path; a DER
//!   over the service's bound of 4096 bytes sent (the bound is the
//!   service's check, its 400 a refusal), no answer of the route's shape
//!   taken for it;
//! - the instance read, then `POST /admin/v1/operators` (an enrollment) or
//!   `POST /admin/v1/operators/{admin}/credentials` (an add) with exactly
//!   the client's body and `Connection: close`;
//! - the operator and credential the write applied, and the service's
//!   pending instance operation, its plan the service's members of what
//!   was sent (the key byte for byte, the trust anchor reference, an add's
//!   operator);
//! - a trust anchor reference bounded at 2048 bytes, not characters: the
//!   longest of multibyte characters sent as is, one byte more refused;
//! - a 2xx to a write without the acknowledgement, whole or failed after
//!   its status line, exit 5 of that contradiction;
//! - another instance sends no write; after the write was sent, an error of
//!   the catalogue is exit 1, `server_error` or a cut-off exit 5.
//!
//! The service's own answers (`tests/fixtures/admin_bodies.v1.json`,
//! `enrolled`, `credential_added`, `operation_enroll`,
//! `operation_credential_add`) are the serializer's bytes, of RFC 8032's
//! first Ed25519 test key; the other answers are built here. Each test
//! names, in a comment, the mutants it kills.

use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

use skyoauth_operator::remote::{
    CREDENTIAL_ADD_KIND, CredentialError, CredentialFlag, Decision, DecisionKind, ENROLL_KIND,
    Endpoint, EnrollWrite, ExpectedRevision, FileProblem, InstanceId, PathValue, PublicKey,
    PublicKeyProblem, ReadFailure, Remote, RemoteError, RequestDigest, ServerName, Step,
    TrustAnchorRef, ValueError, Waits, Written, read_public_key, write_enroll,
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
/// fixtures' key.
const DER: [u8; 44] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0xd7, 0x5a, 0x98, 0x01,
    0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3,
    0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

/// [`DER`] as the body and the plan send it: canonical unpadded base64url.
const DER_TEXT: &str = "MCowBQYDK2VwAyEA11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

/// [`DER`] as a PEM section's body: padded standard base64.
const PEM_BODY: &str = "MCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

/// The identity the service derives from [`DER`].
const IDENTITY: &str =
    "spki-sha256:06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9";

/// The fixtures' trust anchor reference.
const ANCHOR: &str = "deployment/operator-c\u{e9}a?a=\"b\"&c=\\d";

/// A fresh directory under the system's temporary directory, removed when
/// dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "skyoauth-remote-enroll-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    /// Writes `bytes` to `name` and returns its path.
    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `body` as one PEM section labelled `label`.
fn pem(label: &str, body: &str) -> String {
    format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
}

/// The key of the file holding `bytes`.
fn key_of(bytes: &[u8]) -> PublicKey {
    let dir = TempDir::new();
    read_public_key(&dir.file("key", bytes)).unwrap()
}

/// The outline of a key one byte over the service's bound of 4096 bytes:
/// SEQUENCE { SEQUENCE { OID }, BIT STRING of 4082 bytes }, 4097 bytes.
fn over_bound() -> Vec<u8> {
    let mut der = vec![
        0x30, 0x82, 0x0f, 0xfd, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x82, 0x0f, 0xf2,
        0x00,
    ];
    der.resize(4097, 0x11);
    der
}

/// `bytes` as canonical unpadded base64url.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0_u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let bits = (u32::from(group[0]) << 16) | (u32::from(group[1]) << 8) | u32::from(group[2]);
        for index in 0..=chunk.len() {
            let symbol = (bits >> (18 - 6 * index)) & 63;
            text.push(char::from(ALPHABET[usize::try_from(symbol).unwrap()]));
        }
    }
    text
}

/// An Ed25519 key's DER, its 32 bytes all `byte`: not the fixtures' key.
fn other_der(byte: u8) -> Vec<u8> {
    let mut der = DER.to_vec();
    der[12..].fill(byte);
    der
}

fn anchor(text: &str) -> TrustAnchorRef {
    TrustAnchorRef::parse(text).unwrap()
}

fn id(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn enroll(acknowledge_widening: bool) -> EnrollWrite {
    EnrollWrite::enroll(&key_of(&DER), anchor(ANCHOR), acknowledge_widening)
}

/// The add of the fixtures' pending add: the key to `adm_1`.
fn add(acknowledge_widening: bool) -> EnrollWrite {
    EnrollWrite::add(
        id("adm_1"),
        &key_of(&DER),
        anchor(ANCHOR),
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
/// read of `served`, then `answer`. No error shows the endpoint, an
/// instance ID, the key or the trust anchor reference.
fn write_to(write: &EnrollWrite, served: &str, answer: Vec<u8>) -> Wrote {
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
    let result = write_enroll(&remote, write, &mut |step| steps.push(step));
    assert!(start.elapsed() < TEST_WAIT);
    let seen = server.seen();
    if let Err(err) = &result {
        let shown = format!("{err} {err:?} {write:?}");
        for needle in [
            host.as_str(),
            "127.0.0.1",
            INSTANCE,
            OTHER_INSTANCE,
            DER_TEXT,
            "MCow",
            "deployment",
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

fn write_answered(write: &EnrollWrite, answer: Vec<u8>) -> Wrote {
    write_to(write, INSTANCE, answer)
}

fn instance_read(host: &str) -> Vec<u8> {
    format!(
        "GET /admin/v1/instance-identity HTTP/1.1\r\nHost: {host}\r\nAccept: \
         application/json\r\n\r\n"
    )
    .into_bytes()
}

/// The `POST` of `target` with `body`, the connection's last.
fn sent(host: &str, target: &str, body: &str) -> Vec<u8> {
    format!(
        "POST {target} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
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

/// The refusal of a `--public-key` file for `problem`.
const fn refused(problem: FileProblem) -> CredentialError {
    CredentialError::Io {
        flag: CredentialFlag::PublicKey,
        problem,
    }
}

const fn not_key(problem: PublicKeyProblem) -> CredentialError {
    refused(FileProblem::NotPublicKey(problem))
}

// Mutants: the PEM section's body not decoded (its text sent), or decoded
// into other bytes; the DER read through another parse than the PEM's;
// the identity not the service's derivation.
#[test]
fn a_public_key_file_is_der_or_one_public_key_pem_section() {
    let dir = TempDir::new();
    for (name, bytes) in [
        ("key.der", DER.to_vec()),
        ("key.pem", pem("PUBLIC KEY", PEM_BODY).into_bytes()),
    ] {
        let key = read_public_key(&dir.file(name, &bytes)).unwrap();
        assert_eq!(key.der(), DER, "{name}");
        assert_eq!(key.public_identity(), Some(IDENTITY), "{name}");
        assert_eq!(format!("{key:?}"), "PublicKey(..)");
    }
    // Another key's DER: another identity, of the same form.
    let other = key_of(&other_der(0x11));
    let identity = other.public_identity().unwrap();
    assert_ne!(identity, IDENTITY);
    assert_eq!(identity.len(), IDENTITY.len());
}

// Mutants: a private key's section, a second section, text before or after
// the section, another label, a body not base64, a DER with a trailing
// byte or of a private key (bare, or in a `PUBLIC KEY` section), an empty
// file taken for a key; a file over
// 64 KiB or a directory read; a refusal's text showing a byte of the
// file, its base64, its name or its path.
#[test]
fn a_file_not_a_public_key_is_refused_with_a_fixed_text() {
    let dir = TempDir::new();
    let section = pem("PUBLIC KEY", PEM_BODY);
    // A PKCS#8 Ed25519 private key's outline: never a public key.
    let mut private_der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    private_der.extend_from_slice(&DER[12..]);
    // That private key's DER under a `PUBLIC KEY` label: its outline read
    // all the same (48 bytes: no padding).
    let disguised = pem(
        "PUBLIC KEY",
        &base64url(&private_der).replace('-', "+").replace('_', "/"),
    );
    let mut trailing = DER.to_vec();
    trailing.push(0);
    let cases: Vec<(&str, Vec<u8>, CredentialError)> = vec![
        ("empty", Vec::new(), not_key(PublicKeyProblem::Empty)),
        (
            "disguised.pem",
            disguised.into_bytes(),
            not_key(PublicKeyProblem::NotSpki),
        ),
        (
            "private.pem",
            pem("PRIVATE KEY", PEM_BODY).into_bytes(),
            not_key(PublicKeyProblem::PrivateKey),
        ),
        (
            "ec.pem",
            pem("EC PRIVATE KEY", PEM_BODY).into_bytes(),
            not_key(PublicKeyProblem::PrivateKey),
        ),
        (
            "two.pem",
            format!("{section}{section}").into_bytes(),
            not_key(PublicKeyProblem::SecondSection),
        ),
        (
            "trailing.pem",
            format!("{section}trailing text\n").into_bytes(),
            not_key(PublicKeyProblem::Framing),
        ),
        (
            "leading.pem",
            format!("leading text\n{section}").into_bytes(),
            not_key(PublicKeyProblem::Framing),
        ),
        (
            "certificate.pem",
            pem("CERTIFICATE", PEM_BODY).into_bytes(),
            not_key(PublicKeyProblem::OtherSection),
        ),
        (
            "base64.pem",
            pem("PUBLIC KEY", &PEM_BODY.replace('/', "_")).into_bytes(),
            not_key(PublicKeyProblem::Base64),
        ),
        ("trailing.der", trailing, not_key(PublicKeyProblem::NotSpki)),
        (
            "private.der",
            private_der,
            not_key(PublicKeyProblem::NotSpki),
        ),
        (
            "text",
            PEM_BODY.as_bytes().to_vec(),
            not_key(PublicKeyProblem::NotSpki),
        ),
        (
            "over.der",
            vec![0x30; 64 * 1024 + 1],
            refused(FileProblem::TooLarge),
        ),
    ];
    let mut paths = Vec::new();
    for (name, bytes, error) in cases {
        // A name no fixed text holds.
        let path = dir.file(&format!("zq_{name}"), &bytes);
        assert_eq!(read_public_key(&path).unwrap_err(), error, "{name}");
        paths.push(path);
    }
    // At the cap: read (and refused for its contents).
    let at_cap = dir.file("cap.der", &vec![0x30; 64 * 1024]);
    assert_eq!(
        read_public_key(&at_cap).unwrap_err(),
        not_key(PublicKeyProblem::NotSpki)
    );
    let directory = dir.0.join("zq_directory");
    fs::create_dir(&directory).unwrap();
    assert_eq!(
        read_public_key(&directory).unwrap_err(),
        refused(FileProblem::NotRegularFile)
    );
    paths.push(directory);
    for path in &paths {
        let error = read_public_key(path).unwrap_err();
        let shown = format!("{error} {error:?}");
        assert!(shown.starts_with("--public-key: "), "{shown}");
        let name = path.file_name().unwrap().to_str().unwrap();
        for needle in [
            name,
            path.to_str().unwrap(),
            dir.0.to_str().unwrap(),
            PEM_BODY,
            DER_TEXT,
            "MCow",
            "11qY",
            "d75a",
            "D75A",
        ] {
            assert!(!shown.contains(needle), "{needle} in {shown}");
        }
    }
}

// Mutants: an enrollment not a `POST` of the operators, an add not a
// `POST` of `--operator`'s credentials; the body not the client's (the key
// not canonical unpadded base64url, the reference unescaped, the
// acknowledgement dropped or always added); the write sent before the
// instance read, on another connection, or without `Connection: close`;
// the service's own enrollment or added credential not taken.
#[test]
fn each_write_is_sent_after_the_instance_read_on_one_connection() {
    let body = format!(
        r#"{{"public_key_der":"{DER_TEXT}","trust_anchor_ref":"deployment/operator-céa?a=\"b\"&c=\\d","acknowledge_widening":true}}"#
    );
    for (write, target, object, members) in [
        (enroll(true), "/admin/v1/operators", "enrolled", 2),
        (
            add(true),
            "/admin/v1/operators/adm_1/credentials",
            "credential_added",
            6,
        ),
    ] {
        let answer = response("201 Created", &applied(&shared_body(object)));
        let wrote = write_answered(&write, answer);
        let host = wrote.host.as_str();
        assert_eq!(wrote.steps, steps(201), "{target}");
        let Ok(Written::Applied(applied)) = wrote.result else {
            panic!("{target}: not applied");
        };
        assert_eq!(applied.members().len(), members, "{target}");
        assert_eq!(
            wrote.seen.requests,
            [instance_read(host), sent(host, target, &body)],
            "{target}"
        );
        assert!(wrote.seen.close_notify, "{target}");
    }
}

// Mutants: the service's own pending enrollment or add not taken (its plan
// read in another form); a pending answer of another key, reference,
// operator or kind taken; an applied answer of another key, reference or
// operator taken, or of an operator not enabled, of a credential not
// enabled or revoked, or of another credential's operator.
#[test]
fn a_pending_or_applied_write_is_of_what_was_sent() {
    let enroll_queued = pending(&shared_body("operation_enroll"));
    let add_queued = pending(&shared_body("operation_credential_add"));
    for (write, queued) in [(enroll(true), &enroll_queued), (add(true), &add_queued)] {
        let wrote = write_answered(&write, response("202 Accepted", queued));
        assert_eq!(wrote.steps, steps(202));
        let Ok(Written::Pending(operation)) = wrote.result else {
            panic!("not pending");
        };
        assert_eq!(operation.members().len(), 10);
    }
    // Each kind's operation is not the other write's.
    let wrote = write_answered(&enroll(true), response("202 Accepted", &add_queued));
    assert_eq!(wrote.result.unwrap_err(), SHAPE);
    let wrote = write_answered(&add(true), response("202 Accepted", &enroll_queued));
    assert_eq!(wrote.result.unwrap_err(), SHAPE);
    // Another key, reference or operator sent: not this operation, nor
    // this applied object.
    let other_key = key_of(&other_der(0x11));
    let enrolled = applied(&shared_body("enrolled"));
    let added = applied(&shared_body("credential_added"));
    for (write, queued, object) in [
        (
            EnrollWrite::enroll(&other_key, anchor(ANCHOR), true),
            &enroll_queued,
            &enrolled,
        ),
        (
            EnrollWrite::enroll(&key_of(&DER), anchor("deployment/other"), true),
            &enroll_queued,
            &enrolled,
        ),
        (
            EnrollWrite::add(id("adm_1"), &other_key, anchor(ANCHOR), true),
            &add_queued,
            &added,
        ),
        (
            EnrollWrite::add(id("adm_1"), &key_of(&DER), anchor("deployment/other"), true),
            &add_queued,
            &added,
        ),
        (
            EnrollWrite::add(id("adm_2"), &key_of(&DER), anchor(ANCHOR), true),
            &add_queued,
            &added,
        ),
    ] {
        let wrote = write_answered(&write, response("202 Accepted", queued));
        assert_eq!(wrote.result.unwrap_err(), SHAPE, "{queued}");
        let wrote = write_answered(&write, response("201 Created", object));
        assert_eq!(wrote.result.unwrap_err(), SHAPE, "{object}");
    }
    // The applied enrollment's operator and credential as the service
    // never answers them.
    let enrolled_body = shared_body("enrolled");
    let credential_body = shared_body("credential_added");
    for (write, object) in [
        (
            enroll(true),
            enrolled_body.replace(
                r#""status":"enabled","created"#,
                r#""status":"disabled","created"#,
            ),
        ),
        (
            enroll(true),
            enrolled_body.replace(r#""admin_id":"adm_4""#, r#""admin_id":"adm_1""#),
        ),
        (
            enroll(true),
            enrolled_body.replace(
                r#""status":"enabled","revoked"#,
                r#""status":"disabled","revoked"#,
            ),
        ),
        (
            enroll(true),
            enrolled_body.replace(r#""revoked_at":null"#, r#""revoked_at":1790000000654321"#),
        ),
        // The two members in the other order, or the credential alone.
        (enroll(true), {
            let (operator, credential) = enrolled_body
                .strip_prefix(r#"{"operator":"#)
                .and_then(|rest| rest.strip_suffix('}'))
                .and_then(|rest| rest.split_once(r#","credential":"#))
                .unwrap();
            format!(r#"{{"credential":{credential},"operator":{operator}}}"#)
        }),
        (enroll(true), credential_body.clone()),
        (add(true), enrolled_body.clone()),
        (
            add(true),
            credential_body.replace(r#""status":"enabled""#, r#""status":"disabled""#),
        ),
        (
            add(true),
            credential_body.replace(r#""revoked_at":null"#, r#""revoked_at":1790000000654321"#),
        ),
    ] {
        let wrote = write_answered(&write, response("201 Created", &applied(&object)));
        assert_eq!(wrote.result.unwrap_err(), SHAPE, "{object}");
    }
    // A 200 is not the applied status of either.
    let wrote = write_answered(&add(true), response("200 OK", &added));
    assert_eq!(wrote.result.unwrap_err(), SHAPE);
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

// Mutants: a 2xx, whole or failed after its status line, to a write
// without the acknowledgement not taken for the contradiction, or taken
// for an acknowledged write; a cut-off before the status's digits taken
// for it; the body without the acknowledgement still holding it.
#[test]
fn a_2xx_to_an_unacknowledged_write_contradicts_the_service() {
    for write in [enroll(false), add(false)] {
        for (status, body) in [
            ("201 Created", applied(&shared_body("enrolled"))),
            ("201 Created", applied(&shared_body("credential_added"))),
            ("200 OK", applied(&shared_body("credential_added"))),
            ("202 Accepted", pending(&shared_body("operation_enroll"))),
            (
                "202 Accepted",
                pending(&shared_body("operation_credential_add")),
            ),
        ] {
            let wrote = write_answered(&write, response(status, &body));
            assert_eq!(wrote.result.unwrap_err(), UNACKNOWLEDGED, "{status}");
            let sent = String::from_utf8(wrote.seen.requests[1].clone()).unwrap();
            assert!(sent.ends_with(r#"c=\\d"}"#), "{sent}");
            for answer in failed_after(status, &body) {
                let wrote = write_answered(&write, answer);
                assert_eq!(wrote.result.unwrap_err(), UNACKNOWLEDGED, "{status}");
            }
        }
    }
    let cut_off = RemoteError::WriteFailed(ReadFailure::CutOff);
    let refused = response(
        "422 Unprocessable Entity",
        r#"{"error":"widening_not_acknowledged"}"#,
    );
    for at in [9, 10, 13] {
        let wrote = write_answered(&enroll(false), refused[..at].to_vec());
        assert_eq!(wrote.result.unwrap_err(), cut_off, "{at}");
    }
    // The unacknowledged writes only: the service's gate refuses no
    // acknowledged write `widening_not_acknowledged` (`widening_mode`,
    // `service/src/admin/mod.rs`).
    for write in [enroll(false), add(false)] {
        let wrote = write_answered(&write, refused.clone());
        assert_eq!(
            wrote.result.unwrap_err(),
            RemoteError::Refused("widening_not_acknowledged")
        );
    }
    let [cut, _] = failed_after("201 Created", &applied(&shared_body("enrolled")));
    assert_eq!(
        write_answered(&enroll(true), cut).result.unwrap_err(),
        cut_off
    );
}

/// The approve of the fixtures' operation `operation` at
/// `expected_revision`, its digest the operation's.
fn approve_of(operation: &str, expected_revision: &str) -> Decision {
    let body: serde_json::Value = serde_json::from_str(&shared_body(operation)).unwrap();
    Decision {
        tenant: None,
        operation: id(body["id"].as_str().unwrap()),
        kind: DecisionKind::Approve {
            request_digest: RequestDigest::parse(body["request_digest"].as_str().unwrap()).unwrap(),
            expected_revision: ExpectedRevision::parse(expected_revision).unwrap(),
        },
    }
}

/// The `plan` text of the fixtures' operation `operation`.
fn plan_of(operation: &str) -> String {
    let body: serde_json::Value = serde_json::from_str(&shared_body(operation)).unwrap();
    body["plan"].as_str().unwrap().to_owned()
}

// Mutants: an enrollment's or an add's approved `object` taken as any
// object (the kind left out of the planned kinds, or misspelt); an
// enrollment's operator not the plan's `admin_id`, not `enabled` or of
// another `created_at` than `created_at_us`; its credential not the
// plan's `credential_id`, not of the operator; either credential of
// another identity than the plan key's, another reference, not `enabled`
// or revoked; an add's credential of another operator; the object of one
// kind taken for the other's; an approve not at revision 0 taken; the
// answer without the plan taking the object.
#[test]
fn an_approves_object_is_the_enrollment_or_credential_of_its_plan() {
    let shape = Err(SHAPE);
    let other_identity = key_of(&other_der(0x11))
        .public_identity()
        .unwrap()
        .to_owned();
    let enrolled = shared_body("enrolled");
    let added = shared_body("credential_added");
    for (kind, operation, good, other_kinds, bad) in [
        (
            ENROLL_KIND,
            "operation_enroll",
            &enrolled,
            &added,
            vec![
                enrolled.replace("adm_4", "adm_5"),
                enrolled.replacen(r#""id":"adm_4""#, r#""id":"adm_5""#, 1),
                enrolled.replace(r#""admin_id":"adm_4""#, r#""admin_id":"adm_5""#),
                enrolled.replace("1790000000123456", "1790000000123457"),
                enrolled.replace(
                    r#""status":"enabled","created"#,
                    r#""status":"disabled","created"#,
                ),
                enrolled.replace("crd_4", "crd_5"),
                enrolled.replace(IDENTITY, &other_identity),
                enrolled.replace("operator-c\u{e9}a", "operator-ca"),
                enrolled.replace(
                    r#""status":"enabled","revoked"#,
                    r#""status":"disabled","revoked"#,
                ),
                enrolled.replace(r#""revoked_at":null"#, r#""revoked_at":1790000000654321"#),
            ],
        ),
        (
            CREDENTIAL_ADD_KIND,
            "operation_credential_add",
            &added,
            &enrolled,
            vec![
                added.replace("crd_5", "crd_4"),
                added.replace("adm_1", "adm_2"),
                added.replace(IDENTITY, &other_identity),
                added.replace("operator-c\u{e9}a", "operator-ca"),
                added.replace(r#""status":"enabled""#, r#""status":"disabled""#),
                added.replace(r#""revoked_at":null"#, r#""revoked_at":1790000000654321"#),
            ],
        ),
    ] {
        let plan = plan_of(operation);
        let operation_id = approve_of(operation, "0").operation.as_str().to_owned();
        let approved = |object: &str| {
            format!(r#"{{"result":"applied","operation_id":"{operation_id}","object":{object}}}"#)
                .into_bytes()
        };
        let answer = |revision: &str, object: &str| {
            approve_of(operation, revision)
                .answer_planned(kind, &plan, 200, &approved(object))
                .map(|_| ())
        };
        assert_eq!(answer("0", good), Ok(()), "{kind}");
        assert_eq!(answer("1", good), shape, "{kind}");
        assert_eq!(
            approve_of(operation, "0")
                .answer(kind, 200, &approved(good))
                .map(|_| ()),
            shape,
            "{kind}"
        );
        assert_eq!(answer("0", other_kinds), shape, "{kind}");
        assert_eq!(answer("0", "{}"), shape, "{kind}");
        for object in bad {
            assert_ne!(&object, good);
            assert_eq!(answer("0", &object), shape, "{kind} {object}");
        }
    }
    // Each plan is of its kind only.
    let enroll_plan = plan_of("operation_enroll");
    assert_eq!(
        approve_of("operation_enroll", "0")
            .answer_planned(
                CREDENTIAL_ADD_KIND,
                &enroll_plan,
                200,
                format!(r#"{{"result":"applied","operation_id":"op_enroll_1","object":{added}}}"#)
                    .as_bytes(),
            )
            .map(|_| ()),
        shape
    );
}

// Mutants: the 1-vs-5 mapping of a write's answers inverted or merged; the
// write sent after an instance read of another instance. Each answer is one
// the service can give to the write it answers: a `not_found` to an add
// only, which reads its operator (an enrollment creates its identity,
// `service/src/admin/operator.rs`).
#[test]
fn each_answer_to_an_enrollment_or_add_has_its_exit() {
    let error = |status: &str, code: &str| response(status, &format!("{{\"error\":\"{code}\"}}"));
    for (answer, outcome, enrollment) in [
        (
            error("409 Conflict", "conflict"),
            RemoteError::Refused("conflict"),
            true,
        ),
        (
            error("404 Not Found", "not_found"),
            RemoteError::Refused("not_found"),
            false,
        ),
        (
            error("400 Bad Request", "invalid_request"),
            RemoteError::Refused("invalid_request"),
            true,
        ),
        (
            error("403 Forbidden", "forbidden"),
            RemoteError::Refused("forbidden"),
            true,
        ),
        (
            error("500 Internal Server Error", "server_error"),
            RemoteError::WriteAnswered("server_error"),
            true,
        ),
    ] {
        let writes = if enrollment {
            vec![enroll(true), add(true)]
        } else {
            vec![add(true)]
        };
        for write in writes {
            let wrote = write_answered(&write, answer.clone());
            let error = wrote.result.unwrap_err();
            assert_eq!(error, outcome);
            assert_eq!(error.is_unknown(), !error.is_refusal(), "{outcome:?}");
            assert_eq!(wrote.seen.requests.len(), 2);
        }
    }
    let wrote = write_to(
        &enroll(true),
        OTHER_INSTANCE,
        response("201 Created", &applied(&shared_body("enrolled"))),
    );
    assert!(!wrote.result.unwrap_err().is_unknown());
    assert_eq!(wrote.seen.requests.len(), 1);
}

// Mutants: a key over the service's bound of 4096 bytes refused before any
// connection (a client bound, which would come before the service's
// authorization and the acknowledgement's gate) or sent in another form;
// the service's 400 not a refusal; an applied or pending answer taken for
// such a key.
#[test]
fn a_key_over_the_services_bound_is_sent_and_left_to_the_service() {
    assert_eq!(base64url(&DER), DER_TEXT);
    let der = over_bound();
    let key = key_of(&der);
    assert_eq!(key.der(), der);
    assert_eq!(key.public_identity(), None);
    let body = format!(
        r#"{{"public_key_der":"{}","trust_anchor_ref":"deployment/operator-céa?a=\"b\"&c=\\d","acknowledge_widening":true}}"#,
        base64url(&der)
    );
    let refusal = response("400 Bad Request", r#"{"error":"invalid_request"}"#);
    for (write, target, object, operation) in [
        (
            EnrollWrite::enroll(&key, anchor(ANCHOR), true),
            "/admin/v1/operators",
            "enrolled",
            "operation_enroll",
        ),
        (
            EnrollWrite::add(id("adm_1"), &key, anchor(ANCHOR), true),
            "/admin/v1/operators/adm_1/credentials",
            "credential_added",
            "operation_credential_add",
        ),
    ] {
        let wrote = write_answered(&write, refusal.clone());
        let host = wrote.host.as_str();
        assert_eq!(wrote.steps, steps(400), "{target}");
        assert_eq!(
            wrote.seen.requests,
            [instance_read(host), sent(host, target, &body)],
            "{target}"
        );
        let error = wrote.result.unwrap_err();
        assert_eq!(error, RemoteError::Refused("invalid_request"), "{target}");
        assert!(error.is_refusal(), "{target}");
        // No answer of the route's shape is of a key the service refuses.
        for answer in [
            response("201 Created", &applied(&shared_body(object))),
            response("202 Accepted", &pending(&shared_body(operation))),
        ] {
            assert_eq!(write_answered(&write, answer).result.unwrap_err(), SHAPE);
        }
    }
}

// Mutants: `--trust-anchor-ref`'s bound of 2048 bytes counted in characters
// (M13): a reference of 2049 bytes and fewer than 2048 characters taken, or
// the longest one, of multibyte characters, refused, not sent as is or its
// applied answer not taken; its refusal showing the value.
#[test]
fn a_trust_anchor_ref_is_bounded_in_bytes_not_characters() {
    let longest = format!("zq{}", "\u{20ac}".repeat(682));
    let over = format!("{longest}a");
    assert_eq!((longest.len(), longest.chars().count()), (2048, 684));
    assert_eq!((over.len(), over.chars().count()), (2049, 685));
    let error = TrustAnchorRef::parse(&over).unwrap_err();
    assert_eq!(error, ValueError::TrustAnchorRef);
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains("zq"), "{shown}");
    assert!(!shown.contains('\u{20ac}'), "{shown}");
    let fixtures_anchor = r#""trust_anchor_ref":"deployment/operator-céa?a=\"b\"&c=\\d""#;
    let sent_anchor = format!(r#""trust_anchor_ref":"{longest}""#);
    let body =
        format!(r#"{{"public_key_der":"{DER_TEXT}",{sent_anchor},"acknowledge_widening":true}}"#);
    for (write, target, object) in [
        (
            EnrollWrite::enroll(&key_of(&DER), anchor(&longest), true),
            "/admin/v1/operators",
            "enrolled",
        ),
        (
            EnrollWrite::add(id("adm_1"), &key_of(&DER), anchor(&longest), true),
            "/admin/v1/operators/adm_1/credentials",
            "credential_added",
        ),
    ] {
        let fixture = shared_body(object);
        assert!(fixture.contains(fixtures_anchor), "{object}");
        let answer = applied(&fixture.replace(fixtures_anchor, &sent_anchor));
        let wrote = write_answered(&write, response("201 Created", &answer));
        let host = wrote.host.as_str();
        assert!(matches!(wrote.result, Ok(Written::Applied(_))), "{target}");
        assert_eq!(
            wrote.seen.requests,
            [instance_read(host), sent(host, target, &body)],
            "{target}"
        );
    }
}
