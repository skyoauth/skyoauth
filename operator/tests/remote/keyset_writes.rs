//! The keyset version writes (`skyoauth_operator::remote::write_keyset`,
//! S9b PR 2b) against `exchange`'s in-process TLS servers, one connection
//! each:
//!
//! - a create, an enable and a disable: the instance read, then the write
//!   (`POST .../keysets/{keyset}/versions` with the `--body` file as given,
//!   the acknowledgement appended for its flag; `PATCH .../versions/
//!   {version}` with exactly the client's status body) with `Connection:
//!   close`, the connection ended with `close_notify`;
//! - the create's route cap, 131,072 bytes, the file's and the body's
//!   (the trust source's 65,536 not taken for it);
//! - a version of the `--tenant` and the `--keyset` at the revision the
//!   service writes is the applied `object`, the service's pending
//!   operation of a create or an enable (its plan of the `--keyset`, an
//!   enable's of the `--version`) is pending; a disable's 202 is exit 5;
//! - a created version, and a pending create's plan, of the body's status
//!   and window; a 2xx to a create or an enable without the
//!   acknowledgement, which the service refuses, exit 5;
//! - another instance sends no write, too little time left sends nothing;
//!   after the write was sent, an error of the catalogue is exit 1,
//!   `server_error`, another `auth_unavailable`, a cut-off or no answer
//!   within the idle wait exit 5.
//!
//! An applied create's and enable's answer is the service's own version
//! (`tests/fixtures/admin_bodies.v1.json`, `keyset_version_open` and
//! `keyset_version`, the serializer's bytes); the other answers, of another
//! revision, status, ID or window, and the pending operations are the
//! service's shapes, built here. Each test names, in a comment, the
//! mutants it kills.

use std::time::{Duration, Instant};

use skyoauth_operator::remote::{
    BodyError, Endpoint, ExpectedRevision, InstanceId, KEYSET_CREATE_KIND, KEYSET_ENABLE_KIND,
    KeysetWrite, MAX_KEYSET_BODY_BYTES, NotSent, Object, PathValue, ReadFailure, Remote,
    RemoteError, ServerName, Step, Waits, Written, recomputed_digest, write_keyset,
};

use super::{
    exchange::{
        INSTANCE, OTHER_INSTANCE, Reply, Script, Seen, Server, TEST_WAIT, client, fixture,
        good_server, identity, kept_identity, response,
    },
    reads::shared_body,
};

/// Waits with room for the write: its idle wait under the time left.
const WAITS: Waits = Waits {
    total: TEST_WAIT,
    idle: Duration::from_secs(5),
};

/// The create's `--body` file: the service's five members, a distinctive
/// value in the keys and in the provenance, whitespace after it, which an
/// appended member replaces.
const FILE: &str = concat!(
    r#"{"public_jwks":{"keys":[{"kty":"OKP","crv":"Ed25519","use":"sig","#,
    r#""x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"jwksneedle"}]},"#,
    r#""effective_at":1767225600000000,"expires_at":null,"status":"enabled","#,
    r#""provenance":{"ticket":"provneedle"}}"#,
    " \n"
);

/// The plan's text of [`FILE`]'s create, as the service writes it: its
/// members sorted, `public_jwks` the server's projection of the keys
/// (sorted by `kid`, only `alg`, `crv`, `e`, `n`, `x`, `y`, `kid` and
/// `kty`) and `provenance` compact, each as JSON text.
fn create_plan(keyset: &str) -> String {
    let jwks = r#"{"keys":[{"crv":"Ed25519","kid":"jwksneedle","kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#;
    serde_json::json!({
        "allowed_algorithms": ["EdDSA"],
        "effective_at_us": 1_767_225_600_000_000_i64,
        "expires_at_us": null,
        "fingerprint": "sha256:6a1cf5b2d7c84a3f",
        "keyset_id": keyset,
        "provenance": r#"{"ticket":"provneedle"}"#,
        "public_jwks": jwks,
        "requester_credential_id": "cred_requester",
        "status": "enabled",
        "version_id": "tkv_9",
    })
    .to_string()
}

/// The plan's text of an enable of `version`.
fn enable_plan(version: &str) -> String {
    serde_json::json!({
        "fingerprint": "sha256:6a1cf5b2d7c84a3f",
        "keyset_id": "tks_1",
        "requester_credential_id": "cred_requester",
        "version_id": version,
    })
    .to_string()
}

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

fn create(acknowledge_widening: bool) -> KeysetWrite {
    KeysetWrite::create(
        value("ten_a"),
        value("tks_1"),
        FILE.as_bytes(),
        acknowledge_widening,
    )
    .unwrap()
}

fn enable(expected_revision: &str, acknowledge_widening: bool) -> KeysetWrite {
    KeysetWrite::enable(
        value("ten_a"),
        value("tks_1"),
        value("tkv_1"),
        revision(expected_revision),
        acknowledge_widening,
    )
}

fn disable(expected_revision: &str) -> KeysetWrite {
    KeysetWrite::disable(
        value("ten_a"),
        value("tks_1"),
        value("tkv_1"),
        revision(expected_revision),
    )
}

/// A version of `ten_a`'s `tks_1` as the service writes it: no key.
fn version(id: &str, status: &str, revision: i64) -> String {
    format!(
        concat!(
            r#"{{"id":"{}","tenant_id":"ten_a","keyset_id":"tks_1","#,
            r#""fingerprint":"sha256:6a1cf5b2d7c84a3f","effective_at":1767225600000000,"#,
            r#""expires_at":null,"status":"{}","provenance":{{"ticket":"provneedle"}},"#,
            r#""revision":{}}}"#
        ),
        id, status, revision
    )
}

/// The service's pending operation of `ten_a` of `kind`, at
/// `expected_revision`, of `plan`, its digest recomputed.
fn operation(kind: &str, expected_revision: i64, plan: &str) -> String {
    let at = |digest: &str| {
        format!(
            concat!(
                r#"{{"id":"oper_1","tenant_id":"ten_a","actor_id":"adm_requester","kind":"{}","#,
                r#""request_digest":"{}","expected_revision":{},"#,
                r#""expires_at":1790086400123456,"plan":{},"outcome":"pending","revision":1}}"#
            ),
            kind,
            digest,
            expected_revision,
            serde_json::Value::String(plan.to_owned())
        )
    };
    let placeholder = at("KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI");
    let read = Object::operation(
        placeholder.as_bytes(),
        Some(&value("ten_a")),
        &value("oper_1"),
    )
    .unwrap();
    at(&recomputed_digest(&read).unwrap())
}

fn applied(object: &str) -> String {
    format!(r#"{{"result":"applied","object":{object}}}"#)
}

fn pending(operation: &str) -> String {
    format!(r#"{{"result":"pending","operation":{operation}}}"#)
}

/// The outcome of one write: its result, its steps, what the server saw
/// and the `Host` field's value.
struct Wrote {
    result: Result<Written, RemoteError>,
    steps: Vec<Step>,
    seen: Seen,
    host: String,
}

/// Runs `write` within `waits` against a server of one connection, served
/// by `script`. No error shows the endpoint, an ID or a byte of the body.
fn write_with(write: &KeysetWrite, waits: Waits, script: Script) -> Wrote {
    let fixture = fixture();
    let tls = client(&fixture, "client_ed25519");
    let server = Server::start(script);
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
    let mut steps = Vec::new();
    let start = Instant::now();
    let result = write_keyset(&remote, write, &mut |step| steps.push(step));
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
            "tks_",
            "tkv_",
            "jwksneedle",
            "provneedle",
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

/// Runs `write` against a server answering the instance read, then
/// `answer`.
fn write_answered(write: &KeysetWrite, answer: Vec<u8>) -> Wrote {
    let fixture = fixture();
    write_with(
        write,
        WAITS,
        Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(INSTANCE), answer]),
        ),
    )
}

/// The instance read's `GET`, not the connection's last.
fn instance_read(host: &str) -> Vec<u8> {
    format!(
        "GET /admin/v1/instance-identity HTTP/1.1\r\nHost: {host}\r\nAccept: \
         application/json\r\n\r\n"
    )
    .into_bytes()
}

/// The write `method` of `target` with `body`, the connection's last.
fn sent(method: &str, target: &str, host: &str, body: &str) -> Vec<u8> {
    format!(
        "{method} {target} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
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
const UNACCEPTED: RemoteError = RemoteError::WriteFailed(ReadFailure::Unaccepted);

/// [`FILE`] of the status and window of the shared fixture's
/// `keyset_version_open`, which the service copies into the version.
fn open_file() -> String {
    let file = FILE
        .replace("1767225600000000", "-5")
        .replace(r#""status":"enabled""#, r#""status":"disabled""#);
    assert!(file.contains(r#""effective_at":-5,"expires_at":null,"status":"disabled""#));
    file
}

// Mutants: `POST` and `PATCH` swapped; the tenant, the keyset or the
// version of the path wrong; the acknowledgement appended without its flag
// or dropped with it, or sent with a disable; the status member of another
// value; the write sent before the instance read, on another connection,
// or without `Connection: close`; no `close_notify` after the answer.
#[test]
fn each_write_is_sent_after_the_instance_read_on_one_connection() {
    let versions = "/admin/v1/tenants/ten_a/keysets/tks_1/versions";
    let one = "/admin/v1/tenants/ten_a/keysets/tks_1/versions/tkv_1";
    let file = open_file();
    let trimmed = file.trim_end();
    let acknowledged = format!(
        "{},\"acknowledge_widening\":true}}",
        &trimmed[..trimmed.len() - 1]
    );
    // The service's own versions where they fit: a new row at revision 1
    // for a create (`keyset_version_open`, of [`open_file`]'s status and
    // window), `tkv_1` enabled at 2 for an enable at 1 (`keyset_version`);
    // a disable's answer is built here.
    let created = shared_body("keyset_version_open");
    let enabled = shared_body("keyset_version");
    // Without the acknowledgement, the write is sent as it is, and a 2xx
    // contradicts the service, which refuses it: exit 5.
    for (write, method, target, body, status, answer) in [
        (
            KeysetWrite::create(value("ten_a"), value("tks_1"), file.as_bytes(), false).unwrap(),
            "POST",
            versions,
            file.clone(),
            "201 Created",
            created.clone(),
        ),
        (
            enable("1", false),
            "PATCH",
            one,
            r#"{"status":"enabled","expected_revision":1}"#.to_owned(),
            "200 OK",
            enabled.clone(),
        ),
    ] {
        let wrote = write_answered(&write, response(status, &applied(&answer)));
        let host = wrote.host.as_str();
        let code: u16 = status[..3].parse().unwrap();
        assert_eq!(wrote.steps, steps(code), "{method} {body}");
        assert_eq!(wrote.result.unwrap_err(), UNACKNOWLEDGED, "{method} {body}");
        assert_eq!(
            wrote.seen.requests,
            [instance_read(host), sent(method, target, host, &body)],
            "{method} {body}"
        );
        assert!(wrote.seen.close_notify, "{method} {body}");
    }
    for (write, method, target, body, status, answer) in [
        (
            KeysetWrite::create(value("ten_a"), value("tks_1"), file.as_bytes(), true).unwrap(),
            "POST",
            versions,
            acknowledged,
            "201 Created",
            created,
        ),
        (
            enable("1", true),
            "PATCH",
            one,
            r#"{"status":"enabled","expected_revision":1,"acknowledge_widening":true}"#.to_owned(),
            "200 OK",
            enabled,
        ),
        (
            disable("3"),
            "PATCH",
            one,
            r#"{"status":"disabled","expected_revision":3}"#.to_owned(),
            "200 OK",
            version("tkv_1", "disabled", 4),
        ),
    ] {
        let wrote = write_answered(&write, response(status, &applied(&answer)));
        let host = wrote.host.as_str();
        let code: u16 = status[..3].parse().unwrap();
        assert_eq!(wrote.steps, steps(code), "{method} {body}");
        let Ok(Written::Applied(object)) = wrote.result else {
            panic!("{method} {body}: not applied");
        };
        assert_eq!(object.members().len(), 9);
        assert_eq!(
            wrote.seen.requests,
            [instance_read(host), sent(method, target, host, &body)],
            "{method} {body}"
        );
        assert!(wrote.seen.close_notify, "{method} {body}");
    }
}

// Mutants: the create's cap off by one, or the trust source's 65,536
// taken for it (or the PATCH's for the create); the cap counted before
// the appended member, not after.
#[test]
fn a_create_sends_at_most_its_routes_128_kib() {
    // A file of `size` bytes: `{"a":"xx..x"}`.
    let file = |size: usize| format!("{{\"a\":\"{}\"}}", "x".repeat(size - 8));
    let at_cap = file(MAX_KEYSET_BODY_BYTES);
    let member = r#","acknowledge_widening":true"#;
    let with_member = file(MAX_KEYSET_BODY_BYTES - member.len());
    let mut acknowledged = with_member[..with_member.len() - 1].to_owned();
    acknowledged.push_str(member);
    acknowledged.push('}');
    assert_eq!(acknowledged.len(), 131_072);
    for (text, flag, body) in [
        (&at_cap, false, &at_cap),
        (&with_member, true, &acknowledged),
    ] {
        let write =
            KeysetWrite::create(value("ten_a"), value("tks_1"), text.as_bytes(), flag).unwrap();
        let answer = response("201 Created", &applied(&version("tkv_9", "enabled", 1)));
        let wrote = write_answered(&write, answer);
        // A 2xx contradicts the service (exit 5): without the flag, which
        // it requires, and with it, as the file has none of the status and
        // window the service requires. Both are sent.
        let refusal = if flag { UNACCEPTED } else { UNACKNOWLEDGED };
        assert_eq!(wrote.result.unwrap_err(), refusal);
        let host = wrote.host.as_str();
        assert_eq!(
            wrote.seen.requests[1],
            sent(
                "POST",
                "/admin/v1/tenants/ten_a/keysets/tks_1/versions",
                host,
                body
            )
        );
    }
    // One byte more, of the file or with the member: not built, nothing
    // sent (exit 3).
    let over = file(MAX_KEYSET_BODY_BYTES + 1);
    let create = |text: &str, flag| {
        KeysetWrite::create(value("ten_a"), value("tks_1"), text.as_bytes(), flag).unwrap_err()
    };
    assert_eq!(
        create(&over, false),
        BodyError::FileTooLarge(MAX_KEYSET_BODY_BYTES)
    );
    assert_eq!(
        create(&file(MAX_KEYSET_BODY_BYTES - member.len() + 1), true),
        BodyError::TooLarge(MAX_KEYSET_BODY_BYTES)
    );
    assert_eq!(
        create(&at_cap, true),
        BodyError::TooLarge(MAX_KEYSET_BODY_BYTES)
    );
    assert_eq!(MAX_KEYSET_BODY_BYTES, 131_072);
}

// Mutants: a 202 taken as applied, or a pending answer of 200 or 201 taken
// as pending; a disable's 202 taken as pending or of another shape than
// the contradiction; the pending operation's
// kind, expected revision (0 for a create, `--expected-revision` for an
// enable) or plan (its `keyset_id`, an enable's `version_id`, a create's
// `status`, `effective_at_us` and `expires_at_us`) not checked; a 202 to
// an unacknowledged create or enable taken as pending.
#[test]
fn a_202_is_pending_never_applied() {
    let created = operation(KEYSET_CREATE_KIND, 0, &create_plan("tks_1"));
    let enabled = operation(KEYSET_ENABLE_KIND, 7, &enable_plan("tkv_1"));
    for (write, answer) in [(create(false), &created), (enable("7", false), &enabled)] {
        let wrote = write_answered(&write, response("202 Accepted", &pending(answer)));
        assert_eq!(wrote.result.unwrap_err(), UNACKNOWLEDGED);
        assert_eq!(wrote.steps, steps(202));
    }
    let planned = |from: &str, to: &str| {
        let plan = create_plan("tks_1");
        assert!(plan.contains(from), "{from}");
        pending(&operation(KEYSET_CREATE_KIND, 0, &plan.replace(from, to)))
    };
    for answer in [
        planned(r#""status":"enabled""#, r#""status":"disabled""#),
        planned("1767225600000000", "1767225600000001"),
        planned(
            r#""expires_at_us":null"#,
            r#""expires_at_us":1798761600123456"#,
        ),
    ] {
        let wrote = write_answered(&create(true), response("202 Accepted", &answer));
        assert_eq!(wrote.result.unwrap_err(), SHAPE, "{answer}");
    }
    for (write, answer) in [(create(true), &created), (enable("7", true), &enabled)] {
        let wrote = write_answered(&write, response("202 Accepted", &pending(answer)));
        let Ok(Written::Pending(object)) = wrote.result else {
            panic!("not pending");
        };
        assert_eq!(object.members().len(), 10);
        assert_eq!(object.members()[0].0, "id");
        assert_eq!(wrote.steps, steps(202));
    }
    // A disable is never gated: the service applies it at once, so a 202
    // contradicts it.
    for answer in [
        pending(&enabled),
        pending(&enabled.replace(KEYSET_ENABLE_KIND, "trust_keyset_version_disable")),
    ] {
        let wrote = write_answered(&disable("7"), response("202 Accepted", &answer));
        let error = wrote.result.unwrap_err();
        assert_eq!(error, NEVER_PENDING, "{answer}");
        assert!(error.is_unknown());
        assert_eq!(wrote.seen.requests.len(), 2);
    }
    for (write, status, answer) in [
        (disable("7"), "200 OK", pending(&enabled)),
        (create(true), "201 Created", pending(&created)),
        (enable("7", true), "200 OK", pending(&enabled)),
        (create(true), "202 Accepted", pending(&enabled)),
        (enable("7", true), "202 Accepted", pending(&created)),
        (enable("6", true), "202 Accepted", pending(&enabled)),
        (enable("8", true), "202 Accepted", pending(&enabled)),
        (
            create(true),
            "202 Accepted",
            pending(&operation(KEYSET_CREATE_KIND, 1, &create_plan("tks_1"))),
        ),
        (
            create(true),
            "202 Accepted",
            pending(&operation(KEYSET_CREATE_KIND, 0, &create_plan("tks_2"))),
        ),
        (
            enable("7", true),
            "202 Accepted",
            pending(&operation(KEYSET_ENABLE_KIND, 7, &enable_plan("tkv_2"))),
        ),
        // An applied version answered with a 202, or with the other
        // write's status.
        (
            create(true),
            "202 Accepted",
            applied(&version("tkv_9", "enabled", 1)),
        ),
        (
            create(true),
            "200 OK",
            applied(&version("tkv_9", "enabled", 1)),
        ),
        (
            enable("3", true),
            "201 Created",
            applied(&version("tkv_1", "enabled", 4)),
        ),
    ] {
        let wrote = write_answered(&write, response(status, &answer));
        let error = wrote.result.unwrap_err();
        assert_eq!(error, SHAPE, "{status} {answer}");
        assert!(error.is_unknown());
        assert_eq!(wrote.seen.requests.len(), 2);
    }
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

// Mutants: a failure after a 2xx status line (a cut-off, a body over the
// cap, a 204) to an unacknowledged create or enable, or to a create of a
// body without its status and window, kept as that failure (whose
// reconcile says the service refused the write before writing); the 2xx
// status not looked for in what was received; such a failure of an
// acknowledged write of a whole body, or one before any 2xx status, taken
// as the contradiction; a failure after a disable's 202 kept, or one cut
// before its digits tell it is 202 taken for it.
#[test]
fn a_failure_after_a_2xx_status_contradicts_a_refused_write() {
    let created = applied(&version("tkv_9", "enabled", 1));
    let enabled = applied(&version("tkv_1", "enabled", 8));
    let incomplete = |flag| {
        KeysetWrite::create(
            value("ten_a"),
            value("tks_1"),
            br#"{"status":"enabled"}"#,
            flag,
        )
        .unwrap()
    };
    let cases = [
        (create(false), "201 Created", &created, UNACKNOWLEDGED),
        (enable("7", false), "200 OK", &enabled, UNACKNOWLEDGED),
        (incomplete(false), "201 Created", &created, UNACKNOWLEDGED),
        (incomplete(true), "201 Created", &created, UNACCEPTED),
    ];
    for (write, status, body, contradiction) in &cases {
        for answer in failed_after(status, body) {
            let wrote = write_answered(write, answer);
            assert_eq!(wrote.result.unwrap_err(), *contradiction, "{status}");
            assert_eq!(wrote.seen.requests.len(), 2);
        }
    }
    let cut_off = RemoteError::WriteFailed(ReadFailure::CutOff);
    for (write, status, body) in [
        (create(true), "201 Created", &created),
        (enable("7", true), "200 OK", &enabled),
        (
            disable("7"),
            "200 OK",
            &applied(&version("tkv_1", "disabled", 8)),
        ),
    ] {
        let [cut, over, empty] = failed_after(status, body);
        assert_eq!(write_answered(&write, cut).result.unwrap_err(), cut_off);
        for answer in [over, empty] {
            let error = write_answered(&write, answer).result.unwrap_err();
            assert!(
                matches!(error, RemoteError::WriteFailed(ReadFailure::Malformed(_))),
                "{error:?}"
            );
        }
    }
    for (write, _, _, contradiction) in &cases {
        // Cut off before the status's first digit, or inside a refusal's
        // status: the failure itself.
        let refused = response(
            "422 Unprocessable Entity",
            r#"{"error":"widening_not_acknowledged"}"#,
        );
        for at in [9, 10, 13] {
            assert_eq!(
                write_answered(write, refused[..at].to_vec())
                    .result
                    .unwrap_err(),
                cut_off,
                "{at}"
            );
        }
        // Cut off inside a status once its `2` came, which only a 2xx
        // begins with: the contradiction.
        let partial = response("201 Created", "{}");
        for at in [10, 11, 12] {
            assert_eq!(
                write_answered(write, partial[..at].to_vec())
                    .result
                    .unwrap_err(),
                *contradiction,
                "{at}"
            );
        }
    }
    // A disable's 202, cut off or over the cap: the contradiction; cut
    // before its digits tell it is 202 (`20`), the failure itself.
    let queued = pending(&operation(KEYSET_ENABLE_KIND, 7, &enable_plan("tkv_1")));
    let [cut, over, _] = failed_after("202 Accepted", &queued);
    for answer in [cut, over] {
        let error = write_answered(&disable("7"), answer).result.unwrap_err();
        assert_eq!(error, NEVER_PENDING);
    }
    let partial = response("202 Accepted", "{}");
    for (at, outcome) in [(12, NEVER_PENDING), (11, cut_off)] {
        let error = write_answered(&disable("7"), partial[..at].to_vec())
            .result
            .unwrap_err();
        assert_eq!(error, outcome, "{at}");
    }
}

const NEVER_PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::UnacknowledgedPending);

// Mutants: the applied version's revision not the one the service writes
// (a create's 1, an enable's or a disable's `--expected-revision`'s
// successor, replaced by the revision itself or the one after it); its
// status not the one written; its `id` not `--version`; its keyset or
// tenant not the flags'; its window not checked (a time outside the
// registry's range, an `expires_at` not after `effective_at`); a created
// version's status or window not the body's. A wrapping successor is not
// a mutant to kill: the shape takes no revision below 1, so `i64::MIN` is
// refused either way.
#[test]
fn an_applied_version_is_the_one_the_write_names() {
    let max = i64::MAX.to_string();
    let open = shared_body("keyset_version_open");
    let enabled = shared_body("keyset_version");
    assert!(open.contains(r#""effective_at":-5,"expires_at":null"#));
    assert!(enabled.contains(r#""effective_at":1767225600000000,"expires_at":1798761600123456"#));
    // A body of a window the service refuses (400, its `window`): a 201
    // echoing that window, which the version read's shape refuses too, is
    // the refused body's contradiction, never compared.
    let windowed = |file: &str| {
        KeysetWrite::create(value("ten_a"), value("tks_1"), file.as_bytes(), true).unwrap()
    };
    let wrote = write_answered(
        &windowed(&open_file()),
        response("201 Created", &applied(&open)),
    );
    assert!(matches!(wrote.result, Ok(Written::Applied(_))));
    for (file, answer) in [
        (
            open_file().replace("-5", "-210866803200000001"),
            open.replace(
                r#""effective_at":-5"#,
                r#""effective_at":-210866803200000001"#,
            ),
        ),
        (
            open_file().replace(r#""expires_at":null"#, r#""expires_at":-5"#),
            open.replace(r#""expires_at":null"#, r#""expires_at":-5"#),
        ),
    ] {
        let wrote = write_answered(&windowed(&file), response("201 Created", &applied(&answer)));
        assert_eq!(wrote.result.unwrap_err(), UNACCEPTED, "{answer}");
    }
    let new = version("tkv_9", "enabled", 1);
    for (write, status, answer) in [
        // Not [`FILE`]'s status or window.
        (create(true), "201 Created", version("tkv_9", "disabled", 1)),
        (
            create(true),
            "201 Created",
            new.replace("1767225600000000", "1767225600000001"),
        ),
        (
            create(true),
            "201 Created",
            new.replace(r#""expires_at":null"#, r#""expires_at":1798761600123456"#),
        ),
        (
            enable("1", true),
            "200 OK",
            enabled.replace("1798761600123456", "1767225600000000"),
        ),
        (
            enable("1", true),
            "200 OK",
            enabled.replace("1798761600123456", &i64::MAX.to_string()),
        ),
        (create(true), "201 Created", version("tkv_9", "enabled", 2)),
        (create(true), "201 Created", version("tkv_9", "enabled", 0)),
        (enable("3", true), "200 OK", version("tkv_1", "enabled", 3)),
        (enable("3", true), "200 OK", version("tkv_1", "enabled", 5)),
        (enable("3", true), "200 OK", version("tkv_1", "enabled", 1)),
        (enable("3", true), "200 OK", version("tkv_1", "disabled", 4)),
        (enable("3", true), "200 OK", version("tkv_2", "enabled", 4)),
        (disable("3"), "200 OK", version("tkv_1", "disabled", 3)),
        (disable("3"), "200 OK", version("tkv_1", "disabled", 5)),
        (disable("3"), "200 OK", version("tkv_1", "enabled", 4)),
        (
            disable(&max),
            "200 OK",
            version("tkv_1", "disabled", i64::MIN),
        ),
        (disable(&max), "200 OK", version("tkv_1", "disabled", 1)),
        (
            create(true),
            "201 Created",
            version("tkv_9", "enabled", 1).replace("tks_1", "tks_2"),
        ),
        (
            disable("3"),
            "200 OK",
            version("tkv_1", "disabled", 4).replace("ten_a", "ten_b"),
        ),
    ] {
        let wrote = write_answered(&write, response(status, &applied(&answer)));
        assert_eq!(wrote.result.unwrap_err(), SHAPE, "{answer}");
    }
}

// Mutants: the 1-vs-5 mapping of the write's answers inverted or merged;
// `auth_unavailable` with `Retry-After: 1` taken for unknown; a code with
// another status than its own taken as a refusal.
#[test]
fn each_answer_to_a_write_has_its_exit() {
    let unavailable_once = format!(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n\
         Content-Length: 28\r\nRetry-After: 1\r\nConnection: close\r\n\r\n{}",
        r#"{"error":"auth_unavailable"}"#
    )
    .into_bytes();
    // A cut-off of a refusal: one of a 2xx is a contradiction to this
    // unacknowledged enable (`a_failure_after_a_2xx_status_contradicts_a_refused_write`).
    let mut cut = response("409 Conflict", r#"{"error":"stale_revision"}"#);
    cut.truncate(cut.len() - 5);
    let error = |status: &str, code: &str| response(status, &format!("{{\"error\":\"{code}\"}}"));
    for (answer, outcome) in [
        (unavailable_once, RemoteError::NotApplied),
        (
            error("422 Unprocessable Entity", "widening_not_acknowledged"),
            RemoteError::Refused("widening_not_acknowledged"),
        ),
        (
            error("409 Conflict", "stale_revision"),
            RemoteError::Refused("stale_revision"),
        ),
        (
            error("409 Conflict", "conflict"),
            RemoteError::Refused("conflict"),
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
            error("503 Service Unavailable", "auth_unavailable"),
            RemoteError::WriteAnswered("auth_unavailable"),
        ),
        (
            error("500 Internal Server Error", "server_error"),
            RemoteError::WriteAnswered("server_error"),
        ),
        (
            error("422 Unprocessable Entity", "conflict"),
            RemoteError::WriteFailed(ReadFailure::MismatchedPair),
        ),
        (cut, RemoteError::WriteFailed(ReadFailure::CutOff)),
    ] {
        let wrote = write_answered(&enable("3", false), answer);
        let error = wrote.result.unwrap_err();
        assert_eq!(error, outcome);
        let refused = matches!(outcome, RemoteError::NotApplied | RemoteError::Refused(_));
        assert_eq!(error.is_refusal(), refused, "{outcome:?}");
        assert_eq!(error.is_unknown(), !refused, "{outcome:?}");
        assert_eq!(wrote.seen.requests.len(), 2, "{outcome:?}");
    }
}

// Mutants: the instance read not made before the write, or its mismatch
// not stopping it; the write sent with less time left than its idle wait;
// a write the server read and never answered taken for "nothing changed".
#[test]
fn a_write_is_sent_only_after_a_matching_instance_read() {
    let fixture = fixture();
    let answer = response("201 Created", &applied(&version("tkv_9", "enabled", 1)));
    for replies in [
        vec![kept_identity(OTHER_INSTANCE), answer.clone()],
        vec![identity(INSTANCE), answer.clone()],
    ] {
        let wrote = write_with(
            &create(true),
            WAITS,
            Script::Tls(good_server(&fixture), Reply::Exchanges(replies)),
        );
        assert!(!wrote.result.unwrap_err().is_unknown());
        assert_eq!(wrote.seen.requests.len(), 1);
    }
    let wrote = write_with(
        &create(true),
        Waits {
            total: TEST_WAIT,
            idle: TEST_WAIT,
        },
        Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(INSTANCE), answer]),
        ),
    );
    assert_eq!(
        wrote.result.unwrap_err(),
        RemoteError::WriteNotSent(NotSent::TimeLeft)
    );
    assert_eq!(wrote.seen.requests.len(), 1);
    let wrote = write_with(
        &disable("3"),
        Waits {
            total: TEST_WAIT,
            idle: Duration::from_secs(1),
        },
        Script::Tls(
            good_server(&fixture),
            Reply::Unanswered(vec![kept_identity(INSTANCE)]),
        ),
    );
    let error = wrote.result.unwrap_err();
    assert_eq!(error, RemoteError::WriteFailed(ReadFailure::IdleWait));
    assert!(error.is_unknown());
    assert!(wrote.seen.requests[1].ends_with(br#"{"status":"disabled","expected_revision":3}"#));
}
