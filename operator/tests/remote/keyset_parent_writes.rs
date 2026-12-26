//! The trust keyset writes
//! (`skyoauth_operator::remote::write_keyset_parent`, IR-052) against
//! `exchange`'s in-process TLS servers, one connection each:
//!
//! - the instance read, then `POST /admin/v1/tenants/{tenant}/keysets` (a
//!   create) with `{"name":N,"status":S}`, or
//!   `PATCH /admin/v1/tenants/{tenant}/keysets/{keyset}` (an update) with
//!   `{"name":N,"status":S,"expected_revision":R}`, `N` the name as the
//!   service writes a JSON string, `"acknowledge_widening":true` appended
//!   for the flag, each with `Connection: close`, the connection ended with
//!   `close_notify`;
//! - the keyset the write applied, of the `--tenant`, with the name and
//!   status sent: a create's at revision 1, an update's the `--keyset` at
//!   the next revision; or (only with the flag) the pending operation of
//!   the write's kind, its plan the service's four members;
//! - any 2xx to a create sent without the flag, the 202 to an update to
//!   `disabled`, or to one to `enabled` sent without the flag, whole or
//!   failed after its status line: exit 5 of that contradiction; a 200 to
//!   an update sent without the flag is the service's;
//! - a name the column never stores (empty, over 2048 bytes, a space or a
//!   control character) still sent, its 400 exit 1, any 2xx to it exit 5
//!   of that contradiction;
//! - another instance sends no write; after the write was sent, an error of
//!   the catalogue is exit 1, `server_error` or a cut-off exit 5.
//!
//! The service's own keysets and pending operations
//! (`tests/fixtures/admin_bodies.v1.json`, `keyset`, `keyset_disabled`,
//! `operation_keyset_create` and `operation_keyset_enable`) are the
//! serializer's bytes; the other answers are built here. Each test names,
//! in a comment, the mutants it kills.

use std::time::{Duration, Instant};

use skyoauth_operator::remote::{
    Endpoint, ExpectedRevision, InstanceId, KEYSET_PARENT_CREATE_KIND, KEYSET_PARENT_ENABLE_KIND,
    KeysetBodyTooLarge, KeysetParentVerb, KeysetParentWrite, PathValue, ReadFailure, Remote,
    RemoteError, ServerName, Step, Waits, Written, write_keyset_parent,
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

/// The tenant `ten_a`'s keysets.
const KEYSETS: &str = "/admin/v1/tenants/ten_a/keysets";

/// The `keyset` fixture's name.
const NAME: &str = "partner-\"keys\"-\u{e9}";

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

fn id(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

/// The create of [`NAME`] in `ten_a`, enabled: the `keyset` fixture, or
/// with the flag the `operation_keyset_create` fixture.
fn create(acknowledge_widening: bool) -> KeysetParentWrite {
    KeysetParentWrite::create(id("ten_a"), NAME, true, acknowledge_widening).unwrap()
}

/// The update of `kset_2` of `ten_a` at 2 to `legacy`, disabled: the
/// `keyset_disabled` fixture.
fn disable(acknowledge_widening: bool) -> KeysetParentWrite {
    KeysetParentWrite::update(
        id("ten_a"),
        id("kset_2"),
        "legacy",
        false,
        revision("2"),
        acknowledge_widening,
    )
    .unwrap()
}

/// The update of `kset_2` of `ten_a` at 3 to `legacy-2`, enabled: with the
/// flag, the `operation_keyset_enable` fixture.
fn enable(acknowledge_widening: bool) -> KeysetParentWrite {
    KeysetParentWrite::update(
        id("ten_a"),
        id("kset_2"),
        "legacy-2",
        true,
        revision("3"),
        acknowledge_widening,
    )
    .unwrap()
}

struct Wrote {
    result: Result<Written, RemoteError>,
    steps: Vec<Step>,
    seen: Seen,
    host: String,
}

/// Runs `write` for [`INSTANCE`] against a server answering the instance
/// read of `served`, then `answer`. No error shows the endpoint, an
/// instance ID, the tenant, the keyset or the name.
fn write_to(write: &KeysetParentWrite, served: &str, answer: Vec<u8>) -> Wrote {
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
    let result = write_keyset_parent(&remote, write, &mut |step| steps.push(step));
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
            "kset_",
            "partner",
            "legacy",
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

fn write_answered(write: &KeysetParentWrite, answer: Vec<u8>) -> Wrote {
    write_to(write, INSTANCE, answer)
}

fn applied(object: &str) -> String {
    format!(r#"{{"result":"applied","object":{object}}}"#)
}

fn pending(operation: &str) -> String {
    format!(r#"{{"result":"pending","operation":{operation}}}"#)
}

/// The fixture's keyset as a create answers it (revision 1).
fn created() -> Vec<u8> {
    response("201 Created", &applied(&shared_body("keyset")))
}

/// The fixture's keyset `kset_2` at revision 3: `legacy`, disabled.
fn at_3() -> Vec<u8> {
    response("200 OK", &applied(&shared_body("keyset_disabled")))
}

/// The fixture's pending create of [`NAME`].
fn queued_create() -> Vec<u8> {
    response(
        "202 Accepted",
        &pending(&shared_body("operation_keyset_create")),
    )
}

/// The fixture's pending re-enable of `kset_2` at 3 as `legacy-2`.
fn queued_enable() -> Vec<u8> {
    response(
        "202 Accepted",
        &pending(&shared_body("operation_keyset_enable")),
    )
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);

// Mutants: a create not a `POST` of the tenant's keysets, its body not the
// name and status, or its name not escaped as the service writes it; an
// update not a `PATCH` of its keyset with the name, status and revision;
// the flag's member not appended, or appended without the flag; the tenant
// or the keyset left out of the path; the write sent before the instance
// read, on another connection, or without `Connection: close`; no
// `close_notify` after the answer; the service's own answers (applied and
// pending) not taken.
#[test]
fn each_write_is_sent_after_the_instance_read_on_one_connection() {
    let one = format!("{KEYSETS}/kset_2");
    for (write, verb, method, target, body, answer, status, is_pending) in [
        (
            create(true),
            KeysetParentVerb::Create,
            "POST",
            KEYSETS,
            "{\"name\":\"partner-\\\"keys\\\"-\u{e9}\",\"status\":\"enabled\",\
             \"acknowledge_widening\":true}",
            created(),
            201,
            false,
        ),
        (
            create(true),
            KeysetParentVerb::Create,
            "POST",
            KEYSETS,
            "{\"name\":\"partner-\\\"keys\\\"-\u{e9}\",\"status\":\"enabled\",\
             \"acknowledge_widening\":true}",
            queued_create(),
            202,
            true,
        ),
        (
            disable(false),
            KeysetParentVerb::Update,
            "PATCH",
            one.as_str(),
            r#"{"name":"legacy","status":"disabled","expected_revision":2}"#,
            at_3(),
            200,
            false,
        ),
        (
            disable(true),
            KeysetParentVerb::Update,
            "PATCH",
            one.as_str(),
            r#"{"name":"legacy","status":"disabled","expected_revision":2,"acknowledge_widening":true}"#,
            at_3(),
            200,
            false,
        ),
        (
            enable(true),
            KeysetParentVerb::Update,
            "PATCH",
            one.as_str(),
            r#"{"name":"legacy-2","status":"enabled","expected_revision":3,"acknowledge_widening":true}"#,
            queued_enable(),
            202,
            true,
        ),
    ] {
        assert_eq!(write.verb(), verb);
        assert!(!write.sends_unaccepted_body());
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
        match wrote.result {
            Ok(Written::Applied(object)) if !is_pending => {
                assert_eq!(object.members().len(), 5, "{body}");
            }
            Ok(Written::Pending(operation)) if is_pending => {
                assert_eq!(operation.members().len(), 10, "{body}");
            }
            other => panic!("{body}: {other:?}"),
        }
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

// Mutants: a create's answer of another tenant, name or status, or at
// another revision, taken; an update's answer of another tenant, keyset,
// name or status, or at another revision, taken; a created answer's status
// code swapped with an update's; a member's shape not checked in an
// applied answer (a member more or one missing among them).
#[test]
fn an_answer_of_another_keyset_or_state_is_exit_5() {
    let first = shared_body("keyset");
    let last = shared_body("keyset_disabled");
    let answered = |status: &str, object: &str| response(status, &applied(object));
    let created = |from: &str, to: &str| answered("201 Created", &first.replace(from, to));
    let updated = |from: &str, to: &str| answered("200 OK", &last.replace(from, to));
    for (write, answer) in [
        (create(true), answered("200 OK", &first)),
        (
            create(true),
            created("partner-\\\"keys\\\"", "partner-keys"),
        ),
        (create(true), created(r#""enabled""#, r#""disabled""#)),
        (create(true), created(r#""revision":1"#, r#""revision":2"#)),
        (
            create(true),
            created(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
        ),
        (create(true), created(r#""id":"kset_1""#, r#""id":"""#)),
        (
            create(true),
            created(r#""revision":1}"#, r#""revision":1,"kind":"x"}"#),
        ),
        (create(true), created(r#""status":"enabled","#, "")),
        (disable(false), answered("201 Created", &last)),
        (disable(false), answered("200 OK", &first)),
        (
            disable(false),
            updated(r#""id":"kset_2""#, r#""id":"kset_3""#),
        ),
        (
            disable(false),
            updated(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
        ),
        (disable(false), updated("legacy", "Legacy")),
        (disable(false), updated(r#""disabled""#, r#""enabled""#)),
        (
            disable(false),
            updated(r#""revision":3"#, r#""revision":4"#),
        ),
        (
            disable(false),
            updated(r#""revision":3"#, r#""revision":2"#),
        ),
        (
            enable(false),
            updated(r#""name":"legacy""#, r#""name":"legacy-2""#),
        ),
    ] {
        let wrote = write_answered(&write, answer);
        assert_eq!(wrote.result.unwrap_err(), SHAPE, "{write:?}");
        assert_eq!(wrote.seen.requests.len(), 2);
    }
    // An update to enabled, sent without the flag, answered 200: the
    // service applies an update of an enabled keyset at once.
    let enabled = last
        .replace(r#""name":"legacy""#, r#""name":"legacy-2""#)
        .replace(r#""disabled""#, r#""enabled""#)
        .replace(r#""revision":3"#, r#""revision":4"#);
    let wrote = write_answered(&enable(false), response("200 OK", &applied(&enabled)));
    assert!(
        matches!(wrote.result, Ok(Written::Applied(_))),
        "{:?}",
        wrote.result
    );
}

/// The canonical plan text of the shared fixture's operation `name`.
fn shared_plan(name: &str) -> String {
    let operation: serde_json::Value = serde_json::from_str(&shared_body(name)).unwrap();
    operation["plan"].as_str().unwrap().to_owned()
}

/// The shared operation `name` with `plan` (canonical text) as its plan,
/// written as the service writes a string, each of `edits` (from, to)
/// applied to the operation's text after: its members kept in order.
fn replanned(name: &str, plan: &str, edits: &[(&str, &str)]) -> Vec<u8> {
    let quoted = |plan: &str| serde_json::to_string(plan).unwrap();
    let body = shared_body(name);
    let stored = quoted(&shared_plan(name));
    assert!(body.contains(&stored), "{name}");
    let mut text = body.replacen(&stored, &quoted(plan), 1);
    for (from, to) in edits {
        assert!(text.contains(from), "{from}");
        text = text.replacen(from, to, 1);
    }
    response("202 Accepted", &pending(&text))
}

// Mutants: a pending operation of the other kind, of another tenant, at
// another expected revision, not pending or at another revision of its
// own, taken; its plan's name or (a create's) status not compared with
// those sent, or (a re-enable's) `keyset_id` not compared with the
// `--keyset`; a plan of other members, a member more or one missing, or a
// name the column never stores taken; a pending answer to a write without
// the flag taken.
#[test]
fn a_pending_answer_of_another_write_is_exit_5() {
    let create_plan = shared_plan("operation_keyset_create");
    let enable_plan = shared_plan("operation_keyset_enable");
    // The fixtures' own plans, read back, are taken.
    for (write, answer) in [
        (
            create(true),
            replanned("operation_keyset_create", &create_plan, &[]),
        ),
        (
            enable(true),
            replanned("operation_keyset_enable", &enable_plan, &[]),
        ),
    ] {
        let wrote = write_answered(&write, answer);
        assert!(matches!(wrote.result, Ok(Written::Pending(_))), "{write:?}");
    }
    let swap = |plan: &str, from: &str, to: &str| {
        assert!(plan.contains(from), "{from}");
        plan.replacen(from, to, 1)
    };
    let create_answers = [
        replanned(
            "operation_keyset_create",
            &create_plan,
            &[(KEYSET_PARENT_CREATE_KIND, KEYSET_PARENT_ENABLE_KIND)],
        ),
        replanned(
            "operation_keyset_create",
            &create_plan,
            &[(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#)],
        ),
        replanned(
            "operation_keyset_create",
            &create_plan,
            &[(r#""expected_revision":0"#, r#""expected_revision":1"#)],
        ),
        replanned(
            "operation_keyset_create",
            &create_plan,
            &[(r#""outcome":"pending""#, r#""outcome":"approved""#)],
        ),
        replanned(
            "operation_keyset_create",
            &create_plan,
            &[(r#""revision":1}"#, r#""revision":2}"#)],
        ),
        replanned(
            "operation_keyset_create",
            &swap(&create_plan, "partner-", "Partner-"),
            &[],
        ),
        replanned(
            "operation_keyset_create",
            &swap(
                &create_plan,
                r#""status":"enabled""#,
                r#""status":"disabled""#,
            ),
            &[],
        ),
        replanned(
            "operation_keyset_create",
            &swap(&create_plan, "partner-", "partner -"),
            &[],
        ),
        replanned(
            "operation_keyset_create",
            &swap(&create_plan, r#","status":"enabled""#, ""),
            &[],
        ),
        replanned(
            "operation_keyset_create",
            &swap(
                &create_plan,
                r#""status":"enabled""#,
                r#""status":"enabled","x":"y""#,
            ),
            &[],
        ),
        replanned("operation_keyset_create", &enable_plan, &[]),
        queued_enable(),
    ];
    for answer in create_answers {
        let wrote = write_answered(&create(true), answer);
        assert_eq!(wrote.result.unwrap_err(), SHAPE);
    }
    let enable_answers = [
        replanned(
            "operation_keyset_enable",
            &enable_plan,
            &[(KEYSET_PARENT_ENABLE_KIND, KEYSET_PARENT_CREATE_KIND)],
        ),
        replanned(
            "operation_keyset_enable",
            &enable_plan,
            &[(r#""expected_revision":3"#, r#""expected_revision":4"#)],
        ),
        replanned(
            "operation_keyset_enable",
            &enable_plan,
            &[(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#)],
        ),
        replanned(
            "operation_keyset_enable",
            &swap(
                &enable_plan,
                r#""keyset_id":"kset_2""#,
                r#""keyset_id":"kset_1""#,
            ),
            &[],
        ),
        replanned(
            "operation_keyset_enable",
            &swap(&enable_plan, r#""name":"legacy-2""#, r#""name":"legacy""#),
            &[],
        ),
        replanned(
            "operation_keyset_enable",
            &swap(
                &enable_plan,
                r#""prior_name":"legacy""#,
                r#""prior_name":"""#,
            ),
            &[],
        ),
        replanned(
            "operation_keyset_enable",
            &swap(&enable_plan, r#","prior_name":"legacy""#, ""),
            &[],
        ),
        replanned("operation_keyset_enable", &create_plan, &[]),
        queued_create(),
    ];
    for answer in enable_answers {
        let wrote = write_answered(&enable(true), answer);
        assert_eq!(wrote.result.unwrap_err(), SHAPE);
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

// Mutants: any 2xx to a create sent without the flag, whole or failed after
// its status line, taken as applied, pending or another failure; the 202 to
// an update to `disabled` (with the flag or without) or to an update to
// `enabled` sent without the flag taken as pending, or given the other's
// failure; a 2xx that fails after its status line otherwise taken for a
// contradiction; a cut-off before the status's digits taken for one.
#[test]
fn a_status_the_service_never_answers_contradicts_it() {
    let unacknowledged = RemoteError::WriteFailed(ReadFailure::Unacknowledged);
    let unacknowledged_pending = RemoteError::WriteFailed(ReadFailure::UnacknowledgedPending);
    let never_pending = RemoteError::WriteFailed(ReadFailure::NeverPending);
    let cut_off = RemoteError::WriteFailed(ReadFailure::CutOff);
    let created_body = applied(&shared_body("keyset"));
    let create_pending = pending(&shared_body("operation_keyset_create"));
    let enable_pending = pending(&shared_body("operation_keyset_enable"));
    let write = create(false);
    assert!(write.is_unacknowledged());
    assert!(!create(true).is_unacknowledged() && !enable(false).is_unacknowledged());
    let mut answers = vec![
        response("201 Created", &created_body),
        response("200 OK", &created_body),
        response("202 Accepted", &create_pending),
    ];
    answers.extend(failed_after("201 Created", &created_body));
    answers.extend(failed_after("202 Accepted", &create_pending));
    for answer in answers {
        let wrote = write_answered(&write, answer);
        assert_eq!(wrote.result.unwrap_err(), unacknowledged);
        let sent = "{\"name\":\"partner-\\\"keys\\\"-\u{e9}\",\"status\":\"enabled\"}";
        assert!(wrote.seen.requests[1].ends_with(sent.as_bytes()));
    }
    for (write, failure) in [
        (disable(false), &never_pending),
        (disable(true), &never_pending),
        (enable(false), &unacknowledged_pending),
    ] {
        let wrote = write_answered(&write, response("202 Accepted", &enable_pending));
        assert_eq!(wrote.result.unwrap_err(), *failure, "{write:?}");
        for answer in failed_after("202 Accepted", &enable_pending) {
            let wrote = write_answered(&write, answer);
            assert_eq!(wrote.result.unwrap_err(), *failure, "{write:?}");
        }
        let accepted = response("202 Accepted", &enable_pending);
        for at in [9, 10, 11] {
            let wrote = write_answered(&write, accepted[..at].to_vec());
            assert_eq!(wrote.result.unwrap_err(), cut_off, "{at}");
        }
        let [cut, _] = failed_after("200 OK", &applied(&shared_body("keyset_disabled")));
        assert_eq!(write_answered(&write, cut).result.unwrap_err(), cut_off);
    }
    // With the flag, a 202 to an update to enabled is the pending re-enable.
    let wrote = write_answered(&enable(true), queued_enable());
    assert!(matches!(wrote.result, Ok(Written::Pending(_))));
}

// Mutants: a name the column never stores (empty, with a space, a NUL or
// another control character, or over 2048 bytes) not sent as given (or not
// sent); its 400 not exit 1; a 2xx (success) to it, whole or failed after
// its status line, taken as applied or pending, or as another failure; a
// name the column stores classed with it; the bound on the body dropped or
// off (the longest stored name, every byte escaped, in the widest update).
#[test]
fn a_name_the_column_never_stores_is_sent_and_any_2xx_to_it_is_exit_5() {
    let unaccepted = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);
    let refused = response("400 Bad Request", r#"{"error":"invalid_request"}"#);
    let long = "n".repeat(2049);
    let long_body =
        format!(r#"{{"name":"{long}","status":"enabled","acknowledge_widening":true}}"#);
    for (write, status, answer, body) in [
        (
            KeysetParentWrite::create(id("ten_a"), "", true, true).unwrap(),
            "201 Created",
            applied(&shared_body("keyset")),
            r#"{"name":"","status":"enabled","acknowledge_widening":true}"#.to_owned(),
        ),
        (
            KeysetParentWrite::create(id("ten_a"), "a b", true, true).unwrap(),
            "201 Created",
            applied(&shared_body("keyset")),
            r#"{"name":"a b","status":"enabled","acknowledge_widening":true}"#.to_owned(),
        ),
        (
            KeysetParentWrite::create(id("ten_a"), "a\0b", true, true).unwrap(),
            "201 Created",
            applied(&shared_body("keyset")),
            r#"{"name":"a\u0000b","status":"enabled","acknowledge_widening":true}"#.to_owned(),
        ),
        (
            KeysetParentWrite::create(id("ten_a"), &long, true, true).unwrap(),
            "201 Created",
            applied(&shared_body("keyset")),
            long_body,
        ),
        (
            KeysetParentWrite::update(
                id("ten_a"),
                id("kset_2"),
                "\u{85}",
                false,
                revision("2"),
                false,
            )
            .unwrap(),
            "200 OK",
            applied(&shared_body("keyset_disabled")),
            "{\"name\":\"\u{85}\",\"status\":\"disabled\",\"expected_revision\":2}".to_owned(),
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
    for write in [create(true), disable(false), enable(true)] {
        assert!(!write.sends_unaccepted_body(), "{write:?}");
    }
    // The longest name the column stores, each byte escaped, in the widest
    // update: within the bound.
    let longest = "\"".repeat(2048);
    let widest = KeysetParentWrite::update(
        id("ten_a"),
        id("kset_2"),
        &longest,
        false,
        revision("9223372036854775807"),
        true,
    );
    assert!(!widest.unwrap().sends_unaccepted_body());
    let escaped = "\\\"".repeat(2048);
    let enabled = shared_body("keyset_disabled")
        .replace("legacy", &escaped)
        .replace(r#""disabled""#, r#""enabled""#)
        .replace(r#""revision":3"#, r#""revision":9223372036854775807"#);
    let enable = KeysetParentWrite::update(
        id("ten_a"),
        id("kset_2"),
        &longest,
        true,
        revision("9223372036854775806"),
        false,
    )
    .unwrap();
    let wrote = write_answered(&enable, response("200 OK", &applied(&enabled)));
    assert!(matches!(wrote.result, Ok(Written::Applied(_))));
    // A body over the route's bound is refused before any connection.
    let huge = "n".repeat(65_536);
    assert_eq!(
        KeysetParentWrite::create(id("ten_a"), &huge, true, true).err(),
        Some(KeysetBodyTooLarge)
    );
    assert_eq!(
        KeysetParentWrite::update(
            id("ten_a"),
            id("kset_2"),
            &huge,
            false,
            revision("2"),
            false
        )
        .err(),
        Some(KeysetBodyTooLarge)
    );
}

// Mutants: the 1-vs-5 mapping of a keyset write's answers inverted or
// merged (the service's `widening_not_acknowledged`, `conflict`,
// `stale_revision`, `not_found` and `tenant_disabled` included); the write
// sent after an instance read of another instance.
#[test]
fn each_answer_to_a_keyset_write_has_its_exit() {
    let error = |status: &str, code: &str| response(status, &format!("{{\"error\":\"{code}\"}}"));
    for write in [create(false), create(true), disable(false), enable(true)] {
        for (answer, outcome) in [
            (
                error("422 Unprocessable Entity", "widening_not_acknowledged"),
                RemoteError::Refused("widening_not_acknowledged"),
            ),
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
