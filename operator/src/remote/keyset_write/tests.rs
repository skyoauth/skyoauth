use super::*;
use crate::remote::{
    body::{FlagMember, MAX_BODY_BYTES, MAX_KEYSET_BODY_BYTES},
    client::ReadFailure,
    http::{MAX_WRITE_BODY_BYTES, Method},
};

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

const FILE: &[u8] = br#"{"status":"enabled","effective_at":1}"#;

fn create(acknowledge_widening: bool) -> KeysetWrite {
    KeysetWrite::create(value("ten_a"), value("ks_1"), FILE, acknowledge_widening).unwrap()
}

fn enable(acknowledge_widening: bool) -> KeysetWrite {
    KeysetWrite::enable(
        value("ten_a"),
        value("ks_1"),
        value("kv_1"),
        revision("7"),
        acknowledge_widening,
    )
}

fn disable() -> KeysetWrite {
    KeysetWrite::disable(value("ten_a"), value("ks_1"), value("kv_1"), revision("7"))
}

/// A keyset version as a `get` reads it.
fn version(tenant: &str, keyset: &str, id: &str, status: &str, revision: i64) -> String {
    format!(
        concat!(
            r#"{{"id":"{}","tenant_id":"{}","keyset_id":"{}","#,
            r#""fingerprint":"sha256:abc","effective_at":1,"expires_at":null,"#,
            r#""status":"{}","provenance":{{"source":"x"}},"revision":{}}}"#
        ),
        id, tenant, keyset, status, revision
    )
}

/// A pending operation of `tenant` as a `get` reads it: `kind`,
/// `expected_revision`, its own revision 1, its plan's `keyset_id` `ks_1`
/// and `version_id` `kv_1`.
fn operation(tenant: &str, kind: &str, expected_revision: &str) -> String {
    format!(
        concat!(
            r#"{{"id":"op_1","tenant_id":"{}","actor_id":"adm_1","kind":"{}","#,
            r#""request_digest":"KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI","#,
            r#""expected_revision":{},"expires_at":1790086400123456,"#,
            r#""plan":"{{\"fingerprint\":\"f\",\"keyset_id\":\"ks_1\",\"version_id\":\"kv_1\"}}","#,
            r#""outcome":"pending","revision":1}}"#
        ),
        tenant, kind, expected_revision
    )
}

fn applied(object: &str) -> Vec<u8> {
    format!(r#"{{"result":"applied","object":{object}}}"#).into_bytes()
}

fn pending(operation: &str) -> Vec<u8> {
    format!(r#"{{"result":"pending","operation":{operation}}}"#).into_bytes()
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);

fn is_applied(answer: Result<Written, RemoteError>) -> bool {
    matches!(answer, Ok(Written::Applied(_)))
}

fn is_pending(answer: Result<Written, RemoteError>) -> bool {
    matches!(answer, Ok(Written::Pending(_)))
}

fn refused(write: &KeysetWrite, status: u16, body: &[u8]) {
    assert_eq!(
        write.answer(status, body).unwrap_err(),
        SHAPE,
        "{:?} {status} {}",
        write.verb(),
        String::from_utf8_lossy(body)
    );
}

// Mutants: `POST` and `PATCH` swapped; the tenant, the keyset or the
// version left out of the path; the acknowledgement appended without its
// flag or dropped with it, or sent with a disable; the status member of
// another value; `Connection: close` left off the write.
#[test]
fn each_write_sends_its_method_path_and_body() {
    let versions = "/admin/v1/tenants/ten_a/keysets/ks_1/versions";
    let at = "/admin/v1/tenants/ten_a/keysets/ks_1/versions/kv_1";
    for (write, verb, method, target, body) in [
        (
            create(false),
            KeysetVerb::Create,
            Method::Post,
            versions,
            r#"{"status":"enabled","effective_at":1}"#,
        ),
        (
            create(true),
            KeysetVerb::Create,
            Method::Post,
            versions,
            r#"{"status":"enabled","effective_at":1,"acknowledge_widening":true}"#,
        ),
        (
            enable(false),
            KeysetVerb::Enable,
            Method::Patch,
            at,
            r#"{"status":"enabled","expected_revision":7}"#,
        ),
        (
            enable(true),
            KeysetVerb::Enable,
            Method::Patch,
            at,
            r#"{"status":"enabled","expected_revision":7,"acknowledge_widening":true}"#,
        ),
        (
            disable(),
            KeysetVerb::Disable,
            Method::Patch,
            at,
            r#"{"status":"disabled","expected_revision":7}"#,
        ),
    ] {
        assert_eq!(write.verb(), verb);
        let request = write.request();
        assert_eq!(request.method(), method);
        assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        let name = if method == Method::Post {
            "POST"
        } else {
            "PATCH"
        };
        assert_eq!(
            String::from_utf8(request.bytes("h:1", true)).unwrap(),
            format!(
                "{name} {target} HTTP/1.1\r\nHost: h:1\r\nAccept: application/json\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\nConnection: \
                 close\r\n\r\n{body}",
                body.len()
            )
        );
        assert_eq!(format!("{write:?}"), "KeysetWrite(..)");
    }
}

// Mutants: the create's cap off by one, or the trust source's 64 KiB
// taken for it; the cap after the member dropped; a file the scanner
// refuses building a write.
#[test]
fn a_create_takes_at_most_128_kib_of_input() {
    let file = |size: usize| format!("{{\"a\":\"{}\"}}", "x".repeat(size - 8)).into_bytes();
    let create = |file: &[u8], flag| KeysetWrite::create(value("ten_a"), value("ks_1"), file, flag);
    let whole = file(MAX_KEYSET_BODY_BYTES);
    let sent = create(&whole, false).unwrap().request();
    assert!(sent.bytes("h:1", true).ends_with(&whole));
    let between = file(MAX_BODY_BYTES + 1);
    assert!(create(&between, true).is_ok());
    let mut over = whole.clone();
    over.push(b' ');
    for flag in [false, true] {
        assert_eq!(
            create(&over, flag).unwrap_err(),
            BodyError::FileTooLarge(MAX_KEYSET_BODY_BYTES)
        );
    }
    assert_eq!(
        create(&whole, true).unwrap_err(),
        BodyError::TooLarge(MAX_KEYSET_BODY_BYTES)
    );
    let member = r#","acknowledge_widening":true"#.len();
    let fits = file(MAX_KEYSET_BODY_BYTES - member);
    let sent = create(&fits, true).unwrap().request();
    assert!(
        sent.bytes("h:1", true)
            .ends_with(br#""acknowledge_widening":true}"#)
    );
    assert_eq!(
        create(br#"{"acknowledge_widening":true}"#, true).unwrap_err(),
        BodyError::FlagMember(FlagMember::AcknowledgeWidening)
    );
}

// Mutants: a create's 201 and an enable's or a disable's 200 accepted for
// each other; the `id` of an enable or a disable not checked against
// `--version`; the status written not checked; the object not held to the
// keyset version read's shape and window, its `tenant_id` to `--tenant` or
// its `keyset_id` to `--keyset`.
#[test]
fn an_applied_answer_is_the_writes_status_and_its_version() {
    let new = version("ten_a", "ks_1", "kv_9", "enabled", 1);
    let enabled = version("ten_a", "ks_1", "kv_1", "enabled", 8);
    let disabled = version("ten_a", "ks_1", "kv_1", "disabled", 8);
    assert!(is_applied(create(false).answer(201, &applied(&new))));
    // A create's status is the body's: either is applied.
    let new_disabled = version("ten_a", "ks_1", "kv_9", "disabled", 1);
    assert!(is_applied(
        create(true).answer(201, &applied(&new_disabled))
    ));
    assert!(is_applied(enable(false).answer(200, &applied(&enabled))));
    assert!(is_applied(enable(true).answer(200, &applied(&enabled))));
    assert!(is_applied(disable().answer(200, &applied(&disabled))));
    let Ok(Written::Applied(object)) = create(false).answer(201, &applied(&new)) else {
        panic!("applied");
    };
    assert_eq!(object.members().len(), 9);
    for (write, status, body) in [
        (create(false), 200, applied(&new)),
        (create(false), 202, applied(&new)),
        (enable(false), 201, applied(&enabled)),
        (disable(), 201, applied(&disabled)),
        (enable(false), 200, applied(&disabled)),
        (disable(), 200, applied(&enabled)),
        (
            enable(false),
            200,
            applied(&version("ten_a", "ks_1", "kv_2", "enabled", 8)),
        ),
        (
            disable(),
            200,
            applied(&version("ten_a", "ks_1", "kv_2", "disabled", 8)),
        ),
        (
            create(false),
            201,
            applied(&version("ten_b", "ks_1", "kv_9", "enabled", 1)),
        ),
        (
            create(false),
            201,
            applied(&version("ten_a", "ks_2", "kv_9", "enabled", 1)),
        ),
        (
            disable(),
            200,
            applied(&version("ten_a", "ks_2", "kv_1", "disabled", 8)),
        ),
        (
            create(false),
            201,
            applied(&new.replace(r#""fingerprint":"sha256:abc","#, "")),
        ),
        // A window the service does not take: `expires_at` not after
        // `effective_at`, a time outside the registry's range.
        (
            create(false),
            201,
            applied(&new.replace(r#""expires_at":null"#, r#""expires_at":1"#)),
        ),
        (
            disable(),
            200,
            applied(&disabled.replace(
                r#""effective_at":1,"#,
                r#""effective_at":-210866803200000001,"#,
            )),
        ),
        (create(false), 201, applied("null")),
        (create(false), 201, new.clone().into_bytes()),
        (create(false), 201, Vec::new()),
    ] {
        refused(&write, status, &body);
    }
}

// Mutants: the applied version's revision not checked, or off by one, for
// a create (1), an enable and a disable (`--expected-revision`'s
// `successor`, replaced by the revision itself or the one after it); an
// expected revision with no successor taken as applied; a negative
// revision taken. (A wrapping successor is refused either way: the shape
// takes no revision below 1.)
#[test]
fn an_applied_version_is_at_the_revision_the_service_writes() {
    let at = |id: &str, status: &str, revision: i64| {
        applied(&version("ten_a", "ks_1", id, status, revision))
    };
    assert!(is_applied(
        create(false).answer(201, &at("kv_9", "enabled", 1))
    ));
    assert!(is_applied(
        enable(false).answer(200, &at("kv_1", "enabled", 8))
    ));
    assert!(is_applied(
        disable().answer(200, &at("kv_1", "disabled", 8))
    ));
    for revision in [-1, 0, 2, 7, 8] {
        refused(&create(false), 201, &at("kv_9", "enabled", revision));
    }
    for revision in [-8, 0, 1, 2, 6, 7, 9] {
        refused(&enable(false), 200, &at("kv_1", "enabled", revision));
        refused(&disable(), 200, &at("kv_1", "disabled", revision));
    }
    let last = revision(&i64::MAX.to_string());
    let enable_last = KeysetWrite::enable(value("ten_a"), value("ks_1"), value("kv_1"), last, true);
    let disable_last = KeysetWrite::disable(value("ten_a"), value("ks_1"), value("kv_1"), last);
    for revision in [i64::MAX, i64::MIN, 0, 1] {
        refused(&enable_last, 200, &at("kv_1", "enabled", revision));
        refused(&disable_last, 200, &at("kv_1", "disabled", revision));
    }
    let quoted = version("ten_a", "ks_1", "kv_1", "disabled", 8)
        .replace(r#""revision":8"#, r#""revision":"8""#);
    refused(&disable(), 200, &applied(&quoted));
}

// Mutants: the pending operation's kind, its expected revision (0 for a
// create, `--expected-revision` for an enable, off by one) or its own
// revision (1) not checked; a disable's 202 taken as pending; an enable's
// 202 and 200 accepted for each other; a pending answer of 201 accepted.
#[test]
fn a_pending_answer_is_a_202_of_the_writes_operation() {
    let created = operation("ten_a", KEYSET_CREATE_KIND, "0");
    let enabled = operation("ten_a", KEYSET_ENABLE_KIND, "7");
    assert!(is_pending(create(false).answer(202, &pending(&created))));
    assert!(is_pending(create(true).answer(202, &pending(&created))));
    assert!(is_pending(enable(true).answer(202, &pending(&enabled))));
    let Ok(Written::Pending(object)) = enable(true).answer(202, &pending(&enabled)) else {
        panic!("pending");
    };
    assert_eq!(object.members().len(), 10);
    let own = |operation: &str, revision: &str| {
        pending(&operation.replace(r#""revision":1"#, &format!(r#""revision":{revision}"#)))
    };
    for (write, status, body) in [
        (create(false), 201, pending(&created)),
        (create(false), 200, pending(&created)),
        (enable(true), 200, pending(&enabled)),
        (enable(true), 201, pending(&enabled)),
        (disable(), 202, pending(&enabled)),
        (
            disable(),
            202,
            pending(&operation("ten_a", KEYSET_ENABLE_KIND, "7").replace("enable", "disable")),
        ),
        (create(false), 202, pending(&enabled)),
        (enable(true), 202, pending(&created)),
        (
            create(false),
            202,
            pending(&operation("ten_a", KEYSET_CREATE_KIND, "1")),
        ),
        (
            create(false),
            202,
            pending(&operation("ten_a", KEYSET_CREATE_KIND, "-1")),
        ),
        (
            enable(true),
            202,
            pending(&operation("ten_a", KEYSET_ENABLE_KIND, "6")),
        ),
        (
            enable(true),
            202,
            pending(&operation("ten_a", KEYSET_ENABLE_KIND, "8")),
        ),
        (
            enable(true),
            202,
            pending(&operation("ten_a", KEYSET_ENABLE_KIND, "0")),
        ),
        (
            create(false),
            202,
            pending(&operation("ten_b", KEYSET_CREATE_KIND, "0")),
        ),
        (create(false), 202, own(&created, "2")),
        (create(false), 202, own(&created, "0")),
        (enable(true), 202, own(&enabled, "-1")),
        (
            enable(true),
            202,
            pending(&enabled.replace(r#""outcome":"pending""#, r#""outcome":"applied""#)),
        ),
        (
            create(false),
            202,
            format!(r#"{{"result":"applied","operation":{created}}}"#).into_bytes(),
        ),
        (
            create(false),
            202,
            applied(&version("ten_a", "ks_1", "kv_9", "enabled", 1)),
        ),
    ] {
        refused(&write, status, &body);
    }
}

// Mutants: the plan's `keyset_id` or `version_id` not compared, or
// compared with the wrong flag; the plan's text not parsed.
#[test]
fn a_pending_write_is_of_the_keyset_and_version_its_plan_names() {
    let plan = r#""plan":"{\"fingerprint\":\"f\",\"keyset_id\":\"ks_1\",\"version_id\":\"kv_1\"}""#;
    let created = operation("ten_a", KEYSET_CREATE_KIND, "0");
    let enabled = operation("ten_a", KEYSET_ENABLE_KIND, "7");
    assert!(enabled.contains(plan));
    let with = |operation: &str, other: &str| {
        pending(&operation.replace(plan, &format!(r#""plan":"{other}""#)))
    };
    // A create's plan names the new version's ID, which the client does
    // not know: only its keyset is compared.
    assert!(is_pending(create(false).answer(
        202,
        &with(
            &created,
            r#"{\"keyset_id\":\"ks_1\",\"version_id\":\"kv_9\"}"#
        )
    )));
    assert!(is_pending(enable(true).answer(
        202,
        &with(
            &enabled,
            r#"{\"version_id\":\"kv_1\",\"keyset_id\":\"ks_1\"}"#
        )
    )));
    for other in [
        r#"{\"keyset_id\":\"ks_2\",\"version_id\":\"kv_1\"}"#,
        r#"{\"keyset_id\":\"ks_1\",\"version_id\":\"kv_2\"}"#,
        r#"{\"keyset_id\":\"kv_1\",\"version_id\":\"ks_1\"}"#,
        r#"{\"version_id\":\"kv_1\"}"#,
        r#"{\"keyset_id\":\"ks_1\"}"#,
        r#"{\"keyset_id\":[\"ks_1\"],\"version_id\":\"kv_1\"}"#,
        r#"[\"ks_1\",\"kv_1\"]"#,
        "",
    ] {
        refused(&enable(true), 202, &with(&enabled, other));
    }
    for other in [
        r#"{\"keyset_id\":\"ks_2\",\"version_id\":\"kv_9\"}"#,
        r#"{\"version_id\":\"kv_9\"}"#,
        "",
    ] {
        refused(&create(false), 202, &with(&created, other));
    }
    let other = KeysetWrite::enable(
        value("ten_a"),
        value("ks_1"),
        value("kv_2"),
        revision("7"),
        true,
    );
    refused(&other, 202, &pending(&enabled));
    let other = KeysetWrite::create(value("ten_a"), value("ks_2"), FILE, true).unwrap();
    refused(&other, 202, &pending(&created));
}
