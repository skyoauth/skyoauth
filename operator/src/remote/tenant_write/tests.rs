use super::*;
use crate::remote::http::{MAX_WRITE_BODY_BYTES, Method};

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

/// The create of `Tenant "A"\`, enabled.
fn create() -> TenantWrite {
    TenantWrite::create("Tenant \"A\"\\", true).unwrap()
}

/// The full replace of `ten_2` at revision 4: `Tenant B`, disabled.
fn update() -> TenantWrite {
    TenantWrite::update(value("ten_2"), "Tenant B", false, revision("4")).unwrap()
}

/// The disable of `ten_2` at revision 4.
fn disable() -> TenantWrite {
    TenantWrite::disable(value("ten_2"), revision("4"))
}

/// A tenant as a `get` reads it, `name` a JSON string's content.
fn tenant(id: &str, name: &str, status: &str, revision: u32) -> String {
    format!(
        r#"{{"id":"{id}","name":"{name}","secret_namespace":"tns-0123456789abcdefghjkmnpqrs","status":"{status}","created_at":1767225600000000,"revision":{revision},"single_actor_mode":false,"widening_second_approver":true}}"#
    )
}

fn applied(object: &str) -> Vec<u8> {
    format!(r#"{{"result":"applied","object":{object}}}"#).into_bytes()
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);
const UNACCEPTED: RemoteError = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);

fn is_applied(write: &TenantWrite, status: u16, object: &str) -> bool {
    matches!(
        write.answer(status, &applied(object)),
        Ok(Written::Applied(_))
    )
}

// Mutants: a member renamed, reordered, dropped or added (the ID, the
// namespace, the acknowledgement); the name not escaped as the service
// reads it; the status written fixed; an update's revision dropped, or its
// tenant dropped from the path; the disable's body not exactly the short
// disable; a route not under `/admin/v1/tenants`; `Debug` showing a
// value; a verb swapped.
#[test]
fn each_write_sends_its_route_and_body() {
    for (write, method, target, body, verb) in [
        (
            create(),
            Method::Post,
            "POST /admin/v1/tenants HTTP/1.1\r\n",
            r#"{"name":"Tenant \"A\"\\","status":"enabled"}"#,
            TenantVerb::Create,
        ),
        (
            TenantWrite::create("a\u{0}\u{1}\n\u{7f}\u{e9}", false).unwrap(),
            Method::Post,
            "POST /admin/v1/tenants HTTP/1.1\r\n",
            "{\"name\":\"a\\u0000\\u0001\\n\u{7f}\u{e9}\",\"status\":\"disabled\"}",
            TenantVerb::Create,
        ),
        (
            update(),
            Method::Patch,
            "PATCH /admin/v1/tenants/ten_2 HTTP/1.1\r\n",
            r#"{"name":"Tenant B","status":"disabled","expected_revision":4}"#,
            TenantVerb::Update,
        ),
        (
            TenantWrite::update(value("ten_2"), "B", true, revision("9223372036854775807"))
                .unwrap(),
            Method::Patch,
            "PATCH /admin/v1/tenants/ten_2 HTTP/1.1\r\n",
            r#"{"name":"B","status":"enabled","expected_revision":9223372036854775807}"#,
            TenantVerb::Update,
        ),
        (
            disable(),
            Method::Patch,
            "PATCH /admin/v1/tenants/ten_2 HTTP/1.1\r\n",
            r#"{"status":"disabled","expected_revision":4}"#,
            TenantVerb::Disable,
        ),
    ] {
        let request = write.request();
        assert_eq!(request.method(), method);
        assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        let text = String::from_utf8(request.bytes("h:1", true)).unwrap();
        assert!(text.starts_with(target), "{text}");
        assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{text}");
        assert_eq!(write.verb(), verb);
        assert_eq!(format!("{write:?}"), "TenantWrite(..)");
    }
}

/// The widest update body around a name: `disabled`, at 2^63 - 1.
const WIDEST: &str = r#"{"name":"","status":"disabled","expected_revision":9223372036854775807}"#;

// Mutants: the bound not the route's, off by one, or not applied to an
// update (its revision not counted); an escape counted as its character;
// the guard of a create or a disabling update dropped, its revision or
// status not the widest, or off by one; the guard applied to an enabling
// update (an enable of a stored name its body fits refused); the guard's
// failure reported as the body's; a message naming the value or another
// flag.
#[test]
fn a_name_is_held_to_the_routes_bound_and_the_widest_update() {
    let enable = Some(TenantBodyTooLarge::Enable);
    let body = Some(TenantBodyTooLarge::Body);
    // The longest name a create takes: the widest update carrying it fits.
    let longest = "n".repeat(MAX_BODY_BYTES - WIDEST.len());
    assert_eq!(longest.len(), 65_465);
    let over = format!("{longest}n");
    for enabled in [true, false] {
        assert!(TenantWrite::create(&longest, enabled).is_ok());
        assert_eq!(TenantWrite::create(&over, enabled).err(), enable);
    }
    // A disabling update is guarded whatever its revision (at the widest,
    // its own body is the widest, so past the bound); an enabling one is
    // held to its own body (an enable of a stored name it fits).
    for (at, disabling) in [("1", enable), ("9223372036854775806", body)] {
        let update = |name: &str, enabled| {
            TenantWrite::update(value("ten_2"), name, enabled, revision(at)).err()
        };
        assert_eq!(update(&longest, false), None, "{at}");
        assert_eq!(update(&longest, true), None, "{at}");
        assert_eq!(update(&over, false), disabling, "{at}");
    }
    assert!(TenantWrite::update(value("ten_2"), &over, true, revision("1")).is_ok());
    // An escaped character counts as its escape, in the guard too.
    let quotes = "\"".repeat((MAX_BODY_BYTES - WIDEST.len()) / 2);
    assert!(TenantWrite::create(&quotes, false).is_ok());
    assert_eq!(
        TenantWrite::create(&format!("{quotes}\""), false).err(),
        enable
    );
    // An enabling update's own body at the route's bound.
    let around = r#"{"name":"","status":"enabled","expected_revision":4}"#.len();
    let fits = "n".repeat(MAX_BODY_BYTES - around);
    assert!(TenantWrite::update(value("ten_2"), &fits, true, revision("4")).is_ok());
    let past = format!("{fits}n");
    assert_eq!(
        TenantWrite::update(value("ten_2"), &past, true, revision("4")).err(),
        body
    );
    // A body over the bound is the body's failure, not the guard's.
    let create_around = r#"{"name":"","status":"disabled"}"#.len();
    let huge = "n".repeat(MAX_BODY_BYTES - create_around + 1);
    assert_eq!(TenantWrite::create(&huge, false).err(), body);
    assert_eq!(
        TenantWrite::create(&huge[1..], false).err(),
        enable,
        "a body at the bound"
    );
    assert_eq!(
        TenantWrite::update(value("ten_2"), &past, false, revision("4")).err(),
        body
    );
    assert_eq!(
        TenantBodyTooLarge::Body.to_string(),
        "--name: the body built from the flags is larger than 65536 bytes"
    );
    assert_eq!(
        TenantBodyTooLarge::Enable.to_string(),
        "--name: an update that carries this name (the one way to enable a disabled tenant) \
         could be larger than 65536 bytes, so a tenant of this name could not be enabled again \
         once disabled"
    );
}

// Mutants: the create's applied status not 201; its `name` or `status` not
// compared with those sent (or the name's escapes not decoded); its
// revision not 1; the shape not checked (a member more, fewer, out of
// order, a mirror `null`).
#[test]
fn an_applied_create_is_the_tenant_sent() {
    let write = create();
    let good = tenant("ten_9", r#"Tenant \"A\"\\"#, "enabled", 1);
    assert!(is_applied(&write, 201, &good));
    // Any namespace, policy or time.
    assert!(is_applied(
        &write,
        201,
        &good
            .replace("tns-0123456789abcdefghjkmnpqrs", "ns")
            .replace(
                r#""single_actor_mode":false"#,
                r#""single_actor_mode":true"#
            )
    ));
    for object in [
        tenant("ten_9", "Tenant A", "enabled", 1),
        tenant("ten_9", r#"Tenant \"A\""#, "enabled", 1),
        tenant("ten_9", r#"Tenant \"A\"\\"#, "disabled", 1),
        tenant("ten_9", r#"Tenant \"A\"\\"#, "enabled", 2),
        tenant("", r#"Tenant \"A\"\\"#, "enabled", 1),
        good.replace(
            r#""single_actor_mode":false"#,
            r#""single_actor_mode":null"#,
        ),
        good.replace(r#","revision":1"#, ""),
        format!("{},\"x\":1}}", good.trim_end_matches('}')),
        "{}".to_owned(),
    ] {
        assert_eq!(
            write.answer(201, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    for code in [200, 204, 299] {
        assert_eq!(write.answer(code, &applied(&good)).err(), Some(SHAPE));
    }
}

// Mutants: an update's or a disable's applied status not 200; its `id` not
// the `--tenant`; its revision not the successor of `--expected-revision`,
// or one taken from 0 or past the largest; the update's `name` or `status`
// not compared with those sent; the disable not held to `disabled`, or its
// name compared with anything.
#[test]
fn an_applied_update_or_disable_is_the_tenant_at_its_next_revision() {
    let full = update();
    let good = tenant("ten_2", "Tenant B", "disabled", 5);
    assert!(is_applied(&full, 200, &good));
    for object in [
        tenant("ten_3", "Tenant B", "disabled", 5),
        tenant("ten_2", "Tenant A", "disabled", 5),
        tenant("ten_2", "Tenant B", "enabled", 5),
        tenant("ten_2", "Tenant B", "disabled", 4),
        tenant("ten_2", "Tenant B", "disabled", 6),
    ] {
        assert_eq!(
            full.answer(200, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    assert_eq!(full.answer(201, &applied(&good)).err(), Some(SHAPE));
    let enable = TenantWrite::update(value("ten_2"), "Tenant B", true, revision("4")).unwrap();
    assert!(is_applied(
        &enable,
        200,
        &tenant("ten_2", "Tenant B", "enabled", 5)
    ));
    assert!(!is_applied(&enable, 200, &good));
    let write = disable();
    for name in ["any", "Tenant B"] {
        assert!(is_applied(
            &write,
            200,
            &tenant("ten_2", name, "disabled", 5)
        ));
    }
    for object in [
        tenant("ten_2", "any", "enabled", 5),
        tenant("ten_2", "any", "disabled", 4),
        tenant("ten_1", "any", "disabled", 5),
    ] {
        assert_eq!(
            write.answer(200, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    assert_eq!(
        write
            .answer(201, &applied(&tenant("ten_2", "x", "disabled", 5)))
            .err(),
        Some(SHAPE)
    );
    // No stored revision is 0, and the largest has no successor.
    let zero = TenantWrite::disable(value("ten_2"), revision("0"));
    let first = tenant("ten_2", "x", "disabled", 1);
    assert_eq!(zero.answer(200, &applied(&first)).err(), Some(SHAPE));
    let largest = TenantWrite::disable(value("ten_2"), revision("9223372036854775807"));
    let past = first.replace(r#""revision":1"#, r#""revision":9223372036854775808"#);
    assert_eq!(largest.answer(200, &applied(&past)).err(), Some(SHAPE));
    let at_largest = TenantWrite::disable(value("ten_2"), revision("9223372036854775806"));
    let last = first.replace(r#""revision":1"#, r#""revision":9223372036854775807"#);
    assert!(is_applied(&at_largest, 200, &last));
}

// Mutants: a 2xx (success) status, whole or failed after its status line,
// to a create or an update whose name the service never stores (empty, or
// holding a NUL) taken as applied, or as a shape or pending failure; a
// failure before any 2xx, or the service's 400, taken for it; another name
// (a space, a control character other than NUL) or the disable taken for
// one.
#[test]
fn a_success_to_a_name_the_service_refuses_is_a_contradiction() {
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    let refused = br#"{"error":"invalid_request"}"#;
    for write in [
        TenantWrite::create("", true).unwrap(),
        TenantWrite::create("a\u{0}", false).unwrap(),
        TenantWrite::update(value("ten_2"), "", false, revision("4")).unwrap(),
        TenantWrite::update(value("ten_2"), "\u{0}", true, revision("4")).unwrap(),
    ] {
        // Even an answer that would otherwise show the write applied.
        let good = tenant("ten_2", r"a\u0000", "disabled", 5);
        for status in [200, 201, 202, 204] {
            assert_eq!(
                write.answer(status, &applied(&good)).err(),
                Some(UNACCEPTED),
                "{status}"
            );
        }
        assert_eq!(write.answer(202, b"").err(), Some(UNACCEPTED));
        // A 400 is the session's refusal, before any answer is checked:
        // here it is no contradiction.
        assert_eq!(write.answer(400, refused).err(), Some(SHAPE));
        assert_eq!(write.failed(cut, Seen::Success), UNACCEPTED);
        assert_eq!(write.failed(cut, Seen::Pending), UNACCEPTED);
        assert_eq!(write.failed(cut, Seen::Other), cut);
        assert!(write.sends_unaccepted_body());
    }
    for write in [
        create(),
        update(),
        disable(),
        TenantWrite::create(" ", true).unwrap(),
        TenantWrite::create("\u{1}\u{7f}", true).unwrap(),
    ] {
        assert_eq!(write.failed(cut, Seen::Success), cut);
        assert_eq!(write.contradicted(Seen::Success), None);
        assert_eq!(write.refused(), None);
        assert!(!write.sends_unaccepted_body());
    }
}

// Mutants: the 202 to any write not taken for the contradiction (whole,
// or failed after its status line), or another 2xx or a failure before any
// 2xx taken for it; a pending answer accepted.
#[test]
fn a_pending_answer_to_a_tenant_write_is_a_contradiction() {
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    for write in [create(), update(), disable()] {
        let queued = br#"{"result":"pending","operation":{"id":"op_1"}}"#;
        assert_eq!(write.answer(202, queued).err(), Some(PENDING));
        assert_eq!(write.answer(202, b"").err(), Some(PENDING));
        assert_eq!(write.answer(204, b"").err(), Some(SHAPE));
        assert_eq!(write.answer(200, queued).err(), Some(SHAPE));
        assert_eq!(write.answer(201, queued).err(), Some(SHAPE));
        assert_eq!(write.failed(cut, Seen::Pending), PENDING);
        assert_eq!(write.failed(cut, Seen::Success), cut);
        assert_eq!(write.failed(cut, Seen::Other), cut);
        assert_eq!(write.contradicted(Seen::Success), None);
    }
}
