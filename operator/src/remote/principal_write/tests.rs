use super::*;
use crate::remote::config::MAX_PRINCIPAL_NAME_BYTES;
use crate::remote::http::{MAX_WRITE_BODY_BYTES, Method};

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

/// The create of `deployer "A"\` in `ten_a`, enabled.
fn create() -> PrincipalWrite {
    PrincipalWrite::create(value("ten_a"), "deployer \"A\"\\", true).unwrap()
}

/// The full replace of `wld_2` of `ten_a` at revision 4: `deployer b`,
/// disabled.
fn update() -> PrincipalWrite {
    PrincipalWrite::update(
        value("ten_a"),
        value("wld_2"),
        "deployer b",
        false,
        revision("4"),
    )
    .unwrap()
}

/// The disable of `wld_2` of `ten_a` at revision 4.
fn disable() -> PrincipalWrite {
    PrincipalWrite::disable(value("ten_a"), value("wld_2"), revision("4"))
}

/// A principal as a `get` reads it, `name` a JSON string's content.
fn principal(id: &str, kind: &str, name: &str, status: &str, revision: u32) -> String {
    format!(
        r#"{{"id":"{id}","tenant_id":"ten_a","kind":"{kind}","name":"{name}","status":"{status}","created_at":1767225600000000,"revision":{revision}}}"#
    )
}

fn applied(object: &str) -> Vec<u8> {
    format!(r#"{{"result":"applied","object":{object}}}"#).into_bytes()
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);
const UNACCEPTED: RemoteError = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);

fn is_applied(write: &PrincipalWrite, status: u16, object: &str) -> bool {
    matches!(
        write.answer(status, &applied(object)),
        Ok(Written::Applied(_))
    )
}

// Mutants: a member misnamed, reordered, dropped or added (the ID, the kind,
// the acknowledgement); the name not escaped as the service reads it; the
// status written fixed; an update's revision dropped, or its tenant or
// principal dropped from the path; the disable's body not exactly the short
// disable; a route not under the tenant's principals; `Debug` showing a
// value; a verb swapped.
#[test]
fn each_write_sends_its_route_and_body() {
    for (write, method, target, body, verb) in [
        (
            create(),
            Method::Post,
            "POST /admin/v1/tenants/ten_a/principals HTTP/1.1\r\n",
            r#"{"name":"deployer \"A\"\\","status":"enabled"}"#,
            PrincipalVerb::Create,
        ),
        (
            PrincipalWrite::create(value("ten_b"), "a\u{0}\u{1}\n\u{7f}\u{e9}", false).unwrap(),
            Method::Post,
            "POST /admin/v1/tenants/ten_b/principals HTTP/1.1\r\n",
            "{\"name\":\"a\\u0000\\u0001\\n\u{7f}\u{e9}\",\"status\":\"disabled\"}",
            PrincipalVerb::Create,
        ),
        (
            update(),
            Method::Patch,
            "PATCH /admin/v1/tenants/ten_a/principals/wld_2 HTTP/1.1\r\n",
            r#"{"name":"deployer b","status":"disabled","expected_revision":4}"#,
            PrincipalVerb::Update,
        ),
        (
            PrincipalWrite::update(
                value("ten_a"),
                value("svc_2"),
                "B",
                true,
                revision("9223372036854775807"),
            )
            .unwrap(),
            Method::Patch,
            "PATCH /admin/v1/tenants/ten_a/principals/svc_2 HTTP/1.1\r\n",
            r#"{"name":"B","status":"enabled","expected_revision":9223372036854775807}"#,
            PrincipalVerb::Update,
        ),
        (
            disable(),
            Method::Patch,
            "PATCH /admin/v1/tenants/ten_a/principals/wld_2 HTTP/1.1\r\n",
            r#"{"status":"disabled","expected_revision":4}"#,
            PrincipalVerb::Disable,
        ),
    ] {
        let request = write.request();
        assert_eq!(request.method(), method);
        assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        let text = String::from_utf8(request.bytes("h:1", true)).unwrap();
        assert!(text.starts_with(target), "{text}");
        assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{text}");
        assert_eq!(write.verb(), verb);
        assert_eq!(format!("{write:?}"), "PrincipalWrite(..)");
    }
}

/// The widest update body around a name: `disabled`, at 2^63 - 1.
const WIDEST: &str = r#"{"name":"","status":"disabled","expected_revision":9223372036854775807}"#;

// Mutants: the bound not the route's, off by one, or not applied to an
// update (its revision not counted); an escape counted as its character; a
// name the column stores refused (the widest update carrying the widest
// such name is within the bound); a message naming the value or another
// flag.
#[test]
fn a_name_is_held_to_the_routes_bound() {
    // Every name the column stores leaves room for the widest update that
    // carries it (an enable is a full replace), its escapes included: at
    // most 2048 bytes, each `"` or `\` written as two.
    let widest_stored = "\"".repeat(MAX_PRINCIPAL_NAME_BYTES);
    assert!(PrincipalName::parse(&widest_stored).is_ok());
    assert!(encoded(&widest_stored, "disabled", Some(i64::MAX)).len() <= MAX_BODY_BYTES);
    assert_eq!(WIDEST.len() + 2 * MAX_PRINCIPAL_NAME_BYTES, 4167);
    for enabled in [true, false] {
        assert!(PrincipalWrite::create(value("ten_a"), &widest_stored, enabled).is_ok());
        let max = revision("9223372036854775807");
        let update =
            PrincipalWrite::update(value("ten_a"), value("wld_1"), &widest_stored, enabled, max);
        assert!(update.is_ok());
    }
    // A name the column never stores is still sent while its body fits.
    let create_around = r#"{"name":"","status":"disabled"}"#.len();
    let fits = "n".repeat(MAX_BODY_BYTES - create_around);
    let create = PrincipalWrite::create(value("ten_a"), &fits, false).unwrap();
    assert!(create.sends_unaccepted_body());
    assert_eq!(
        PrincipalWrite::create(value("ten_a"), &format!("{fits}n"), false).err(),
        Some(PrincipalBodyTooLarge)
    );
    // An escaped character counts as its escape.
    let quotes = "\"".repeat((MAX_BODY_BYTES - create_around) / 2);
    assert!(PrincipalWrite::create(value("ten_a"), &quotes, false).is_ok());
    let over = format!("{quotes}\"");
    assert_eq!(
        PrincipalWrite::create(value("ten_a"), &over, false).err(),
        Some(PrincipalBodyTooLarge)
    );
    // An update's revision counts.
    let around = r#"{"name":"","status":"enabled","expected_revision":4}"#.len();
    let fits = "n".repeat(MAX_BODY_BYTES - around);
    let update = |name: &str, at: &str| {
        PrincipalWrite::update(value("ten_a"), value("wld_1"), name, true, revision(at)).err()
    };
    assert_eq!(update(&fits, "4"), None);
    assert_eq!(update(&fits, "40"), Some(PrincipalBodyTooLarge));
    assert_eq!(
        update(&format!("{fits}n"), "4"),
        Some(PrincipalBodyTooLarge)
    );
    assert_eq!(
        PrincipalBodyTooLarge.to_string(),
        "--name: the body built from the flags is larger than 65536 bytes"
    );
}

// Mutants: the create's applied status not 201; its `name` or `status` not
// compared with those sent (or the name's escapes not decoded); its kind
// not held to `workload`; its tenant not the `--tenant`; its revision not
// 1; the shape not checked (a member more, fewer, out of order, a human
// kind).
#[test]
fn an_applied_create_is_the_workload_principal_sent() {
    let write = create();
    let name = r#"deployer \"A\"\\"#;
    let good = principal("wld_9", "workload", name, "enabled", 1);
    assert!(is_applied(&write, 201, &good));
    // Any ID or time.
    assert!(is_applied(
        &write,
        201,
        &good.replace("wld_9", "w").replace("1767225600000000", "-1")
    ));
    for object in [
        principal("wld_9", "workload", "deployer A", "enabled", 1),
        principal("wld_9", "workload", r#"deployer \"A\""#, "enabled", 1),
        principal("wld_9", "workload", name, "disabled", 1),
        principal("wld_9", "workload", name, "enabled", 2),
        principal("wld_9", "service", name, "enabled", 1),
        principal("wld_9", "human", name, "enabled", 1),
        principal("", "workload", name, "enabled", 1),
        good.replace("ten_a", "ten_b"),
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

// Mutants: the path's tenant, or the answer's compared `tenant_id`, fixed
// instead of the `--tenant`.
#[test]
fn a_write_is_held_to_its_own_tenant() {
    let write = PrincipalWrite::create(value("ten_b"), "deployer", true).unwrap();
    let request = String::from_utf8(write.request().bytes("h:1", true)).unwrap();
    assert!(request.starts_with("POST /admin/v1/tenants/ten_b/principals HTTP/1.1\r\n"));
    let good = principal("wld_9", "workload", "deployer", "enabled", 1);
    assert!(is_applied(&write, 201, &good.replace("ten_a", "ten_b")));
    assert_eq!(write.answer(201, &applied(&good)).err(), Some(SHAPE));
}

// Mutants: an update's or a disable's applied status not 200; its `id` not
// the `--principal`, or its `tenant_id` not the `--tenant`; its revision not
// the successor of `--expected-revision`, or one taken from 0 or past the
// largest; the update's `name` or `status` not compared with those sent; a
// service principal's update refused; the disable not held to `disabled`,
// or its name compared with anything.
#[test]
fn an_applied_update_or_disable_is_the_principal_at_its_next_revision() {
    let full = update();
    let good = principal("wld_2", "workload", "deployer b", "disabled", 5);
    assert!(is_applied(&full, 200, &good));
    assert!(is_applied(
        &full,
        200,
        &principal("wld_2", "service", "deployer b", "disabled", 5)
    ));
    for object in [
        principal("wld_3", "workload", "deployer b", "disabled", 5),
        principal("wld_2", "workload", "deployer a", "disabled", 5),
        principal("wld_2", "workload", "deployer b", "enabled", 5),
        principal("wld_2", "workload", "deployer b", "disabled", 4),
        principal("wld_2", "workload", "deployer b", "disabled", 6),
        good.replace("ten_a", "ten_b"),
    ] {
        assert_eq!(
            full.answer(200, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    assert_eq!(full.answer(201, &applied(&good)).err(), Some(SHAPE));
    let enable = PrincipalWrite::update(
        value("ten_a"),
        value("wld_2"),
        "deployer b",
        true,
        revision("4"),
    )
    .unwrap();
    assert!(is_applied(
        &enable,
        200,
        &principal("wld_2", "workload", "deployer b", "enabled", 5)
    ));
    assert!(!is_applied(&enable, 200, &good));
    let write = disable();
    for (kind, name) in [("workload", "any"), ("service", "deployer b")] {
        assert!(is_applied(
            &write,
            200,
            &principal("wld_2", kind, name, "disabled", 5)
        ));
    }
    for object in [
        principal("wld_2", "workload", "any", "enabled", 5),
        principal("wld_2", "workload", "any", "disabled", 4),
        principal("wld_1", "workload", "any", "disabled", 5),
        principal("wld_2", "workload", "any", "disabled", 5).replace("ten_a", "ten_b"),
    ] {
        assert_eq!(
            write.answer(200, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    assert_eq!(
        write
            .answer(
                201,
                &applied(&principal("wld_2", "workload", "x", "disabled", 5))
            )
            .err(),
        Some(SHAPE)
    );
    // No stored revision is 0, and the largest has no successor.
    let zero = PrincipalWrite::disable(value("ten_a"), value("wld_2"), revision("0"));
    let first = principal("wld_2", "workload", "x", "disabled", 1);
    assert_eq!(zero.answer(200, &applied(&first)).err(), Some(SHAPE));
    let largest = PrincipalWrite::disable(
        value("ten_a"),
        value("wld_2"),
        revision("9223372036854775807"),
    );
    let past = first.replace(r#""revision":1"#, r#""revision":9223372036854775808"#);
    assert_eq!(largest.answer(200, &applied(&past)).err(), Some(SHAPE));
    let at_largest = PrincipalWrite::disable(
        value("ten_a"),
        value("wld_2"),
        revision("9223372036854775806"),
    );
    let last = first.replace(r#""revision":1"#, r#""revision":9223372036854775807"#);
    assert!(is_applied(&at_largest, 200, &last));
}

// Mutants: a 2xx (success) status, whole or failed after its status line,
// to a create or an update whose name the column never stores (empty, over
// 2048 bytes, or with a control character: NUL, C0, DEL or C1) taken as
// applied, or as a shape or pending failure; a failure before any 2xx, or
// the service's 400, taken for it; another name (a space, 2048 bytes, a
// format character) or the disable taken for one.
#[test]
fn a_success_to_a_name_the_service_refuses_is_a_contradiction() {
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    let refused = br#"{"error":"invalid_request"}"#;
    let over = "n".repeat(MAX_PRINCIPAL_NAME_BYTES + 1);
    let update_named = |name: &str, enabled| {
        PrincipalWrite::update(value("ten_a"), value("wld_2"), name, enabled, revision("4"))
            .unwrap()
    };
    let create_named =
        |name: &str, enabled| PrincipalWrite::create(value("ten_a"), name, enabled).unwrap();
    for write in [
        create_named("", true),
        create_named("a\u{0}", false),
        create_named("a\nb", false),
        create_named("a\u{7f}", true),
        create_named("a\u{85}", true),
        create_named(&over, true),
        update_named("", false),
        update_named("\u{0}", true),
        update_named("\u{1b}[0m", true),
        update_named(&over, false),
    ] {
        // Even an answer that would otherwise show the write applied.
        let good = principal("wld_2", "workload", "a", "disabled", 5);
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
    let longest = "n".repeat(MAX_PRINCIPAL_NAME_BYTES);
    for write in [
        create(),
        update(),
        disable(),
        create_named(" ", true),
        create_named(&longest, true),
        create_named("\u{202e}\u{a0}", false),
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
fn a_pending_answer_to_a_principal_write_is_a_contradiction() {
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
