use super::*;
use crate::remote::http::{MAX_WRITE_BODY_BYTES, Method};

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

/// A create's `--body` file: its escapes decoded, its audiences unsorted,
/// its constraints' members in another order than `jsonb` keeps them.
const CREATE_FILE: &[u8] = br#"{"name":"billing","max_scopes":["read","\u0077rite"],"max_resource_constraints":{"b":["1","2.5"],"a":["\u0079","z"]},"resource_server_ids":["rs_b","rs_a"],"status":"enabled"}"#;

/// An update's `--body` file: the full replace, disabling.
const UPDATE_FILE: &[u8] = br#"{"name":"billing-2","max_scopes":["read","write"],"max_resource_constraints":{"n":1e2,"m":-7},"status":"disabled"}"#;

/// The constraints [`CREATE_FILE`] sends, as the service answers them.
const CREATED: &str = r#"{"a":["y","z"],"b":["1","2.5"]}"#;

/// The constraints [`UPDATE_FILE`] sends, as the service answers them.
const UPDATED: &str = r#"{"m":-7,"n":100.0}"#;

fn create(file: &[u8]) -> ServiceWrite {
    ServiceWrite::create(value("ten_1"), file).unwrap()
}

/// The update of `svc_2` of `ten_1` at revision 4 from `file`.
fn update(file: &[u8]) -> ServiceWrite {
    ServiceWrite::update(value("ten_1"), value("svc_2"), file, revision("4")).unwrap()
}

/// The disable of `svc_2` of `ten_1` at revision 4.
fn disable() -> ServiceWrite {
    ServiceWrite::disable(value("ten_1"), value("svc_2"), revision("4"))
}

/// The add (`added`) or the removal of `rs_c` to or from `svc_2` of
/// `ten_1` at revision 4.
fn audience(added: bool) -> ServiceWrite {
    ServiceWrite::audience(
        value("ten_1"),
        value("svc_2"),
        value("rs_c"),
        added,
        revision("4"),
    )
}

/// A service identity of `ten_1` as a `get` reads it.
fn service(
    id: &str,
    name: &str,
    status: &str,
    constraints: &str,
    audiences: &str,
    revision: u32,
) -> String {
    format!(
        r#"{{"id":"{id}","tenant_id":"ten_1","name":"{name}","max_scopes":["read","write"],"max_resource_constraints":{constraints},"resource_server_ids":{audiences},"status":"{status}","revision":{revision}}}"#
    )
}

fn applied(object: &str) -> Vec<u8> {
    format!(r#"{{"result":"applied","object":{object}}}"#).into_bytes()
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);
const UNACCEPTED: RemoteError = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);

fn is_applied(write: &ServiceWrite, status: u16, object: &str) -> bool {
    matches!(
        write.answer(status, &applied(object)),
        Ok(Written::Applied(_))
    )
}

fn refused_as(write: &ServiceWrite, status: u16, object: &str) -> Option<RemoteError> {
    write.answer(status, &applied(object)).err()
}

// Mutants: the create not a `POST` of the file as given under its tenant;
// an update's revision dropped, or its service or tenant dropped from the
// path; the disable's body not exactly the short disable; an audience's
// body or path not its own (the audience in the body of a removal, the
// method swapped); `Debug` showing a value; a verb swapped.
#[test]
fn each_write_sends_its_route_and_body() {
    let create_body = String::from_utf8(CREATE_FILE.to_vec()).unwrap();
    let update_body = format!(
        "{},\"expected_revision\":4}}",
        String::from_utf8(UPDATE_FILE.to_vec())
            .unwrap()
            .trim_end_matches('}')
    );
    let service_path = "/admin/v1/tenants/ten_1/services/svc_2";
    for (write, method, target, body, verb) in [
        (
            create(CREATE_FILE),
            Method::Post,
            "POST /admin/v1/tenants/ten_1/services HTTP/1.1\r\n".to_owned(),
            create_body.as_str(),
            ServiceVerb::Create,
        ),
        (
            update(UPDATE_FILE),
            Method::Patch,
            format!("PATCH {service_path} HTTP/1.1\r\n"),
            update_body.as_str(),
            ServiceVerb::Update,
        ),
        (
            disable(),
            Method::Patch,
            format!("PATCH {service_path} HTTP/1.1\r\n"),
            r#"{"status":"disabled","expected_revision":4}"#,
            ServiceVerb::Disable,
        ),
        (
            audience(true),
            Method::Post,
            format!("POST {service_path}/audiences HTTP/1.1\r\n"),
            r#"{"resource_server_id":"rs_c","expected_revision":4}"#,
            ServiceVerb::AudienceAdd,
        ),
        (
            audience(false),
            Method::Delete,
            format!("DELETE {service_path}/audiences/rs_c HTTP/1.1\r\n"),
            r#"{"expected_revision":4}"#,
            ServiceVerb::AudienceRemove,
        ),
    ] {
        let request = write.request();
        assert_eq!(request.method(), method);
        assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        let text = String::from_utf8(request.bytes("h:1", true)).unwrap();
        assert!(text.starts_with(&target), "{text}");
        assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{text}");
        assert_eq!(write.verb(), verb);
        assert_eq!(format!("{write:?}"), "ServiceWrite(..)");
    }
}

// Mutants: the create's applied status not 201; its tenant, `name`,
// `status` or revision not compared; its `max_scopes` not compared element
// for element in order, or its escapes not decoded; its constraints not
// compared as a JSON value (a member's value, a member more or fewer, an
// element's order or kind, a string, a number), compared as text, or a
// `null` taken; its audiences not compared with the ones sent, sorted; the
// shape not checked.
#[test]
fn an_applied_create_is_the_service_sent() {
    let write = create(CREATE_FILE);
    let audiences = r#"["rs_a","rs_b"]"#;
    let good = service("svc_9", "billing", "enabled", CREATED, audiences, 1);
    assert!(is_applied(&write, 201, &good));
    // The constraints' members in the file's order.
    let reordered = r#"{"b":["1","2.5"],"a":["y","z"]}"#;
    assert!(is_applied(
        &write,
        201,
        &service("svc_9", "billing", "enabled", reordered, audiences, 1)
    ));
    for constraints in [
        r#"{"a":["y","x"],"b":["1","2.5"]}"#,
        r#"{"a":["y","z"],"b":["2.5","1"]}"#,
        r#"{"a":["y","z"],"b":["1"]}"#,
        r#"{"a":["y","z"],"b":[1,"2.5"]}"#,
        r#"{"a":["y","z"],"b":["1","2.6"]}"#,
        r#"{"a":["y","z"],"b":["1","2.5",null]}"#,
        r#"{"a":["y","z"],"b":["1","2.5"],"c":[]}"#,
        r#"{"a":["y","z"]}"#,
        r#"{"A":["y","z"],"b":["1","2.5"]}"#,
        r#"{"a":"y","b":["1","2.5"]}"#,
        r#"{"a":[],"b":["1","2.5"]}"#,
        "{}",
        "null",
    ] {
        let object = service("svc_9", "billing", "enabled", constraints, audiences, 1);
        assert_eq!(refused_as(&write, 201, &object), Some(SHAPE), "{object}");
    }
    let scopes = |list: &str| good.replace(r#"["read","write"]"#, list);
    for object in [
        scopes(r#"["write","read"]"#),
        scopes(r#"["read"]"#),
        scopes(r#"["read","write","write"]"#),
        scopes("[]"),
        good.replace(audiences, r#"["rs_a"]"#),
        good.replace(audiences, r#"["rs_a","rs_b","rs_c"]"#),
        good.replace(audiences, "[]"),
        service("svc_9", "billing2", "enabled", CREATED, audiences, 1),
        service("svc_9", "billing", "disabled", CREATED, audiences, 1),
        service("svc_9", "billing", "enabled", CREATED, audiences, 2),
        service("", "billing", "enabled", CREATED, audiences, 1),
        good.replace("ten_1", "ten_2"),
        good.replace(r#","revision":1"#, ""),
        format!("{},\"x\":1}}", good.trim_end_matches('}')),
        "{}".to_owned(),
    ] {
        assert_eq!(refused_as(&write, 201, &object), Some(SHAPE), "{object}");
    }
    for code in [200, 204, 299] {
        assert_eq!(refused_as(&write, code, &good), Some(SHAPE));
    }
}

// Mutants: a number compared as text, or as a binary64 where the service
// keeps an integer whole (one of 64 bits), or exactly where it reads a
// binary64; `-0` taken for an integer. Only a replace that sends
// `disabled` may still send a number.
#[test]
fn a_constraint_number_is_compared_as_the_service_reads_it() {
    let applied_with = |sent: &str, stored: &str| {
        let file = format!(
            r#"{{"name":"n","max_scopes":[],"max_resource_constraints":{{"v":{sent}}},"status":"disabled"}}"#
        );
        let write = update(file.as_bytes());
        let object = format!(
            r#"{{"id":"svc_2","tenant_id":"ten_1","name":"n","max_scopes":[],"max_resource_constraints":{{"v":{stored}}},"resource_server_ids":[],"status":"disabled","revision":5}}"#
        );
        is_applied(&write, 200, &object)
    };
    for (sent, stored, same) in [
        ("5", "5", true),
        ("5", "5.0", false),
        ("5.0", "5", true),
        ("1e2", "100.0", true),
        ("-0", "0.0", true),
        ("-0", "0", true),
        ("0", "0.0", false),
        ("9007199254740993", "9007199254740993", true),
        ("9007199254740993", "9007199254740992", false),
        ("9007199254740993", "9007199254740992.0", false),
        ("9007199254740993.0", "9007199254740992.0", true),
        ("9007199254740992.0", "9007199254740992", true),
        ("9007199254740992.0", "9007199254740993", false),
        // Written by the service as `1.2345678901234568e17`.
        ("123456789012345678.0", "123456789012345680", true),
        ("123456789012345678.0", "123456789012345677", false),
        ("1.5", "1", false),
        ("18446744073709551615", "18446744073709551615", true),
        ("18446744073709551616", "1.8446744073709552e19", true),
        ("18446744073709551616", "18446744073709552000", true),
        ("-9223372036854775808", "-9223372036854775808", true),
        ("-9223372036854775809", "-9.223372036854776e18", true),
        ("0.1", "0.1", true),
        ("0.1", "0.10000000000000001", true),
        ("0.1", "0.2", false),
    ] {
        assert_eq!(applied_with(sent, stored), same, "{sent} {stored}");
    }
}

// Mutants: an update's or a disable's applied status not 200; its `id`
// not the `--service`; its revision not the successor of
// `--expected-revision`, or one taken from 0 or past the largest; a full
// replace's values not compared, or its audiences compared (it sends
// none); a `null` constraints taken from a full replace; the short
// disable not held to `disabled`, or its other members compared.
#[test]
fn an_applied_update_or_disable_is_the_service_at_its_next_revision() {
    let full = update(UPDATE_FILE);
    let any = r#"["rs_x"]"#;
    let good = service("svc_2", "billing-2", "disabled", UPDATED, any, 5);
    assert!(is_applied(&full, 200, &good));
    assert!(is_applied(&full, 200, &good.replace(any, "[]")));
    for object in [
        service("svc_3", "billing-2", "disabled", UPDATED, any, 5),
        service("svc_2", "billing", "disabled", UPDATED, any, 5),
        service("svc_2", "billing-2", "enabled", UPDATED, any, 5),
        service("svc_2", "billing-2", "disabled", UPDATED, any, 4),
        service("svc_2", "billing-2", "disabled", UPDATED, any, 6),
        service("svc_2", "billing-2", "disabled", "null", any, 5),
        service(
            "svc_2",
            "billing-2",
            "disabled",
            r#"{"m":-7,"n":101}"#,
            any,
            5,
        ),
        service(
            "svc_2",
            "billing-2",
            "disabled",
            r#"{"m":-7.5,"n":100}"#,
            any,
            5,
        ),
        good.replace(r#"["read","write"]"#, r#"["read"]"#),
        good.replace("ten_1", "ten_2"),
    ] {
        assert_eq!(refused_as(&full, 200, &object), Some(SHAPE), "{object}");
    }
    assert_eq!(refused_as(&full, 201, &good), Some(SHAPE));
    let short = update(br#" {"status":"disabled"} "#);
    for write in [disable(), short] {
        assert!(write.is_short_disable());
        for constraints in ["{}", "null", UPDATED] {
            let object = service("svc_2", "any", "disabled", constraints, any, 5);
            assert!(is_applied(&write, 200, &object), "{object}");
        }
        for object in [
            service("svc_2", "any", "enabled", "{}", any, 5),
            service("svc_2", "any", "disabled", "{}", any, 4),
            service("svc_1", "any", "disabled", "{}", any, 5),
        ] {
            assert_eq!(refused_as(&write, 200, &object), Some(SHAPE), "{object}");
        }
        let disabled = service("svc_2", "x", "disabled", "{}", any, 5);
        assert_eq!(refused_as(&write, 201, &disabled), Some(SHAPE));
    }
    // Only a create or an audience write may send an audience.
    assert!(create(CREATE_FILE).sends_audiences());
    assert!(create(br#"{"name":7}"#).sends_audiences());
    let none = br#"{"name":"n","max_scopes":[],"max_resource_constraints":{},"resource_server_ids":[],"status":"enabled"}"#;
    assert!(!create(none).sends_audiences());
    assert!(audience(true).sends_audiences());
    assert!(audience(false).sends_audiences());
    assert!(!full.sends_audiences());
    assert!(!disable().sends_audiences());
    assert!(!full.is_short_disable());
    assert!(!update(br#"{"status":"enabled"}"#).is_short_disable());
    assert!(!create(CREATE_FILE).is_short_disable());
    assert!(!audience(true).is_short_disable());
    // No stored revision is 0, and the largest has no successor.
    let zero = ServiceWrite::disable(value("ten_1"), value("svc_2"), revision("0"));
    let first = service("svc_2", "x", "disabled", "{}", "[]", 1);
    assert_eq!(refused_as(&zero, 200, &first), Some(SHAPE));
    let largest = ServiceWrite::disable(
        value("ten_1"),
        value("svc_2"),
        revision("9223372036854775807"),
    );
    let past = first.replace(r#""revision":1"#, r#""revision":9223372036854775808"#);
    assert_eq!(refused_as(&largest, 200, &past), Some(SHAPE));
    let at_largest = ServiceWrite::disable(
        value("ten_1"),
        value("svc_2"),
        revision("9223372036854775806"),
    );
    let last = first.replace(r#""revision":1"#, r#""revision":9223372036854775807"#);
    assert!(is_applied(&at_largest, 200, &last));
}

/// The audiences `rs_0000` onward, `count` of them, sorted, then `rs_c`
/// when `with_c` (it sorts after them all).
fn audiences(count: usize, with_c: bool) -> String {
    let mut ids: Vec<String> = (0..count).map(|n| format!(r#""rs_{n:04}""#)).collect();
    if with_c {
        ids.push(r#""rs_c""#.to_owned());
    }
    format!("[{}]", ids.join(","))
}

// Mutants: an add not held to its audience, to a rendered (object)
// constraints or to at most 1,024 audiences; a removal not held to its
// audience's absence, or held to the add's bound or to an object
// constraints; either's id, revision or status not checked.
#[test]
fn an_applied_audience_write_holds_or_lacks_the_audience() {
    let add = audience(true);
    let remove = audience(false);
    for status in ["enabled", "disabled"] {
        let added = service("svc_2", "n", status, "{}", r#"["rs_a","rs_c"]"#, 5);
        assert!(is_applied(&add, 200, &added));
        assert_eq!(refused_as(&remove, 200, &added), Some(SHAPE));
        let removed = service("svc_2", "n", status, "{}", r#"["rs_a"]"#, 5);
        assert!(is_applied(&remove, 200, &removed));
        assert_eq!(refused_as(&add, 200, &removed), Some(SHAPE));
    }
    assert!(is_applied(
        &remove,
        200,
        &service("svc_2", "n", "enabled", "null", "[]", 5)
    ));
    assert_eq!(
        refused_as(
            &add,
            200,
            &service("svc_2", "n", "enabled", "null", r#"["rs_c"]"#, 5)
        ),
        Some(SHAPE)
    );
    for object in [
        service("svc_3", "n", "enabled", "{}", r#"["rs_c"]"#, 5),
        service("svc_2", "n", "enabled", "{}", r#"["rs_c"]"#, 4),
        service("svc_2", "n", "enabled", "{}", r#"["rs_c"]"#, 6),
    ] {
        assert_eq!(refused_as(&add, 200, &object), Some(SHAPE), "{object}");
    }
    for object in [
        service("svc_3", "n", "enabled", "{}", "[]", 5),
        service("svc_2", "n", "enabled", "{}", "[]", 4),
    ] {
        assert_eq!(refused_as(&remove, 200, &object), Some(SHAPE), "{object}");
    }
    let full = service("svc_2", "n", "enabled", "{}", &audiences(1_023, true), 5);
    assert!(is_applied(&add, 200, &full));
    let over = service("svc_2", "n", "enabled", "{}", &audiences(1_024, true), 5);
    assert_eq!(refused_as(&add, 200, &over), Some(SHAPE));
    let large = service("svc_2", "n", "enabled", "{}", &audiences(1_100, false), 5);
    assert!(is_applied(&remove, 200, &large));
    for write in [add, remove] {
        let object = service("svc_2", "n", "enabled", "{}", r#"["rs_c"]"#, 5);
        assert_eq!(refused_as(&write, 201, &object), Some(SHAPE));
        assert!(!write.sends_unaccepted_body());
    }
}

// Mutants: a 2xx (success) status, whole or failed after its status line,
// to a create or full replace whose body the service refuses taken as
// applied, or as a shape or pending failure; a failure before any 2xx, or
// the service's 400, taken for it.
#[test]
fn a_success_to_a_body_the_service_refuses_is_a_contradiction() {
    let good = service("svc_2", "billing-2", "disabled", UPDATED, "[]", 5);
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    let refused = br#"{"error":"invalid_request"}"#;
    for write in [
        create(br#"{"name":7}"#),
        create(br#"{"name":"a b","max_scopes":[],"max_resource_constraints":{},"resource_server_ids":[],"status":"enabled"}"#),
        create(br#"{"name":"n","max_scopes":[],"max_resource_constraints":{},"resource_server_ids":["rs_a","rs_a"],"status":"enabled"}"#),
        update(br#"{"status":"enabled"}"#),
        // A number where a list of strings belongs, in a create and in a
        // replace that sends `enabled`.
        create(br#"{"name":"n","max_scopes":[],"max_resource_constraints":{"n":1e2},"resource_server_ids":[],"status":"disabled"}"#),
        update(br#"{"name":"n","max_scopes":[],"max_resource_constraints":{"n":["a",1]},"status":"enabled"}"#),
        update(br#"{"name":"n","max_scopes":[],"max_resource_constraints":[],"status":"disabled"}"#),
        update(br#"{"name":"n","max_scopes":[],"max_resource_constraints":{},"resource_server_ids":[],"status":"disabled"}"#),
    ] {
        for status in [200, 201, 202, 204] {
            assert_eq!(refused_as(&write, status, &good), Some(UNACCEPTED), "{status}");
        }
        assert_eq!(write.answer(202, b"").err(), Some(UNACCEPTED));
        assert_eq!(write.answer(400, refused).err(), Some(SHAPE));
        assert_eq!(write.failed(cut, Seen::Success), UNACCEPTED);
        assert_eq!(write.failed(cut, Seen::Pending), UNACCEPTED);
        assert_eq!(write.failed(cut, Seen::Other), cut);
        assert!(write.sends_unaccepted_body());
    }
    for write in [
        create(CREATE_FILE),
        update(UPDATE_FILE),
        disable(),
        update(br#"{"status":"disabled"}"#),
        audience(true),
        audience(false),
    ] {
        assert_eq!(write.failed(cut, Seen::Success), cut);
        assert_eq!(write.contradicted(Seen::Success), None);
        assert_eq!(write.refused(), None);
        assert!(!write.sends_unaccepted_body());
    }
}

// Mutants: the 202 to any write not taken for the contradiction (whole,
// or failed after its status line), or another 2xx or a failure before any
// 2xx taken for it.
#[test]
fn a_pending_answer_to_a_service_write_is_a_contradiction() {
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    let queued = br#"{"result":"pending","operation":{"id":"op_1"}}"#;
    for write in [
        create(CREATE_FILE),
        update(UPDATE_FILE),
        disable(),
        audience(true),
        audience(false),
    ] {
        assert_eq!(write.answer(202, queued).err(), Some(PENDING));
        assert_eq!(write.answer(202, b"").err(), Some(PENDING));
        assert_eq!(write.answer(204, b"").err(), Some(SHAPE));
        assert_eq!(write.answer(200, queued).err(), Some(SHAPE));
        assert_eq!(write.answer(201, queued).err(), Some(SHAPE));
        assert_eq!(write.failed(cut, Seen::Pending), PENDING);
        assert_eq!(write.failed(cut, Seen::Success), cut);
        assert_eq!(write.failed(cut, Seen::Other), cut);
    }
}

// Mutants: a body fault not refused before anything is sent; an update's
// revision taken from the file; a member a flag gives taken from a create.
#[test]
fn a_body_the_check_refuses_builds_no_write() {
    for file in [
        &b"{"[..],
        b"[]",
        br#"{"a":1,"a":2}"#,
        b"{\"name\":\"\\u0000\"}",
    ] {
        assert!(matches!(
            ServiceWrite::create(value("ten_1"), file),
            Err(BodyError::Syntax(_))
        ));
    }
    assert!(matches!(
        ServiceWrite::create(value("ten_1"), br#"{"acknowledge_widening":true}"#),
        Err(BodyError::FlagMember(_))
    ));
    assert!(matches!(
        ServiceWrite::update(
            value("ten_1"),
            value("svc_2"),
            br#"{"expected_revision":4}"#,
            revision("4")
        ),
        Err(BodyError::FlagMember(_))
    ));
}
