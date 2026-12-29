use super::*;
use crate::remote::config::MAX_KEYSET_NAME_BYTES;
use crate::remote::http::{MAX_WRITE_BODY_BYTES, Method};
use crate::remote::reads::off_digests;

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

/// The create of `jwks-"A"\` in `ten_a`, enabled, acknowledged for
/// `acknowledge_widening`.
fn create(acknowledge_widening: bool) -> KeysetParentWrite {
    KeysetParentWrite::create(value("ten_a"), "jwks-\"A\"\\", true, acknowledge_widening).unwrap()
}

/// The full replace of `tks_2` of `ten_a` at revision 4: `jwks-b`,
/// `enabled` or disabled, acknowledged for `acknowledge_widening`.
fn update(enabled: bool, acknowledge_widening: bool) -> KeysetParentWrite {
    KeysetParentWrite::update(
        value("ten_a"),
        value("tks_2"),
        "jwks-b",
        enabled,
        revision("4"),
        acknowledge_widening,
    )
    .unwrap()
}

/// A keyset as a `get` reads it, `name` a JSON string's content.
fn keyset(id: &str, name: &str, status: &str, revision: u32) -> String {
    format!(
        r#"{{"id":"{id}","tenant_id":"ten_a","name":"{name}","status":"{status}","revision":{revision}}}"#
    )
}

/// The text of a create's plan, as an operation's `plan` string holds it
/// (its quotes escaped).
fn create_plan(keyset_id: &str, name: &str, status: &str) -> String {
    format!(
        r#"{{\"keyset_id\":\"{keyset_id}\",\"name\":\"{name}\",\"requester_credential_id\":\"crd_1\",\"status\":\"{status}\"}}"#
    )
}

/// The text of a re-enable's plan, as [`create_plan`].
fn enable_plan(keyset_id: &str, name: &str, prior_name: &str) -> String {
    format!(
        r#"{{\"keyset_id\":\"{keyset_id}\",\"name\":\"{name}\",\"prior_name\":\"{prior_name}\",\"requester_credential_id\":\"crd_1\"}}"#
    )
}

/// A pending operation of `ten_a` of `kind` at `expected_revision`.
fn operation(kind: &str, expected_revision: &str, plan: &str) -> String {
    format!(
        r#"{{"id":"op_1","tenant_id":"ten_a","actor_id":"adm_1","kind":"{kind}","request_digest":"KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI","expected_revision":{expected_revision},"expires_at":1790086400123456,"plan":"{plan}","outcome":"pending","revision":1}}"#
    )
}

fn applied(object: &str) -> Vec<u8> {
    format!(r#"{{"result":"applied","object":{object}}}"#).into_bytes()
}

fn pending(operation: &str) -> Vec<u8> {
    format!(r#"{{"result":"pending","operation":{operation}}}"#).into_bytes()
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const UNACKNOWLEDGED: RemoteError = RemoteError::WriteFailed(ReadFailure::Unacknowledged);
const UNACKNOWLEDGED_PENDING: RemoteError =
    RemoteError::WriteFailed(ReadFailure::UnacknowledgedPending);
const NEVER_PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);
const UNACCEPTED: RemoteError = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);

fn is_applied(write: &KeysetParentWrite, status: u16, object: &str) -> bool {
    matches!(
        write.answer(status, &applied(object)),
        Ok(Written::Applied(_))
    )
}

fn is_pending(write: &KeysetParentWrite, operation: &str) -> bool {
    matches!(
        write.answer(202, &pending(operation)),
        Ok(Written::Pending(_))
    )
}

// Mutants: a member misnamed, reordered, dropped or added (the ID, the
// tenant); the name not escaped as the service reads it; the status
// written fixed; the acknowledgement dropped, always sent or out of place;
// an update's revision dropped, or its tenant or keyset dropped from the
// path; a route not under the tenant's keysets; `Debug` showing a value; a
// verb swapped.
#[test]
fn each_write_sends_its_route_and_body() {
    for (write, method, target, body, verb) in [
        (
            create(true),
            Method::Post,
            "POST /admin/v1/tenants/ten_a/keysets HTTP/1.1\r\n",
            r#"{"name":"jwks-\"A\"\\","status":"enabled","acknowledge_widening":true}"#,
            KeysetParentVerb::Create,
        ),
        (
            KeysetParentWrite::create(value("ten_b"), "a\u{0}\u{1}\n\u{7f}\u{e9}", false, false)
                .unwrap(),
            Method::Post,
            "POST /admin/v1/tenants/ten_b/keysets HTTP/1.1\r\n",
            "{\"name\":\"a\\u0000\\u0001\\n\u{7f}\u{e9}\",\"status\":\"disabled\"}",
            KeysetParentVerb::Create,
        ),
        (
            update(false, false),
            Method::Patch,
            "PATCH /admin/v1/tenants/ten_a/keysets/tks_2 HTTP/1.1\r\n",
            r#"{"name":"jwks-b","status":"disabled","expected_revision":4}"#,
            KeysetParentVerb::Update,
        ),
        (
            KeysetParentWrite::update(
                value("ten_a"),
                value("tks_3"),
                "B",
                true,
                revision("9223372036854775807"),
                true,
            )
            .unwrap(),
            Method::Patch,
            "PATCH /admin/v1/tenants/ten_a/keysets/tks_3 HTTP/1.1\r\n",
            r#"{"name":"B","status":"enabled","expected_revision":9223372036854775807,"acknowledge_widening":true}"#,
            KeysetParentVerb::Update,
        ),
    ] {
        let request = write.request();
        assert_eq!(request.method(), method);
        assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        let text = String::from_utf8(request.bytes("h:1", true)).unwrap();
        assert!(text.starts_with(target), "{text}");
        assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{text}");
        assert_eq!(write.verb(), verb);
        assert_eq!(format!("{write:?}"), "KeysetParentWrite(..)");
    }
}

/// The widest body around a name: an acknowledged update, `disabled`, at
/// 2^63 - 1.
const WIDEST: &str = r#"{"name":"","status":"disabled","expected_revision":9223372036854775807,"acknowledge_widening":true}"#;

// Mutants: the bound not the route's, off by one, or not applied to an
// update (its revision or its acknowledgement not counted); an escape
// counted as its character; a name the column stores refused (the widest
// body carrying the widest such name is within the bound); a message
// naming the value or another flag.
#[test]
fn a_name_is_held_to_the_routes_bound() {
    // Every name the column stores leaves room for the widest body that
    // carries it, its escapes included: at most 2048 bytes, each `"` or `\`
    // written as two.
    let widest_stored = "\"".repeat(MAX_KEYSET_NAME_BYTES);
    assert!(KeysetName::parse(&widest_stored).is_ok());
    assert_eq!(WIDEST.len() + 2 * MAX_KEYSET_NAME_BYTES, 4195);
    let max = revision("9223372036854775807");
    for (enabled, acknowledged) in [(true, true), (false, true), (true, false)] {
        let create =
            KeysetParentWrite::create(value("ten_a"), &widest_stored, enabled, acknowledged);
        assert!(create.is_ok());
        let update = KeysetParentWrite::update(
            value("ten_a"),
            value("tks_1"),
            &widest_stored,
            enabled,
            max,
            acknowledged,
        );
        assert!(update.is_ok());
    }
    // A name the column never stores is still sent while its body fits.
    let create_around = r#"{"name":"","status":"disabled"}"#.len();
    let fits = "n".repeat(MAX_BODY_BYTES - create_around);
    let create = KeysetParentWrite::create(value("ten_a"), &fits, false, false).unwrap();
    assert!(create.sends_unaccepted_body());
    assert_eq!(
        KeysetParentWrite::create(value("ten_a"), &format!("{fits}n"), false, false).err(),
        Some(KeysetBodyTooLarge)
    );
    // The acknowledgement counts.
    assert_eq!(
        KeysetParentWrite::create(value("ten_a"), &fits, false, true).err(),
        Some(KeysetBodyTooLarge)
    );
    // An escaped character counts as its escape.
    let quotes = "\"".repeat((MAX_BODY_BYTES - create_around) / 2);
    assert!(KeysetParentWrite::create(value("ten_a"), &quotes, false, false).is_ok());
    let over = format!("{quotes}\"");
    assert_eq!(
        KeysetParentWrite::create(value("ten_a"), &over, false, false).err(),
        Some(KeysetBodyTooLarge)
    );
    // An update's revision counts.
    let around = r#"{"name":"","status":"enabled","expected_revision":4}"#.len();
    let fits = "n".repeat(MAX_BODY_BYTES - around);
    let update = |name: &str, at: &str| {
        KeysetParentWrite::update(
            value("ten_a"),
            value("tks_1"),
            name,
            true,
            revision(at),
            false,
        )
        .err()
    };
    assert_eq!(update(&fits, "4"), None);
    assert_eq!(update(&fits, "40"), Some(KeysetBodyTooLarge));
    assert_eq!(update(&format!("{fits}n"), "4"), Some(KeysetBodyTooLarge));
    assert_eq!(
        KeysetBodyTooLarge.to_string(),
        "--name: the body built from the flags is larger than 65536 bytes"
    );
}

// Mutants: the create's applied status not 201; its `name` or `status` not
// compared with those sent (or the name's escapes not decoded); its tenant
// not the `--tenant`; its revision not 1; the shape not checked (a member
// more, fewer, out of order).
#[test]
fn an_applied_create_is_the_keyset_sent() {
    let write = create(true);
    let name = r#"jwks-\"A\"\\"#;
    let good = keyset("tks_9", name, "enabled", 1);
    assert!(is_applied(&write, 201, &good));
    // Any ID.
    assert!(is_applied(&write, 201, &good.replace("tks_9", "t")));
    for object in [
        keyset("tks_9", "jwks-A", "enabled", 1),
        keyset("tks_9", r#"jwks-\"A\""#, "enabled", 1),
        keyset("tks_9", name, "disabled", 1),
        keyset("tks_9", name, "enabled", 2),
        keyset("", name, "enabled", 1),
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
    // A disabled create, as sent.
    let disabled = KeysetParentWrite::create(value("ten_a"), "jwks-c", false, true).unwrap();
    assert!(is_applied(
        &disabled,
        201,
        &keyset("tks_9", "jwks-c", "disabled", 1)
    ));
    assert!(!is_applied(
        &disabled,
        201,
        &keyset("tks_9", "jwks-c", "enabled", 1)
    ));
}

// Mutants: the path's tenant, or the answer's compared `tenant_id`, fixed
// instead of the `--tenant`.
#[test]
fn a_write_is_held_to_its_own_tenant() {
    let write = KeysetParentWrite::create(value("ten_b"), "jwks", true, true).unwrap();
    let request = String::from_utf8(write.request().bytes("h:1", true)).unwrap();
    assert!(request.starts_with("POST /admin/v1/tenants/ten_b/keysets HTTP/1.1\r\n"));
    let good = keyset("tks_9", "jwks", "enabled", 1);
    assert!(is_applied(&write, 201, &good.replace("ten_a", "ten_b")));
    assert_eq!(write.answer(201, &applied(&good)).err(), Some(SHAPE));
    let operation = operation(
        KEYSET_PARENT_CREATE_KIND,
        "0",
        &create_plan("tks_9", "jwks", "enabled"),
    );
    assert!(is_pending(&write, &operation.replace("ten_a", "ten_b")));
    assert_eq!(write.answer(202, &pending(&operation)).err(), Some(SHAPE));
}

// Mutants: an update's applied status not 200; its `id` not the
// `--keyset`, or its `tenant_id` not the `--tenant`; its revision not the
// successor of `--expected-revision`, or one taken from 0 or past the
// largest; its `name` or `status` not compared with those sent.
#[test]
fn an_applied_update_is_the_keyset_at_its_next_revision() {
    for acknowledged in [false, true] {
        let write = update(false, acknowledged);
        let good = keyset("tks_2", "jwks-b", "disabled", 5);
        assert!(is_applied(&write, 200, &good));
        for object in [
            keyset("tks_3", "jwks-b", "disabled", 5),
            keyset("tks_2", "jwks-a", "disabled", 5),
            keyset("tks_2", "jwks-b", "enabled", 5),
            keyset("tks_2", "jwks-b", "disabled", 4),
            keyset("tks_2", "jwks-b", "disabled", 6),
            good.replace("ten_a", "ten_b"),
        ] {
            assert_eq!(
                write.answer(200, &applied(&object)).err(),
                Some(SHAPE),
                "{object}"
            );
        }
        assert_eq!(write.answer(201, &applied(&good)).err(), Some(SHAPE));
        // An update to `enabled` applied at once (an enabled keyset given
        // another name, or written unchanged), with the flag or without.
        let enable = update(true, acknowledged);
        let enabled = keyset("tks_2", "jwks-b", "enabled", 5);
        assert!(is_applied(&enable, 200, &enabled));
        assert!(!is_applied(&enable, 200, &good));
    }
    // No stored revision is 0, and the largest has no successor.
    let at = |text: &str| {
        KeysetParentWrite::update(
            value("ten_a"),
            value("tks_2"),
            "x",
            false,
            revision(text),
            false,
        )
        .unwrap()
    };
    let first = keyset("tks_2", "x", "disabled", 1);
    assert_eq!(at("0").answer(200, &applied(&first)).err(), Some(SHAPE));
    let past = first.replace(r#""revision":1"#, r#""revision":9223372036854775808"#);
    assert_eq!(
        at("9223372036854775807").answer(200, &applied(&past)).err(),
        Some(SHAPE)
    );
    let last = first.replace(r#""revision":1"#, r#""revision":9223372036854775807"#);
    assert!(is_applied(&at("9223372036854775806"), 200, &last));
}

/// `good` (a pending operation of `ten_a`) made off-shape in the ways
/// common to both kinds.
fn common_bad(good: &str) -> Vec<String> {
    let mut bad = vec![
        good.replace(r#""tenant_id":"ten_a""#, r#""tenant_id":null"#),
        good.replace(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
        good.replace(r#""outcome":"pending""#, r#""outcome":"applied""#),
        good.replace(r#""revision":1}"#, r#""revision":2}"#),
        good.replace(r#""id":"op_1""#, r#""id":"""#),
        good.replace(
            r#"\"requester_credential_id\":\"crd_1\""#,
            r#"\"requester_credential_id\":\"\""#,
        ),
        good.replace(r#"\"crd_1\""#, r#"\"crd_1\\u0000\""#),
    ];
    // An empty or malformed `request_digest`, none the service writes.
    bad.extend(off_digests(good));
    bad
}

// Mutants: the pending operation's kind, tenant, outcome, own revision or
// `expected_revision` not checked; the plan's `name` or `status` not
// compared with those sent (a create), its `keyset_id` not with `--keyset`
// or its `name` not with the one sent (a re-enable); a pending answer
// taken for an unacknowledged write, or for an update sending `disabled`;
// an expected revision of 0 taken for a re-enable.
#[test]
fn a_pending_write_is_its_tenant_operation() {
    assert_eq!(KEYSET_PARENT_CREATE_KIND, "trust_keyset_create");
    assert_eq!(KEYSET_PARENT_ENABLE_KIND, "trust_keyset_enable");
    let write = create(true);
    let name = r#"jwks-\\\"A\\\"\\\\"#;
    let good = operation(
        KEYSET_PARENT_CREATE_KIND,
        "0",
        &create_plan("tks_9", name, "enabled"),
    );
    assert!(is_pending(&write, &good), "{good}");
    let mut bad = vec![
        operation(
            KEYSET_PARENT_CREATE_KIND,
            "0",
            &create_plan("tks_9", name, "disabled"),
        ),
        operation(
            KEYSET_PARENT_CREATE_KIND,
            "0",
            &create_plan("tks_9", "jwks-A", "enabled"),
        ),
        operation(
            KEYSET_PARENT_CREATE_KIND,
            "1",
            &create_plan("tks_9", name, "enabled"),
        ),
        operation(
            KEYSET_PARENT_ENABLE_KIND,
            "0",
            &create_plan("tks_9", name, "enabled"),
        ),
        operation(
            "trust_keyset_version_create",
            "0",
            &create_plan("tks_9", name, "enabled"),
        ),
    ];
    bad.extend(common_bad(&good));
    for operation in &bad {
        assert_eq!(
            write.answer(202, &pending(operation)).err(),
            Some(SHAPE),
            "{operation}"
        );
    }
    let write = update(true, true);
    // The plan's `prior_name` is the stored name: any the column stores.
    let good = operation(
        KEYSET_PARENT_ENABLE_KIND,
        "4",
        &enable_plan("tks_2", "jwks-b", "jwks-old"),
    );
    assert!(is_pending(&write, &good), "{good}");
    let unchanged = operation(
        KEYSET_PARENT_ENABLE_KIND,
        "4",
        &enable_plan("tks_2", "jwks-b", "jwks-b"),
    );
    assert!(is_pending(&write, &unchanged));
    let mut bad = vec![
        operation(
            KEYSET_PARENT_ENABLE_KIND,
            "4",
            &enable_plan("tks_3", "jwks-b", "jwks-old"),
        ),
        operation(
            KEYSET_PARENT_ENABLE_KIND,
            "4",
            &enable_plan("tks_2", "jwks-old", "jwks-b"),
        ),
        operation(
            KEYSET_PARENT_ENABLE_KIND,
            "3",
            &enable_plan("tks_2", "jwks-b", "jwks-old"),
        ),
        operation(
            KEYSET_PARENT_ENABLE_KIND,
            "5",
            &enable_plan("tks_2", "jwks-b", "jwks-old"),
        ),
        operation(
            KEYSET_PARENT_CREATE_KIND,
            "4",
            &enable_plan("tks_2", "jwks-b", "jwks-old"),
        ),
        operation(
            KEYSET_PARENT_ENABLE_KIND,
            "4",
            &enable_plan("tks_2", "jwks-b", "jwks old"),
        ),
    ];
    bad.extend(common_bad(&good));
    for operation in &bad {
        assert_eq!(
            write.answer(202, &pending(operation)).err(),
            Some(SHAPE),
            "{operation}"
        );
    }
    assert_eq!(
        write.answer(200, &pending(&good)).err(),
        Some(SHAPE),
        "a pending answer under the applied status"
    );
    // An expected revision of 0 is no stored keyset's.
    let zero = KeysetParentWrite::update(
        value("ten_a"),
        value("tks_2"),
        "jwks-b",
        true,
        revision("0"),
        true,
    )
    .unwrap();
    let at_zero = operation(
        KEYSET_PARENT_ENABLE_KIND,
        "0",
        &enable_plan("tks_2", "jwks-b", "jwks-old"),
    );
    assert_eq!(zero.answer(202, &pending(&at_zero)).err(), Some(SHAPE));
}

// Mutants: the plan accepted with a member missing, more, in another
// order, of another type, empty where it must not be, an ID past 255
// bytes or with a NUL, a name the column never stores, a status the store
// never holds, or the members of the other kind; the object compared with
// the plan on fewer members, or a re-enable's status compared with a
// create's.
#[test]
fn a_keyset_plan_is_exactly_its_four_members() {
    let create = |id: &str, name: &str, credential: &str, status: &str| {
        format!(
            r#"{{"keyset_id":{id},"name":{name},"requester_credential_id":{credential},"status":{status}}}"#
        )
    };
    let enable = |id: &str, name: &str, prior: &str, credential: &str| {
        format!(
            r#"{{"keyset_id":{id},"name":{name},"prior_name":{prior},"requester_credential_id":{credential}}}"#
        )
    };
    let created = create(r#""k""#, r#""n""#, r#""c""#, r#""disabled""#);
    let enabled = enable(r#""k""#, r#""n""#, r#""p""#, r#""c""#);
    let object = |status: &str| {
        json::parse(
            format!(
                r#"{{"id":"k","tenant_id":"ten_a","name":"n","status":"{status}","revision":1}}"#
            )
            .as_bytes(),
        )
        .unwrap()
    };
    let create_plan = KeysetParentPlan::parse(&created, KEYSET_PARENT_CREATE_KIND).unwrap();
    assert!(create_plan.is_keyset(&object("disabled")));
    assert!(!create_plan.is_keyset(&object("enabled")));
    let enable_plan = KeysetParentPlan::parse(&enabled, KEYSET_PARENT_ENABLE_KIND).unwrap();
    // A re-enable's status is checked with its revision (`decide`).
    assert!(enable_plan.is_keyset(&object("enabled")));
    assert!(enable_plan.is_keyset(&object("disabled")));
    // The other kind's members, or another kind.
    assert!(KeysetParentPlan::parse(&created, KEYSET_PARENT_ENABLE_KIND).is_none());
    assert!(KeysetParentPlan::parse(&enabled, KEYSET_PARENT_CREATE_KIND).is_none());
    assert!(KeysetParentPlan::parse(&created, "trust_keyset_version_create").is_none());
    // Each ID from 1 to 255 bytes, the columns' bound; each name 1 to 2048
    // bytes with no space or control character.
    let id_at = format!("\"{}\"", "i".repeat(255));
    let id_over = format!("\"{}\"", "i".repeat(256));
    let name_at = format!("\"{}\"", "n".repeat(MAX_KEYSET_NAME_BYTES));
    let name_over = format!("\"{}\"", "n".repeat(MAX_KEYSET_NAME_BYTES + 1));
    let at = create(&id_at, &name_at, &id_at, r#""enabled""#);
    assert!(KeysetParentPlan::parse(&at, KEYSET_PARENT_CREATE_KIND).is_some());
    let at = enable(&id_at, &name_at, &name_at, &id_at);
    assert!(KeysetParentPlan::parse(&at, KEYSET_PARENT_ENABLE_KIND).is_some());
    for plan in [
        create(r#""""#, r#""n""#, r#""c""#, r#""enabled""#),
        create(&id_over, r#""n""#, r#""c""#, r#""enabled""#),
        create(r#""k\u0000""#, r#""n""#, r#""c""#, r#""enabled""#),
        create(r#""k""#, r#""""#, r#""c""#, r#""enabled""#),
        create(r#""k""#, &name_over, r#""c""#, r#""enabled""#),
        create(r#""k""#, r#""n m""#, r#""c""#, r#""enabled""#),
        create(r#""k""#, r#""n\tm""#, r#""c""#, r#""enabled""#),
        create(r#""k""#, r#""n""#, r#""""#, r#""enabled""#),
        create(r#""k""#, r#""n""#, &id_over, r#""enabled""#),
        create(r#""k""#, r#""n""#, r#""c""#, r#""on""#),
        create("1", r#""n""#, r#""c""#, r#""enabled""#),
        create(r#""k""#, "null", r#""c""#, r#""enabled""#),
        create(r#""k""#, r#""n""#, "7", r#""enabled""#),
        create(r#""k""#, r#""n""#, r#""c""#, "true"),
        created.replace(r#""keyset_id":"k","#, ""),
        created.replace("keyset_id", "id"),
        format!("{},\"x\":1}}", created.trim_end_matches('}')),
        r#"{"name":"n","keyset_id":"k","requester_credential_id":"c","status":"enabled"}"#
            .to_owned(),
        "[]".to_owned(),
        String::new(),
    ] {
        assert!(
            KeysetParentPlan::parse(&plan, KEYSET_PARENT_CREATE_KIND).is_none(),
            "{plan}"
        );
    }
    for plan in [
        enable(r#""""#, r#""n""#, r#""p""#, r#""c""#),
        enable(&id_over, r#""n""#, r#""p""#, r#""c""#),
        enable(r#""k""#, r#""n m""#, r#""p""#, r#""c""#),
        enable(r#""k""#, r#""n""#, r#""""#, r#""c""#),
        enable(r#""k""#, r#""n""#, r#""p q""#, r#""c""#),
        enable(r#""k""#, r#""n""#, &name_over, r#""c""#),
        enable(r#""k""#, r#""n""#, r#""p""#, r#""c\u0000""#),
        enable(r#""k""#, r#""n""#, "null", r#""c""#),
        enabled.replace("prior_name", "status"),
        r#"{"keyset_id":"k","name":"n","requester_credential_id":"c","prior_name":"p"}"#.to_owned(),
    ] {
        assert!(
            KeysetParentPlan::parse(&plan, KEYSET_PARENT_ENABLE_KIND).is_none(),
            "{plan}"
        );
    }
    // The object is compared member by member.
    for (from, to) in [
        (r#""id":"k""#, r#""id":"l""#),
        (r#""name":"n""#, r#""name":"N""#),
    ] {
        let other = r#"{"id":"k","tenant_id":"ten_a","name":"n","status":"disabled","revision":1}"#
            .replace(from, to);
        let other = json::parse(other.as_bytes()).unwrap();
        assert!(!create_plan.is_keyset(&other), "{to}");
        assert!(!enable_plan.is_keyset(&other), "{to}");
    }
}

// Mutants: a 2xx to an unacknowledged create not taken for the
// contradiction (whole, or failed after its status line); an update sent
// without the flag contradicted by a 200; a 202 to an unacknowledged
// update sending `enabled` not taken for its own, nor a 202 to an update
// sending `disabled` (with the flag or without); any acknowledged create
// or re-enable contradicted.
#[test]
fn an_unacknowledged_create_and_a_pending_disable_are_contradictions() {
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    let queued = br#"{"result":"pending","operation":{"id":"op_1"}}"#;
    for write in [
        create(false),
        KeysetParentWrite::create(value("ten_a"), "jwks", false, false).unwrap(),
    ] {
        assert!(write.is_unacknowledged());
        let good = keyset("tks_9", "jwks", "disabled", 1);
        for status in [200, 201, 202, 204] {
            assert_eq!(
                write.answer(status, &applied(&good)).err(),
                Some(UNACKNOWLEDGED),
                "{status}"
            );
        }
        assert_eq!(write.answer(202, queued).err(), Some(UNACKNOWLEDGED));
        assert_eq!(write.failed(cut, Seen::Success), UNACKNOWLEDGED);
        assert_eq!(write.failed(cut, Seen::Pending), UNACKNOWLEDGED);
        assert_eq!(write.failed(cut, Seen::Other), cut);
    }
    // An update sending `enabled` without the flag: a 200 is the service's
    // (an enabled keyset), a 202 never.
    let write = update(true, false);
    assert!(!write.is_unacknowledged());
    assert!(is_applied(
        &write,
        200,
        &keyset("tks_2", "jwks-b", "enabled", 5)
    ));
    assert_eq!(
        write.answer(202, queued).err(),
        Some(UNACKNOWLEDGED_PENDING)
    );
    assert_eq!(write.failed(cut, Seen::Pending), UNACKNOWLEDGED_PENDING);
    assert_eq!(write.failed(cut, Seen::Success), cut);
    assert_eq!(write.contradicted(Seen::Success), None);
    // An update sending `disabled`, with the flag or without: never queued.
    for acknowledged in [false, true] {
        let write = update(false, acknowledged);
        assert!(!write.is_unacknowledged());
        assert_eq!(write.answer(202, queued).err(), Some(NEVER_PENDING));
        assert_eq!(write.answer(202, b"").err(), Some(NEVER_PENDING));
        assert_eq!(write.failed(cut, Seen::Pending), NEVER_PENDING);
        assert_eq!(write.failed(cut, Seen::Success), cut);
        assert_eq!(write.contradicted(Seen::Success), None);
    }
    // An acknowledged create or re-enable: 201, 200 and 202 are the
    // service's.
    for write in [create(true), update(true, true)] {
        assert!(!write.is_unacknowledged());
        for seen in [Seen::Success, Seen::Pending, Seen::Other] {
            assert_eq!(write.contradicted(seen), None);
            assert_eq!(write.failed(cut, seen), cut);
        }
        assert_eq!(write.answer(204, b"").err(), Some(SHAPE));
    }
}

// Mutants: a 2xx (success) status, whole or failed after its status line,
// to a create or an update whose name the column never stores (empty, over
// 2048 bytes, with a space or a control character: NUL, C0, DEL or C1)
// taken as applied, or as a shape or pending failure; the unacknowledged
// create's failure not first; a failure before any 2xx, or the service's
// 400, taken for it; another name (a no-break space, 2048 bytes, a format
// character) taken for one.
#[test]
fn a_success_to_a_name_the_service_refuses_is_a_contradiction() {
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    let refused = br#"{"error":"invalid_request"}"#;
    let over = "n".repeat(MAX_KEYSET_NAME_BYTES + 1);
    let update_named = |name: &str, enabled, acknowledged| {
        KeysetParentWrite::update(
            value("ten_a"),
            value("tks_2"),
            name,
            enabled,
            revision("4"),
            acknowledged,
        )
        .unwrap()
    };
    let create_named =
        |name: &str| KeysetParentWrite::create(value("ten_a"), name, true, true).unwrap();
    for write in [
        create_named(""),
        create_named("a b"),
        create_named("a\u{0}"),
        create_named("a\nb"),
        create_named("a\u{7f}"),
        create_named("a\u{85}"),
        create_named(&over),
        update_named("", false, false),
        update_named(" ", true, true),
        update_named("\u{0}", true, false),
        update_named("\u{1b}[0m", false, true),
        update_named(&over, false, false),
    ] {
        // Even an answer that would otherwise show the write applied.
        let good = keyset("tks_2", "a", "disabled", 5);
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
    // An unacknowledged create of such a name: the acknowledgement's
    // refusal first.
    let unacknowledged = KeysetParentWrite::create(value("ten_a"), "a b", true, false).unwrap();
    assert!(unacknowledged.sends_unaccepted_body());
    assert_eq!(unacknowledged.refused(), Some(ReadFailure::Unacknowledged));
    let longest = "n".repeat(MAX_KEYSET_NAME_BYTES);
    for write in [
        create(true),
        update(false, false),
        create_named(&longest),
        create_named("\u{202e}\u{a0}"),
    ] {
        assert_eq!(write.failed(cut, Seen::Success), cut);
        assert_eq!(write.contradicted(Seen::Success), None);
        assert_eq!(write.refused(), None);
        assert!(!write.sends_unaccepted_body());
    }
}
