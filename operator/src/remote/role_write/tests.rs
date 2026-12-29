use super::*;
use crate::remote::http::{MAX_WRITE_BODY_BYTES, Method};
use crate::remote::reads::off_digests;

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

/// The create of `role` for `adm_2`, in `tenant`'s scope (the instance's
/// for `None`).
fn create(role: OperatorRole, tenant: Option<&str>, acknowledge_widening: bool) -> RoleWrite {
    RoleWrite::create(
        value("adm_2"),
        role,
        tenant.map(value),
        acknowledge_widening,
    )
}

/// The enable of `arb_1` at revision 7.
fn enable(acknowledge_widening: bool) -> RoleWrite {
    RoleWrite::enable(value("arb_1"), revision("7"), acknowledge_widening)
}

/// The disable of `arb_1` at revision 7.
fn disable() -> RoleWrite {
    RoleWrite::disable(value("arb_1"), revision("7"))
}

/// `tenant` as JSON: `null` for `None`.
fn scope(tenant: Option<&str>) -> String {
    tenant.map_or_else(|| "null".to_owned(), |tenant| format!("\"{tenant}\""))
}

/// A binding as a `get` reads it.
fn binding(id: &str, role: &str, tenant: Option<&str>, status: &str, revision: i64) -> String {
    format!(
        r#"{{"id":"{id}","admin_id":"adm_2","role":"{role}","tenant_id":{},"status":"{status}","revision":{revision}}}"#,
        scope(tenant)
    )
}

/// The plan text of a binding operation of `adm_2`, as JSON text in a JSON
/// string.
fn plan(binding_id: &str, role: &str, tenant: Option<&str>) -> String {
    format!(
        r#"{{"admin_id":"adm_2","binding_id":"{binding_id}","requester_credential_id":"crd_1","role":"{role}","tenant_id":{}}}"#,
        scope(tenant)
    )
    .replace('"', "\\\"")
}

/// A pending operation of the instance as a `get` reads it.
fn operation(kind: &str, expected_revision: &str, plan: &str) -> String {
    format!(
        r#"{{"id":"op_1","tenant_id":null,"actor_id":"adm_1","kind":"{kind}","request_digest":"KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI","expected_revision":{expected_revision},"expires_at":1790086400123456,"plan":"{plan}","outcome":"pending","revision":1}}"#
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
const NEVER_PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);

fn is_applied(answer: Result<Written, RemoteError>) -> bool {
    matches!(answer, Ok(Written::Applied(_)))
}

fn is_pending(answer: Result<Written, RemoteError>) -> bool {
    matches!(answer, Ok(Written::Pending(_)))
}

fn request_text(write: &RoleWrite) -> String {
    String::from_utf8(write.request().bytes("h:1", true)).unwrap()
}

// Mutants: a role other than the five stored names taken, or one of them
// refused or written in another form.
#[test]
fn a_role_is_one_of_the_five_stored_names() {
    let names = OperatorRole::ALL.map(OperatorRole::as_str);
    assert_eq!(
        names,
        [
            "security_admin",
            "trust_admin",
            "client_admin",
            "provider_admin",
            "auditor"
        ]
    );
    for name in names {
        assert_eq!(
            OperatorRole::parse(name).map(OperatorRole::as_str),
            Some(name)
        );
    }
    for name in ["Auditor", "auditor ", "admin", "", "security-admin"] {
        assert_eq!(OperatorRole::parse(name), None, "{name:?}");
    }
}

// Mutants: a create's body not the flags' (a member fixed, out of order,
// the scope not `null` without `--tenant`, the acknowledgement dropped or
// always added); the route not `POST`; `Debug` showing a value.
#[test]
fn a_create_sends_its_flags_as_its_body() {
    for (write, body) in [
        (
            create(OperatorRole::SecurityAdmin, None, true),
            r#"{"admin_id":"adm_2","role":"security_admin","tenant_id":null,"acknowledge_widening":true}"#,
        ),
        (
            create(OperatorRole::TrustAdmin, Some("ten_a"), false),
            r#"{"admin_id":"adm_2","role":"trust_admin","tenant_id":"ten_a"}"#,
        ),
        (
            create(OperatorRole::Auditor, None, false),
            r#"{"admin_id":"adm_2","role":"auditor","tenant_id":null}"#,
        ),
    ] {
        let request = write.request();
        assert_eq!(request.method(), Method::Post);
        assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        let text = request_text(&write);
        assert!(text.starts_with("POST /admin/v1/operator-roles HTTP/1.1\r\n"));
        assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{body}");
        assert_eq!(format!("{write:?}"), "RoleWrite(..)");
    }
}

// Mutants: the status written fixed; the acknowledgement dropped, always
// added or added to a disable; the route not `PATCH` of the binding.
#[test]
fn an_enable_and_a_disable_send_their_status() {
    for (write, body) in [
        (
            enable(true),
            r#"{"status":"enabled","expected_revision":7,"acknowledge_widening":true}"#,
        ),
        (
            enable(false),
            r#"{"status":"enabled","expected_revision":7}"#,
        ),
        (disable(), r#"{"status":"disabled","expected_revision":7}"#),
    ] {
        assert_eq!(write.request().method(), Method::Patch);
        let text = request_text(&write);
        assert!(text.starts_with("PATCH /admin/v1/operator-roles/arb_1 HTTP/1.1\r\n"));
        assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{body}");
    }
    assert!(create(OperatorRole::Auditor, None, false).is_unacknowledged());
    assert!(enable(false).is_unacknowledged());
    assert!(!create(OperatorRole::Auditor, None, true).is_unacknowledged());
    assert!(!enable(true).is_unacknowledged());
    assert!(!disable().is_unacknowledged());
}

// Mutants: the applied create's `admin_id`, `role` or `tenant_id` not
// compared with those sent (`null` taken for a tenant, a tenant for
// `null`, another tenant); its status not `enabled`, its revision not 1,
// its shape (and its scope's fit) not checked, its applied status not 201.
#[test]
fn an_applied_create_is_the_binding_it_sent() {
    for (role, tenant) in [
        ("security_admin", None),
        ("trust_admin", Some("ten_a")),
        ("auditor", None),
        ("auditor", Some("ten_a")),
    ] {
        let write = create(OperatorRole::parse(role).unwrap(), tenant, true);
        let good = binding("arb_9", role, tenant, "enabled", 1);
        assert!(is_applied(write.answer(201, &applied(&good))), "{good}");
        let other_scope = if tenant.is_some() {
            None
        } else {
            Some("ten_a")
        };
        for object in [
            binding("arb_9", role, tenant, "disabled", 1),
            binding("arb_9", role, tenant, "enabled", 2),
            binding("", role, tenant, "enabled", 1),
            binding("arb_9", role, other_scope, "enabled", 1),
            binding("arb_9", "client_admin", Some("ten_a"), "enabled", 1),
            binding("arb_9", "auditor", tenant.map(|_| "ten_b"), "enabled", 1),
            good.replace("adm_2", "adm_3"),
            good.replace(r#","revision":1"#, ""),
            format!("{},\"x\":1}}", good.trim_end_matches('}')),
            "{}".to_owned(),
        ] {
            if object == good {
                continue;
            }
            assert_eq!(
                write.answer(201, &applied(&object)).err(),
                Some(SHAPE),
                "{role} {tenant:?}: {object}"
            );
        }
        for code in [200, 202, 204] {
            assert_eq!(write.answer(code, &applied(&good)).err(), Some(SHAPE));
        }
    }
    // A scope its role never takes is no binding the store holds.
    let write = create(OperatorRole::SecurityAdmin, Some("ten_a"), true);
    let misfit = binding("arb_9", "security_admin", Some("ten_a"), "enabled", 1);
    assert_eq!(write.answer(201, &applied(&misfit)).err(), Some(SHAPE));
}

// Mutants: the applied enable's or disable's `id`, `status` or revision
// not checked; its applied status not 200; an enable's `admin_id`, `role`
// or `tenant_id` compared with anything.
#[test]
fn an_applied_status_write_is_its_binding_at_the_successor() {
    for (write, status, other) in [
        (enable(true), "enabled", "disabled"),
        (disable(), "disabled", "enabled"),
    ] {
        let good = binding("arb_1", "auditor", None, status, 8);
        assert!(is_applied(write.answer(200, &applied(&good))));
        let elsewhere = binding("arb_1", "trust_admin", Some("ten_b"), status, 8);
        assert!(is_applied(write.answer(200, &applied(&elsewhere))));
        for object in [
            binding("arb_2", "auditor", None, status, 8),
            binding("arb_1", "auditor", None, other, 8),
            binding("arb_1", "auditor", None, status, 7),
            binding("arb_1", "auditor", None, status, 9),
            binding("arb_1", "trust_admin", None, status, 8),
        ] {
            assert_eq!(
                write.answer(200, &applied(&object)).err(),
                Some(SHAPE),
                "{object}"
            );
        }
        assert_eq!(write.answer(201, &applied(&good)).err(), Some(SHAPE));
    }
    // From a revision below the row's 1, or with no successor.
    for (expected, object) in [
        ("0", binding("arb_1", "auditor", None, "disabled", 1)),
        (
            "9223372036854775807",
            binding("arb_1", "auditor", None, "disabled", i64::MAX),
        ),
    ] {
        let write = RoleWrite::disable(value("arb_1"), revision(expected));
        assert_eq!(write.answer(200, &applied(&object)).err(), Some(SHAPE));
    }
}

/// `good` (a pending operation) made off-shape in the ways common to both
/// kinds.
fn common_bad(good: &str) -> Vec<String> {
    let mut bad = vec![
        good.replace(
            r#""tenant_id":null,"actor_id""#,
            r#""tenant_id":"ten_a","actor_id""#,
        ),
        good.replace(r#""outcome":"pending""#, r#""outcome":"applied""#),
        good.replace(r#""revision":1}"#, r#""revision":2}"#),
        good.replace(r#""id":"op_1""#, r#""id":"""#),
        good.replace(r#"\"requester_credential_id\":\"crd_1\","#, ""),
        good.replace(r#"\"crd_1\""#, r#"\"\""#),
    ];
    // An empty or malformed `request_digest`, none the service writes.
    bad.extend(off_digests(good));
    bad
}

// Mutants: the pending operation's kind, tenant, outcome, own revision or
// `expected_revision` not checked, an empty `id` or an empty or malformed
// `request_digest` taken; the plan's
// `admin_id`, `role` or `tenant_id` not compared with those sent (a
// create), its `binding_id` with `--binding` (an enable); the plan taken
// in another form.
#[test]
fn a_pending_write_is_its_instance_operation() {
    assert_eq!(ROLE_CREATE_KIND, "operator_role_binding_create");
    assert_eq!(ROLE_ENABLE_KIND, "operator_role_binding_enable");
    for (role, tenant, other_scope) in [
        ("trust_admin", Some("ten_a"), Some("ten_b")),
        ("auditor", None, Some("ten_a")),
        ("auditor", Some("ten_a"), None),
    ] {
        let write = create(OperatorRole::parse(role).unwrap(), tenant, true);
        // A tenant binding's operation is the instance's too.
        let good = operation(ROLE_CREATE_KIND, "0", &plan("arb_9", role, tenant));
        assert!(is_pending(write.answer(202, &pending(&good))), "{good}");
        let mut bad = vec![
            operation(ROLE_CREATE_KIND, "0", &plan("arb_9", role, other_scope)),
            operation(
                ROLE_CREATE_KIND,
                "0",
                &plan("arb_9", "client_admin", tenant),
            ),
            good.replace(r#"\"adm_2\""#, r#"\"adm_3\""#),
            operation(ROLE_CREATE_KIND, "1", &plan("arb_9", role, tenant)),
            operation(ROLE_ENABLE_KIND, "0", &plan("arb_9", role, tenant)),
        ];
        bad.extend(common_bad(&good));
        for operation in &bad {
            assert_eq!(
                write.answer(202, &pending(operation)).err(),
                Some(SHAPE),
                "{operation}"
            );
        }
    }
    let write = enable(true);
    // The plan's other members are the stored binding's: any valid ones.
    let good = operation(ROLE_ENABLE_KIND, "7", &plan("arb_1", "auditor", None));
    assert!(is_pending(write.answer(202, &pending(&good))));
    let stored = operation(
        ROLE_ENABLE_KIND,
        "7",
        &plan("arb_1", "client_admin", Some("ten_c")).replace("adm_2", "adm_8"),
    );
    assert!(is_pending(write.answer(202, &pending(&stored))));
    let mut bad = vec![
        operation(ROLE_ENABLE_KIND, "7", &plan("arb_2", "auditor", None)),
        operation(ROLE_ENABLE_KIND, "6", &plan("arb_1", "auditor", None)),
        operation(ROLE_ENABLE_KIND, "8", &plan("arb_1", "auditor", None)),
        operation(ROLE_CREATE_KIND, "7", &plan("arb_1", "auditor", None)),
    ];
    bad.extend(common_bad(&good));
    for operation in &bad {
        assert_eq!(
            write.answer(202, &pending(operation)).err(),
            Some(SHAPE),
            "{operation}"
        );
    }
    assert_eq!(write.answer(200, &pending(&good)).err(), Some(SHAPE));
    // An expected revision of 0 is no stored binding's.
    let write = RoleWrite::enable(value("arb_1"), revision("0"), true);
    let zero = operation(ROLE_ENABLE_KIND, "0", &plan("arb_1", "auditor", None));
    assert_eq!(write.answer(202, &pending(&zero)).err(), Some(SHAPE));
}

// Mutants: the plan accepted with a member missing, more, in another
// order, of another type, empty where it must not be, or a role the store
// never holds; the approve's object compared without one of its members.
#[test]
fn a_binding_plan_is_exactly_its_five_members() {
    let good = |admin: &str, binding: &str, credential: &str, role: &str, tenant: &str| {
        format!(
            r#"{{"admin_id":{admin},"binding_id":{binding},"requester_credential_id":{credential},"role":{role},"tenant_id":{tenant}}}"#
        )
    };
    let text = good(r#""a""#, r#""b""#, r#""c""#, r#""auditor""#, r#""t""#);
    let parsed = BindingPlan::parse(&text).unwrap();
    let object = r#"{"id":"b","admin_id":"a","role":"auditor","tenant_id":"t","status":"enabled","revision":1}"#;
    assert!(parsed.is_binding(&json::parse(object.as_bytes()).unwrap()));
    let instance = good(r#""a""#, r#""b""#, r#""c""#, r#""auditor""#, "null");
    assert!(BindingPlan::parse(&instance).is_some());
    for plan in [
        good(r#""""#, r#""b""#, r#""c""#, r#""auditor""#, "null"),
        good(r#""a""#, r#""""#, r#""c""#, r#""auditor""#, "null"),
        good(r#""a""#, r#""b""#, r#""""#, r#""auditor""#, "null"),
        good(r#""a""#, r#""b""#, r#""c""#, r#""owner""#, "null"),
        good(r#""a""#, r#""b""#, r#""c""#, r#""Auditor""#, "null"),
        good(r#""a""#, r#""b""#, r#""c""#, r#""auditor""#, r#""""#),
        good(r#""a""#, r#""b""#, r#""c""#, r#""auditor""#, "1"),
        good("1", r#""b""#, r#""c""#, r#""auditor""#, "null"),
        good(r#""a""#, "null", r#""c""#, r#""auditor""#, "null"),
        good(r#""a""#, r#""b""#, "7", r#""auditor""#, "null"),
        good(r#""a""#, r#""b""#, r#""c""#, "null", "null"),
        text.replace(r#","tenant_id":"t""#, ""),
        text.replace("binding_id", "binding"),
        text.replace("admin_id", "admin"),
        text.replace("requester_credential_id", "requester"),
        text.replace(r#""role""#, r#""rol""#),
        text.replace("tenant_id", "tenant"),
        format!("{},\"x\":1}}", text.trim_end_matches('}')),
        r#"{"binding_id":"b","admin_id":"a","requester_credential_id":"c","role":"auditor","tenant_id":null}"#.to_owned(),
        "[]".to_owned(),
        String::new(),
    ] {
        assert!(BindingPlan::parse(&plan).is_none(), "{plan}");
    }
    // The object is compared member by member.
    for (from, to) in [
        (r#""id":"b""#, r#""id":"c""#),
        (r#""admin_id":"a""#, r#""admin_id":"b""#),
        (r#""auditor""#, r#""trust_admin""#),
        (r#""tenant_id":"t""#, r#""tenant_id":null"#),
        (r#""tenant_id":"t""#, r#""tenant_id":"u""#),
    ] {
        let other = json::parse(object.replace(from, to).as_bytes()).unwrap();
        assert!(!parsed.is_binding(&other), "{to}");
    }
}

/// A plan's text of the members given as JSON values, in the service's
/// order.
fn plan_of(admin: &str, binding: &str, credential: &str, role: &str, tenant: &str) -> String {
    format!(
        r#"{{"admin_id":{admin},"binding_id":{binding},"requester_credential_id":{credential},"role":{role},"tenant_id":{tenant}}}"#
    )
}

/// `plan` as the text of a JSON string.
fn embedded(plan: &str) -> String {
    plan.replace('\\', "\\\\").replace('"', "\\\"")
}

/// `text` as a JSON string.
fn quoted(text: &str) -> String {
    format!("\"{text}\"")
}

// Mutants: a plan's ID taken past 255 bytes or with a NUL (a JSON
// `\u0000`), or refused at 255 bytes; its `admin_id` taken when reserved
// for an actor that is no operator, or `recovery_key` alone refused; a
// role taken in a scope it never holds, or refused in one it does.
#[test]
fn a_binding_plan_holds_stored_ids_in_its_roles_scope() {
    let at = quoted(&"i".repeat(MAX_ID_BYTES));
    let over = quoted(&"i".repeat(MAX_ID_BYTES + 1));
    let (a, b, c, t, auditor) = (r#""a""#, r#""b""#, r#""c""#, r#""t""#, r#""auditor""#);
    for (id, taken) in [
        (at.as_str(), true),
        (over.as_str(), false),
        (r#""i\u0000""#, false),
    ] {
        for plan in [
            plan_of(id, b, c, auditor, t),
            plan_of(a, id, c, auditor, t),
            plan_of(a, b, id, auditor, t),
            plan_of(a, b, c, auditor, id),
        ] {
            assert_eq!(BindingPlan::parse(&plan).is_some(), taken, "{plan}");
        }
    }
    for (admin, taken) in [
        ("deployment_operator", false),
        ("recovery_key:k_1", false),
        ("recovery_key:", false),
        ("recovery_key", true),
        ("Deployment_operator", true),
    ] {
        let plan = plan_of(&quoted(admin), b, c, auditor, t);
        assert_eq!(BindingPlan::parse(&plan).is_some(), taken, "{plan}");
    }
    for (role, tenant, taken) in [
        ("security_admin", "null", true),
        ("security_admin", t, false),
        ("trust_admin", t, true),
        ("trust_admin", "null", false),
        ("client_admin", "null", false),
        ("provider_admin", "null", false),
        ("auditor", "null", true),
        ("auditor", t, true),
    ] {
        let plan = plan_of(a, b, c, &quoted(role), tenant);
        assert_eq!(BindingPlan::parse(&plan).is_some(), taken, "{plan}");
    }
}

// Mutants: as above, on a pending create's or enable's plan: an ID the
// write compares with nothing (a create's `binding_id` and
// `requester_credential_id`, an enable's but its `binding_id`) taken past
// 255 bytes or with a NUL, or refused at 255; a reserved `admin_id` taken;
// a create's `security_admin` of a tenant or `trust_admin` of the instance
// reported as queued, though sent and echoed.
#[test]
fn a_pending_plan_holds_stored_ids_in_its_roles_scope() {
    let at = quoted(&"i".repeat(MAX_ID_BYTES));
    let over = quoted(&"i".repeat(MAX_ID_BYTES + 1));
    let nul = r#""i\u0000""#;
    let (adm, arb, crd, ten) = (r#""adm_2""#, r#""arb_1""#, r#""crd_1""#, r#""ten_a""#);
    let auditor = r#""auditor""#;
    let answer = |write: &RoleWrite, plan: &str| {
        let (kind, expected) = if matches!(write.target, Target::Create { .. }) {
            (ROLE_CREATE_KIND, "0")
        } else {
            (ROLE_ENABLE_KIND, "7")
        };
        write.answer(202, &pending(&operation(kind, expected, &embedded(plan))))
    };
    let check = |write: &RoleWrite, plan: &str, taken: bool| {
        if taken {
            assert!(is_pending(answer(write, plan)), "{plan}");
        } else {
            assert_eq!(answer(write, plan).err(), Some(SHAPE), "{plan}");
        }
    };
    let create_tenant = create(OperatorRole::Auditor, Some("ten_a"), true);
    let enable = enable(true);
    for write in [&create_tenant, &enable] {
        for id in [over.as_str(), nul] {
            check(write, &plan_of(id, arb, crd, auditor, ten), false);
            check(write, &plan_of(adm, id, crd, auditor, ten), false);
            check(write, &plan_of(adm, arb, id, auditor, ten), false);
            check(write, &plan_of(adm, arb, crd, auditor, id), false);
        }
        check(write, &plan_of(adm, arb, &at, auditor, ten), true);
    }
    check(&create_tenant, &plan_of(adm, &at, crd, auditor, ten), true);
    check(&enable, &plan_of(&at, arb, crd, auditor, ten), true);
    check(&enable, &plan_of(adm, arb, crd, auditor, &at), true);
    // A reserved operator ID, sent (a create) or stored (an enable).
    let reserved = RoleWrite::create(
        value("deployment_operator"),
        OperatorRole::Auditor,
        None,
        true,
    );
    let plan = |admin: &str, role: &str, tenant: &str| {
        plan_of(&quoted(admin), arb, crd, &quoted(role), tenant)
    };
    check(
        &reserved,
        &plan("deployment_operator", "auditor", "null"),
        false,
    );
    let unreserved = RoleWrite::create(value("recovery_key"), OperatorRole::Auditor, None, true);
    check(&unreserved, &plan("recovery_key", "auditor", "null"), true);
    for (admin, taken) in [
        ("deployment_operator", false),
        ("recovery_key:k_1", false),
        ("recovery_key", true),
    ] {
        check(&enable, &plan(admin, "auditor", "null"), taken);
    }
    // A scope its role never holds, though sent and echoed (a create) or
    // stored (an enable); both of an auditor's are queued.
    for (role, tenant, taken) in [
        (OperatorRole::SecurityAdmin, Some("ten_a"), false),
        (OperatorRole::TrustAdmin, None, false),
        (OperatorRole::SecurityAdmin, None, true),
        (OperatorRole::Auditor, None, true),
        (OperatorRole::Auditor, Some("ten_a"), true),
    ] {
        let echoed = plan("adm_2", role.as_str(), &scope(tenant));
        check(&create(role, tenant, true), &echoed, taken);
        check(&enable, &echoed, taken);
    }
}

// Mutants: a 2xx to an unacknowledged create or enable not taken for the
// contradiction (whole, or failed after its status line); a 202 to a
// disable not taken for its own; any acknowledged write contradicted.
#[test]
fn an_unacknowledged_widening_and_a_pending_disable_are_contradictions() {
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    for write in [
        create(OperatorRole::SecurityAdmin, None, false),
        create(OperatorRole::TrustAdmin, Some("ten_a"), false),
        enable(false),
    ] {
        for (status, body) in [
            (
                201,
                applied(&binding("arb_9", "security_admin", None, "enabled", 1)),
            ),
            (
                200,
                applied(&binding("arb_1", "auditor", None, "enabled", 8)),
            ),
            (
                202,
                pending(&operation(
                    ROLE_CREATE_KIND,
                    "0",
                    &plan("arb_9", "security_admin", None),
                )),
            ),
            (204, Vec::new()),
        ] {
            assert_eq!(
                write.answer(status, &body).err(),
                Some(UNACKNOWLEDGED),
                "{status}"
            );
        }
        for seen in [Seen::Success, Seen::Pending] {
            assert_eq!(write.failed(cut, seen), UNACKNOWLEDGED, "{seen:?}");
        }
        assert_eq!(write.failed(cut, Seen::Other), cut);
    }
    let write = disable();
    let operation = operation(ROLE_ENABLE_KIND, "7", &plan("arb_1", "auditor", None));
    assert_eq!(
        write.answer(202, &pending(&operation)).err(),
        Some(NEVER_PENDING)
    );
    assert_eq!(write.failed(cut, Seen::Pending), NEVER_PENDING);
    assert_eq!(write.failed(cut, Seen::Success), cut);
    assert_eq!(write.failed(cut, Seen::Other), cut);
    assert_eq!(write.answer(201, b"{}").err(), Some(SHAPE));
    for write in [create(OperatorRole::Auditor, None, true), enable(true)] {
        for seen in [Seen::Other, Seen::Success, Seen::Pending] {
            assert_eq!(write.failed(cut, seen), cut, "{seen:?}");
        }
        assert_eq!(write.answer(204, b"").err(), Some(SHAPE));
    }
}
