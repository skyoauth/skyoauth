//! The dry run's request (the write's, at its dry-run path) and the strict
//! check of its answer: each preview the service writes taken, and each
//! member or value it never writes refused; an answer that is not a dry
//! run's never taken for one, nor a dry run's for a write's. Each test
//! names, in a comment, the mutants it kills.

use super::*;
use crate::remote::{
    ExpectedRevision, TenantWrite, Written,
    http::{MAX_DRY_RUN_BODY_BYTES, MAX_WRITE_BODY_BYTES, Method},
};

const INSTANCE: &str = "019a9f3c-5b2e-7c41-9d8e-0000000c1001";

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn instance() -> InstanceId {
    InstanceId::parse(INSTANCE).unwrap()
}

fn check(expected: &Expected<'_>, status: u16, body: &str) -> Result<Preview, RemoteError> {
    expected.answer(status, body.as_bytes(), &instance())
}

const SHAPE: RemoteError = RemoteError::RequestFailed(ReadFailure::Shape);
const NOT_DRY_RUN: RemoteError = RemoteError::WriteFailed(ReadFailure::NotDryRun);

/// A tenant create's preview, as the service writes it (a change's
/// members in its JSON map's order).
const CREATED: &str = r#"{"dry_run":true,"mode":"success","acknowledgement_required":false,"events":["tenant.create"],"changes":[{"after":{"created_at":1767225600000000,"id":null,"name":"A","revision":1,"secret_namespace":"tns-1","status":"enabled"},"before":null,"id":null,"kind":"tenant"}],"not_shown":[],"generated":["changes.0.after.id","changes.0.id"]}"#;

/// The change of [`CREATED`].
const CREATED_CHANGE: &str = r#"{"after":{"created_at":1767225600000000,"id":null,"name":"A","revision":1,"secret_namespace":"tns-1","status":"enabled"},"before":null,"id":null,"kind":"tenant"}"#;

/// The tenant [`CREATED`] shows.
const CREATED_AFTER: &str = r#"{"created_at":1767225600000000,"id":null,"name":"A","revision":1,"secret_namespace":"tns-1","status":"enabled"}"#;

/// A tenant update's preview: the members that differ.
const UPDATED: &str = r#"{"dry_run":true,"mode":"success","acknowledgement_required":false,"events":["tenant.update"],"changes":[{"after":{"name":"B","revision":3},"before":{"name":"A","revision":2},"id":"ten_1","kind":"tenant"}],"not_shown":[],"generated":[]}"#;

/// A binding create's pending preview.
const PENDING_CREATE: &str = r#"{"dry_run":true,"mode":"pending","acknowledgement_required":true,"operation":{"tenant_id":"ten_1","kind":"principal_binding_create","expected_revision":0,"expires_at":1767225600000000,"plan":"{\"binding_id\":null,\"name\":\"b.c\",\"nested\":{\"id\":null}}"},"generated":["binding_id","nested.id"]}"#;

fn binding_create(tenant: &PathValue) -> Expected<'_> {
    Expected::create("principal_binding").or_pending("principal_binding_create", Some(tenant), 0)
}

/// `body` with its first `from` replaced by `to`, which must be in it.
fn with(body: &str, from: &str, to: &str) -> String {
    assert!(body.contains(from), "{from} is not in the body");
    body.replacen(from, to, 1)
}

// Mutants: the prefix not replaced (the write's own path), replaced twice
// or elsewhere; the method or the body changed; the dry run's cap not set
// (the write's 1 MiB kept); a read given a dry-run path.
#[test]
fn a_dry_run_is_the_writes_request_at_its_dry_run_path() {
    let tenant = value("ten_1");
    for (request, method, line) in [
        (
            Request::tenant_create(b"{\"name\":\"a\"}".to_vec()),
            Method::Post,
            "POST /admin/v1/dry-run/tenants HTTP/1.1\r\n",
        ),
        (
            Request::tenant_update(&tenant, b"{\"name\":\"a\"}".to_vec()),
            Method::Patch,
            "PATCH /admin/v1/dry-run/tenants/ten_1 HTTP/1.1\r\n",
        ),
        (
            Request::checker_tenant_remove(
                &value("rs_1"),
                &value("chk_1"),
                &tenant,
                ExpectedRevision::parse("4").unwrap(),
            ),
            Method::Delete,
            "DELETE /admin/v1/dry-run/resource-servers/rs_1/checker-identities/chk_1/tenants/\
             ten_1 HTTP/1.1\r\n",
        ),
    ] {
        let write = request.bytes("localhost:8443", true);
        let dry_run = request.dry_run();
        assert_eq!(dry_run.method(), method);
        assert_eq!(dry_run.success_cap(), MAX_DRY_RUN_BODY_BYTES);
        let bytes = dry_run.bytes("localhost:8443", true);
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with(line), "{text}");
        // Everything after the request line is the write's: the same
        // fields and the same body.
        let write = String::from_utf8(write).unwrap();
        let after = |text: &str| text.split_once("\r\n").unwrap().1.to_owned();
        assert_eq!(after(&text), after(&write));
    }
    assert_eq!(MAX_DRY_RUN_BODY_BYTES, 2 * MAX_WRITE_BODY_BYTES + 64 * 1024);
    let read = Request::tenant(&tenant).dry_run();
    let text = String::from_utf8(read.bytes("localhost:8443", true)).unwrap();
    assert!(text.starts_with("GET /admin/v1/tenants/ten_1 HTTP/1.1\r\n"));
}

// Mutants: a member's check dropped (the mode, the acknowledgement, the
// events, the kind, the ID, the generated paths); the change's members
// required in one order.
#[test]
fn the_previews_the_service_writes_are_taken() {
    let tenant = value("ten_1");
    let preview = check(&Expected::create("tenant"), 200, CREATED).unwrap();
    assert!(!preview.is_pending());
    let names: Vec<&str> = preview.members().iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, APPLIED);
    // The members of a change in the order of the contract, as well.
    let declared = with(
        CREATED,
        CREATED_CHANGE,
        &format!(r#"{{"kind":"tenant","id":null,"before":null,"after":{CREATED_AFTER}}}"#),
    );
    assert!(check(&Expected::create("tenant"), 200, &declared).is_ok());
    // A widening mode needs the acknowledgement.
    let widening = with(
        &with(CREATED, r#""success""#, r#""success_widening""#),
        r#""acknowledgement_required":false"#,
        r#""acknowledgement_required":true"#,
    );
    assert!(check(&Expected::create("tenant"), 200, &widening).is_ok());
    assert!(check(&Expected::update("tenant", &tenant), 200, UPDATED).is_ok());
    let preview = check(&binding_create(&tenant), 200, PENDING_CREATE).unwrap();
    assert!(preview.is_pending());
    assert_eq!(format!("{preview:?}"), "Preview(pending ..)");
    // A gated write may apply all the same (single-actor mode, or no second
    // approver required).
    let single = with(
        &with(
            &with(CREATED, r#""success""#, r#""success_single_actor""#),
            r#""acknowledgement_required":false"#,
            r#""acknowledgement_required":true"#,
        ),
        r#""kind":"tenant""#,
        r#""kind":"principal_binding""#,
    );
    assert!(check(&binding_create(&tenant), 200, &single).is_ok());
}

// Mutants: each check of an applied preview dropped or loosened.
#[test]
fn an_applied_preview_of_another_shape_is_refused() {
    let create = Expected::create("tenant");
    for (case, body) in [
        ("a member dropped", with(CREATED, r#","not_shown":[]"#, "")),
        (
            "a member added",
            with(CREATED, r#""not_shown":[]"#, r#""not_shown":[],"x":1"#),
        ),
        (
            "members reordered",
            with(
                CREATED,
                r#""mode":"success","acknowledgement_required":false"#,
                r#""acknowledgement_required":false,"mode":"success""#,
            ),
        ),
        (
            "an unknown mode",
            with(CREATED, r#""success""#, r#""successful""#),
        ),
        (
            "the pending mode",
            with(CREATED, r#""success""#, r#""pending""#),
        ),
        ("a mode not a string", with(CREATED, r#""success""#, "1")),
        (
            "an acknowledgement its mode does not need",
            with(
                CREATED,
                r#""acknowledgement_required":false"#,
                r#""acknowledgement_required":true"#,
            ),
        ),
        (
            "an acknowledgement not a boolean",
            with(
                CREATED,
                r#""acknowledgement_required":false"#,
                r#""acknowledgement_required":0"#,
            ),
        ),
        ("no event", with(CREATED, r#"["tenant.create"]"#, "[]")),
        (
            "an event of one word",
            with(CREATED, r#""tenant.create""#, r#""tenant""#),
        ),
        (
            "an event in capitals",
            with(CREATED, r#""tenant.create""#, r#""Tenant.create""#),
        ),
        (
            "an event with a space",
            with(CREATED, r#""tenant.create""#, r#""tenant. create""#),
        ),
        (
            "an empty word",
            with(CREATED, r#""tenant.create""#, r#""tenant..create""#),
        ),
        (
            "an event not a string",
            with(CREATED, r#""tenant.create""#, "1"),
        ),
        (
            "an event too long",
            with(
                CREATED,
                r#""tenant.create""#,
                &format!("\"tenant.{}\"", "a".repeat(122)),
            ),
        ),
        (
            "no change",
            with(
                &with(CREATED, CREATED_CHANGE, ""),
                r#"["changes.0.after.id","changes.0.id"]"#,
                "[]",
            ),
        ),
        (
            "a change twice",
            with(
                CREATED,
                CREATED_CHANGE,
                &format!("{CREATED_CHANGE},{CREATED_CHANGE}"),
            ),
        ),
        (
            "another kind",
            with(CREATED, r#""kind":"tenant""#, r#""kind":"principal""#),
        ),
        (
            "a before",
            with(CREATED, r#""before":null"#, r#""before":{}"#),
        ),
        (
            "an after not an object",
            with(CREATED, CREATED_AFTER, "[1]"),
        ),
        (
            "an ID not the after's",
            with(CREATED, r#""id":null,"kind""#, r#""id":"ten_9","kind""#),
        ),
        (
            "a change member added",
            with(CREATED, r#""kind":"tenant""#, r#""kind":"tenant","x":1"#),
        ),
        (
            "a change member of another name",
            with(CREATED, r#""before":null"#, r#""prior":null"#),
        ),
        (
            "a request member not shown",
            with(CREATED, r#""not_shown":[]"#, r#""not_shown":["name"]"#),
        ),
        (
            "the generated paths unsorted",
            with(
                CREATED,
                r#""changes.0.after.id","changes.0.id""#,
                r#""changes.0.id","changes.0.after.id""#,
            ),
        ),
        (
            "a generated path twice",
            with(
                CREATED,
                r#""changes.0.after.id","changes.0.id""#,
                r#""changes.0.after.id","changes.0.after.id","changes.0.id""#,
            ),
        ),
        (
            "a generated path not null",
            with(
                CREATED,
                r#""changes.0.after.id","#,
                r#""changes.0.after.id","changes.0.after.name","#,
            ),
        ),
        (
            "a generated path outside the changes",
            with(
                CREATED,
                r#""changes.0.after.id","#,
                r#""changes.0.after.id","events.0","#,
            ),
        ),
        (
            "a null ID not named generated",
            with(CREATED, r#","changes.0.id""#, ""),
        ),
        (
            "a generated path that names nothing",
            with(
                CREATED,
                r#""changes.0.id""#,
                r#""changes.0.id","changes.1.id""#,
            ),
        ),
        (
            "an index not canonical",
            with(
                CREATED,
                r#""changes.0.after.id""#,
                r#""changes.00.after.id""#,
            ),
        ),
        (
            "generated not strings",
            with(CREATED, r#""changes.0.id"]"#, r#""changes.0.id",1]"#),
        ),
        (
            "a created ID named generated as the change's id alone",
            with(CREATED, r#""changes.0.after.id","#, ""),
        ),
    ] {
        assert_eq!(check(&create, 200, &body).unwrap_err(), SHAPE, "{case}");
    }
}

// Mutants: a create's generated ID taken when named once (as the change's
// `id` or as its `after`'s alone); a generated path in a `before`, which
// the service reads before the write generates anything, taken.
#[test]
fn a_generated_id_is_named_where_the_service_names_it() {
    let create = Expected::create("tenant");
    assert!(check(&create, 200, CREATED).is_ok());
    for body in [
        with(CREATED, r#""changes.0.after.id","#, ""),
        with(CREATED, r#","changes.0.id""#, ""),
    ] {
        assert_eq!(check(&create, 200, &body).unwrap_err(), SHAPE, "{body}");
    }
    let tenant = value("ten_1");
    let update = Expected::update("tenant", &tenant);
    let nulled = with(
        UPDATED,
        r#""before":{"name":"A""#,
        r#""before":{"name":null"#,
    );
    assert!(check(&update, 200, &nulled).is_ok());
    for path in ["changes.0.before.name", "changes.0.before"] {
        let body = with(
            &nulled,
            r#""generated":[]"#,
            &format!(r#""generated":["{path}"]"#),
        );
        assert_eq!(check(&update, 200, &body).unwrap_err(), SHAPE, "{path}");
    }
    // A member of `after` whose name begins `before` is not in a `before`.
    let after = with(
        UPDATED,
        r#""after":{"name":"B""#,
        r#""after":{"beforehand":null,"name":"B""#,
    );
    let after = with(
        &after,
        r#""before":{"name":"A""#,
        r#""before":{"beforehand":"x","name":"A""#,
    );
    let named = with(
        &after,
        r#""generated":[]"#,
        r#""generated":["changes.0.after.beforehand"]"#,
    );
    assert!(check(&update, 200, &named).is_ok());
}

// Mutants: the policy toggle's pending plan unchecked, or checked against
// the other value; a plan of another shape taken.
#[test]
fn a_toggles_pending_plan_is_the_value_written() {
    use crate::remote::policy_write::toggle_plan;
    let pending = r#"{"dry_run":true,"mode":"pending","acknowledgement_required":true,"operation":{"tenant_id":null,"kind":"instance_security_policy_update","expected_revision":3,"expires_at":1767225600000000,"plan":"{\"requester_credential_id\":\"cred_1\",\"widening_second_approver\":false}"},"generated":[]}"#;
    let off = Expected::applied(vec![Change::Update(
        "instance_security_policy",
        Id::Instance,
    )])
    .or_pending("instance_security_policy_update", None, 3)
    .pending_plan(|plan| toggle_plan(plan) == Some(false))
    .acknowledgement(true);
    assert!(check(&off, 200, pending).is_ok());
    for (from, to) in [
        (
            r#"\"widening_second_approver\":false"#,
            r#"\"widening_second_approver\":true"#,
        ),
        (r#"\"cred_1\""#, r#"\"\""#),
        (
            r#",\"widening_second_approver\":false"#,
            r#",\"widening_second_approver\":false,\"x\":1"#,
        ),
    ] {
        assert_eq!(
            check(&off, 200, &with(pending, from, to)).unwrap_err(),
            SHAPE,
            "{to}"
        );
    }
}

// Mutants: an update's ID, its before and after objects, or the never-
// pending rule unchecked; a delete's shape unchecked.
#[test]
fn an_update_and_a_delete_are_of_the_object_of_the_path() {
    let tenant = value("ten_1");
    let update = Expected::update("tenant", &tenant);
    for (case, body) in [
        (
            "another ID",
            with(UPDATED, r#""id":"ten_1""#, r#""id":"ten_2""#),
        ),
        (
            "a null ID",
            with(UPDATED, r#""id":"ten_1""#, r#""id":null"#),
        ),
        (
            "before without a member",
            with(
                UPDATED,
                r#""before":{"name":"A","revision":2}"#,
                r#""before":{"revision":2}"#,
            ),
        ),
        (
            "before and after in another order",
            with(
                UPDATED,
                r#""before":{"name":"A","revision":2}"#,
                r#""before":{"revision":2,"name":"A"}"#,
            ),
        ),
        (
            "no difference",
            with(
                &with(
                    UPDATED,
                    r#""before":{"name":"A","revision":2}"#,
                    r#""before":{}"#,
                ),
                r#""after":{"name":"B","revision":3}"#,
                r#""after":{}"#,
            ),
        ),
        (
            "a null before",
            with(
                UPDATED,
                r#""before":{"name":"A","revision":2}"#,
                r#""before":null"#,
            ),
        ),
        (
            "a null after",
            with(
                UPDATED,
                r#""after":{"name":"B","revision":3}"#,
                r#""after":null"#,
            ),
        ),
    ] {
        assert_eq!(check(&update, 200, &body).unwrap_err(), SHAPE, "{case}");
    }
    // A pending answer to a write that is never gated.
    assert_eq!(
        check(&Expected::create("principal_binding"), 200, PENDING_CREATE).unwrap_err(),
        SHAPE
    );

    let binding = value("pb_1");
    let delete = Expected::applied(vec![Change::Delete("principal_binding", &binding)]);
    let deleted = r#"{"dry_run":true,"mode":"success_widening","acknowledgement_required":true,"events":["principal_binding.delete"],"changes":[{"after":null,"before":{"id":"pb_1","revision":4},"id":"pb_1","kind":"principal_binding"}],"not_shown":[],"generated":[]}"#;
    assert!(check(&delete, 200, deleted).is_ok());
    for (case, body) in [
        (
            "an after",
            with(deleted, r#""after":null"#, r#""after":{}"#),
        ),
        (
            "another before",
            with(
                deleted,
                r#""before":{"id":"pb_1""#,
                r#""before":{"id":"pb_2""#,
            ),
        ),
        (
            "another ID",
            with(deleted, r#""id":"pb_1","kind""#, r#""id":"pb_2","kind""#),
        ),
        (
            "no before",
            with(
                deleted,
                r#""before":{"id":"pb_1","revision":4}"#,
                r#""before":null"#,
            ),
        ),
    ] {
        assert_eq!(check(&delete, 200, &body).unwrap_err(), SHAPE, "{case}");
    }
}

// Mutants: the policy's ID not `--instance-id`; its acknowledgement taken
// from the mode instead of the toggle.
#[test]
fn the_policy_is_named_by_the_instance_and_its_acknowledgement_by_the_toggle() {
    let policy = Expected::applied(vec![Change::Update(
        "instance_security_policy",
        Id::Instance,
    )])
    .or_pending("instance_security_policy_update", None, 3)
    .acknowledgement(true);
    let toggled = format!(
        r#"{{"dry_run":true,"mode":"success","acknowledgement_required":true,"events":["instance_security_policy.update"],"changes":[{{"after":{{"revision":4,"widening_second_approver":false}},"before":{{"revision":3,"widening_second_approver":true}},"id":"{INSTANCE}","kind":"instance_security_policy"}}],"not_shown":[],"generated":[]}}"#
    );
    assert!(check(&policy, 200, &toggled).is_ok());
    let other = with(&toggled, "0000000c1001", "0000000c1002");
    assert_eq!(check(&policy, 200, &other).unwrap_err(), SHAPE);
    let unacknowledged = with(
        &toggled,
        r#""acknowledgement_required":true"#,
        r#""acknowledgement_required":false"#,
    );
    assert_eq!(check(&policy, 200, &unacknowledged).unwrap_err(), SHAPE);
    let pending = r#"{"dry_run":true,"mode":"pending","acknowledgement_required":true,"operation":{"tenant_id":null,"kind":"instance_security_policy_update","expected_revision":3,"expires_at":1767225600000000,"plan":"{\"widening_second_approver\":false}"},"generated":[]}"#;
    assert!(check(&policy, 200, pending).is_ok());
    // The toggle to true needs no acknowledgement, pending or not.
    let on = Expected::applied(vec![Change::Update(
        "instance_security_policy",
        Id::Instance,
    )])
    .or_pending("instance_security_policy_update", None, 3)
    .acknowledgement(false);
    assert_eq!(check(&on, 200, pending).unwrap_err(), SHAPE);
    let pending_on = with(
        pending,
        r#""acknowledgement_required":true"#,
        r#""acknowledgement_required":false"#,
    );
    assert!(check(&on, 200, &pending_on).is_ok());
    assert_eq!(
        check(
            &policy,
            200,
            &with(pending, r#""tenant_id":null"#, r#""tenant_id":"ten_1""#)
        )
        .unwrap_err(),
        SHAPE
    );
}

// Mutants: each check of a pending preview dropped or loosened.
#[test]
fn a_pending_preview_of_another_shape_is_refused() {
    let tenant = value("ten_1");
    let expected = binding_create(&tenant);
    for (case, body) in [
        (
            "an applied mode",
            with(PENDING_CREATE, r#""pending""#, r#""success""#),
        ),
        (
            "no acknowledgement",
            with(
                PENDING_CREATE,
                r#""acknowledgement_required":true"#,
                r#""acknowledgement_required":false"#,
            ),
        ),
        (
            "another kind",
            with(
                PENDING_CREATE,
                r#""principal_binding_create""#,
                r#""principal_binding_update""#,
            ),
        ),
        (
            "another tenant",
            with(
                PENDING_CREATE,
                r#""tenant_id":"ten_1""#,
                r#""tenant_id":"ten_2""#,
            ),
        ),
        (
            "no tenant",
            with(
                PENDING_CREATE,
                r#""tenant_id":"ten_1""#,
                r#""tenant_id":null"#,
            ),
        ),
        (
            "another revision",
            with(
                PENDING_CREATE,
                r#""expected_revision":0"#,
                r#""expected_revision":1"#,
            ),
        ),
        (
            "a revision as text",
            with(
                PENDING_CREATE,
                r#""expected_revision":0"#,
                r#""expected_revision":"0""#,
            ),
        ),
        ("no expiry", with(PENDING_CREATE, "1767225600000000", "0")),
        (
            "a negative expiry",
            with(PENDING_CREATE, "1767225600000000", "-1"),
        ),
        (
            "an expiry with a fraction",
            with(PENDING_CREATE, "1767225600000000", "1.5"),
        ),
        (
            "a plan not an object",
            with(
                PENDING_CREATE,
                r#""plan":"{\"binding_id\":null,\"name\":\"b.c\",\"nested\":{\"id\":null}}""#,
                r#""plan":"[]""#,
            ),
        ),
        (
            "a plan not JSON",
            with(
                PENDING_CREATE,
                r#""plan":"{\"binding_id\":null,\"name\":\"b.c\",\"nested\":{\"id\":null}}""#,
                r#""plan":"{""#,
            ),
        ),
        (
            "a plan not a string",
            with(
                PENDING_CREATE,
                r#""plan":"{\"binding_id\":null,\"name\":\"b.c\",\"nested\":{\"id\":null}}""#,
                r#""plan":{}"#,
            ),
        ),
        (
            "a generated path not null",
            with(PENDING_CREATE, r#""nested.id"]"#, r#""name","nested.id"]"#),
        ),
        (
            "a generated path of nothing",
            with(PENDING_CREATE, r#""nested.id"]"#, r#""nested.id","x"]"#),
        ),
        (
            "an operation member added",
            with(
                PENDING_CREATE,
                r#""tenant_id":"ten_1","#,
                r#""id":null,"tenant_id":"ten_1","#,
            ),
        ),
        (
            "an operation member dropped",
            with(PENDING_CREATE, r#""expires_at":1767225600000000,"#, ""),
        ),
        (
            "the members of an applied preview",
            with(PENDING_CREATE, r#""operation":"#, r#""events":"#),
        ),
    ] {
        assert_eq!(check(&expected, 200, &body).unwrap_err(), SHAPE, "{case}");
    }
}

// Mutants: a status other than 200 taken; a body without `"dry_run":true`
// first taken for a preview, or taken for a dry run's shape failure (exit
// 6) when it may be the write's own answer (exit 5).
#[test]
fn an_answer_that_is_not_a_dry_runs_is_never_a_preview() {
    let create = Expected::create("tenant");
    for status in [201, 202, 204, 299] {
        assert_eq!(
            check(&create, status, CREATED).unwrap_err(),
            NOT_DRY_RUN,
            "{status}"
        );
    }
    for (case, body) in [
        (
            "a write's answer",
            r#"{"result":"applied","object":{"id":"ten_1","name":"A"}}"#.to_owned(),
        ),
        (
            "dry_run false",
            with(CREATED, r#""dry_run":true"#, r#""dry_run":false"#),
        ),
        (
            "dry_run a string",
            with(CREATED, r#""dry_run":true"#, r#""dry_run":"true""#),
        ),
        (
            "dry_run not first",
            with(
                CREATED,
                r#""dry_run":true,"mode":"success""#,
                r#""mode":"success","dry_run":true"#,
            ),
        ),
        (
            "not compact",
            with(CREATED, r#""dry_run":true"#, r#""dry_run": true"#),
        ),
        ("not JSON", "dry run".to_owned()),
        ("an array", format!("[{CREATED}]")),
        ("empty", String::new()),
    ] {
        assert_eq!(
            check(&create, 200, &body).unwrap_err(),
            NOT_DRY_RUN,
            "{case}"
        );
    }
    assert!(NOT_DRY_RUN.is_unknown());
    assert!(!SHAPE.is_unknown());
}

// Mutant: a write's answer check taking a dry run's preview (which would
// report a write that was never applied as applied).
#[test]
fn a_writes_answer_is_never_a_preview() {
    let write = TenantWrite::create("A", true).unwrap();
    for status in [200, 201] {
        assert!(
            !matches!(
                write.answer(status, CREATED.as_bytes()),
                Ok(Written::Applied(_))
            ),
            "{status}"
        );
        assert!(write.answer(status, CREATED.as_bytes()).is_err());
    }
}

// Mutants: a path split at every `.` (a member name holding one never
// found); an array index not canonical taken; a path's last step not
// required to be `null`.
#[test]
fn a_path_names_a_null_by_member_and_index() {
    let value = json::parse(br#"{"a.b":{"c":null},"l":[1,null],"n":null,"s":"x"}"#).unwrap();
    for (path, expected) in [
        ("a.b.c", true),
        ("l.1", true),
        ("n", true),
        ("l.0", false),
        ("l.01", false),
        ("l.-1", false),
        ("l.2", false),
        ("s", false),
        ("a", false),
        ("a.b", false),
        ("n.x", false),
        ("x", false),
        ("", false),
    ] {
        assert_eq!(null_at(&value, Some(path)), expected, "{path}");
    }
}

// Mutant: the service create's two changes in another order, or one.
#[test]
fn a_create_of_two_objects_answers_both_in_order() {
    let expected = Expected::applied(vec![
        Change::Create("principal"),
        Change::Create("service_identity"),
    ]);
    let body = r#"{"dry_run":true,"mode":"success","acknowledgement_required":false,"events":["service_identity.create"],"changes":[{"after":{"id":null,"kind":"service"},"before":null,"id":null,"kind":"principal"},{"after":{"id":null,"principal_id":null},"before":null,"id":null,"kind":"service_identity"}],"not_shown":[],"generated":["changes.0.after.id","changes.0.id","changes.1.after.id","changes.1.after.principal_id","changes.1.id"]}"#;
    assert!(check(&expected, 200, body).is_ok());
    let swapped = with(
        &with(body, r#""kind":"principal"}"#, r#""kind":"x"}"#),
        r#""kind":"service_identity"}"#,
        r#""kind":"principal"}"#,
    );
    assert_eq!(check(&expected, 200, &swapped).unwrap_err(), SHAPE);
    assert_eq!(
        check(&Expected::create("principal"), 200, body).unwrap_err(),
        SHAPE
    );
}

// Mutants: the leading change required, or taken without one expected;
// taken after the path's change, twice, or of the path's own key; its ID
// unchecked or empty; the path's change no longer checked once it leads.
#[test]
fn a_promotion_may_show_the_retired_key_first() {
    let kid = value("ikey_new");
    let promotion = Expected::update("issuer_key_version", &kid)
        .maybe_first(Change::Update("issuer_key_version", Id::Other(&kid)));
    let own = r#"{"after":{"revision":2,"signing_state":"active"},"before":{"revision":1,"signing_state":"standby"},"id":"ikey_new","kind":"issuer_key_version"}"#;
    let retired = r#"{"after":{"revision":4,"signing_state":"retired"},"before":{"revision":3,"signing_state":"active"},"id":"ikey_old","kind":"issuer_key_version"}"#;
    let preview = |changes: &[&str]| {
        format!(
            r#"{{"dry_run":true,"mode":"success","acknowledgement_required":false,"events":["issuer_key.retire","issuer_key.promote"],"changes":[{}],"not_shown":[],"generated":[]}}"#,
            changes.join(",")
        )
    };
    // With an active key, and without one.
    assert!(check(&promotion, 200, &preview(&[retired, own])).is_ok());
    assert!(check(&promotion, 200, &preview(&[own])).is_ok());
    let of_own_key = with(retired, r#""id":"ikey_old""#, r#""id":"ikey_new""#);
    let empty = with(retired, r#""id":"ikey_old""#, r#""id":"""#);
    let null = with(retired, r#""id":"ikey_old""#, r#""id":null"#);
    let other_kind = with(retired, r#""kind":"issuer_key_version""#, r#""kind":"x""#);
    let not_own = with(own, r#""id":"ikey_new""#, r#""id":"ikey_x""#);
    for (case, changes) in [
        ("after the path's", vec![own, retired]),
        ("twice", vec![retired, retired, own]),
        ("of the path's own key", vec![&of_own_key, own]),
        ("an empty ID", vec![&empty, own]),
        ("a null ID", vec![&null, own]),
        ("of another kind", vec![&other_kind, own]),
        ("the path's change of another key", vec![retired, &not_own]),
        ("the path's change alone missing", vec![retired]),
        ("no change", vec![]),
    ] {
        assert_eq!(
            check(&promotion, 200, &preview(&changes)).unwrap_err(),
            SHAPE,
            "{case}"
        );
    }
    // A write that expects no leading change takes none.
    assert_eq!(
        check(
            &Expected::update("issuer_key_version", &kid),
            200,
            &preview(&[retired, own])
        )
        .unwrap_err(),
        SHAPE
    );
}
