use super::*;
use crate::remote::http::{MAX_WRITE_BODY_BYTES, Method};

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

/// A create's `--body` file: its policy's claims unsorted, an escape in a
/// value.
const CREATE_FILE: &[u8] = br#"{"name":"deploy-main","trust_source_id":"tsrc_1","profile":"generic_production","claim_match_policy":{"sub":"repo:o/r","aud":"\u0078"},"workload_principal_id":"wp_1","status":"enabled"}"#;

/// The policy [`CREATE_FILE`] sends, as the service answers it (sorted).
const CREATED_POLICY: &str = r#"{"aud":"x","sub":"repo:o/r"}"#;

/// An update's `--body` file: the full replace, enabling.
const UPDATE_FILE: &[u8] = br#"{"name":"deploy-2","profile":"generic_production","claim_match_policy":{"sub":"s2"},"status":"enabled"}"#;

/// The short disable's `--body` file.
const SHORT_FILE: &[u8] = br#" {"status":"disabled"} "#;

fn create(file: &[u8], acknowledge_widening: bool) -> BindingWrite {
    BindingWrite::create(value("ten_1"), file, acknowledge_widening).unwrap()
}

/// The update of `bnd_2` of `ten_1` at revision 4 from `file`.
fn update(file: &[u8], acknowledge_widening: bool) -> BindingWrite {
    BindingWrite::update(
        value("ten_1"),
        value("bnd_2"),
        file,
        revision("4"),
        acknowledge_widening,
    )
    .unwrap()
}

/// The disable of `bnd_2` of `ten_1` at revision 4.
fn disable() -> BindingWrite {
    BindingWrite::disable(value("ten_1"), value("bnd_2"), revision("4"))
}

/// The delete of `bnd_2` of `ten_1` at revision 4.
fn delete(acknowledge_widening: bool) -> BindingWrite {
    BindingWrite::delete(
        value("ten_1"),
        value("bnd_2"),
        revision("4"),
        acknowledge_widening,
    )
}

/// A `generic_production` binding of `ten_1` as a `get` reads it.
fn binding(id: &str, name: &str, status: &str, policy: &str, revision: u32) -> String {
    format!(
        r#"{{"id":"{id}","tenant_id":"ten_1","name":"{name}","trust_source_id":"tsrc_1","profile":"generic_production","claim_match_policy":{policy},"workload_principal_id":"wp_1","status":"{status}","revision":{revision}}}"#
    )
}

fn applied(object: &str) -> Vec<u8> {
    format!(r#"{{"result":"applied","object":{object}}}"#).into_bytes()
}

/// `plan` as the content of a JSON string (it holds no control character).
fn quoted(plan: &str) -> String {
    plan.replace('\\', r"\\").replace('"', r#"\""#)
}

/// A pending operation of `ten_1` of `kind` at `expected_revision`, its
/// plan `plan`.
fn operation(kind: &str, expected_revision: u32, plan: &str) -> String {
    let plan = quoted(plan);
    format!(
        "{{\"id\":\"op_1\",\"tenant_id\":\"ten_1\",\"actor_id\":\"adm_1\",\"kind\":\"{kind}\",\
         \"request_digest\":\"KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI\",\
         \"expected_revision\":{expected_revision},\"expires_at\":1790086400123456,\
         \"plan\":\"{plan}\",\"outcome\":\"pending\",\"revision\":1}}"
    )
}

fn pending(operation: &str) -> Vec<u8> {
    format!(r#"{{"result":"pending","operation":{operation}}}"#).into_bytes()
}

/// The plan of [`CREATE_FILE`]'s pending create, in its canonical text
/// (`CreateBindingPlan::to_plan`, `service/src/operation/binding_plan.rs`),
/// its stored rows cut to their ids and revisions (the client compares no
/// more of them).
const CREATE_PLAN_TEXT: &str = r#"{"binding_id":"bnd_9","claim_match_policy":{"aud":"x","sub":"repo:o/r"},"name":"deploy-main","profile":"generic_production","requester_credential_id":"crd_1","status":"enabled","trust_source":{"id":"tsrc_1","revision":3},"trust_source_id":"tsrc_1","workload_principal":{"id":"wp_1","revision":2},"workload_principal_id":"wp_1"}"#;

/// The plan of [`UPDATE_FILE`]'s pending update of `bnd_2`
/// (`UpdateBindingPlan::to_plan`).
const UPDATE_PLAN_TEXT: &str = r#"{"binding_id":"bnd_2","changed":["claim_match_policy","name"],"claim_match_policy":{"sub":"s2"},"name":"deploy-2","prior":{"claim_match_policy":{"aud":"x","sub":"repo:o/r"},"name":"deploy-main"},"profile":"generic_production","requester_credential_id":"crd_1","status":"enabled"}"#;

/// The plan of the pending delete of `bnd_2` at revision 4
/// (`DeleteBindingPlan::to_plan`), the binding's members sorted.
const DELETE_PLAN_TEXT: &str = r#"{"binding":{"claim_match_policy":{"aud":"x","sub":"repo:o/r"},"id":"bnd_2","name":"deploy-main","profile":"generic_production","revision":4,"status":"disabled","tenant_id":"ten_1","trust_source_id":"tsrc_1","workload_principal_id":"wp_1"},"binding_id":"bnd_2","requester_credential_id":"crd_1"}"#;

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const UNACKNOWLEDGED: RemoteError = RemoteError::WriteFailed(ReadFailure::Unacknowledged);
const UNACKNOWLEDGED_PENDING: RemoteError =
    RemoteError::WriteFailed(ReadFailure::UnacknowledgedPending);
const NEVER_PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);
const UNACCEPTED: RemoteError = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);

fn is_applied(write: &BindingWrite, status: u16, object: &str) -> bool {
    matches!(
        write.answer(status, &applied(object)),
        Ok(Written::Applied(_))
    )
}

fn refused_as(write: &BindingWrite, status: u16, object: &str) -> Option<RemoteError> {
    write.answer(status, &applied(object)).err()
}

fn is_pending(write: &BindingWrite, operation: &str) -> bool {
    matches!(
        write.answer(202, &pending(operation)),
        Ok(Written::Pending(_))
    )
}

// Mutants: the create not a `POST` of the file as given under its tenant;
// the acknowledgement not appended for the flag, or appended without it;
// an update's revision dropped, or its binding or tenant dropped from the
// path; the disable's body not exactly the short disable; the delete not a
// `DELETE` of the revision alone (and the acknowledgement); `Debug`
// showing a value; a verb swapped.
#[test]
fn each_write_sends_its_route_and_body() {
    let file = String::from_utf8(CREATE_FILE.to_vec()).unwrap();
    let open = |text: &str| text.trim_end_matches('}').to_owned();
    let acknowledged = format!("{},\"acknowledge_widening\":true}}", open(&file));
    let update_file = String::from_utf8(UPDATE_FILE.to_vec()).unwrap();
    let update_body = format!("{},\"expected_revision\":4}}", open(&update_file));
    let update_acknowledged = format!(
        "{},\"expected_revision\":4,\"acknowledge_widening\":true}}",
        open(&update_file)
    );
    let path = "/admin/v1/tenants/ten_1/bindings/bnd_2";
    for (write, method, target, body, verb) in [
        (
            create(CREATE_FILE, false),
            Method::Post,
            "POST /admin/v1/tenants/ten_1/bindings HTTP/1.1\r\n".to_owned(),
            file.as_str(),
            BindingVerb::Create,
        ),
        (
            create(CREATE_FILE, true),
            Method::Post,
            "POST /admin/v1/tenants/ten_1/bindings HTTP/1.1\r\n".to_owned(),
            acknowledged.as_str(),
            BindingVerb::Create,
        ),
        (
            update(UPDATE_FILE, false),
            Method::Patch,
            format!("PATCH {path} HTTP/1.1\r\n"),
            update_body.as_str(),
            BindingVerb::Update,
        ),
        (
            update(UPDATE_FILE, true),
            Method::Patch,
            format!("PATCH {path} HTTP/1.1\r\n"),
            update_acknowledged.as_str(),
            BindingVerb::Update,
        ),
        (
            disable(),
            Method::Patch,
            format!("PATCH {path} HTTP/1.1\r\n"),
            r#"{"status":"disabled","expected_revision":4}"#,
            BindingVerb::Disable,
        ),
        (
            delete(false),
            Method::Delete,
            format!("DELETE {path} HTTP/1.1\r\n"),
            r#"{"expected_revision":4}"#,
            BindingVerb::Delete,
        ),
        (
            delete(true),
            Method::Delete,
            format!("DELETE {path} HTTP/1.1\r\n"),
            r#"{"expected_revision":4,"acknowledge_widening":true}"#,
            BindingVerb::Delete,
        ),
    ] {
        let request = write.request();
        assert_eq!(request.method(), method);
        assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        let text = String::from_utf8(request.bytes("h:1", true)).unwrap();
        assert!(text.starts_with(&target), "{text}");
        assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{text}");
        assert_eq!(write.verb(), verb);
        assert_eq!(format!("{write:?}"), "BindingWrite(..)");
    }
}

// Mutants: the create's applied status not 201; its tenant, `name`,
// `profile`, `status`, references or revision not compared; its policy
// not compared claim for claim (a claim more or fewer, a value), or its
// escapes not decoded; the shape not checked.
#[test]
fn an_applied_create_is_the_binding_sent() {
    let good = binding("bnd_9", "deploy-main", "enabled", CREATED_POLICY, 1);
    // The service refuses every unacknowledged create.
    let unacknowledged = create(CREATE_FILE, false);
    assert_eq!(
        refused_as(&unacknowledged, 201, &good),
        Some(UNACKNOWLEDGED)
    );
    let write = create(CREATE_FILE, true);
    assert!(is_applied(&write, 201, &good));
    assert_eq!(refused_as(&write, 200, &good), Some(SHAPE));
    for object in [
        binding(
            "bnd_9",
            "deploy-main",
            "enabled",
            r#"{"aud":"y","sub":"repo:o/r"}"#,
            1,
        ),
        binding(
            "bnd_9",
            "deploy-main",
            "enabled",
            r#"{"sub":"repo:o/r"}"#,
            1,
        ),
        binding(
            "bnd_9",
            "deploy-main",
            "enabled",
            r#"{"aud":"x","iss":"i","sub":"repo:o/r"}"#,
            1,
        ),
        binding("bnd_9", "deploy-mai", "enabled", CREATED_POLICY, 1),
        binding("bnd_9", "deploy-main", "disabled", CREATED_POLICY, 1),
        binding("bnd_9", "deploy-main", "enabled", CREATED_POLICY, 2),
        good.replace("ten_1", "ten_2"),
        good.replace("tsrc_1", "tsrc_2"),
        good.replace("wp_1", "wp_2"),
        good.replace("generic_production", "github_production"),
        good.replace(r#""revision":1"#, r#""revision":1,"extra":1"#),
        // Policies the store never keeps: unsorted, a value not a string, a
        // required claim missing.
        binding(
            "bnd_9",
            "deploy-main",
            "enabled",
            r#"{"sub":"repo:o/r","aud":"x"}"#,
            1,
        ),
        binding(
            "bnd_9",
            "deploy-main",
            "enabled",
            r#"{"aud":1,"sub":"repo:o/r"}"#,
            1,
        ),
        binding("bnd_9", "deploy-main", "enabled", r#"{"aud":"x"}"#, 1),
    ] {
        assert_eq!(refused_as(&write, 201, &object), Some(SHAPE), "{object}");
    }
    assert!(!write.sends_unaccepted_body());
    assert!(!write.is_short_disable());
}

// Mutants: a file's whitespace or escapes (`\/`, `\u` of a printable
// character) read as the service's compact form only, so a body it takes
// classed as one it refuses.
#[test]
fn a_file_in_any_json_form_is_read_as_the_service_reads_it() {
    let pretty = b"{ \"name\" : \"deploy-main\",\n \"trust_source_id\": \"tsrc_1\",\n \
                   \"profile\": \"generic_production\",\n \"claim_match_policy\": \
                   {\n  \"sub\" : \"repo:o\\/r\" ,\t\"aud\": \"\\u0078\"\n },\n \
                   \"workload_principal_id\": \"wp_1\", \"status\": \"enabled\" }\n";
    let write = create(pretty, true);
    assert!(!write.sends_unaccepted_body());
    let good = binding("bnd_9", "deploy-main", "enabled", CREATED_POLICY, 1);
    assert!(is_applied(&write, 201, &good));
}

// Mutants: an update's id, revision (one past --expected-revision) or a
// member it sends not compared; the short disable's status not checked;
// the disable's 201 taken; the largest revision given a successor.
#[test]
fn an_applied_update_or_disable_is_the_binding_at_the_next_revision() {
    let full = update(UPDATE_FILE, true);
    let good = binding("bnd_2", "deploy-2", "enabled", r#"{"sub":"s2"}"#, 5);
    assert!(is_applied(&full, 200, &good));
    for object in [
        binding("bnd_2", "deploy-2", "enabled", r#"{"sub":"s2"}"#, 4),
        binding("bnd_2", "deploy-2", "enabled", r#"{"sub":"s2"}"#, 6),
        binding("bnd_3", "deploy-2", "enabled", r#"{"sub":"s2"}"#, 5),
        binding("bnd_2", "deploy-3", "enabled", r#"{"sub":"s2"}"#, 5),
        binding("bnd_2", "deploy-2", "disabled", r#"{"sub":"s2"}"#, 5),
        binding("bnd_2", "deploy-2", "enabled", r#"{"sub":"s3"}"#, 5),
        binding(
            "bnd_2",
            "deploy-2",
            "enabled",
            r#"{"aud":"x","sub":"s2"}"#,
            5,
        ),
        good.replace("ten_1", "ten_2"),
    ] {
        assert_eq!(refused_as(&full, 200, &object), Some(SHAPE), "{object}");
    }
    assert_eq!(refused_as(&full, 201, &good), Some(SHAPE));
    // An update never changes the trust source or the workload principal:
    // whichever are stored are taken.
    let other = good.replace("tsrc_1", "tsrc_7").replace("wp_1", "wp_7");
    assert!(is_applied(&full, 200, &other));
    for write in [disable(), update(SHORT_FILE, false)] {
        assert!(write.is_short_disable());
        let disabled = binding("bnd_2", "any", "disabled", r#"{"sub":"s"}"#, 5);
        assert!(is_applied(&write, 200, &disabled));
        for object in [
            binding("bnd_2", "any", "enabled", r#"{"sub":"s"}"#, 5),
            binding("bnd_2", "any", "disabled", r#"{"sub":"s"}"#, 4),
            binding("bnd_1", "any", "disabled", r#"{"sub":"s"}"#, 5),
        ] {
            assert_eq!(refused_as(&write, 200, &object), Some(SHAPE), "{object}");
        }
        assert_eq!(refused_as(&write, 201, &disabled), Some(SHAPE));
    }
    // No stored revision is 0, and the largest has no successor.
    let zero = BindingWrite::disable(value("ten_1"), value("bnd_2"), revision("0"));
    let first = binding("bnd_2", "x", "disabled", r#"{"sub":"s"}"#, 1);
    assert_eq!(refused_as(&zero, 200, &first), Some(SHAPE));
    let largest = BindingWrite::disable(
        value("ten_1"),
        value("bnd_2"),
        revision("9223372036854775807"),
    );
    let past = first.replace(r#""revision":1"#, r#""revision":9223372036854775808"#);
    assert_eq!(refused_as(&largest, 200, &past), Some(SHAPE));
}

// Mutants: a delete's answer not the binding at --expected-revision itself,
// or not disabled, or of another id; its 201 taken.
#[test]
fn an_applied_delete_is_the_binding_as_it_was() {
    let write = delete(true);
    let good = binding("bnd_2", "deploy-main", "disabled", CREATED_POLICY, 4);
    assert!(is_applied(&write, 200, &good));
    for object in [
        binding("bnd_2", "deploy-main", "disabled", CREATED_POLICY, 5),
        binding("bnd_2", "deploy-main", "disabled", CREATED_POLICY, 3),
        binding("bnd_2", "deploy-main", "enabled", CREATED_POLICY, 4),
        binding("bnd_3", "deploy-main", "disabled", CREATED_POLICY, 4),
    ] {
        assert_eq!(refused_as(&write, 200, &object), Some(SHAPE), "{object}");
    }
    assert_eq!(refused_as(&write, 201, &good), Some(SHAPE));
}

// Mutants: a pending answer to a write sent with the flag not checked
// against its kind, tenant, outcome, revision, expected_revision or plan
// (a plan member, its binding_id, a delete's binding's revision, tenant or
// status); a plan of another shape taken.
#[test]
fn a_pending_answer_is_the_operation_of_the_write() {
    let create = create(CREATE_FILE, true);
    let good = operation(BINDING_CREATE_KIND, 0, CREATE_PLAN_TEXT);
    assert!(is_pending(&create, &good));
    let planned = |from: &str, to: &str| {
        operation(BINDING_CREATE_KIND, 0, &CREATE_PLAN_TEXT.replace(from, to))
    };
    for operation in [
        operation(BINDING_UPDATE_KIND, 0, CREATE_PLAN_TEXT),
        operation(BINDING_CREATE_KIND, 1, CREATE_PLAN_TEXT),
        planned("deploy-main", "deploy-maim"),
        planned(r#""aud":"x""#, r#""aud":"y""#),
        planned(r#""status":"enabled""#, r#""status":"disabled""#),
        planned(r#""id":"wp_1""#, r#""id":"wp_2""#),
        planned(r#""requester_credential_id":"crd_1","#, ""),
        good.replace(r#""tenant_id":"ten_1""#, r#""tenant_id":"ten_2""#),
        good.replace(r#""outcome":"pending""#, r#""outcome":"approved""#),
        good.replace(r#""revision":1}"#, r#""revision":2}"#),
    ] {
        assert_eq!(
            create.answer(202, &pending(&operation)).err(),
            Some(SHAPE),
            "{operation}"
        );
    }
    assert_eq!(create.answer(200, &pending(&good)).err(), Some(SHAPE));
    let full = update(UPDATE_FILE, true);
    let queued = operation(BINDING_UPDATE_KIND, 4, UPDATE_PLAN_TEXT);
    assert!(is_pending(&full, &queued));
    let planned = |from: &str, to: &str| {
        operation(BINDING_UPDATE_KIND, 4, &UPDATE_PLAN_TEXT.replace(from, to))
    };
    for operation in [
        operation(BINDING_UPDATE_KIND, 5, UPDATE_PLAN_TEXT),
        operation(BINDING_DELETE_KIND, 4, UPDATE_PLAN_TEXT),
        planned(r#""binding_id":"bnd_2""#, r#""binding_id":"bnd_3""#),
        planned(r#""sub":"s2""#, r#""sub":"s3""#),
        // A prior equal to the new value: the service lists only changes.
        planned(r#""name":"deploy-main""#, r#""name":"deploy-2""#),
        // `changed` out of order.
        planned(
            r#"["claim_match_policy","name"]"#,
            r#"["name","claim_match_policy"]"#,
        ),
    ] {
        assert_eq!(
            full.answer(202, &pending(&operation)).err(),
            Some(SHAPE),
            "{operation}"
        );
    }
    let remove = delete(true);
    let queued = operation(BINDING_DELETE_KIND, 4, DELETE_PLAN_TEXT);
    assert!(is_pending(&remove, &queued));
    let planned = |from: &str, to: &str| {
        operation(BINDING_DELETE_KIND, 4, &DELETE_PLAN_TEXT.replace(from, to))
    };
    for operation in [
        operation(BINDING_DELETE_KIND, 3, DELETE_PLAN_TEXT),
        planned(r#""revision":4"#, r#""revision":3"#),
        planned(r#""tenant_id":"ten_1""#, r#""tenant_id":"ten_2""#),
        planned(r#""status":"disabled""#, r#""status":"enabled""#),
        planned(r#""binding_id":"bnd_2""#, r#""binding_id":"bnd_3""#),
    ] {
        assert_eq!(
            remove.answer(202, &pending(&operation)).err(),
            Some(SHAPE),
            "{operation}"
        );
    }
}

// Mutants: a 2xx to a write sent without the flag that the service always
// refuses taken (whole, or failed after its status line); a 200 to an
// update to `disabled` without it refused; a 202 to an update without the
// flag, to a disable or to the short disable taken; a failure before any
// 2xx taken for a contradiction.
#[test]
fn a_status_the_service_never_answers_is_a_contradiction() {
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    let any = binding("bnd_2", "deploy-2", "enabled", r#"{"sub":"s2"}"#, 5);
    for write in [
        create(CREATE_FILE, false),
        delete(false),
        update(UPDATE_FILE, false),
    ] {
        for status in [200, 201, 202, 204] {
            assert_eq!(refused_as(&write, status, &any), Some(UNACKNOWLEDGED));
        }
        assert_eq!(write.failed(cut, Seen::Success), UNACKNOWLEDGED);
        assert_eq!(write.failed(cut, Seen::Pending), UNACKNOWLEDGED);
        assert_eq!(write.failed(cut, Seen::Other), cut);
    }
    let disabling = update(
        br#"{"name":"deploy-2","profile":"generic_production","claim_match_policy":{"sub":"s2"},"status":"disabled"}"#,
        false,
    );
    let disabled = binding("bnd_2", "deploy-2", "disabled", r#"{"sub":"s2"}"#, 5);
    assert!(is_applied(&disabling, 200, &disabled));
    assert_eq!(
        refused_as(&disabling, 202, &disabled),
        Some(UNACKNOWLEDGED_PENDING)
    );
    assert_eq!(disabling.failed(cut, Seen::Pending), UNACKNOWLEDGED_PENDING);
    assert_eq!(disabling.failed(cut, Seen::Success), cut);
    for write in [disable(), update(SHORT_FILE, false)] {
        assert_eq!(refused_as(&write, 202, &disabled), Some(NEVER_PENDING));
        assert_eq!(write.failed(cut, Seen::Pending), NEVER_PENDING);
        assert_eq!(write.failed(cut, Seen::Success), cut);
    }
    // With the flag, the same statuses are the service's.
    for write in [
        create(CREATE_FILE, true),
        delete(true),
        update(UPDATE_FILE, true),
    ] {
        assert_eq!(write.failed(cut, Seen::Success), cut);
        assert_eq!(write.failed(cut, Seen::Pending), cut);
    }
}

// Mutants: a body the service refuses not classed so (a member missing or
// more, a value of another type, a name, profile, status, policy or
// reference it refuses, the short disable's file with the flag); a body it
// takes classed so; any 2xx to such a body not the contradiction.
#[test]
fn a_success_to_a_body_the_service_refuses_is_a_contradiction() {
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    let good = binding("bnd_2", "deploy-2", "enabled", r#"{"sub":"s2"}"#, 5);
    let create_file = String::from_utf8(CREATE_FILE.to_vec()).unwrap();
    let mut creates: Vec<String> = [
        (r#""deploy-main""#, r#""""#),
        (r#""deploy-main""#, r#""deploy main""#),
        (r#""deploy-main""#, "7"),
        (r#""generic_production""#, r#""github_production""#),
        (r#""generic_production""#, r#""other""#),
        (r#""status":"enabled""#, r#""status":"on""#),
        (r#""sub":"repo:o/r","#, ""),
        (r#""sub":"repo:o/r""#, r#""sub":"""#),
        (r#""aud":"\u0078""#, r#""aud":1"#),
        (r#""tsrc_1""#, r#""""#),
        (r#","status":"enabled""#, ""),
        (r#""status":"enabled""#, r#""status":"enabled","x":1"#),
    ]
    .into_iter()
    .map(|(from, to)| create_file.replacen(from, to, 1))
    .collect();
    creates.push(create_file.replace(r#""wp_1""#, &format!(r#""{}""#, "w".repeat(256))));
    creates.push(create_file.replace(r#""deploy-main""#, &format!(r#""{}""#, "n".repeat(2049))));
    for file in &creates {
        assert_ne!(file, &create_file);
        for acknowledged in [false, true] {
            let write = create(file.as_bytes(), acknowledged);
            assert!(write.sends_unaccepted_body(), "{file}");
            for status in [200, 201, 202, 204] {
                assert_eq!(
                    refused_as(&write, status, &good),
                    Some(UNACCEPTED),
                    "{file}"
                );
            }
            assert_eq!(write.failed(cut, Seen::Success), UNACCEPTED);
            assert_eq!(write.failed(cut, Seen::Pending), UNACCEPTED);
            assert_eq!(write.failed(cut, Seen::Other), cut);
        }
    }
    let longest = create_file.replace(r#""deploy-main""#, &format!(r#""{}""#, "n".repeat(2048)));
    assert!(!create(longest.as_bytes(), true).sends_unaccepted_body());
    for file in [
        &br#"{"status":"enabled"}"#[..],
        br#"{"name":"n","profile":"generic_production","claim_match_policy":{},"status":"enabled"}"#,
        br#"{"name":"n","trust_source_id":"tsrc_1","profile":"generic_production","claim_match_policy":{"sub":"s"},"status":"enabled"}"#,
        br#"{"name":"n","profile":"generic_production","claim_match_policy":"{\"sub\":\"s\"}","status":"enabled"}"#,
    ] {
        assert!(update(file, true).sends_unaccepted_body());
        assert!(update(file, false).sends_unaccepted_body());
    }
    // The short disable's file is the short disable without the flag only.
    assert!(update(SHORT_FILE, true).sends_unaccepted_body());
    assert!(!update(SHORT_FILE, true).is_short_disable());
    assert!(!update(SHORT_FILE, false).sends_unaccepted_body());
    for write in [
        create(CREATE_FILE, true),
        update(UPDATE_FILE, true),
        disable(),
        delete(true),
    ] {
        assert!(!write.sends_unaccepted_body());
        assert_eq!(write.failed(cut, Seen::Success), cut);
    }
}

// Mutants: a body fault not refused before anything is sent; a member a
// flag gives taken from the file.
#[test]
fn a_body_the_check_refuses_builds_no_write() {
    for file in [
        &b"{"[..],
        b"[]",
        br#"{"a":1,"a":2}"#,
        b"{\"name\":\"\\u0000\"}",
    ] {
        assert!(matches!(
            BindingWrite::create(value("ten_1"), file, true),
            Err(BodyError::Syntax(_))
        ));
    }
    assert!(matches!(
        BindingWrite::create(value("ten_1"), br#"{"acknowledge_widening":true}"#, false),
        Err(BodyError::FlagMember(_))
    ));
    assert!(matches!(
        BindingWrite::update(
            value("ten_1"),
            value("bnd_2"),
            br#"{"expected_revision":4}"#,
            revision("4"),
            false
        ),
        Err(BodyError::FlagMember(_))
    ));
}

/// A `generic_production` binding of `ten_1`, parsed.
fn parsed(id: &str, name: &str, status: &str, policy: &str, revision: u32) -> Value {
    json::parse(binding(id, name, status, policy, revision).as_bytes()).unwrap()
}

// Mutants: a plan of another kind's members, out of order, with a member
// more or fewer, or holding a value the service never queues, parsed; an
// approve's answer not compared with the plan (an id, a member, the
// revision for the expected revision, a delete's binding member for
// member).
#[test]
fn an_approve_answer_is_the_plan_applied() {
    let create = PrincipalBindingPlan::parse(BINDING_CREATE_KIND, CREATE_PLAN_TEXT).unwrap();
    let created = parsed("bnd_9", "deploy-main", "enabled", CREATED_POLICY, 1);
    assert!(create.is_applied(&created, revision("0")));
    assert!(!create.is_applied(&created, revision("1")));
    for object in [
        parsed("bnd_9", "deploy-main", "enabled", CREATED_POLICY, 2),
        parsed("bnd_9", "deploy-main", "disabled", CREATED_POLICY, 1),
        parsed("bnd_9", "deploy-mai", "enabled", CREATED_POLICY, 1),
        parsed(
            "bnd_9",
            "deploy-main",
            "enabled",
            r#"{"sub":"repo:o/r"}"#,
            1,
        ),
        parsed("bnd_8", "deploy-main", "enabled", CREATED_POLICY, 1),
    ] {
        assert!(!create.is_applied(&object, revision("0")));
    }
    let update = PrincipalBindingPlan::parse(BINDING_UPDATE_KIND, UPDATE_PLAN_TEXT).unwrap();
    let updated =
        |revision: u32| parsed("bnd_2", "deploy-2", "enabled", r#"{"sub":"s2"}"#, revision);
    assert!(update.is_applied(&updated(5), revision("4")));
    assert!(!update.is_applied(&updated(4), revision("4")));
    assert!(!update.is_applied(&updated(5), revision("0")));
    assert!(!update.is_applied(
        &parsed("bnd_2", "deploy-3", "enabled", r#"{"sub":"s2"}"#, 5),
        revision("4")
    ));
    let delete = PrincipalBindingPlan::parse(BINDING_DELETE_KIND, DELETE_PLAN_TEXT).unwrap();
    let deleted = |revision: u32, status: &str| {
        parsed("bnd_2", "deploy-main", status, CREATED_POLICY, revision)
    };
    assert!(delete.is_applied(&deleted(4, "disabled"), revision("4")));
    assert!(!delete.is_applied(&deleted(5, "disabled"), revision("4")));
    assert!(!delete.is_applied(&deleted(4, "enabled"), revision("4")));
    assert!(!delete.is_applied(&deleted(4, "disabled"), revision("0")));
    // Each plan is of its own kind only.
    for (kind, plan) in [
        (BINDING_UPDATE_KIND, CREATE_PLAN_TEXT),
        (BINDING_DELETE_KIND, CREATE_PLAN_TEXT),
        (BINDING_CREATE_KIND, UPDATE_PLAN_TEXT),
        (BINDING_CREATE_KIND, DELETE_PLAN_TEXT),
        ("trust_source_create", CREATE_PLAN_TEXT),
    ] {
        assert!(PrincipalBindingPlan::parse(kind, plan).is_none(), "{kind}");
    }
    let moved = CREATE_PLAN_TEXT
        .replace(r#"{"binding_id":"bnd_9","#, "{")
        .replace(
            r#""workload_principal_id":"wp_1"}"#,
            r#""workload_principal_id":"wp_1","binding_id":"bnd_9"}"#,
        );
    for plan in [
        CREATE_PLAN_TEXT.replace(
            r#""trust_source":{"id":"tsrc_1""#,
            r#""trust_source":{"id":"tsrc_2""#,
        ),
        CREATE_PLAN_TEXT.replace(r#""generic_production""#, r#""other""#),
        CREATE_PLAN_TEXT.replace(r#""name":"deploy-main""#, r#""name":"a b""#),
        CREATE_PLAN_TEXT.replace(r#""sub":"repo:o/r""#, r#""sub":"""#),
        CREATE_PLAN_TEXT.replace(r#""binding_id":"bnd_9","#, ""),
        CREATE_PLAN_TEXT.replace(
            r#""binding_id":"bnd_9","#,
            r#""binding_id":"bnd_9","extra":1,"#,
        ),
        moved,
    ] {
        assert!(
            PrincipalBindingPlan::parse(BINDING_CREATE_KIND, &plan).is_none(),
            "{plan}"
        );
    }
    for plan in [
        UPDATE_PLAN_TEXT.replace(r#"["claim_match_policy","name"]"#, r#"["name"]"#),
        UPDATE_PLAN_TEXT.replace(r#"["claim_match_policy","name"]"#, r#"["revision"]"#),
        UPDATE_PLAN_TEXT.replace(r#""status":"enabled""#, r#""status":"on""#),
    ] {
        assert!(
            PrincipalBindingPlan::parse(BINDING_UPDATE_KIND, &plan).is_none(),
            "{plan}"
        );
    }
    let unchanged = UPDATE_PLAN_TEXT
        .replace(r#"["claim_match_policy","name"]"#, "[]")
        .replace(
            r#"{"claim_match_policy":{"aud":"x","sub":"repo:o/r"},"name":"deploy-main"}"#,
            "{}",
        );
    assert!(PrincipalBindingPlan::parse(BINDING_UPDATE_KIND, &unchanged).is_some());
    for plan in [
        DELETE_PLAN_TEXT.replace(r#""status":"disabled""#, r#""status":"enabled""#),
        DELETE_PLAN_TEXT.replace(r#""binding_id":"bnd_2""#, r#""binding_id":"bnd_3""#),
        DELETE_PLAN_TEXT.replace(r#""revision":4"#, r#""revision":0"#),
        DELETE_PLAN_TEXT.replace(r#""sub":"repo:o/r""#, r#""iss":"i""#),
    ] {
        assert!(
            PrincipalBindingPlan::parse(BINDING_DELETE_KIND, &plan).is_none(),
            "{plan}"
        );
    }
}
