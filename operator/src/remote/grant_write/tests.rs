use super::*;
use crate::remote::http::{MAX_WRITE_BODY_BYTES, Method};

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

/// A create's `--body` file: a delegation grant, its lists unsorted, its
/// constraints' members unsorted, an escape in a value.
const CREATE_FILE: &[u8] = br#"{"name":"billing-delegate","actor_principal_id":"wld_1","target_service_id":"svc_1","mode":"delegation","scopes":["orders:read","orders:write"],"default_scopes":["orders:\u0072ead"],"resource_constraints":{"region":["eu"],"n":["100"],"limit":["1.5"]},"max_ttl":300,"valid_until":1798761600123456,"status":"enabled","activation_state":"not_required","allowed_binding_ids":["bnd_9","bnd_1"],"resource_server_ids":["rsrv_2","rsrv_1"]}"#;

/// The grant [`CREATE_FILE`] creates as the service answers it: the shared
/// fixture's (`tests/fixtures/admin_bodies.v1.json`, `grant`, the
/// service's serializer's text), its lists sorted.
const CREATED: &str = r#"{"id":"grnt_1","tenant_id":"ten_a","name":"billing-delegate","actor_principal_id":"wld_1","target_service_id":"svc_1","mode":"delegation","scopes":["orders:read","orders:write"],"default_scopes":["orders:read"],"resource_constraints":{"limit":["1.5"],"n":["100"],"region":["eu"]},"max_ttl":300,"valid_until":1798761600123456,"status":"enabled","activation_state":"not_required","allowed_binding_ids":["bnd_1","bnd_9"],"resource_server_ids":["rsrv_1","rsrv_2"],"revision":1}"#;

/// The create of a dormant impersonation grant.
const DORMANT_FILE: &[u8] = br#"{"name":"billing-as-wld","actor_principal_id":"wld_1","target_service_id":"svc_1","mode":"impersonation","scopes":["orders:read","orders:write"],"default_scopes":["orders:read"],"resource_constraints":{},"max_ttl":300,"valid_until":null,"status":"disabled","activation_state":"requires_reapproval","allowed_binding_ids":["bnd_1","bnd_9"],"resource_server_ids":["rsrv_1"]}"#;

/// The grant [`DORMANT_FILE`] creates: the shared fixture's
/// `grant_dormant`.
const DORMANT: &str = r#"{"id":"grnt_3","tenant_id":"ten_a","name":"billing-as-wld","actor_principal_id":"wld_1","target_service_id":"svc_1","mode":"impersonation","scopes":["orders:read","orders:write"],"default_scopes":["orders:read"],"resource_constraints":{},"max_ttl":300,"valid_until":null,"status":"disabled","activation_state":"requires_reapproval","allowed_binding_ids":["bnd_1","bnd_9"],"resource_server_ids":["rsrv_1"],"revision":1}"#;

/// An update's `--body` file: the full replace of `grnt_1`, enabled.
const UPDATE_FILE: &[u8] = br#"{"name":"billing-2","scopes":["orders:read"],"default_scopes":null,"resource_constraints":{"n":["100"]},"max_ttl":60,"valid_until":null,"status":"enabled","activation_state":"not_required"}"#;

/// The short disable's `--body` file.
const SHORT_FILE: &[u8] = br#" {"status":"disabled"} "#;

/// [`CREATED`] at `revision` (`5` for `"revision":5`), each of `edits`
/// (from, to) applied.
fn grant(revision: &str, edits: &[(&str, &str)]) -> String {
    let mut text = CREATED.replace(r#""revision":1"#, &format!(r#""revision":{revision}"#));
    for (from, to) in edits {
        text = text.replace(from, to);
    }
    text
}

/// The grant [`UPDATE_FILE`] writes at revision 5.
fn updated() -> String {
    grant(
        "5",
        &[
            ("billing-delegate", "billing-2"),
            (
                r#""scopes":["orders:read","orders:write"]"#,
                r#""scopes":["orders:read"]"#,
            ),
            (
                r#""default_scopes":["orders:read"]"#,
                r#""default_scopes":null"#,
            ),
            (
                r#"{"limit":["1.5"],"n":["100"],"region":["eu"]}"#,
                r#"{"n":["100"]}"#,
            ),
            (r#""max_ttl":300"#, r#""max_ttl":60"#),
            (r#""valid_until":1798761600123456"#, r#""valid_until":null"#),
        ],
    )
}

const DISABLED: (&str, &str) = (r#""status":"enabled""#, r#""status":"disabled""#);

fn create(file: &[u8], acknowledge_widening: bool) -> GrantWrite {
    GrantWrite::create(value("ten_a"), file, acknowledge_widening).unwrap()
}

/// The update of `grnt_1` of `ten_a` at revision 4 from `file`.
fn update(file: &[u8], acknowledge_widening: bool) -> GrantWrite {
    GrantWrite::update(
        value("ten_a"),
        value("grnt_1"),
        file,
        revision("4"),
        acknowledge_widening,
    )
    .unwrap()
}

fn disable() -> GrantWrite {
    GrantWrite::disable(value("ten_a"), value("grnt_1"), revision("4"))
}

fn delete(acknowledge_widening: bool) -> GrantWrite {
    GrantWrite::delete(
        value("ten_a"),
        value("grnt_1"),
        revision("4"),
        acknowledge_widening,
    )
}

fn binding_add(acknowledge_widening: bool) -> GrantWrite {
    GrantWrite::binding_add(
        value("ten_a"),
        value("grnt_1"),
        value("bnd_5"),
        revision("4"),
        acknowledge_widening,
    )
}

fn binding_remove() -> GrantWrite {
    GrantWrite::binding_remove(
        value("ten_a"),
        value("grnt_1"),
        value("bnd_9"),
        revision("4"),
    )
}

fn audience_add(acknowledge_widening: bool) -> GrantWrite {
    GrantWrite::audience_add(
        value("ten_a"),
        value("grnt_1"),
        value("rsrv_3"),
        revision("4"),
        acknowledge_widening,
    )
}

fn audience_remove() -> GrantWrite {
    GrantWrite::audience_remove(
        value("ten_a"),
        value("grnt_1"),
        value("rsrv_2"),
        revision("4"),
    )
}

fn applied(object: &str) -> Vec<u8> {
    format!(r#"{{"result":"applied","object":{object}}}"#).into_bytes()
}

/// `plan` as the content of a JSON string (it holds no control character).
fn quoted(plan: &str) -> String {
    plan.replace('\\', r"\\").replace('"', r#"\""#)
}

/// A pending operation of `ten_a` of `kind` at `expected_revision`, its
/// plan `plan`.
fn operation(kind: &str, expected_revision: u32, plan: &str) -> String {
    let plan = quoted(plan);
    format!(
        "{{\"id\":\"op_1\",\"tenant_id\":\"ten_a\",\"actor_id\":\"adm_1\",\"kind\":\"{kind}\",\
         \"request_digest\":\"KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI\",\
         \"expected_revision\":{expected_revision},\"expires_at\":1790086400123456,\
         \"plan\":\"{plan}\",\"outcome\":\"pending\",\"revision\":1}}"
    )
}

fn pending(operation: &str) -> Vec<u8> {
    format!(r#"{{"result":"pending","operation":{operation}}}"#).into_bytes()
}

/// The plan of [`CREATE_FILE`]'s pending create, in its canonical text:
/// the plan of the shared fixture's pending create
/// (`operation_service_grant_create`, the service's serializer's text,
/// `CreateGrantPlan::to_plan`), copied here as this file reads no file.
/// Its lists as sent; its stored bindings, resource servers and service
/// principal whole, by ID.
const CREATE_PLAN_TEXT: &str = r#"{"activation_state":"not_required","actor_principal_id":"wld_1","allowed_binding_ids":["bnd_9","bnd_1"],"bindings":[{"claim_match_policy":{"aud":"x","sub":"repo:o/r"},"id":"bnd_1","name":"deploy-bnd_1","profile":"generic_production","revision":3,"status":"enabled","tenant_id":"ten_a","trust_source_id":"tsrc_1","workload_principal_id":"wld_1"},{"claim_match_policy":{"aud":"x","sub":"repo:o/r"},"id":"bnd_9","name":"deploy-bnd_9","profile":"generic_production","revision":1,"status":"enabled","tenant_id":"ten_a","trust_source_id":"tsrc_1","workload_principal_id":"wld_1"}],"default_scopes":["orders:read"],"grant_id":"grnt_1","max_ttl":300,"mode":"delegation","name":"billing-delegate","requester_credential_id":"crd_1","resource_constraints":"{\"limit\":[\"1.5\"],\"n\":[\"100\"],\"region\":[\"eu\"]}","resource_server_ids":["rsrv_2","rsrv_1"],"resource_servers":[{"allowed_profiles":["wif"],"audience":"https://one.example","constraint_versions":"[{\"v\":1},1e+20]","id":"rsrv_1","name":"API rsrv_1","revision":1,"scopes":["orders:read","orders:write"],"status":"enabled"},{"allowed_profiles":["wif"],"audience":"https://two.example","constraint_versions":"[{\"v\":1},1e+20]","id":"rsrv_2","name":"API rsrv_2","revision":2,"scopes":["orders:read","orders:write"],"status":"disabled"}],"scopes":["orders:read","orders:write"],"service_principal":{"created_at":1790000000123456,"id":"svc_1","kind":"service","name":"billing","revision":2,"status":"enabled","tenant_id":"ten_a"},"status":"enabled","target_service_id":"svc_1","valid_until":1798761600123456}"#;

/// The plan of [`UPDATE_FILE`]'s pending update of `grnt_1`
/// (`UpdateGrantPlan::to_plan`): the members that differ from the stored
/// grant ([`CREATED`]'s values) in `changed` and `prior`.
const UPDATE_PLAN_TEXT: &str = r#"{"activation_state":"not_required","changed":["default_scopes","max_ttl","name","resource_constraints","scopes","valid_until"],"default_scopes":null,"grant_id":"grnt_1","max_ttl":60,"name":"billing-2","prior":{"default_scopes":["orders:read"],"max_ttl":300,"name":"billing-delegate","resource_constraints":"{\"limit\":[\"1.5\"],\"n\":[\"100\"],\"region\":[\"eu\"]}","scopes":["orders:read","orders:write"],"valid_until":1798761600123456},"requester_credential_id":"crd_1","resource_constraints":"{\"n\":[\"100\"]}","scopes":["orders:read"],"status":"enabled","valid_until":null}"#;

/// A disable-only update's plan: `status` alone changed, to `disabled`.
/// The service applies such an update at once and never writes this plan.
const DISABLE_ONLY_PLAN: &str = r#"{"activation_state":"not_required","changed":["status"],"default_scopes":["orders:read"],"grant_id":"grnt_1","max_ttl":300,"name":"billing-delegate","prior":{"status":"enabled"},"requester_credential_id":"crd_1","resource_constraints":"{}","scopes":["orders:read","orders:write"],"status":"disabled","valid_until":null}"#;

/// `grnt_1` at revision 4 as a plan holds it: the shared fixture's
/// pending audience addition's (`operation_service_grant_audience_add`).
const PLANNED: &str = r#"{"activation_state":"not_required","actor_principal_id":"wld_1","allowed_binding_ids":["bnd_1","bnd_9"],"default_scopes":["orders:read"],"id":"grnt_1","max_ttl":300,"mode":"delegation","name":"billing-delegate","resource_constraints":"{\"limit\":[\"1.5\"],\"n\":[\"100\"],\"region\":[\"eu\"]}","resource_server_ids":["rsrv_1","rsrv_2"],"revision":4,"scopes":["orders:read","orders:write"],"status":"enabled","target_service_id":"svc_1","tenant_id":"ten_a","valid_until":1798761600123456}"#;

/// The plan of the pending delete of `grnt_1` at revision 4, `grant` the
/// planned grant.
fn delete_plan(grant: &str) -> String {
    format!(r#"{{"grant":{grant},"grant_id":"grnt_1","requester_credential_id":"crd_1"}}"#)
}

/// The plan of the pending addition of `bnd_5` to `grnt_1`, `grant` the
/// planned grant, `actor` the binding's workload principal.
fn binding_add_plan(grant: &str, actor: &str) -> String {
    format!(
        r#"{{"binding":{{"claim_match_policy":{{"sub":"s"}},"id":"bnd_5","name":"deploy-5","profile":"generic_production","revision":2,"status":"enabled","tenant_id":"ten_a","trust_source_id":"tsrc_1","workload_principal_id":"{actor}"}},"binding_id":"bnd_5","grant":{grant},"grant_id":"grnt_1","requester_credential_id":"crd_1"}}"#
    )
}

/// The plan of the pending addition of `rsrv_3` to `grnt_1` (the shared
/// fixture's), `grant` the planned grant, `assignment` its assignment's
/// `status`.
fn audience_add_plan(grant: &str, status: &str) -> String {
    format!(
        r#"{{"assignment":{{"allowed_profiles":["wif"],"allowed_scopes":["orders:read"],"constraint_versions":"[{{\"v\":2}}]","id":"ata_3","resource_server_id":"rsrv_3","revision":1,"status":"{status}","tenant_id":"ten_a"}},"grant":{grant},"grant_id":"grnt_1","requester_credential_id":"crd_1","resource_server_id":"rsrv_3"}}"#
    )
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const UNACKNOWLEDGED: RemoteError = RemoteError::WriteFailed(ReadFailure::Unacknowledged);
const UNACKNOWLEDGED_PENDING: RemoteError =
    RemoteError::WriteFailed(ReadFailure::UnacknowledgedPending);
const NEVER_PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);
const UNACCEPTED: RemoteError = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);

fn is_applied(write: &GrantWrite, status: u16, object: &str) -> bool {
    matches!(
        write.answer(status, &applied(object)),
        Ok(Written::Applied(_))
    )
}

fn refused_as(write: &GrantWrite, status: u16, object: &str) -> Option<RemoteError> {
    write.answer(status, &applied(object)).err()
}

fn is_pending(write: &GrantWrite, operation: &str) -> bool {
    matches!(
        write.answer(202, &pending(operation)),
        Ok(Written::Pending(_))
    )
}

// Mutants: the create not a `POST` of the file as given under its tenant;
// the acknowledgement not appended for the flag, or appended without it;
// an update's revision dropped, or its grant or tenant dropped from the
// path; the disable's body not exactly the short disable; a delete, an
// addition or a removal not of its route, its ID or its revision alone
// (and the acknowledgement); `Debug` showing a value; a verb swapped.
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
    let path = "/admin/v1/tenants/ten_a/grants/grnt_1";
    let line = |method: &str, path: &str| format!("{method} {path} HTTP/1.1\r\n");
    let bindings = format!("{path}/bindings");
    let audiences = format!("{path}/audiences");
    for (write, method, target, body, verb) in [
        (
            create(CREATE_FILE, false),
            Method::Post,
            line("POST", "/admin/v1/tenants/ten_a/grants"),
            file.clone(),
            GrantVerb::Create,
        ),
        (
            create(CREATE_FILE, true),
            Method::Post,
            line("POST", "/admin/v1/tenants/ten_a/grants"),
            acknowledged,
            GrantVerb::Create,
        ),
        (
            update(UPDATE_FILE, false),
            Method::Patch,
            line("PATCH", path),
            update_body,
            GrantVerb::Update,
        ),
        (
            update(UPDATE_FILE, true),
            Method::Patch,
            line("PATCH", path),
            update_acknowledged,
            GrantVerb::Update,
        ),
        (
            disable(),
            Method::Patch,
            line("PATCH", path),
            r#"{"status":"disabled","expected_revision":4}"#.to_owned(),
            GrantVerb::Disable,
        ),
        (
            delete(false),
            Method::Delete,
            line("DELETE", path),
            r#"{"expected_revision":4}"#.to_owned(),
            GrantVerb::Delete,
        ),
        (
            delete(true),
            Method::Delete,
            line("DELETE", path),
            r#"{"expected_revision":4,"acknowledge_widening":true}"#.to_owned(),
            GrantVerb::Delete,
        ),
        (
            binding_add(false),
            Method::Post,
            line("POST", &bindings),
            r#"{"binding_id":"bnd_5","expected_revision":4}"#.to_owned(),
            GrantVerb::BindingAdd,
        ),
        (
            binding_add(true),
            Method::Post,
            line("POST", &bindings),
            r#"{"binding_id":"bnd_5","expected_revision":4,"acknowledge_widening":true}"#
                .to_owned(),
            GrantVerb::BindingAdd,
        ),
        (
            binding_remove(),
            Method::Delete,
            line("DELETE", &format!("{bindings}/bnd_9")),
            r#"{"expected_revision":4}"#.to_owned(),
            GrantVerb::BindingRemove,
        ),
        (
            audience_add(false),
            Method::Post,
            line("POST", &audiences),
            r#"{"resource_server_id":"rsrv_3","expected_revision":4}"#.to_owned(),
            GrantVerb::AudienceAdd,
        ),
        (
            audience_add(true),
            Method::Post,
            line("POST", &audiences),
            r#"{"resource_server_id":"rsrv_3","expected_revision":4,"acknowledge_widening":true}"#
                .to_owned(),
            GrantVerb::AudienceAdd,
        ),
        (
            audience_remove(),
            Method::Delete,
            line("DELETE", &format!("{audiences}/rsrv_2")),
            r#"{"expected_revision":4}"#.to_owned(),
            GrantVerb::AudienceRemove,
        ),
    ] {
        let request = write.request();
        assert_eq!(request.method(), method);
        assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        let text = String::from_utf8(request.bytes("h:1", true)).unwrap();
        assert!(text.starts_with(&target), "{text}");
        assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{text}");
        assert_eq!(write.verb(), verb);
        assert_eq!(format!("{write:?}"), "GrantWrite(..)");
    }
}

// Mutants: the create's applied status not 201; its tenant, a member it
// sends, a list (as the service sorts it) or its revision not compared;
// its constraints not compared member for member or number for number;
// an escape not decoded; the shape or a row the table never stores
// taken; an unacknowledged create's 201 taken.
#[test]
fn an_applied_create_is_the_grant_sent() {
    let unacknowledged = create(CREATE_FILE, false);
    assert_eq!(
        refused_as(&unacknowledged, 201, CREATED),
        Some(UNACKNOWLEDGED)
    );
    let write = create(CREATE_FILE, true);
    assert!(!write.sends_unaccepted_body());
    assert!(!write.is_short_disable());
    assert!(!write.is_dormant_create());
    assert!(is_applied(&write, 201, CREATED));
    // Any ID the service gives it.
    assert!(is_applied(
        &write,
        201,
        &grant("1", &[("grnt_1", "grnt_77")])
    ));
    assert_eq!(refused_as(&write, 200, CREATED), Some(SHAPE));
    for edits in [
        vec![("ten_a", "ten_b")],
        vec![("billing-delegate", "billing-delegat")],
        vec![(
            r#""orders:read","orders:write""#,
            r#""orders:write","orders:read""#,
        )],
        vec![(
            r#""default_scopes":["orders:read"]"#,
            r#""default_scopes":null"#,
        )],
        vec![(r#""limit":["1.5"]"#, r#""limit":["1.6"]"#)],
        vec![(r#""n":["100"]"#, r#""n":["100.5"]"#)],
        vec![(r#","region":["eu"]"#, "")],
        vec![(r#""region":["eu"]"#, r#""region":["eu"],"x":1"#)],
        vec![(
            r#""resource_constraints":{"limit":["1.5"],"n":["100"],"region":["eu"]}"#,
            r#""resource_constraints":null"#,
        )],
        vec![(r#""max_ttl":300"#, r#""max_ttl":299"#)],
        vec![(r#""valid_until":1798761600123456"#, r#""valid_until":null"#)],
        vec![DISABLED],
        vec![(
            r#""actor_principal_id":"wld_1""#,
            r#""actor_principal_id":"wld_2""#,
        )],
        vec![(
            r#""target_service_id":"svc_1""#,
            r#""target_service_id":"svc_2""#,
        )],
        vec![(r#""bnd_1","bnd_9""#, r#""bnd_9""#)],
        vec![(r#""bnd_1","bnd_9""#, r#""bnd_9","bnd_1""#)],
        vec![(r#""rsrv_1","rsrv_2""#, r#""rsrv_2","rsrv_1""#)],
        vec![(r#""rsrv_1","rsrv_2""#, r#""rsrv_1","rsrv_2","rsrv_3""#)],
        vec![(r#""revision":1"#, r#""revision":2"#)],
        vec![(r#""revision":1"#, r#""revision":1,"extra":1"#)],
        // Rows the table never stores: a direct grant with a target, a
        // default scope not granted.
        vec![(r#""mode":"delegation""#, r#""mode":"direct""#)],
        vec![(
            r#""default_scopes":["orders:read"]"#,
            r#""default_scopes":["a:b"]"#,
        )],
    ] {
        let object = grant("1", &edits);
        assert_eq!(refused_as(&write, 201, &object), Some(SHAPE), "{object}");
    }
}

// Mutants: a file's whitespace or escapes read as the service's compact
// form only, so a body it takes classed as one it refuses.
#[test]
fn a_file_in_any_json_form_is_read_as_the_service_reads_it() {
    let pretty = String::from_utf8(CREATE_FILE.to_vec())
        .unwrap()
        .replace(",\"", ",\n  \"")
        .replace("billing-delegate", "billing\\u002ddelegate")
        .replace("\":", "\" :\t");
    let write = create(pretty.as_bytes(), true);
    assert!(!write.sends_unaccepted_body());
    assert!(is_applied(&write, 201, CREATED));
}

// Mutants: the dormant create's 201 refused without the flag, or its 202
// taken; another impersonation create taken as dormant.
#[test]
fn a_dormant_impersonation_create_is_applied_flag_or_not() {
    for acknowledge_widening in [false, true] {
        let write = create(DORMANT_FILE, acknowledge_widening);
        assert!(write.is_dormant_create());
        assert!(is_applied(&write, 201, DORMANT));
        assert_eq!(
            refused_as(&write, 201, &DORMANT.replace("rsrv_1", "rsrv_2")),
            Some(SHAPE)
        );
        assert_eq!(
            write.contradicted(Seen::Pending),
            Some(ReadFailure::NeverPending)
        );
        assert_eq!(write.contradicted(Seen::Success), None);
        assert_eq!(write.contradicted(Seen::Other), None);
        let operation = operation(GRANT_CREATE_KIND, 0, CREATE_PLAN_TEXT);
        assert_eq!(
            write.answer(202, &pending(&operation)).err(),
            Some(NEVER_PENDING)
        );
    }
    // An impersonation grant enabled, or not requiring a reapproval: a
    // body the service refuses, never dormant.
    for (from, to) in [
        (r#""status":"disabled""#, r#""status":"enabled""#),
        (r#""requires_reapproval""#, r#""not_required""#),
    ] {
        let file = String::from_utf8(DORMANT_FILE.to_vec())
            .unwrap()
            .replace(from, to);
        let write = create(file.as_bytes(), false);
        assert!(!write.is_dormant_create());
        assert!(write.sends_unaccepted_body());
    }
}

// Mutants: an update's id, revision (one past --expected-revision), a
// member it sends or its constraints as stored not compared; an
// impersonation grant taken; the short disable's status not checked; a
// disable's 201 taken; a removal's answer still listing its ID; the
// largest revision given a successor.
#[test]
fn an_applied_update_disable_or_removal_is_the_grant_at_the_next_revision() {
    let full = update(UPDATE_FILE, true);
    let good = updated();
    assert!(is_applied(&full, 200, &good));
    for object in [
        good.replace(r#""revision":5"#, r#""revision":4"#),
        good.replace(r#""revision":5"#, r#""revision":6"#),
        good.replace("grnt_1", "grnt_2"),
        good.replace("billing-2", "billing-3"),
        good.replace(r#""max_ttl":60"#, r#""max_ttl":61"#),
        good.replace(r#"["100"]"#, r#"["101"]"#),
        good.replace(r#""valid_until":null"#, r#""valid_until":1"#),
        good.replace(r#""status":"enabled""#, r#""status":"disabled""#),
        good.replace("ten_a", "ten_b"),
    ] {
        assert_eq!(refused_as(&full, 200, &object), Some(SHAPE), "{object}");
    }
    assert_eq!(refused_as(&full, 201, &good), Some(SHAPE));
    // An update never changes the references or the lists: whichever are
    // stored are taken.
    let other = good.replace("wld_1", "wld_7").replace(r#""bnd_1","#, "");
    assert!(is_applied(&full, 200, &other));
    let disabled = grant("5", &[DISABLED]);
    let unrendered = grant(
        "5",
        &[
            DISABLED,
            (r#"{"limit":["1.5"],"n":["100"],"region":["eu"]}"#, "null"),
        ],
    );
    for write in [disable(), update(SHORT_FILE, false)] {
        assert!(write.is_short_disable());
        assert!(is_applied(&write, 200, &disabled));
        // A short disable answers constraints the service cannot render as
        // `null`.
        assert!(is_applied(&write, 200, &unrendered));
        for object in [
            grant("5", &[]),
            grant("4", &[DISABLED]),
            grant("5", &[DISABLED, ("grnt_1", "grnt_2")]),
        ] {
            assert_eq!(refused_as(&write, 200, &object), Some(SHAPE), "{object}");
        }
        assert_eq!(refused_as(&write, 201, &disabled), Some(SHAPE));
    }
    // The removals: the grant one revision on, without the ID.
    let without_binding = grant("5", &[(r#""bnd_1","bnd_9""#, r#""bnd_1""#)]);
    let without_server = grant("5", &[(r#""rsrv_1","rsrv_2""#, r#""rsrv_1""#)]);
    let removal = binding_remove();
    assert!(is_applied(&removal, 200, &without_binding));
    assert!(is_applied(
        &removal,
        200,
        &without_binding.replace(r#"{"limit":["1.5"],"n":["100"],"region":["eu"]}"#, "null")
    ));
    for object in [
        grant("5", &[]),
        grant("4", &[(r#""bnd_1","bnd_9""#, r#""bnd_1""#)]),
    ] {
        assert_eq!(refused_as(&removal, 200, &object), Some(SHAPE), "{object}");
    }
    let removal = audience_remove();
    assert!(is_applied(&removal, 200, &without_server));
    assert_eq!(refused_as(&removal, 200, &grant("5", &[])), Some(SHAPE));
    // No write but a create answers an impersonation grant.
    let impersonation = DORMANT
        .replace("grnt_3", "grnt_1")
        .replace(r#""revision":1"#, r#""revision":5"#);
    for write in [disable(), update(SHORT_FILE, false)] {
        assert_eq!(refused_as(&write, 200, &impersonation), Some(SHAPE));
    }
    // No stored revision is 0, and the largest has no successor.
    let zero = GrantWrite::disable(value("ten_a"), value("grnt_1"), revision("0"));
    assert_eq!(
        refused_as(&zero, 200, &grant("1", &[DISABLED])),
        Some(SHAPE)
    );
    let largest = GrantWrite::disable(
        value("ten_a"),
        value("grnt_1"),
        revision("9223372036854775807"),
    );
    let past = grant("9223372036854775808", &[DISABLED]);
    assert_eq!(refused_as(&largest, 200, &past), Some(SHAPE));
}

// Mutants: a delete's answer not the grant at --expected-revision itself,
// or not disabled, or of another id, or an impersonation grant, or with
// constraints it cannot render; its 201 taken.
#[test]
fn an_applied_delete_is_the_grant_as_it_was() {
    let write = delete(true);
    let good = grant("4", &[DISABLED]);
    assert!(is_applied(&write, 200, &good));
    for object in [
        grant("5", &[DISABLED]),
        grant("3", &[DISABLED]),
        grant("4", &[]),
        grant("4", &[DISABLED, ("grnt_1", "grnt_2")]),
        grant(
            "4",
            &[
                DISABLED,
                (r#"{"limit":["1.5"],"n":["100"],"region":["eu"]}"#, "null"),
            ],
        ),
    ] {
        assert_eq!(refused_as(&write, 200, &object), Some(SHAPE), "{object}");
    }
    assert_eq!(refused_as(&write, 201, &good), Some(SHAPE));
    assert_eq!(refused_as(&delete(false), 200, &good), Some(UNACKNOWLEDGED));
}

// Mutants: an addition's answer not listing the ID added, at the next
// revision, of the grant's id, with constraints it renders; a full list
// taken; an unacknowledged addition's 200 taken.
#[test]
fn an_applied_addition_lists_the_id_added() {
    let write = binding_add(true);
    let good = grant("5", &[(r#""bnd_1","bnd_9""#, r#""bnd_1","bnd_5","bnd_9""#)]);
    assert!(is_applied(&write, 200, &good));
    for object in [
        grant("5", &[]),
        grant("4", &[(r#""bnd_1","bnd_9""#, r#""bnd_1","bnd_5","bnd_9""#)]),
        good.replace("grnt_1", "grnt_2"),
        good.replace(r#"{"limit":["1.5"],"n":["100"],"region":["eu"]}"#, "null"),
        good.replace(r#""mode":"delegation""#, r#""mode":"impersonation""#),
    ] {
        assert_eq!(refused_as(&write, 200, &object), Some(SHAPE), "{object}");
    }
    assert_eq!(
        refused_as(&binding_add(false), 200, &good),
        Some(UNACKNOWLEDGED)
    );
    // A list of more than the bound is none the service writes.
    let many: Vec<String> = (0..MAX_GRANT_LIST)
        .map(|n| format!("\"bnd_{n:04}\""))
        .collect();
    let full = grant(
        "5",
        &[(
            r#""bnd_1","bnd_9""#,
            &format!("{},\"bnd_5\"", many.join(",")),
        )],
    );
    assert_eq!(refused_as(&write, 200, &full), Some(SHAPE));
    let write = audience_add(true);
    let good = grant(
        "5",
        &[(r#""rsrv_1","rsrv_2""#, r#""rsrv_1","rsrv_2","rsrv_3""#)],
    );
    assert!(is_applied(&write, 200, &good));
    assert_eq!(refused_as(&write, 200, &grant("5", &[])), Some(SHAPE));
}

// Mutants: a pending answer to a write sent with the flag not checked
// against its kind, tenant, outcome, revision, expected_revision or plan
// (a member sent, a list as sent, a stored row cut short, of another
// tenant or actor, a principal not a service one); a plan of another
// shape taken.
#[test]
fn a_pending_create_is_the_operation_of_the_write() {
    let write = create(CREATE_FILE, true);
    let good = operation(GRANT_CREATE_KIND, 0, CREATE_PLAN_TEXT);
    assert!(is_pending(&write, &good));
    let planned = |from: &str, to: &str| {
        operation(
            GRANT_CREATE_KIND,
            0,
            &CREATE_PLAN_TEXT.replacen(from, to, 1),
        )
    };
    for operation in [
        operation(GRANT_UPDATE_KIND, 0, CREATE_PLAN_TEXT),
        operation(GRANT_CREATE_KIND, 1, CREATE_PLAN_TEXT),
        good.replace(r#""outcome":"pending""#, r#""outcome":"applied""#),
        good.replace(r#""revision":1}"#, r#""revision":2}"#),
        good.replace(
            r#""tenant_id":"ten_a","actor_id""#,
            r#""tenant_id":"ten_b","actor_id""#,
        ),
        planned("billing-delegate", "billing-delegat"),
        planned(r#""max_ttl":300"#, r#""max_ttl":299"#),
        planned(r#"\"n\":[\"100\"]"#, r#"\"n\":[\"101\"]"#),
        planned(r#""valid_until":1798761600123456"#, r#""valid_until":null"#),
        // The lists as sent, not sorted.
        planned(r#"["bnd_9","bnd_1"]"#, r#"["bnd_1","bnd_9"]"#),
        planned(r#"["rsrv_2","rsrv_1"]"#, r#"["rsrv_1","rsrv_2"]"#),
        planned(r#""requester_credential_id":"crd_1","#, ""),
        // A stored row cut short, a binding of another tenant or actor, a
        // principal not a service one, rows out of order.
        planned(r#","revision":3,"#, ","),
        planned(
            r#""tenant_id":"ten_a","trust_source_id""#,
            r#""tenant_id":"ten_b","trust_source_id""#,
        ),
        planned(
            r#""workload_principal_id":"wld_1"}"#,
            r#""workload_principal_id":"wld_2"}"#,
        ),
        planned(r#""kind":"service""#, r#""kind":"workload""#),
        planned(
            r#""constraint_versions":"[{\"v\":1},1e+20]""#,
            r#""constraint_versions":"{}""#,
        ),
        planned(r#""id":"bnd_1""#, r#""id":"bnd_0""#),
        planned(
            r#""service_principal":{"#,
            r#""service_principal":null,"x":{"#,
        ),
    ] {
        assert!(!is_pending(&write, &operation), "{operation}");
    }
    // A delegation grant's plan without a target, a direct one's with one.
    let direct = CREATE_PLAN_TEXT.replace(r#""mode":"delegation""#, r#""mode":"direct""#);
    assert!(GrantPlan::parse(GRANT_CREATE_KIND, &direct, "ten_a").is_none());
    // An impersonation grant's create is never queued.
    let impersonation = CREATE_PLAN_TEXT
        .replace(r#""mode":"delegation""#, r#""mode":"impersonation""#)
        .replace(
            r#""status":"enabled","target"#,
            r#""status":"disabled","target"#,
        )
        .replace(
            r#""activation_state":"not_required""#,
            r#""activation_state":"requires_reapproval""#,
        );
    assert!(GrantPlan::parse(GRANT_CREATE_KIND, &impersonation, "ten_a").is_none());
    assert!(GrantPlan::parse(GRANT_CREATE_KIND, CREATE_PLAN_TEXT, "ten_a").is_some());
    assert!(GrantPlan::parse(GRANT_CREATE_KIND, CREATE_PLAN_TEXT, "ten_b").is_none());
    assert!(GrantPlan::parse("service_grant_enable", CREATE_PLAN_TEXT, "ten_a").is_none());
}

// Mutants: an update's plan not checked against its grant and members, a
// disable-only plan taken, a `changed` unsorted or naming an unchanged
// member taken, a `prior` that is not a row the table holds taken; a
// delete's plan of an enabled grant, of another revision or grant taken;
// an addition's plan of another ID, of a grant already listing it or of a
// binding of another actor, or of a disabled assignment taken.
#[test]
fn a_pending_update_delete_or_addition_is_the_operation_of_the_write() {
    let write = update(UPDATE_FILE, true);
    assert!(is_pending(
        &write,
        &operation(GRANT_UPDATE_KIND, 4, UPDATE_PLAN_TEXT)
    ));
    let planned = |from: &str, to: &str| UPDATE_PLAN_TEXT.replacen(from, to, 1);
    for plan in [
        planned("grnt_1", "grnt_2"),
        planned(r#""name":"billing-2""#, r#""name":"billing-3""#),
        planned(r#""max_ttl":60"#, r#""max_ttl":61"#),
        planned(
            r#""changed":["default_scopes","max_ttl""#,
            r#""changed":["max_ttl","default_scopes""#,
        ),
        planned(r#""max_ttl":300,"#, r#""max_ttl":60,"#),
        planned(r#""max_ttl":300,"#, ""),
        // The stored row a default scope it does not grant.
        planned(
            r#""scopes":["orders:read","orders:write"],"valid_until""#,
            r#""scopes":["orders:write"],"valid_until""#,
        ),
        DISABLE_ONLY_PLAN.to_owned(),
    ] {
        assert!(
            !is_pending(&write, &operation(GRANT_UPDATE_KIND, 4, &plan)),
            "{plan}"
        );
    }
    assert!(!is_pending(
        &write,
        &operation(GRANT_UPDATE_KIND, 3, UPDATE_PLAN_TEXT)
    ));
    assert!(GrantPlan::parse(GRANT_UPDATE_KIND, DISABLE_ONLY_PLAN, "ten_a").is_none());

    let disabled = PLANNED.replace(r#""status":"enabled""#, r#""status":"disabled""#);
    let write = delete(true);
    assert!(is_pending(
        &write,
        &operation(GRANT_DELETE_KIND, 4, &delete_plan(&disabled))
    ));
    for plan in [
        delete_plan(PLANNED),
        delete_plan(&disabled.replace(r#""revision":4"#, r#""revision":3"#)),
        delete_plan(&disabled.replace(r#""id":"grnt_1""#, r#""id":"grnt_2""#)),
        delete_plan(&disabled.replace(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#)),
        delete_plan(&disabled.replace(r#","valid_until":1798761600123456"#, "")),
        // A whole plan of another grant: `grant_id` and the grant's `id`.
        delete_plan(&disabled).replace("grnt_1", "grnt_2"),
    ] {
        assert!(
            !is_pending(&write, &operation(GRANT_DELETE_KIND, 4, &plan)),
            "{plan}"
        );
    }

    let write = binding_add(true);
    let good = binding_add_plan(PLANNED, "wld_1");
    assert!(is_pending(
        &write,
        &operation(GRANT_BINDING_ADD_KIND, 4, &good)
    ));
    for plan in [
        binding_add_plan(PLANNED, "wld_2"),
        binding_add_plan(
            &PLANNED.replace(r#""bnd_1","bnd_9""#, r#""bnd_1","bnd_5","bnd_9""#),
            "wld_1",
        ),
        binding_add_plan(
            &PLANNED.replace(r#""revision":4"#, r#""revision":3"#),
            "wld_1",
        ),
        good.replace(r#""binding_id":"bnd_5""#, r#""binding_id":"bnd_6""#),
        // A whole plan of another binding, or of another grant.
        good.replace("bnd_5", "bnd_6"),
        good.replace("grnt_1", "grnt_2"),
    ] {
        assert!(
            !is_pending(&write, &operation(GRANT_BINDING_ADD_KIND, 4, &plan)),
            "{plan}"
        );
    }
    assert!(!is_pending(
        &write,
        &operation(GRANT_AUDIENCE_ADD_KIND, 4, &good)
    ));

    let write = audience_add(true);
    let good = audience_add_plan(PLANNED, "enabled");
    assert!(is_pending(
        &write,
        &operation(GRANT_AUDIENCE_ADD_KIND, 4, &good)
    ));
    for plan in [
        audience_add_plan(PLANNED, "disabled"),
        audience_add_plan(
            &PLANNED.replace(r#""rsrv_1","rsrv_2""#, r#""rsrv_1","rsrv_2","rsrv_3""#),
            "enabled",
        ),
        good.replace(
            r#""constraint_versions":"[{\"v\":2}]""#,
            r#""constraint_versions":"{}""#,
        ),
        good.replace(r#","allowed_scopes":["orders:read"]"#, ""),
        // A whole plan of another resource server, or of another grant.
        good.replace("rsrv_3", "rsrv_4"),
        good.replace("grnt_1", "grnt_2"),
    ] {
        assert!(
            !is_pending(&write, &operation(GRANT_AUDIENCE_ADD_KIND, 4, &plan)),
            "{plan}"
        );
    }
}

// Mutants: a status the service never answers to a write as sent taken as
// any other (an unacknowledged widening's 2xx, a 202 to a write applied
// at once, a 202 to an unacknowledged full replace); a 200 to a full
// replace to `disabled` without the flag refused.
#[test]
fn a_status_the_service_never_answers_is_a_contradiction() {
    let unacknowledged = Some(ReadFailure::Unacknowledged);
    let never_pending = Some(ReadFailure::NeverPending);
    for write in [
        create(CREATE_FILE, false),
        delete(false),
        binding_add(false),
        audience_add(false),
        update(UPDATE_FILE, false),
    ] {
        assert_eq!(write.contradicted(Seen::Success), unacknowledged);
        assert_eq!(write.contradicted(Seen::Pending), unacknowledged);
        assert_eq!(write.contradicted(Seen::Other), None);
    }
    for write in [
        disable(),
        update(SHORT_FILE, false),
        binding_remove(),
        audience_remove(),
    ] {
        assert_eq!(write.contradicted(Seen::Pending), never_pending);
        assert_eq!(write.contradicted(Seen::Success), None);
    }
    // A full replace to `disabled` without the flag: applied at once if
    // disable-only, else refused; never queued.
    let to_disabled = String::from_utf8(UPDATE_FILE.to_vec())
        .unwrap()
        .replace(r#""status":"enabled""#, r#""status":"disabled""#);
    let write = update(to_disabled.as_bytes(), false);
    assert_eq!(write.contradicted(Seen::Success), None);
    assert_eq!(
        write.contradicted(Seen::Pending),
        Some(ReadFailure::UnacknowledgedPending)
    );
    assert!(is_applied(
        &write,
        200,
        &updated().replace(r#""status":"enabled""#, r#""status":"disabled""#)
    ));
    assert_eq!(
        write
            .answer(
                202,
                &pending(&operation(GRANT_UPDATE_KIND, 4, UPDATE_PLAN_TEXT))
            )
            .err(),
        Some(UNACKNOWLEDGED_PENDING)
    );
    for write in [
        create(CREATE_FILE, true),
        update(UPDATE_FILE, true),
        delete(true),
        binding_add(true),
        audience_add(true),
    ] {
        for seen in [Seen::Success, Seen::Pending, Seen::Other] {
            assert_eq!(write.contradicted(seen), None);
        }
    }
    // A failure after a contradicting status is that contradiction.
    assert_eq!(disable().failed(SHAPE, Seen::Pending), NEVER_PENDING);
    assert_eq!(disable().failed(SHAPE, Seen::Success), SHAPE);
    assert_eq!(
        create(CREATE_FILE, false).failed(SHAPE, Seen::Success),
        UNACKNOWLEDGED
    );
}

// Mutants: a body the service refuses classed as one it takes (a member
// missing, one more, a value it or the database refuses); its 2xx taken.
#[test]
fn a_success_to_a_body_the_service_refuses_is_a_contradiction() {
    let file = String::from_utf8(CREATE_FILE.to_vec()).unwrap();
    let long = "x".repeat(256);
    let many: Vec<String> = (0..=MAX_GRANT_LIST)
        .map(|n| format!("\"bnd_{n}\""))
        .collect();
    let many = format!("[{}]", many.join(","));
    for (from, to) in [
        (r#""name":"billing-delegate","#, ""),
        (r#""status":"enabled""#, r#""status":"enabled","x":1"#),
        (
            r#""name":"billing-delegate""#,
            r#""name":"billing delegate""#,
        ),
        (r#""name":"billing-delegate""#, r#""name":"""#),
        (r#""max_ttl":300"#, r#""max_ttl":301"#),
        (r#""max_ttl":300"#, r#""max_ttl":0"#),
        (r#""max_ttl":300"#, r#""max_ttl":3e2"#),
        (r#""max_ttl":300"#, r#""max_ttl":"300""#),
        (r#""valid_until":1798761600123456"#, r#""valid_until":1.5"#),
        (
            r#""scopes":["orders:read","orders:write"]"#,
            r#""scopes":["a b"]"#,
        ),
        (
            r#""default_scopes":["orders:\u0072ead"]"#,
            r#""default_scopes":[]"#,
        ),
        (
            r#""default_scopes":["orders:\u0072ead"]"#,
            r#""default_scopes":["x:y"]"#,
        ),
        (
            r#""resource_constraints":{"region":["eu"],"n":["100"],"limit":["1.5"]}"#,
            r#""resource_constraints":[]"#,
        ),
        (
            r#""resource_constraints":{"region":["eu"],"n":["100"],"limit":["1.5"]}"#,
            r#""resource_constraints":{"n":1e999}"#,
        ),
        // A number where a list of strings belongs.
        (
            r#""resource_constraints":{"region":["eu"],"n":["100"],"limit":["1.5"]}"#,
            r#""resource_constraints":{"n":1e2}"#,
        ),
        (
            r#""resource_constraints":{"region":["eu"],"n":["100"],"limit":["1.5"]}"#,
            r#""resource_constraints":{"region":["eu",1]}"#,
        ),
        (r#""mode":"delegation""#, r#""mode":"direct""#),
        (r#""mode":"delegation""#, r#""mode":"other""#),
        (
            r#""target_service_id":"svc_1""#,
            r#""target_service_id":null"#,
        ),
        (
            r#""actor_principal_id":"wld_1""#,
            &format!(r#""actor_principal_id":"{long}""#),
        ),
        (
            r#""activation_state":"not_required""#,
            r#""activation_state":"requires_reapproval""#,
        ),
        (r#""status":"enabled""#, r#""status":"paused""#),
        (r#"["bnd_9","bnd_1"]"#, "[]"),
        (r#"["bnd_9","bnd_1"]"#, r#"["bnd_9","bnd_9"]"#),
        (r#"["bnd_9","bnd_1"]"#, &many),
        (r#"["rsrv_2","rsrv_1"]"#, r#"["rsrv_2",""]"#),
    ] {
        let edited = file.replacen(from, to, 1);
        assert_ne!(edited, file, "{from}");
        for acknowledge_widening in [false, true] {
            let write = create(edited.as_bytes(), acknowledge_widening);
            assert!(write.sends_unaccepted_body(), "{edited}");
            assert!(!write.is_dormant_create());
            assert_eq!(
                refused_as(&write, 201, CREATED),
                Some(UNACCEPTED),
                "{edited}"
            );
            assert_eq!(
                write.contradicted(Seen::Success),
                Some(ReadFailure::UnacceptedBody)
            );
            assert_eq!(write.contradicted(Seen::Other), None);
        }
    }
    // An update: a create's member, a member missing, an impersonation's
    // activation state; the short disable's form with the flag.
    let file = String::from_utf8(UPDATE_FILE.to_vec()).unwrap();
    for (edited, acknowledge_widening) in [
        (
            file.replace(
                r#""name":"billing-2","#,
                r#""name":"billing-2","mode":"direct","#,
            ),
            true,
        ),
        (file.replace(r#""max_ttl":60,"#, ""), true),
        (
            file.replace(r#""not_required""#, r#""requires_reapproval""#),
            true,
        ),
        (r#"{"status":"disabled"}"#.to_owned(), true),
        (r#"{"status":"enabled"}"#.to_owned(), false),
    ] {
        let write = update(edited.as_bytes(), acknowledge_widening);
        assert!(write.sends_unaccepted_body(), "{edited}");
        assert!(!write.is_short_disable());
        assert_eq!(
            refused_as(&write, 200, &updated()),
            Some(UNACCEPTED),
            "{edited}"
        );
    }
}

// Mutants: a file the syntax check refuses, or one naming a member a flag
// gives, sent.
#[test]
fn a_body_the_check_refuses_builds_no_write() {
    for file in [
        &b"{"[..],
        b"[]",
        b"{\"a\":1,\"a\":2}",
        b"{\"a\":\"\\u0000\"}",
    ] {
        assert!(GrantWrite::create(value("ten_a"), file, false).is_err());
    }
    assert!(GrantWrite::create(value("ten_a"), br#"{"acknowledge_widening":true}"#, true).is_err());
    assert!(
        GrantWrite::update(
            value("ten_a"),
            value("grnt_1"),
            br#"{"status":"disabled","expected_revision":4}"#,
            revision("4"),
            false,
        )
        .is_err()
    );
}

fn parse(kind: &str, plan: &str) -> GrantPlan {
    GrantPlan::parse(kind, plan, "ten_a").unwrap()
}

fn parsed(object: &str) -> Value {
    json::parse(object.as_bytes()).unwrap()
}

// Mutants: an approve's object not compared with its plan (a member, a
// list as the service sorts it, its constraints as `jsonb` keeps them,
// the revision the approve leaves, a delete's grant member for member, an
// addition's other list and kept members); a planned grant at another
// revision than the operation's taken.
#[test]
fn an_approve_answer_is_the_plan_applied() {
    let create = parse(GRANT_CREATE_KIND, CREATE_PLAN_TEXT);
    assert!(create.is_applied(&parsed(CREATED), revision("0")));
    assert!(!create.is_applied(&parsed(CREATED), revision("1")));
    for edits in [
        vec![("grnt_1", "grnt_2")],
        vec![(r#""revision":1"#, r#""revision":2"#)],
        vec![(r#""limit":["1.5"]"#, r#""limit":["1.25"]"#)],
        vec![(r#""bnd_1","bnd_9""#, r#""bnd_9","bnd_1""#)],
        vec![(r#""rsrv_1","rsrv_2""#, r#""rsrv_1""#)],
        vec![("billing-delegate", "billing")],
        vec![(r#""svc_1""#, r#""svc_2""#)],
    ] {
        let object = grant("1", &edits);
        assert!(
            !create.is_applied(&parsed(&object), revision("0")),
            "{object}"
        );
    }

    let update = parse(GRANT_UPDATE_KIND, UPDATE_PLAN_TEXT);
    assert!(update.is_applied(&parsed(&updated()), revision("4")));
    assert!(!update.is_applied(&parsed(&updated()), revision("5")));
    for object in [
        updated().replace("billing-2", "billing-3"),
        updated().replace(r#"["100"]"#, r#"["100.5"]"#),
        updated().replace(r#""status":"enabled""#, r#""status":"disabled""#),
        updated().replace("grnt_1", "grnt_2"),
    ] {
        assert!(
            !update.is_applied(&parsed(&object), revision("4")),
            "{object}"
        );
    }

    let disabled = PLANNED.replace(r#""status":"enabled""#, r#""status":"disabled""#);
    let delete = parse(GRANT_DELETE_KIND, &delete_plan(&disabled));
    let deleted = grant("4", &[DISABLED]);
    assert!(delete.is_applied(&parsed(&deleted), revision("4")));
    assert!(!delete.is_applied(&parsed(&deleted), revision("3")));
    for object in [
        deleted.replace(r#""max_ttl":300"#, r#""max_ttl":299"#),
        deleted.replace(r#""n":["100"]"#, r#""n":["99"]"#),
        deleted.replace(r#""rsrv_1","#, ""),
        deleted.replace(r#""revision":4"#, r#""revision":4,"x":1"#),
    ] {
        assert!(
            !delete.is_applied(&parsed(&object), revision("4")),
            "{object}"
        );
    }

    let add = parse(GRANT_BINDING_ADD_KIND, &binding_add_plan(PLANNED, "wld_1"));
    let added = grant("5", &[(r#""bnd_1","bnd_9""#, r#""bnd_1","bnd_5","bnd_9""#)]);
    assert!(add.is_applied(&parsed(&added), revision("4")));
    assert!(!add.is_applied(&parsed(&added), revision("3")));
    for object in [
        grant("5", &[]),
        added.replace(r#""rsrv_1","#, ""),
        added.replace("billing-delegate", "billing"),
        added.replace(r#""revision":5"#, r#""revision":6"#),
    ] {
        assert!(!add.is_applied(&parsed(&object), revision("4")), "{object}");
    }
    let add = parse(
        GRANT_AUDIENCE_ADD_KIND,
        &audience_add_plan(PLANNED, "enabled"),
    );
    let added = grant(
        "5",
        &[(r#""rsrv_1","rsrv_2""#, r#""rsrv_1","rsrv_2","rsrv_3""#)],
    );
    assert!(add.is_applied(&parsed(&added), revision("4")));
    assert!(!add.is_applied(&parsed(&added.replace(r#""bnd_1","#, "")), revision("4")));
    // The planned grant at another revision than the operation's.
    let stale = parse(
        GRANT_AUDIENCE_ADD_KIND,
        &audience_add_plan(
            &PLANNED.replace(r#""revision":4"#, r#""revision":3"#),
            "enabled",
        ),
    );
    assert!(!stale.is_applied(&parsed(&added), revision("4")));
}
