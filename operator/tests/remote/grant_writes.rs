//! The service grant writes (`skyoauth_operator::remote::write_grant`,
//! S10b-10) against `exchange`'s in-process TLS servers, one connection
//! each:
//!
//! - the instance read, then `POST /admin/v1/tenants/{tenant}/grants` (a
//!   create) with the `--body` file as given,
//!   `PATCH /admin/v1/tenants/{tenant}/grants/{grant}` (an update) with the
//!   file and `"expected_revision":R` appended, the same `PATCH` (a
//!   disable) with `{"status":"disabled","expected_revision":R}`,
//!   `DELETE .../grants/{grant}` (a delete) with `{"expected_revision":R}`,
//!   `POST .../grants/{grant}/bindings` and `.../audiences` (an addition)
//!   with the ID and the revision, and `DELETE` of the binding or the
//!   audience under the grant (a removal) with the revision; each gated
//!   write's body with `"acknowledge_widening":true` for the flag,
//!   `Connection: close`, the connection ended with `close_notify`;
//! - the grant the write applied, or (only with the flag) the pending
//!   operation of the write's kind;
//! - a 202 to a disable, a removal or a dormant impersonation grant's
//!   create, any 2xx to another create, a delete or an addition sent
//!   without the flag, whole or failed after its status line: exit 5 of
//!   that contradiction;
//! - a body the service refuses still sent, its 400 exit 1, any 2xx to it
//!   exit 5 of that contradiction;
//! - another instance sends no write; after the write was sent, an error of
//!   the catalogue is exit 1, `server_error` or a cut-off exit 5.
//!
//! The answers are built here, each a grant the service can store, but for
//! the pending create and the pending audience addition, the service's own
//! (`tests/fixtures/admin_bodies.v1.json`, `operation_service_grant_create`
//! and `operation_service_grant_audience_add`: their plans' stored rows
//! complete); a plan with those rows cut short, or of another tenant, is
//! never taken. Each test names, in a comment, the mutants it kills.

use std::time::{Duration, Instant};

use skyoauth_operator::remote::{
    Endpoint, ExpectedRevision, GRANT_AUDIENCE_ADD_KIND, GRANT_CREATE_KIND, GRANT_DELETE_KIND,
    GrantVerb, GrantWrite, InstanceId, PathValue, ReadFailure, Remote, RemoteError, ServerName,
    Step, Waits, Written, write_grant,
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

/// The tenant `ten_a`'s grants.
const GRANTS: &str = "/admin/v1/tenants/ten_a/grants";

/// A create's file: a delegation grant, its lists and its constraints'
/// members unsorted (the values of the shared pending create).
const CREATE_FILE: &str = r#"{"name":"billing-delegate","actor_principal_id":"wld_1","target_service_id":"svc_1","mode":"delegation","scopes":["orders:read","orders:write"],"default_scopes":["orders:read"],"resource_constraints":{"region":["eu"],"n":["100"],"limit":["1.5"]},"max_ttl":300,"valid_until":1798761600123456,"status":"enabled","activation_state":"not_required","allowed_binding_ids":["bnd_9","bnd_1"],"resource_server_ids":["rsrv_2","rsrv_1"]}"#;

/// The grant [`CREATE_FILE`] creates, as the service answers it (the
/// shared fixture's `grant`): its lists sorted.
const CREATED: &str = r#"{"id":"grnt_1","tenant_id":"ten_a","name":"billing-delegate","actor_principal_id":"wld_1","target_service_id":"svc_1","mode":"delegation","scopes":["orders:read","orders:write"],"default_scopes":["orders:read"],"resource_constraints":{"limit":["1.5"],"n":["100"],"region":["eu"]},"max_ttl":300,"valid_until":1798761600123456,"status":"enabled","activation_state":"not_required","allowed_binding_ids":["bnd_1","bnd_9"],"resource_server_ids":["rsrv_1","rsrv_2"],"revision":1}"#;

/// The create of a dormant impersonation grant.
const DORMANT_FILE: &str = r#"{"name":"billing-as-wld","actor_principal_id":"wld_1","target_service_id":"svc_1","mode":"impersonation","scopes":["orders:read","orders:write"],"default_scopes":["orders:read"],"resource_constraints":{},"max_ttl":300,"valid_until":null,"status":"disabled","activation_state":"requires_reapproval","allowed_binding_ids":["bnd_1","bnd_9"],"resource_server_ids":["rsrv_1"]}"#;

/// The grant [`DORMANT_FILE`] creates (the shared fixture's
/// `grant_dormant`).
const DORMANT: &str = r#"{"id":"grnt_3","tenant_id":"ten_a","name":"billing-as-wld","actor_principal_id":"wld_1","target_service_id":"svc_1","mode":"impersonation","scopes":["orders:read","orders:write"],"default_scopes":["orders:read"],"resource_constraints":{},"max_ttl":300,"valid_until":null,"status":"disabled","activation_state":"requires_reapproval","allowed_binding_ids":["bnd_1","bnd_9"],"resource_server_ids":["rsrv_1"],"revision":1}"#;

/// An update's file: the full replace of `grnt_1`, enabled.
const UPDATE_FILE: &str = r#"{"name":"billing-2","scopes":["orders:read"],"default_scopes":null,"resource_constraints":{"n":["100"]},"max_ttl":60,"valid_until":null,"status":"enabled","activation_state":"not_required"}"#;

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

fn id(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn create(file: &str, acknowledge_widening: bool) -> GrantWrite {
    GrantWrite::create(id("ten_a"), file.as_bytes(), acknowledge_widening).unwrap()
}

/// The update of `grnt_1` of `ten_a` at 4 to [`UPDATE_FILE`].
fn update(acknowledge_widening: bool) -> GrantWrite {
    GrantWrite::update(
        id("ten_a"),
        id("grnt_1"),
        UPDATE_FILE.as_bytes(),
        revision("4"),
        acknowledge_widening,
    )
    .unwrap()
}

fn disable() -> GrantWrite {
    GrantWrite::disable(id("ten_a"), id("grnt_1"), revision("4"))
}

fn delete(acknowledge_widening: bool) -> GrantWrite {
    GrantWrite::delete(
        id("ten_a"),
        id("grnt_1"),
        revision("4"),
        acknowledge_widening,
    )
}

/// The addition of `bnd_5` to `grnt_1` at 4.
fn binding_add(acknowledge_widening: bool) -> GrantWrite {
    GrantWrite::binding_add(
        id("ten_a"),
        id("grnt_1"),
        id("bnd_5"),
        revision("4"),
        acknowledge_widening,
    )
}

/// The addition of `rsrv_3` to `grnt_1`'s audiences at 4.
fn audience_add(acknowledge_widening: bool) -> GrantWrite {
    GrantWrite::audience_add(
        id("ten_a"),
        id("grnt_1"),
        id("rsrv_3"),
        revision("4"),
        acknowledge_widening,
    )
}

/// [`CREATED`] at `revision`, each of `edits` (from, to) applied.
fn grant(revision: u32, edits: &[(&str, &str)]) -> String {
    let mut text = CREATED.replace(r#""revision":1"#, &format!(r#""revision":{revision}"#));
    for (from, to) in edits {
        text = text.replace(from, to);
    }
    text
}

const DISABLED: (&str, &str) = (r#""status":"enabled""#, r#""status":"disabled""#);

fn applied(object: &str) -> String {
    format!(r#"{{"result":"applied","object":{object}}}"#)
}

/// A pending operation of `ten_a` of `kind` at `expected_revision`, its
/// plan `plan` (no control character).
fn operation(kind: &str, expected_revision: u32, plan: &str) -> String {
    let plan = plan.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "{{\"result\":\"pending\",\"operation\":{{\"id\":\"op_1\",\"tenant_id\":\"ten_a\",\
         \"actor_id\":\"adm_1\",\"kind\":\"{kind}\",\
         \"request_digest\":\"KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI\",\
         \"expected_revision\":{expected_revision},\"expires_at\":1790086400123456,\
         \"plan\":\"{plan}\",\"outcome\":\"pending\",\"revision\":1}}}}"
    )
}

/// The plan of the shared fixture's operation `name`, its canonical text.
fn shared_plan(name: &str) -> String {
    let operation: serde_json::Value = serde_json::from_str(&shared_body(name)).unwrap();
    operation["plan"].as_str().unwrap().to_owned()
}

/// `grnt_1` at revision 4 as a plan holds it (the shared pending audience
/// addition's).
const PLANNED: &str = r#"{"activation_state":"not_required","actor_principal_id":"wld_1","allowed_binding_ids":["bnd_1","bnd_9"],"default_scopes":["orders:read"],"id":"grnt_1","max_ttl":300,"mode":"delegation","name":"billing-delegate","resource_constraints":"{\"limit\":[\"1.5\"],\"n\":[\"100\"],\"region\":[\"eu\"]}","resource_server_ids":["rsrv_1","rsrv_2"],"revision":4,"scopes":["orders:read","orders:write"],"status":"enabled","target_service_id":"svc_1","tenant_id":"ten_a","valid_until":1798761600123456}"#;

/// The plan of the pending delete of `grnt_1` at 4 (disabled, as the
/// service deletes only a disabled grant).
fn delete_plan() -> String {
    let planned = PLANNED.replace(DISABLED.0, DISABLED.1);
    format!(r#"{{"grant":{planned},"grant_id":"grnt_1","requester_credential_id":"crd_1"}}"#)
}

/// A create's plan with its stored rows cut to their ids and revisions:
/// one the service never writes and cannot approve.
fn abbreviated_create_plan() -> String {
    let plan: serde_json::Value =
        serde_json::from_str(&shared_plan("operation_service_grant_create")).unwrap();
    let mut plan = plan.as_object().unwrap().clone();
    for list in ["bindings", "resource_servers"] {
        let cut: Vec<serde_json::Value> = plan[list]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| serde_json::json!({"id": row["id"], "revision": row["revision"]}))
            .collect();
        plan.insert(list.to_owned(), serde_json::Value::Array(cut));
    }
    serde_json::Value::Object(plan).to_string()
}

struct Wrote {
    result: Result<Written, RemoteError>,
    steps: Vec<Step>,
    seen: Seen,
    host: String,
}

/// Runs `write` for [`INSTANCE`] against a server answering the instance
/// read of `served`, then `answer`. No error shows the endpoint, an
/// instance ID, the tenant, the grant or a value sent.
fn write_to(write: &GrantWrite, served: &str, answer: Vec<u8>) -> Wrote {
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
    let result = write_grant(&remote, write, &mut |step| steps.push(step));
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
            "grnt_",
            "bnd_",
            "rsrv_",
            "wld_",
            "billing",
            "orders",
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

fn write_answered(write: &GrantWrite, answer: Vec<u8>) -> Wrote {
    write_to(write, INSTANCE, answer)
}

/// Every write that the service applies, with its verb, method, target,
/// body sent, and the status and object of its applied answer.
fn applied_writes() -> Vec<(
    GrantWrite,
    GrantVerb,
    &'static str,
    String,
    String,
    u16,
    String,
)> {
    let one = format!("{GRANTS}/grnt_1");
    let open = |file: &str| file[..file.len() - 1].to_owned();
    let acknowledged = "\"acknowledge_widening\":true";
    vec![
        (
            create(CREATE_FILE, true),
            GrantVerb::Create,
            "POST",
            GRANTS.to_owned(),
            format!("{},{acknowledged}}}", open(CREATE_FILE)),
            201,
            CREATED.to_owned(),
        ),
        (
            create(DORMANT_FILE, false),
            GrantVerb::Create,
            "POST",
            GRANTS.to_owned(),
            DORMANT_FILE.to_owned(),
            201,
            DORMANT.to_owned(),
        ),
        (
            update(true),
            GrantVerb::Update,
            "PATCH",
            one.clone(),
            format!(
                "{},\"expected_revision\":4,{acknowledged}}}",
                open(UPDATE_FILE)
            ),
            200,
            grant(
                5,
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
            ),
        ),
        (
            disable(),
            GrantVerb::Disable,
            "PATCH",
            one.clone(),
            r#"{"status":"disabled","expected_revision":4}"#.to_owned(),
            200,
            grant(5, &[DISABLED]),
        ),
        (
            delete(true),
            GrantVerb::Delete,
            "DELETE",
            one.clone(),
            format!("{{\"expected_revision\":4,{acknowledged}}}"),
            200,
            grant(4, &[DISABLED]),
        ),
        (
            binding_add(true),
            GrantVerb::BindingAdd,
            "POST",
            format!("{one}/bindings"),
            format!("{{\"binding_id\":\"bnd_5\",\"expected_revision\":4,{acknowledged}}}"),
            200,
            grant(
                5,
                &[(r#"["bnd_1","bnd_9"]"#, r#"["bnd_1","bnd_5","bnd_9"]"#)],
            ),
        ),
        (
            GrantWrite::binding_remove(id("ten_a"), id("grnt_1"), id("bnd_9"), revision("4")),
            GrantVerb::BindingRemove,
            "DELETE",
            format!("{one}/bindings/bnd_9"),
            r#"{"expected_revision":4}"#.to_owned(),
            200,
            grant(5, &[(r#"["bnd_1","bnd_9"]"#, r#"["bnd_1"]"#)]),
        ),
        (
            audience_add(true),
            GrantVerb::AudienceAdd,
            "POST",
            format!("{one}/audiences"),
            format!("{{\"resource_server_id\":\"rsrv_3\",\"expected_revision\":4,{acknowledged}}}"),
            200,
            grant(
                5,
                &[(r#"["rsrv_1","rsrv_2"]"#, r#"["rsrv_1","rsrv_2","rsrv_3"]"#)],
            ),
        ),
        (
            GrantWrite::audience_remove(id("ten_a"), id("grnt_1"), id("rsrv_2"), revision("4")),
            GrantVerb::AudienceRemove,
            "DELETE",
            format!("{one}/audiences/rsrv_2"),
            r#"{"expected_revision":4}"#.to_owned(),
            200,
            grant(5, &[(r#"["rsrv_1","rsrv_2"]"#, r#"["rsrv_1"]"#)]),
        ),
    ]
}

fn status_line(status: u16) -> &'static str {
    match status {
        200 => "200 OK",
        201 => "201 Created",
        _ => "202 Accepted",
    }
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);

// Mutants: a create not a `POST` of the tenant's grants, its body not the
// file as given with the acknowledgement; an update not a `PATCH` of its
// grant with the file, the revision and the acknowledgement; a disable not
// a `PATCH` with the status and revision alone; a delete not a `DELETE` of
// the revision and the acknowledgement; an addition not a `POST` of its
// list with the ID, the revision and the acknowledgement; a removal not a
// `DELETE` of its ID under its list with the revision alone; the tenant,
// the grant or the ID left out of the path, or one list's path given to
// the other; the write sent before the instance read, on another
// connection, or without `Connection: close`; no `close_notify` after the
// answer; an applied answer of the write's grant refused.
#[test]
fn each_write_is_sent_after_the_instance_read_on_one_connection() {
    for (write, verb, method, target, body, status, object) in applied_writes() {
        assert_eq!(write.verb(), verb);
        assert!(!write.sends_unaccepted_body());
        let wrote = write_answered(&write, response(status_line(status), &applied(&object)));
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
        let Ok(Written::Applied(applied)) = wrote.result else {
            panic!("{body}: not applied");
        };
        assert_eq!(applied.members().len(), 16);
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

// Mutants: an applied answer of another tenant, grant or revision taken; a
// create's answer of another name or list taken; an addition's without
// its ID or a removal's with it taken; a pending answer to a write sent
// with the flag refused, or one of another kind, revision or plan taken;
// the service's own pending create or audience addition refused, or either
// with its stored rows cut short or of another tenant taken.
#[test]
fn an_answer_is_the_grant_or_the_operation_of_the_write() {
    for (write, verb, _, _, _, status, object) in applied_writes() {
        let mut others = vec![
            object.replace(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
            object.replace(r#""revision":"#, r#""revision":1"#),
        ];
        // A create's id is the service's own.
        if verb != GrantVerb::Create {
            others.push(object.replace(r#""id":"grnt_1""#, r#""id":"grnt_7""#));
        }
        for other in others {
            let wrote = write_answered(&write, response(status_line(status), &applied(&other)));
            assert_eq!(wrote.result.unwrap_err(), SHAPE, "{other}");
            assert_eq!(wrote.seen.requests.len(), 2);
        }
    }
    for (write, other) in [
        (
            create(CREATE_FILE, true),
            CREATED.replace("billing-delegate", "billing-delegatf"),
        ),
        (
            create(CREATE_FILE, true),
            CREATED.replace(r#"["bnd_1","bnd_9"]"#, r#"["bnd_1"]"#),
        ),
        (binding_add(true), grant(5, &[])),
        (
            GrantWrite::binding_remove(id("ten_a"), id("grnt_1"), id("bnd_9"), revision("4")),
            grant(5, &[]),
        ),
        (audience_add(true), grant(5, &[])),
    ] {
        let status = if write.verb() == GrantVerb::Create {
            "201 Created"
        } else {
            "200 OK"
        };
        let wrote = write_answered(&write, response(status, &applied(&other)));
        assert_eq!(wrote.result.unwrap_err(), SHAPE, "{other}");
    }
    // The service's own pending create and audience addition, byte for
    // byte, are the writes'.
    for (write, name) in [
        (create(CREATE_FILE, true), "operation_service_grant_create"),
        (audience_add(true), "operation_service_grant_audience_add"),
    ] {
        let shared = format!(
            r#"{{"result":"pending","operation":{}}}"#,
            shared_body(name)
        );
        let wrote = write_answered(&write, response("202 Accepted", &shared));
        assert!(
            matches!(wrote.result, Ok(Written::Pending(_))),
            "{name}: {:?}",
            wrote.result
        );
    }
    // Each plan with a value of another write.
    let create_plan = shared_plan("operation_service_grant_create");
    let audience_plan = shared_plan("operation_service_grant_audience_add");
    for (write, kind, expected, plan, (from, to)) in [
        (
            create(CREATE_FILE, true),
            GRANT_CREATE_KIND,
            0,
            create_plan.clone(),
            ("billing-delegate", "billing-delegatf"),
        ),
        (
            delete(true),
            GRANT_DELETE_KIND,
            4,
            delete_plan(),
            (r#""revision":4"#, r#""revision":3"#),
        ),
        (
            audience_add(true),
            GRANT_AUDIENCE_ADD_KIND,
            4,
            audience_plan.clone(),
            (
                r#""resource_server_id":"rsrv_3"}"#,
                r#""resource_server_id":"rsrv_4"}"#,
            ),
        ),
    ] {
        let plan = plan.as_str();
        let wrote = write_answered(
            &write,
            response("202 Accepted", &operation(kind, expected, plan)),
        );
        assert!(
            matches!(wrote.result, Ok(Written::Pending(_))),
            "{kind}: {:?}",
            wrote.result
        );
        for answer in [
            operation(kind, expected + 1, plan),
            operation(
                GRANT_DELETE_KIND.replace("delete", "x").as_str(),
                expected,
                plan,
            ),
            operation(kind, expected, &plan.replace(from, to)),
        ] {
            let wrote = write_answered(&write, response("202 Accepted", &answer));
            assert_eq!(wrote.result.unwrap_err(), SHAPE, "{answer}");
        }
    }
    for (write, kind, expected, plan) in [
        (
            create(CREATE_FILE, true),
            GRANT_CREATE_KIND,
            0,
            abbreviated_create_plan(),
        ),
        (
            create(CREATE_FILE, true),
            GRANT_CREATE_KIND,
            0,
            create_plan.replace(r#""kind":"service""#, r#""kind":"workload""#),
        ),
        (
            create(CREATE_FILE, true),
            GRANT_CREATE_KIND,
            0,
            create_plan.replacen(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#, 1),
        ),
        (
            audience_add(true),
            GRANT_AUDIENCE_ADD_KIND,
            4,
            audience_plan.replace(
                r#""status":"enabled","tenant_id":"ten_a"}"#,
                r#""status":"disabled","tenant_id":"ten_a"}"#,
            ),
        ),
    ] {
        let answer = operation(kind, expected, &plan);
        let wrote = write_answered(&write, response("202 Accepted", &answer));
        assert_eq!(wrote.result.unwrap_err(), SHAPE, "{answer}");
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

// Mutants: a 2xx to a create, a delete or an addition sent without the
// flag, or a 202 to an update sent without it, taken (whole or failed after
// its status line); a 202 to a disable, a removal or a dormant
// impersonation grant's create taken; a cut-off before the status's digits
// taken for a contradiction.
#[test]
fn a_status_the_service_never_answers_contradicts_it() {
    let unacknowledged = RemoteError::WriteFailed(ReadFailure::Unacknowledged);
    let never_pending = RemoteError::WriteFailed(ReadFailure::NeverPending);
    let cut_off = RemoteError::WriteFailed(ReadFailure::CutOff);
    let object = grant(4, &[DISABLED]);
    let queued = operation(GRANT_DELETE_KIND, 4, &delete_plan());
    for (write, status, answer, outcome) in [
        (
            create(CREATE_FILE, false),
            "201 Created",
            applied(CREATED),
            unacknowledged,
        ),
        (delete(false), "200 OK", applied(&object), unacknowledged),
        (
            binding_add(false),
            "200 OK",
            applied(&object),
            unacknowledged,
        ),
        (
            audience_add(false),
            "202 Accepted",
            queued.clone(),
            unacknowledged,
        ),
        (
            update(false),
            "202 Accepted",
            queued.clone(),
            unacknowledged,
        ),
        (disable(), "202 Accepted", queued.clone(), never_pending),
        (
            GrantWrite::audience_remove(id("ten_a"), id("grnt_1"), id("rsrv_2"), revision("4")),
            "202 Accepted",
            queued.clone(),
            never_pending,
        ),
        (
            create(DORMANT_FILE, true),
            "202 Accepted",
            queued.clone(),
            never_pending,
        ),
    ] {
        let wrote = write_answered(&write, response(status, &answer));
        assert_eq!(wrote.result.unwrap_err(), outcome, "{status}");
        for cut in failed_after(status, &answer) {
            let wrote = write_answered(&write, cut);
            assert_eq!(wrote.result.unwrap_err(), outcome, "{status}");
        }
        // Cut before the status's first digit, nothing is contradicted; cut
        // after it, a `2` contradicts a write the service refuses whatever
        // its 2xx, and only the whole `202` one it never queues.
        let whole = response(status, &answer);
        for at in [9, 10, 11] {
            let wrote = write_answered(&write, whole[..at].to_vec());
            let expected = if at > 9 && outcome == unacknowledged {
                outcome
            } else {
                cut_off
            };
            assert_eq!(wrote.result.unwrap_err(), expected, "{at}");
        }
    }
}

// Mutants: a body the service refuses (a name with a space, a mode it does
// not know, an enabled impersonation grant, no binding, a member more) not
// sent as given (or not sent); its 400 not exit 1; a 2xx to it, whole or
// failed after its status line, taken as applied, or as another failure.
#[test]
fn a_success_to_a_body_the_service_refuses_is_exit_5() {
    let unaccepted = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);
    let refused = response("400 Bad Request", r#"{"error":"invalid_request"}"#);
    for file in [
        CREATE_FILE.replace("billing-delegate", "billing delegate"),
        CREATE_FILE.replace("delegation", "delegate"),
        DORMANT_FILE.replace(r#""status":"disabled""#, r#""status":"enabled""#),
        CREATE_FILE.replace(r#"["bnd_9","bnd_1"]"#, "[]"),
        CREATE_FILE.replace(r#""status":"enabled""#, r#""status":"enabled","x":1"#),
    ] {
        let write = create(&file, true);
        assert!(write.sends_unaccepted_body(), "{file}");
        let wrote = write_answered(&write, refused.clone());
        assert_eq!(
            wrote.result.unwrap_err(),
            RemoteError::Refused("invalid_request")
        );
        let sent = format!(
            "{},\"acknowledge_widening\":true}}",
            &file[..file.len() - 1]
        );
        assert!(wrote.seen.requests[1].ends_with(sent.as_bytes()), "{file}");
        let answer = applied(CREATED);
        let mut answers = vec![
            response("201 Created", &answer),
            response("202 Accepted", &answer),
        ];
        answers.extend(failed_after("201 Created", &answer));
        for answer in answers {
            let wrote = write_answered(&write, answer);
            assert_eq!(wrote.result.unwrap_err(), unaccepted, "{file}");
            assert!(unaccepted.is_unknown());
        }
    }
}

// Mutants: the 1-vs-5 mapping of a grant write's answers inverted or merged
// (the service's `conflict`, `stale_revision`, `not_found`,
// `tenant_disabled` and `widening_not_acknowledged` included); the write
// sent after an instance read of another instance.
#[test]
fn each_answer_to_a_grant_write_has_its_exit() {
    let error = |status: &str, code: &str| response(status, &format!("{{\"error\":\"{code}\"}}"));
    for (write, _, _, _, _, status, object) in applied_writes() {
        for (answer, outcome) in [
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
                error("422 Unprocessable Entity", "widening_not_acknowledged"),
                RemoteError::Refused("widening_not_acknowledged"),
            ),
            (
                error("404 Not Found", "not_found"),
                RemoteError::Refused("not_found"),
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
        let answer = response(status_line(status), &applied(&object));
        let wrote = write_to(&write, OTHER_INSTANCE, answer);
        assert!(!wrote.result.unwrap_err().is_unknown());
        assert_eq!(wrote.seen.requests.len(), 1);
    }
}
