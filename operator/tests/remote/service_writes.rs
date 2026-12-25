//! The service identity writes (`skyoauth_operator::remote::write_service`,
//! S10b-7) against `exchange`'s in-process TLS servers, one connection
//! each:
//!
//! - the instance read, then `POST /admin/v1/tenants/{tenant}/services`
//!   (a create) with the `--body` file as given,
//!   `PATCH /admin/v1/tenants/{tenant}/services/{service}` (an update) with
//!   the file and `"expected_revision":R` appended, the same `PATCH` (a
//!   disable) with `{"status":"disabled","expected_revision":R}`,
//!   `POST .../services/{service}/audiences` (an add) with
//!   `{"resource_server_id":S,"expected_revision":R}` and
//!   `DELETE .../services/{service}/audiences/{server}` (a removal) with
//!   `{"expected_revision":R}`, each with `Connection: close`, the
//!   connection ended with `close_notify`;
//! - the service the write applied, of the `--tenant`: a create's with the
//!   values sent (its constraints as a JSON value, its audiences sorted) at
//!   revision 1; an update's the `--service` at the next revision with the
//!   values sent; the short disable's disabled; an add's with the audience
//!   and its constraints rendered, a removal's without the audience;
//! - a 202, whole or failed after its status line, exit 5 of that
//!   contradiction: no service write is ever gated;
//! - a body the service refuses still sent, its 400 exit 1, any 2xx to it
//!   exit 5 of that contradiction;
//! - a body that leaves no room for the update that enables it never
//!   built, and the widest update it leaves room for sent whole;
//! - another instance sends no write; after the write was sent, an error
//!   of the catalogue is exit 1, `server_error` or a cut-off exit 5.
//!
//! The service's own identities (`tests/fixtures/admin_bodies.v1.json`,
//! `service` and `service_unrendered`) are the serializer's bytes; the
//! other answers are built here. Each test names, in a comment, the
//! mutants it kills.

use std::time::{Duration, Instant};

use skyoauth_operator::remote::{
    BodyError, Endpoint, ExpectedRevision, InstanceId, PathValue, ReadFailure, Remote, RemoteError,
    ServerName, ServiceVerb, ServiceWrite, Step, Waits, Written, write_service,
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

/// The tenant `ten_a`'s services.
const SERVICES: &str = "/admin/v1/tenants/ten_a/services";

/// A create's file of the `service` fixture: its constraints' members in
/// another order, a number in another form, its audiences unsorted.
const CREATE_FILE: &str = r#"{"name":"billing","max_scopes":["orders:read","orders:write"],"max_resource_constraints":{"region":["eu","us"],"n":100,"limit":15e-1},"resource_server_ids":["rsrv_2","rsrv_1"],"status":"enabled"}"#;

/// An update's file of the `service` fixture's values.
const UPDATE_FILE: &str = r#"{"name":"billing","max_scopes":["orders:read","orders:write"],"max_resource_constraints":{"limit":1.5,"n":100,"region":["eu","us"]},"status":"enabled"}"#;

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

fn id(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

/// The create of [`CREATE_FILE`] in `ten_a`: the `service` fixture.
fn create() -> ServiceWrite {
    ServiceWrite::create(id("ten_a"), CREATE_FILE.as_bytes()).unwrap()
}

/// The update of `svc_1` of `ten_a` at 1 to [`UPDATE_FILE`].
fn update() -> ServiceWrite {
    ServiceWrite::update(
        id("ten_a"),
        id("svc_1"),
        UPDATE_FILE.as_bytes(),
        revision("1"),
    )
    .unwrap()
}

/// The update of `svc_1` of `ten_a` at 3 that sends the short disable.
fn short() -> ServiceWrite {
    ServiceWrite::update(
        id("ten_a"),
        id("svc_1"),
        br#"{"status":"disabled"}"#,
        revision("3"),
    )
    .unwrap()
}

/// The disable of `svc_1` of `ten_a` at 3.
fn disable() -> ServiceWrite {
    ServiceWrite::disable(id("ten_a"), id("svc_1"), revision("3"))
}

/// The add of `rsrv_2` to `svc_1` of `ten_a` at 3.
fn add() -> ServiceWrite {
    ServiceWrite::audience(id("ten_a"), id("svc_1"), id("rsrv_2"), true, revision("3"))
}

/// The removal of `rsrv_3` from `svc_1` of `ten_a` at 3.
fn remove() -> ServiceWrite {
    ServiceWrite::audience(id("ten_a"), id("svc_1"), id("rsrv_3"), false, revision("3"))
}

struct Wrote {
    result: Result<Written, RemoteError>,
    steps: Vec<Step>,
    seen: Seen,
    host: String,
}

/// Runs `write` for [`INSTANCE`] against a server answering the instance
/// read of `served`, then `answer`. No error shows the endpoint, an
/// instance ID, the tenant, the service, an audience or a value sent.
fn write_to(write: &ServiceWrite, served: &str, answer: Vec<u8>) -> Wrote {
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
    let result = write_service(&remote, write, &mut |step| steps.push(step));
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
            "svc_1",
            "rsrv_",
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

fn write_answered(write: &ServiceWrite, answer: Vec<u8>) -> Wrote {
    write_to(write, INSTANCE, answer)
}

fn applied(object: &str) -> String {
    format!(r#"{{"result":"applied","object":{object}}}"#)
}

/// The `service` fixture at `revision`.
fn service_at(revision: u32) -> String {
    shared_body("service").replace(r#""revision":1"#, &format!(r#""revision":{revision}"#))
}

/// The `service` fixture as a create answers it (revision 1).
fn created() -> Vec<u8> {
    response("201 Created", &applied(&shared_body("service")))
}

/// Every write, with the status and object of its applied answer.
fn writes() -> [(ServiceWrite, &'static str, String); 6] {
    [
        (create(), "201 Created", shared_body("service")),
        (update(), "200 OK", service_at(2)),
        (short(), "200 OK", shared_body("service_unrendered")),
        (disable(), "200 OK", shared_body("service_unrendered")),
        (add(), "200 OK", service_at(4)),
        (remove(), "200 OK", shared_body("service_unrendered")),
    ]
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const NEVER_PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);

// Mutants: a create not a `POST` of the tenant's services, its body not the
// file as given; an update not a `PATCH` of its service with the file and
// the revision; a disable, or an update of the status `disabled` alone,
// not a `PATCH` with the status and revision alone; an add not a `POST` of
// the service's audiences with the resource server and the revision; a
// removal not a `DELETE` of the audience's path with the revision alone;
// the tenant or the service left out of the path; the write sent before
// the instance read, on another connection, or without
// `Connection: close`; no `close_notify` after the answer; the service's
// own answers not taken (a create's constraints compared as text, its
// audiences unsorted; a removal's or the short disable's `null`
// constraints refused).
#[test]
fn each_write_is_sent_after_the_instance_read_on_one_connection() {
    let one = format!("{SERVICES}/svc_1");
    let audiences = format!("{one}/audiences");
    let removed = format!("{audiences}/rsrv_3");
    let update_body = format!(
        "{},\"expected_revision\":1}}",
        &UPDATE_FILE[..UPDATE_FILE.len() - 1]
    );
    let short_body = r#"{"status":"disabled","expected_revision":3}"#;
    let targets = [
        (ServiceVerb::Create, "POST", SERVICES, CREATE_FILE, 201),
        (
            ServiceVerb::Update,
            "PATCH",
            one.as_str(),
            update_body.as_str(),
            200,
        ),
        (ServiceVerb::Update, "PATCH", one.as_str(), short_body, 200),
        (ServiceVerb::Disable, "PATCH", one.as_str(), short_body, 200),
        (
            ServiceVerb::AudienceAdd,
            "POST",
            audiences.as_str(),
            r#"{"resource_server_id":"rsrv_2","expected_revision":3}"#,
            200,
        ),
        (
            ServiceVerb::AudienceRemove,
            "DELETE",
            removed.as_str(),
            r#"{"expected_revision":3}"#,
            200,
        ),
    ];
    for ((write, status_line, object), (verb, method, target, body, status)) in
        writes().into_iter().zip(targets)
    {
        assert_eq!(write.verb(), verb);
        assert!(!write.sends_unaccepted_body());
        let wrote = write_answered(&write, response(status_line, &applied(&object)));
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
        assert_eq!(applied.members().len(), 8);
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

// Mutants: a create's answer of another tenant, name, status, scope order,
// constraints (a member more, a number of another value, `null`) or
// audiences, or at another revision, taken; an update's answer of another
// tenant, service or status, or at another revision, taken; a disable's
// answer enabled, of another service or at another revision taken; an
// add's answer without the audience, with its constraints `null`, or
// over 1,024 audiences taken; a removal's with the audience taken; a
// created answer's status code swapped with an update's; a member's shape
// not checked in an applied answer.
#[test]
fn an_answer_of_another_service_or_state_is_exit_5() {
    let first = shared_body("service");
    let at_2 = service_at(2);
    let at_4 = service_at(4);
    let unrendered = shared_body("service_unrendered");
    let answered = |status: &str, object: &str| response(status, &applied(object));
    let made = |from: &str, to: &str| answered("201 Created", &first.replace(from, to));
    let ok = |object: &str| answered("200 OK", object);
    let with_ids = |ids: &str| unrendered.replace(r#""resource_server_ids":[]"#, ids);
    // 1,026 audiences, strictly increasing byte-wise, `rsrv_2` last.
    let many: Vec<String> = (0..1025).map(|n| format!("\"rsrv_{n:04}\"")).collect();
    let crowded = at_4.replace(
        r#"["rsrv_1","rsrv_2"]"#,
        &format!(r#"[{},"rsrv_2"]"#, many.join(",")),
    );
    for (write, answer) in [
        (create(), ok(&first)),
        (create(), made(r#""enabled""#, r#""disabled""#)),
        (create(), made("billing", "billing2")),
        (
            create(),
            made(
                r#"["orders:read","orders:write"]"#,
                r#"["orders:write","orders:read"]"#,
            ),
        ),
        (create(), made(r#""n":100"#, r#""n":100.0"#)),
        (create(), made(r#""limit":1.5"#, r#""limit":1.25"#)),
        (
            create(),
            made(r#""limit":1.5,"#, r#""limit":1.5,"m":null,"#),
        ),
        (
            create(),
            made(r#"{"limit":1.5,"n":100,"region":["eu","us"]}"#, "null"),
        ),
        (create(), made(r#"["rsrv_1","rsrv_2"]"#, r#"["rsrv_1"]"#)),
        (create(), made(r#""revision":1"#, r#""revision":2"#)),
        (
            create(),
            made(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
        ),
        (
            create(),
            made(r#""max_scopes":["#, r#""max_scopes":["orders read","#),
        ),
        (update(), answered("201 Created", &at_2)),
        (update(), ok(&first)),
        (update(), ok(&at_2.replace("svc_1", "svc_2"))),
        (update(), ok(&at_2.replace("ten_a", "ten_b"))),
        (update(), ok(&at_2.replace(r#""enabled""#, r#""disabled""#))),
        (short(), ok(&at_4)),
        (disable(), ok(&at_4)),
        (
            disable(),
            ok(&unrendered.replace(r#""revision":4"#, r#""revision":3"#)),
        ),
        (disable(), ok(&unrendered.replace("svc_1", "svc_2"))),
        (disable(), answered("201 Created", &unrendered)),
        (add(), ok(&unrendered)),
        (add(), ok(&with_ids(r#""resource_server_ids":["rsrv_2"]"#))),
        (add(), ok(&at_2)),
        (add(), ok(&crowded)),
        (
            remove(),
            ok(&with_ids(r#""resource_server_ids":["rsrv_3"]"#)),
        ),
        (remove(), ok(&at_4.replace("svc_1", "svc_2"))),
    ] {
        let wrote = write_answered(&write, answer);
        assert_eq!(wrote.result.unwrap_err(), SHAPE, "{write:?}");
        assert_eq!(wrote.seen.requests.len(), 2);
    }
    // A number of the same value written otherwise is the one sent, as
    // are the constraints' members in another order; an update keeps the
    // audiences, whatever they are; a removal takes any number of them.
    for (write, answer) in [
        (create(), made(r#""limit":1.5"#, r#""limit":15e-1"#)),
        (update(), ok(&at_2.replace(r#"["rsrv_1","rsrv_2"]"#, "[]"))),
        (remove(), ok(&crowded)),
    ] {
        let wrote = write_answered(&write, answer);
        assert!(
            matches!(wrote.result, Ok(Written::Applied(_))),
            "{:?}",
            wrote.result
        );
    }
}

/// `template`, an object whose one `PAD` is the content of a string, with
/// `PAD` replaced by `x`s to make it `total` bytes long.
fn padded(template: &str, total: usize) -> String {
    template.replace("PAD", &"x".repeat(total - (template.len() - 3)))
}

// Mutants: the room left for the update that enables a service measured
// otherwise (the create's audiences counted, the widest revision not
// counted, the status `disabled` counted), so that a body that leaves it is
// refused, or one that does not is built; that rule applied to an update
// that enables; the widest update it leaves room for refused by the
// route's bound.
#[test]
fn a_body_leaves_room_for_the_update_that_enables_it() {
    let create_padded = r#"{"name":"billing","max_scopes":[],"max_resource_constraints":{"p":"PAD"},"resource_server_ids":[],"status":"enabled"}"#;
    let update_padded = r#"{"name":"billing","max_scopes":[],"max_resource_constraints":{"p":"PAD"},"status":"disabled"}"#;
    let cap = 65_536;
    // A create grows by 15 bytes into its widest update, a disabling
    // update by 39.
    assert!(ServiceWrite::create(id("ten_a"), padded(create_padded, cap - 15).as_bytes()).is_ok());
    assert_eq!(
        ServiceWrite::create(id("ten_a"), padded(create_padded, cap - 14).as_bytes()).err(),
        Some(BodyError::NoRoomToEnable(cap))
    );
    let fits = padded(update_padded, cap - 39);
    assert!(ServiceWrite::update(id("ten_a"), id("svc_1"), fits.as_bytes(), revision("1")).is_ok());
    // One byte shorter, so that its own body fits at the widest revision.
    let room = padded(update_padded, cap - 40);
    let crowded = padded(update_padded, cap - 38);
    assert_eq!(
        ServiceWrite::update(id("ten_a"), id("svc_1"), crowded.as_bytes(), revision("1")).err(),
        Some(BodyError::NoRoomToEnable(cap))
    );
    let enabling = crowded.replace(r#""disabled""#, r#""enabled""#);
    assert!(
        ServiceWrite::update(id("ten_a"), id("svc_1"), enabling.as_bytes(), revision("1")).is_ok()
    );
    // The widest update it leaves room for: sent whole, 65536 bytes.
    let widest = ServiceWrite::update(
        id("ten_a"),
        id("svc_1"),
        room.as_bytes(),
        revision("9223372036854775806"),
    )
    .unwrap();
    let constraints = &room[room.find(r#"{"p""#).unwrap()..room.find(r#","status""#).unwrap()];
    let object = shared_body("service_unrendered")
        .replace(r#"["orders:read","orders:write"]"#, "[]")
        .replace("null", constraints)
        .replace(r#""revision":4"#, r#""revision":9223372036854775807"#);
    let wrote = write_answered(&widest, response("200 OK", &applied(&object)));
    assert!(
        matches!(wrote.result, Ok(Written::Applied(_))),
        "{:?}",
        wrote.result
    );
    let sent = &wrote.seen.requests[1];
    let at = sent.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(sent.len() - at, cap);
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

// Mutants: a 202 to any service write, whole or failed after its status
// line, not taken for the contradiction (or taken as pending); a 2xx that
// fails after its status line taken for it; a cut-off before the status's
// digits taken for it.
#[test]
fn a_202_to_a_service_write_contradicts_the_service() {
    let queued = format!(
        r#"{{"result":"pending","operation":{}}}"#,
        shared_body("operation_binding_enable")
    );
    let cut_off = RemoteError::WriteFailed(ReadFailure::CutOff);
    for (write, status, object) in writes() {
        let wrote = write_answered(&write, response("202 Accepted", &queued));
        assert_eq!(wrote.result.unwrap_err(), NEVER_PENDING, "{write:?}");
        for answer in failed_after("202 Accepted", &queued) {
            let wrote = write_answered(&write, answer);
            assert_eq!(wrote.result.unwrap_err(), NEVER_PENDING, "{write:?}");
        }
        let [cut, _] = failed_after(status, &applied(&object));
        assert_eq!(write_answered(&write, cut).result.unwrap_err(), cut_off);
        let accepted = response("202 Accepted", &queued);
        for at in [9, 10, 11] {
            let wrote = write_answered(&write, accepted[..at].to_vec());
            assert_eq!(wrote.result.unwrap_err(), cut_off, "{at}");
        }
    }
}

// Mutants: a body the service refuses (a name with a space, an audience
// twice, constraints not an object, a member missing; an update sending
// audiences, an enable alone) not sent as given (or not sent); its 400
// not exit 1; a 2xx (success) to it, whole or failed after its status
// line, taken as applied, or as another failure; a body the service takes
// classed with it.
#[test]
fn a_success_to_a_body_the_service_refuses_is_exit_5() {
    let unaccepted = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);
    let refused = response("400 Bad Request", r#"{"error":"invalid_request"}"#);
    let creates = [
        CREATE_FILE.replace(r#""billing""#, r#""bill ing""#),
        CREATE_FILE.replace(r#"["rsrv_2","rsrv_1"]"#, r#"["rsrv_1","rsrv_1"]"#),
        CREATE_FILE.replace(r#"{"region":["eu","us"],"n":100,"limit":15e-1}"#, "[]"),
        CREATE_FILE.replace(r#","status":"enabled""#, ""),
    ];
    let updates = [
        UPDATE_FILE.replace(r#""status""#, r#""resource_server_ids":[],"status""#),
        r#"{"status":"enabled"}"#.to_owned(),
    ];
    let mut cases = Vec::new();
    for file in &creates {
        let write = ServiceWrite::create(id("ten_a"), file.as_bytes()).unwrap();
        cases.push((write, "201 Created", shared_body("service"), file.clone()));
    }
    for file in &updates {
        let write =
            ServiceWrite::update(id("ten_a"), id("svc_1"), file.as_bytes(), revision("1")).unwrap();
        let sent = format!("{},\"expected_revision\":1}}", &file[..file.len() - 1]);
        cases.push((write, "200 OK", service_at(2), sent));
    }
    for (write, status, object, body) in cases {
        assert!(write.sends_unaccepted_body(), "{body}");
        let wrote = write_answered(&write, refused.clone());
        assert_eq!(
            wrote.result.unwrap_err(),
            RemoteError::Refused("invalid_request")
        );
        assert!(wrote.seen.requests[1].ends_with(body.as_bytes()), "{body}");
        let answer = applied(&object);
        let mut answers = vec![response(status, &answer), response("202 Accepted", &answer)];
        answers.extend(failed_after(status, &answer));
        for answer in answers {
            let wrote = write_answered(&write, answer);
            assert_eq!(wrote.result.unwrap_err(), unaccepted, "{body}");
            assert!(unaccepted.is_unknown());
        }
    }
    for (write, _, _) in writes() {
        assert!(!write.sends_unaccepted_body(), "{write:?}");
    }
}

// Mutants: the 1-vs-5 mapping of a service write's answers inverted or
// merged (the service's `conflict`, `stale_revision`, `not_found` and
// `tenant_disabled` included); the write sent after an instance read of
// another instance.
#[test]
fn each_answer_to_a_service_write_has_its_exit() {
    let error = |status: &str, code: &str| response(status, &format!("{{\"error\":\"{code}\"}}"));
    for (write, _, _) in writes() {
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
                error("404 Not Found", "not_found"),
                RemoteError::Refused("not_found"),
            ),
            (
                error("400 Bad Request", "invalid_request"),
                RemoteError::Refused("invalid_request"),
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
        let wrote = write_to(&write, OTHER_INSTANCE, created());
        assert!(!wrote.result.unwrap_err().is_unknown());
        assert_eq!(wrote.seen.requests.len(), 1);
    }
}
