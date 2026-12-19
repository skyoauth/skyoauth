//! The trust source writes (`skyoauth_operator::remote::write_source`, S9b
//! PR 1b-b) against `exchange`'s in-process TLS servers, one connection
//! each:
//!
//! - a create, an update and a disable: the instance read, then the write
//!   (`POST` or `PATCH`, its exact body: the `--body` file as given, the
//!   flags' members appended; the disable's exactly
//!   `{"status":"disabled","expected_revision":N}`) with `Connection:
//!   close`, the connection ended with `close_notify`;
//! - the service's own trust source (`tests/fixtures/admin_bodies.v1.json`)
//!   is the applied `object`, and its tenant operation, a pending
//!   `operation`: a 202 is pending, never applied;
//! - another instance, or a `Connection: close` on the instance read, sends
//!   no write; too little time left for the write sends nothing;
//! - after the write was sent, an error of the catalogue is exit 1
//!   (`auth_unavailable` with `Retry-After: 1` included), `server_error`,
//!   another `auth_unavailable`, a wrong status for the write, a cut-off or
//!   no answer within the idle wait exit 5;
//! - without `--acknowledge-widening`, any 2xx to a create or to an update
//!   to `enabled` and the 202 to another update or a disable, whole or cut
//!   off after it, contradict the service: exit 5 of their own failure;
//!   the service's complete update body to `disabled` is applied;
//! - an applied source holds the `name` sent, escapes decoded, and a
//!   pending create's plan the `name`, `kind`, `exact_issuer` and `status`
//!   sent (the service's plan of a complete body);
//! - an update whose `proof_bounds` nests 100 objects deep is sent as its
//!   file holds it.
//!
//! Each test names, in a comment, the mutants it kills.

use std::time::{Duration, Instant};

use skyoauth_operator::remote::{
    Endpoint, ExpectedRevision, InstanceId, NotSent, Object, PathValue, ReadFailure, Remote,
    RemoteError, ServerName, SourceWrite, Step, Waits, Written, recomputed_digest, write_source,
};

use super::{
    exchange::{
        INSTANCE, OTHER_INSTANCE, Reply, Script, Seen, Server, TEST_WAIT, client, fixture,
        good_server, identity, kept_identity, response,
    },
    reads::shared_body,
};

/// Waits with room for the write: its idle wait under the time left.
const WAITS: Waits = Waits {
    total: TEST_WAIT,
    idle: Duration::from_secs(5),
};

/// The `--body` file of the writes, a synthetic one (the service refuses a
/// body of only a `name`, 400: its own answer), for the escapes it holds:
/// whitespace after it, which the appended members replace. Its `name`,
/// escaped, has no whitespace or control character (as the service's
/// table requires); an applied answer ([`source`]) holds it decoded.
const FILE: &[u8] = b"{\"name\":\"jwks-\\u00e9-\\\"q\\\"-\\\\\"} \n";

/// [`FILE`]'s member, as sent.
const NAMED: &str = r#"{"name":"jwks-\u00e9-\"q\"-\\""#;

/// The service's complete update body (`update_value`,
/// `service/src/admin_http/sources.rs`), its `expected_revision` left to
/// the write: a disable-only update of [`DISABLED`].
const UPDATE_FILE: &str = r#"{"name":"issuer","exact_issuer":"https://issuer.example","discovery_url":"https://issuer.example/.well-known/openid-configuration","token_review_endpoint":null,"ca_bundle_ref":null,"ca_fingerprint":null,"reviewer_credential_ref":null,"review_timeout_ms":null,"audiences":["https://identity.example.com"],"algorithms":["RS256"],"proof_bounds":{"skew":1.5},"assertion_profile":"on_demand_jwt","stale_revocation_acknowledged":null,"replay_mode":"single_use","status":"disabled"}"#;

/// The source [`UPDATE_FILE`] applied at revision 3 writes: its members,
/// `tsrc_1` of `ten_a`, an `oidc_discovery` source at revision 4.
const DISABLED: &str = r#"{"id":"tsrc_1","tenant_id":"ten_a","name":"issuer","kind":"oidc_discovery","exact_issuer":"https://issuer.example","discovery_url":"https://issuer.example/.well-known/openid-configuration","jwks_keyset_id":null,"cluster_id":null,"token_review_endpoint":null,"ca_bundle_ref":null,"ca_fingerprint":null,"reviewer_credential_ref":null,"review_timeout_ms":null,"audiences":["https://identity.example.com"],"algorithms":["RS256"],"proof_bounds":{"skew":1.5},"assertion_profile":"on_demand_jwt","stale_revocation_acknowledged":null,"replay_mode":"single_use","status":"disabled","revision":4}"#;

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

fn create(acknowledge_widening: bool) -> SourceWrite {
    SourceWrite::create(value("ten_a"), FILE, acknowledge_widening).unwrap()
}

/// An update at `expected_revision`.
fn update_at(expected_revision: &str, acknowledge_widening: bool) -> SourceWrite {
    SourceWrite::update(
        value("ten_a"),
        value("tsrc_1"),
        FILE,
        revision(expected_revision),
        acknowledge_widening,
    )
    .unwrap()
}

/// An update at revision 3, which the service's source (revision 4)
/// answers when applied.
fn update(acknowledge_widening: bool) -> SourceWrite {
    update_at("3", acknowledge_widening)
}

/// A disable at revision 3, as [`update`].
fn disable() -> SourceWrite {
    SourceWrite::disable(value("ten_a"), value("tsrc_1"), revision("3"))
}

/// The service's trust source (`tsrc_1` of `ten_a`, disabled, revision
/// 4), an update's or a disable's at 3, its `name` [`FILE`]'s, decoded.
fn source() -> String {
    let source = shared_body("trust_source");
    let name = r#""name":"jwks é\t\"q\"""#;
    assert!(source.contains(name));
    source.replace(name, r#""name":"jwks-é-\"q\"-\\""#)
}

/// [`source`] as a create writes it: revision 1.
fn created() -> String {
    let source = source();
    assert!(source.ends_with(r#","revision":4}"#));
    source.replace(r#","revision":4}"#, r#","revision":1}"#)
}

/// A complete create body (as `create_value`,
/// `service/src/admin_http/sources.rs`), of an `uploaded_jwks` source: its
/// `name` [`FILE`]'s, its strings escaped otherwise than the service
/// writes them.
const CREATE_FILE: &str = r#"{"name":"jwks-\u00e9-\"q\"-\\","kind":"uploaded_jwks","exact_issuer":"https:\/\/issuer.example\/a","discovery_url":null,"jwks_keyset_id":"tks_1","token_review_endpoint":null,"ca_bundle_ref":null,"ca_fingerprint":null,"reviewer_credential_ref":null,"review_timeout_ms":null,"audiences":["aud_a"],"algorithms":null,"proof_bounds":{"max_age_s":60},"assertion_profile":"reusable_jwt","stale_revocation_acknowledged":null,"replay_mode":"single_use","status":"en\u0061bled"}"#;

/// The plan of a pending create of [`CREATE_FILE`] as the service renders
/// it (`CreateSourcePlan::to_plan`, `service/src/operation/source_plan.rs`,
/// in its canonical text): every member of the new source `tsrc_1`, its
/// `name` [`FILE`]'s, decoded.
const CREATE_PLAN: &str = r#"{"algorithms":null,"assertion_profile":"reusable_jwt","audiences":["aud_a"],"ca_bundle_ref":null,"ca_fingerprint":null,"cluster_id":null,"discovery_url":null,"exact_issuer":"https://issuer.example/a","id":"tsrc_1","jwks_keyset_id":"tks_1","kind":"uploaded_jwks","name":"jwks-é-\"q\"-\\","proof_bounds":"{\"max_age_s\":60}","replay_mode":"single_use","requester_credential_id":"crd_1","review_timeout_ms":null,"reviewer_credential_ref":null,"stale_revocation_acknowledged":null,"status":"enabled","tenant_id":"ten_a","token_review_endpoint":null}"#;

/// The service's pending `trust_source_update` of `ten_a` (expected
/// revision 7: [`update_at`] 7's), or, for `trust_source_create`, as the
/// service inserts a create's: expected revision 0, its plan
/// [`CREATE_PLAN`], its digest recomputed.
fn operation(kind: &str) -> String {
    if kind == "trust_source_update" {
        return shared_body("operation_tenant");
    }
    planned(kind, CREATE_PLAN)
}

/// The operation of [`operation`] of `kind` at expected revision 0, its
/// plan `plan`, its digest recomputed.
fn planned(kind: &str, plan: &str) -> String {
    let update = shared_body("operation_tenant");
    let start = update.find(r#""plan":""#).unwrap() + r#""plan":""#.len();
    let end = update.find(r#"","outcome":"#).unwrap();
    let quoted = plan.replace('\\', r"\\").replace('"', r#"\""#);
    let other = format!("{}{quoted}{}", &update[..start], &update[end..])
        .replace("trust_source_update", kind)
        .replace(r#""expected_revision":7,"#, r#""expected_revision":0,"#);
    let read = Object::operation(
        other.as_bytes(),
        Some(&value("ten_a")),
        &value("op_tenant_1"),
    )
    .unwrap();
    let digest = recomputed_digest(&read).unwrap();
    other.replace("d7cLac5vpSjuqL2BMEMEdit0j_oRufgYL8-_rTIna54", &digest)
}

fn applied(object: &str) -> String {
    format!(r#"{{"result":"applied","object":{object}}}"#)
}

fn pending(operation: &str) -> String {
    format!(r#"{{"result":"pending","operation":{operation}}}"#)
}

/// The outcome of one write: its result, its steps, what the server saw
/// and the `Host` field's value.
struct Wrote {
    result: Result<Written, RemoteError>,
    steps: Vec<Step>,
    seen: Seen,
    host: String,
}

/// Runs `write` within `waits` against a server of one connection, served
/// by `script`.
fn write_with(write: &SourceWrite, waits: Waits, script: Script) -> Wrote {
    let fixture = fixture();
    let tls = client(&fixture, "client_ed25519");
    let server = Server::start(script);
    let host = server.endpoint();
    let endpoint = Endpoint::parse(&host).unwrap();
    let server_name = ServerName::of_host(endpoint.host());
    let instance_id = InstanceId::parse(INSTANCE).unwrap();
    let remote = Remote {
        tls: &tls,
        endpoint: &endpoint,
        server_name: &server_name,
        instance_id: &instance_id,
        waits,
    };
    let mut steps = Vec::new();
    let start = Instant::now();
    let result = write_source(&remote, write, &mut |step| steps.push(step));
    assert!(start.elapsed() < TEST_WAIT);
    let seen = server.seen();
    if let Err(err) = &result {
        let shown = format!("{err} {err:?}");
        for needle in [
            host.as_str(),
            "127.0.0.1",
            INSTANCE,
            OTHER_INSTANCE,
            "ten_a",
            "tsrc_",
            "jwks",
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

/// Runs `write` against a server answering the instance read, then
/// `answer`.
fn write_answered(write: &SourceWrite, answer: Vec<u8>) -> Wrote {
    let fixture = fixture();
    write_with(
        write,
        WAITS,
        Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(INSTANCE), answer]),
        ),
    )
}

/// The instance read's `GET`, not the connection's last.
fn instance_read(host: &str) -> Vec<u8> {
    format!(
        "GET /admin/v1/instance-identity HTTP/1.1\r\nHost: {host}\r\nAccept: \
         application/json\r\n\r\n"
    )
    .into_bytes()
}

/// The write `method` of `target` with `body`, the connection's last.
fn sent(method: &str, target: &str, host: &str, body: &str) -> Vec<u8> {
    format!(
        "{method} {target} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The steps of one connection up to the write's response of `status`.
fn steps(status: u16) -> Vec<Step> {
    vec![
        Step::Resolve,
        Step::Connect,
        Step::Handshake,
        Step::Checks,
        Step::InstanceRead,
        Step::Response(200),
        Step::Request,
        Step::Response(status),
    ]
}

/// The members of `object` as `name` and the `Debug` of the value, to
/// compare two objects.
fn members(written: &Written) -> Vec<String> {
    let (Written::Applied(object) | Written::Pending(object)) = written;
    object
        .members()
        .iter()
        .map(|(name, value)| format!("{name}={value:?}"))
        .collect()
}

// Mutants: `POST` and `PATCH` swapped between a create and an update; the
// tenant or the source of the path wrong; the acknowledgement appended
// without its flag or dropped with it; the revision not appended to an
// update; the disable's body other than exactly its two members; the
// write sent before the instance read, or on another connection, or
// without `Connection: close`; no `close_notify` after the answer.
#[test]
fn each_write_is_sent_after_the_instance_read_on_one_connection() {
    let collection = "/admin/v1/tenants/ten_a/trust-sources";
    let one = "/admin/v1/tenants/ten_a/trust-sources/tsrc_1";
    let name = NAMED;
    for (write, method, target, body, status) in [
        (
            create(true),
            "POST",
            collection,
            format!(r#"{name},"acknowledge_widening":true}}"#),
            "201 Created",
        ),
        (
            update(false),
            "PATCH",
            one,
            format!(r#"{name},"expected_revision":3}}"#),
            "200 OK",
        ),
        (
            update(true),
            "PATCH",
            one,
            format!(r#"{name},"expected_revision":3,"acknowledge_widening":true}}"#),
            "200 OK",
        ),
        (
            disable(),
            "PATCH",
            one,
            r#"{"status":"disabled","expected_revision":3}"#.to_owned(),
            "200 OK",
        ),
    ] {
        // A create's source at revision 1, an update's and a disable's at
        // 4, one more than the 3 sent.
        let source = if method == "POST" {
            created()
        } else {
            source()
        };
        let wrote = write_answered(&write, response(status, &applied(&source)));
        let host = wrote.host.as_str();
        let code: u16 = status[..3].parse().unwrap();
        assert_eq!(wrote.steps, steps(code), "{method} {body}");
        let written = wrote.result.unwrap();
        assert!(matches!(written, Written::Applied(_)), "{method} {body}");
        // The service's source, member for member.
        let expected =
            Object::trust_source(source.as_bytes(), &value("ten_a"), &value("tsrc_1")).unwrap();
        assert_eq!(members(&written), members(&Written::Applied(expected)));
        assert_eq!(
            wrote.seen.requests,
            [instance_read(host), sent(method, target, host, &body)],
            "{method} {body}"
        );
        assert!(wrote.seen.close_notify, "{method} {body}");
    }
    // A create without the flag: sent as the file is (the service's 422 is
    // its answer), its 201 a contradiction.
    let wrote = write_answered(
        &create(false),
        response("201 Created", &applied(&created())),
    );
    let host = wrote.host.as_str();
    assert_eq!(wrote.result.unwrap_err(), UNACKNOWLEDGED);
    assert_eq!(
        wrote.seen.requests,
        [
            instance_read(host),
            sent("POST", collection, host, &format!("{name}}} \n"))
        ]
    );
    assert!(wrote.seen.close_notify);
}

const UNACKNOWLEDGED: RemoteError = RemoteError::WriteFailed(ReadFailure::Unacknowledged);
const UNACKNOWLEDGED_PENDING: RemoteError =
    RemoteError::WriteFailed(ReadFailure::UnacknowledgedPending);
const NEVER_PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);

// Mutants: a 2xx to a create sent without the acknowledgement, whole or cut
// off after its status, taken as applied, pending or of another shape; a
// 202 to an update sent without it, or to a disable, whole or cut off
// after its status, taken as pending or of another shape; a 200 to such an
// update, whole or cut off, or a status cut before its digits tell it is
// 202, taken as the contradiction; any 2xx to an unacknowledged update to
// `enabled`, whole or cut off, taken as applied or as the 202's
// contradiction.
#[test]
fn a_status_the_service_never_answers_unacknowledged_contradicts_it() {
    let cut = |status: &str, body: &str, keep: usize| {
        let mut answer = response(status, body);
        answer.truncate(keep);
        answer
    };
    let queued = pending(&operation("trust_source_update"));
    let queued_create = pending(&operation("trust_source_create"));
    let short = SourceWrite::update(
        value("ten_a"),
        value("tsrc_1"),
        br#"{"status":"disabled"}"#,
        revision("7"),
        false,
    )
    .unwrap();
    let full = |status: &str| {
        let file = format!(r#"{{"name":"x","status":"{status}"}}"#);
        SourceWrite::update(
            value("ten_a"),
            value("tsrc_1"),
            file.as_bytes(),
            revision("3"),
            false,
        )
        .unwrap()
    };
    let cut_off = RemoteError::WriteFailed(ReadFailure::CutOff);
    for (write, answer, outcome) in [
        // Every update to `enabled` widens: any 2xx to one unacknowledged.
        (
            full("enabled"),
            response("200 OK", &applied(&source())),
            UNACKNOWLEDGED,
        ),
        (
            full("enabled"),
            cut("200 OK", &applied(&source()), 40),
            UNACKNOWLEDGED,
        ),
        (
            full("enabled"),
            cut("202 Accepted", &queued, 12),
            UNACKNOWLEDGED,
        ),
        (
            create(false),
            response("202 Accepted", &queued_create),
            UNACKNOWLEDGED,
        ),
        (
            create(false),
            cut("201 Created", &applied(&created()), 60),
            UNACKNOWLEDGED,
        ),
        (
            create(false),
            cut("201 Created", &applied(&created()), 10),
            UNACKNOWLEDGED,
        ),
        (
            update_at("7", false),
            response("202 Accepted", &queued),
            UNACKNOWLEDGED_PENDING,
        ),
        (
            short,
            response("202 Accepted", &queued),
            UNACKNOWLEDGED_PENDING,
        ),
        // A disable takes no flag: its 202's failure names none.
        (disable(), response("202 Accepted", &queued), NEVER_PENDING),
        (
            update_at("7", false),
            cut("202 Accepted", &queued, 12),
            UNACKNOWLEDGED_PENDING,
        ),
        (disable(), cut("202 Accepted", &queued, 40), NEVER_PENDING),
        // A 200 is the service's own to an unacknowledged update; a status
        // cut at `20` may be one.
        (
            update(false),
            cut("200 OK", &applied(&source()), 40),
            cut_off,
        ),
        (
            update_at("7", false),
            cut("202 Accepted", &queued, 11),
            cut_off,
        ),
        (
            update_at("7", true),
            cut("202 Accepted", &queued, 40),
            cut_off,
        ),
    ] {
        let shown = String::from_utf8_lossy(&answer).into_owned();
        let wrote = write_answered(&write, answer);
        let error = wrote.result.unwrap_err();
        assert_eq!(error, outcome, "{shown:?}");
        assert!(error.is_unknown());
        assert_eq!(wrote.seen.requests.len(), 2);
    }
    let wrote = write_answered(&update(false), response("200 OK", &applied(&source())));
    assert!(matches!(wrote.result, Ok(Written::Applied(_))));
}

// Mutants: the service's complete update body to `disabled`, sent without
// `--acknowledge-widening` (a disable-only update, applied at once),
// taken as the contradiction of an update to `enabled`, or its 200 not
// taken as applied; its revision not appended.
#[test]
fn a_disable_only_full_update_is_applied_unacknowledged() {
    let write = SourceWrite::update(
        value("ten_a"),
        value("tsrc_1"),
        format!("{UPDATE_FILE}\n").as_bytes(),
        revision("3"),
        false,
    )
    .unwrap();
    let wrote = write_answered(&write, response("200 OK", &applied(DISABLED)));
    let Ok(Written::Applied(object)) = wrote.result else {
        panic!("{:?}", wrote.result);
    };
    assert_eq!(object.members().len(), 21);
    let host = wrote.host.as_str();
    let body = format!(
        "{},\"expected_revision\":3}}",
        UPDATE_FILE.strip_suffix('}').unwrap()
    );
    assert_eq!(
        wrote.seen.requests[1],
        sent(
            "PATCH",
            "/admin/v1/tenants/ten_a/trust-sources/tsrc_1",
            host,
            &body
        )
    );
}

// Mutants: the `--body` depth cap below the service's own reader (the
// earlier 32), so that an update of a source whose `proof_bounds` nests
// deep is refused before it is sent; the deep bounds sent other than as
// the file holds them, or their answer not taken as applied.
#[test]
fn an_update_with_deep_bounds_is_sent() {
    // `proof_bounds` nesting 100 objects, its own included: the body 101.
    let bounds = format!(
        r#""proof_bounds":{}{{"skew":1.5}}{}"#,
        r#"{"a":"#.repeat(99),
        "}".repeat(99)
    );
    let shallow = r#""proof_bounds":{"skew":1.5}"#;
    assert!(UPDATE_FILE.contains(shallow) && DISABLED.contains(shallow));
    let file = UPDATE_FILE.replace(shallow, &bounds);
    let write = SourceWrite::update(
        value("ten_a"),
        value("tsrc_1"),
        file.as_bytes(),
        revision("3"),
        false,
    )
    .unwrap();
    let answer = DISABLED.replace(shallow, &bounds);
    let wrote = write_answered(&write, response("200 OK", &applied(&answer)));
    let Ok(Written::Applied(object)) = wrote.result else {
        panic!("{:?}", wrote.result);
    };
    assert_eq!(object.members().len(), 21);
    let host = wrote.host.as_str();
    let body = format!(
        "{},\"expected_revision\":3}}",
        file.strip_suffix('}').unwrap()
    );
    assert_eq!(
        wrote.seen.requests[1],
        sent(
            "PATCH",
            "/admin/v1/tenants/ten_a/trust-sources/tsrc_1",
            host,
            &body
        )
    );
}

// Mutants: a 202 taken as applied, or a pending answer of 200 or 201
// taken as pending; the pending operation's kind not checked against the
// write's (a create's, an update's); the
// revisions of the service's answers not checked (an applied source's,
// a pending operation's expected revision); a pending create's plan not
// compared with the body's `name`, `kind`, `exact_issuer` or `status`, or
// compared before their escapes are decoded.
#[test]
fn a_202_is_pending_never_applied() {
    for (write, answer) in [
        (create(true), operation("trust_source_create")),
        (update_at("7", true), operation("trust_source_update")),
    ] {
        let wrote = write_answered(&write, response("202 Accepted", &pending(&answer)));
        let written = wrote.result.unwrap();
        assert!(matches!(written, Written::Pending(_)));
        assert_eq!(members(&written).len(), 10);
        assert!(members(&written)[0].starts_with("id="));
        assert_eq!(wrote.steps, steps(202));
    }
    let shape = RemoteError::WriteFailed(ReadFailure::Shape);
    for (write, status, answer) in [
        (
            create(true),
            "202 Accepted",
            operation("trust_source_update"),
        ),
        (
            update(true),
            "202 Accepted",
            operation("trust_source_create"),
        ),
        (
            create(true),
            "201 Created",
            operation("trust_source_create"),
        ),
        (update(false), "200 OK", operation("trust_source_update")),
    ] {
        let wrote = write_answered(&write, response(status, &pending(&answer)));
        let error = wrote.result.unwrap_err();
        assert_eq!(error, shape, "{status}");
        assert!(error.is_unknown());
        assert_eq!(wrote.seen.requests.len(), 2);
    }
    // A pending create's plan holds what the body sends as strings: the
    // service's plan of the complete body, escapes decoded, is pending; a
    // plan of another `name`, `kind`, `exact_issuer` or `status` was sent
    // and contradicts the body: unknown (exit 5).
    let complete = SourceWrite::create(value("ten_a"), CREATE_FILE.as_bytes(), true).unwrap();
    let answer = |plan: &str| {
        let created = planned("trust_source_create", plan);
        response("202 Accepted", &pending(&created))
    };
    let wrote = write_answered(&complete, answer(CREATE_PLAN));
    assert!(matches!(wrote.result, Ok(Written::Pending(_))));
    for (from, to) in [
        (r#"-\\""#, r#"-""#),
        (r#""kind":"uploaded_jwks""#, r#""kind":"oidc_discovery""#),
        (r#"issuer.example/a""#, r#"issuer.example/b""#),
        (r#""status":"enabled""#, r#""status":"disabled""#),
        (CREATE_PLAN, "null"),
    ] {
        let plan = CREATE_PLAN.replace(from, to);
        assert_ne!(plan, CREATE_PLAN);
        let wrote = write_answered(&complete, answer(&plan));
        let error = wrote.result.unwrap_err();
        assert_eq!(error, shape, "{to}");
        assert!(error.is_unknown());
        assert_eq!(wrote.seen.requests.len(), 2);
    }
    // An applied answer with a 202, and a create's 201 to an update.
    for (write, status, source) in [
        (create(true), "202 Accepted", created()),
        (update(false), "201 Created", source()),
        (create(true), "200 OK", created()),
    ] {
        let wrote = write_answered(&write, response(status, &applied(&source)));
        assert_eq!(wrote.result.unwrap_err(), shape, "{status}");
    }
    // The service's own answers at another revision than it writes: a
    // create's source not at 1, an update's or a disable's not one more
    // than the revision sent, a pending create's operation not at expected
    // revision 0, a pending update's not at the one sent or its plan of
    // another source. Each was sent: unknown (exit 5).
    for (write, status, answer) in [
        (create(true), "201 Created", applied(&source())),
        (update_at("4", false), "200 OK", applied(&source())),
        (update_at("2", false), "200 OK", applied(&source())),
        (
            SourceWrite::disable(value("ten_a"), value("tsrc_1"), revision("4")),
            "200 OK",
            applied(&source()),
        ),
        (
            SourceWrite::disable(value("ten_a"), value("tsrc_1"), revision("7")),
            "200 OK",
            applied(&source()),
        ),
        (
            create(true),
            "202 Accepted",
            pending(
                &shared_body("operation_tenant")
                    .replace("trust_source_update", "trust_source_create"),
            ),
        ),
        (
            update_at("6", true),
            "202 Accepted",
            pending(&operation("trust_source_update")),
        ),
        (
            update_at("8", true),
            "202 Accepted",
            pending(&operation("trust_source_update")),
        ),
        // A pending update of another source than `--source`.
        (
            SourceWrite::update(value("ten_a"), value("tsrc_2"), FILE, revision("7"), true)
                .unwrap(),
            "202 Accepted",
            pending(&operation("trust_source_update")),
        ),
    ] {
        let wrote = write_answered(&write, response(status, &answer));
        let error = wrote.result.unwrap_err();
        assert_eq!(error, shape, "{status} {answer}");
        assert!(error.is_unknown());
        assert_eq!(wrote.seen.requests.len(), 2);
    }
}

// Mutants: the 1-vs-5 mapping of the write's answers inverted or merged;
// `auth_unavailable` with `Retry-After: 1` taken for unknown; a code with
// another status than its own taken as a refusal.
#[test]
fn each_answer_to_a_write_has_its_exit() {
    let unavailable_once = format!(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n\
         Content-Length: 28\r\nRetry-After: 1\r\nConnection: close\r\n\r\n{}",
        r#"{"error":"auth_unavailable"}"#
    )
    .into_bytes();
    // A 2xx cut off to this unacknowledged create contradicts the service
    // (`a_status_the_service_never_answers_unacknowledged_contradicts_it`):
    // a refusal cut off is the lost answer.
    let mut cut = response("409 Conflict", r#"{"error":"conflict"}"#);
    cut.truncate(cut.len() - 5);
    for (answer, outcome) in [
        (unavailable_once, RemoteError::NotApplied),
        (
            response(
                "422 Unprocessable Entity",
                r#"{"error":"widening_not_acknowledged"}"#,
            ),
            RemoteError::Refused("widening_not_acknowledged"),
        ),
        (
            response("409 Conflict", r#"{"error":"conflict"}"#),
            RemoteError::Refused("conflict"),
        ),
        (
            response("409 Conflict", r#"{"error":"stale_revision"}"#),
            RemoteError::Refused("stale_revision"),
        ),
        (
            response("400 Bad Request", r#"{"error":"invalid_request"}"#),
            RemoteError::Refused("invalid_request"),
        ),
        (
            response("503 Service Unavailable", r#"{"error":"auth_unavailable"}"#),
            RemoteError::WriteAnswered("auth_unavailable"),
        ),
        (
            response("500 Internal Server Error", r#"{"error":"server_error"}"#),
            RemoteError::WriteAnswered("server_error"),
        ),
        (
            response("422 Unprocessable Entity", r#"{"error":"conflict"}"#),
            RemoteError::WriteFailed(ReadFailure::MismatchedPair),
        ),
        (cut, RemoteError::WriteFailed(ReadFailure::CutOff)),
    ] {
        let wrote = write_answered(&create(false), answer);
        let error = wrote.result.unwrap_err();
        assert_eq!(error, outcome);
        let refused = matches!(outcome, RemoteError::NotApplied | RemoteError::Refused(_));
        assert_eq!(error.is_refusal(), refused, "{outcome:?}");
        assert_eq!(error.is_unknown(), !refused, "{outcome:?}");
        // The write was sent.
        assert_eq!(wrote.seen.requests.len(), 2, "{outcome:?}");
    }
}

// Mutants: the instance read not made before the write, or its mismatch
// or `Connection: close` not stopping it; the write sent with less time
// left than its idle wait.
#[test]
fn a_write_is_sent_only_after_a_matching_instance_read() {
    let fixture = fixture();
    let answer = response("201 Created", &applied(&created()));
    for (replies, outcome) in [
        (
            vec![kept_identity(OTHER_INSTANCE), answer.clone()],
            RemoteError::InstanceMismatch,
        ),
        (
            vec![identity(INSTANCE), answer.clone()],
            RemoteError::ReadFailed(ReadFailure::Closed),
        ),
        (
            vec![
                response("403 Forbidden", r#"{"error":"forbidden"}"#),
                answer.clone(),
            ],
            RemoteError::Refused("forbidden"),
        ),
    ] {
        let wrote = write_with(
            &create(true),
            WAITS,
            Script::Tls(good_server(&fixture), Reply::Exchanges(replies)),
        );
        let error = wrote.result.unwrap_err();
        assert_eq!(error, outcome);
        assert!(!error.is_unknown(), "{outcome:?}");
        // The instance read only: no write.
        assert_eq!(wrote.seen.requests.len(), 1, "{outcome:?}");
    }
    let wrote = write_with(
        &create(true),
        Waits {
            total: TEST_WAIT,
            idle: TEST_WAIT,
        },
        Script::Tls(
            good_server(&fixture),
            Reply::Exchanges(vec![kept_identity(INSTANCE), answer]),
        ),
    );
    let error = wrote.result.unwrap_err();
    assert_eq!(error, RemoteError::WriteNotSent(NotSent::TimeLeft));
    assert!(!error.is_refusal() && !error.is_unknown());
    assert_eq!(wrote.seen.requests.len(), 1);
}

// Mutant: a write the server read and never answered taken for "nothing
// changed", or waited for past the idle wait.
#[test]
fn a_write_left_unanswered_is_unknown() {
    let fixture = fixture();
    let wrote = write_with(
        &update(true),
        Waits {
            total: TEST_WAIT,
            idle: Duration::from_secs(1),
        },
        Script::Tls(
            good_server(&fixture),
            Reply::Unanswered(vec![kept_identity(INSTANCE)]),
        ),
    );
    let error = wrote.result.unwrap_err();
    assert_eq!(error, RemoteError::WriteFailed(ReadFailure::IdleWait));
    assert!(error.is_unknown());
    assert_eq!(wrote.seen.requests.len(), 2);
    assert!(wrote.seen.requests[1].ends_with(b",\"acknowledge_widening\":true}"));
}
