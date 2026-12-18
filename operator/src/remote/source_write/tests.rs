use super::*;
use crate::remote::{
    body::FlagMember,
    http::{MAX_WRITE_BODY_BYTES, Method},
};

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

fn create(acknowledge_widening: bool) -> SourceWrite {
    SourceWrite::create(value("ten_a"), br#"{"name":"x"}"#, acknowledge_widening).unwrap()
}

fn update(acknowledge_widening: bool) -> SourceWrite {
    SourceWrite::update(
        value("ten_a"),
        value("tsrc_1"),
        b"{\"name\":\"x\"}\n",
        revision("7"),
        acknowledge_widening,
    )
    .unwrap()
}

fn disable() -> SourceWrite {
    SourceWrite::disable(value("ten_a"), value("tsrc_1"), revision("7"))
}

/// A trust source of `tenant` as a `get` reads it: `id`, `status`.
fn source(tenant: &str, id: &str, status: &str) -> String {
    format!(
        concat!(
            r#"{{"id":"{}","tenant_id":"{}","name":"x","kind":"uploaded_jwks","#,
            r#""exact_issuer":"https://issuer.example/a","discovery_url":null,"#,
            r#""jwks_keyset_id":"tks_1","cluster_id":null,"token_review_endpoint":null,"#,
            r#""ca_bundle_ref":null,"ca_fingerprint":null,"reviewer_credential_ref":null,"#,
            r#""review_timeout_ms":null,"audiences":["aud_a"],"algorithms":null,"#,
            r#""proof_bounds":null,"assertion_profile":"reusable_jwt","#,
            r#""stale_revocation_acknowledged":null,"replay_mode":"single_use","#,
            r#""status":"{}","revision":8}}"#
        ),
        id, tenant, status
    )
}

/// A pending operation of `tenant` as a `get` reads it: `kind`,
/// `expected_revision`, `outcome`.
fn operation(tenant: &str, kind: &str, expected_revision: &str, outcome: &str) -> String {
    format!(
        concat!(
            r#"{{"id":"op_1","tenant_id":"{}","actor_id":"adm_1","kind":"{}","#,
            r#""request_digest":"KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI","#,
            r#""expected_revision":{},"expires_at":1790086400123456,"#,
            r#""plan":"{{\"name\":\"x\"}}","outcome":"{}","revision":1}}"#
        ),
        tenant, kind, expected_revision, outcome
    )
}

fn applied(object: &str) -> Vec<u8> {
    format!(r#"{{"result":"applied","object":{object}}}"#).into_bytes()
}

fn pending(operation: &str) -> Vec<u8> {
    format!(r#"{{"result":"pending","operation":{operation}}}"#).into_bytes()
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);

fn is_applied(answer: Result<Written, RemoteError>) -> bool {
    matches!(answer, Ok(Written::Applied(_)))
}

fn is_pending(answer: Result<Written, RemoteError>) -> bool {
    matches!(answer, Ok(Written::Pending(_)))
}

// Mutants: `POST` and `PATCH` swapped between a create and an update; the
// tenant or the source left out of the path, or swapped; the
// acknowledgement appended without its flag or dropped with it; the
// disable's body of another member, order or revision; `Connection:
// close` left off the write.
#[test]
fn each_write_sends_its_method_path_and_body() {
    let acknowledged = r#","acknowledge_widening":true}"#;
    for (write, verb, method, target, body) in [
        (
            create(false),
            SourceVerb::Create,
            Method::Post,
            "/admin/v1/tenants/ten_a/trust-sources",
            r#"{"name":"x"}"#.to_owned(),
        ),
        (
            create(true),
            SourceVerb::Create,
            Method::Post,
            "/admin/v1/tenants/ten_a/trust-sources",
            format!(r#"{{"name":"x"{acknowledged}"#),
        ),
        (
            update(false),
            SourceVerb::Update,
            Method::Patch,
            "/admin/v1/tenants/ten_a/trust-sources/tsrc_1",
            r#"{"name":"x","expected_revision":7}"#.to_owned(),
        ),
        (
            update(true),
            SourceVerb::Update,
            Method::Patch,
            "/admin/v1/tenants/ten_a/trust-sources/tsrc_1",
            format!(r#"{{"name":"x","expected_revision":7{acknowledged}"#),
        ),
        (
            disable(),
            SourceVerb::Disable,
            Method::Patch,
            "/admin/v1/tenants/ten_a/trust-sources/tsrc_1",
            r#"{"status":"disabled","expected_revision":7}"#.to_owned(),
        ),
    ] {
        assert_eq!(write.verb(), verb);
        let request = write.request();
        assert_eq!(request.method(), method);
        assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        let name = if method == Method::Post {
            "POST"
        } else {
            "PATCH"
        };
        assert_eq!(
            String::from_utf8(request.bytes("h:1", true)).unwrap(),
            format!(
                "{name} {target} HTTP/1.1\r\nHost: h:1\r\nAccept: application/json\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\nConnection: \
                 close\r\n\r\n{body}",
                body.len()
            )
        );
        assert_eq!(format!("{write:?}"), "SourceWrite(..)");
    }
}

// Mutants: the file's check skipped for a create or an update.
#[test]
fn a_body_the_check_refuses_builds_no_write() {
    let file = br#"{"acknowledge_widening":false}"#;
    for acknowledge_widening in [false, true] {
        assert_eq!(
            SourceWrite::create(value("ten_a"), file, acknowledge_widening).unwrap_err(),
            BodyError::FlagMember(FlagMember::AcknowledgeWidening)
        );
    }
    assert_eq!(
        SourceWrite::update(
            value("ten_a"),
            value("tsrc_1"),
            br#"{"expected_revision":7}"#,
            revision("7"),
            false
        )
        .unwrap_err(),
        BodyError::FlagMember(FlagMember::ExpectedRevision)
    );
    // A create carries no revision: the member is the server's to refuse.
    assert!(SourceWrite::create(value("ten_a"), br#"{"expected_revision":7}"#, false).is_ok());
}

// Mutants: a create's 201 and an update's 200 accepted for each other; a
// disable's `status` or an update's `id` not checked; the object not held
// to the trust source read's shape or its `tenant_id` to `--tenant`; a
// `result` of another value, or another member, accepted.
#[test]
fn an_applied_answer_is_the_writes_status_and_its_source() {
    let enabled = source("ten_a", "tsrc_1", "enabled");
    let disabled = source("ten_a", "tsrc_1", "disabled");
    assert!(is_applied(create(false).answer(201, &applied(&enabled))));
    assert!(is_applied(
        create(true).answer(201, &applied(&source("ten_a", "tsrc_9", "enabled")))
    ));
    assert!(is_applied(update(false).answer(200, &applied(&enabled))));
    assert!(is_applied(update(false).answer(200, &applied(&disabled))));
    assert!(is_applied(disable().answer(200, &applied(&disabled))));
    let Ok(Written::Applied(object)) = create(false).answer(201, &applied(&enabled)) else {
        panic!("applied");
    };
    assert_eq!(object.members().len(), 21);
    assert_eq!(object.members()[0].0, "id");
    for (write, status, body) in [
        // The status of the other write.
        (create(false), 200, applied(&enabled)),
        (update(false), 201, applied(&enabled)),
        (disable(), 201, applied(&disabled)),
        (create(false), 202, applied(&enabled)),
        (update(false), 204, applied(&enabled)),
        // Another source, another tenant, another status.
        (
            update(false),
            200,
            applied(&source("ten_a", "tsrc_2", "enabled")),
        ),
        (
            disable(),
            200,
            applied(&source("ten_a", "tsrc_2", "disabled")),
        ),
        (disable(), 200, applied(&enabled)),
        (
            create(false),
            201,
            applied(&source("ten_b", "tsrc_1", "enabled")),
        ),
        // Not of the shape.
        (
            create(false),
            201,
            applied(&enabled.replace(r#","revision":8"#, "")),
        ),
        (create(false), 201, applied(r#"{"id":"tsrc_1"}"#)),
        (create(false), 201, applied("null")),
        (
            create(false),
            201,
            format!(r#"{{"result":"created","object":{enabled}}}"#).into_bytes(),
        ),
        (
            create(false),
            201,
            format!(r#"{{"object":{enabled},"result":"applied"}}"#).into_bytes(),
        ),
        (
            create(false),
            201,
            format!(r#"{{"result":"applied","object":{enabled},"x":1}}"#).into_bytes(),
        ),
        (create(false), 201, enabled.clone().into_bytes()),
        (create(false), 201, b"{}".to_vec()),
        (create(false), 201, Vec::new()),
    ] {
        assert_eq!(
            write.answer(status, &body).unwrap_err(),
            SHAPE,
            "{status} {}",
            String::from_utf8_lossy(&body)
        );
    }
}

// Mutants: a 202 taken as applied; a pending answer of 200 or 201
// accepted; a disable's pending accepted; the operation's kind, tenant,
// outcome or (an update's) expected revision not checked, or its shape not
// held to the operation read's.
#[test]
fn a_pending_answer_is_a_202_of_the_writes_operation() {
    let created = operation("ten_a", CREATE_KIND, "0", "pending");
    let updated = operation("ten_a", UPDATE_KIND, "7", "pending");
    assert!(is_pending(create(false).answer(202, &pending(&created))));
    assert!(is_pending(create(true).answer(202, &pending(&created))));
    assert!(is_pending(update(true).answer(202, &pending(&updated))));
    let Ok(Written::Pending(object)) = update(true).answer(202, &pending(&updated)) else {
        panic!("pending");
    };
    assert_eq!(object.members().len(), 10);
    for (write, status, body) in [
        (create(false), 200, pending(&created)),
        (create(false), 201, pending(&created)),
        (update(false), 200, pending(&updated)),
        (disable(), 202, pending(&updated)),
        (disable(), 200, pending(&updated)),
        (create(false), 202, pending(&updated)),
        (update(false), 202, pending(&created)),
        (
            update(false),
            202,
            pending(&operation("ten_a", UPDATE_KIND, "6", "pending")),
        ),
        (
            create(false),
            202,
            pending(&operation("ten_b", CREATE_KIND, "0", "pending")),
        ),
        (
            create(false),
            202,
            pending(&operation("ten_a", CREATE_KIND, "0", "applied")),
        ),
        (
            create(false),
            202,
            pending(&created.replace(r#","revision":1"#, "")),
        ),
        (
            create(false),
            202,
            pending(&created.replace(r#""tenant_id":"ten_a""#, r#""tenant_id":null"#)),
        ),
        (
            create(false),
            202,
            applied(&source("ten_a", "tsrc_1", "enabled")),
        ),
        (
            create(false),
            202,
            format!(r#"{{"result":"applied","operation":{created}}}"#).into_bytes(),
        ),
        (
            create(false),
            202,
            format!(r#"{{"result":"pending","object":{created}}}"#).into_bytes(),
        ),
    ] {
        assert_eq!(
            write.answer(status, &body).unwrap_err(),
            SHAPE,
            "{status} {}",
            String::from_utf8_lossy(&body)
        );
    }
}
