use super::*;
use crate::remote::{
    body::FlagMember,
    http::{MAX_WRITE_BODY_BYTES, Method},
    reads::off_digests,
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

/// A trust source of `tenant` as a `get` reads it: `id`, `status`, at
/// revision 8 (an update or a disable at 7 writes 8).
fn source(tenant: &str, id: &str, status: &str) -> String {
    at_revision(tenant, id, status, 8)
}

/// [`source`] at `revision`.
fn at_revision(tenant: &str, id: &str, status: &str, revision: i64) -> String {
    format!(
        concat!(
            r#"{{"id":"{}","tenant_id":"{}","name":"x","kind":"uploaded_jwks","#,
            r#""exact_issuer":"https://issuer.example/a","discovery_url":null,"#,
            r#""jwks_keyset_id":"tks_1","cluster_id":null,"token_review_endpoint":null,"#,
            r#""ca_bundle_ref":null,"ca_fingerprint":null,"reviewer_credential_ref":null,"#,
            r#""review_timeout_ms":null,"audiences":["aud_a"],"algorithms":null,"#,
            r#""proof_bounds":null,"assertion_profile":"reusable_jwt","#,
            r#""stale_revocation_acknowledged":null,"replay_mode":"single_use","#,
            r#""status":"{}","revision":{}}}"#
        ),
        id, tenant, status, revision
    )
}

/// A new source of `tenant` as a create writes it: revision 1, its
/// `proof_bounds` the object it stored.
fn created_source(tenant: &str, id: &str) -> String {
    at_revision(tenant, id, "enabled", 1).replace(NO_BOUNDS, BOUNDS)
}

/// The `proof_bounds` of [`at_revision`], and of [`created_source`].
const NO_BOUNDS: &str = r#""proof_bounds":null"#;
const BOUNDS: &str = r#""proof_bounds":{"max_age_s":60}"#;

/// A pending operation of `tenant` as a `get` reads it: `kind`,
/// `expected_revision`, `outcome`, its own revision 1; its plan's
/// `source_id` `tsrc_1`, or for [`CREATE_KIND`] [`CREATE_PLAN`].
fn operation(tenant: &str, kind: &str, expected_revision: &str, outcome: &str) -> String {
    let plan = if kind == CREATE_KIND {
        CREATE_PLAN
    } else {
        r#"{"name":"x","source_id":"tsrc_1"}"#
    };
    format!(
        concat!(
            r#"{{"id":"op_1","tenant_id":"{}","actor_id":"adm_1","kind":"{}","#,
            r#""request_digest":"KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI","#,
            r#""expected_revision":{},"expires_at":1790086400123456,"#,
            r#""plan":"{}","outcome":"{}","revision":1}}"#
        ),
        tenant,
        kind,
        expected_revision,
        quoted(plan),
        outcome
    )
}

/// `plan` as the content of a JSON string, as the service writes one (it
/// holds no control character).
fn quoted(plan: &str) -> String {
    plan.replace('\\', r"\\").replace('"', r#"\""#)
}

/// The plan of a pending create as the service renders it
/// (`CreateSourcePlan::to_plan`, `service/src/operation/source_plan.rs`,
/// in its canonical text): every member of the new source, an
/// `uploaded_jwks` one named `x`, `proof_bounds` JSON text.
const CREATE_PLAN: &str = concat!(
    r#"{"algorithms":null,"assertion_profile":"reusable_jwt","audiences":["aud_a"],"#,
    r#""ca_bundle_ref":null,"ca_fingerprint":null,"cluster_id":null,"discovery_url":null,"#,
    r#""exact_issuer":"https://issuer.example/a","id":"tsrc_1","jwks_keyset_id":"tks_1","#,
    r#""kind":"uploaded_jwks","name":"x","proof_bounds":"{\"max_age_s\":60}","#,
    r#""replay_mode":"single_use","requester_credential_id":"crd_1","#,
    r#""review_timeout_ms":null,"reviewer_credential_ref":null,"#,
    r#""stale_revocation_acknowledged":null,"status":"enabled","tenant_id":"ten_a","#,
    r#""token_review_endpoint":null}"#
);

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

/// The failure of the 202 to `write`, sent without the flag: a disable
/// takes none and is never gated ([`NEVER_PENDING`]); an update takes it
/// ([`UNACKNOWLEDGED_PENDING`]).
fn unqueued(write: &SourceWrite) -> RemoteError {
    if write.verb() == SourceVerb::Disable {
        NEVER_PENDING
    } else {
        UNACKNOWLEDGED_PENDING
    }
}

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

// Mutants: the input's own 64 KiB cap not checked by the public
// constructors, or off by one; the cap after the members dropped.
#[test]
fn a_write_takes_at_most_64_kib_of_input() {
    use crate::remote::body::MAX_BODY_BYTES;
    // `{"a":"xx..x"}` of `size` bytes.
    let file = |size: usize| format!("{{\"a\":\"{}\"}}", "x".repeat(size - 8)).into_bytes();
    let whole = file(MAX_BODY_BYTES);
    let mut over = whole.clone();
    over.push(b' ');
    let create = |file: &[u8], flag| SourceWrite::create(value("ten_a"), file, flag);
    let update = |file: &[u8], flag| {
        SourceWrite::update(value("ten_a"), value("tsrc_1"), file, revision("7"), flag)
    };
    // Exactly 64 KiB: sent as it is.
    let sent = create(&whole, false).unwrap().request();
    assert!(sent.bytes("h:1", true).ends_with(&whole));
    // One byte more: refused before the scan, whatever the flags.
    for flag in [false, true] {
        let file_too_large = BodyError::FileTooLarge(MAX_BODY_BYTES);
        assert_eq!(create(&over, flag).unwrap_err(), file_too_large);
        assert_eq!(update(&over, flag).unwrap_err(), file_too_large);
    }
    // Under the cap, the members push it over: still refused (exit 3).
    let under = file(MAX_BODY_BYTES - 10);
    assert!(create(&under, false).is_ok());
    let too_large = BodyError::TooLarge(MAX_BODY_BYTES);
    assert_eq!(create(&under, true).unwrap_err(), too_large);
    assert_eq!(update(&under, false).unwrap_err(), too_large);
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
    let new = created_source("ten_a", "tsrc_1");
    let enabled = source("ten_a", "tsrc_1", "enabled");
    let disabled = source("ten_a", "tsrc_1", "disabled");
    assert!(is_applied(create(true).answer(201, &applied(&new))));
    assert!(is_applied(
        create(true).answer(201, &applied(&created_source("ten_a", "tsrc_9")))
    ));
    // A full replacement's answer holds the bounds it stored.
    let bounded = |object: &str| applied(&object.replace(NO_BOUNDS, BOUNDS));
    assert!(is_applied(update(false).answer(200, &bounded(&enabled))));
    assert!(is_applied(update(false).answer(200, &bounded(&disabled))));
    assert!(is_applied(disable().answer(200, &applied(&disabled))));
    let Ok(Written::Applied(object)) = create(true).answer(201, &applied(&new)) else {
        panic!("applied");
    };
    assert_eq!(object.members().len(), 21);
    assert_eq!(object.members()[0].0, "id");
    for (write, status, body) in [
        // The status of the other write.
        (create(true), 200, applied(&new)),
        (update(false), 201, applied(&enabled)),
        (disable(), 201, applied(&disabled)),
        (create(true), 202, applied(&new)),
        (update(false), 204, applied(&enabled)),
        // Another source, another tenant, another status.
        (
            update(false),
            200,
            bounded(&source("ten_a", "tsrc_2", "enabled")),
        ),
        (
            disable(),
            200,
            applied(&source("ten_a", "tsrc_2", "disabled")),
        ),
        (disable(), 200, applied(&enabled)),
        (
            create(true),
            201,
            applied(&created_source("ten_b", "tsrc_1")),
        ),
        // Not of the shape.
        (
            create(true),
            201,
            applied(&new.replace(r#","revision":1"#, "")),
        ),
        (create(true), 201, applied(r#"{"id":"tsrc_1"}"#)),
        (create(true), 201, applied("null")),
        (
            create(true),
            201,
            format!(r#"{{"result":"created","object":{enabled}}}"#).into_bytes(),
        ),
        (
            create(true),
            201,
            format!(r#"{{"object":{enabled},"result":"applied"}}"#).into_bytes(),
        ),
        (
            create(true),
            201,
            format!(r#"{{"result":"applied","object":{enabled},"x":1}}"#).into_bytes(),
        ),
        (create(true), 201, enabled.clone().into_bytes()),
        (create(true), 201, b"{}".to_vec()),
        (create(true), 201, Vec::new()),
    ] {
        assert_eq!(
            write.answer(status, &body).unwrap_err(),
            SHAPE,
            "{status} {}",
            String::from_utf8_lossy(&body)
        );
    }
}

// Mutants: a source's `proof_bounds` `null` taken from a create or from an
// update's full replacement (the service answers the object either
// stored), or from a short disable's answer that is not disabled; the
// short disable's `null` refused (`disable`, or an update whose body is
// exactly `{"status":"disabled"}` and its revision); a body of another
// member, of another status, or with the acknowledgement, taken for the
// short disable; an update of the short disable's form whose answer is
// enabled (bounds or not), or pending, taken.
#[test]
fn a_source_has_its_bounds_but_from_the_short_disable() {
    let new = created_source("ten_a", "tsrc_1");
    assert!(new.contains(BOUNDS));
    assert!(is_applied(create(true).answer(201, &applied(&new))));
    assert_eq!(
        create(true)
            .answer(201, &applied(&new.replace(BOUNDS, NO_BOUNDS)))
            .unwrap_err(),
        SHAPE
    );
    let enabled = source("ten_a", "tsrc_1", "enabled");
    let disabled = source("ten_a", "tsrc_1", "disabled");
    assert!(enabled.contains(NO_BOUNDS));
    let with = |file: &[u8], flag| {
        SourceWrite::update(value("ten_a"), value("tsrc_1"), file, revision("7"), flag).unwrap()
    };
    // The short disable: `disable`, or an update of exactly its form (the
    // status's escape decoded, whitespace around it).
    let short = [
        disable(),
        with(br#"{"status":"disabled"}"#, false),
        with(b" { \"status\" : \"dis\\u0061bled\" }\n", false),
    ];
    for write in &short {
        assert!(is_applied(write.answer(200, &applied(&disabled))));
        assert!(is_applied(
            write.answer(200, &applied(&disabled.replace(NO_BOUNDS, BOUNDS)))
        ));
    }
    // The service applies the short disable at once (`submit_disable_source`):
    // its answer is a disabled source, bounds or not, never pending.
    let queued = pending(&operation("ten_a", UPDATE_KIND, "7", "pending"));
    assert!(is_pending(update(true).answer(202, &queued)));
    for write in &short {
        for object in [&enabled, &enabled.replace(NO_BOUNDS, BOUNDS)] {
            assert_eq!(write.answer(200, &applied(object)).unwrap_err(), SHAPE);
        }
        assert_eq!(write.answer(202, &queued).unwrap_err(), unqueued(write));
    }
    // A full replacement, whatever status it writes (the status sent, when
    // the body holds it as a string): the bounds stored.
    let both = [&enabled, &disabled];
    for (write, objects) in [
        (update(true), &both[..]),
        (update(false), &both[..]),
        (with(br#"{"status":"disabled"}"#, true), &both[1..]),
        (
            with(br#"{"status":"disabled","name":"x"}"#, false),
            &both[1..],
        ),
        (with(br#"{"status":"enabled"}"#, true), &both[..1]),
        (with(br#"{"status":["disabled"]}"#, false), &both[..]),
        (with(br#"{"p":{"status":"disabled"}}"#, false), &both[..]),
        (with(b"{}", false), &both[..]),
    ] {
        for object in objects {
            assert_eq!(
                write.answer(200, &applied(object)).unwrap_err(),
                SHAPE,
                "{object}"
            );
            assert!(is_applied(
                write.answer(200, &applied(&object.replace(NO_BOUNDS, BOUNDS)))
            ));
        }
    }
}

// Mutants: the applied source's revision not checked, or off by one, for a
// create (1), an update and a disable (`--expected-revision` plus one); an
// expected revision with no successor taken as applied; an expected
// revision below a stored source's 1 taken.
#[test]
fn an_applied_source_is_at_the_revision_the_service_writes() {
    let at =
        |status: &str, revision: i64| applied(&at_revision("ten_a", "tsrc_1", status, revision));
    let new = |revision: i64| {
        applied(&at_revision("ten_a", "tsrc_1", "enabled", revision).replace(NO_BOUNDS, BOUNDS))
    };
    assert!(is_applied(create(true).answer(201, &new(1))));
    assert!(is_applied(update(false).answer(200, &new(8))));
    assert!(is_applied(disable().answer(200, &at("disabled", 8))));
    for revision in [0, 2, 7, 8] {
        assert_eq!(
            create(true).answer(201, &new(revision)).unwrap_err(),
            SHAPE,
            "create {revision}"
        );
    }
    for revision in [1, 4, 6, 7, 9] {
        assert_eq!(
            update(false).answer(200, &new(revision)).unwrap_err(),
            SHAPE,
            "update {revision}"
        );
        assert_eq!(
            disable()
                .answer(200, &at("disabled", revision))
                .unwrap_err(),
            SHAPE,
            "disable {revision}"
        );
    }
    // At the last revision there is none after it: never applied.
    let last = revision(&i64::MAX.to_string());
    let disable_last = SourceWrite::disable(value("ten_a"), value("tsrc_1"), last);
    let update_last =
        SourceWrite::update(value("ten_a"), value("tsrc_1"), b"{}", last, false).unwrap();
    for revision in [i64::MAX, i64::MIN, 0, 1] {
        assert_eq!(
            disable_last
                .answer(200, &at("disabled", revision))
                .unwrap_err(),
            SHAPE,
            "disable {revision}"
        );
        assert_eq!(
            update_last.answer(200, &new(revision)).unwrap_err(),
            SHAPE,
            "update {revision}"
        );
    }
    // The revision as a string, or not in its shortest form: not the
    // integer the service writes.
    let quoted = at_revision("ten_a", "tsrc_1", "disabled", 8)
        .replace(r#""revision":8"#, r#""revision":"8""#);
    assert_eq!(disable().answer(200, &applied(&quoted)).unwrap_err(), SHAPE);
    // An expected revision below a stored source's 1 answers nothing: the
    // service has no such source to write (its successor, 1, is a revision
    // the shape takes).
    let zero = revision("0");
    let disable_zero = SourceWrite::disable(value("ten_a"), value("tsrc_1"), zero);
    let update_zero =
        SourceWrite::update(value("ten_a"), value("tsrc_1"), b"{}", zero, false).unwrap();
    for revision in [1, 2, i64::MAX] {
        assert_eq!(
            disable_zero
                .answer(200, &at("disabled", revision))
                .unwrap_err(),
            SHAPE,
            "disable {revision}"
        );
        assert_eq!(
            update_zero.answer(200, &new(revision)).unwrap_err(),
            SHAPE,
            "update {revision}"
        );
    }
}

// Mutants: the pending operation's expected revision not checked, or off
// by one, for a create (0) or an update (`--expected-revision`); its own
// revision (1, a new operation) not checked.
#[test]
fn a_pending_operation_is_at_the_revisions_the_service_inserts() {
    let with = |kind: &str, expected: &str, revision: &str| {
        pending(
            &operation("ten_a", kind, expected, "pending")
                .replace(r#""revision":1"#, &format!(r#""revision":{revision}"#)),
        )
    };
    assert!(is_pending(
        create(true).answer(202, &with(CREATE_KIND, "0", "1"))
    ));
    assert!(is_pending(
        update(true).answer(202, &with(UPDATE_KIND, "7", "1"))
    ));
    for (expected, revision) in [("1", "1"), ("7", "1"), ("0", "2"), ("0", "0")] {
        assert_eq!(
            create(true)
                .answer(202, &with(CREATE_KIND, expected, revision))
                .unwrap_err(),
            SHAPE,
            "create {expected} {revision}"
        );
    }
    for (expected, revision) in [("6", "1"), ("8", "1"), ("0", "1"), ("7", "2"), ("7", "0")] {
        assert_eq!(
            update(true)
                .answer(202, &with(UPDATE_KIND, expected, revision))
                .unwrap_err(),
            SHAPE,
            "update {expected} {revision}"
        );
    }
    // A negative revision is an integer the shape takes, never one the
    // service writes.
    for (expected, revision) in [("-1", "1"), ("0", "-1")] {
        assert_eq!(
            create(true)
                .answer(202, &with(CREATE_KIND, expected, revision))
                .unwrap_err(),
            SHAPE,
            "create {expected} {revision}"
        );
    }
    for (expected, revision) in [("-7", "1"), ("7", "-1")] {
        assert_eq!(
            update(true)
                .answer(202, &with(UPDATE_KIND, expected, revision))
                .unwrap_err(),
            SHAPE,
            "update {expected} {revision}"
        );
    }
    let negative = at_revision("ten_a", "tsrc_1", "enabled", -1).replace(NO_BOUNDS, BOUNDS);
    assert_eq!(
        create(true).answer(201, &applied(&negative)).unwrap_err(),
        SHAPE
    );
    // An update's expected revision below a stored source's 1: no
    // operation is of it.
    let zero =
        SourceWrite::update(value("ten_a"), value("tsrc_1"), b"{}", revision("0"), true).unwrap();
    for expected in ["0", "1", "-1"] {
        assert_eq!(
            zero.answer(202, &with(UPDATE_KIND, expected, "1"))
                .unwrap_err(),
            SHAPE,
            "update {expected}"
        );
    }
}

// Mutants: an update's pending operation not tied to `--source` by its
// plan's `source_id`; the plan's text not parsed (a member of another name,
// or of another type, taken).
#[test]
fn a_pending_update_is_of_the_source_its_plan_names() {
    let updated = operation("ten_a", UPDATE_KIND, "7", "pending");
    let plan = r#""plan":"{\"name\":\"x\",\"source_id\":\"tsrc_1\"}""#;
    assert!(updated.contains(plan));
    let with = |other: &str| pending(&updated.replace(plan, &format!(r#""plan":"{other}""#)));
    assert!(is_pending(
        update(true).answer(202, &with(r#"{\"source_id\":\"tsrc_1\"}"#))
    ));
    for other in [
        r#"{\"name\":\"x\",\"source_id\":\"tsrc_2\"}"#,
        r#"{\"name\":\"x\"}"#,
        r#"{\"id\":\"tsrc_1\"}"#,
        r#"{\"source_id\":[\"tsrc_1\"]}"#,
        r#"{\"source_id\":null}"#,
        r#"{\"source_id\":\"tsrc_1\"} "#,
        r#"[\"tsrc_1\"]"#,
        r#"\"tsrc_1\""#,
        "",
    ] {
        assert_eq!(
            update(true).answer(202, &with(other)).unwrap_err(),
            SHAPE,
            "{other}"
        );
    }
    // Another source's update: its `--source` is not the plan's.
    let other =
        SourceWrite::update(value("ten_a"), value("tsrc_2"), b"{}", revision("7"), true).unwrap();
    assert_eq!(other.answer(202, &pending(&updated)).unwrap_err(), SHAPE);
    // A create's plan names no source (its `id` is the new one's).
    let created = operation("ten_a", CREATE_KIND, "0", "pending");
    assert!(!created.contains("source_id"));
    assert!(is_pending(create(true).answer(202, &pending(&created))));
}

// Mutants: a pending create's plan not compared with the body's `name`,
// `kind`, `exact_issuer` or `status`, or compared before the escapes of
// either are decoded; a member the body holds as no string compared; a
// create's plan taken although it is no JSON text, or JSON text of no
// object (`null`, an array, a scalar); a plan member the body holds as a
// string taken as a match when the plan lacks it or holds no string (H10).
#[test]
fn a_pending_create_plans_what_the_body_sent() {
    // The body's strings escaped; the plan's as the service escapes them,
    // in its text and again in the answer's string.
    let full = br#"{"name":"jwks-\u00e9-\"q\"-\\","kind":"uploaded_jwks","exact_issuer":"https:\/\/issuer.example\/a","status":"en\u0061bled"}"#;
    let write = SourceWrite::create(value("ten_a"), full, true).unwrap();
    let name = r#""name":"x""#;
    let plan = CREATE_PLAN.replace(name, r#""name":"jwks-é-\"q\"-\\""#);
    assert_ne!(plan, CREATE_PLAN);
    let created = |plan: &str| {
        let created = operation("ten_a", CREATE_KIND, "0", "pending");
        pending(&created.replace(&quoted(CREATE_PLAN), &quoted(plan)))
    };
    assert!(is_pending(write.answer(202, &created(&plan))));
    for (from, to) in [
        (r#"-\\""#, r#"-\\\\""#),
        (r#""jwks-é"#, r#""jwks-e"#),
        (r#""kind":"uploaded_jwks""#, r#""kind":"oidc_discovery""#),
        (r#"issuer.example/a""#, r#"issuer.example/b""#),
        (r#""status":"enabled""#, r#""status":"disabled""#),
        // H10: the plan lacks a member the body sends, or holds it as no
        // string.
        (r#","status":"enabled""#, ""),
        (r#""status":"enabled""#, r#""status":null"#),
        (r#""kind":"uploaded_jwks""#, r#""kind":["uploaded_jwks"]"#),
    ] {
        let other = plan.replace(from, to);
        assert_ne!(other, plan);
        assert_eq!(
            write.answer(202, &created(&other)).unwrap_err(),
            SHAPE,
            "{to}"
        );
    }
    // Only what the body holds as strings is compared, and the plan is
    // a JSON object's text whatever the body holds.
    let strings = br#"{"name":5,"kind":null,"exact_issuer":["x"],"status":{}}"#;
    let other = CREATE_PLAN
        .replace(name, r#""name":"y""#)
        .replace(r#""status":"enabled""#, r#""status":"disabled""#);
    for file in [&strings[..], b"{}"] {
        let write = SourceWrite::create(value("ten_a"), file, true).unwrap();
        assert!(is_pending(write.answer(202, &created(&other))));
        let unparsed = format!("x{CREATE_PLAN}");
        for plan in [
            unparsed.as_str(),
            "null",
            "[]",
            "[{}]",
            "1",
            r#""x""#,
            "true",
        ] {
            assert_eq!(
                write.answer(202, &created(plan)).unwrap_err(),
                SHAPE,
                "{plan}"
            );
        }
    }
}

// Mutants: a 202 taken as applied; a pending answer of 200 or 201
// accepted; the operation's kind, tenant,
// outcome or (an update's) expected revision not checked, or its shape not
// held to the operation read's (an empty `id`, or an empty or malformed
// `request_digest`, taken).
#[test]
fn a_pending_answer_is_a_202_of_the_writes_operation() {
    let created = operation("ten_a", CREATE_KIND, "0", "pending");
    let updated = operation("ten_a", UPDATE_KIND, "7", "pending");
    assert!(is_pending(create(true).answer(202, &pending(&created))));
    assert!(is_pending(update(true).answer(202, &pending(&updated))));
    let Ok(Written::Pending(object)) = update(true).answer(202, &pending(&updated)) else {
        panic!("pending");
    };
    assert_eq!(object.members().len(), 10);
    for (write, status, body) in [
        (create(true), 200, pending(&created)),
        (create(true), 201, pending(&created)),
        (update(false), 200, pending(&updated)),
        (disable(), 200, pending(&updated)),
        (create(true), 202, pending(&updated)),
        (update(true), 202, pending(&created)),
        (
            update(true),
            202,
            pending(&operation("ten_a", UPDATE_KIND, "6", "pending")),
        ),
        (
            create(true),
            202,
            pending(&operation("ten_b", CREATE_KIND, "0", "pending")),
        ),
        (
            create(true),
            202,
            pending(&operation("ten_a", CREATE_KIND, "0", "applied")),
        ),
        (
            create(true),
            202,
            pending(&created.replace(r#","revision":1"#, "")),
        ),
        (
            create(true),
            202,
            pending(&created.replace(r#""id":"op_1""#, r#""id":"""#)),
        ),
        (
            update(true),
            202,
            pending(&updated.replace(r#""id":"op_1""#, r#""id":"""#)),
        ),
        (
            create(true),
            202,
            pending(&created.replace(r#""tenant_id":"ten_a""#, r#""tenant_id":null"#)),
        ),
        (
            create(true),
            202,
            applied(&source("ten_a", "tsrc_1", "enabled")),
        ),
        (
            create(true),
            202,
            format!(r#"{{"result":"applied","operation":{created}}}"#).into_bytes(),
        ),
        (
            create(true),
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
    // An empty or malformed `request_digest`, none the service writes.
    for (write, good) in [(create(true), &created), (update(true), &updated)] {
        for operation in off_digests(good) {
            assert_eq!(
                write.answer(202, &pending(&operation)).unwrap_err(),
                SHAPE,
                "{operation}"
            );
        }
    }
}

// Mutants: a 2xx to a create sent without the acknowledgement (which the
// service refuses, `authorize_widening_write`) taken as applied, pending or
// of another shape, or one to a create sent with it taken as that
// contradiction.
#[test]
fn any_2xx_to_an_unacknowledged_create_contradicts_the_service() {
    let new = applied(&created_source("ten_a", "tsrc_1"));
    let queued = pending(&operation("ten_a", CREATE_KIND, "0", "pending"));
    assert!(is_applied(create(true).answer(201, &new)));
    assert!(is_pending(create(true).answer(202, &queued)));
    for (status, body) in [
        (201, &new),
        (202, &queued),
        (200, &new),
        (201, &queued),
        (204, &Vec::new()),
        (299, &b"{}".to_vec()),
    ] {
        assert_eq!(
            create(false).answer(status, body).unwrap_err(),
            UNACKNOWLEDGED,
            "{status}"
        );
    }
}

// Mutants: a 202 to an update sent without the acknowledgement, or to a
// disable (the service applies those at once or refuses them, never
// queues them), taken as pending or of another shape, or a disable's
// (which takes no flag) given the unacknowledged update's failure, or an
// update's the disable's; a 200 to such an update, the service's, or
// another 2xx (of another shape), taken as the contradiction; the
// operation of an unacknowledged update taken as pending.
#[test]
fn a_202_to_an_unacknowledged_update_or_a_disable_contradicts_the_service() {
    let updated = operation("ten_a", UPDATE_KIND, "7", "pending");
    let queued = pending(&updated);
    let bounded = applied(&source("ten_a", "tsrc_1", "enabled").replace(NO_BOUNDS, BOUNDS));
    let disabled = applied(&source("ten_a", "tsrc_1", "disabled"));
    let short = |file: &[u8]| {
        SourceWrite::update(value("ten_a"), value("tsrc_1"), file, revision("7"), false).unwrap()
    };
    assert!(is_pending(update(true).answer(202, &queued)));
    assert!(is_applied(update(false).answer(200, &bounded)));
    assert_eq!(update(false).answer(201, &bounded).unwrap_err(), SHAPE);
    assert_eq!(disable().answer(204, &Vec::new()).unwrap_err(), SHAPE);
    for write in [update(false), short(br#"{"status":"disabled"}"#), disable()] {
        for body in [&queued, &bounded, &disabled, &b"{}".to_vec()] {
            assert_eq!(
                write.answer(202, body).unwrap_err(),
                unqueued(&write),
                "{:?} {}",
                write.verb(),
                String::from_utf8_lossy(body)
            );
        }
    }
    // The operation itself is never an unacknowledged update's.
    let operation = json::parse(updated.as_bytes()).unwrap();
    assert!(update(true).is_pending(&operation));
    assert!(!update(false).is_pending(&operation));
    assert!(!disable().is_pending(&operation));
}

// Mutants: a failure after a status that contradicts the service (any 2xx
// to an unacknowledged create, the 202 to an unacknowledged update or a
// disable) kept as that failure (whose reconcile says nothing was created,
// or that nothing is pending), or one after a status that does not (a
// 200, a 2xx cut before its digits tell it is 202, no 2xx, or any to an
// acknowledged write) taken as the contradiction.
#[test]
fn a_failure_after_a_contradicting_status_is_that_contradiction() {
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    let (other, success, pending) = (Seen::Other, Seen::Success, Seen::Pending);
    let short = SourceWrite::update(
        value("ten_a"),
        value("tsrc_1"),
        br#"{"status":"disabled"}"#,
        revision("7"),
        false,
    )
    .unwrap();
    for (write, seen, failure) in [
        (create(false), success, UNACKNOWLEDGED),
        (create(false), pending, UNACKNOWLEDGED),
        (create(false), other, cut),
        (update(false), pending, UNACKNOWLEDGED_PENDING),
        (update(false), success, cut),
        (update(false), other, cut),
        (short, pending, UNACKNOWLEDGED_PENDING),
        (disable(), pending, NEVER_PENDING),
        (disable(), success, cut),
        (create(true), success, cut),
        (create(true), pending, cut),
        (update(true), pending, cut),
        (update(true), success, cut),
    ] {
        assert_eq!(
            write.failed(cut, seen),
            failure,
            "{:?} {seen:?}",
            write.verb()
        );
        if failure != cut {
            assert_eq!(write.failed(RemoteError::WriteTotalWait, seen), failure);
        }
    }
}

// Mutants: the body's `name`, `kind` (a create's), `exact_issuer` or
// `status` not compared with the applied source's, or compared before its
// escapes are decoded; an update's `kind`, or a member the body holds as
// no string, compared; a member compared in a pending update's plan.
#[test]
fn an_applied_source_holds_what_the_body_sent() {
    let full = br#"{"name":"\u0078","kind":"uploaded_jwks","exact_issuer":"https:\/\/issuer.example\/a","status":"enabled"}"#;
    let new = created_source("ten_a", "tsrc_1");
    let create = SourceWrite::create(value("ten_a"), full, true).unwrap();
    assert!(is_applied(create.answer(201, &applied(&new))));
    let update = |file: &[u8]| {
        SourceWrite::update(value("ten_a"), value("tsrc_1"), file, revision("7"), true).unwrap()
    };
    let stored = source("ten_a", "tsrc_1", "enabled").replace(NO_BOUNDS, BOUNDS);
    let sent = br#"{"name":"x","exact_issuer":"https://issuer.example/a","status":"enabled"}"#;
    assert!(is_applied(update(sent).answer(200, &applied(&stored))));
    // An update's `kind` is immutable (the service refuses it, 400), and
    // a member held as no string is the service's 400: neither compared.
    for file in [
        &br#"{"kind":"oidc_discovery","name":"x"}"#[..],
        br#"{"name":5,"exact_issuer":null,"status":["disabled"]}"#,
    ] {
        assert!(is_applied(update(file).answer(200, &applied(&stored))));
    }
    for (from, to) in [
        (r#""name":"x""#, r#""name":"y""#),
        (r#""name":"x""#, r#""name":"X""#),
        (r#""kind":"uploaded_jwks""#, r#""kind":"oidc_discovery""#),
        (r#"issuer.example/a""#, r#"issuer.example/b""#),
        (r#""status":"enabled""#, r#""status":"disabled""#),
    ] {
        let other = new.replace(from, to);
        assert_ne!(other, new);
        assert_eq!(create.answer(201, &applied(&other)).unwrap_err(), SHAPE);
        let other = stored.replace(from, to);
        if other != stored && from != r#""kind":"uploaded_jwks""# {
            assert_eq!(
                update(sent).answer(200, &applied(&other)).unwrap_err(),
                SHAPE
            );
        }
    }
    let other_kind = stored.replace(r#""kind":"uploaded_jwks""#, r#""kind":"oidc_discovery""#);
    assert!(is_applied(update(sent).answer(200, &applied(&other_kind))));
    // A pending update's plan is not compared with the body.
    let queued = pending(&operation("ten_a", UPDATE_KIND, "7", "pending"));
    assert!(is_pending(update(br#"{"name":"y"}"#).answer(202, &queued)));
}

// Mutants: any 2xx (whole, or failed after its status line) to an update
// sent without `--acknowledge-widening` whose body sends the status
// `enabled` (decoded) taken as applied, pending or the 202's
// contradiction; one sent with the flag, or one of another status, taken
// as this contradiction.
#[test]
fn any_2xx_to_an_unacknowledged_update_to_enabled_contradicts_the_service() {
    let update = |file: &[u8], flag| {
        SourceWrite::update(value("ten_a"), value("tsrc_1"), file, revision("7"), flag).unwrap()
    };
    let enabled = applied(&source("ten_a", "tsrc_1", "enabled").replace(NO_BOUNDS, BOUNDS));
    let disabled = applied(&source("ten_a", "tsrc_1", "disabled").replace(NO_BOUNDS, BOUNDS));
    let queued = pending(&operation("ten_a", UPDATE_KIND, "7", "pending"));
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    for file in [
        &br#"{"name":"x","status":"enabled"}"#[..],
        br#"{"status":"en\u0061bled"}"#,
    ] {
        let write = update(file, false);
        for (status, body) in [
            (200, &enabled),
            (201, &enabled),
            (204, &b"".to_vec()),
            (202, &queued),
        ] {
            assert_eq!(
                write.answer(status, body).unwrap_err(),
                UNACKNOWLEDGED,
                "{status}"
            );
        }
        for seen in [Seen::Success, Seen::Pending] {
            assert_eq!(write.failed(cut, seen), UNACKNOWLEDGED, "{seen:?}");
        }
        assert_eq!(write.failed(cut, Seen::Other), cut);
        let acknowledged = update(file, true);
        assert!(is_applied(acknowledged.answer(200, &enabled)));
        assert!(is_pending(acknowledged.answer(202, &queued)));
        assert_eq!(acknowledged.failed(cut, Seen::Success), cut);
    }
    // A full replacement to `disabled`: applied at once when disable-only.
    let write = update(br#"{"name":"x","status":"disabled"}"#, false);
    assert!(is_applied(write.answer(200, &disabled)));
    assert_eq!(write.failed(cut, Seen::Success), cut);
    assert_eq!(
        write.answer(202, &queued).unwrap_err(),
        UNACKNOWLEDGED_PENDING
    );
}
