use super::*;
use crate::remote::http::{MAX_WRITE_BODY_BYTES, Method};

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

/// A create's `--body` file.
const CREATE_FILE: &[u8] = br#"{"tenant_id":"ten_\u0061","allowed_profiles":["human_session","\u0077if"],"allowed_scopes":["read"],"constraint_versions":[],"status":"enabled"}"#;

/// An update's `--body` file: the full replacement.
const UPDATE_FILE: &[u8] = br#"{"allowed_profiles":["human_session","wif"],"allowed_scopes":["read"],"constraint_versions":[{"v":1}],"status":"disabled"}"#;

/// The create of [`CREATE_FILE`] for `rsrv_1`.
fn create() -> AssignmentWrite {
    AssignmentWrite::create(value("rsrv_1"), CREATE_FILE).unwrap()
}

/// The update of `ata_2` of `rsrv_1` at revision 4 from `file`.
fn update(file: &[u8]) -> AssignmentWrite {
    AssignmentWrite::update(value("rsrv_1"), value("ata_2"), file, revision("4")).unwrap()
}

/// The disable of `ata_2` of `rsrv_1` at revision 4.
fn disable() -> AssignmentWrite {
    AssignmentWrite::disable(value("rsrv_1"), value("ata_2"), revision("4"))
}

/// A tenant assignment of `rsrv_1` and `ten_a` as a `get` reads it,
/// `constraint_versions` a JSON value.
fn assignment(id: &str, status: &str, versions: &str, revision: u32) -> String {
    format!(
        r#"{{"id":"{id}","resource_server_id":"rsrv_1","tenant_id":"ten_a","allowed_profiles":["human_session","wif"],"allowed_scopes":["read"],"constraint_versions":{versions},"status":"{status}","revision":{revision}}}"#
    )
}

fn applied(object: &str) -> Vec<u8> {
    format!(r#"{{"result":"applied","object":{object}}}"#).into_bytes()
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);
const UNACCEPTED: RemoteError = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);

/// `object` with its `allowed_profiles` and `allowed_scopes` (as
/// [`assignment`] writes them) replaced by `profiles` and `scopes`.
fn listed(object: &str, profiles: &str, scopes: &str) -> String {
    object
        .replace(
            r#""allowed_profiles":["human_session","wif"]"#,
            &format!(r#""allowed_profiles":{profiles}"#),
        )
        .replace(
            r#""allowed_scopes":["read"]"#,
            &format!(r#""allowed_scopes":{scopes}"#),
        )
}

/// The answers whose lists are not those [`CREATE_FILE`] and
/// [`UPDATE_FILE`] send (`["human_session","wif"]` and `["read"]`), in
/// order and with their duplicates, to `object`.
fn other_lists(object: &str) -> Vec<String> {
    let both = r#"["human_session","wif"]"#;
    [
        (r#"["wif","human_session"]"#, r#"["read"]"#),
        (r#"["human_session","wif","wif"]"#, r#"["read"]"#),
        ("[]", r#"["read"]"#),
        (both, "[]"),
        (both, r#"["read","read"]"#),
        (both, r#"["write"]"#),
    ]
    .into_iter()
    .map(|(profiles, scopes)| listed(object, profiles, scopes))
    .collect()
}

fn is_applied(write: &AssignmentWrite, status: u16, object: &str) -> bool {
    matches!(
        write.answer(status, &applied(object)),
        Ok(Written::Applied(_))
    )
}

// Mutants: the create not a `POST` to the server's assignments of the file
// as given; an update's revision dropped, or its server or assignment
// dropped from the path; the disable's body not exactly the short disable;
// a resource server's route taken; `Debug` showing a value; a verb
// swapped.
#[test]
fn each_write_sends_its_route_and_body() {
    let update_body = r#"{"allowed_profiles":["human_session","wif"],"allowed_scopes":["read"],"constraint_versions":[{"v":1}],"status":"disabled","expected_revision":4}"#;
    let create_body = String::from_utf8(CREATE_FILE.to_vec()).unwrap();
    for (write, method, target, body, verb) in [
        (
            create(),
            Method::Post,
            "POST /admin/v1/resource-servers/rsrv_1/tenant-assignments HTTP/1.1\r\n",
            create_body.as_str(),
            AssignmentVerb::Create,
        ),
        (
            update(UPDATE_FILE),
            Method::Patch,
            "PATCH /admin/v1/resource-servers/rsrv_1/tenant-assignments/ata_2 HTTP/1.1\r\n",
            update_body,
            AssignmentVerb::Update,
        ),
        (
            disable(),
            Method::Patch,
            "PATCH /admin/v1/resource-servers/rsrv_1/tenant-assignments/ata_2 HTTP/1.1\r\n",
            r#"{"status":"disabled","expected_revision":4}"#,
            AssignmentVerb::Disable,
        ),
    ] {
        let request = write.request();
        assert_eq!(request.method(), method);
        assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        let text = String::from_utf8(request.bytes("h:1", true)).unwrap();
        assert!(text.starts_with(target), "{text}");
        assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{text}");
        assert_eq!(write.verb(), verb);
        assert_eq!(format!("{write:?}"), "AssignmentWrite(..)");
    }
}

// Mutants: the create's applied status not 201; its `tenant_id` or
// `status` not compared with the body's (or its escape not decoded); its
// `resource_server_id` not the `--resource-server`; its revision not 1; a
// `null` `constraint_versions` taken, or a number of versions not the
// body's; the shape not checked (a resource server taken, a member more or
// out of order); the lists not compared with the body's, or the file's
// escapes in them not decoded.
#[test]
fn an_applied_create_is_the_assignment_sent() {
    let write = create();
    let good = assignment("ata_9", "enabled", "[]", 1);
    assert!(is_applied(&write, 201, &good));
    for object in other_lists(&good) {
        assert_eq!(
            write.answer(201, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    for object in [
        good.replace("ten_a", "ten_b"),
        good.replace(r#""rsrv_1""#, r#""rsrv_2""#),
        assignment("ata_9", "disabled", "[]", 1),
        assignment("ata_9", "enabled", "[]", 2),
        assignment("ata_9", "enabled", "null", 1),
        assignment("ata_9", "enabled", "[1]", 1),
        assignment("ata_9", "enabled", "{}", 1),
        good.replace(r#""allowed_scopes""#, r#""scopes""#),
        format!("{},\"x\":1}}", good.trim_end_matches('}')),
        r#"{"id":"rsrv_9","audience":"https://api.example/a","name":"API","allowed_profiles":["human_session","wif"],"scopes":["read"],"constraint_versions":[],"status":"enabled","revision":1}"#.to_owned(),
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
}

// Mutants: a 2xx (success) status, whole or failed after its status line,
// to a create or full update whose body the service refuses taken as
// applied, or as a shape or pending failure; a resource server's body
// taken for an assignment's; the short disable or a disable taken for one.
#[test]
fn a_success_to_a_body_the_service_refuses_is_a_contradiction() {
    let good = assignment("ata_2", "disabled", r#"[{"v":1}]"#, 5);
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    for write in [
        AssignmentWrite::create(value("rsrv_1"), br#"{"tenant_id":7}"#).unwrap(),
        AssignmentWrite::create(value("rsrv_1"), br#"{"tenant_id":"ten_a","allowed_profiles":["wif"],"scopes":["read"],"constraint_versions":[],"status":"enabled"}"#).unwrap(),
        update(br#"{"tenant_id":"ten_a","allowed_profiles":["wif"],"allowed_scopes":[],"constraint_versions":[],"status":"enabled"}"#),
        update(br#"{"status":"enabled"}"#),
    ] {
        for status in [200, 201, 202, 204] {
            assert_eq!(
                write.answer(status, &applied(&good)).err(),
                Some(UNACCEPTED),
                "{status}"
            );
        }
        assert_eq!(write.failed(cut, Seen::Success), UNACCEPTED);
        assert_eq!(write.failed(cut, Seen::Pending), UNACCEPTED);
        assert_eq!(write.failed(cut, Seen::Other), cut);
        assert!(write.sends_unaccepted_body());
    }
    for write in [
        create(),
        update(UPDATE_FILE),
        disable(),
        update(br#"{"status":"disabled"}"#),
    ] {
        assert_eq!(write.failed(cut, Seen::Success), cut);
        assert_eq!(write.refused(), None);
        assert!(!write.sends_unaccepted_body());
    }
}

// Mutants: an update's or a disable's applied status not 200; its `id` not
// the `--assignment`, or its `resource_server_id` not the
// `--resource-server`; its revision not the successor of
// `--expected-revision`; the short disable's `null` `constraint_versions`
// refused, or taken from a full replacement; a short disable not held to
// `disabled`; the update's `status`, lists or number of versions not
// compared with the body's; the short disable's lists or versions compared.
#[test]
fn an_applied_update_or_disable_is_the_assignment_at_its_next_revision() {
    let full = update(UPDATE_FILE);
    let good = assignment("ata_2", "disabled", r#"[{"v":1}]"#, 5);
    assert!(is_applied(&full, 200, &good));
    let rendered = assignment("ata_2", "disabled", r#"[{"v":1.0}]"#, 5);
    assert!(is_applied(&full, 200, &rendered));
    for object in other_lists(&good) {
        assert_eq!(
            full.answer(200, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    for object in [
        assignment("ata_3", "disabled", r#"[{"v":1}]"#, 5),
        good.replace(r#""rsrv_1""#, r#""rsrv_2""#),
        assignment("ata_2", "enabled", r#"[{"v":1}]"#, 5),
        assignment("ata_2", "disabled", r#"[{"v":1}]"#, 4),
        assignment("ata_2", "disabled", "null", 5),
        assignment("ata_2", "disabled", "[]", 5),
        assignment("ata_2", "disabled", r#"[{"v":1},{"v":1}]"#, 5),
    ] {
        assert_eq!(
            full.answer(200, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    assert_eq!(full.answer(201, &applied(&good)).err(), Some(SHAPE));
    // The short disable, by `disable` or by an update of that one member.
    let short = update(br#"{"status":"disabled"}"#);
    for write in [disable(), short] {
        for versions in ["[]", "null", "[1,2]"] {
            let object = assignment("ata_2", "disabled", versions, 5);
            assert!(is_applied(&write, 200, &object), "{object}");
            assert!(is_applied(&write, 200, &listed(&object, "[]", "[]")));
        }
        for object in [
            assignment("ata_2", "enabled", "[]", 5),
            assignment("ata_2", "disabled", "[]", 4),
            assignment("ata_1", "disabled", "null", 5),
            assignment("ata_2", "disabled", "[]", 5).replace(r#""rsrv_1""#, r#""rsrv_2""#),
        ] {
            assert_eq!(
                write.answer(200, &applied(&object)).err(),
                Some(SHAPE),
                "{object}"
            );
        }
    }
    assert!(disable().is_short_disable());
    assert!(!full.is_short_disable());
    assert!(!create().is_short_disable());
    let zero = AssignmentWrite::disable(value("rsrv_1"), value("ata_2"), revision("0"));
    let first = assignment("ata_2", "disabled", "[]", 1);
    assert_eq!(zero.answer(200, &applied(&first)).err(), Some(SHAPE));
}

// Mutants: the 202 to any write not taken for the contradiction (whole, or
// failed after its status line), or another 2xx taken for it.
#[test]
fn a_pending_answer_to_an_assignment_write_is_a_contradiction() {
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    for write in [create(), update(UPDATE_FILE), disable()] {
        let queued = br#"{"result":"pending","operation":{"id":"op_1"}}"#;
        assert_eq!(write.answer(202, queued).err(), Some(PENDING));
        assert_eq!(write.answer(202, b"").err(), Some(PENDING));
        assert_eq!(write.answer(204, b"").err(), Some(SHAPE));
        assert_eq!(write.answer(200, queued).err(), Some(SHAPE));
        assert_eq!(write.failed(cut, Seen::Pending), PENDING);
        assert_eq!(write.failed(cut, Seen::Success), cut);
        assert_eq!(write.contradicted(Seen::Success), None);
    }
}

// Mutants: a body fault not refused before anything is sent; an update's
// revision or the acknowledgement taken from the file.
#[test]
fn a_body_the_check_refuses_builds_no_write() {
    assert!(matches!(
        AssignmentWrite::create(value("rsrv_1"), b"[]"),
        Err(BodyError::Syntax(_))
    ));
    assert!(matches!(
        AssignmentWrite::create(value("rsrv_1"), br#"{"acknowledge_widening":true}"#),
        Err(BodyError::FlagMember(_))
    ));
    assert!(matches!(
        AssignmentWrite::update(
            value("rsrv_1"),
            value("ata_2"),
            br#"{"expected_revision":4}"#,
            revision("4")
        ),
        Err(BodyError::FlagMember(_))
    ));
}
