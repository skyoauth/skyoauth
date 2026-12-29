use super::*;
use crate::remote::http::{MAX_WRITE_BODY_BYTES, Method};

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

/// A create's `--body` file.
const CREATE_FILE: &[u8] = br#"{"audience":"https://api.example/\u0061","name":"API","allowed_profiles":["human_session","\u0077if"],"scopes":["read"],"constraint_versions":[],"status":"enabled"}"#;

/// An update's `--body` file: the full replacement.
const UPDATE_FILE: &[u8] = br#"{"name":"API 2","allowed_profiles":["human_session","wif"],"scopes":["read"],"constraint_versions":[{"v":1}],"status":"disabled"}"#;

/// The create of [`CREATE_FILE`].
fn create() -> ServerWrite {
    ServerWrite::create(CREATE_FILE).unwrap()
}

/// The update of `rsrv_2` at revision 4 from `file`.
fn update(file: &[u8]) -> ServerWrite {
    ServerWrite::update(value("rsrv_2"), file, revision("4")).unwrap()
}

/// The disable of `rsrv_2` at revision 4.
fn disable() -> ServerWrite {
    ServerWrite::disable(value("rsrv_2"), revision("4"))
}

/// A resource server as a `get` reads it, `constraint_versions` a JSON
/// value.
fn server(id: &str, name: &str, status: &str, versions: &str, revision: u32) -> String {
    format!(
        r#"{{"id":"{id}","audience":"https://api.example/a","name":"{name}","allowed_profiles":["human_session","wif"],"scopes":["read"],"constraint_versions":{versions},"status":"{status}","revision":{revision}}}"#
    )
}

fn applied(object: &str) -> Vec<u8> {
    format!(r#"{{"result":"applied","object":{object}}}"#).into_bytes()
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);
const UNACCEPTED: RemoteError = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);

/// `object` with its `allowed_profiles` and `scopes` (as [`server`] writes
/// them) replaced by `profiles` and `scopes`.
fn listed(object: &str, profiles: &str, scopes: &str) -> String {
    object
        .replace(
            r#""allowed_profiles":["human_session","wif"]"#,
            &format!(r#""allowed_profiles":{profiles}"#),
        )
        .replace(r#""scopes":["read"]"#, &format!(r#""scopes":{scopes}"#))
}

/// The answers whose lists are not those [`CREATE_FILE`] and
/// [`UPDATE_FILE`] send (`["human_session","wif"]` and `["read"]`), in
/// order and with their duplicates, to `object`.
fn other_lists(object: &str) -> Vec<String> {
    let both = r#"["human_session","wif"]"#;
    [
        (r#"["wif","human_session"]"#, r#"["read"]"#),
        (r#"["human_session","wif","wif"]"#, r#"["read"]"#),
        (r#"["human_session"]"#, r#"["read"]"#),
        ("[]", r#"["read"]"#),
        (both, "[]"),
        (both, r#"["read","read"]"#),
        (both, r#"["write"]"#),
        (both, r#"["READ"]"#),
    ]
    .into_iter()
    .map(|(profiles, scopes)| listed(object, profiles, scopes))
    .collect()
}

fn is_applied(write: &ServerWrite, status: u16, object: &str) -> bool {
    matches!(
        write.answer(status, &applied(object)),
        Ok(Written::Applied(_))
    )
}

// Mutants: the create not a `POST` of the file as given (re-encoded, a
// member appended); an update's revision dropped, or its server dropped
// from the path; the disable's body not exactly the short disable (the
// acknowledgement, another status, the file's body); a route under a
// tenant; `Debug` showing a value; a verb swapped.
#[test]
fn each_write_sends_its_route_and_body() {
    let update_body = r#"{"name":"API 2","allowed_profiles":["human_session","wif"],"scopes":["read"],"constraint_versions":[{"v":1}],"status":"disabled","expected_revision":4}"#;
    let create_body = String::from_utf8(CREATE_FILE.to_vec()).unwrap();
    for (write, method, target, body, verb) in [
        (
            create(),
            Method::Post,
            "POST /admin/v1/resource-servers HTTP/1.1\r\n",
            create_body.as_str(),
            ServerVerb::Create,
        ),
        (
            update(UPDATE_FILE),
            Method::Patch,
            "PATCH /admin/v1/resource-servers/rsrv_2 HTTP/1.1\r\n",
            update_body,
            ServerVerb::Update,
        ),
        (
            disable(),
            Method::Patch,
            "PATCH /admin/v1/resource-servers/rsrv_2 HTTP/1.1\r\n",
            r#"{"status":"disabled","expected_revision":4}"#,
            ServerVerb::Disable,
        ),
    ] {
        let request = write.request();
        assert_eq!(request.method(), method);
        assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        let text = String::from_utf8(request.bytes("h:1", true)).unwrap();
        assert!(text.starts_with(target), "{text}");
        assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{text}");
        assert_eq!(write.verb(), verb);
        assert_eq!(format!("{write:?}"), "ServerWrite(..)");
    }
}

// Mutants: the create's applied status not 201; its `audience`, `name` or
// `status` not compared with the body's (or its escape not decoded); its
// revision not 1; a `null` `constraint_versions` taken; the shape not
// checked (a member more, fewer, out of order, a profile or a scope the
// column refuses); the lists not compared with the body's (reordered,
// deduplicated, of another element), or the file's escapes in them not
// decoded; the number of versions not compared with the body's.
#[test]
fn an_applied_create_is_the_resource_server_sent() {
    let write = create();
    let good = server("rsrv_9", "API", "enabled", "[]", 1);
    assert!(is_applied(&write, 201, &good));
    // The body sends no version: an answer of one or more is not its.
    for versions in ["[1]", r#"[1,{"a":[null]}]"#, "[[]]"] {
        let object = server("rsrv_9", "API", "enabled", versions, 1);
        assert_eq!(
            write.answer(201, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    for object in other_lists(&good) {
        assert_eq!(
            write.answer(201, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    for object in [
        good.replace("https://api.example/a", "https://api.example/b"),
        good.replace("https://api.example/a", r"https://api.example/\u0061"),
        server("rsrv_9", "api", "enabled", "[]", 1),
        server("rsrv_9", "API", "disabled", "[]", 1),
        server("rsrv_9", "API", "enabled", "[]", 2),
        server("rsrv_9", "API", "enabled", "null", 1),
        server("rsrv_9", "API", "enabled", "{}", 1),
        server("", "API", "enabled", "[]", 1),
        server("rsrv_9", "", "enabled", "[]", 1),
        good.replace(r#""wif""#, r#""WIF""#),
        good.replace(r#""read""#, r#""a b""#),
        good.replace(r#""read""#, r#""""#),
        good.replace(r#","revision":1"#, ""),
        format!("{},\"x\":1}}", good.trim_end_matches('}')),
        good.replace(r#""id":"rsrv_9","#, "")
            .replace(r#""revision":1}"#, r#""revision":1,"id":"rsrv_9"}"#),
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
// applied, or as a shape or pending failure; a failure before any 2xx, or
// the service's 400, taken for it; the short disable or a disable taken
// for one.
#[test]
fn a_success_to_a_body_the_service_refuses_is_a_contradiction() {
    let good = server("rsrv_2", "API 2", "disabled", r#"[{"v":1}]"#, 5);
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    let refused = br#"{"error":"invalid_request"}"#;
    for write in [
        ServerWrite::create(br#"{"audience":7}"#).unwrap(),
        ServerWrite::create(br#"{"audience":"https://api.example/a","name":"API","allowed_profiles":["wif"],"scopes":["read"],"constraint_versions":[],"status":"enabled","extra":1}"#).unwrap(),
        update(br#"{"status":"enabled"}"#),
        update(br#"{"name":"API 2","status":"disabled"}"#),
    ] {
        for status in [200, 201, 202, 204] {
            assert_eq!(
                write.answer(status, &applied(&good)).err(),
                Some(UNACCEPTED),
                "{status}"
            );
        }
        assert_eq!(write.answer(202, b"").err(), Some(UNACCEPTED));
        // A 400 is the session's refusal, before any answer is checked:
        // here it is no contradiction.
        assert_eq!(write.answer(400, refused).err(), Some(SHAPE));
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
        assert_eq!(write.contradicted(Seen::Success), None);
        assert_eq!(write.refused(), None);
        assert!(!write.sends_unaccepted_body());
    }
}

// Mutants: an update's or a disable's applied status not 200; its `id` not
// the `--resource-server`; its revision not the successor of
// `--expected-revision`, or one taken from 0 or past the largest; the
// short disable's `null` `constraint_versions` refused, or taken from a full
// replacement; a short disable not held to `disabled`; the update's `name`,
// `status` or lists not compared with the body's, or its number of
// versions; a version's own JSON compared (the service renders it again);
// the short disable's lists or versions compared.
#[test]
fn an_applied_update_or_disable_is_the_resource_server_at_its_next_revision() {
    let full = update(UPDATE_FILE);
    let good = server("rsrv_2", "API 2", "disabled", r#"[{"v":1}]"#, 5);
    assert!(is_applied(&full, 200, &good));
    // One version, as the service renders it again.
    let rendered = server("rsrv_2", "API 2", "disabled", r#"[{"v":1.0,"w":[]}]"#, 5);
    assert!(is_applied(&full, 200, &rendered));
    for versions in ["[]", r#"[{"v":1},{"v":1}]"#] {
        let object = server("rsrv_2", "API 2", "disabled", versions, 5);
        assert_eq!(
            full.answer(200, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    for object in other_lists(&good) {
        assert_eq!(
            full.answer(200, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    for object in [
        server("rsrv_3", "API 2", "disabled", r#"[{"v":1}]"#, 5),
        server("rsrv_2", "API", "disabled", r#"[{"v":1}]"#, 5),
        server("rsrv_2", "API 2", "enabled", r#"[{"v":1}]"#, 5),
        server("rsrv_2", "API 2", "disabled", r#"[{"v":1}]"#, 4),
        server("rsrv_2", "API 2", "disabled", r#"[{"v":1}]"#, 6),
        server("rsrv_2", "API 2", "disabled", "null", 5),
    ] {
        assert_eq!(
            full.answer(200, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    assert_eq!(full.answer(201, &applied(&good)).err(), Some(SHAPE));
    // The short disable, by `disable` or by an update of that one member:
    // a disabled resource server, its versions an array or `null`.
    let short = update(br#" {"status":"disabled"} "#);
    for write in [disable(), short] {
        for versions in ["[]", "null", r#"[{"v":1}]"#, "[1,2,3]"] {
            let object = server("rsrv_2", "any", "disabled", versions, 5);
            assert!(is_applied(&write, 200, &object), "{object}");
            assert!(is_applied(&write, 200, &listed(&object, "[]", "[]")));
        }
        for object in [
            server("rsrv_2", "any", "enabled", "[]", 5),
            server("rsrv_2", "any", "disabled", "[]", 4),
            server("rsrv_1", "any", "disabled", "null", 5),
        ] {
            assert_eq!(
                write.answer(200, &applied(&object)).err(),
                Some(SHAPE),
                "{object}"
            );
        }
        assert_eq!(
            write
                .answer(201, &applied(&server("rsrv_2", "x", "disabled", "[]", 5)))
                .err(),
            Some(SHAPE)
        );
    }
    assert!(disable().is_short_disable());
    assert!(update(br#"{"status":"disabled"}"#).is_short_disable());
    assert!(!full.is_short_disable());
    assert!(!update(br#"{"status":"enabled"}"#).is_short_disable());
    assert!(!create().is_short_disable());
    // No stored revision is 0, and the largest has no successor.
    let zero = ServerWrite::disable(value("rsrv_2"), revision("0"));
    let first = server("rsrv_2", "x", "disabled", "[]", 1);
    assert_eq!(zero.answer(200, &applied(&first)).err(), Some(SHAPE));
    let largest = ServerWrite::disable(value("rsrv_2"), revision("9223372036854775807"));
    let past = first.replace(r#""revision":1"#, r#""revision":9223372036854775808"#);
    assert_eq!(largest.answer(200, &applied(&past)).err(), Some(SHAPE));
    let at_largest = ServerWrite::disable(value("rsrv_2"), revision("9223372036854775806"));
    let last = first.replace(r#""revision":1"#, r#""revision":9223372036854775807"#);
    assert!(is_applied(&at_largest, 200, &last));
}

// Mutants: the 202 to any write not taken for the contradiction (whole,
// or failed after its status line), or another 2xx or a failure before any
// 2xx taken for it; a pending answer accepted.
#[test]
fn a_pending_answer_to_a_resource_server_write_is_a_contradiction() {
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    for write in [create(), update(UPDATE_FILE), disable()] {
        let queued = br#"{"result":"pending","operation":{"id":"op_1"}}"#;
        assert_eq!(write.answer(202, queued).err(), Some(PENDING));
        assert_eq!(write.answer(202, b"").err(), Some(PENDING));
        assert_eq!(write.answer(204, b"").err(), Some(SHAPE));
        assert_eq!(write.answer(200, queued).err(), Some(SHAPE));
        assert_eq!(write.answer(201, queued).err(), Some(SHAPE));
    }
    for write in [create(), update(UPDATE_FILE), disable()] {
        assert_eq!(write.failed(cut, Seen::Pending), PENDING);
        assert_eq!(write.failed(cut, Seen::Success), cut);
        assert_eq!(write.failed(cut, Seen::Other), cut);
        assert_eq!(write.contradicted(Seen::Success), None);
    }
}

// Mutants: a body fault not refused before anything is sent; the
// acknowledgement or an update's revision taken from the file.
#[test]
fn a_body_the_check_refuses_builds_no_write() {
    for file in [&b"{"[..], b"[]", br#"{"a":1,"a":2}"#] {
        assert!(matches!(
            ServerWrite::create(file),
            Err(BodyError::Syntax(_))
        ));
    }
    assert!(matches!(
        ServerWrite::create(br#"{"acknowledge_widening":true}"#),
        Err(BodyError::FlagMember(_))
    ));
    assert!(matches!(
        ServerWrite::update(
            value("rsrv_2"),
            br#"{"expected_revision":4}"#,
            revision("4")
        ),
        Err(BodyError::FlagMember(_))
    ));
}
