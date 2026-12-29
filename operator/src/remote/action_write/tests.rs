use super::*;
use crate::remote::http::{MAX_WRITE_BODY_BYTES, Method};

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

/// A create's `--body` file, with escapes in a string and in a list.
const CREATE_FILE: &[u8] = br#"{"action_name":"orders.\u0072ead","required_scopes":["read","orders","read"],"accepted_profiles":["human_session","\u0077if"],"required_resource_dimensions":["region"],"live_check_required":true,"stream_capable":true,"max_stream_duration_seconds":3600,"max_session_lease_seconds":7,"status":"enabled"}"#;

/// An update's `--body` file: the full replacement.
const UPDATE_FILE: &[u8] = br#"{"required_scopes":["read","orders","read"],"accepted_profiles":["human_session","wif"],"required_resource_dimensions":["region"],"live_check_required":true,"stream_capable":true,"max_stream_duration_seconds":3600,"max_session_lease_seconds":7,"status":"disabled"}"#;

/// The stream settings both files send, as an answer writes them.
const STREAM: &str =
    r#""stream_capable":true,"max_stream_duration_seconds":3600,"max_session_lease_seconds":7"#;

/// The create of [`CREATE_FILE`] for `rsrv_1`.
fn create() -> ActionWrite {
    ActionWrite::create(value("rsrv_1"), CREATE_FILE).unwrap()
}

/// The update of `act_2` of `rsrv_1` at revision 4 from `file`.
fn update(file: &[u8]) -> ActionWrite {
    ActionWrite::update(value("rsrv_1"), value("act_2"), file, revision("4")).unwrap()
}

/// An action of `rsrv_1` named `orders.read` as a `get` reads it, with the
/// lists, the flag and the stream settings both files send.
fn action(id: &str, status: &str, revision: u32) -> String {
    format!(
        r#"{{"id":"{id}","resource_server_id":"rsrv_1","action_name":"orders.read","required_scopes":["read","orders","read"],"accepted_profiles":["human_session","wif"],"required_resource_dimensions":["region"],"live_check_required":true,{STREAM},"status":"{status}","revision":{revision}}}"#
    )
}

fn applied(object: &str) -> Vec<u8> {
    format!(r#"{{"result":"applied","object":{object}}}"#).into_bytes()
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);
const UNACCEPTED: RemoteError = RemoteError::WriteFailed(ReadFailure::UnacceptedBody);

/// The answers that differ from what both files send in one value each: a
/// list in another order, with a duplicate more or less, one element more
/// or less or another, the other `live_check_required` or
/// `stream_capable`, and another duration (`null` included) or lease, each
/// within its range (so the shape check takes it).
fn other_values(object: &str) -> Vec<String> {
    let scopes = r#""required_scopes":["read","orders","read"]"#;
    let profiles = r#""accepted_profiles":["human_session","wif"]"#;
    let dimensions = r#""required_resource_dimensions":["region"]"#;
    let capable = r#""stream_capable":true"#;
    let duration = r#""max_stream_duration_seconds":3600"#;
    let lease = r#""max_session_lease_seconds":7"#;
    [
        (capable, r#""stream_capable":false"#),
        (duration, r#""max_stream_duration_seconds":3599"#),
        (duration, r#""max_stream_duration_seconds":1"#),
        (duration, r#""max_stream_duration_seconds":null"#),
        (lease, r#""max_session_lease_seconds":6"#),
        (lease, r#""max_session_lease_seconds":8"#),
        (lease, r#""max_session_lease_seconds":15"#),
        (scopes, r#""required_scopes":["orders","read","read"]"#),
        (scopes, r#""required_scopes":["read","orders"]"#),
        (
            scopes,
            r#""required_scopes":["read","orders","read","read"]"#,
        ),
        (scopes, r#""required_scopes":[]"#),
        (profiles, r#""accepted_profiles":["wif","human_session"]"#),
        (
            profiles,
            r#""accepted_profiles":["human_session","wif","wif"]"#,
        ),
        (profiles, r#""accepted_profiles":["human_session"]"#),
        (dimensions, r#""required_resource_dimensions":[]"#),
        (
            dimensions,
            r#""required_resource_dimensions":["region","region"]"#,
        ),
        (dimensions, r#""required_resource_dimensions":["team"]"#),
        (
            r#""live_check_required":true"#,
            r#""live_check_required":false"#,
        ),
    ]
    .into_iter()
    .map(|(from, to)| {
        assert!(object.contains(from), "{from}");
        object.replace(from, to)
    })
    .collect()
}

fn is_applied(write: &ActionWrite, status: u16, object: &str) -> bool {
    matches!(
        write.answer(status, &applied(object)),
        Ok(Written::Applied(_))
    )
}

// Mutants: the create not a `POST` to the server's actions of the file as
// given; an update's revision dropped, or its server or action dropped from
// the path; a tenant assignment's route taken; `Debug` showing a value; a
// verb swapped.
#[test]
fn each_write_sends_its_route_and_body() {
    let update_body = r#"{"required_scopes":["read","orders","read"],"accepted_profiles":["human_session","wif"],"required_resource_dimensions":["region"],"live_check_required":true,"stream_capable":true,"max_stream_duration_seconds":3600,"max_session_lease_seconds":7,"status":"disabled","expected_revision":4}"#;
    let create_body = String::from_utf8(CREATE_FILE.to_vec()).unwrap();
    for (write, method, target, body, verb) in [
        (
            create(),
            Method::Post,
            "POST /admin/v1/resource-servers/rsrv_1/actions HTTP/1.1\r\n",
            create_body.as_str(),
            ActionVerb::Create,
        ),
        (
            update(UPDATE_FILE),
            Method::Patch,
            "PATCH /admin/v1/resource-servers/rsrv_1/actions/act_2 HTTP/1.1\r\n",
            update_body,
            ActionVerb::Update,
        ),
    ] {
        let request = write.request();
        assert_eq!(request.method(), method);
        assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        let text = String::from_utf8(request.bytes("h:1", true)).unwrap();
        assert!(text.starts_with(target), "{text}");
        assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{text}");
        assert_eq!(write.verb(), verb);
        assert_eq!(format!("{write:?}"), "ActionWrite(..)");
    }
}

// Mutants: the create's applied status not 201; its `action_name` or
// `status` not compared with the body's (or its escape not decoded); its
// `resource_server_id` not the `--resource-server`; its revision not 1;
// the shape not checked (a tenant assignment taken, a member more or out
// of order); a list not compared with the body's element for element, in
// order and with its duplicates, or the file's escapes in it not decoded;
// `live_check_required` or a stream setting not compared; a stream setting
// out of its range, in another form or left out taken.
#[test]
fn an_applied_create_is_the_action_sent() {
    let write = create();
    let good = action("act_9", "enabled", 1);
    assert!(is_applied(&write, 201, &good));
    for object in other_values(&good) {
        assert_eq!(
            write.answer(201, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    for object in [
        good.replace("orders.read", "orders.write"),
        good.replace(r#""rsrv_1""#, r#""rsrv_2""#),
        action("act_9", "disabled", 1),
        action("act_9", "enabled", 2),
        good.replace(r#""live_check_required":true"#, r#""live_check_required":null"#),
        good.replace(r#""live_check_required":true"#, r#""live_check_required":"true""#),
        good.replace(r#""stream_capable":true"#, r#""stream_capable":null"#),
        good.replace(r#""stream_capable":true"#, r#""stream_capable":1"#),
        good.replace(":3600,", ":3601,"),
        good.replace(":3600,", ":0,"),
        good.replace(":3600,", ":3600.0,"),
        good.replace(":3600,", r#":"3600","#),
        good.replace(r#""max_session_lease_seconds":7"#, r#""max_session_lease_seconds":16"#),
        good.replace(r#""max_session_lease_seconds":7"#, r#""max_session_lease_seconds":0"#),
        good.replace(r#""max_session_lease_seconds":7"#, r#""max_session_lease_seconds":null"#),
        good.replace(r#""max_session_lease_seconds":7"#, r#""max_session_lease_seconds":7.0"#),
        good.replace(r#""max_session_lease_seconds":7"#, r#""max_session_lease_seconds":"7""#),
        good.replace(&format!(",{STREAM}"), ""),
        good.replace(r#","max_session_lease_seconds":7"#, ""),
        good.replace(r#","max_stream_duration_seconds":3600"#, ""),
        good.replace(r#""required_scopes""#, r#""scopes""#),
        format!("{},\"x\":1}}", good.trim_end_matches('}')),
        r#"{"id":"ata_9","resource_server_id":"rsrv_1","tenant_id":"ten_a","allowed_profiles":["human_session","wif"],"allowed_scopes":["read"],"constraint_versions":[],"status":"enabled","revision":1}"#.to_owned(),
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

// Mutants: an update's applied status not 200; its `id` not the
// `--action`, or its `resource_server_id` not the `--resource-server`; its
// revision not the successor of `--expected-revision`; its `status`, lists
// or `live_check_required` not compared with the body's; an
// `action_name` compared, which the update does not send.
#[test]
fn an_applied_update_is_the_action_at_its_next_revision() {
    let write = update(UPDATE_FILE);
    let good = action("act_2", "disabled", 5);
    assert!(is_applied(&write, 200, &good));
    assert!(is_applied(
        &write,
        200,
        &good.replace("orders.read", "orders.write")
    ));
    for object in other_values(&good) {
        assert_eq!(
            write.answer(200, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    for object in [
        action("act_3", "disabled", 5),
        good.replace(r#""rsrv_1""#, r#""rsrv_2""#),
        action("act_2", "enabled", 5),
        action("act_2", "disabled", 4),
        action("act_2", "disabled", 6),
    ] {
        assert_eq!(
            write.answer(200, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    assert_eq!(write.answer(201, &applied(&good)).err(), Some(SHAPE));
    // No stored action is at revision 0, so no answer is the update's.
    let zero =
        ActionWrite::update(value("rsrv_1"), value("act_2"), UPDATE_FILE, revision("0")).unwrap();
    let first = action("act_2", "disabled", 1);
    assert_eq!(zero.answer(200, &applied(&first)).err(), Some(SHAPE));
}

// Mutants: a `null` duration sent compared as a number (or not compared),
// so that an answer with a duration, in range, is taken for it; the other
// `stream_capable` or another lease taken; each bound of the lease and the
// duration not taken as sent.
#[test]
fn an_update_without_a_duration_is_answered_without_one() {
    let sent = r#""stream_capable":false,"max_stream_duration_seconds":null,"max_session_lease_seconds":15"#;
    let file = String::from_utf8(UPDATE_FILE.to_vec())
        .unwrap()
        .replace(STREAM, sent);
    let write = update(file.as_bytes());
    assert!(!write.sends_unaccepted_body());
    let good = action("act_2", "disabled", 5).replace(STREAM, sent);
    assert!(is_applied(&write, 200, &good));
    for answered in [
        r#""stream_capable":false,"max_stream_duration_seconds":1,"max_session_lease_seconds":15"#,
        r#""stream_capable":false,"max_stream_duration_seconds":3600,"max_session_lease_seconds":15"#,
        r#""stream_capable":true,"max_stream_duration_seconds":null,"max_session_lease_seconds":15"#,
        r#""stream_capable":false,"max_stream_duration_seconds":null,"max_session_lease_seconds":1"#,
        r#""stream_capable":false,"max_stream_duration_seconds":null,"max_session_lease_seconds":14"#,
    ] {
        let object = good.replace(sent, answered);
        assert_eq!(
            write.answer(200, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    // The bounds, sent and answered as sent.
    for stream in [
        r#""stream_capable":true,"max_stream_duration_seconds":1,"max_session_lease_seconds":1"#,
        r#""stream_capable":true,"max_stream_duration_seconds":3600,"max_session_lease_seconds":15"#,
        r#""stream_capable":true,"max_stream_duration_seconds":null,"max_session_lease_seconds":1"#,
    ] {
        let file = file.replace(sent, stream);
        let write = update(file.as_bytes());
        assert!(!write.sends_unaccepted_body(), "{stream}");
        let object = good.replace(sent, stream);
        assert!(is_applied(&write, 200, &object), "{stream}");
        assert!(!is_applied(&write, 200, &good), "{stream}");
    }
}

// Mutants: a 2xx (success) status, whole or failed after its status line,
// to a create or update whose body the service refuses taken as applied,
// or as a shape or pending failure; a body the service takes taken for
// one; the short disable of the other families taken for an action's; a
// stream setting the table refuses (a lease or a duration out of range, a
// duration without `stream_capable`) taken, or the file without them.
#[test]
fn a_success_to_a_body_the_service_refuses_is_a_contradiction() {
    let good = action("act_2", "disabled", 5);
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    let create_file = String::from_utf8(CREATE_FILE.to_vec()).unwrap();
    let update_file = String::from_utf8(UPDATE_FILE.to_vec()).unwrap();
    let lease = r#""max_session_lease_seconds":7"#;
    for write in [
        ActionWrite::create(value("rsrv_1"), br#"{"action_name":7}"#).unwrap(),
        ActionWrite::create(value("rsrv_1"), br#"{"action_name":"a","required_scopes":[],"accepted_profiles":[],"required_resource_dimensions":[],"live_check_required":1,"status":"enabled"}"#).unwrap(),
        update(br#"{"action_name":"a","required_scopes":[],"accepted_profiles":[],"required_resource_dimensions":[],"live_check_required":true,"status":"enabled"}"#),
        update(br#"{"status":"disabled"}"#),
        // Every member but the stream settings, as before them.
        update(update_file.replace(&format!("{STREAM},"), "").as_bytes()),
        ActionWrite::create(
            value("rsrv_1"),
            create_file
                .replace(lease, r#""max_session_lease_seconds":16"#)
                .as_bytes(),
        )
        .unwrap(),
        ActionWrite::create(
            value("rsrv_1"),
            create_file
                .replace(lease, r#""max_session_lease_seconds":0"#)
                .as_bytes(),
        )
        .unwrap(),
        ActionWrite::create(
            value("rsrv_1"),
            create_file.replace(":3600,", ":3601,").as_bytes(),
        )
        .unwrap(),
        update(update_file.replace(":3600,", ":0,").as_bytes()),
        update(
            update_file
                .replace(r#""stream_capable":true"#, r#""stream_capable":false"#)
                .as_bytes(),
        ),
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
    for write in [create(), update(UPDATE_FILE)] {
        assert_eq!(write.failed(cut, Seen::Success), cut);
        assert_eq!(write.refused(), None);
        assert!(!write.sends_unaccepted_body());
    }
}

// Mutants: the 202 to any write not taken for the contradiction (whole, or
// failed after its status line), or another 2xx taken for it.
#[test]
fn a_pending_answer_to_an_action_write_is_a_contradiction() {
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    for write in [create(), update(UPDATE_FILE)] {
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
        ActionWrite::create(value("rsrv_1"), b"[]"),
        Err(BodyError::Syntax(_))
    ));
    assert!(matches!(
        ActionWrite::create(value("rsrv_1"), br#"{"acknowledge_widening":true}"#),
        Err(BodyError::FlagMember(_))
    ));
    assert!(matches!(
        ActionWrite::update(
            value("rsrv_1"),
            value("act_2"),
            br#"{"expected_revision":4}"#,
            revision("4")
        ),
        Err(BodyError::FlagMember(_))
    ));
}
