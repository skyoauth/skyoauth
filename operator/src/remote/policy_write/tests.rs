use super::*;
use crate::remote::http::{MAX_WRITE_BODY_BYTES, Method};
use crate::remote::reads::off_digests;

const INSTANCE: &str = "0b5c8f2e-6a41-4c1d-9e73-2f8a5d0c9b14";

fn instance() -> InstanceId {
    InstanceId::parse(INSTANCE).unwrap()
}

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

/// The toggle to `widening` from the policy at revision 7.
fn update(widening: bool, acknowledge_widening: bool) -> PolicyWrite {
    PolicyWrite::update(widening, revision("7"), acknowledge_widening)
}

/// The policy of [`INSTANCE`] as a `get` reads it, of `widening` at
/// `revision`.
fn policy(widening: bool, revision: i64) -> String {
    format!(
        concat!(
            r#"{{"instance_id":"{}","widening_second_approver":{},"#,
            r#""single_actor_mode":true,"audit_sink_config_digest":"0a1b","#,
            r#""audit_sink_validated_at":1790086400123456,"revision":{}}}"#
        ),
        INSTANCE, widening, revision
    )
}

/// The toggle's plan text of `widening`, as JSON text in a JSON string.
fn plan(widening: bool) -> String {
    format!(r#"{{\"requester_credential_id\":\"crd_1\",\"widening_second_approver\":{widening}}}"#)
}

/// A pending operation of the instance as a `get` reads it: `kind`,
/// `expected_revision`, its own revision 1, its plan `plan`.
fn operation(kind: &str, expected_revision: &str, plan: &str) -> String {
    format!(
        concat!(
            r#"{{"id":"op_1","tenant_id":null,"actor_id":"adm_1","kind":"{}","#,
            r#""request_digest":"KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI","#,
            r#""expected_revision":{},"expires_at":1790086400123456,"plan":"{}","#,
            r#""outcome":"pending","revision":1}}"#
        ),
        kind, expected_revision, plan
    )
}

fn applied(object: &str) -> Vec<u8> {
    format!(r#"{{"result":"applied","object":{object}}}"#).into_bytes()
}

fn pending(operation: &str) -> Vec<u8> {
    format!(r#"{{"result":"pending","operation":{operation}}}"#).into_bytes()
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const UNACKNOWLEDGED: RemoteError = RemoteError::WriteFailed(ReadFailure::Unacknowledged);

fn answered(write: &PolicyWrite, status: u16, body: &[u8]) -> Result<Written, RemoteError> {
    write.answer(status, body, &instance())
}

fn is_applied(answer: Result<Written, RemoteError>) -> bool {
    matches!(answer, Ok(Written::Applied(_)))
}

fn is_pending(answer: Result<Written, RemoteError>) -> bool {
    matches!(answer, Ok(Written::Pending(_)))
}

fn shape_of(answer: Result<Written, RemoteError>) -> Option<RemoteError> {
    answer.err()
}

// Mutants: the request not the route's `PATCH`, its value fixed or the
// acknowledgement dropped or always added; `Debug` showing a value.
#[test]
fn the_toggle_sends_its_value_and_acknowledgement() {
    for (write, body) in [
        (
            update(true, false),
            r#"{"widening_second_approver":true,"expected_revision":7}"#,
        ),
        (
            update(false, true),
            r#"{"widening_second_approver":false,"expected_revision":7,"acknowledge_widening":true}"#,
        ),
        (
            update(false, false),
            r#"{"widening_second_approver":false,"expected_revision":7}"#,
        ),
        (
            update(true, true),
            r#"{"widening_second_approver":true,"expected_revision":7,"acknowledge_widening":true}"#,
        ),
    ] {
        let request = write.request();
        assert_eq!(request.method(), Method::Patch);
        assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        let bytes = String::from_utf8(request.bytes("h:1", true)).unwrap();
        assert!(bytes.starts_with("PATCH /admin/v1/instance-security-policy HTTP/1.1\r\n"));
        assert!(bytes.ends_with(&format!("\r\n\r\n{body}")), "{body}");
        assert_eq!(format!("{write:?}"), "PolicyWrite(..)");
    }
    assert!(update(false, false).is_unacknowledged());
    assert!(!update(false, true).is_unacknowledged());
    assert!(!update(true, false).is_unacknowledged());
    assert!(!update(false, true).widening_second_approver());
    assert!(update(true, false).widening_second_approver());
}

// Mutants: the applied policy's `instance_id` not compared with the
// `--instance-id`; its `widening_second_approver` not compared with the
// value written; its `revision` not the successor of
// `--expected-revision`; its shape not checked (a member missing, renamed,
// out of order, of another type); `single_actor_mode` required to be
// `true`; the applied status not 200.
#[test]
fn an_applied_toggle_is_the_policy_it_wrote() {
    for (widening, flag) in [(true, false), (true, true), (false, true)] {
        let write = update(widening, flag);
        let good = policy(widening, 8);
        assert!(is_applied(answered(&write, 200, &applied(&good))));
        // Single actor mode is checked for its type only (the object is the
        // read after the write, and the mode may have changed since the
        // decision), the audit sink for a sink the store holds: none,
        // configured and not validated, validated.
        for other in [
            good.replace(
                r#""single_actor_mode":true"#,
                r#""single_actor_mode":false"#,
            ),
            good.replace(
                r#""audit_sink_config_digest":"0a1b","audit_sink_validated_at":1790086400123456"#,
                r#""audit_sink_config_digest":null,"audit_sink_validated_at":null"#,
            ),
            good.replace("1790086400123456", "null"),
        ] {
            assert!(
                is_applied(answered(&write, 200, &applied(&other))),
                "{other}"
            );
        }
        for object in [
            good.replace(INSTANCE, "0b5c8f2e-6a41-4c1d-9e73-2f8a5d0c9b15"),
            policy(!widening, 8),
            policy(widening, 7),
            policy(widening, 9),
            good.replace(r#""single_actor_mode":true"#, r#""single_actor_mode":null"#),
            good.replace(r#""0a1b""#, r#""0A1B""#),
            good.replace(r#""0a1b""#, r#""a1b""#),
            good.replace(r#""0a1b""#, r#""""#),
            good.replace(r#""0a1b""#, "1"),
            good.replace("1790086400123456", r#""1""#),
            // Validated without a digest, or at a time the store refuses.
            good.replace(r#""0a1b""#, "null"),
            good.replace("1790086400123456", "-210866803200000001"),
            good.replace("1790086400123456", "9223372036854775807"),
            good.replace(r#","revision":8"#, ""),
            good.replace(r#""revision":8"#, r#""revision":"8""#),
            good.replace("widening_second_approver", "widening"),
            format!("{},\"x\":1}}", good.trim_end_matches('}')),
            "{}".to_owned(),
        ] {
            assert_eq!(
                shape_of(answered(&write, 200, &applied(&object))),
                Some(SHAPE),
                "{object}"
            );
        }
        for status in [201, 202, 204] {
            assert_eq!(
                shape_of(answered(&write, status, &applied(&good))),
                Some(SHAPE)
            );
        }
    }
    // From a revision below the row's 1, or with no successor, nothing
    // was applied.
    for (expected, object) in [
        ("0", policy(true, 1)),
        ("9223372036854775807", policy(true, i64::MAX)),
    ] {
        let write = PolicyWrite::update(true, revision(expected), false);
        assert_eq!(
            shape_of(answered(&write, 200, &applied(&object))),
            Some(SHAPE)
        );
    }
}

// Mutants: an empty operation `id`, or an empty or malformed
// `request_digest`, taken; the pending operation's `tenant_id` not `null`,
// its kind, its outcome, its own revision or its `expected_revision` not
// checked; the plan's value not compared with the value written; the plan
// taken with a member more, a member missing, in another order, an empty
// credential or a string for the bool; a 202 to
// the toggle on, or to the toggle off acknowledged, taken for a
// contradiction.
#[test]
fn a_pending_toggle_is_its_instance_operation() {
    let kind = POLICY_UPDATE_KIND;
    assert_eq!(kind, "instance_security_policy_update");
    for (widening, flag) in [(true, false), (true, true), (false, true)] {
        let write = update(widening, flag);
        let good = operation(kind, "7", &plan(widening));
        assert!(is_pending(answered(&write, 202, &pending(&good))));
        let bad_plans = [
            plan(!widening),
            format!(r#"{{\"widening_second_approver\":{widening}}}"#),
            format!(
                r#"{{\"widening_second_approver\":{widening},\"requester_credential_id\":\"c\"}}"#
            ),
            format!(
                r#"{{\"requester_credential_id\":\"\",\"widening_second_approver\":{widening}}}"#
            ),
            format!(
                r#"{{\"requester_credential_id\":\"c\",\"widening_second_approver\":\"{widening}\"}}"#
            ),
            format!(
                r#"{{\"requester_credential_id\":\"c\",\"widening_second_approver\":{widening},\"x\":1}}"#
            ),
            "x".to_owned(),
        ];
        let mut operations: Vec<String> = bad_plans
            .iter()
            .map(|plan| operation(kind, "7", plan))
            .collect();
        operations.extend([
            operation("trust_keyset_version_enable", "7", &plan(widening)),
            operation(kind, "6", &plan(widening)),
            operation(kind, "8", &plan(widening)),
            good.replace(r#""tenant_id":null"#, r#""tenant_id":"ten_a""#),
            good.replace(r#""outcome":"pending""#, r#""outcome":"applied""#),
            good.replace(r#""revision":1}"#, r#""revision":2}"#),
            good.replace(r#""id":"op_1""#, r#""id":"""#),
        ]);
        // An empty or malformed `request_digest`, none the service writes.
        operations.extend(off_digests(&good));
        for operation in &operations {
            assert_eq!(
                shape_of(answered(&write, 202, &pending(operation))),
                Some(SHAPE),
                "{operation}"
            );
        }
        // A pending answer under the applied status, and the other way
        // round.
        assert_eq!(
            shape_of(answered(&write, 200, &pending(&good))),
            Some(SHAPE)
        );
        assert_eq!(
            shape_of(answered(&write, 202, &applied(&policy(widening, 8)))),
            Some(SHAPE)
        );
    }
    // An expected revision of 0 is no stored policy's.
    let write = PolicyWrite::update(true, revision("0"), false);
    let zero = operation(kind, "0", &plan(true));
    assert_eq!(
        shape_of(answered(&write, 202, &pending(&zero))),
        Some(SHAPE)
    );
}

// Mutants: the unacknowledged toggle off's 2xx not taken for the
// contradiction (whole, or failed after its status line), or taken for
// another failure; the toggle on, or an acknowledged toggle off, ever
// contradicted by its status; a status before its digits taken.
#[test]
fn only_the_unacknowledged_toggle_off_is_contradicted_by_a_2xx() {
    let off = update(false, false);
    // Whatever its body, even a well-formed one.
    for (status, body) in [
        (200, applied(&policy(false, 8))),
        (
            202,
            pending(&operation(POLICY_UPDATE_KIND, "7", &plan(false))),
        ),
        (201, b"{}".to_vec()),
        (204, Vec::new()),
    ] {
        assert_eq!(
            shape_of(answered(&off, status, &body)),
            Some(UNACKNOWLEDGED),
            "{status}"
        );
    }
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    for seen in [Seen::Success, Seen::Pending] {
        assert_eq!(off.failed(cut, seen), UNACKNOWLEDGED, "{seen:?}");
        assert_eq!(
            off.failed(RemoteError::WriteTotalWait, seen),
            UNACKNOWLEDGED
        );
    }
    assert_eq!(off.failed(cut, Seen::Other), cut);
    for write in [update(true, false), update(true, true), update(false, true)] {
        for seen in [Seen::Other, Seen::Success, Seen::Pending] {
            assert_eq!(write.failed(cut, seen), cut, "{seen:?}");
        }
        assert_eq!(shape_of(answered(&write, 201, b"{}")), Some(SHAPE));
    }
}

// Mutants: the plan's members accepted in another form.
#[test]
fn a_toggle_plan_is_exactly_its_two_members() {
    assert_eq!(
        toggle_plan(r#"{"requester_credential_id":"c","widening_second_approver":true}"#),
        Some(true)
    );
    assert_eq!(
        toggle_plan(r#"{"requester_credential_id":"c","widening_second_approver":false}"#),
        Some(false)
    );
    for plan in [
        "",
        "null",
        "[]",
        r#"{"requester_credential_id":"c"}"#,
        r#"{"widening_second_approver":true}"#,
        r#"{"widening_second_approver":true,"requester_credential_id":"c"}"#,
        r#"{"requester_credential_id":"","widening_second_approver":true}"#,
        r#"{"requester_credential_id":1,"widening_second_approver":true}"#,
        r#"{"requester_credential_id":"c","widening_second_approver":null}"#,
        r#"{"requester_credential_id":"c","widening_second_approver":1}"#,
        r#"{"requester_credential_id":"c","widening":true}"#,
        r#"{"credential_id":"c","widening_second_approver":true}"#,
        r#"{"requester_credential_id":"c","widening_second_approver":true,"x":1}"#,
        r#"{"requester_credential_id":"c","widening_second_approver":true} "#,
    ] {
        assert_eq!(toggle_plan(plan), None, "{plan}");
    }
}
