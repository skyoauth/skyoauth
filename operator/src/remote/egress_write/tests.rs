use super::*;
use crate::remote::http::{MAX_WRITE_BODY_BYTES, Method};
use crate::remote::reads::{MAX_DESTINATION_BYTES, off_digests};

const DESTINATION: &str = "https://idp.example/.well-known/openid-configuration";

fn revision(text: &str) -> ExpectedRevision {
    ExpectedRevision::parse(text).unwrap()
}

fn entry_value() -> PathValue {
    PathValue::parse("egr_1").unwrap()
}

/// The create of a discovery entry at [`DESTINATION`].
fn create(enabled: bool, acknowledge_widening: bool) -> EgressWrite {
    EgressWrite::create(
        EgressPurpose::OidcDiscovery,
        DESTINATION,
        enabled,
        acknowledge_widening,
    )
    .unwrap()
}

/// The enable of `egr_1` at revision 7.
fn enable(acknowledge_widening: bool) -> EgressWrite {
    EgressWrite::enable(entry_value(), revision("7"), acknowledge_widening)
}

/// The disable of `egr_1` at revision 7.
fn disable() -> EgressWrite {
    EgressWrite::disable(entry_value(), revision("7"))
}

/// An entry as a `get` reads it.
fn entry(id: &str, status: &str, revision: i64) -> String {
    format!(
        r#"{{"id":"{id}","purpose":"oidc_discovery","exact_destination":"{DESTINATION}","status":"{status}","revision":{revision}}}"#
    )
}

/// The plan text of an egress operation, as JSON text in a JSON string.
fn plan(entry_id: &str, status: &str) -> String {
    format!(
        r#"{{\"entry_id\":\"{entry_id}\",\"exact_destination\":\"{DESTINATION}\",\"purpose\":\"oidc_discovery\",\"requester_credential_id\":\"crd_1\",\"status\":\"{status}\"}}"#
    )
}

/// A pending operation of the instance as a `get` reads it.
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
const NEVER_PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::NeverPending);

fn is_applied(answer: Result<Written, RemoteError>) -> bool {
    matches!(answer, Ok(Written::Applied(_)))
}

fn is_pending(answer: Result<Written, RemoteError>) -> bool {
    matches!(answer, Ok(Written::Pending(_)))
}

fn request_text(write: &EgressWrite) -> String {
    String::from_utf8(write.request().bytes("h:1", true)).unwrap()
}

// Mutants: a create's body not the flags' (a member fixed, out of order,
// the acknowledgement dropped or always added, the destination not
// escaped); the route not `POST`; `Debug` showing a value.
#[test]
fn a_create_sends_its_flags_as_its_body() {
    for (write, body) in [
        (
            create(true, true),
            format!(
                r#"{{"purpose":"oidc_discovery","exact_destination":"{DESTINATION}","status":"enabled","acknowledge_widening":true}}"#
            ),
        ),
        (
            create(false, false),
            format!(
                r#"{{"purpose":"oidc_discovery","exact_destination":"{DESTINATION}","status":"disabled"}}"#
            ),
        ),
    ] {
        let request = write.request();
        assert_eq!(request.method(), Method::Post);
        assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        let text = request_text(&write);
        assert!(text.starts_with("POST /admin/v1/egress-allowlist HTTP/1.1\r\n"));
        assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{body}");
        assert_eq!(format!("{write:?}"), "EgressWrite(..)");
    }
    for (purpose, name) in [
        (EgressPurpose::Jwks, "jwks"),
        (EgressPurpose::TokenReview, "token_review"),
    ] {
        let write = EgressWrite::create(purpose, "d", true, true).unwrap();
        assert!(request_text(&write).ends_with(&format!(
            r#"{{"purpose":"{name}","exact_destination":"d","status":"enabled","acknowledge_widening":true}}"#
        )));
    }
    // The destination is a JSON string: quote, backslash and control
    // characters escaped, every other character as is.
    let write =
        EgressWrite::create(EgressPurpose::Jwks, "a\"b\\c\nd\u{1}\u{e9}", false, false).unwrap();
    assert!(request_text(&write).ends_with(
        "{\"purpose\":\"jwks\",\"exact_destination\":\"a\\\"b\\\\c\\nd\\u0001\u{e9}\",\"status\":\"disabled\"}"
    ));
}

// Mutants: the cap not the route's bound, off by one, or counted without
// the members around the destination.
#[test]
fn a_create_body_is_at_most_the_routes_bound() {
    let around = r#"{"purpose":"jwks","exact_destination":"","status":"enabled","acknowledge_widening":true}"#.len();
    let fits = "d".repeat(MAX_BODY_BYTES - around);
    assert!(EgressWrite::create(EgressPurpose::Jwks, &fits, true, true).is_ok());
    let over = "d".repeat(MAX_BODY_BYTES - around + 1);
    assert_eq!(
        EgressWrite::create(EgressPurpose::Jwks, &over, true, true).err(),
        Some(EgressBodyTooLarge)
    );
    // Without the acknowledgement the same destination fits.
    assert!(EgressWrite::create(EgressPurpose::Jwks, &over, true, false).is_ok());
    // An escaped character counts as its escape.
    let quotes = "\"".repeat((MAX_BODY_BYTES - around) / 2 + 1);
    assert!(EgressWrite::create(EgressPurpose::Jwks, &quotes, true, true).is_err());
    let message = EgressBodyTooLarge.to_string();
    assert_eq!(
        message,
        "--exact-destination: the body built from the flags is larger than 65536 bytes"
    );
}

// Mutants: the status written fixed; the acknowledgement dropped, always
// added or added to a disable; the route not `PATCH` of the entry.
#[test]
fn an_enable_and_a_disable_send_their_status() {
    for (write, body) in [
        (
            enable(true),
            r#"{"status":"enabled","expected_revision":7,"acknowledge_widening":true}"#,
        ),
        (
            enable(false),
            r#"{"status":"enabled","expected_revision":7}"#,
        ),
        (disable(), r#"{"status":"disabled","expected_revision":7}"#),
    ] {
        let request = write.request();
        assert_eq!(request.method(), Method::Patch);
        let text = request_text(&write);
        assert!(text.starts_with("PATCH /admin/v1/egress-allowlist/egr_1 HTTP/1.1\r\n"));
        assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{body}");
    }
    assert!(create(true, false).is_unacknowledged());
    assert!(create(false, false).is_unacknowledged());
    assert!(enable(false).is_unacknowledged());
    assert!(!create(true, true).is_unacknowledged());
    assert!(!enable(true).is_unacknowledged());
    assert!(!disable().is_unacknowledged());
}

// Mutants: the applied create's members not compared with those sent, its
// revision not 1, its shape not checked, its applied status not 201.
#[test]
fn an_applied_create_is_the_entry_it_sent() {
    for enabled in [true, false] {
        let status = if enabled { "enabled" } else { "disabled" };
        let write = create(enabled, true);
        let good = entry("egr_9", status, 1);
        assert!(is_applied(write.answer(201, &applied(&good))));
        let other_status = if enabled { "disabled" } else { "enabled" };
        for object in [
            entry("egr_9", other_status, 1),
            entry("egr_9", status, 2),
            entry("", status, 1),
            good.replace("oidc_discovery", "jwks"),
            good.replace("openid-configuration", "openid"),
            good.replace(r#","revision":1"#, ""),
            format!("{},\"x\":1}}", good.trim_end_matches('}')),
            "{}".to_owned(),
        ] {
            assert_eq!(
                write.answer(201, &applied(&object)).err(),
                Some(SHAPE),
                "{object}"
            );
        }
        for code in [200, 202, 204] {
            assert_eq!(write.answer(code, &applied(&good)).err(), Some(SHAPE));
        }
    }
}

// Mutants: the applied enable's or disable's `id`, `status` or revision
// not checked; its applied status not 200; an enable's purpose or
// destination compared with anything.
#[test]
fn an_applied_status_write_is_its_entry_at_the_successor() {
    for (write, status, other) in [
        (enable(true), "enabled", "disabled"),
        (disable(), "disabled", "enabled"),
    ] {
        let good = entry("egr_1", status, 8);
        assert!(is_applied(write.answer(200, &applied(&good))));
        let elsewhere = good
            .replace("oidc_discovery", "token_review")
            .replace(DESTINATION, "https://other.example/");
        assert!(is_applied(write.answer(200, &applied(&elsewhere))));
        for object in [
            entry("egr_2", status, 8),
            entry("egr_1", other, 8),
            entry("egr_1", status, 7),
            entry("egr_1", status, 9),
        ] {
            assert_eq!(
                write.answer(200, &applied(&object)).err(),
                Some(SHAPE),
                "{object}"
            );
        }
        assert_eq!(write.answer(201, &applied(&good)).err(), Some(SHAPE));
    }
    // From a revision below the row's 1, or with no successor.
    for (expected, object) in [
        ("0", entry("egr_1", "disabled", 1)),
        ("9223372036854775807", entry("egr_1", "disabled", i64::MAX)),
    ] {
        let write = EgressWrite::disable(entry_value(), revision(expected));
        assert_eq!(write.answer(200, &applied(&object)).err(), Some(SHAPE));
    }
}

// Mutants: the pending operation's kind, tenant, outcome, own revision or
// `expected_revision` not checked, an empty `id` or an empty or malformed
// `request_digest` taken; the plan's members
// not compared with those sent (a create) or its entry with `--entry` (an
// enable); the plan taken in another form.
#[test]
fn a_pending_write_is_its_instance_operation() {
    assert_eq!(EGRESS_CREATE_KIND, "egress_allowlist_entry_create");
    assert_eq!(EGRESS_ENABLE_KIND, "egress_allowlist_entry_enable");
    let write = create(true, true);
    let good = operation(EGRESS_CREATE_KIND, "0", &plan("egr_9", "enabled"));
    assert!(is_pending(write.answer(202, &pending(&good))));
    let mut bad = vec![
        operation(EGRESS_CREATE_KIND, "0", &plan("egr_9", "disabled")),
        operation(
            EGRESS_CREATE_KIND,
            "0",
            &plan("egr_9", "enabled").replace("oidc_discovery", "jwks"),
        ),
        operation(
            EGRESS_CREATE_KIND,
            "0",
            &plan("egr_9", "enabled").replace("openid-configuration", "openid"),
        ),
        operation(EGRESS_CREATE_KIND, "1", &plan("egr_9", "enabled")),
        operation(EGRESS_ENABLE_KIND, "0", &plan("egr_9", "enabled")),
    ];
    bad.extend(common_bad(&good));
    for operation in &bad {
        assert_eq!(
            write.answer(202, &pending(operation)).err(),
            Some(SHAPE),
            "{operation}"
        );
    }
    let write = enable(true);
    // The plan's other members are the stored entry's: any valid ones.
    let good = operation(EGRESS_ENABLE_KIND, "7", &plan("egr_1", "disabled"));
    assert!(is_pending(write.answer(202, &pending(&good))));
    // Another stored destination, one the service's rule takes (its own
    // test, `service/src/admin/egress.rs`, `a_destination_has_the_writers_bounds`):
    // the service revalidates the stored one before it queues an enable.
    let stored = operation(
        EGRESS_ENABLE_KIND,
        "7",
        &plan("egr_1", "enabled")
            .replace("oidc_discovery", "jwks")
            .replace(DESTINATION, "https://idp.example/keys/*/jwks"),
    );
    assert!(is_pending(write.answer(202, &pending(&stored))));
    let mut bad = vec![
        operation(EGRESS_ENABLE_KIND, "7", &plan("egr_2", "disabled")),
        operation(EGRESS_ENABLE_KIND, "6", &plan("egr_1", "disabled")),
        operation(EGRESS_ENABLE_KIND, "8", &plan("egr_1", "disabled")),
        operation(EGRESS_CREATE_KIND, "7", &plan("egr_1", "disabled")),
    ];
    bad.extend(common_bad(&good));
    for operation in &bad {
        assert_eq!(
            write.answer(202, &pending(operation)).err(),
            Some(SHAPE),
            "{operation}"
        );
    }
    assert_eq!(
        write.answer(200, &pending(&good)).err(),
        Some(SHAPE),
        "a pending answer under the applied status"
    );
    // An expected revision of 0 is no stored entry's.
    let write = EgressWrite::enable(entry_value(), revision("0"), true);
    let zero = operation(EGRESS_ENABLE_KIND, "0", &plan("egr_1", "disabled"));
    assert_eq!(write.answer(202, &pending(&zero)).err(), Some(SHAPE));
}

/// `good` (a pending operation) made off-shape in the ways common to both
/// kinds.
fn common_bad(good: &str) -> Vec<String> {
    let mut bad = vec![
        good.replace(r#""tenant_id":null"#, r#""tenant_id":"ten_a""#),
        good.replace(r#""outcome":"pending""#, r#""outcome":"applied""#),
        good.replace(r#""revision":1}"#, r#""revision":2}"#),
        good.replace(r#""id":"op_1""#, r#""id":"""#),
        good.replace(r#"\"requester_credential_id\":\"crd_1\","#, ""),
        good.replace(r#"\"crd_1\""#, r#"\"\""#),
    ];
    // An empty or malformed `request_digest`, none the service writes.
    bad.extend(off_digests(good));
    bad
}

// Mutants: a pending plan's `entry_id` or `requester_credential_id` taken
// on its length alone, with a NUL (a JSON `\u0000`) no column holds.
#[test]
fn a_pending_plan_id_with_a_nul_is_refused() {
    for (write, kind, expected, entry, status) in [
        (
            create(true, true),
            EGRESS_CREATE_KIND,
            "0",
            "egr_9",
            "enabled",
        ),
        (enable(true), EGRESS_ENABLE_KIND, "7", "egr_1", "disabled"),
    ] {
        let good = operation(kind, expected, &plan(entry, status));
        assert!(is_pending(write.answer(202, &pending(&good))), "{good}");
        for id in [entry, "crd_1"] {
            let nul = good.replace(id, &format!(r"{id}\\u0000"));
            assert_eq!(
                write.answer(202, &pending(&nul)).err(),
                Some(SHAPE),
                "{nul}"
            );
        }
    }
}

// Mutants: the plan accepted with a member missing, more, in another
// order, of another type, empty where it must not be, an ID past 255
// bytes, a purpose or status the store never holds, or a destination past
// its bound.
#[test]
fn an_egress_plan_is_exactly_its_five_members() {
    let good = |entry: &str, destination: &str, purpose: &str, credential: &str, status: &str| {
        format!(
            r#"{{"entry_id":{entry},"exact_destination":{destination},"purpose":{purpose},"requester_credential_id":{credential},"status":{status}}}"#
        )
    };
    let text = good(r#""e""#, r#""d""#, r#""jwks""#, r#""c""#, r#""enabled""#);
    let parsed = EgressPlan::parse(&text).unwrap();
    let object =
        r#"{"id":"e","purpose":"jwks","exact_destination":"d","status":"enabled","revision":1}"#;
    let object = json::parse(object.as_bytes()).unwrap();
    assert!(parsed.is_entry(&object, true));
    assert!(parsed.is_entry(&object, false));
    let disabled = EgressPlan::parse(&text.replace("enabled", "disabled")).unwrap();
    assert!(!disabled.is_entry(&object, true));
    assert!(disabled.is_entry(&object, false));
    let long = format!("\"{}\"", "d".repeat(MAX_DESTINATION_BYTES));
    assert!(
        EgressPlan::parse(&good(
            r#""e""#,
            &long,
            r#""jwks""#,
            r#""c""#,
            r#""disabled""#
        ))
        .is_some()
    );
    // Both IDs from 1 to 255 bytes, the columns' bound.
    let id_at = format!("\"{}\"", "i".repeat(255));
    let id_over = format!("\"{}\"", "i".repeat(256));
    let id_at_plan = good(&id_at, r#""d""#, r#""jwks""#, &id_at, r#""enabled""#);
    assert!(EgressPlan::parse(&id_at_plan).is_some());
    let longer = format!("\"{}\"", "d".repeat(MAX_DESTINATION_BYTES + 1));
    for plan in [
        good(r#""""#, r#""d""#, r#""jwks""#, r#""c""#, r#""enabled""#),
        good(r#""e""#, r#""d""#, r#""jwks""#, r#""""#, r#""enabled""#),
        good(&id_over, r#""d""#, r#""jwks""#, r#""c""#, r#""enabled""#),
        good(r#""e""#, r#""d""#, r#""jwks""#, &id_over, r#""enabled""#),
        good(r#""e""#, &longer, r#""jwks""#, r#""c""#, r#""enabled""#),
        good(r#""e""#, r#""""#, r#""jwks""#, r#""c""#, r#""enabled""#),
        good(r#""e""#, r#""d e""#, r#""jwks""#, r#""c""#, r#""enabled""#),
        good(r#""e""#, "\"d\u{85}\"", r#""jwks""#, r#""c""#, r#""enabled""#),
        good(r#""e""#, r#""d""#, r#""other""#, r#""c""#, r#""enabled""#),
        good(r#""e""#, r#""d""#, r#""jwks""#, r#""c""#, r#""on""#),
        good("1", r#""d""#, r#""jwks""#, r#""c""#, r#""enabled""#),
        good(r#""e""#, "null", r#""jwks""#, r#""c""#, r#""enabled""#),
        good(r#""e""#, r#""d""#, r#""jwks""#, "7", r#""enabled""#),
        text.replace(r#""entry_id":"e","#, ""),
        text.replace("entry_id", "entry"),
        format!("{},\"x\":1}}", text.trim_end_matches('}')),
        r#"{"exact_destination":"d","entry_id":"e","purpose":"jwks","requester_credential_id":"c","status":"enabled"}"#.to_owned(),
        "[]".to_owned(),
        String::new(),
    ] {
        assert!(EgressPlan::parse(&plan).is_none(), "{plan}");
    }
    // The object is compared member by member.
    for (from, to) in [
        (r#""id":"e""#, r#""id":"f""#),
        (r#""jwks""#, r#""token_review""#),
        (r#""exact_destination":"d""#, r#""exact_destination":"D""#),
    ] {
        let other = r#"{"id":"e","purpose":"jwks","exact_destination":"d","status":"enabled","revision":1}"#
            .replace(from, to);
        let other = json::parse(other.as_bytes()).unwrap();
        assert!(!parsed.is_entry(&other, false), "{to}");
    }
}

// Mutants: a 2xx to an unacknowledged create or enable not taken for the
// contradiction (whole, or failed after its status line); a 202 to a
// disable not taken for its own; any acknowledged write contradicted.
#[test]
fn an_unacknowledged_widening_and_a_pending_disable_are_contradictions() {
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    for write in [create(true, false), create(false, false), enable(false)] {
        for (status, body) in [
            (201, applied(&entry("egr_9", "enabled", 1))),
            (200, applied(&entry("egr_1", "enabled", 8))),
            (
                202,
                pending(&operation(
                    EGRESS_CREATE_KIND,
                    "0",
                    &plan("egr_9", "enabled"),
                )),
            ),
            (204, Vec::new()),
        ] {
            assert_eq!(
                write.answer(status, &body).err(),
                Some(UNACKNOWLEDGED),
                "{status}"
            );
        }
        for seen in [Seen::Success, Seen::Pending] {
            assert_eq!(write.failed(cut, seen), UNACKNOWLEDGED, "{seen:?}");
        }
        assert_eq!(write.failed(cut, Seen::Other), cut);
    }
    let write = disable();
    let operation = operation(EGRESS_ENABLE_KIND, "7", &plan("egr_1", "disabled"));
    assert_eq!(
        write.answer(202, &pending(&operation)).err(),
        Some(NEVER_PENDING)
    );
    assert_eq!(write.failed(cut, Seen::Pending), NEVER_PENDING);
    assert_eq!(write.failed(cut, Seen::Success), cut);
    assert_eq!(write.failed(cut, Seen::Other), cut);
    assert_eq!(write.answer(201, b"{}").err(), Some(SHAPE));
    for write in [create(true, true), enable(true)] {
        for seen in [Seen::Other, Seen::Success, Seen::Pending] {
            assert_eq!(write.failed(cut, seen), cut, "{seen:?}");
        }
        assert_eq!(write.answer(204, b"").err(), Some(SHAPE));
    }
}

// Mutants: a complete 2xx answer to a create of a destination the column
// cannot hold (empty, over 2048 bytes, a space, a tab, a control
// character), which the service refuses, taken for an unacknowledged
// write's contradiction; one cut after its status line taken for the
// route's shape (not its own failure); a destination the column holds (at
// the bound) taken for one it cannot.
#[test]
fn a_2xx_to_a_create_of_a_destination_the_column_cannot_hold_is_of_no_shape() {
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    // The service's own bound fixtures (`service/src/admin/egress.rs`,
    // `a_destination_has_the_writers_bounds`): a URL its rule takes, padded
    // to the column's limit, and one byte over it, so the length is the
    // only bound tested.
    let base = "https://idp.example/";
    let at = format!("{base}{}", "a".repeat(MAX_DESTINATION_BYTES - base.len()));
    assert_eq!(at.len(), MAX_DESTINATION_BYTES);
    let over = format!("{at}a");
    let answers = |destination: &str| {
        let entry = format!(
            r#"{{"id":"egr_9","purpose":"jwks","exact_destination":"{destination}","status":"enabled","revision":1}}"#
        );
        [
            (201, applied(&entry)),
            (200, applied(&entry)),
            (
                202,
                pending(&operation(
                    EGRESS_CREATE_KIND,
                    "0",
                    &plan("egr_9", "enabled"),
                )),
            ),
            (204, Vec::new()),
        ]
    };
    for destination in [
        "",
        over.as_str(),
        "https://jwks.example/a b",
        "https://jwks.example/a\tb",
        "https://jwks.example/a\u{85}b",
    ] {
        for acknowledge_widening in [false, true] {
            let write =
                EgressWrite::create(EgressPurpose::Jwks, destination, true, acknowledge_widening)
                    .unwrap();
            for (status, body) in answers(destination) {
                assert_eq!(
                    write.answer(status, &body).err(),
                    Some(SHAPE),
                    "{status} {acknowledge_widening}"
                );
            }
            // Cut after its status line, the answer is not complete: an
            // acknowledged create keeps the failure, an unacknowledged one
            // the contradiction, as for a destination the column holds.
            let after = if acknowledge_widening {
                cut
            } else {
                UNACKNOWLEDGED
            };
            for seen in [Seen::Success, Seen::Pending] {
                assert_eq!(write.failed(cut, seen), after, "{seen:?}");
            }
            assert_eq!(write.failed(cut, Seen::Other), cut);
        }
    }
    // At the bound the column holds the destination: an unacknowledged
    // create's 2xx is the contradiction, an acknowledged one's failure
    // after its status line that failure.
    let write = EgressWrite::create(EgressPurpose::Jwks, &at, true, false).unwrap();
    for (status, body) in answers(&at) {
        assert_eq!(
            write.answer(status, &body).err(),
            Some(UNACKNOWLEDGED),
            "{status}"
        );
    }
    let write = EgressWrite::create(EgressPurpose::Jwks, &at, true, true).unwrap();
    assert!(is_applied(write.answer(201, &answers(&at)[0].1)));
    for seen in [Seen::Success, Seen::Pending] {
        assert_eq!(write.failed(cut, seen), cut, "{seen:?}");
    }
}
