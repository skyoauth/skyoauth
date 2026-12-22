use super::*;
use crate::remote::decide::recomputed_digest;
use crate::remote::http::{MAX_WRITE_BODY_BYTES, Method};
use crate::remote::reads::off_digests;

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

/// The Ed25519 key of RFC 8032 section 7.1, test 1, as a
/// `SubjectPublicKeyInfo` (RFC 8410): a key the service's check accepts
/// (`service/src/identity.rs`, `the_two_accepted_forms`), the one of its
/// pending enrollment in `tests/fixtures/admin_bodies.v1.json`.
const DER: [u8; 44] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0xd7, 0x5a, 0x98, 0x01,
    0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3,
    0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

/// [`DER`] with its last octet changed: another key's bytes.
fn other_der() -> Vec<u8> {
    let mut der = DER.to_vec();
    der[43] ^= 1;
    der
}

fn key() -> PublicKey {
    PublicKey::of_der(&DER)
}

/// The reference sent: with a `"`, a `\` and a non-ASCII character, which
/// the body escapes or writes as is.
const ANCHOR: &str = "deployment/ca\"b\\c\u{e9}";

fn anchor() -> TrustAnchorRef {
    TrustAnchorRef::parse(ANCHOR).unwrap()
}

/// [`ANCHOR`] as a JSON string.
fn anchor_json() -> String {
    let mut text = String::new();
    push_string(&mut text, ANCHOR);
    text
}

fn enroll(acknowledge_widening: bool) -> EnrollWrite {
    EnrollWrite::enroll(&key(), anchor(), acknowledge_widening)
}

/// The add of a credential to `adm_2`.
fn add(acknowledge_widening: bool) -> EnrollWrite {
    EnrollWrite::add(value("adm_2"), &key(), anchor(), acknowledge_widening)
}

fn identity() -> String {
    key().public_identity().unwrap().to_owned()
}

/// A credential as a `get` reads it, `revoked_at` a JSON value.
fn credential(id: &str, admin_id: &str, status: &str, revoked_at: &str) -> String {
    format!(
        r#"{{"id":"{id}","admin_id":"{admin_id}","public_identity":"{}","trust_anchor_ref":{},"status":"{status}","revoked_at":{revoked_at}}}"#,
        identity(),
        anchor_json()
    )
}

/// An operator as a `get` reads it.
fn operator(id: &str, status: &str) -> String {
    format!(r#"{{"id":"{id}","status":"{status}","created_at":1790000000123456}}"#)
}

fn enrolled(operator: &str, credential: &str) -> String {
    format!(r#"{{"operator":{operator},"credential":{credential}}}"#)
}

fn applied(object: &str) -> Vec<u8> {
    format!(r#"{{"result":"applied","object":{object}}}"#).into_bytes()
}

/// A plan of `kind` with the service's members, the key and reference sent.
fn plan(kind: &str, admin_id: &str) -> String {
    let key = base64url(&DER);
    let anchor = anchor_json();
    if kind == ENROLL_KIND {
        format!(
            r#"{{"admin_id":"{admin_id}","created_at_us":1790000000123456,"credential_event_id":"evt_2","credential_id":"crd_2","public_key_der":"{key}","requester_credential_id":"crd_1","trust_anchor_ref":{anchor}}}"#
        )
    } else {
        format!(
            r#"{{"admin_id":"{admin_id}","credential_id":"crd_2","public_key_der":"{key}","requester_credential_id":"crd_1","trust_anchor_ref":{anchor}}}"#
        )
    }
}

/// The pending operation of `kind` at `expected_revision` with `plan`, its
/// `request_digest` the digest of its own envelope, as the service computes
/// it ([`recomputed_digest`]).
fn operation(kind: &str, plan: &str, expected_revision: i64) -> String {
    let mut text = String::new();
    push_string(&mut text, plan);
    let with = |digest: &str| {
        format!(
            r#"{{"id":"op_1","tenant_id":null,"actor_id":"adm_requester","kind":"{kind}","request_digest":"{digest}","expected_revision":{expected_revision},"expires_at":1790086400123456,"plan":{text},"outcome":"pending","revision":1}}"#
        )
    };
    // Read first with a digest of the right form, not the envelope's: the
    // digest is not part of the envelope it is computed from.
    let placeholder = with(&"A".repeat(43));
    let read = Object::operation(placeholder.as_bytes(), None, &value("op_1")).unwrap();
    with(&recomputed_digest(&read).unwrap())
}

fn pending(operation: &str) -> Vec<u8> {
    format!(r#"{{"result":"pending","operation":{operation}}}"#).into_bytes()
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const UNACKNOWLEDGED: RemoteError = RemoteError::WriteFailed(ReadFailure::Unacknowledged);

fn request_text(write: &EnrollWrite) -> String {
    String::from_utf8(write.request().bytes("h:1", true)).unwrap()
}

// Mutants: the key not canonical unpadded base64url of the DER, the
// reference not escaped, the acknowledgement sent without the flag or
// dropped with it, a member more (an ID, the identity); the enrollment's
// route given to the add or the operator dropped from its path; `Debug`
// showing a value.
#[test]
fn each_write_sends_exactly_its_body() {
    let key = "MCowBQYDK2VwAyEA11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
    assert_eq!(base64url(&DER), key);
    let body = format!(r#"{{"public_key_der":"{key}","trust_anchor_ref":"deployment/ca\"b\\cé""#);
    for (write, target, acknowledged) in [
        (
            enroll(false),
            "POST /admin/v1/operators HTTP/1.1\r\n",
            false,
        ),
        (enroll(true), "POST /admin/v1/operators HTTP/1.1\r\n", true),
        (
            add(false),
            "POST /admin/v1/operators/adm_2/credentials HTTP/1.1\r\n",
            false,
        ),
        (
            add(true),
            "POST /admin/v1/operators/adm_2/credentials HTTP/1.1\r\n",
            true,
        ),
    ] {
        let request = write.request();
        assert_eq!(request.method(), Method::Post);
        assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        let text = request_text(&write);
        assert!(text.starts_with(target), "{text}");
        let tail = if acknowledged {
            ",\"acknowledge_widening\":true}"
        } else {
            "}"
        };
        assert!(text.ends_with(&format!("\r\n\r\n{body}{tail}")), "{text}");
        assert_eq!(format!("{write:?}"), "EnrollWrite(..)");
    }
}

// Mutants: the operator's `status` not checked; the credential's
// `admin_id` not the operator's `id`, its `public_identity` not the key's,
// its `trust_anchor_ref` not the one sent, its `status` or `revoked_at` not
// checked; the object's two members not checked (order, a third, one
// alone, a credential's shape); the applied status not 201.
#[test]
fn an_applied_enrollment_is_the_new_operator_and_its_credential() {
    let write = enroll(true);
    let new = credential("crd_9", "adm_9", "enabled", "null");
    let good = enrolled(&operator("adm_9", "enabled"), &new);
    assert!(matches!(
        write.answer(201, &applied(&good)),
        Ok(Written::Applied(_))
    ));
    let other_identity = new.replace(&identity()[20..], &"0".repeat(identity().len() - 20));
    for object in [
        enrolled(&operator("adm_9", "disabled"), &new),
        enrolled(&operator("adm_8", "enabled"), &new),
        enrolled(
            &operator("adm_9", "enabled"),
            &credential("crd_9", "adm_9", "disabled", "null"),
        ),
        enrolled(
            &operator("adm_9", "enabled"),
            &credential("crd_9", "adm_9", "disabled", "1"),
        ),
        enrolled(
            &operator("adm_9", "enabled"),
            &credential("crd_9", "adm_9", "enabled", "1"),
        ),
        enrolled(&operator("adm_9", "enabled"), &other_identity),
        enrolled(&operator("adm_9", "enabled"), &new.replace("\\\"b", "b")),
        format!(
            r#"{{"credential":{new},"operator":{}}}"#,
            operator("adm_9", "enabled")
        ),
        format!(
            r#"{{"operator":{},"credential":{new},"x":1}}"#,
            operator("adm_9", "enabled")
        ),
        format!(r#"{{"operator":{}}}"#, operator("adm_9", "enabled")),
        new.clone(),
        enrolled(&operator("adm_9", "enabled"), &operator("adm_9", "enabled")),
    ] {
        assert_eq!(
            write.answer(201, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    for code in [200, 204] {
        assert_eq!(write.answer(code, &applied(&good)).err(), Some(SHAPE));
    }
}

// Mutants: the credential's `admin_id` not the `--operator`; its identity,
// reference, status or revocation not checked; an enrollment's object
// taken for it; the applied status not 201.
#[test]
fn an_applied_add_is_the_new_credential_of_the_operator() {
    let write = add(true);
    let good = credential("crd_9", "adm_2", "enabled", "null");
    assert!(matches!(
        write.answer(201, &applied(&good)),
        Ok(Written::Applied(_))
    ));
    for object in [
        credential("crd_9", "adm_3", "enabled", "null"),
        credential("crd_9", "adm_2", "disabled", "null"),
        credential("crd_9", "adm_2", "enabled", "1790000000654321"),
        good.replace(&identity()[20..], &"0".repeat(identity().len() - 20)),
        good.replace("ca\\\"b", "cab"),
        enrolled(&operator("adm_2", "enabled"), &good),
    ] {
        assert_eq!(
            write.answer(201, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    assert_eq!(write.answer(200, &applied(&good)).err(), Some(SHAPE));
}

// Mutants: the operation's kind, outcome, revision, expected revision or
// scope not checked, an empty `id` or an empty or malformed
// `request_digest` taken; the plan not of its kind's
// exact members (missing, added, out of order), its IDs or `created_at_us`
// not checked; its key not the one sent byte for byte, its reference not
// the one sent, an add's `admin_id` not the `--operator`.
#[test]
fn a_pending_write_is_the_operation_of_what_was_sent() {
    for (write, kind, admin_id) in [
        (enroll(true), ENROLL_KIND, "adm_9"),
        (add(true), CREDENTIAL_ADD_KIND, "adm_2"),
    ] {
        let good = plan(kind, admin_id);
        assert!(
            matches!(
                write.answer(202, &pending(&operation(kind, &good, 0))),
                Ok(Written::Pending(_))
            ),
            "{kind}"
        );
        let other = if kind == ENROLL_KIND {
            CREDENTIAL_ADD_KIND
        } else {
            ENROLL_KIND
        };
        let key = base64url(&DER);
        let mut bad = vec![
            operation(other, &plan(other, admin_id), 0),
            operation(kind, &good, 1),
            operation(kind, &good, 0).replace(r#""revision":1"#, r#""revision":2"#),
            operation(kind, &good, 0).replace(r#""outcome":"pending""#, r#""outcome":"applied""#),
            operation(kind, &good, 0).replace(r#""tenant_id":null"#, r#""tenant_id":"ten_a""#),
            operation(kind, &good, 0).replace(r#""id":"op_1""#, r#""id":"""#),
            operation(kind, &good.replace(&key, &base64url(&other_der())), 0),
            operation(kind, &good.replace(&key, &format!("{key}=")), 0),
            operation(kind, &good.replace(&anchor_json(), r#""deployment/ca""#), 0),
            operation(kind, &good.replace(r#""crd_2""#, r#""""#), 0),
            operation(kind, &good.replace(r#""crd_1""#, "1"), 0),
            operation(kind, &good.replace(admin_id, "deployment_operator"), 0),
            operation(kind, &good.replacen('{', r#"{"x":1,"#, 1), 0),
            operation(kind, &good.replace(r#""admin_id""#, r#""admin""#), 0),
            operation(kind, "{}", 0),
        ];
        if kind == ENROLL_KIND {
            bad.extend([
                operation(kind, &good.replace("1790000000123456", "1.5"), 0),
                operation(
                    kind,
                    &good.replace("1790000000123456", "9223372036854775808"),
                    0,
                ),
                operation(kind, &good.replace(r#""evt_2""#, r#""""#), 0),
            ]);
        } else {
            bad.push(operation(kind, &plan(kind, "adm_3"), 0));
        }
        // An empty or malformed `request_digest`, none the service writes.
        bad.extend(off_digests(&operation(kind, &good, 0)));
        for operation in bad {
            assert_eq!(
                write.answer(202, &pending(&operation)).err(),
                Some(SHAPE),
                "{operation}"
            );
        }
    }
}

// Mutants: a 2xx to a write sent without the flag not taken for the
// contradiction (201 or 202, whole or failed after its status line), or one
// to a write sent with it taken for it.
#[test]
fn a_2xx_to_an_unacknowledged_write_is_a_contradiction() {
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    for write in [enroll(false), add(false)] {
        assert_eq!(write.answer(201, b"{}").err(), Some(UNACKNOWLEDGED));
        assert_eq!(write.answer(202, b"").err(), Some(UNACKNOWLEDGED));
        assert_eq!(write.answer(422, b"").err().map(|_| ()), Some(()));
        assert_ne!(write.answer(422, b"").err(), Some(UNACKNOWLEDGED));
        assert_eq!(write.failed(cut, Seen::Success), UNACKNOWLEDGED);
        assert_eq!(write.failed(cut, Seen::Pending), UNACKNOWLEDGED);
        assert_eq!(write.failed(cut, Seen::Other), cut);
    }
    for write in [enroll(true), add(true)] {
        assert_eq!(write.answer(202, b"").err(), Some(SHAPE));
        assert_eq!(write.failed(cut, Seen::Pending), cut);
        assert_eq!(write.failed(cut, Seen::Success), cut);
    }
}

// Mutants: an approved object not compared with its plan: the operator's
// `id` or `created_at`, its status; the credential's `id`, `admin_id`,
// identity (the plan key's), reference, status or revocation; a plan of
// the other kind taken.
#[test]
fn an_approved_object_is_the_object_of_its_plan() {
    let enroll_plan = KeyPlan::parse(&plan(ENROLL_KIND, "adm_9"), ENROLL_KIND).unwrap();
    let new = credential("crd_2", "adm_9", "enabled", "null");
    let good = enrolled(&operator("adm_9", "enabled"), &new);
    let parse = |text: &str| json::parse(text.as_bytes()).unwrap();
    assert!(enroll_plan.is_object(&parse(&good)));
    for object in [
        enrolled(
            &operator("adm_8", "enabled"),
            &credential("crd_2", "adm_8", "enabled", "null"),
        ),
        enrolled(&operator("adm_9", "disabled"), &new),
        good.replace("1790000000123456", "1790000000123457"),
        enrolled(
            &operator("adm_9", "enabled"),
            &credential("crd_3", "adm_9", "enabled", "null"),
        ),
        enrolled(
            &operator("adm_9", "enabled"),
            &credential("crd_2", "adm_9", "disabled", "1"),
        ),
        good.replace(&identity()[20..], &"0".repeat(identity().len() - 20)),
        good.replace("ca\\\"b", "cab"),
        new.clone(),
    ] {
        assert!(!enroll_plan.is_object(&parse(&object)), "{object}");
    }
    let add_plan =
        KeyPlan::parse(&plan(CREDENTIAL_ADD_KIND, "adm_2"), CREDENTIAL_ADD_KIND).unwrap();
    let good = credential("crd_2", "adm_2", "enabled", "null");
    assert!(add_plan.is_object(&parse(&good)));
    for object in [
        credential("crd_3", "adm_2", "enabled", "null"),
        credential("crd_2", "adm_3", "enabled", "null"),
        credential("crd_2", "adm_2", "enabled", "1"),
        good.replace(&identity()[20..], &"0".repeat(identity().len() - 20)),
        enrolled(&operator("adm_2", "enabled"), &good),
    ] {
        assert!(!add_plan.is_object(&parse(&object)), "{object}");
    }
    // A plan is of its kind only.
    assert!(KeyPlan::parse(&plan(ENROLL_KIND, "adm_9"), CREDENTIAL_ADD_KIND).is_none());
    assert!(KeyPlan::parse(&plan(CREDENTIAL_ADD_KIND, "adm_2"), ENROLL_KIND).is_none());
    assert!(KeyPlan::parse(&plan(ENROLL_KIND, "adm_9"), "operator_role_binding_create").is_none());
}

/// `object` (a JSON object's text) with a member `"x":1` after its last.
fn with_member_more(object: &str) -> String {
    format!(r#"{},"x":1}}"#, object.strip_suffix('}').unwrap())
}

// Mutants: each `&&` of `enrolled` made `||`: an enrollment's object of a
// misnamed member (the operator's or the credential's), or of an operator
// or a credential not of its read's shape (a member more), taken for the
// applied enrollment or the approved one, each object otherwise the plan's
// and the one sent.
#[test]
fn an_enrollments_object_is_exactly_its_operator_and_its_credential() {
    let write = enroll(true);
    let planned = KeyPlan::parse(&plan(ENROLL_KIND, "adm_9"), ENROLL_KIND).unwrap();
    let parse = |text: &str| json::parse(text.as_bytes()).unwrap();
    let operator = operator("adm_9", "enabled");
    let new = credential("crd_2", "adm_9", "enabled", "null");
    let good = enrolled(&operator, &new);
    assert!(matches!(
        write.answer(201, &applied(&good)),
        Ok(Written::Applied(_))
    ));
    assert!(planned.is_object(&parse(&good)));
    for object in [
        format!(r#"{{"operators":{operator},"credential":{new}}}"#),
        format!(r#"{{"operator":{operator},"credentials":{new}}}"#),
        enrolled(&with_member_more(&operator), &new),
        enrolled(&operator, &with_member_more(&new)),
    ] {
        assert_eq!(
            write.answer(201, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
        assert!(!planned.is_object(&parse(&object)), "{object}");
    }
}

// Mutants: the member-name check of `KeyPlan::parse` loosened: the count of
// members not compared (a member after the last taken: the names are
// paired up to the shorter list), or the count and the names joined by
// `&&` (the service's members out of their canonical order taken).
#[test]
fn a_plan_is_its_kinds_members_in_their_canonical_order() {
    let key = base64url(&DER);
    let pair = format!(r#""credential_id":"crd_2","public_key_der":"{key}""#);
    let swapped = format!(r#""public_key_der":"{key}","credential_id":"crd_2""#);
    for (write, kind, admin_id) in [
        (enroll(true), ENROLL_KIND, "adm_9"),
        (add(true), CREDENTIAL_ADD_KIND, "adm_2"),
    ] {
        let good = plan(kind, admin_id);
        assert!(KeyPlan::parse(&good, kind).is_some(), "{kind}");
        assert!(good.contains(&pair), "{good}");
        for bad in [good.replace(&pair, &swapped), with_member_more(&good)] {
            assert!(KeyPlan::parse(&bad, kind).is_none(), "{bad}");
            assert_eq!(
                write.answer(202, &pending(&operation(kind, &bad, 0))).err(),
                Some(SHAPE),
                "{bad}"
            );
        }
    }
}

// Mutants: the `Object::is_credential` guard of `KeyPlan::is_object`
// dropped (an add's approved object not of the credential read's shape
// taken when the members it compares by name are the plan's), or the same
// check of an applied add.
#[test]
fn an_adds_object_is_a_credential_of_its_reads_shape() {
    let write = add(true);
    let planned = KeyPlan::parse(&plan(CREDENTIAL_ADD_KIND, "adm_2"), CREDENTIAL_ADD_KIND).unwrap();
    let parse = |text: &str| json::parse(text.as_bytes()).unwrap();
    let good = credential("crd_2", "adm_2", "enabled", "null");
    assert!(planned.is_object(&parse(&good)));
    assert!(matches!(
        write.answer(201, &applied(&good)),
        Ok(Written::Applied(_))
    ));
    let first = r#"{"id":"crd_2","admin_id":"adm_2","#;
    assert!(good.starts_with(first), "{good}");
    for object in [
        with_member_more(&good),
        good.replacen(first, r#"{"admin_id":"adm_2","id":"crd_2","#, 1),
    ] {
        assert!(!planned.is_object(&parse(&object)), "{object}");
        assert_eq!(
            write.answer(201, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
}

// Mutants: a trust anchor reference bounded in characters, not bytes (M13):
// the `--trust-anchor-ref`'s (`TrustAnchorRef::parse`) or a plan's
// (`is_destination`); a 2049-byte reference of fewer than 2048 characters
// taken, or the longest one of multibyte characters not sent as is.
#[test]
fn a_trust_anchor_ref_is_bounded_in_bytes_not_characters() {
    let longest = format!("zq{}", "\u{e9}".repeat(1023));
    let over = format!("{longest}a");
    assert_eq!((longest.len(), longest.chars().count()), (2048, 1025));
    assert_eq!((over.len(), over.chars().count()), (2049, 1026));
    assert_eq!(
        TrustAnchorRef::parse(&over).err(),
        Some(crate::remote::ValueError::TrustAnchorRef)
    );
    let reference = TrustAnchorRef::parse(&longest).unwrap();
    assert_eq!(reference.as_str(), longest);
    let as_json = |text: &str| {
        let mut json = String::new();
        push_string(&mut json, text);
        json
    };
    for (write, kind, admin_id, target) in [
        (
            EnrollWrite::enroll(&key(), reference.clone(), true),
            ENROLL_KIND,
            "adm_9",
            "POST /admin/v1/operators HTTP/1.1\r\n",
        ),
        (
            EnrollWrite::add(value("adm_2"), &key(), reference.clone(), true),
            CREDENTIAL_ADD_KIND,
            "adm_2",
            "POST /admin/v1/operators/adm_2/credentials HTTP/1.1\r\n",
        ),
    ] {
        let text = request_text(&write);
        assert!(text.starts_with(target), "{kind}");
        assert!(
            text.ends_with(&format!(
                r#""trust_anchor_ref":"{longest}","acknowledge_widening":true}}"#
            )),
            "{kind}"
        );
        let good = plan(kind, admin_id).replace(&anchor_json(), &as_json(&longest));
        assert!(KeyPlan::parse(&good, kind).is_some(), "{kind}");
        assert!(
            matches!(
                write.answer(202, &pending(&operation(kind, &good, 0))),
                Ok(Written::Pending(_))
            ),
            "{kind}"
        );
        let bad = plan(kind, admin_id).replace(&anchor_json(), &as_json(&over));
        assert!(KeyPlan::parse(&bad, kind).is_none(), "{kind}");
    }
}

// Mutants: a non-canonical or non-base64url key text decoded.
#[test]
fn a_plan_key_is_canonical_unpadded_base64url() {
    assert_eq!(decoded("MCr7_w"), Some(vec![0x30, 0x2a, 0xfb, 0xff]));
    for bad in [
        "", "MCr7/w", "MCr7+w", "MCr7_w==", "MCr7_x", "M", "MC\nr7", "MCr7 w",
    ] {
        assert_eq!(decoded(bad), None, "{bad}");
    }
}
