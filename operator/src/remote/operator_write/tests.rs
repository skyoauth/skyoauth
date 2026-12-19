use super::*;
use crate::remote::http::{MAX_WRITE_BODY_BYTES, Method};

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

/// The disable of `adm_2`.
fn disable() -> OperatorWrite {
    OperatorWrite::disable(value("adm_2"))
}

/// The revocation of `crd_5` of `adm_2`.
fn revoke() -> OperatorWrite {
    OperatorWrite::revoke(value("adm_2"), value("crd_5"))
}

/// An operator as a `get` reads it.
fn operator(id: &str, status: &str) -> String {
    format!(r#"{{"id":"{id}","status":"{status}","created_at":1790000000123456}}"#)
}

const IDENTITY: &str =
    "spki-sha256:280292eab9838fde657039d990410c3525af3bcf2882b2cbee438d905d6e877f";

/// A credential as a `get` reads it, `revoked_at` a JSON value.
fn credential(id: &str, admin_id: &str, status: &str, revoked_at: &str) -> String {
    format!(
        r#"{{"id":"{id}","admin_id":"{admin_id}","public_identity":"{IDENTITY}","trust_anchor_ref":"deployment/a","status":"{status}","revoked_at":{revoked_at}}}"#
    )
}

fn applied(object: &str) -> Vec<u8> {
    format!(r#"{{"result":"applied","object":{object}}}"#).into_bytes()
}

const SHAPE: RemoteError = RemoteError::WriteFailed(ReadFailure::Shape);
const PENDING: RemoteError = RemoteError::WriteFailed(ReadFailure::UnacknowledgedPending);

fn request_text(write: &OperatorWrite) -> String {
    String::from_utf8(write.request().bytes("h:1", true)).unwrap()
}

// Mutants: either body not exactly `{"status":"disabled"}` (a revision or
// an acknowledgement added, `enabled` sent); the operator's route given to
// the revocation or the credential dropped from its path; the route not
// `PATCH`; `Debug` showing a value.
#[test]
fn each_narrowing_sends_exactly_its_disabled_status() {
    for (write, target) in [
        (disable(), "PATCH /admin/v1/operators/adm_2 HTTP/1.1\r\n"),
        (
            revoke(),
            "PATCH /admin/v1/operators/adm_2/credentials/crd_5 HTTP/1.1\r\n",
        ),
    ] {
        let request = write.request();
        assert_eq!(request.method(), Method::Patch);
        assert_eq!(request.success_cap(), MAX_WRITE_BODY_BYTES);
        let text = request_text(&write);
        assert!(text.starts_with(target), "{text}");
        assert!(
            text.ends_with("\r\n\r\n{\"status\":\"disabled\"}"),
            "{text}"
        );
        assert_eq!(format!("{write:?}"), "OperatorWrite(..)");
    }
}

// Mutants: the applied operator's `id` or `status` not checked, or its
// `created_at` compared with anything; its shape not checked (a member
// more, fewer, out of order, a time out of range); its applied status not
// 200.
#[test]
fn an_applied_disable_is_the_operator_disabled() {
    let write = disable();
    let good = operator("adm_2", "disabled");
    assert!(matches!(
        write.answer(200, &applied(&good)),
        Ok(Written::Applied(_))
    ));
    let early = good.replace("1790000000123456", "-210866803200000000");
    assert!(matches!(
        write.answer(200, &applied(&early)),
        Ok(Written::Applied(_))
    ));
    for object in [
        operator("adm_3", "disabled"),
        operator("adm_2", "enabled"),
        operator("", "disabled"),
        good.replace("1790000000123456", "9223372036854775807"),
        good.replace("1790000000123456", "null"),
        good.replace(r#","created_at":1790000000123456"#, ""),
        format!("{},\"x\":1}}", good.trim_end_matches('}')),
        r#"{"status":"disabled","id":"adm_2","created_at":1}"#.to_owned(),
        // A credential of the operator is not the operator.
        credential("adm_2", "adm_2", "disabled", "1"),
        "{}".to_owned(),
    ] {
        assert_eq!(
            write.answer(200, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    for code in [201, 204, 299] {
        assert_eq!(write.answer(code, &applied(&good)).err(), Some(SHAPE));
    }
    let pending = br#"{"result":"pending","operation":{}}"#;
    assert_eq!(write.answer(200, pending).err(), Some(SHAPE));
}

// Mutants: the applied credential's `id`, `admin_id`, `status` or
// `revoked_at` not checked (`null` taken), or its `public_identity` or
// `trust_anchor_ref` compared with anything; its shape (the revocation's
// pairing, the time's range, the identity's form) not checked; its
// applied status not 200.
#[test]
fn an_applied_revocation_is_the_credential_revoked() {
    let write = revoke();
    let good = credential("crd_5", "adm_2", "disabled", "1790000000654321");
    assert!(matches!(
        write.answer(200, &applied(&good)),
        Ok(Written::Applied(_))
    ));
    let other_key = good
        .replace("280292eab9", "0000000000")
        .replace("deployment/a", "deployment/b");
    assert!(matches!(
        write.answer(200, &applied(&other_key)),
        Ok(Written::Applied(_))
    ));
    for object in [
        credential("crd_6", "adm_2", "disabled", "1790000000654321"),
        credential("crd_5", "adm_3", "disabled", "1790000000654321"),
        credential("crd_5", "adm_2", "disabled", "null"),
        credential("crd_5", "adm_2", "enabled", "null"),
        credential("crd_5", "adm_2", "enabled", "1790000000654321"),
        credential("crd_5", "adm_2", "disabled", "9223372036854775807"),
        credential("crd_5", "adm_2", "disabled", "-210866803200000001"),
        credential("crd_5", "adm_2", "disabled", "1.5"),
        credential("crd_5", "adm_2", "disabled", r#""1""#),
        good.replace(IDENTITY, "spki-sha256:00"),
        good.replace("deployment/a", "deployment a"),
        good.replace(r#""trust_anchor_ref":"deployment/a","#, ""),
        format!("{},\"x\":1}}", good.trim_end_matches('}')),
        // The summary a list reads is not the whole credential.
        r#"{"id":"crd_5","admin_id":"adm_2","status":"disabled","revoked_at":1}"#.to_owned(),
        operator("crd_5", "disabled"),
    ] {
        assert_eq!(
            write.answer(200, &applied(&object)).err(),
            Some(SHAPE),
            "{object}"
        );
    }
    for code in [201, 204] {
        assert_eq!(write.answer(code, &applied(&good)).err(), Some(SHAPE));
    }
    // The operator's disable is not answered by a credential, nor the
    // revocation by the operator.
    let operator_answer = applied(&operator("adm_2", "disabled"));
    assert_eq!(write.answer(200, &operator_answer).err(), Some(SHAPE));
    assert_eq!(disable().answer(200, &applied(&good)).err(), Some(SHAPE));
}

// Mutants: the 202 to either narrowing not taken for the contradiction
// (whole, or failed after its status line), or another 2xx or a failure
// before any 2xx taken for it.
#[test]
fn a_pending_answer_to_a_narrowing_is_a_contradiction() {
    let cut = RemoteError::WriteFailed(ReadFailure::CutOff);
    for write in [disable(), revoke()] {
        let queued = br#"{"result":"pending","operation":{"id":"op_1"}}"#;
        assert_eq!(write.answer(202, queued).err(), Some(PENDING));
        assert_eq!(write.answer(202, b"").err(), Some(PENDING));
        assert_eq!(write.answer(204, b"").err(), Some(SHAPE));
        assert_eq!(write.answer(201, b"{}").err(), Some(SHAPE));
    }
    assert_eq!(failed(cut, Seen::Pending), PENDING);
    assert_eq!(failed(cut, Seen::Success), cut);
    assert_eq!(failed(cut, Seen::Other), cut);
    assert_eq!(contradicted(Seen::Success), None);
}

// Mutants: the re-read not a `GET` of the write's own row (the operator's
// for a revocation, another ID); its body not of the read's exact shape
// (another ID, another operator's credential); an operator enabled, or a
// credential not revoked, taken for narrowed; a disabled but unrevoked
// credential taken for enabled.
#[test]
fn a_reread_reads_the_row_and_shows_its_state() {
    let start = |write: &OperatorWrite| {
        let text = String::from_utf8(write.reread_request().bytes("h:1", true)).unwrap();
        text.split("\r\n").next().unwrap().to_owned()
    };
    assert_eq!(start(&disable()), "GET /admin/v1/operators/adm_2 HTTP/1.1");
    assert_eq!(
        start(&revoke()),
        "GET /admin/v1/operators/adm_2/credentials/crd_5 HTTP/1.1"
    );
    let state = |write: &OperatorWrite, body: &str| write.reread(body.as_bytes()).map(|(_, s)| s);
    assert_eq!(
        state(&disable(), &operator("adm_2", "disabled")),
        Ok(Reread::Narrowed)
    );
    assert_eq!(
        state(&disable(), &operator("adm_2", "enabled")),
        Ok(Reread::Enabled)
    );
    let revoked_at = "1790000000654321";
    for (body, read) in [
        (
            credential("crd_5", "adm_2", "disabled", revoked_at),
            Reread::Narrowed,
        ),
        (
            credential("crd_5", "adm_2", "enabled", "null"),
            Reread::Enabled,
        ),
        (
            credential("crd_5", "adm_2", "disabled", "null"),
            Reread::Unrevoked,
        ),
    ] {
        assert_eq!(state(&revoke(), &body), Ok(read), "{body}");
    }
    let shape = Err(RemoteError::RequestFailed(ReadFailure::Shape));
    for (write, body) in [
        (disable(), operator("adm_3", "disabled")),
        (
            disable(),
            credential("crd_5", "adm_2", "disabled", revoked_at),
        ),
        (
            revoke(),
            credential("crd_6", "adm_2", "disabled", revoked_at),
        ),
        (
            revoke(),
            credential("crd_5", "adm_3", "disabled", revoked_at),
        ),
        (
            revoke(),
            credential("crd_5", "adm_2", "enabled", revoked_at),
        ),
        (revoke(), operator("adm_2", "disabled")),
    ] {
        assert_eq!(state(&write, &body), shape, "{body}");
    }
}
