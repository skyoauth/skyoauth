use super::*;

fn value(text: &str) -> PathValue {
    PathValue::parse(text).unwrap()
}

/// The canonical text of the first vector's digest (public-api OQ-API-14:
/// `29d86502...3d92`).
const FIRST: &str = "KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI";

/// The second vector's (`adf18319...dda3`).
const SECOND: &str = "rfGDGadjVVEfVtwqIUIrGoCiFjGqAMBb5yAQi_-Z3aM";

/// The operation read of OQ-API-14's first vector, with `digest`,
/// `revision` as its `expected_revision` and `outcome`.
fn first(digest: &str, revision: &str, outcome: &str) -> Object {
    let body = format!(
        concat!(
            r#"{{"id":"op_1","tenant_id":null,"actor_id":"adm_1","#,
            r#""kind":"instance_security_policy_update","request_digest":"{}","#,
            r#""expected_revision":{},"expires_at":1790086400123456,"#,
            r#""plan":"{{\"requester_credential_id\":\"crd_1\",\"widening_second_approver\":true}}","#,
            r#""outcome":"{}","revision":1}}"#
        ),
        digest, revision, outcome
    );
    Object::operation(body.as_bytes(), None, &value("op_1")).unwrap()
}

/// The operation read of OQ-API-14's second vector: a tenant's, its plan's
/// text holding `é` and the escapes `\n`, `\u0001`, `\"` and `\\`.
fn second() -> Object {
    let body = concat!(
        r#"{"id":"op_2","tenant_id":"ten_a","actor_id":"adm_2","kind":"trust_source_update","#,
        r#""request_digest":"rfGDGadjVVEfVtwqIUIrGoCiFjGqAMBb5yAQi_-Z3aM","#,
        r#""expected_revision":0,"expires_at":-1,"#,
        r#""plan":"{\"B\":{\"x\":\"\\n\",\"y\":9223372036854775807},\"a\":\"\",\"z\":[1,-2,"#,
        r#"null,false,{\"a\":\"é\",\"b\":\"\\u0001\\\"\\\\\"}]}","#,
        r#""outcome":"pending","revision":2}"#
    );
    Object::operation(body.as_bytes(), Some(&value("ten_a")), &value("op_2")).unwrap()
}

fn approve(digest: &str, revision: &str) -> Decision {
    Decision {
        tenant: None,
        operation: value("op_1"),
        kind: DecisionKind::Approve {
            request_digest: RequestDigest::parse(digest).unwrap(),
            expected_revision: ExpectedRevision::parse(revision).unwrap(),
        },
    }
}

fn revoke(kind: DecisionKind) -> Decision {
    Decision {
        tenant: None,
        operation: value("op_1"),
        kind,
    }
}

// Mutants: a member of `C` left out, renamed, reordered, quoted (the
// integers) or re-encoded (the plan); the prefix or its LF changed; the
// tenant's `null` written as a string; the digest's base64url padded, of
// the standard alphabet or of other bits.
#[test]
fn the_digest_is_recomputed_as_the_contract_vectors() {
    let digest = |operation| recomputed_digest(&operation).unwrap();
    assert_eq!(digest(first(FIRST, "3", "pending")), FIRST);
    assert_eq!(digest(second()), SECOND);
    // Another value of any member is another digest.
    assert_ne!(digest(first(FIRST, "4", "pending")), FIRST);
}

// Mutants: an escape missing, of uppercase digits, or applied to `/`, DEL
// or a non-ASCII character.
#[test]
fn a_string_is_escaped_as_rfc_8785_escapes_it() {
    let mut out = String::new();
    push_string(
        &mut out,
        "\"\\\u{8}\t\n\u{c}\r\u{0}\u{1}\u{1f} /\u{7f}\u{e9}\u{1f600}",
    );
    assert_eq!(
        out,
        "\"\\\"\\\\\\b\\t\\n\\f\\r\\u0000\\u0001\\u001f /\u{7f}\u{e9}\u{1f600}\""
    );
}

// Mutants: a group's bits shifted wrong, the last group's length, padding.
#[test]
fn base64url_is_unpadded_of_the_url_alphabet() {
    for (bytes, text) in [
        (&b""[..], ""),
        (b"f", "Zg"),
        (b"fo", "Zm8"),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg"),
        (b"fooba", "Zm9vYmE"),
        (b"foobar", "Zm9vYmFy"),
        (&[0xfb, 0xff], "-_8"),
        (&[0xff; 32], "__________________________________________8"),
    ] {
        assert_eq!(base64url(bytes), text);
    }
}

// Mutants: each comparison of the review dropped or inverted (the
// recomputed digest against the read's, against `--request-digest`, the
// read's `expected_revision` against `--expected-revision`, its `outcome`
// against `pending`); `revision` compared in place of `expected_revision`;
// a cancel or a reject refused for an operation that is not pending.
#[test]
fn an_approve_is_checked_against_its_review() {
    let pending = || first(FIRST, "3", "pending");
    assert_eq!(approve(FIRST, "3").check(&pending()), Ok(()));
    let cases = [
        // The read's own digest is not its envelope's, though the flag
        // repeats it.
        (SECOND, "3", first(SECOND, "3", "pending"), Mismatch::Digest),
        // The flag is another digest.
        (SECOND, "3", pending(), Mismatch::RequestDigest),
        // The flag is the read's `revision`, not its `expected_revision`.
        (FIRST, "1", pending(), Mismatch::ExpectedRevision),
        // Another revision altogether.
        (FIRST, "4", pending(), Mismatch::ExpectedRevision),
        (FIRST, "3", first(FIRST, "3", "applied"), Mismatch::Outcome),
        (FIRST, "3", first(FIRST, "3", "rejected"), Mismatch::Outcome),
    ];
    for (digest, revision, operation, mismatch) in cases {
        assert_eq!(
            approve(digest, revision).check(&operation),
            Err(RemoteError::Mismatch(mismatch))
        );
    }
    for kind in [DecisionKind::Cancel, DecisionKind::Reject] {
        assert_eq!(revoke(kind).check(&first(SECOND, "3", "applied")), Ok(()));
    }
}

// Mutants: the answer's status, member names, order or count not checked;
// `result` other than `applied`, another `operation_id` or `id`, a
// non-object `object`, the other outcome taken; `result` shown.
#[test]
fn a_decisions_answer_is_its_exact_200() {
    let shape = Err(RemoteError::WriteFailed(ReadFailure::Shape));
    let applied = r#"{"result":"applied","operation_id":"op_1","object":{"a":[1]}}"#;
    let shown = approve(FIRST, "3").answer(200, applied.as_bytes()).unwrap();
    assert_eq!(
        shown.members(),
        [
            ("operation_id".to_owned(), Value::String("op_1".to_owned())),
            (
                "object".to_owned(),
                Value::Object(vec![(
                    "a".to_owned(),
                    Value::Array(vec![Value::Number("1".to_owned())])
                )])
            ),
        ]
    );
    let approved = |status, body: &str| {
        approve(FIRST, "3")
            .answer(status, body.as_bytes())
            .map(|_| ())
    };
    assert_eq!(approved(201, applied), shape);
    assert_eq!(approved(202, applied), shape);
    for body in [
        r#"{"result":"pending","operation_id":"op_1","object":{}}"#,
        r#"{"result":"applied","operation_id":"op_2","object":{}}"#,
        r#"{"result":"applied","operation_id":"op_1","object":[]}"#,
        r#"{"result":"applied","operation_id":"op_1","object":null}"#,
        r#"{"operation_id":"op_1","result":"applied","object":{}}"#,
        r#"{"result":"applied","operation_id":"op_1"}"#,
        r#"{"result":"applied","operation_id":"op_1","object":{},"x":1}"#,
        r#"{"id":"op_1","outcome":"cancelled"}"#,
        r#"{"result":"applied", "operation_id":"op_1","object":{}}"#,
    ] {
        assert_eq!(approved(200, body), shape, "{body}");
    }
    for (kind, outcome, other) in [
        (DecisionKind::Cancel, "cancelled", "rejected"),
        (DecisionKind::Reject, "rejected", "cancelled"),
    ] {
        let decision = revoke(kind);
        let body = format!(r#"{{"id":"op_1","outcome":"{outcome}"}}"#);
        let shown = decision.answer(200, body.as_bytes()).unwrap();
        assert_eq!(shown.members().len(), 2);
        assert_eq!(shown.members()[1].1, Value::String(outcome.to_owned()));
        let answered = |status, body: &str| decision.answer(status, body.as_bytes()).map(|_| ());
        assert_eq!(answered(201, &body), shape);
        for body in [
            format!(r#"{{"id":"op_1","outcome":"{other}"}}"#),
            format!(r#"{{"id":"op_2","outcome":"{outcome}"}}"#),
            format!(r#"{{"outcome":"{outcome}","id":"op_1"}}"#),
            format!(r#"{{"id":"op_1","outcome":"{outcome}","x":1}}"#),
            applied.to_owned(),
        ] {
            assert_eq!(answered(200, &body), shape, "{body}");
        }
    }
}

// Mutants: a digest of another length, alphabet or last character taken;
// an expected revision with a sign, a leading zero or past 2^63 - 1
// taken.
#[test]
fn the_flags_of_an_approve_are_canonical() {
    for digest in [FIRST, SECOND, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"] {
        assert_eq!(RequestDigest::parse(digest).unwrap().as_str(), digest);
    }
    for digest in [
        "",
        &FIRST[..42],
        &format!("{FIRST}A"),
        &format!("{FIRST}="),
        "KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZJ",
        "KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZ+",
        "KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13P/I",
    ] {
        assert!(RequestDigest::parse(digest).is_err(), "{digest}");
    }
    for (text, revision) in [("0", 0), ("3", 3), ("9223372036854775807", i64::MAX)] {
        assert_eq!(ExpectedRevision::parse(text).unwrap().get(), revision);
    }
    let refused = ["", "-1", "-0", "+1", "01", "1 ", "1e3"];
    for text in refused.into_iter().chain(["9223372036854775808"]) {
        assert!(ExpectedRevision::parse(text).is_err(), "{text}");
    }
}
