use super::*;
use crate::remote::reads::MAX_ID_BYTES;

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
    first_of(None, digest, revision, outcome)
}

/// [`first`], of `tenant` (the instance's for `None`).
fn first_of(tenant: Option<&str>, digest: &str, revision: &str, outcome: &str) -> Object {
    let tenant_id = tenant.map_or_else(|| "null".to_owned(), |id| format!("\"{id}\""));
    let body = format!(
        concat!(
            r#"{{"id":"op_1","tenant_id":{},"actor_id":"adm_1","#,
            r#""kind":"instance_security_policy_update","request_digest":"{}","#,
            r#""expected_revision":{},"expires_at":1790086400123456,"#,
            r#""plan":"{{\"requester_credential_id\":\"crd_1\",\"widening_second_approver\":true}}","#,
            r#""outcome":"{}","revision":1}}"#
        ),
        tenant_id, digest, revision, outcome
    );
    Object::operation(body.as_bytes(), tenant.map(value).as_ref(), &value("op_1")).unwrap()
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

// Mutants: the scope check dropped, made an approve's only, put after the
// approve's other checks, or applied to a tenant's operation of another
// kind or to the instance's toggle without `--tenant`.
#[test]
fn a_decision_of_the_instances_toggle_with_tenant_is_never_sent() {
    // A tenant's toggle, as a tenant's read would answer it: its digest its
    // envelope's, every other check passing.
    let digest = recomputed_digest(&first_of(Some("ten_a"), FIRST, "3", "pending")).unwrap();
    let scoped = first_of(Some("ten_a"), &digest, "3", "pending");
    let with_tenant = |kind| Decision {
        tenant: Some(value("ten_a")),
        ..revoke(kind)
    };
    let approve_kind = approve(&digest, "3").kind;
    for kind in [approve_kind, DecisionKind::Cancel, DecisionKind::Reject] {
        assert_eq!(
            with_tenant(kind).check(&scoped),
            Err(RemoteError::Mismatch(Mismatch::Scope))
        );
    }
    // Before the approve's own checks: of another digest too.
    assert_eq!(
        with_tenant(approve(SECOND, "4").kind).check(&scoped),
        Err(RemoteError::Mismatch(Mismatch::Scope))
    );
    // The instance's toggle without `--tenant`, and a tenant's trust source
    // update with it: checked as before.
    assert_eq!(
        approve(FIRST, "3").check(&first(FIRST, "3", "pending")),
        Ok(())
    );
    assert_eq!(
        with_tenant(approve(SECOND, "0").kind).check(&second()),
        Ok(())
    );
}

// Mutants: the scope check made the toggle's only, or a kind of the list
// misspelt or left out; a tenant's kind taken for the instance's.
#[test]
fn a_decision_of_any_instance_kind_with_tenant_is_never_sent() {
    // The service's instance-only kinds as it spells them
    // (`service/src/operation/mod.rs`, `requester_role`).
    assert_eq!(
        INSTANCE_KINDS,
        [
            "instance_security_policy_update",
            "egress_allowlist_entry_create",
            "egress_allowlist_entry_enable",
            "operator_enroll",
            "operator_credential_add",
            "operator_role_binding_create",
            "operator_role_binding_enable",
        ]
    );
    let of_kind = |tenant: Option<&str>, kind: &str| {
        let tenant_id = tenant.map_or_else(|| "null".to_owned(), |id| format!("\"{id}\""));
        let body = format!(
            concat!(
                r#"{{"id":"op_1","tenant_id":{},"actor_id":"adm_1","kind":"{}","#,
                r#""request_digest":"{}","expected_revision":3,"#,
                r#""expires_at":1790086400123456,"plan":"{{}}","outcome":"pending","revision":1}}"#
            ),
            tenant_id, kind, FIRST
        );
        Object::operation(body.as_bytes(), tenant.map(value).as_ref(), &value("op_1")).unwrap()
    };
    let with_tenant = |kind| Decision {
        tenant: Some(value("ten_a")),
        ..revoke(kind)
    };
    let decisions = || {
        [
            approve(FIRST, "3").kind,
            DecisionKind::Cancel,
            DecisionKind::Reject,
        ]
    };
    for kind in INSTANCE_KINDS {
        for decision in decisions() {
            assert_eq!(
                with_tenant(decision).check(&of_kind(Some("ten_a"), kind)),
                Err(RemoteError::Mismatch(Mismatch::Scope)),
                "{kind}"
            );
        }
        for decision in [DecisionKind::Cancel, DecisionKind::Reject] {
            assert_eq!(revoke(decision).check(&of_kind(None, kind)), Ok(()));
        }
    }
    for kind in TRUST_SOURCE_KINDS
        .into_iter()
        .chain(KEYSET_VERSION_KINDS)
        .chain(["a_kind_not_known"])
    {
        for decision in [DecisionKind::Cancel, DecisionKind::Reject] {
            assert_eq!(
                with_tenant(decision).check(&of_kind(Some("ten_a"), kind)),
                Ok(()),
                "{kind}"
            );
        }
    }
}

// Mutants: the answer's status, member names, order or count not checked;
// `result` other than `applied`, another `operation_id` or `id`, a
// non-object `object`, the other outcome taken; `result` shown.
#[test]
fn a_decisions_answer_is_its_exact_200() {
    let shape = Err(RemoteError::WriteFailed(ReadFailure::Shape));
    let applied = r#"{"result":"applied","operation_id":"op_1","object":{"a":[1]}}"#;
    // A kind whose read the client lacks: any object.
    let policy = "a_kind_not_known";
    let shown = approve(FIRST, "3")
        .answer(policy, 200, applied.as_bytes())
        .unwrap();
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
            .answer(policy, status, body.as_bytes())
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
        let shown = decision.answer(policy, 200, body.as_bytes()).unwrap();
        assert_eq!(shown.members().len(), 2);
        assert_eq!(shown.members()[1].1, Value::String(outcome.to_owned()));
        let answered =
            |status, body: &str| decision.answer(policy, status, body.as_bytes()).map(|_| ());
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

/// The shared fixture's `proof_bounds` (its trust source's).
const BOUNDS: &str = r#""proof_bounds":{"max_age_s":60,"n":[true],"ratio":1.5}"#;

/// A real approve's trust source: the shared fixture's
/// (`tests/fixtures/admin_bodies.v1.json`, `trust_source`, the service's
/// own body, of `ten_a`), copied here as this file reads no file (the
/// redaction check), at `status` and `revision` (the fixture's are
/// `disabled` and 4). `tests/remote/decisions.rs` approves the fixture's
/// body as read.
fn trust_source_at(status: &str, revision: &str) -> String {
    let head = concat!(
        r#"{"id":"tsrc_1","tenant_id":"ten_a","name":"jwks é\t\"q\"","kind":"uploaded_jwks","#,
        r#""exact_issuer":"https://issuer.example/a","discovery_url":null,"#,
        r#""jwks_keyset_id":"tks_1","cluster_id":null,"token_review_endpoint":null,"#,
        r#""ca_bundle_ref":null,"ca_fingerprint":null,"reviewer_credential_ref":null,"#,
        r#""review_timeout_ms":null,"audiences":["aud_a","aud\u001fb"],"#,
        r#""algorithms":["EdDSA","ES256"],"#,
    );
    format!(
        concat!(
            r#"{}{},"assertion_profile":"reusable_jwt","#,
            r#""stale_revocation_acknowledged":false,"replay_mode":"single_use","#,
            r#""status":"{}","revision":{}}}"#
        ),
        head, BOUNDS, status, revision
    )
}

/// The members of a trust source operation's plan that name its source
/// (`service/src/operation/source_plan.rs`): a create's `id`, an update's
/// `source_id`, of `id`, with another member the client does not read.
fn source_plan(kind: &str, id: &str) -> String {
    let named = if kind == "trust_source_create" {
        "id"
    } else {
        "source_id"
    };
    format!(r#"{{"name":"tsrc_9","{named}":"{id}","requester_credential_id":"crd_1"}}"#)
}

// Mutants: the trust source's `id` not compared with the plan's (the
// check dropped, or the comparison inverted); a create's plan read by an
// update's member or the other way round; a plan that is not a JSON
// object, or names no source, taken; a source ID the store cannot hold
// (empty, over 255 bytes, with a NUL) taken, or one of 255 bytes refused.
#[test]
fn a_trust_source_approves_object_is_the_source_of_its_plan() {
    let shape = Err(RemoteError::WriteFailed(ReadFailure::Shape));
    for (kind, expected, other_kind, revision) in [
        ("trust_source_create", "0", "trust_source_update", "1"),
        ("trust_source_update", "3", "trust_source_create", "4"),
    ] {
        let source = trust_source_at("enabled", revision);
        let check = |plan: &str| {
            tenant_approve(expected)
                .answer_planned(kind, plan, 200, &approved(&source))
                .map(|_| ())
        };
        assert_eq!(check(&source_plan(kind, "tsrc_1")), Ok(()), "{kind}");
        for plan in [
            source_plan(kind, "tsrc_2"),
            source_plan(kind, "tsrc_"),
            source_plan(other_kind, "tsrc_1"),
            source_plan(kind, "tsrc_1").replace(r#""tsrc_1""#, "1"),
            r#"{"name":"tsrc_1"}"#.to_owned(),
            r#"["tsrc_1"]"#.to_owned(),
            r#""tsrc_1""#.to_owned(),
            source_plan(kind, "tsrc_1").replace('}', ""),
            String::new(),
        ] {
            assert_eq!(check(&plan), shape, "{kind} {plan}");
        }
        // Another source's answer to the plan of `tsrc_1`.
        assert_eq!(
            tenant_approve(expected)
                .answer_planned(
                    kind,
                    &source_plan(kind, "tsrc_1"),
                    200,
                    &approved(&source.replace(r#""id":"tsrc_1""#, r#""id":"tsrc_2""#)),
                )
                .map(|_| ()),
            shape,
            "{kind}"
        );
        // A source the plan and the answer both name, but whose ID the
        // store cannot hold (the read's shape takes any text): empty, over
        // the column's 255 bytes, or with a NUL.
        let named = |id: &str| {
            let answered = source.replace(r#""id":"tsrc_1""#, &format!(r#""id":"{id}""#));
            tenant_approve(expected)
                .answer_planned(kind, &source_plan(kind, id), 200, &approved(&answered))
                .map(|_| ())
        };
        assert_eq!(named(&"i".repeat(MAX_ID_BYTES)), Ok(()), "{kind}");
        for id in [
            String::new(),
            "i".repeat(MAX_ID_BYTES + 1),
            r"tsrc\u0000".to_owned(),
        ] {
            assert_eq!(named(&id), shape, "{kind} {id}");
        }
    }
}

// Mutants: the operation's kind not carried into the answer's check (an
// approve's `object` checked as an object whatever its kind); the trust
// source kinds' `object` not checked against the trust source read's
// shape, or its `tenant_id` not against `--tenant` (each kind's source at
// the revision its write leaves); a trust source's `proof_bounds` `null`
// taken (a read's, for bounds it cannot render: never an approved
// create's or update's); a kind whose read the client lacks held to
// another shape.
#[test]
fn an_approves_object_is_checked_by_the_operations_kind() {
    let answer = |object: &str| {
        format!(r#"{{"result":"applied","operation_id":"op_1","object":{object}}}"#).into_bytes()
    };
    let shape = Err(RemoteError::WriteFailed(ReadFailure::Shape));
    // The code's list, and the service's kinds as it spells them: a kind
    // misspelt in the list fails here.
    assert_eq!(
        TRUST_SOURCE_KINDS,
        ["trust_source_create", "trust_source_update"]
    );
    // Each kind's applied source: a create's at 1 from the expected
    // revision 0, an update's at 4 from 3.
    for (kind, expected, revision) in [
        (TRUST_SOURCE_KINDS[0], "0", "1"),
        (TRUST_SOURCE_KINDS[1], "3", "4"),
    ] {
        let at = format!(r#""revision":{revision}"#);
        let source = trust_source_at("enabled", revision);
        let tenant_approve = tenant_approve(expected);
        let plan = source_plan(kind, "tsrc_1");
        let shown = tenant_approve
            .answer_planned(kind, &plan, 200, &answer(&source))
            .unwrap();
        assert_eq!(shown.members()[0].0, "operation_id", "{kind}");
        for object in [
            "{}".to_owned(),
            r#"{"a":1}"#.to_owned(),
            source.replace(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
            source.replace(&at, &format!(r#""revision":"{revision}""#)),
            source.replace(&format!(",{at}"), ""),
            source.replace(BOUNDS, r#""proof_bounds":null"#),
        ] {
            assert_eq!(
                tenant_approve
                    .answer_planned(kind, &plan, 200, &answer(&object))
                    .map(|_| ()),
                shape,
                "{kind} {object}"
            );
        }
        // No trust source is the instance's.
        assert_eq!(
            approve(FIRST, expected)
                .answer_planned(kind, &plan, 200, &answer(&source))
                .map(|_| ()),
            shape,
            "{kind}"
        );
    }
    let tenant_approve = tenant_approve("3");
    let source = trust_source_at("disabled", "4");
    // A kind whose read the client lacks: any object, as received.
    for kind in ["trust_keyset_version_disable", "a_kind_not_known"] {
        assert!(!TRUST_SOURCE_KINDS.contains(&kind), "{kind}");
        assert!(!KEYSET_VERSION_KINDS.contains(&kind), "{kind}");
        assert_ne!(kind, POLICY_UPDATE_KIND);
        assert_ne!(kind, EGRESS_CREATE_KIND);
        assert_ne!(kind, EGRESS_ENABLE_KIND);
        for object in ["{}", r#"{"a":1}"#, source.as_str()] {
            let shown = tenant_approve.answer(kind, 200, &answer(object)).unwrap();
            assert_eq!(
                shown.members()[1].1,
                json::parse(object.as_bytes()).unwrap(),
                "{kind}"
            );
        }
        for object in ["[]", "null", "1", r#""{}""#] {
            assert_eq!(
                tenant_approve
                    .answer(kind, 200, &answer(object))
                    .map(|_| ()),
                shape,
                "{kind} {object}"
            );
        }
    }
}

/// A keyset version of `tenant`, as a `get` reads it, of `status` at
/// `revision`.
fn keyset_version_at(tenant: &str, status: &str, revision: &str) -> String {
    format!(
        concat!(
            r#"{{"id":"kver_1","tenant_id":"{}","keyset_id":"kset_1","#,
            r#""fingerprint":"KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI","#,
            r#""effective_at":1767225600000000,"expires_at":null,"status":"{}","#,
            r#""provenance":{{"by":"ci"}},"revision":{}}}"#
        ),
        tenant, status, revision
    )
}

/// An approve's answer of `object`.
fn approved(object: &str) -> Vec<u8> {
    format!(r#"{{"result":"applied","operation_id":"op_1","object":{object}}}"#).into_bytes()
}

/// An approve of `ten_a`'s operation `op_1` at `expected_revision`.
fn tenant_approve(expected_revision: &str) -> Decision {
    Decision {
        tenant: Some(value("ten_a")),
        ..approve(FIRST, expected_revision)
    }
}

/// The plan text of a keyset version operation of `kind` (create or
/// enable) of the version `version` of the keyset `keyset`, as the service
/// writes it (`service/src/operation/keyset_plan.rs`): its members in
/// their canonical order.
fn keyset_plan(kind: &str, version: &str, keyset: &str) -> String {
    let fingerprint = "KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI";
    if kind == "trust_keyset_version_enable" {
        return format!(
            concat!(
                r#"{{"fingerprint":"{}","keyset_id":"{}","#,
                r#""requester_credential_id":"crd_1","version_id":"{}"}}"#
            ),
            fingerprint, keyset, version
        );
    }
    format!(
        concat!(
            r#"{{"allowed_algorithms":["ES256","EdDSA"],"effective_at_us":1767225600000000,"#,
            r#""expires_at_us":null,"fingerprint":"{}","keyset_id":"{}","#,
            r#""provenance":"{{\"by\":\"ci\"}}","public_jwks":"{{\"keys\":[]}}","#,
            r#""requester_credential_id":"crd_1","status":"enabled","version_id":"{}"}}"#
        ),
        fingerprint, keyset, version
    )
}

// Mutants: the version's `id` or `keyset_id` not compared with the plan's
// (each check dropped, or the two swapped); the plan taken in another form
// (not JSON, not an object, a member missing, added, before the first or
// after the last, of another name or out of order, of another type, an
// empty or NUL ID, an ID over the column's 255 bytes, an unknown status,
// an empty or non-string algorithm list), or a plan of the other kind
// taken.
#[test]
fn a_keyset_version_approves_object_is_the_version_of_its_plan() {
    let shape = Err(RemoteError::WriteFailed(ReadFailure::Shape));
    for (kind, other_kind, expected, revision) in [
        (KEYSET_VERSION_KINDS[0], KEYSET_VERSION_KINDS[1], "0", "1"),
        (KEYSET_VERSION_KINDS[1], KEYSET_VERSION_KINDS[0], "3", "4"),
    ] {
        let good = keyset_version_at("ten_a", "enabled", revision);
        let check = |plan: &str, object: &str| {
            tenant_approve(expected)
                .answer_planned(kind, plan, 200, &approved(object))
                .map(|_| ())
        };
        let plan = keyset_plan(kind, "kver_1", "kset_1");
        assert_eq!(check(&plan, &good), Ok(()), "{kind}");
        // Another version, or the same ID in another keyset: of the plan's
        // `version_id` and `keyset_id` both, not either.
        for object in [
            good.replace(r#""id":"kver_1""#, r#""id":"kver_2""#),
            good.replace(r#""keyset_id":"kset_1""#, r#""keyset_id":"kset_2""#),
            good.replace(r#""id":"kver_1""#, r#""id":"kset_1""#)
                .replace(r#""keyset_id":"kset_1""#, r#""keyset_id":"kver_1""#),
        ] {
            assert_eq!(check(&plan, &object), shape, "{kind} {object}");
        }
        for other in [
            keyset_plan(kind, "kver_2", "kset_1"),
            keyset_plan(kind, "kver_1", "kset_2"),
            keyset_plan(kind, "kset_1", "kver_1"),
        ] {
            assert_eq!(check(&other, &good), shape, "{kind} {other}");
        }
        let swapped = |from: &str, to: &str| {
            assert!(plan.contains(from), "{kind} {from}");
            plan.replacen(from, to, 1)
        };
        // The member `member` moved from its place to the plan's end.
        let last = |member: &str| {
            let without =
                plan.replacen(&format!(",{member}"), "", 1)
                    .replacen(&format!("{member},"), "", 1);
            assert_ne!(without, plan, "{kind} {member}");
            format!("{},{member}}}", without.strip_suffix('}').unwrap())
        };
        let mut plans = vec![
            String::new(),
            "{}".to_owned(),
            "[]".to_owned(),
            format!("[{plan}]"),
            format!("{plan} "),
            plan.replace('}', ""),
            // The other kind's plan, of the same version.
            keyset_plan(other_kind, "kver_1", "kset_1"),
            swapped(r#"{"#, r#"{"x":1,"#),
            swapped(r#""crd_1""#, r#""crd_1","x":1"#),
            swapped(r#""requester_credential_id":"crd_1","#, ""),
            swapped(r#""fingerprint""#, r#""fingerprints""#),
            swapped(r#""version_id":"kver_1""#, r#""version_id":1"#),
            swapped(r#""keyset_id":"kset_1""#, r#""keyset_id":null"#),
            swapped(r#""version_id":"kver_1""#, r#""version_id":"""#),
            swapped(r#""keyset_id":"kset_1""#, r#""keyset_id":"""#),
            swapped(r#""crd_1""#, r#""""#),
            swapped(r#""crd_1""#, r#""crd\u0000""#),
            swapped(r#""fingerprint":"Kdhl"#, r#""fingerprint":["Kdhl"#)
                .replacen(r#"PZI""#, r#"PZI"]"#, 1),
            // The service's members, then one more after the last.
            format!(r#"{},"zz":1}}"#, plan.strip_suffix('}').unwrap()),
        ];
        if kind == KEYSET_VERSION_KINDS[0] {
            plans.extend([
                swapped(r#""status":"enabled""#, r#""status":"on""#),
                swapped(r#""status":"enabled""#, r#""status":true"#),
                swapped(r#"["ES256","EdDSA"]"#, "[]"),
                swapped(r#"["ES256","EdDSA"]"#, r#"["ES256",1]"#),
                swapped(r#"["ES256","EdDSA"]"#, r#""ES256""#),
                swapped(
                    r#""effective_at_us":1767225600000000"#,
                    r#""effective_at_us":1.5"#,
                ),
                swapped(
                    r#""effective_at_us":1767225600000000"#,
                    r#""effective_at_us":null"#,
                ),
                swapped(r#""expires_at_us":null"#, r#""expires_at_us":"1""#),
                swapped(
                    r#""provenance":"{\"by\":\"ci\"}""#,
                    r#""provenance":{"by":"ci"}"#,
                ),
                swapped(
                    r#""public_jwks":"{\"keys\":[]}""#,
                    r#""public_jwks":{"keys":[]}"#,
                ),
                // Out of the canonical order: `status` after `version_id`.
                last(r#""status":"enabled""#),
            ]);
        } else {
            plans.push(last(
                r#""fingerprint":"KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI""#,
            ));
        }
        for other in &plans {
            assert_eq!(check(other, &good), shape, "{kind} {other}");
        }
        // The service's own bounds of a create: an expiry, a time before
        // the epoch; an enable's plan names a stored fingerprint, any text.
        let taken = if kind == KEYSET_VERSION_KINDS[0] {
            swapped(
                r#""expires_at_us":null"#,
                r#""expires_at_us":1798761600123456"#,
            )
            .replacen("1767225600000000", "-5", 1)
        } else {
            swapped("KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI", "f")
        };
        assert_eq!(check(&taken, &good), Ok(()), "{kind} {taken}");
        // Each ID of the plan at most the column's bytes, the version's
        // `id` and `keyset_id` the plan's.
        for (bytes, outcome) in [(MAX_ID_BYTES, Ok(())), (MAX_ID_BYTES + 1, shape)] {
            let long = "i".repeat(bytes);
            for (other, object) in [
                (
                    keyset_plan(kind, &long, "kset_1"),
                    good.replace(r#""id":"kver_1""#, &format!(r#""id":"{long}""#)),
                ),
                (
                    keyset_plan(kind, "kver_1", &long),
                    good.replace(
                        r#""keyset_id":"kset_1""#,
                        &format!(r#""keyset_id":"{long}""#),
                    ),
                ),
                (swapped(r#""crd_1""#, &format!(r#""{long}""#)), good.clone()),
            ] {
                assert_eq!(check(&other, &object), outcome, "{kind} {bytes} {other}");
            }
        }
    }
}

// Mutants: the keyset version kinds' `object` taken as any object (the
// stricter check dropped, or a kind misspelt or left out of the list);
// its shape (a member missing, renamed, of another type, a `revision` of
// 0) or its `tenant_id` not checked; a trust source taken for a keyset
// version or the other way round; another kind held to the version's
// shape.
#[test]
fn a_keyset_version_approves_object_is_a_keyset_version() {
    let answer = |object: &str| approved(object);
    let shape = Err(RemoteError::WriteFailed(ReadFailure::Shape));
    // The code's list, and the service's kinds as it spells them.
    assert_eq!(
        KEYSET_VERSION_KINDS,
        ["trust_keyset_version_create", "trust_keyset_version_enable"]
    );
    // Each kind's applied version: a create's at 1 from the expected
    // revision 0, an enable's at one more than the expected revision 3.
    for (kind, expected, good) in [
        (
            KEYSET_VERSION_KINDS[0],
            "0",
            keyset_version_at("ten_a", "enabled", "1"),
        ),
        (
            KEYSET_VERSION_KINDS[1],
            "3",
            keyset_version_at("ten_a", "enabled", "4"),
        ),
    ] {
        let tenant_approve = tenant_approve(expected);
        assert!(!TRUST_SOURCE_KINDS.contains(&kind), "{kind}");
        let plan = keyset_plan(kind, "kver_1", "kset_1");
        let shown = tenant_approve
            .answer_planned(kind, &plan, 200, &answer(&good))
            .unwrap();
        assert_eq!(
            shown.members()[1].1,
            json::parse(good.as_bytes()).unwrap(),
            "{kind}"
        );
        let without_revision = format!("{}}}", good.split(r#","revision""#).next().unwrap());
        for object in [
            "{}".to_owned(),
            r#"{"a":1}"#.to_owned(),
            good.replace(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
            trust_source_at("enabled", "1"),
            keyset_version_at("ten_a", "enabled", "0"),
            good.replace(r#""enabled""#, r#""on""#),
            good.replace(r#"{"by":"ci"}"#, "null"),
            good.replace(r#""expires_at":null"#, r#""expires_at":"1""#),
            // Out of its window: an expiry before the effective time.
            good.replace(r#""expires_at":null"#, r#""expires_at":1"#),
            without_revision,
            good.replace(r#""keyset_id""#, r#""keyset""#),
        ] {
            assert_eq!(
                tenant_approve
                    .answer_planned(kind, &plan, 200, &answer(&object))
                    .map(|_| ()),
                shape,
                "{kind} {object}"
            );
        }
        // No keyset version is the instance's.
        assert_eq!(
            approve(FIRST, expected)
                .answer_planned(kind, &plan, 200, &answer(&good))
                .map(|_| ()),
            shape,
            "{kind}"
        );
        // No plan given: never a keyset version.
        assert_eq!(
            tenant_approve.answer(kind, 200, &answer(&good)).map(|_| ()),
            shape,
            "{kind}"
        );
    }
    // A trust source kind still takes a trust source only, and another
    // kind any object, a keyset version included.
    let tenant_approve = tenant_approve("0");
    let good = keyset_version_at("ten_a", "enabled", "1");
    for kind in TRUST_SOURCE_KINDS {
        assert_eq!(
            tenant_approve.answer(kind, 200, &answer(&good)).map(|_| ()),
            shape,
            "{kind}"
        );
    }
    for kind in ["a_kind_not_known", "trust_keyset_version_disable"] {
        assert!(tenant_approve.answer(kind, 200, &answer("{}")).is_ok());
        assert!(tenant_approve.answer(kind, 200, &answer(&good)).is_ok());
    }
}

// Mutants: an enable's revision not compared, compared with the expected
// revision itself or with 1, its successor wrapped or saturated at 2^63 -
// 1; its status not compared; a create's revision not compared, or
// compared with the successor; the two kinds' rules swapped; a create's
// expected revision taken other than 0; an enable's expected revision of
// 0 taken (the precondition `>= 1` dropped), or 1 refused (`> 1`).
#[test]
fn a_keyset_version_approve_answers_the_revision_its_write_leaves() {
    let shape = Err(RemoteError::WriteFailed(ReadFailure::Shape));
    let [create, enable] = KEYSET_VERSION_KINDS;
    let check = |expected: &str, kind: &str, status: &str, revision: &str| {
        tenant_approve(expected)
            .answer_planned(
                kind,
                &keyset_plan(kind, "kver_1", "kset_1"),
                200,
                &approved(&keyset_version_at("ten_a", status, revision)),
            )
            .map(|_| ())
    };
    // An enable at expected revision 3 leaves the version enabled at 4.
    assert_eq!(check("3", enable, "enabled", "4"), Ok(()));
    for revision in ["1", "3", "5", "9223372036854775807"] {
        assert_eq!(check("3", enable, "enabled", revision), shape, "{revision}");
    }
    assert_eq!(check("3", enable, "disabled", "4"), shape);
    assert_eq!(check("1", enable, "enabled", "2"), Ok(()));
    assert_eq!(check("1", enable, "enabled", "1"), shape);
    // An enable targets a stored version, whose revision is from 1: an
    // operation at 0 is not one the service makes.
    for revision in ["0", "1", "2"] {
        assert_eq!(check("0", enable, "enabled", revision), shape, "{revision}");
    }
    // An expected revision with no successor cannot have been applied.
    for revision in ["1", "9223372036854775807"] {
        assert_eq!(
            check("9223372036854775807", enable, "enabled", revision),
            shape,
            "{revision}"
        );
    }
    // A create writes a new row at revision 1, enabled or disabled as its
    // body asked, from the operation's expected revision 0 (a create has
    // no target revision): at any other, no answer matches.
    for status in ["enabled", "disabled"] {
        assert_eq!(check("0", create, status, "1"), Ok(()), "{status}");
        assert_eq!(check("0", create, status, "2"), shape, "{status}");
    }
    for expected in ["1", "3", "9223372036854775807"] {
        for revision in ["1", "2", "4"] {
            assert_eq!(
                check(expected, create, "enabled", revision),
                shape,
                "{expected} {revision}"
            );
        }
    }
}

// Mutants: a trust source's revision not compared (the rule applied to
// keyset versions only); a create's expected revision taken other than 0,
// or its revision other than 1; an update's expected revision of 0 taken
// (the precondition `>= 1` dropped), its revision not the successor, or
// the successor saturated at 2^63 - 1; the two kinds' rules swapped; an
// update's status required `enabled` (an update may disable).
#[test]
fn a_trust_source_approve_answers_the_revision_its_write_leaves() {
    let shape = Err(RemoteError::WriteFailed(ReadFailure::Shape));
    let [create, update] = TRUST_SOURCE_KINDS;
    let check = |expected: &str, kind: &str, status: &str, revision: &str| {
        let source = trust_source_at(status, revision);
        tenant_approve(expected)
            .answer_planned(kind, &source_plan(kind, "tsrc_1"), 200, &approved(&source))
            .map(|_| ())
    };
    // A create from the expected revision 0 leaves its source at 1.
    for status in ["enabled", "disabled"] {
        assert_eq!(check("0", create, status, "1"), Ok(()), "{status}");
    }
    for revision in ["0", "2", "4"] {
        assert_eq!(check("0", create, "enabled", revision), shape, "{revision}");
    }
    for expected in ["1", "3", "9223372036854775807"] {
        assert_eq!(check(expected, create, "enabled", "1"), shape, "{expected}");
    }
    // An update from the expected revision N >= 1 leaves it at N + 1,
    // enabled or disabled.
    for status in ["enabled", "disabled"] {
        assert_eq!(check("1", update, status, "2"), Ok(()), "{status}");
        assert_eq!(check("3", update, status, "4"), Ok(()), "{status}");
    }
    for revision in ["1", "3", "5", "9223372036854775807"] {
        assert_eq!(check("3", update, "enabled", revision), shape, "{revision}");
    }
    for revision in ["0", "1", "2"] {
        assert_eq!(check("0", update, "enabled", revision), shape, "{revision}");
    }
    for revision in ["1", "9223372036854775807"] {
        assert_eq!(
            check("9223372036854775807", update, "enabled", revision),
            shape,
            "{revision}"
        );
    }
}

// Mutants: the certificates compared by length, by a prefix or by their
// first bytes; a missing certificate on either side taken.
#[test]
fn the_second_certificate_is_the_first_byte_for_byte() {
    let first: Vec<u8> = (0..=255).collect();
    assert!(same_certificate(Some(&first), Some(&first.clone())));
    let mut last = first.clone();
    last[255] ^= 1;
    let mut start = first.clone();
    start[0] ^= 1;
    for other in [
        &last[..],
        &start[..],
        &first[..255],
        &[first.clone(), vec![0]].concat(),
    ] {
        assert!(!same_certificate(Some(&first), Some(other)));
    }
    assert!(!same_certificate(None, None));
    assert!(!same_certificate(None, Some(&first)));
    assert!(!same_certificate(Some(&first), None));
}

// Mutant: a review's mismatch said to send nothing (the first connection's
// reads were sent), or not naming what does not match.
#[test]
fn a_mismatch_says_the_decision_was_not_sent() {
    for (mismatch, text) in [
        (
            Mismatch::Digest,
            "the operation's request_digest is not the digest of its envelope as read",
        ),
        (
            Mismatch::RequestDigest,
            "the operation's digest is not --request-digest",
        ),
        (
            Mismatch::ExpectedRevision,
            "the operation's expected_revision is not --expected-revision",
        ),
        (Mismatch::Outcome, "the operation is not pending"),
        (
            Mismatch::Scope,
            "the operation's kind is the instance's alone, and the decision has --tenant",
        ),
        (
            Mismatch::TenantScope,
            "the operation's kind is a tenant's alone, and the decision has no --tenant",
        ),
    ] {
        assert_eq!(
            RemoteError::Mismatch(mismatch).to_string(),
            format!("the decision was not sent: {text}")
        );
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

/// An instance security policy, as a `get` reads it, of `widening` at
/// `revision`.
fn policy_at(widening: bool, revision: &str) -> String {
    format!(
        concat!(
            r#"{{"instance_id":"inst_1","widening_second_approver":{},"#,
            r#""single_actor_mode":false,"audit_sink_config_digest":"00ff","#,
            r#""audit_sink_validated_at":-1,"revision":{}}}"#
        ),
        widening, revision
    )
}

/// The toggle's plan text of `widening`, as the service writes it.
fn toggle(widening: bool) -> String {
    format!(r#"{{"requester_credential_id":"crd_1","widening_second_approver":{widening}}}"#)
}

// Mutants: the policy kind's `object` taken as any object (the check
// dropped, or the kind misspelt); its shape not checked (a member
// missing, of another type, a digest of upper case or odd length); its
// `widening_second_approver` not compared with the plan's, or the plan
// taken in another form (a third member, a member missing, out of order,
// an empty credential, a string for the bool); its `revision` not the
// successor of the expected revision, or taken from 0 or at 2^63 - 1;
// `single_actor_mode` required to be either value; the answer without a
// plan (`answer`) taking a policy; a policy of another `instance_id` than
// the instance given taken (`tests/remote/decisions.rs` kills `decide`
// not passing `--instance-id` down).
#[test]
fn a_policy_approves_object_is_the_policy_of_its_plan() {
    let shape = Err(RemoteError::WriteFailed(ReadFailure::Shape));
    assert_eq!(POLICY_UPDATE_KIND, "instance_security_policy_update");
    for widening in [true, false] {
        let plan = toggle(widening);
        let good = policy_at(widening, "4");
        let decision = approve(FIRST, "3");
        let shown = decision
            .answer_planned(POLICY_UPDATE_KIND, &plan, 200, &approved(&good))
            .unwrap();
        assert_eq!(shown.members()[1].1, json::parse(good.as_bytes()).unwrap());
        // Either single actor mode, any audit sink the store holds (none,
        // configured and not validated, validated): not compared.
        for other in [
            good.replace(
                r#""single_actor_mode":false"#,
                r#""single_actor_mode":true"#,
            ),
            good.replace(
                r#""audit_sink_config_digest":"00ff","audit_sink_validated_at":-1"#,
                r#""audit_sink_config_digest":null,"audit_sink_validated_at":null"#,
            ),
            good.replace(
                r#""audit_sink_validated_at":-1"#,
                r#""audit_sink_validated_at":null"#,
            ),
            good.replace(
                r#""audit_sink_validated_at":-1"#,
                r#""audit_sink_validated_at":-210866803200000000"#,
            ),
            good.replace(
                r#""audit_sink_validated_at":-1"#,
                r#""audit_sink_validated_at":9223372036854775806"#,
            ),
        ] {
            assert!(
                decision
                    .answer_planned(POLICY_UPDATE_KIND, &plan, 200, &approved(&other))
                    .is_ok(),
                "{other}"
            );
        }
        // No plan given: never a policy.
        assert_eq!(
            decision
                .answer(POLICY_UPDATE_KIND, 200, &approved(&good))
                .map(|_| ()),
            shape
        );
        let objects = [
            "{}".to_owned(),
            policy_at(!widening, "4"),
            policy_at(widening, "3"),
            policy_at(widening, "5"),
            good.replace(
                r#""single_actor_mode":false"#,
                r#""single_actor_mode":null"#,
            ),
            good.replace(r#""00ff""#, r#""00FF""#),
            good.replace(r#""00ff""#, r#""0ff""#),
            good.replace(r#""00ff""#, r#""""#),
            good.replace(r#","revision":4"#, ""),
            good.replace(r#""instance_id":"inst_1""#, r#""instance_id":null"#),
            // Validated without a digest, or at a time the store refuses.
            good.replace(r#""00ff""#, "null"),
            good.replace(
                r#""audit_sink_validated_at":-1"#,
                r#""audit_sink_validated_at":-210866803200000001"#,
            ),
            good.replace(
                r#""audit_sink_validated_at":-1"#,
                r#""audit_sink_validated_at":9223372036854775807"#,
            ),
        ];
        for object in &objects {
            assert_eq!(
                decision
                    .answer_planned(POLICY_UPDATE_KIND, &plan, 200, &approved(object))
                    .map(|_| ()),
                shape,
                "{object}"
            );
        }
        let plans = [
            String::new(),
            toggle(!widening),
            format!(r#"{{"widening_second_approver":{widening}}}"#),
            format!(r#"{{"widening_second_approver":{widening},"requester_credential_id":"c"}}"#),
            format!(r#"{{"requester_credential_id":"","widening_second_approver":{widening}}}"#),
            format!(r#"{{"requester_credential_id":"c","widening_second_approver":"{widening}"}}"#),
            format!(
                r#"{{"requester_credential_id":"c","widening_second_approver":{widening},"x":1}}"#
            ),
        ];
        for plan in &plans {
            assert_eq!(
                decision
                    .answer_planned(POLICY_UPDATE_KIND, plan, 200, &approved(&good))
                    .map(|_| ()),
                shape,
                "{plan}"
            );
        }
    }
    // The revision is the successor of a stored one: from 1, never past
    // 2^63 - 1.
    let plan = toggle(true);
    let at = |expected: &str, revision: &str| {
        approve(FIRST, expected)
            .answer_planned(
                POLICY_UPDATE_KIND,
                &plan,
                200,
                &approved(&policy_at(true, revision)),
            )
            .map(|_| ())
    };
    assert_eq!(at("1", "2"), Ok(()));
    assert_eq!(at("0", "1"), shape);
    assert_eq!(at("9223372036854775807", "9223372036854775807"), shape);
    // A decision sent compares the policy's `instance_id` with
    // `--instance-id` ([`decide`]); an answer checked alone, with none.
    let instance = InstanceId::parse("019a9f3c-5b2e-7c41-9d8e-0000000c1001").unwrap();
    let other = InstanceId::parse("019a9f3c-5b2e-7c41-9d8e-0000000c1002").unwrap();
    let ours = policy_at(true, "4").replace("inst_1", instance.as_str());
    let in_instance = |instance: Option<&InstanceId>, object: &str| {
        approve(FIRST, "3")
            .answer_in(POLICY_UPDATE_KIND, &plan, instance, 200, &approved(object))
            .map(|_| ())
    };
    assert_eq!(in_instance(Some(&instance), &ours), Ok(()));
    assert_eq!(in_instance(None, &ours), Ok(()));
    assert_eq!(in_instance(Some(&other), &ours), shape);
    assert_eq!(in_instance(Some(&instance), &policy_at(true, "4")), shape);
    assert_eq!(
        in_instance(
            Some(&instance),
            &ours.replace(instance.as_str(), &instance.as_str().to_uppercase())
        ),
        shape
    );
    // Another kind's object is never taken for the policy's.
    assert_eq!(
        approve(FIRST, "3")
            .answer_planned(
                POLICY_UPDATE_KIND,
                &plan,
                200,
                &approved(&keyset_version_at("ten_a", "enabled", "4"))
            )
            .map(|_| ()),
        shape
    );
}

/// An egress allowlist entry, as a `get` reads it.
fn entry_at(id: &str, status: &str, revision: &str) -> String {
    format!(
        concat!(
            r#"{{"id":"{}","purpose":"jwks","#,
            r#""exact_destination":"https://jwks.example/keys","status":"{}","revision":{}}}"#
        ),
        id, status, revision
    )
}

/// An egress operation's plan, as the service writes it.
fn egress_plan(entry_id: &str, status: &str) -> String {
    format!(
        concat!(
            r#"{{"entry_id":"{}","exact_destination":"https://jwks.example/keys","#,
            r#""purpose":"jwks","requester_credential_id":"crd_1","status":"{}"}}"#
        ),
        entry_id, status
    )
}

// Mutants: an egress kind's `object` taken as any object (the check
// dropped, or the kind misspelt); its shape not checked; its `id`,
// `purpose` or `exact_destination` not compared with the plan's, a
// create's `status` not compared, an enable's not `enabled`; its revision
// not 1 from 0 (a create) or not the successor of a stored revision (an
// enable); the plan taken in another form; the answer without a plan
// taking an entry.
#[test]
fn an_egress_approves_object_is_the_entry_of_its_plan() {
    let shape = Err(RemoteError::WriteFailed(ReadFailure::Shape));
    assert_eq!(EGRESS_CREATE_KIND, "egress_allowlist_entry_create");
    assert_eq!(EGRESS_ENABLE_KIND, "egress_allowlist_entry_enable");
    let answer = |kind, expected: &str, plan: &str, object: &str| {
        approve(FIRST, expected)
            .answer_planned(kind, plan, 200, &approved(object))
            .map(|_| ())
    };
    // A create of either status, at 1 from 0.
    for (status, other) in [("enabled", "disabled"), ("disabled", "enabled")] {
        let plan = egress_plan("egr_1", status);
        let good = entry_at("egr_1", status, "1");
        assert_eq!(answer(EGRESS_CREATE_KIND, "0", &plan, &good), Ok(()));
        for object in [
            "{}".to_owned(),
            entry_at("egr_2", status, "1"),
            entry_at("egr_1", other, "1"),
            entry_at("egr_1", status, "2"),
            good.replace("jwks\"", "oidc_discovery\""),
            good.replace("/keys", "/other"),
            good.replace(r#","revision":1"#, ""),
            good.replace(r#""egr_1""#, r#""""#),
        ] {
            assert_eq!(
                answer(EGRESS_CREATE_KIND, "0", &plan, &object),
                shape,
                "{object}"
            );
        }
        assert_eq!(answer(EGRESS_CREATE_KIND, "3", &plan, &good), shape);
        assert_eq!(
            approve(FIRST, "0")
                .answer(EGRESS_CREATE_KIND, 200, &approved(&good))
                .map(|_| ()),
            shape
        );
    }
    // An enable: `enabled` at the successor, whatever the plan's status
    // (the stored entry's).
    for stored in ["enabled", "disabled"] {
        let plan = egress_plan("egr_1", stored);
        let good = entry_at("egr_1", "enabled", "4");
        assert_eq!(answer(EGRESS_ENABLE_KIND, "3", &plan, &good), Ok(()));
        for object in [
            entry_at("egr_1", "disabled", "4"),
            entry_at("egr_2", "enabled", "4"),
            entry_at("egr_1", "enabled", "3"),
            entry_at("egr_1", "enabled", "5"),
            good.replace("jwks\"", "token_review\""),
            good.replace("/keys", "/other"),
        ] {
            assert_eq!(
                answer(EGRESS_ENABLE_KIND, "3", &plan, &object),
                shape,
                "{object}"
            );
        }
    }
    let plan = egress_plan("egr_1", "disabled");
    assert_eq!(
        answer(
            EGRESS_ENABLE_KIND,
            "1",
            &plan,
            &entry_at("egr_1", "enabled", "2")
        ),
        Ok(())
    );
    assert_eq!(
        answer(
            EGRESS_ENABLE_KIND,
            "0",
            &plan,
            &entry_at("egr_1", "enabled", "1")
        ),
        shape
    );
    assert_eq!(
        answer(
            EGRESS_ENABLE_KIND,
            "9223372036854775807",
            &plan,
            &entry_at("egr_1", "enabled", "9223372036854775807")
        ),
        shape
    );
    // The plan in another form.
    let good = entry_at("egr_1", "enabled", "4");
    for plan in [
        String::new(),
        egress_plan("egr_1", "on"),
        egress_plan("", "enabled"),
        egress_plan("egr_1", "enabled").replace(r#""requester_credential_id":"crd_1","#, ""),
        egress_plan("egr_1", "enabled").replace(r#""crd_1""#, r#""""#),
        format!(
            "{},\"x\":1}}",
            egress_plan("egr_1", "enabled").trim_end_matches('}')
        ),
        toggle(true),
    ] {
        assert_eq!(
            answer(EGRESS_ENABLE_KIND, "3", &plan, &good),
            shape,
            "{plan}"
        );
    }
    // Another kind's object is never taken for an entry.
    assert_eq!(
        answer(
            EGRESS_ENABLE_KIND,
            "3",
            &egress_plan("egr_1", "disabled"),
            &policy_at(true, "4")
        ),
        shape
    );
}

/// A role binding of `adm_2`, as a `get` reads it, `tenant` its JSON.
fn binding_at(id: &str, role: &str, tenant: &str, status: &str, revision: &str) -> String {
    format!(
        r#"{{"id":"{id}","admin_id":"adm_2","role":"{role}","tenant_id":{tenant},"status":"{status}","revision":{revision}}}"#
    )
}

/// A role binding operation's plan of `adm_2`, as the service writes it.
fn binding_plan(binding_id: &str, role: &str, tenant: &str) -> String {
    format!(
        r#"{{"admin_id":"adm_2","binding_id":"{binding_id}","requester_credential_id":"crd_1","role":"{role}","tenant_id":{tenant}}}"#
    )
}

// Mutants: a role binding kind's `object` taken as any object (the check
// dropped, or the kind misspelt); its shape not checked; its `id`,
// `admin_id`, `role` or `tenant_id` not compared with the plan's (`null`
// taken for a tenant, or a tenant for `null`); a create's or an enable's
// status not `enabled`; its revision not 1 from 0 (a create) or not the
// successor of a stored revision (an enable); the plan taken in another
// form; the answer without a plan taking a binding.
#[test]
fn a_role_binding_approves_object_is_the_binding_of_its_plan() {
    let shape = Err(RemoteError::WriteFailed(ReadFailure::Shape));
    let answer = |kind, expected: &str, plan: &str, object: &str| {
        approve(FIRST, expected)
            .answer_planned(kind, plan, 200, &approved(object))
            .map(|_| ())
    };
    for (kind, expected, revision) in [(ROLE_CREATE_KIND, "0", "1"), (ROLE_ENABLE_KIND, "3", "4")] {
        for (role, tenant, other) in [
            ("security_admin", "null", None),
            ("trust_admin", r#""ten_a""#, Some(r#""ten_b""#)),
            ("auditor", "null", Some(r#""ten_a""#)),
            ("auditor", r#""ten_a""#, Some("null")),
        ] {
            let plan = binding_plan("arb_1", role, tenant);
            let good = binding_at("arb_1", role, tenant, "enabled", revision);
            assert_eq!(
                answer(kind, expected, &plan, &good),
                Ok(()),
                "{kind} {good}"
            );
            let mut bad = vec![
                "{}".to_owned(),
                binding_at("arb_2", role, tenant, "enabled", revision),
                binding_at("arb_1", role, tenant, "disabled", revision),
                binding_at("arb_1", role, tenant, "enabled", "2"),
                binding_at("arb_1", role, tenant, "enabled", "5"),
                binding_at("arb_1", "client_admin", r#""ten_a""#, "enabled", revision),
                good.replace("adm_2", "adm_3"),
                good.replace(r#","revision":"#, r#","x":"#),
            ];
            bad.extend(other.map(|other| binding_at("arb_1", role, other, "enabled", revision)));
            for object in bad {
                assert_eq!(
                    answer(kind, expected, &plan, &object),
                    shape,
                    "{kind} {object}"
                );
            }
            assert_eq!(
                approve(FIRST, expected)
                    .answer(kind, 200, &approved(&good))
                    .map(|_| ()),
                shape
            );
        }
    }
    let plan = binding_plan("arb_1", "auditor", "null");
    let at = |revision| binding_at("arb_1", "auditor", "null", "enabled", revision);
    assert_eq!(answer(ROLE_CREATE_KIND, "3", &plan, &at("1")), shape);
    assert_eq!(answer(ROLE_ENABLE_KIND, "1", &plan, &at("2")), Ok(()));
    assert_eq!(answer(ROLE_ENABLE_KIND, "0", &plan, &at("1")), shape);
    let max = "9223372036854775807";
    assert_eq!(answer(ROLE_ENABLE_KIND, max, &plan, &at(max)), shape);
    // The plan in another form.
    let good = at("4");
    for plan in [
        String::new(),
        binding_plan("arb_1", "owner", "null"),
        binding_plan("", "auditor", "null"),
        binding_plan("arb_1", "auditor", r#""""#),
        binding_plan("arb_1", "auditor", "null")
            .replace(r#""requester_credential_id":"crd_1","#, ""),
        binding_plan("arb_1", "auditor", "null").replace(r#""crd_1""#, r#""""#),
        format!(
            "{},\"x\":1}}",
            binding_plan("arb_1", "auditor", "null").trim_end_matches('}')
        ),
        egress_plan("arb_1", "enabled"),
    ] {
        assert_eq!(answer(ROLE_ENABLE_KIND, "3", &plan, &good), shape, "{plan}");
    }
    // Another kind's object is never taken for a binding.
    assert_eq!(
        answer(
            ROLE_ENABLE_KIND,
            "3",
            &plan,
            &entry_at("arb_1", "enabled", "4")
        ),
        shape
    );
}

// Mutants: an approve's plan taken with an ID past 255 bytes or with a
// NUL (a JSON `\u0000`), or refused at 255; its `admin_id` taken when
// reserved for an actor that is no operator; its role taken in a scope it
// never holds. The object holds the same members but the plan's
// `requester_credential_id`, which only the plan's bounds check.
#[test]
fn a_role_binding_approves_plan_holds_stored_ids_in_its_roles_scope() {
    let quoted = |text: &str| format!("\"{text}\"");
    let at = quoted(&"i".repeat(255));
    let over = quoted(&"i".repeat(256));
    let nul = r#""i\u0000""#;
    let (adm, arb, crd, ten) = (r#""adm_2""#, r#""arb_1""#, r#""crd_1""#, r#""ten_a""#);
    let auditor = r#""auditor""#;
    for (kind, expected, revision) in [(ROLE_CREATE_KIND, "0", "1"), (ROLE_ENABLE_KIND, "3", "4")] {
        // The plan of these members (JSON values) answered with its binding.
        let answer = |admin: &str, binding: &str, credential: &str, role: &str, tenant: &str| {
            let plan = format!(
                r#"{{"admin_id":{admin},"binding_id":{binding},"requester_credential_id":{credential},"role":{role},"tenant_id":{tenant}}}"#
            );
            let object = format!(
                r#"{{"id":{binding},"admin_id":{admin},"role":{role},"tenant_id":{tenant},"status":"enabled","revision":{revision}}}"#
            );
            approve(FIRST, expected)
                .answer_planned(kind, &plan, 200, &approved(&object))
                .is_ok()
        };
        assert!(answer(&at, &at, &at, auditor, &at), "{kind}");
        for id in [over.as_str(), nul] {
            assert!(!answer(id, arb, crd, auditor, ten), "{kind} {id}");
            assert!(!answer(adm, id, crd, auditor, ten), "{kind} {id}");
            assert!(!answer(adm, arb, id, auditor, ten), "{kind} {id}");
            assert!(!answer(adm, arb, crd, auditor, id), "{kind} {id}");
        }
        for (admin, taken) in [
            ("deployment_operator", false),
            ("recovery_key:k_1", false),
            ("recovery_key", true),
        ] {
            let taken_here = answer(&quoted(admin), arb, crd, auditor, ten);
            assert_eq!(taken_here, taken, "{kind} {admin}");
        }
        for (role, tenant, taken) in [
            ("security_admin", ten, false),
            ("trust_admin", "null", false),
            ("security_admin", "null", true),
            ("auditor", "null", true),
            ("auditor", ten, true),
        ] {
            let taken_here = answer(adm, arb, crd, &quoted(role), tenant);
            assert_eq!(taken_here, taken, "{kind} {role} {tenant}");
        }
    }
    let shape = Err(RemoteError::WriteFailed(ReadFailure::Shape));
    let plan = binding_plan("arb_1", "auditor", "null").replace("crd_1", "crd\\u0000");
    let object = binding_at("arb_1", "auditor", "null", "enabled", "4");
    assert_eq!(
        approve(FIRST, "3")
            .answer_planned(ROLE_ENABLE_KIND, &plan, 200, &approved(&object))
            .map(|_| ()),
        shape
    );
}

/// A `generic_production` principal binding `bnd_9` of `tenant` as the
/// service answers it, named `name`, at `status` and `revision`. Of
/// `ten_a`, named `deploy-main`, `enabled` at revision 1, it is the shared
/// fixture's (`tests/fixtures/admin_bodies.v1.json`, `principal_binding`,
/// the service's serializer's text): the binding the approve of its
/// pending create answers.
fn principal_binding_at(tenant: &str, name: &str, status: &str, revision: &str) -> String {
    format!(
        r#"{{"id":"bnd_9","tenant_id":"{tenant}","name":"{name}","trust_source_id":"tsrc_1","profile":"generic_production","claim_match_policy":{{"aud":"x","sub":"repo:o/r"}},"workload_principal_id":"wld_1","status":"{status}","revision":{revision}}}"#
    )
}

/// The plan of the shared fixture's pending principal binding create
/// (`tests/fixtures/admin_bodies.v1.json`,
/// `operation_principal_binding_create`, the service's serializer's text:
/// `bnd_9` of `ten_a`, `deploy-main`, enabled, its stored trust source and
/// workload principal complete), copied here as this file reads no file.
const SHARED_BINDING_CREATE_PLAN: &str = r#"{"binding_id":"bnd_9","claim_match_policy":{"aud":"x","sub":"repo:o/r"},"name":"deploy-main","profile":"generic_production","requester_credential_id":"crd_1","status":"enabled","trust_source":{"algorithms":["EdDSA","ES256"],"assertion_profile":"reusable_jwt","audiences":["aud_a","aud_b"],"ca_bundle_ref":null,"ca_fingerprint":null,"cluster_id":null,"discovery_url":null,"exact_issuer":"https://issuer.example/a","id":"tsrc_1","jwks_keyset_id":"tks_1","kind":"uploaded_jwks","name":"jwks-a","proof_bounds":"{\"n\": [true], \"ratio\": 1.5, \"max_age_s\": 60}","replay_mode":"reusable","review_timeout_ms":null,"reviewer_credential_ref":null,"revision":4,"stale_revocation_acknowledged":null,"status":"disabled","tenant_id":"ten_a","token_review_endpoint":null},"trust_source_id":"tsrc_1","workload_principal":{"created_at":1790000000123456,"id":"wld_1","kind":"workload","name":"deployer \"A\" é","revision":1,"status":"enabled","tenant_id":"ten_a"},"workload_principal_id":"wld_1"}"#;

/// The plan of a principal binding operation of `kind` on `bnd_9` of
/// `ten_a`, as the service writes it (`service/src/operation/binding_plan.rs`,
/// its canonical text): a create's the shared fixture's
/// ([`SHARED_BINDING_CREATE_PLAN`]), to `deploy-main`, enabled; an
/// update's to `deploy-2`, enabled; a delete's of the binding at revision
/// 3, disabled.
fn principal_binding_plan(kind: &str) -> String {
    let policy = r#"{"aud":"x","sub":"repo:o/r"}"#;
    match kind {
        BINDING_CREATE_KIND => SHARED_BINDING_CREATE_PLAN.to_owned(),
        BINDING_UPDATE_KIND => format!(
            r#"{{"binding_id":"bnd_9","changed":["name","status"],"claim_match_policy":{policy},"name":"deploy-2","prior":{{"name":"deploy-1","status":"disabled"}},"profile":"generic_production","requester_credential_id":"crd_1","status":"enabled"}}"#
        ),
        _ => format!(
            r#"{{"binding":{{"claim_match_policy":{policy},"id":"bnd_9","name":"deploy-1","profile":"generic_production","revision":3,"status":"disabled","tenant_id":"ten_a","trust_source_id":"tsrc_1","workload_principal_id":"wld_1"}},"binding_id":"bnd_9","requester_credential_id":"crd_1"}}"#
        ),
    }
}

// Mutants: a principal binding kind's answer not checked against the
// binding read's shape, its `tenant_id` not against `--tenant`, or not
// against the plan reviewed (a member, the id, the revision the write
// leaves: 1 for a create, one past --expected-revision for an update, a
// delete's binding as it was); a plan of another kind or shape taken (a
// create's stored rows cut short, of another tenant, its principal not a
// workload one); an answer taken without `--tenant`.
#[test]
fn a_principal_binding_approves_object_is_the_binding_of_its_plan() {
    let shape = Err(RemoteError::WriteFailed(ReadFailure::Shape));
    assert_eq!(
        BINDING_KINDS,
        [
            "principal_binding_create",
            "principal_binding_update",
            "principal_binding_delete",
        ]
    );
    for (kind, expected, good) in [
        (
            BINDING_CREATE_KIND,
            "0",
            principal_binding_at("ten_a", "deploy-main", "enabled", "1"),
        ),
        (
            BINDING_UPDATE_KIND,
            "3",
            principal_binding_at("ten_a", "deploy-2", "enabled", "4"),
        ),
        (
            BINDING_DELETE_KIND,
            "3",
            principal_binding_at("ten_a", "deploy-1", "disabled", "3"),
        ),
    ] {
        let plan = principal_binding_plan(kind);
        let check = |plan: &str, expected: &str, object: &str| {
            tenant_approve(expected)
                .answer_planned(kind, plan, 200, &approved(object))
                .map(|_| ())
        };
        assert_eq!(check(&plan, expected, &good), Ok(()), "{kind}");
        // A binding operation is a tenant's alone: no answer without
        // `--tenant` is its approve's.
        assert_eq!(
            approve(FIRST, expected)
                .answer_planned(kind, &plan, 200, &approved(&good))
                .map(|_| ()),
            shape,
            "{kind}"
        );
        let mut objects = vec![
            good.replace(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
            good.replace(r#""id":"bnd_9""#, r#""id":"bnd_8""#),
            good.replace(r#""aud":"x""#, r#""aud":"y""#),
            good.replace("deploy-", "deploy_"),
            good.replace(r#""sub":"repo:o/r""#, r#""sub":"""#),
            // Without the `sub` its profile requires (a delete's too).
            good.replace(r#","sub":"repo:o/r""#, ""),
            good.replace(r#","revision":"#, r#","revision":1"#),
        ];
        // An update's plan holds no reference (an update never changes
        // one): a create's and a delete's are compared.
        let other_source = good.replace(r#""tsrc_1""#, r#""tsrc_2""#);
        if kind == BINDING_UPDATE_KIND {
            assert_eq!(check(&plan, expected, &other_source), Ok(()));
        } else {
            objects.push(other_source);
        }
        for object in objects {
            assert_eq!(check(&plan, expected, &object), shape, "{kind} {object}");
        }
        for other in BINDING_KINDS.into_iter().filter(|other| *other != kind) {
            let other_plan = principal_binding_plan(other);
            assert_eq!(check(&other_plan, expected, &good), shape, "{kind} {other}");
        }
        assert_eq!(check("{}", expected, &good), shape, "{kind}");
        // The revision the write leaves is the approve's own.
        let past = if kind == BINDING_CREATE_KIND {
            "1"
        } else {
            "4"
        };
        assert_eq!(check(&plan, past, &good), shape, "{kind}");
    }
    // A create's plan the service cannot approve: its stored rows cut to
    // their ids and revisions, a principal not a workload one, a row of
    // another tenant.
    let created = principal_binding_at("ten_a", "deploy-main", "enabled", "1");
    let check = |plan: &str| {
        tenant_approve("0")
            .answer_planned(BINDING_CREATE_KIND, plan, 200, &approved(&created))
            .map(|_| ())
    };
    let abbreviated = r#"{"binding_id":"bnd_9","claim_match_policy":{"aud":"x","sub":"repo:o/r"},"name":"deploy-main","profile":"generic_production","requester_credential_id":"crd_1","status":"enabled","trust_source":{"id":"tsrc_1","revision":4},"trust_source_id":"tsrc_1","workload_principal":{"id":"wld_1","revision":1},"workload_principal_id":"wld_1"}"#;
    for plan in [
        abbreviated.to_owned(),
        SHARED_BINDING_CREATE_PLAN.replace(r#""kind":"workload""#, r#""kind":"service""#),
        SHARED_BINDING_CREATE_PLAN.replace(
            r#""tenant_id":"ten_a"},"workload_principal_id""#,
            r#""tenant_id":"ten_b"},"workload_principal_id""#,
        ),
        SHARED_BINDING_CREATE_PLAN.replace(
            r#""tenant_id":"ten_a","token_review_endpoint""#,
            r#""tenant_id":"ten_b","token_review_endpoint""#,
        ),
    ] {
        assert_eq!(check(&plan), shape, "{plan}");
    }
}

// Mutants: the tenant check of a binding, a grant or a trust keyset kind
// dropped, made an approve's only, put after the approve's other checks, or
// applied to such an operation with `--tenant` or to an instance kind
// without it; the answer's tenant check dropped or made an approve's only.
#[test]
fn a_decision_of_a_binding_kind_without_tenant_is_never_sent() {
    let of_kind = |tenant: Option<&str>, kind: &str| {
        let tenant_id = tenant.map_or_else(|| "null".to_owned(), |id| format!("\"{id}\""));
        let body = format!(
            "{{\"id\":\"op_1\",\"tenant_id\":{tenant_id},\"actor_id\":\"adm_1\",\
             \"kind\":\"{kind}\",\"request_digest\":\"{FIRST}\",\"expected_revision\":3,\
             \"expires_at\":1790086400123456,\"plan\":\"{{}}\",\"outcome\":\"pending\",\
             \"revision\":1}}"
        );
        Object::operation(body.as_bytes(), tenant.map(value).as_ref(), &value("op_1")).unwrap()
    };
    let with_tenant = |kind| Decision {
        tenant: Some(value("ten_a")),
        ..revoke(kind)
    };
    let tenant_scope = Err(RemoteError::Mismatch(Mismatch::TenantScope));
    let tenant_kinds = || {
        BINDING_KINDS
            .into_iter()
            .chain(GRANT_KINDS)
            .chain(TRUST_KEYSET_KINDS)
    };
    for kind in tenant_kinds() {
        for decision in [
            approve(FIRST, "3").kind,
            DecisionKind::Cancel,
            DecisionKind::Reject,
        ] {
            assert_eq!(
                revoke(decision).check(&of_kind(None, kind)),
                tenant_scope,
                "{kind}"
            );
        }
        // Before the approve's own checks: of another digest too.
        assert_eq!(
            approve(SECOND, "4").check(&of_kind(None, kind)),
            tenant_scope,
            "{kind}"
        );
        for decision in [DecisionKind::Cancel, DecisionKind::Reject] {
            assert_eq!(
                with_tenant(decision).check(&of_kind(Some("ten_a"), kind)),
                Ok(()),
                "{kind}"
            );
        }
    }
    // An instance kind without `--tenant`: checked as before.
    for decision in [DecisionKind::Cancel, DecisionKind::Reject] {
        assert_eq!(
            revoke(decision).check(&of_kind(None, INSTANCE_KINDS[0])),
            Ok(())
        );
    }
    // A cancel's or a reject's answer alone (no read before it): of a
    // binding kind, without `--tenant`, it never fits; with it, or of an
    // instance kind, it does.
    let shape = Err(RemoteError::WriteFailed(ReadFailure::Shape));
    for (decision, outcome) in [
        (DecisionKind::Cancel, "cancelled"),
        (DecisionKind::Reject, "rejected"),
    ] {
        let body = format!(r#"{{"id":"op_1","outcome":"{outcome}"}}"#);
        let answer = |decision: Decision, kind| {
            decision
                .answer(kind, 200, body.as_bytes())
                .map(|shown| shown.members()[1].1.clone())
        };
        let fits = Ok(Value::String(outcome.to_owned()));
        for kind in tenant_kinds() {
            assert_eq!(answer(revoke(decision.clone()), kind), shape, "{kind}");
            assert_eq!(answer(with_tenant(decision.clone()), kind), fits, "{kind}");
        }
        assert_eq!(answer(revoke(decision), INSTANCE_KINDS[0]), fits);
    }
}

/// The service grant `grnt_1` of `ten_a` as a `get` reads it, at revision
/// 1: the shared fixture's (`tests/fixtures/admin_bodies.v1.json`,
/// `grant`, the service's serializer's text), the grant the approve of
/// [`SHARED_GRANT_CREATE_PLAN`] answers. Here and in the plans below, the
/// grant's `limit` and `n` stay numbers, as a row stored before the service
/// required lists of strings reads; the fixture has strings.
const SHARED_GRANT: &str = r#"{"id":"grnt_1","tenant_id":"ten_a","name":"billing-delegate","actor_principal_id":"wld_1","target_service_id":"svc_1","mode":"delegation","scopes":["orders:read","orders:write"],"default_scopes":["orders:read"],"resource_constraints":{"limit":1.5,"n":100,"region":["eu"]},"max_ttl":300,"valid_until":1798761600123456,"status":"enabled","activation_state":"not_required","allowed_binding_ids":["bnd_1","bnd_9"],"resource_server_ids":["rsrv_1","rsrv_2"],"revision":1}"#;

/// The plan of the shared fixture's pending grant create
/// (`operation_service_grant_create`, `CreateGrantPlan::to_plan`): its
/// lists as sent, each stored row whole.
const SHARED_GRANT_CREATE_PLAN: &str = r#"{"activation_state":"not_required","actor_principal_id":"wld_1","allowed_binding_ids":["bnd_9","bnd_1"],"bindings":[{"claim_match_policy":{"aud":"x","sub":"repo:o/r"},"id":"bnd_1","name":"deploy-bnd_1","profile":"generic_production","revision":3,"status":"enabled","tenant_id":"ten_a","trust_source_id":"tsrc_1","workload_principal_id":"wld_1"},{"claim_match_policy":{"aud":"x","sub":"repo:o/r"},"id":"bnd_9","name":"deploy-bnd_9","profile":"generic_production","revision":1,"status":"enabled","tenant_id":"ten_a","trust_source_id":"tsrc_1","workload_principal_id":"wld_1"}],"default_scopes":["orders:read"],"grant_id":"grnt_1","max_ttl":300,"mode":"delegation","name":"billing-delegate","requester_credential_id":"crd_1","resource_constraints":"{\"limit\":1.5,\"n\":100,\"region\":[\"eu\"]}","resource_server_ids":["rsrv_2","rsrv_1"],"resource_servers":[{"allowed_profiles":["wif"],"audience":"https://one.example","constraint_versions":"[{\"v\":1},1e+20]","id":"rsrv_1","name":"API rsrv_1","revision":1,"scopes":["orders:read","orders:write"],"status":"enabled"},{"allowed_profiles":["wif"],"audience":"https://two.example","constraint_versions":"[{\"v\":1},1e+20]","id":"rsrv_2","name":"API rsrv_2","revision":2,"scopes":["orders:read","orders:write"],"status":"disabled"}],"scopes":["orders:read","orders:write"],"service_principal":{"created_at":1790000000123456,"id":"svc_1","kind":"service","name":"billing","revision":2,"status":"enabled","tenant_id":"ten_a"},"status":"enabled","target_service_id":"svc_1","valid_until":1798761600123456}"#;

/// The grant of [`SHARED_GRANT`] at revision 4 as a plan holds it (its
/// members sorted, `resource_constraints` its JSON text): the shared
/// fixture's pending audience addition's (`operation_service_grant_audience_add`).
const PLANNED_SHARED_GRANT: &str = r#"{"activation_state":"not_required","actor_principal_id":"wld_1","allowed_binding_ids":["bnd_1","bnd_9"],"default_scopes":["orders:read"],"id":"grnt_1","max_ttl":300,"mode":"delegation","name":"billing-delegate","resource_constraints":"{\"limit\":1.5,\"n\":100,\"region\":[\"eu\"]}","resource_server_ids":["rsrv_1","rsrv_2"],"revision":4,"scopes":["orders:read","orders:write"],"status":"enabled","target_service_id":"svc_1","tenant_id":"ten_a","valid_until":1798761600123456}"#;

/// The plan of a service grant operation of `kind` on `grnt_1` of `ten_a`
/// at revision 4 (but a create's), as the service writes it
/// (`service/src/operation/grant_plan.rs`), with the object its approve
/// answers and the operation's `expected_revision`: a create's the shared
/// fixture's; an update's to `billing-2`, its scopes, constraints and
/// window changed; a delete's of the grant disabled; a binding addition's
/// of `bnd_5`; an audience addition's the shared fixture's, of `rsrv_3`.
fn grant_plan(kind: &str) -> (String, String, &'static str) {
    let at_five = SHARED_GRANT.replace(r#""revision":1"#, r#""revision":5"#);
    match kind {
        GRANT_CREATE_KIND => (SHARED_GRANT_CREATE_PLAN.to_owned(), SHARED_GRANT.to_owned(), "0"),
        GRANT_UPDATE_KIND => (
            r#"{"activation_state":"not_required","changed":["default_scopes","max_ttl","name","resource_constraints","scopes","valid_until"],"default_scopes":null,"grant_id":"grnt_1","max_ttl":60,"name":"billing-2","prior":{"default_scopes":["orders:read"],"max_ttl":300,"name":"billing-delegate","resource_constraints":"{\"limit\":1.5,\"n\":100,\"region\":[\"eu\"]}","scopes":["orders:read","orders:write"],"valid_until":1798761600123456},"requester_credential_id":"crd_1","resource_constraints":"{\"n\":100}","scopes":["orders:read"],"status":"enabled","valid_until":null}"#.to_owned(),
            at_five
                .replace("billing-delegate", "billing-2")
                .replace(r#""scopes":["orders:read","orders:write"]"#, r#""scopes":["orders:read"]"#)
                .replace(r#""default_scopes":["orders:read"]"#, r#""default_scopes":null"#)
                .replace(r#"{"limit":1.5,"n":100,"region":["eu"]}"#, r#"{"n":100}"#)
                .replace(r#""max_ttl":300"#, r#""max_ttl":60"#)
                .replace(r#""valid_until":1798761600123456"#, r#""valid_until":null"#),
            "4",
        ),
        GRANT_DELETE_KIND => {
            let planned = PLANNED_SHARED_GRANT.replace(r#""enabled""#, r#""disabled""#);
            (
                format!(
                    r#"{{"grant":{planned},"grant_id":"grnt_1","requester_credential_id":"crd_1"}}"#
                ),
                SHARED_GRANT
                    .replace(r#""enabled""#, r#""disabled""#)
                    .replace(r#""revision":1"#, r#""revision":4"#),
                "4",
            )
        }
        GRANT_BINDING_ADD_KIND => (
            format!(
                r#"{{"binding":{{"claim_match_policy":{{"sub":"s"}},"id":"bnd_5","name":"deploy-5","profile":"generic_production","revision":2,"status":"disabled","tenant_id":"ten_a","trust_source_id":"tsrc_1","workload_principal_id":"wld_1"}},"binding_id":"bnd_5","grant":{PLANNED_SHARED_GRANT},"grant_id":"grnt_1","requester_credential_id":"crd_1"}}"#
            ),
            at_five.replace(r#"["bnd_1","bnd_9"]"#, r#"["bnd_1","bnd_5","bnd_9"]"#),
            "4",
        ),
        _ => (
            format!(
                r#"{{"assignment":{{"allowed_profiles":["wif"],"allowed_scopes":["orders:read"],"constraint_versions":"[{{\"v\":2}}]","id":"ata_3","resource_server_id":"rsrv_3","revision":1,"status":"enabled","tenant_id":"ten_a"}},"grant":{PLANNED_SHARED_GRANT},"grant_id":"grnt_1","requester_credential_id":"crd_1","resource_server_id":"rsrv_3"}}"#
            ),
            at_five.replace(r#"["rsrv_1","rsrv_2"]"#, r#"["rsrv_1","rsrv_2","rsrv_3"]"#),
            "4",
        ),
    }
}

// Mutants: a grant kind's answer not checked against the grant read's
// shape, its `tenant_id` not against `--tenant`, a row the table never
// stores taken, or not checked against the plan reviewed (a member, the
// id, a list, the revision the write leaves: 1 for a create, one past
// --expected-revision for an update and an addition, a delete's grant as
// it was); a plan of another kind or shape taken; an answer taken without
// `--tenant`.
#[test]
fn a_grant_approves_object_is_the_grant_of_its_plan() {
    let shape = Err(RemoteError::WriteFailed(ReadFailure::Shape));
    assert_eq!(
        GRANT_KINDS,
        [
            "service_grant_create",
            "service_grant_update",
            "service_grant_delete",
            "service_grant_binding_add",
            "service_grant_audience_add",
        ]
    );
    for kind in GRANT_KINDS {
        let (plan, good, expected) = grant_plan(kind);
        let check = |plan: &str, expected: &str, object: &str| {
            tenant_approve(expected)
                .answer_planned(kind, plan, 200, &approved(object))
                .map(|_| ())
        };
        assert_eq!(check(&plan, expected, &good), Ok(()), "{kind}");
        // Exactly the service's members: one more, before or after them.
        assert!(GrantPlan::parse(kind, &plan, "ten_a").is_some(), "{kind}");
        for extra in [
            plan.replacen('{', r#"{"a":1,"#, 1),
            format!(r#"{},"zz":1}}"#, plan.strip_suffix('}').unwrap()),
        ] {
            assert!(GrantPlan::parse(kind, &extra, "ten_a").is_none(), "{extra}");
            assert_eq!(check(&extra, expected, &good), shape, "{extra}");
        }
        // A grant operation is a tenant's alone.
        assert_eq!(
            approve(FIRST, expected)
                .answer_planned(kind, &plan, 200, &approved(&good))
                .map(|_| ()),
            shape,
            "{kind}"
        );
        let mut objects = vec![
            good.replace(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
            good.replace(r#""id":"grnt_1""#, r#""id":"grnt_2""#),
            good.replace(r#""name":"billing-"#, r#""name":"billing_"#),
            good.replace(r#","revision":"#, r#","revision":1"#),
            good.replace(r#""n":100"#, r#""n":101"#),
            good.replace(r#""n":100"#, r#""n":100.5"#),
            // No stored grant holds a default scope it does not grant.
            good.replace(
                r#""default_scopes":["orders:read"]"#,
                r#""default_scopes":["a:b"]"#,
            ),
        ];
        // An update's plan holds no reference and no list (an update
        // changes neither): every other kind's are compared.
        let others = [
            good.replace(r#""wld_1""#, r#""wld_2""#),
            good.replace(r#""bnd_1","#, ""),
            good.replace(r#""rsrv_1","#, ""),
        ];
        if kind == GRANT_UPDATE_KIND {
            for other in others {
                assert_eq!(check(&plan, expected, &other), Ok(()), "{other}");
            }
        } else {
            objects.extend(others);
        }
        for object in objects {
            if object != good {
                assert_eq!(check(&plan, expected, &object), shape, "{kind} {object}");
            }
        }
        for other in GRANT_KINDS.into_iter().filter(|other| *other != kind) {
            let (other_plan, ..) = grant_plan(other);
            assert_eq!(check(&other_plan, expected, &good), shape, "{kind} {other}");
        }
        assert_eq!(check("{}", expected, &good), shape, "{kind}");
        let past = if kind == GRANT_CREATE_KIND { "1" } else { "5" };
        assert_eq!(check(&plan, past, &good), shape, "{kind}");
    }
    // A plan the service cannot approve: a stored row cut short, a
    // principal not a service one, a binding of another actor.
    let (_, created, _) = grant_plan(GRANT_CREATE_KIND);
    let check = |plan: &str| {
        tenant_approve("0")
            .answer_planned(GRANT_CREATE_KIND, plan, 200, &approved(&created))
            .map(|_| ())
    };
    for plan in [
        SHARED_GRANT_CREATE_PLAN.replace(r#""kind":"service""#, r#""kind":"workload""#),
        SHARED_GRANT_CREATE_PLAN.replace(r#","revision":3,"#, ","),
        SHARED_GRANT_CREATE_PLAN.replacen(
            r#""workload_principal_id":"wld_1"}"#,
            r#""workload_principal_id":"wld_2"}"#,
            1,
        ),
    ] {
        assert_eq!(check(&plan), shape, "{plan}");
    }
}

/// The trust keyset `tks_1` of `tenant` as a `get` reads it
/// (`service/src/admin_http/objects.rs`, `KeysetObject`), named `name`, at
/// `status` and `revision`.
fn trust_keyset_at(tenant: &str, name: &str, status: &str, revision: &str) -> String {
    format!(
        r#"{{"id":"tks_1","tenant_id":"{tenant}","name":"{name}","status":"{status}","revision":{revision}}}"#
    )
}

/// The plan of a trust keyset operation of `kind` on `tks_1`, as the
/// service writes it (`service/src/operation/keyset_plan.rs`, its canonical
/// text): a create's of `jwks-main`, disabled; a re-enable's to `jwks-2`
/// from `jwks-1`.
fn trust_keyset_plan(kind: &str) -> String {
    if kind == KEYSET_PARENT_CREATE_KIND {
        r#"{"keyset_id":"tks_1","name":"jwks-main","requester_credential_id":"crd_1","status":"disabled"}"#.to_owned()
    } else {
        r#"{"keyset_id":"tks_1","name":"jwks-2","prior_name":"jwks-1","requester_credential_id":"crd_1"}"#.to_owned()
    }
}

// Mutants: a trust keyset kind's answer not checked against the keyset
// read's shape, its `tenant_id` not against `--tenant`, or not against the
// plan reviewed (its `keyset_id`, its name, a create's status, a
// re-enable's `enabled`, the revision the write leaves: 1 for a create, one
// past --expected-revision for a re-enable); a plan of the other kind or of
// another shape taken (a member added, missing, out of order, of another
// name or type, an empty ID, a name the column never stores, an unknown
// status); an answer taken without `--tenant`.
#[test]
fn a_trust_keyset_approves_object_is_the_keyset_of_its_plan() {
    let shape = Err(RemoteError::WriteFailed(ReadFailure::Shape));
    assert_eq!(
        TRUST_KEYSET_KINDS,
        ["trust_keyset_create", "trust_keyset_enable"]
    );
    for (kind, expected, name, good, other_status) in [
        (
            KEYSET_PARENT_CREATE_KIND,
            "0",
            "jwks-main",
            trust_keyset_at("ten_a", "jwks-main", "disabled", "1"),
            trust_keyset_at("ten_a", "jwks-main", "enabled", "1"),
        ),
        (
            KEYSET_PARENT_ENABLE_KIND,
            "3",
            "jwks-2",
            trust_keyset_at("ten_a", "jwks-2", "enabled", "4"),
            trust_keyset_at("ten_a", "jwks-2", "disabled", "4"),
        ),
    ] {
        let plan = trust_keyset_plan(kind);
        let check = |plan: &str, expected: &str, object: &str| {
            tenant_approve(expected)
                .answer_planned(kind, plan, 200, &approved(object))
                .map(|_| ())
        };
        assert_eq!(check(&plan, expected, &good), Ok(()), "{kind}");
        // A trust keyset operation is a tenant's alone.
        assert_eq!(
            approve(FIRST, expected)
                .answer_planned(kind, &plan, 200, &approved(&good))
                .map(|_| ()),
            shape,
            "{kind}"
        );
        for object in [
            good.replace(r#""tenant_id":"ten_a""#, r#""tenant_id":"ten_b""#),
            good.replace(r#""id":"tks_1""#, r#""id":"tks_2""#),
            good.replace("jwks-", "jwks_"),
            other_status,
            good.replace(r#","revision":"#, r#","revision":1"#),
            good.replace(r#","revision":"#, r#","x":1,"revision":"#),
            good.replace(r#","revision":"#, "}"),
        ] {
            assert_eq!(check(&plan, expected, &object), shape, "{kind} {object}");
        }
        let other = TRUST_KEYSET_KINDS
            .into_iter()
            .find(|other| *other != kind)
            .unwrap();
        assert_eq!(
            check(&trust_keyset_plan(other), expected, &good),
            shape,
            "{kind}"
        );
        // The revision the write leaves is the approve's own.
        let past = if kind == KEYSET_PARENT_CREATE_KIND {
            "1"
        } else {
            "4"
        };
        assert_eq!(check(&plan, past, &good), shape, "{kind}");
        // Exactly the service's four members of the kind, each a string.
        let first_two = format!(r#"{{"keyset_id":"tks_1","name":"{name}","#);
        let swapped = format!(r#"{{"name":"{name}","keyset_id":"tks_1","#);
        for other_plan in [
            "{}".to_owned(),
            "[]".to_owned(),
            plan.replacen('{', r#"{"a":"b","#, 1),
            format!(r#"{},"zz":"b"}}"#, plan.strip_suffix('}').unwrap()),
            plan.replace(&first_two, &swapped),
            plan.replace(r#""keyset_id""#, r#""keyset""#),
            plan.replace(r#""keyset_id":"tks_1""#, r#""keyset_id":"""#),
            plan.replace(r#""crd_1""#, r#""""#),
            plan.replace(r#""crd_1""#, "1"),
            plan.replace(r#","requester_credential_id":"crd_1""#, ""),
        ] {
            assert_eq!(check(&other_plan, expected, &good), shape, "{other_plan}");
        }
    }
    // A create's status is the plan's, enabled or disabled; an unknown one
    // is no plan of the service's.
    let enabled_plan = trust_keyset_plan(KEYSET_PARENT_CREATE_KIND).replace("disabled", "enabled");
    let enabled = trust_keyset_at("ten_a", "jwks-main", "enabled", "1");
    let check = |plan: &str| {
        tenant_approve("0")
            .answer_planned(KEYSET_PARENT_CREATE_KIND, plan, 200, &approved(&enabled))
            .map(|_| ())
    };
    assert_eq!(check(&enabled_plan), Ok(()));
    assert_eq!(check(&enabled_plan.replace("enabled", "paused")), shape);
    // A re-enable's prior name is compared with nothing, but is one the
    // column stores.
    let enable_plan = trust_keyset_plan(KEYSET_PARENT_ENABLE_KIND);
    let enabled = trust_keyset_at("ten_a", "jwks-2", "enabled", "4");
    let check = |plan: &str| {
        tenant_approve("3")
            .answer_planned(KEYSET_PARENT_ENABLE_KIND, plan, 200, &approved(&enabled))
            .map(|_| ())
    };
    assert_eq!(check(&enable_plan.replace("jwks-1", "jwks-0")), Ok(()));
    assert_eq!(check(&enable_plan.replace("jwks-1", "jwks 1")), shape);
    assert_eq!(check(&enable_plan.replace("jwks-1", "")), shape);
}
