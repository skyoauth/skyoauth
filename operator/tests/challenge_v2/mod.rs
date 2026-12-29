//! The recovery challenge format v2 (docs/proposals/recovery-hybrid-key.md,
//! sections 4 and 8): the workstation's writer, reader, Ed25519 signing and
//! verifying against the shared fixtures
//! `tests/conformance/fixtures/_recovery/challenge.v2.json` and
//! `signature.v2.json`, which the service's `recovery_pair` target also
//! reads.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use sha2::{Digest as _, Sha256};
use skyoauth_operator::recovery::{
    CHALLENGE_PREFIX_V2, ExpectationsV2, PairPublicKey, RecoveryKey, RecoveryPublicKey,
    RestorationPlanV2, canonical_json_v2, challenge_message_v2, check_challenge_v2,
    parse_challenge_v2, sign_challenge_v2, verify_response_v2,
};

use crate::signature::signer;
use crate::support::{list, recovery_fixture, text, unhex};

pub const CHALLENGE_V2_FIXTURE: &str = "challenge.v2.json";
pub const SIGNATURE_V2_FIXTURE: &str = "signature.v2.json";

fn members(value: &Value) -> BTreeSet<&str> {
    value
        .as_object()
        .unwrap_or_else(|| panic!("not an object: {value}"))
        .keys()
        .map(String::as_str)
        .collect()
}

/// The cases of `cases` by name, each name once.
fn by_case(cases: &[Value]) -> BTreeMap<&str, &Value> {
    let named: BTreeMap<&str, &Value> = cases.iter().map(|c| (text(c, "case"), c)).collect();
    assert_eq!(named.len(), cases.len(), "case names are unique");
    named
}

fn integer(value: &Value, name: &str) -> i64 {
    value[name]
        .as_i64()
        .unwrap_or_else(|| panic!("{name} is not an i64 in {value}"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The key of `algorithm` whose encoding is `digits`.
pub fn key(algorithm: &str, digits: &str) -> RecoveryKey {
    match algorithm {
        "ed25519" => RecoveryKey::Ed25519(RecoveryPublicKey::from_hex(digits).unwrap()),
        "mldsa87+p384" => RecoveryKey::Pair(PairPublicKey::from_bytes(&unhex(digits)).unwrap()),
        other => panic!("unknown algorithm {other}"),
    }
}

/// The key `name` of the test-key file of `algorithm`.
fn test_key(algorithm: &str, name: &str) -> RecoveryKey {
    let file = match algorithm {
        "ed25519" => "recovery.test-key.json",
        "mldsa87+p384" => "recovery_pair.test-key.json",
        other => panic!("unknown algorithm {other}"),
    };
    let fixture = recovery_fixture(file);
    let entry = list(&fixture, "keys")
        .iter()
        .find(|entry| text(entry, "name") == name)
        .unwrap_or_else(|| panic!("no test key {name} in {file}"));
    key(algorithm, text(entry, "public_key"))
}

fn plan_of(plan: &Value) -> RestorationPlanV2 {
    RestorationPlanV2 {
        instance_id: text(plan, "instance_id").to_owned(),
        recovery_key_epoch: integer(plan, "recovery_key_epoch"),
        admin_id: text(plan, "admin_id").to_owned(),
        credential_id: text(plan, "credential_id").to_owned(),
        binding_id: text(plan, "binding_id").to_owned(),
        public_identity: text(plan, "public_identity").to_owned(),
        trust_anchor_ref: text(plan, "trust_anchor_ref").to_owned(),
        recovery_public_key: key(
            text(plan, "recovery_key_algorithm"),
            text(plan, "recovery_public_key"),
        ),
        new_recovery_public_key: key(
            text(plan, "new_recovery_key_algorithm"),
            text(plan, "new_recovery_public_key"),
        ),
    }
}

fn message_of(prefix: &str, vector: &Value) -> Vec<u8> {
    [prefix.as_bytes(), text(vector, "canonical").as_bytes()].concat()
}

fn run_vectors(fixture: &Value) {
    let plan_members: BTreeSet<&str> = list(fixture, "plan_members")
        .iter()
        .map(|m| m.as_str().unwrap())
        .collect();
    for vector in list(fixture, "vectors") {
        let case = text(vector, "case");
        assert_eq!(
            members(vector),
            BTreeSet::from([
                "case",
                "note",
                "id",
                "expected_revision",
                "expires_at",
                "plan",
                "canonical",
                "challenge_hash",
                "request_digest",
            ]),
            "{case}"
        );
        assert_eq!(members(&vector["plan"]), plan_members, "{case}");
        let plan = plan_of(&vector["plan"]);
        let (id, revision, expires_at) = (
            text(vector, "id"),
            integer(vector, "expected_revision"),
            integer(vector, "expires_at"),
        );
        let canonical = text(vector, "canonical");
        let message = message_of(text(fixture, "prefix"), vector);
        assert_eq!(
            canonical_json_v2(id, revision, expires_at, &plan),
            canonical,
            "{case}"
        );
        assert_eq!(
            challenge_message_v2(id, revision, expires_at, &plan),
            message,
            "{case}"
        );
        let read = parse_challenge_v2(&message).unwrap_or_else(|e| panic!("{case}: {e:?}"));
        assert_eq!(read.message(), message, "{case}");
        assert_eq!(read.operation_id(), id, "{case}");
        assert_eq!(read.expected_revision(), revision, "{case}");
        assert_eq!(read.expires_at_micros(), expires_at, "{case}");
        assert!(*read.plan() == plan, "{case}");
        assert_eq!(
            hex(&Sha256::digest(&message)),
            text(vector, "challenge_hash"),
            "{case}"
        );
        let digested = [
            text(fixture, "request_digest_prefix").as_bytes(),
            canonical.as_bytes(),
        ]
        .concat();
        assert_eq!(
            hex(&Sha256::digest(digested)),
            text(vector, "request_digest"),
            "{case}"
        );
    }
}

/// The bytes of a refusal case (the fixture's description).
fn refused_input(fixture: &Value, case: &Value) -> Vec<u8> {
    let name = text(case, "case");
    let allowed = BTreeSet::from([
        "case",
        "vector",
        "prefix",
        "c",
        "append_hex",
        "append_spaces",
        "edits",
        "operator_error",
        "service_error",
    ]);
    assert!(members(case).is_subset(&allowed), "{name}");
    let vectors = by_case(list(fixture, "vectors"));
    let mut body = match case.get("c") {
        Some(c) => c.as_str().unwrap().to_owned(),
        None => text(vectors[text(case, "vector")], "canonical").to_owned(),
    };
    for edit in list(case, "edits") {
        assert_eq!(members(edit), BTreeSet::from(["replace", "with"]), "{name}");
        let replace = text(edit, "replace");
        assert_eq!(body.matches(replace).count(), 1, "{name}: {replace}");
        body = body.replacen(replace, text(edit, "with"), 1);
    }
    let prefix = case
        .get("prefix")
        .map_or(text(fixture, "prefix"), |p| p.as_str().unwrap());
    let mut input = [prefix.as_bytes(), body.as_bytes()].concat();
    if let Some(extra) = case.get("append_hex") {
        input.extend(unhex(extra.as_str().unwrap()));
    }
    if let Some(spaces) = case.get("append_spaces") {
        input.extend(std::iter::repeat_n(b' ', spaces.as_u64().unwrap() as usize));
    }
    input
}

fn run_refusals(fixture: &Value) {
    let mut seen = BTreeSet::new();
    for case in by_case(list(fixture, "refusals")).into_values() {
        let name = text(case, "case");
        let error = parse_challenge_v2(&refused_input(fixture, case)).expect_err(name);
        let error = format!("{error:?}");
        assert_eq!(error, text(case, "operator_error"), "{name}");
        seen.insert(error.split('(').next().unwrap().to_owned());
    }
    // Every reason the reader can give for a v2 challenge.
    let reasons = [
        "TooLarge",
        "Prefix",
        "NotUtf8",
        "Syntax",
        "Number",
        "WrongType",
        "DuplicateMember",
        "UnsortedMembers",
        "UnknownMember",
        "MissingMember",
        "FixedValue",
        "Algorithm",
        "TextBounds",
        "RecoveryKey",
        "NewRecoveryKey",
        "RecoveryKeyPair",
        "NewRecoveryKeyPair",
        "NotCanonical",
    ];
    assert_eq!(seen, reasons.map(String::from).into());
}

/// `base` after `edits` (the signature fixture's description).
fn edited(base: &str, edits: &[Value]) -> Vec<u8> {
    let mut bytes = unhex(base);
    for edit in edits {
        let names = members(edit);
        if names == BTreeSet::from(["at", "hex"]) {
            let at = edit["at"].as_u64().unwrap() as usize;
            let hex = unhex(text(edit, "hex"));
            bytes[at..at + hex.len()].copy_from_slice(&hex);
        } else if names == BTreeSet::from(["truncate_to"]) {
            let to = edit["truncate_to"].as_u64().unwrap() as usize;
            assert!(to <= bytes.len(), "{edit}");
            bytes.truncate(to);
        } else {
            assert_eq!(names, BTreeSet::from(["append"]), "{edit}");
            bytes.extend(unhex(text(edit, "append")));
        }
    }
    bytes
}

fn run_signatures(challenge: &Value, fixture: &Value) {
    assert_eq!(text(fixture, "challenge_file"), CHALLENGE_V2_FIXTURE);
    let vectors = by_case(list(challenge, "vectors"));
    let signatures = fixture["signatures"].as_object().unwrap();
    let signature = |name: &str| signatures[name].as_str().unwrap();
    let mut used = BTreeSet::new();
    let parsed = |name: &str| {
        parse_challenge_v2(&message_of(text(challenge, "prefix"), vectors[name])).unwrap()
    };

    for case in list(fixture, "sign_cases") {
        assert_eq!(
            members(case),
            BTreeSet::from(["vector", "signer", "signature"])
        );
        let read = parsed(text(case, "vector"));
        let plan = read.plan();
        let checked = check_challenge_v2(
            &read,
            &ExpectationsV2 {
                instance_id: &plan.instance_id,
                now_micros: read.expires_at_micros() - 1,
                recovery_key_epoch: Some(plan.recovery_key_epoch),
                replacement_public_identity: Some(&plan.public_identity),
                trust_anchor_ref: Some(&plan.trust_anchor_ref),
                new_recovery_public_key: Some(&plan.new_recovery_public_key),
            },
        )
        .unwrap();
        let signed = sign_challenge_v2(&checked, &signer(text(case, "signer"))).unwrap();
        assert_eq!(signed.operation_id(), read.operation_id());
        assert_eq!(hex(signed.signature()), signature(text(case, "signature")));
        used.insert(text(case, "signature"));
    }

    for case in by_case(list(fixture, "verify_cases")).into_values() {
        let name = text(case, "case");
        assert_eq!(
            members(case),
            BTreeSet::from([
                "case",
                "vector",
                "key",
                "signature",
                "edits",
                "operator_expected",
                "service_expected",
            ]),
            "{name}"
        );
        let key = test_key(text(&case["key"], "algorithm"), text(&case["key"], "name"));
        let read = parsed(text(case, "vector"));
        let bytes = edited(signature(text(case, "signature")), list(case, "edits"));
        let result = match verify_response_v2(&key, &read, &bytes) {
            Ok(()) => "valid".to_owned(),
            Err(e) => format!("{e:?}"),
        };
        assert_eq!(result, text(case, "operator_expected"), "{name}");
        used.insert(text(case, "signature"));
    }
    assert_eq!(used, signatures.keys().map(String::as_str).collect());
}

/// Every vector, refusal and signature case of the two v2 files.
pub fn every_v2_case_is_covered() {
    let challenge = recovery_fixture(CHALLENGE_V2_FIXTURE);
    assert_eq!(
        members(&challenge),
        BTreeSet::from([
            "fixture_version",
            "kind",
            "description",
            "prefix",
            "request_digest_prefix",
            "actor_id",
            "challenge_kind",
            "algorithms",
            "plan_members",
            "vectors",
            "refusals",
        ])
    );
    assert_eq!(challenge["fixture_version"], 2);
    assert_eq!(text(&challenge, "kind"), "recovery_challenge");
    assert_eq!(text(&challenge, "prefix").as_bytes(), CHALLENGE_PREFIX_V2);
    let vectors = by_case(list(&challenge, "vectors"));
    // Each of the four algorithm combinations, and the v1 file's strings and
    // integers.
    for case in [
        "ed25519_to_ed25519",
        "ed25519_to_pair",
        "pair_to_pair",
        "pair_to_ed25519",
        "unchanged_key",
        "escapes",
        "integer_extremes",
    ] {
        assert!(vectors.contains_key(case), "no vector {case}");
    }
    run_vectors(&challenge);
    run_refusals(&challenge);

    let signature = recovery_fixture(SIGNATURE_V2_FIXTURE);
    assert_eq!(
        members(&signature),
        BTreeSet::from([
            "fixture_version",
            "kind",
            "description",
            "challenge_file",
            "signatures",
            "sign_cases",
            "verify_cases",
        ])
    );
    assert_eq!(signature["fixture_version"], 2);
    assert_eq!(text(&signature, "kind"), "recovery_signature");
    run_signatures(&challenge, &signature);
}
