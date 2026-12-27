//! The recovery challenge format v2 against `challenge.v2.json` and
//! `signature.v2.json`, which the workstation's `operator` target also
//! reads: the service's encoder, reader and verifier.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use sha2::{Digest as _, Sha256};
use skyoauth_service::persistence::registry::{
    CHALLENGE_PREFIX_V2, RecoveryKeyAlgorithm, encode_challenge_v2, parse_challenge_v2,
    verify_recovery_response_v2,
};

use super::{edited, list, members, recovery_fixture, text, to_hex, unhex};

pub const CHALLENGE_V2_FIXTURE: &str = "challenge.v2.json";
pub const SIGNATURE_V2_FIXTURE: &str = "signature.v2.json";

/// The cases of `cases` by name, each name once.
fn by_case(cases: &[Value]) -> BTreeMap<&str, &Value> {
    let named: BTreeMap<&str, &Value> = cases.iter().map(|c| (text(c, "case"), c)).collect();
    assert_eq!(named.len(), cases.len(), "case names are unique");
    named
}

fn message_of(prefix: &str, vector: &Value) -> Vec<u8> {
    [prefix.as_bytes(), text(vector, "canonical").as_bytes()].concat()
}

fn run_vectors(fixture: &Value) {
    for vector in list(fixture, "vectors") {
        let case = text(vector, "case");
        let message = message_of(text(fixture, "prefix"), vector);
        let integer = |name: &str| vector[name].as_i64().unwrap();
        let encoded = encode_challenge_v2(
            text(vector, "id"),
            integer("expected_revision"),
            integer("expires_at"),
            vector["plan"].as_object().unwrap(),
        )
        .unwrap_or_else(|e| panic!("{case}: {e:?}"));
        assert_eq!(encoded.message(), message, "{case}");
        let read = parse_challenge_v2(&message).unwrap_or_else(|e| panic!("{case}: {e:?}"));
        assert_eq!(read, encoded, "{case}");
        assert_eq!(read.operation_id(), text(vector, "id"), "{case}");
        assert_eq!(
            to_hex(read.challenge_hash()),
            text(vector, "challenge_hash"),
            "{case}"
        );
        assert_eq!(
            to_hex(&Sha256::digest(&message)),
            text(vector, "challenge_hash"),
            "{case}"
        );
        assert_eq!(
            to_hex(read.request_digest()),
            text(vector, "request_digest"),
            "{case}"
        );
        let plan = read.plan();
        for (member, key) in [
            ("recovery_public_key", &plan.recovery_public_key),
            ("new_recovery_public_key", &plan.new_recovery_public_key),
        ] {
            assert_eq!(
                to_hex(key.encoding()),
                text(&vector["plan"], member),
                "{case}"
            );
        }
    }
}

/// The bytes of a refusal case (the fixture's description).
fn refused_input(fixture: &Value, case: &Value) -> Vec<u8> {
    let name = text(case, "case");
    let vectors = by_case(list(fixture, "vectors"));
    let mut body = match case.get("c") {
        Some(c) => c.as_str().unwrap().to_owned(),
        None => text(vectors[text(case, "vector")], "canonical").to_owned(),
    };
    for edit in list(case, "edits") {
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
        assert_eq!(error, text(case, "service_error"), "{name}");
        seen.insert(error);
    }
    // Every reason the service's reader can give.
    let reasons = [
        "TooLarge",
        "Prefix",
        "NotUtf8",
        "Syntax",
        "Number",
        "WrongType",
        "UnknownMember",
        "MissingMember",
        "FixedValue",
        "Algorithm",
        "TextBounds",
        "RecoveryKey",
        "NewRecoveryKey",
        "NotCanonical",
    ];
    assert_eq!(seen, reasons.map(String::from).into());
}

/// The encoding of the key a verify case names, and its algorithm.
fn test_key(key: &Value) -> (RecoveryKeyAlgorithm, Vec<u8>) {
    let (algorithm, file) = match text(key, "algorithm") {
        "ed25519" => (RecoveryKeyAlgorithm::Ed25519, "recovery.test-key.json"),
        "mldsa87+p384" => (
            RecoveryKeyAlgorithm::MlDsa87P384,
            "recovery_pair.test-key.json",
        ),
        other => panic!("unknown algorithm {other}"),
    };
    let fixture = recovery_fixture(file);
    let entry = list(&fixture, "keys")
        .iter()
        .find(|entry| text(entry, "name") == text(key, "name"))
        .unwrap_or_else(|| panic!("no test key {key} in {file}"));
    (algorithm, unhex(text(entry, "public_key")))
}

fn run_verify_cases(challenge: &Value, fixture: &Value) {
    assert_eq!(text(fixture, "challenge_file"), CHALLENGE_V2_FIXTURE);
    let vectors = by_case(list(challenge, "vectors"));
    let mut expected = BTreeSet::new();
    for case in by_case(list(fixture, "verify_cases")).into_values() {
        let name = text(case, "case");
        let message = message_of(text(challenge, "prefix"), vectors[text(case, "vector")]);
        let read = parse_challenge_v2(&message).unwrap();
        let base = unhex(text(&fixture["signatures"], text(case, "signature")));
        let signature = edited(&base, list(case, "edits"));
        let (algorithm, key) = test_key(&case["key"]);
        let result = match verify_recovery_response_v2(algorithm, &key, &read, &signature) {
            Ok(()) => "valid".to_owned(),
            Err(e) => format!("{e:?}"),
        };
        assert_eq!(result, text(case, "service_expected"), "{name}");
        expected.insert(result);
    }
    assert_eq!(
        expected,
        ["valid", "NotBound", "BadSignature"]
            .map(String::from)
            .into()
    );
}

/// Every vector, refusal and verify case of the two v2 files.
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
    assert_eq!(text(&challenge, "prefix").as_bytes(), CHALLENGE_PREFIX_V2);
    run_vectors(&challenge);
    run_refusals(&challenge);
    run_verify_cases(&challenge, &recovery_fixture(SIGNATURE_V2_FIXTURE));
}
