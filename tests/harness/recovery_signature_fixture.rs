//! The recovery signature fixture of the format v2
//! `tests/conformance/fixtures/_recovery/signature.v2.json`, over the
//! challenges of `challenge.v2.json`, and the kept `signature.v1.json` with
//! its test keys `recovery.test-key.json`, against the service, so that the
//! workstation's signer and verifier (`skyoauth_operator::recovery`, which
//! `operator/tests/` checks against the same files) and the service's
//! restore agree on every case. They test the fixture files, not a
//! scenario: no name here matches `a\d\d_`, and no stage of
//! `tests/conformance/scenarios.toml` lists them (layout §3).
//!
//! These tests do not use the workstation crate (a dev-dependency of this
//! package for `harness::local_client_round_trip` alone): the fixture is
//! the bridge. The operator's tests pin that its signers return the
//! fixtures' Ed25519 signatures; here, an independent signer
//! (`ed25519-dalek`'s `SigningKey`) re-makes them, and the service, which
//! issued the challenges itself, restores with a valid signature and
//! refuses every other case.
//!
//! - The test keys: each seed's public key, and the RFC 8032 test 1 vector;
//!   every real signature of version 1 and every Ed25519 `sign_cases`
//!   signature of version 2, re-made (no database needed).
//! - Version 2, on a database bootstrapped with the recovery key of each
//!   vector the service issues (an Ed25519 key to another, to a pair, and a
//!   pair to another): the challenge [`issue_recovery_challenge`] issues is
//!   the vector's `M`; every `verify_cases` case of that vector verified
//!   with that key, through [`preview_recovery_response`] and
//!   [`restore_operator`], is its `service_expected` (each refusal leaves
//!   the challenge unconsumed, each valid signature previews the plan's
//!   admin, credential, binding and epoch 2); the first valid one restores,
//!   the state then holds the plan's new key and algorithm (`mldsa87+p384`
//!   after the Ed25519 key to a pair), and a replay of it is `Consumed`.
//!   The Ed25519 cases include the lengths, the malleability and the
//!   cofactor cases of version 1 (`mixed_order_r`, R = rB + T for T of
//!   small order, is one a cofactored verifier would accept). The cases
//!   verified with another key than the vector's are the verifier's
//!   (`service/tests/recovery_pair`): the service verifies with the stored
//!   key only.
//! - Version 1 after the cutover: the service issues `M` of the format v2
//!   for op_1, so every case of `signature.v1.json`, its `valid` signature
//!   over the format v1's `M` included, is `NotRestorable(BadSignature)` at
//!   the preview and at the restore and leaves the challenge unconsumed,
//!   and the test key's signature over the issued `M` restores.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Map, Value};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::{
    operation::DIGEST_PREFIX,
    persistence::{
        PgPool,
        registry::{
            BootstrapRequest, DEFAULT_CHALLENGE_TTL, IssueChallenge, NotRestorableReason,
            OPERATOR_RESTORATION, PLAN_ADMIN_ID, PLAN_BINDING_ID, PLAN_CREDENTIAL_ID,
            PLAN_INSTANCE_ID, PLAN_NEW_RECOVERY_KEY_ALGORITHM, PLAN_NEW_RECOVERY_PUBLIC_KEY,
            PLAN_RECOVERY_KEY_EPOCH, RestoreError, RestoreRequest, SignedRecoveryResponse,
            bootstrap_instance, issue_recovery_challenge, preview_recovery_response,
            restore_operator,
        },
    },
};

/// A public identity the bootstrap accepts (the identity fixture's Ed25519
/// case).
const PUBLIC_IDENTITY: &str =
    "spki-sha256:06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9";

fn fixture(name: &str) -> Value {
    let path = format!(
        "{}/conformance/fixtures/_recovery/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{path}: {err}"));
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("{path}: {err}"))
}

fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name]
        .as_str()
        .unwrap_or_else(|| panic!("{name} is not a string in {value}"))
}

fn list<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    let list = value[name]
        .as_array()
        .unwrap_or_else(|| panic!("{name} is not an array in {value}"));
    assert!(!list.is_empty(), "no {name}");
    list
}

/// The bytes of `text`, an even number of lowercase hexadecimal digits.
fn unhex(text: &str) -> Vec<u8> {
    assert!(
        text.len().is_multiple_of(2)
            && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "not lowercase hexadecimal: {text:?}"
    );
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// The signing key `name` of the test-key fixture, with its public key
/// checked against the fixture's.
fn test_key(name: &str) -> SigningKey {
    let keys = fixture("recovery.test-key.json");
    let key = list(&keys, "keys")
        .iter()
        .find(|key| text(key, "name") == name)
        .unwrap_or_else(|| panic!("no test key {name}"));
    let seed: [u8; 32] = unhex(text(key, "seed")).try_into().expect("a 32-byte seed");
    let signing = SigningKey::from_bytes(&seed);
    assert_eq!(
        signing.verifying_key().as_bytes().to_vec(),
        unhex(text(key, "public_key")),
        "{name}"
    );
    signing
}

/// The version 1 challenge fixture's vector `case`, and the fixture's
/// prefix.
fn challenge_vector(case: &str) -> (Value, Vec<u8>) {
    challenge_vector_in("challenge.v1.json", case)
}

/// The vector `case` of the challenge fixture `file`, and its prefix.
fn challenge_vector_in(file: &str, case: &str) -> (Value, Vec<u8>) {
    let challenge = fixture(file);
    let vector = list(&challenge, "vectors")
        .iter()
        .find(|vector| vector["case"] == case)
        .unwrap_or_else(|| panic!("no challenge vector {case}"))
        .clone();
    (vector, text(&challenge, "prefix").as_bytes().to_vec())
}

/// The bytes a `signed_over` name stands for, built from the challenge
/// vector and the service's request digest prefix. The two hashes are the
/// vector's, which the database test checks against what the service
/// stored for the issued challenge.
fn signed_over(vector: &Value, prefix: &[u8], name: &str) -> Vec<u8> {
    let canonical = text(vector, "canonical").as_bytes();
    let message = unhex(text(vector, "message_hex"));
    assert_eq!(message, [prefix, canonical].concat());
    match name {
        "message" => message,
        "challenge_hash" => unhex(text(vector, "challenge_hash")),
        "canonical" => canonical.to_vec(),
        "prefix_without_newline" => [&prefix[..prefix.len() - 1], canonical].concat(),
        "request_digest_prefixed" => [DIGEST_PREFIX, canonical].concat(),
        "request_digest" => unhex(text(vector, "request_digest")),
        other => panic!("unknown signed_over {other}"),
    }
}

/// Every key of the test-key fixture is its seed's, and RFC 8032 test 1
/// signs as the RFC says, with `ed25519-dalek` (no database needed).
#[test]
fn signature_fixture_test_keys_and_rfc_vector() {
    let keys = fixture("recovery.test-key.json");
    assert_eq!(keys["fixture_version"], 1);
    assert_eq!(keys["kind"], "recovery_test_key");
    for key in list(&keys, "keys") {
        test_key(text(key, "name"));
    }
    let signature = fixture("signature.v1.json");
    let rfc = &signature["rfc8032_test1"];
    let signing = test_key(text(rfc, "key"));
    assert_eq!(
        signing
            .sign(&unhex(text(rfc, "message_hex")))
            .to_bytes()
            .to_vec(),
        unhex(text(rfc, "signature"))
    );
    // The RFC key is op_1's new key; the signer is not.
    let (vector, _) = challenge_vector(text(&signature, "challenge_case"));
    let new_key = unhex(text(&vector["plan"], PLAN_NEW_RECOVERY_PUBLIC_KEY));
    assert_eq!(signing.verifying_key().as_bytes().to_vec(), new_key);
    assert_ne!(
        test_key(text(&signature, "signer"))
            .verifying_key()
            .as_bytes()
            .to_vec(),
        new_key
    );
}

/// Every real signature of the fixture is its key's over its bytes, made
/// again by `ed25519-dalek`, independently of the workstation crate (no
/// database needed).
#[test]
fn signature_fixture_signatures_are_remade_independently() {
    let signature = fixture("signature.v1.json");
    let (vector, prefix) = challenge_vector(text(&signature, "challenge_case"));
    let mut remade = 0;
    for case in list(&signature, "cases") {
        let name = text(case, "case");
        let (Some(by), Some(over)) = (case.get("signed_by"), case.get("signed_over")) else {
            continue;
        };
        let bytes = signed_over(&vector, &prefix, over.as_str().unwrap());
        assert_eq!(
            test_key(by.as_str().unwrap())
                .sign(&bytes)
                .to_bytes()
                .to_vec(),
            unhex(text(case, "signature")),
            "{name}"
        );
        remade += 1;
    }
    assert!(remade >= 8, "{remade}");
}

/// `M` of the version 2 challenge vector `vector`: the prefix and `C`.
fn message_v2(vector: &Value, prefix: &[u8]) -> Vec<u8> {
    [prefix, text(vector, "canonical").as_bytes()].concat()
}

/// The signature of a version 2 case: the named signature after its
/// edits, in order (the fixture's description).
fn signature_v2(fixture: &Value, case: &Value) -> Vec<u8> {
    let mut bytes = unhex(text(&fixture["signatures"], text(case, "signature")));
    for edit in case["edits"].as_array().expect("edits") {
        if let Some(at) = edit.get("at") {
            let at = usize::try_from(at.as_u64().unwrap()).unwrap();
            let hex = unhex(text(edit, "hex"));
            bytes[at..at + hex.len()].copy_from_slice(&hex);
        } else if let Some(length) = edit.get("truncate_to") {
            bytes.truncate(usize::try_from(length.as_u64().unwrap()).unwrap());
        } else {
            bytes.extend(unhex(text(edit, "append")));
        }
    }
    bytes
}

/// Every Ed25519 signature of version 2's `sign_cases` is its signer's
/// over the vector's `M`, made again by `ed25519-dalek` (no database
/// needed).
#[test]
fn signature_v2_sign_cases_are_remade_independently() {
    let signature = fixture("signature.v2.json");
    assert_eq!(signature["fixture_version"], 2);
    assert_eq!(signature["challenge_file"], "challenge.v2.json");
    let cases = list(&signature, "sign_cases");
    for case in cases {
        let (vector, prefix) = challenge_vector_in("challenge.v2.json", text(case, "vector"));
        assert_eq!(
            test_key(text(case, "signer"))
                .sign(&message_v2(&vector, &prefix))
                .to_bytes()
                .to_vec(),
            unhex(text(&signature["signatures"], text(case, "signature"))),
            "{}",
            text(case, "vector")
        );
    }
    assert!(cases.len() >= 2);
}

/// The outcome of a preview or a restore, as version 2's
/// `service_expected` names it: `valid`, or the reason it is not
/// restorable.
fn outcome_v2<T: std::fmt::Debug>(result: &Result<T, RestoreError>, name: &str) -> String {
    match result {
        Ok(_) => "valid".to_owned(),
        Err(RestoreError::NotRestorable(reason)) => format!("{reason:?}"),
        Err(other) => panic!("{name}: {other:?}"),
    }
}

/// The outcome of a preview or a restore, as version 1's
/// `service_expected` names it: `ok` or `bad_signature`.
fn outcome<T: std::fmt::Debug>(result: &Result<T, RestoreError>, name: &str) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(RestoreError::NotRestorable(NotRestorableReason::BadSignature)) => "bad_signature",
        Err(other) => panic!("{name}: {other:?}"),
    }
}

/// Restores `operation_id` with `signature` at `at`, in a transaction of
/// its own (`READ COMMITTED`, the default): commits on `Ok`, rolls back on
/// every `Err`, as the caller of `restore_operator` must.
async fn restore(
    pool: &PgPool,
    operation_id: &str,
    signature: &[u8],
    event: &str,
    at: SystemTime,
) -> Result<skyoauth_service::persistence::registry::Restored, RestoreError> {
    let mut transaction = pool.begin().await.unwrap();
    let rotation = format!("{event}_rotation");
    let restored = restore_operator(
        &mut transaction,
        &SignedRecoveryResponse {
            operation_id,
            signature,
        },
        &RestoreRequest {
            audit_event_id: event,
            rotation_audit_event_id: &rotation,
            now: at,
        },
    )
    .await;
    match restored {
        Ok(_) => transaction.commit().await.unwrap(),
        Err(_) => transaction.rollback().await.unwrap(),
    }
    restored
}

/// Previews `signature` for `operation_id` at `at` in a transaction that
/// is rolled back.
async fn preview(
    pool: &PgPool,
    operation_id: &str,
    signature: &[u8],
    at: SystemTime,
) -> Result<skyoauth_service::persistence::registry::RecoveryPreview, RestoreError> {
    let mut transaction = pool.begin().await.unwrap();
    let preview = preview_recovery_response(
        &mut transaction,
        &SignedRecoveryResponse {
            operation_id,
            signature,
        },
        at,
    )
    .await;
    transaction.rollback().await.unwrap();
    preview
}

/// Bootstraps the instance of `vector`'s plan with the recovery key
/// `recovery_public_key` (its algorithm inferred from its length, as the
/// test-support request does) and issues `vector`'s challenge, committed;
/// returns the issued challenge, after checking the stored digest and hash
/// against the vector's when `check_digests` (a v2 vector: a v1 vector's
/// plan is completed by the service, so its digest and hash are not the
/// stored ones).
async fn bootstrap_and_issue(
    pool: &PgPool,
    vector: &Value,
    recovery_public_key: &[u8],
    check_digests: bool,
) -> skyoauth_service::persistence::registry::RecoveryChallenge {
    let plan: &Map<String, Value> = vector["plan"].as_object().expect("a plan");
    let expires_at = UNIX_EPOCH
        + Duration::from_micros(u64::try_from(vector["expires_at"].as_i64().unwrap()).unwrap());
    let issued_at: SystemTime = expires_at - DEFAULT_CHALLENGE_TTL;
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: text(&vector["plan"], PLAN_INSTANCE_ID),
            admin_id: "adm_signature_fixture",
            credential_id: "crd_signature_fixture",
            public_identity: PUBLIC_IDENTITY,
            trust_anchor_ref: "deployment/operator-ca",
            binding_id: "rb_signature_fixture",
            recovery_public_key,
            audit_event_id: "aud_signature_fixture_bootstrap",
            now: issued_at,
        },
    )
    .await
    .unwrap();
    assert_eq!(vector["plan"][PLAN_RECOVERY_KEY_EPOCH], 1);
    let issued = issue_recovery_challenge(
        &mut transaction,
        &IssueChallenge {
            operation_id: text(vector, "id"),
            kind: OPERATOR_RESTORATION,
            immutable_plan: plan,
            ttl: DEFAULT_CHALLENGE_TTL,
            now: issued_at,
            audit_event_id: "aud_signature_fixture_issue",
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    assert_eq!(issued.expires_at, expires_at);
    let (request_digest, challenge_hash): (Vec<u8>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT request_digest, challenge_hash FROM administrative_operation WHERE id = $1",
    )
    .bind(text(vector, "id"))
    .fetch_one(pool)
    .await
    .unwrap();
    if check_digests {
        assert_eq!(request_digest, unhex(text(vector, "request_digest")));
        assert_eq!(challenge_hash, Some(unhex(text(vector, "challenge_hash"))));
    } else {
        assert_ne!(request_digest, unhex(text(vector, "request_digest")));
        assert_ne!(challenge_hash, Some(unhex(text(vector, "challenge_hash"))));
    }
    issued
}

/// The time every case of `vector` is checked at: a second before its
/// expiry.
fn checked_at(vector: &Value) -> SystemTime {
    UNIX_EPOCH
        + Duration::from_micros(u64::try_from(vector["expires_at"].as_i64().unwrap()).unwrap())
        - Duration::from_secs(1)
}

/// Version 2: for each vector the service issues, on a database
/// bootstrapped with the vector's recovery key, the issued challenge is the
/// vector's `M`; every case of that vector verified with that key previews
/// and restores as its `service_expected` says, the refusals leaving the
/// challenge unconsumed; the first valid case restores once.
#[tokio::test]
async fn signature_fixture_cases_through_preview_and_restore() {
    let signature = fixture("signature.v2.json");
    let cases = list(&signature, "verify_cases");
    let mut checked = Vec::new();
    for name in ["ed25519_to_ed25519", "ed25519_to_pair", "pair_to_pair"] {
        let (vector, prefix) = challenge_vector_in("challenge.v2.json", name);
        let plan_value = &vector["plan"];
        let algorithm = text(plan_value, "recovery_key_algorithm");
        let key = unhex(text(plan_value, "recovery_public_key"));
        let key_name = match algorithm {
            "ed25519" => "recovery",
            _ => "a",
        };
        let db = TestDb::create().await;
        let pool = db.pool().await;
        let issued = bootstrap_and_issue(&pool, &vector, &key, true).await;
        assert_eq!(issued.challenge, message_v2(&vector, &prefix), "{name}");
        let at = checked_at(&vector);
        let mut valid = Vec::new();
        for (n, case) in cases.iter().enumerate() {
            let what = text(case, "case");
            if text(case, "vector") != name
                || text(&case["key"], "algorithm") != algorithm
                || text(&case["key"], "name") != key_name
            {
                continue;
            }
            let bytes = signature_v2(&signature, case);
            let expected = text(case, "service_expected");
            let previewed = preview(&pool, &issued.operation_id, &bytes, at).await;
            assert_eq!(outcome_v2(&previewed, what), expected, "{what}: preview");
            checked.push(what);
            if let Ok(previewed) = previewed {
                assert_eq!(
                    previewed.admin_id,
                    text(plan_value, PLAN_ADMIN_ID),
                    "{what}"
                );
                assert_eq!(
                    previewed.credential_id,
                    text(plan_value, PLAN_CREDENTIAL_ID),
                    "{what}"
                );
                assert_eq!(
                    previewed.binding_id,
                    text(plan_value, PLAN_BINDING_ID),
                    "{what}"
                );
                assert_eq!(previewed.new_recovery_key_epoch, 2, "{what}");
                valid.push(bytes);
                continue;
            }
            let restored = restore(
                &pool,
                &issued.operation_id,
                &bytes,
                &format!("aud_signature_fixture_refused_{n}"),
                at,
            )
            .await;
            assert_eq!(outcome_v2(&restored, what), expected, "{what}: restore");
        }
        assert!(!valid.is_empty(), "{name}: no valid case");
        let restored = restore(
            &pool,
            &issued.operation_id,
            &valid[0],
            "aud_signature_fixture_restore",
            at,
        )
        .await
        .unwrap();
        assert_eq!(restored.admin_id, text(plan_value, PLAN_ADMIN_ID));
        assert_eq!(restored.credential_id, text(plan_value, PLAN_CREDENTIAL_ID));
        assert_eq!(restored.binding_id, text(plan_value, PLAN_BINDING_ID));
        assert_eq!(restored.recovery_key_epoch, 2);
        assert_eq!(
            restored.revoked_credential_ids,
            ["crd_signature_fixture".to_owned()]
        );
        // The state holds the plan's new key, of the plan's new algorithm.
        let (state_algorithm, state_key, state_epoch): (String, Vec<u8>, i64) = sqlx::query_as(
            "SELECT recovery_key_algorithm, recovery_public_key, recovery_key_epoch \
             FROM recovery_state",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let new_algorithm = text(plan_value, PLAN_NEW_RECOVERY_KEY_ALGORITHM);
        assert_eq!(state_algorithm, new_algorithm, "{name}");
        assert_eq!(
            state_key,
            unhex(text(plan_value, PLAN_NEW_RECOVERY_PUBLIC_KEY)),
            "{name}"
        );
        assert_eq!(state_epoch, 2, "{name}");
        if name == "ed25519_to_pair" {
            assert_eq!(state_algorithm, "mldsa87+p384");
        }
        let replay = restore(
            &pool,
            &issued.operation_id,
            &valid[0],
            "aud_signature_fixture_replay",
            at,
        )
        .await;
        assert!(
            matches!(
                replay,
                Err(RestoreError::NotRestorable(NotRestorableReason::Consumed))
            ),
            "{name}: {replay:?}"
        );
        db.drop([pool]).await;
    }
    // The Ed25519 lengths, malleability and cofactor cases (each refused:
    // `mixed_order_r` is one a cofactored verifier would accept), the prefix
    // cases and a pair half alone, each among those checked.
    for name in [
        "ed25519_valid",
        "ed25519_valid_new_key_is_a_pair",
        "ed25519_length_0",
        "ed25519_length_63",
        "ed25519_length_65",
        "ed25519_length_128",
        "ed25519_s_plus_l",
        "ed25519_small_order_r",
        "ed25519_non_canonical_r",
        "ed25519_mixed_order_r",
        "ed25519_over_v1_prefix",
        "pair_signature_offered_to_an_ed25519_key",
        "pair_valid",
        "pair_valid_with_s_replaced_by_n_minus_s",
        "pair_over_v1_prefix",
        "pair_mldsa_alone",
        "pair_p384_alone",
        "ed25519_signature_offered_to_a_pair",
    ] {
        assert!(checked.contains(&name), "{name} is not checked");
    }
    assert!(checked.len() >= 33, "{checked:?}");
}

/// Version 1 after the cutover: the service issues `M` of the format v2
/// for op_1 to an instance whose recovery key is the test key, so every
/// case of `signature.v1.json`, its `valid` signature over the format v1's
/// `M` included, is refused at the preview and at the restore as a bad
/// signature, and leaves the challenge unconsumed; the test key's
/// signature over the issued `M` then restores.
#[tokio::test]
async fn signature_fixture_v1_cases_are_refused_at_preview_and_restore() {
    let signature = fixture("signature.v1.json");
    let (vector, _) = challenge_vector(text(&signature, "challenge_case"));
    let signer = test_key(text(&signature, "signer"));
    let at = checked_at(&vector);
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let issued =
        bootstrap_and_issue(&pool, &vector, signer.verifying_key().as_bytes(), false).await;
    assert_ne!(issued.challenge, unhex(text(&vector, "message_hex")));
    let cases = list(&signature, "cases");
    for (n, case) in cases.iter().enumerate() {
        let name = text(case, "case");
        let bytes = unhex(text(case, "signature"));
        let previewed = preview(&pool, &issued.operation_id, &bytes, at).await;
        assert_eq!(
            outcome(&previewed, name),
            "bad_signature",
            "{name}: preview"
        );
        let restored = restore(
            &pool,
            &issued.operation_id,
            &bytes,
            &format!("aud_signature_fixture_refused_{n}"),
            at,
        )
        .await;
        assert_eq!(outcome(&restored, name), "bad_signature", "{name}: restore");
    }
    assert!(cases.iter().any(|case| text(case, "expected") == "valid"));
    let signed = signer.sign(&issued.challenge).to_bytes().to_vec();
    let restored = restore(
        &pool,
        &issued.operation_id,
        &signed,
        "aud_signature_fixture_restore",
        at,
    )
    .await
    .unwrap();
    assert_eq!(restored.recovery_key_epoch, 2);
    db.drop([pool]).await;
}
