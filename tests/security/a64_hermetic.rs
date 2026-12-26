//! A64, hermetic half: the workstation's check of a recovery challenge's
//! time, run on x86_64 and on aarch64 by the `scenarios-hermetic` job.
//! Expected (A64: "a challenge signed within its TTL accepted (hermetic)",
//! "expired challenge at the TTL boundary (hermetic)"; layout §5 Q6: "A
//! hermetic test covers expiry at the TTL boundary"): a challenge checked
//! at any time from its issue to a microsecond before its `expires_at` is
//! signed, and the response verifies with the recovery public key as the
//! service's restore checks it; from `expires_at` on it is refused
//! (`Expired`), as the service refuses it (`now >= expires_at`); and one
//! that expires more than the longest TTL (15 minutes) after the
//! operator's time is refused (`ExpiresTooLate`), one that expires exactly
//! 15 minutes after it accepted.
//!
//! **A64 partial; A64 M1a stays `planned`, with no stamp.** These tests are
//! registered on A64's planned M1a stage beside the `operator` target's
//! (`cli::a64`) and the `recovery_offline` target's tests of
//! `skyoauth-operator`, so they count for nothing in the report.
//!
//! Pure: the operator library alone (`skyoauth_operator::recovery`), on a
//! challenge built here with its canonical writer (`challenge_message`) and
//! read back with `parse_challenge`, as the workstation reads the service's
//! `M`; the time is always given, the library reads no clock. The signer is
//! the committed TEST-ONLY recovery key `recovery`
//! (`tests/conformance/fixtures/_recovery/recovery.test-key.json`, read at
//! compile time). The TTLs and the replacement's public identity (the
//! Ed25519 SPKI of `rfc8032_test1`, SHA-256 by `sha256sum`) are written out
//! here, not taken from the library's constants.

use std::time::Duration;

use serde_json::Value;
use skyoauth_operator::recovery::{
    Expectations, MAX_CHALLENGE_TTL, RecoveryPublicKey, Refusal, RestorationPlan, SoftwareSigner,
    challenge_message, check_challenge, parse_challenge, sign_challenge, verify_response,
};

/// The committed TEST-ONLY recovery keys.
const TEST_KEYS: &str = include_str!("../conformance/fixtures/_recovery/recovery.test-key.json");

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0000000a6401";
const OPERATION_ID: &str = "op_a64_hermetic";
const TRUST_ANCHOR: &str = "deployment/operator-ca";
/// `spki-sha256:` and the SHA-256 of the Ed25519 SPKI of `rfc8032_test1`.
const REPLACEMENT: &str =
    "spki-sha256:06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9";

/// The issue time: 2026-09-21T14:13:20Z in microseconds.
const ISSUED_AT: i64 = 1_790_000_000_000_000;
/// The default TTL, 300 seconds, in microseconds.
const TTL: i64 = 300_000_000;
/// The longest TTL, 15 minutes, in microseconds.
const LONGEST_TTL: i64 = 15 * 60 * 1_000_000;

/// The test key `name`: (seed, public key).
fn test_key(name: &str) -> ([u8; 32], RecoveryPublicKey) {
    let keys: Value = serde_json::from_str(TEST_KEYS).unwrap();
    let key = (keys["keys"].as_array().unwrap().iter())
        .find(|key| key["name"] == name)
        .unwrap();
    let hex = |member: &str| -> [u8; 32] {
        let text = key[member].as_str().unwrap();
        std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
    };
    let public = RecoveryPublicKey::from_bytes(&hex("public_key")).unwrap();
    (hex("seed"), public)
}

/// `M` of a challenge expiring at `expires_at`: the plan rotates to the
/// test key `other`.
fn challenge(expires_at: i64) -> Vec<u8> {
    let plan = RestorationPlan {
        instance_id: INSTANCE_ID.into(),
        recovery_key_epoch: 1,
        admin_id: "adm_a64_restored".into(),
        credential_id: "crd_a64_restored".into(),
        binding_id: "rb_a64_restored".into(),
        public_identity: REPLACEMENT.into(),
        trust_anchor_ref: TRUST_ANCHOR.into(),
        new_recovery_public_key: test_key("other").1,
    };
    challenge_message(OPERATION_ID, 1, expires_at, &plan)
}

/// Checks `M` at `now` with every expectation, and, when it passes, signs
/// it with the recovery key and verifies the response with that key's
/// public half: the check's refusal, if any.
fn check_and_sign(message: &[u8], now: i64) -> Result<(), Refusal> {
    let parsed = parse_challenge(message).unwrap();
    let new_key = test_key("other").1;
    let verified = check_challenge(
        &parsed,
        &Expectations {
            instance_id: INSTANCE_ID,
            now_micros: now,
            recovery_key_epoch: Some(1),
            replacement_public_identity: Some(REPLACEMENT),
            trust_anchor_ref: Some(TRUST_ANCHOR),
            new_recovery_public_key: Some(&new_key),
        },
    )?;
    assert!(verified.replacement_confirmed());
    let (mut seed, public) = test_key("recovery");
    let signer = SoftwareSigner::from_seed(&mut seed).unwrap();
    let response = sign_challenge(&verified, &signer).unwrap();
    assert_eq!(response.operation_id(), OPERATION_ID);
    verify_response(&public, &parsed, response.signature()).unwrap();
    // Not by another key: the check is the service's, not a formality.
    let (_, other) = test_key("rfc8032_test1");
    assert!(verify_response(&other, &parsed, response.signature()).is_err());
    Ok(())
}

#[test]
fn a64_pos_a_challenge_signed_within_its_ttl_is_accepted() {
    let expires_at = ISSUED_AT + TTL;
    let message = challenge(expires_at);
    for now in [
        ISSUED_AT,
        ISSUED_AT + 1,
        ISSUED_AT + TTL / 2,
        expires_at - 1_000_000,
        expires_at - 1,
    ] {
        assert_eq!(check_and_sign(&message, now), Ok(()), "now {now}");
    }
}

#[test]
fn a64_neg_a_challenge_is_refused_from_its_expiry() {
    let expires_at = ISSUED_AT + TTL;
    let message = challenge(expires_at);
    // The boundary: accepted a microsecond before `expires_at`, refused at
    // it and after it.
    assert_eq!(check_and_sign(&message, expires_at - 1), Ok(()));
    for now in [expires_at, expires_at + 1, expires_at + TTL, i64::MAX] {
        assert_eq!(
            check_and_sign(&message, now),
            Err(Refusal::Expired),
            "now {now}"
        );
    }
}

#[test]
fn a64_neg_a_challenge_expiring_past_the_longest_ttl_is_refused() {
    assert_eq!(MAX_CHALLENGE_TTL, Duration::from_secs(900));
    // Exactly the longest TTL ahead of the operator's time: accepted; a
    // microsecond more, and further: refused, as M carries no issue time.
    assert_eq!(
        check_and_sign(&challenge(ISSUED_AT + LONGEST_TTL), ISSUED_AT),
        Ok(())
    );
    for ahead in [LONGEST_TTL + 1, LONGEST_TTL + 1_000_000, 2 * LONGEST_TTL] {
        assert_eq!(
            check_and_sign(&challenge(ISSUED_AT + ahead), ISSUED_AT),
            Err(Refusal::ExpiresTooLate),
            "ahead {ahead}"
        );
    }
    // An operator clock that lags the issue by more than the longest TTL
    // less the challenge's own refuses a challenge of the default TTL.
    let message = challenge(ISSUED_AT + TTL);
    let lag = LONGEST_TTL - TTL;
    assert_eq!(check_and_sign(&message, ISSUED_AT - lag), Ok(()));
    assert_eq!(
        check_and_sign(&message, ISSUED_AT - lag - 1),
        Err(Refusal::ExpiresTooLate)
    );
}
