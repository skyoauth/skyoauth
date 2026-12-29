//! The recovery challenge fixture of the format v2
//! `tests/conformance/fixtures/_recovery/challenge.v2.json` against the
//! service, so that the workstation's writer and reader of `C` and `M`
//! (`skyoauth_operator::recovery`, which `operator/tests/challenge_v2/`
//! checks against the same file) and the service's cannot drift apart;
//! and the kept `challenge.v1.json`, whose challenges the service no
//! longer issues or reads (docs/proposals/recovery-hybrid-key.md, section
//! 9, "Protected tests in PR 2").
//! They test the fixture file, not a scenario: no name here matches
//! `a\d\d_`, and no stage of `tests/conformance/scenarios.toml` lists them
//! (layout §3).
//!
//! - The constants: the prefix, the kind, the actor, the TTL bounds, the
//!   algorithms, the plan's member names and the request digest prefix are
//!   the service's public ones.
//! - `C` and `request_digest` of every vector are the service's
//!   [`DigestEnvelope`] over the vector's inputs (no database needed).
//! - `M` is what [`issue_recovery_challenge`] returns for each vector the
//!   service issues (an Ed25519 key to another, to a pair, and a pair to
//!   another) on a database bootstrapped with the vector's recovery key,
//!   and its `challenge_hash` and `request_digest` what the issue stored in
//!   the operation row; the downgrade and the unchanged key are not issued.
//! - Version 1: no vector's `M` is read by the service's reader of the
//!   format v2 (`Prefix`), and the op_1 vector's plan is issued as `M` of
//!   the format v2, not as the vector's `M`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::{
    operation::{DIGEST_PREFIX, DigestEnvelope},
    persistence::registry::{
        BootstrapRequest, CHALLENGE_PREFIX_V2, ChallengeError, ChallengeV2Error,
        DEFAULT_CHALLENGE_TTL, DEPLOYMENT_OPERATOR_ACTOR, ED25519_ALGORITHM, IssueChallenge,
        MAX_CHALLENGE_TTL, MIN_CHALLENGE_TTL, OPERATOR_RESTORATION, PAIR_ALGORITHM, PLAN_ADMIN_ID,
        PLAN_BINDING_ID, PLAN_CREDENTIAL_ID, PLAN_INSTANCE_ID, PLAN_NEW_RECOVERY_KEY_ALGORITHM,
        PLAN_NEW_RECOVERY_PUBLIC_KEY, PLAN_PUBLIC_IDENTITY, PLAN_RECOVERY_KEY_ALGORITHM,
        PLAN_RECOVERY_KEY_EPOCH, PLAN_RECOVERY_PUBLIC_KEY, PLAN_TRUST_ANCHOR_REF,
        RecoveryChallenge, bootstrap_instance, get_recovery_state, issue_recovery_challenge,
        parse_challenge_v2,
    },
};
use sqlx::{Postgres, Transaction};

/// The recovery key the instance is bootstrapped with for the version 1
/// vector: valid, and not the op_1 plan's new key (the key fixture's
/// `valid_all_0x11`).
const BOOTSTRAP_RECOVERY_KEY: [u8; 32] = [0x11; 32];

/// A public identity the bootstrap accepts (the identity fixture's Ed25519
/// case).
const PUBLIC_IDENTITY: &str =
    "spki-sha256:06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9";

/// The fixture of the format v2, the one the service issues.
fn fixture() -> Value {
    read_fixture(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/fixtures/_recovery/challenge.v2.json"
    ))
}

/// The kept fixture of the format v1.
fn fixture_v1() -> Value {
    read_fixture(&format!(
        "{}/conformance/fixtures/_recovery/challenge.v1.json",
        env!("CARGO_MANIFEST_DIR")
    ))
}

fn read_fixture(path: &str) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|err| panic!("{path}: {err}"));
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("{path}: {err}"))
}

fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name]
        .as_str()
        .unwrap_or_else(|| panic!("{name} is not a string in {value}"))
}

fn integer(value: &Value, name: &str) -> i64 {
    value[name]
        .as_i64()
        .unwrap_or_else(|| panic!("{name} is not an i64 in {value}"))
}

fn vectors(fixture: &Value) -> &[Value] {
    let vectors = fixture["vectors"].as_array().expect("vectors");
    assert!(!vectors.is_empty(), "no vectors");
    vectors
}

fn plan(vector: &Value) -> &Map<String, Value> {
    vector["plan"].as_object().expect("plan is an object")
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

/// The service's envelope of `vector`: the fixed actor and kind, no
/// tenant, and the vector's inputs.
fn envelope<'a>(vector: &'a Value, plan: &'a Map<String, Value>) -> DigestEnvelope<'a> {
    DigestEnvelope {
        id: text(vector, "id"),
        tenant_id: None,
        actor_id: DEPLOYMENT_OPERATOR_ACTOR,
        kind: OPERATOR_RESTORATION,
        expected_revision: integer(vector, "expected_revision"),
        expires_at_us: integer(vector, "expires_at"),
        plan,
    }
}

#[test]
fn challenge_fixture_constants_are_the_services() {
    let fixture = fixture();
    assert_eq!(fixture["fixture_version"], 2);
    assert_eq!(fixture["kind"], "recovery_challenge");
    assert_eq!(text(&fixture, "prefix").as_bytes(), CHALLENGE_PREFIX_V2);
    assert_eq!(
        fixture["algorithms"],
        serde_json::json!([ED25519_ALGORITHM, PAIR_ALGORITHM])
    );
    assert_eq!(fixture["actor_id"], DEPLOYMENT_OPERATOR_ACTOR);
    assert_eq!(fixture["challenge_kind"], OPERATOR_RESTORATION);
    assert_eq!(
        text(&fixture, "request_digest_prefix").as_bytes(),
        DIGEST_PREFIX
    );
    // The challenge lifetime is not in the v2 file; it is unchanged since
    // v1, whose file holds it.
    let ttl = &fixture_v1()["ttl_seconds"];
    assert_eq!(ttl["min"], MIN_CHALLENGE_TTL.as_secs());
    assert_eq!(ttl["default"], DEFAULT_CHALLENGE_TTL.as_secs());
    assert_eq!(ttl["max"], MAX_CHALLENGE_TTL.as_secs());
    for ttl in [MIN_CHALLENGE_TTL, DEFAULT_CHALLENGE_TTL, MAX_CHALLENGE_TTL] {
        assert_eq!(ttl.subsec_nanos(), 0, "whole seconds");
    }
    let mut members = [
        PLAN_INSTANCE_ID,
        PLAN_RECOVERY_KEY_EPOCH,
        PLAN_ADMIN_ID,
        PLAN_CREDENTIAL_ID,
        PLAN_BINDING_ID,
        PLAN_PUBLIC_IDENTITY,
        PLAN_TRUST_ANCHOR_REF,
        PLAN_RECOVERY_KEY_ALGORITHM,
        PLAN_RECOVERY_PUBLIC_KEY,
        PLAN_NEW_RECOVERY_KEY_ALGORITHM,
        PLAN_NEW_RECOVERY_PUBLIC_KEY,
    ];
    members.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    assert_eq!(fixture["plan_members"], serde_json::json!(members));
}

#[test]
fn challenge_fixture_canonical_json_is_the_services() {
    let fixture = fixture();
    for vector in vectors(&fixture) {
        let name = text(vector, "case");
        let plan = plan(vector);
        let envelope = envelope(vector, plan);
        let canonical = envelope.canonical_json().unwrap();
        assert_eq!(canonical, text(vector, "canonical"), "{name}");
        assert_eq!(
            envelope.digest().unwrap().as_bytes().to_vec(),
            unhex(text(vector, "request_digest")),
            "{name}"
        );
    }
}

/// The vector `name` of `fixture`.
fn vector<'a>(fixture: &'a Value, name: &str) -> &'a Value {
    vectors(fixture)
        .iter()
        .find(|vector| vector["case"] == name)
        .unwrap_or_else(|| panic!("no vector {name}"))
}

/// The time `vector` is issued at: its expiry less the default TTL.
fn issued_at(vector: &Value) -> SystemTime {
    let expires_at =
        UNIX_EPOCH + Duration::from_micros(u64::try_from(integer(vector, "expires_at")).unwrap());
    expires_at - DEFAULT_CHALLENGE_TTL
}

/// Bootstraps the instance of `vector`'s plan in `transaction` with the
/// recovery key `recovery_public_key` (its algorithm inferred from its
/// length, as the test-support request does), and checks that the state is
/// the one the vector is bound to: its instance, epoch and revision.
async fn bootstrap(
    transaction: &mut Transaction<'_, Postgres>,
    vector: &Value,
    recovery_public_key: &[u8],
) {
    bootstrap_instance(
        transaction,
        &BootstrapRequest {
            instance_id: text(&vector["plan"], PLAN_INSTANCE_ID),
            admin_id: "adm_fixture",
            credential_id: "crd_fixture",
            public_identity: PUBLIC_IDENTITY,
            trust_anchor_ref: "deployment/operator-ca",
            binding_id: "rb_fixture",
            recovery_public_key,
            audit_event_id: "aud_fixture_bootstrap",
            now: issued_at(vector),
        },
    )
    .await
    .unwrap();
    let state = get_recovery_state(&mut **transaction)
        .await
        .unwrap()
        .expect("a recovery state");
    assert_eq!(
        (
            &state.instance_id[..],
            state.recovery_key_epoch,
            state.revision
        ),
        (
            text(&vector["plan"], PLAN_INSTANCE_ID),
            integer(&vector["plan"], PLAN_RECOVERY_KEY_EPOCH),
            integer(vector, "expected_revision")
        )
    );
}

/// The issue of `vector`'s challenge in `transaction`, its plan as given.
async fn issue(
    transaction: &mut Transaction<'_, Postgres>,
    vector: &Value,
) -> Result<RecoveryChallenge, ChallengeError> {
    issue_recovery_challenge(
        transaction,
        &IssueChallenge {
            operation_id: text(vector, "id"),
            kind: OPERATOR_RESTORATION,
            immutable_plan: plan(vector),
            ttl: DEFAULT_CHALLENGE_TTL,
            now: issued_at(vector),
            audit_event_id: "aud_fixture_issue",
        },
    )
    .await
}

/// Each vector of the format v2 that the service issues is issued as
/// exactly its `M`, on a database bootstrapped with its recovery key, and
/// the operation row holds its `request_digest` and `challenge_hash`. The
/// downgrade (a pair to an Ed25519 key) and the unchanged key, which both
/// readers read, are refused by the issue.
#[tokio::test]
async fn challenge_fixture_message_through_issue_recovery_challenge() {
    let fixture = fixture();
    let prefix = text(&fixture, "prefix").as_bytes();
    let db = TestDb::create().await;
    let pool = db.pool().await;
    for name in ["ed25519_to_ed25519", "ed25519_to_pair", "pair_to_pair"] {
        let vector = vector(&fixture, name);
        let mut transaction = pool.begin().await.unwrap();
        bootstrap(
            &mut transaction,
            vector,
            &unhex(text(&vector["plan"], PLAN_RECOVERY_PUBLIC_KEY)),
        )
        .await;
        let issued = issue(&mut transaction, vector).await.unwrap();
        assert_eq!(issued.operation_id, text(vector, "id"), "{name}");
        assert_eq!(
            issued.expires_at,
            issued_at(vector) + DEFAULT_CHALLENGE_TTL,
            "{name}"
        );
        assert_eq!(
            issued.expected_revision,
            integer(vector, "expected_revision"),
            "{name}"
        );
        assert_eq!(
            issued.challenge,
            [prefix, text(vector, "canonical").as_bytes()].concat(),
            "{name}"
        );
        let (request_digest, challenge_hash): (Vec<u8>, Option<Vec<u8>>) = sqlx::query_as(
            "SELECT request_digest, challenge_hash FROM administrative_operation WHERE id = $1",
        )
        .bind(text(vector, "id"))
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
        assert_eq!(
            request_digest,
            unhex(text(vector, "request_digest")),
            "{name}"
        );
        assert_eq!(
            challenge_hash,
            Some(unhex(text(vector, "challenge_hash"))),
            "{name}"
        );
        transaction.rollback().await.unwrap();
    }
    for (name, refused) in [
        ("pair_to_ed25519", "RecoveryKeyAlgorithm"),
        ("unchanged_key", "NotIssuable"),
    ] {
        let vector = vector(&fixture, name);
        let mut transaction = pool.begin().await.unwrap();
        bootstrap(
            &mut transaction,
            vector,
            &unhex(text(&vector["plan"], PLAN_RECOVERY_PUBLIC_KEY)),
        )
        .await;
        let outcome = issue(&mut transaction, vector).await;
        assert_eq!(format!("{outcome:?}"), format!("Err({refused})"), "{name}");
        transaction.rollback().await.unwrap();
    }
    db.drop([pool]).await;
}

/// The kept format v1 after the cutover: the service's reader of the
/// format v2 refuses every vector's `M` at its prefix, and the issue of
/// the op_1 vector's plan (its eight members) on a database in its state
/// gives `M` of the format v2 over the plan the issue completes with the
/// state's key and both algorithms, not the vector's `M`.
#[tokio::test]
async fn challenge_fixture_v1_is_neither_issued_nor_read() {
    let v1 = fixture_v1();
    assert_eq!(v1["fixture_version"], 1);
    for vector in vectors(&v1) {
        assert!(
            matches!(
                parse_challenge_v2(&unhex(text(vector, "message_hex"))),
                Err(ChallengeV2Error::Prefix)
            ),
            "{}",
            text(vector, "case")
        );
    }
    let vector = vector(&v1, "op_1");
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let mut transaction = pool.begin().await.unwrap();
    bootstrap(&mut transaction, vector, &BOOTSTRAP_RECOVERY_KEY).await;
    let issued = issue(&mut transaction, vector).await.unwrap();
    assert_ne!(issued.challenge, unhex(text(vector, "message_hex")));
    let read = parse_challenge_v2(&issued.challenge).unwrap();
    let mut plan = plan(vector).clone();
    for (name, value) in [
        (PLAN_RECOVERY_KEY_ALGORITHM, ED25519_ALGORITHM.to_owned()),
        (
            PLAN_RECOVERY_PUBLIC_KEY,
            BOOTSTRAP_RECOVERY_KEY
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        ),
        (
            PLAN_NEW_RECOVERY_KEY_ALGORITHM,
            ED25519_ALGORITHM.to_owned(),
        ),
    ] {
        plan.insert(name.to_owned(), Value::String(value));
    }
    let canonical = envelope(vector, &plan).canonical_json().unwrap();
    assert_eq!(
        issued.challenge,
        [CHALLENGE_PREFIX_V2, canonical.as_bytes()].concat()
    );
    assert_eq!(read.operation_id(), text(vector, "id"));
    transaction.rollback().await.unwrap();
    db.drop([pool]).await;
}
