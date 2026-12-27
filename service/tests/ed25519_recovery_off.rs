//! The `ed25519-recovery` switch off (`docs/proposals/recovery-hybrid-key.md`,
//! section 6, "The Ed25519 switch" and "Feature unification", and section
//! 8): no Ed25519 recovery key is enrolled at bootstrap, put in a challenge
//! or replaced by one, while a pair is, and an Ed25519 mTLS credential is
//! still enrolled.
//!
//! A build of its own: `cargo test -p skyoauth-service --no-default-features
//! --features test-support --test ed25519_recovery_off` (the service's
//! dev-dependency on itself does not turn the default features back on).
//! In the ordinary test build, where the switch is on, this target is
//! empty. Its first test asserts the configuration the build resolved, so a
//! stray entry that turns the switch back on fails here instead of passing
//! vacuously.
//!
//! The database test needs `SKYOAUTH_IT_DATABASE_URL` (see
//! `common/mod.rs`) and creates and drops its own database. No test name
//! here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`.

#![cfg(not(feature = "ed25519-recovery"))]

mod common;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::{
    agreement::{self, ECDH_P384},
    signature::{KeyPair as _, ML_DSA_87_SIGNING, PqdsaKeyPair},
};
use common::TestDb;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use skyoauth_service::persistence::{
    self, PgPool,
    registry::{
        self, BootstrapError, ChallengeError, DEFAULT_CHALLENGE_TTL, InstanceBootstrap,
        IssueChallenge, JsonObject, OPERATOR_RESTORATION, RecoveryKeyAlgorithm, RegistryError,
        bootstrap_instance, get_recovery_state, issue_recovery_challenge,
    },
};

const INSTANCE: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
/// The refusal of a recovery key that is not a valid key of the algorithm
/// named, an `ed25519` key in this build among them.
const KEY_REFUSED: &str = "recovery public key is not a valid key of its algorithm";
/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo`.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn at(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0 + micros)
}

/// The Ed25519 public key of the seed `[byte; 32]`, a test key.
fn ed25519_key(byte: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[byte; 32])
        .verifying_key()
        .to_bytes()
}

/// The public encoding (section 2) of the test pair of the ML-DSA-87 seed
/// `[seed; 32]` and the P-384 scalar `[scalar; 48]`, made with the
/// provider.
fn pair_key(seed: u8, scalar: u8) -> Vec<u8> {
    let mldsa = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &[seed; 32]).unwrap();
    let point = agreement::PrivateKey::from_private_key(&ECDH_P384, &[scalar; 48])
        .unwrap()
        .compute_public_key()
        .unwrap();
    [
        &[0x01, 0x01, 0x0a, 0x20][..],
        mldsa.public_key().as_ref(),
        &[0x00, 0x61],
        point.as_ref(),
    ]
    .concat()
}

/// A bootstrap with an Ed25519 mTLS credential `spki` and the recovery key
/// `key` of `algorithm`.
fn bootstrap<'a>(
    spki: &'a [u8],
    algorithm: RecoveryKeyAlgorithm,
    key: &'a [u8],
) -> InstanceBootstrap<'a> {
    InstanceBootstrap {
        instance_id: INSTANCE,
        admin_id: "adm_first",
        credential_id: "crd_first",
        credential_public_key_der: spki,
        trust_anchor_ref: "deployment/operator-ca",
        binding_id: "rb_first",
        recovery_key_algorithm: algorithm,
        recovery_public_key: key,
        audit_event_id: "aud_bootstrap",
        now: at(0),
    }
}

/// The plan of a challenge for `epoch` that names the new key `key` of
/// `algorithm`.
fn plan(epoch: i64, algorithm: &str, key: &[u8]) -> JsonObject {
    let key: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
    match json!({
        "instance_id": INSTANCE,
        "recovery_key_epoch": epoch,
        "admin_id": "adm_new",
        "credential_id": "crd_new",
        "binding_id": "rb_new",
        "public_identity": "spki-sha256:new",
        "trust_anchor_ref": "deployment/operator-ca",
        "new_recovery_key_algorithm": algorithm,
        "new_recovery_public_key": key,
    }) {
        Value::Object(plan) => plan,
        _ => unreachable!(),
    }
}

/// Issues the challenge `op_1` with `plan` in a transaction of its own,
/// committed on `Ok`.
async fn issue(pool: &PgPool, plan: &JsonObject) -> Result<(), ChallengeError> {
    let mut transaction = pool.begin().await.unwrap();
    let issued = issue_recovery_challenge(
        &mut transaction,
        &IssueChallenge {
            operation_id: "op_1",
            kind: OPERATOR_RESTORATION,
            immutable_plan: plan,
            ttl: DEFAULT_CHALLENGE_TTL,
            now: at(1_000_000),
            audit_event_id: "aud_issue_1",
        },
    )
    .await;
    if issued.is_ok() {
        transaction.commit().await.unwrap();
    } else {
        transaction.rollback().await.unwrap();
    }
    issued.map(|_| ())
}

/// The build resolved the switch off: asserted first, so that a stray
/// feature entry fails this target instead of passing it vacuously.
#[test]
fn the_ed25519_switch_is_off_in_this_build() {
    assert!(!registry::ED25519_RECOVERY_ENABLED);
}

/// Bootstrap refuses an Ed25519 recovery key before any statement and
/// enrolls a pair with an Ed25519 mTLS credential; an issue refuses an
/// Ed25519 replacement (`RecoveryKeyAlgorithm`) and issues a pair; an
/// Ed25519 recovery key written by other means signs no challenge
/// (`RecoveryKeyAlgorithm`, even for a pair replacement).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn only_a_pair_is_enrolled_and_an_ed25519_credential_still_is() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    let spki = [&ED25519_SPKI_PREFIX[..], &ed25519_key(0x41)].concat();
    let pair = pair_key(0x61, 0x71);

    let mut transaction = pool.begin().await.unwrap();
    match bootstrap_instance(
        &mut transaction,
        &bootstrap(&spki, RecoveryKeyAlgorithm::Ed25519, &ed25519_key(0x51)),
    )
    .await
    {
        Err(BootstrapError::Store(RegistryError::Other(sqlx::Error::Encode(err)))) => {
            assert_eq!(err.to_string(), KEY_REFUSED);
        }
        other => panic!("expected the key refusal: {other:?}"),
    }
    transaction.rollback().await.unwrap();
    assert!(get_recovery_state(&pool).await.unwrap().is_none());

    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &bootstrap(&spki, RecoveryKeyAlgorithm::MlDsa87P384, &pair),
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    let state = get_recovery_state(&pool).await.unwrap().unwrap();
    assert_eq!(
        (
            state.recovery_key_algorithm.as_str(),
            &state.recovery_public_key[..]
        ),
        ("mldsa87+p384", &pair[..])
    );
    let algorithm: String =
        sqlx::query_scalar("SELECT key_algorithm FROM admin_credential WHERE id = 'crd_first'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(algorithm, "ed25519");

    assert!(matches!(
        issue(&pool, &plan(1, "ed25519", &ed25519_key(0x52))).await,
        Err(ChallengeError::RecoveryKeyAlgorithm)
    ));
    issue(&pool, &plan(1, "mldsa87+p384", &pair_key(0x62, 0x72)))
        .await
        .unwrap();

    // An Ed25519 key that only other means could have written.
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO recovery_key_history (epoch, recovery_key_algorithm, recovery_public_key) \
         VALUES (2, 'ed25519', $1)",
    )
    .bind(&ed25519_key(0x53)[..])
    .execute(&mut *transaction)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE recovery_state SET recovery_key_algorithm = 'ed25519', \
         recovery_public_key = $1, recovery_key_epoch = 2, revision = revision + 1",
    )
    .bind(&ed25519_key(0x53)[..])
    .execute(&mut *transaction)
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    assert!(matches!(
        issue(&pool, &plan(2, "mldsa87+p384", &pair_key(0x63, 0x73))).await,
        Err(ChallengeError::RecoveryKeyAlgorithm)
    ));
    db.drop([pool]).await;
}
