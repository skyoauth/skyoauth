//! A65: a recovery challenge's issue under the deployment's signature
//! algorithm policy (`docs/proposals/signature-algorithm-policy.md`,
//! section 5 and slice 2: "the local socket (issue and restore)"; the
//! service's `registry::recovery` module docs: the issue reads the policy
//! row `FOR SHARE` at the end of its step 1, and a refused replacement key
//! is `ChallengeError::AlgorithmRefused`, `invalid_request` on the socket,
//! with nothing written). [`super::a65`] covers the restore's recheck of
//! the recorded algorithm; this module covers the issue itself.
//!
//! **Tests of A65's `implemented` M1a stage.**
//!
//! The stage is [`super::a65`]'s: a fresh database whose first start
//! mirrored the default policy, the instance bootstrapped by an identity
//! string with the test recovery key, then a start that narrows the policy
//! (the startup mirror `mirror::sync_with_algorithms` as the runtime role,
//! [`restart`]; a narrowing needs no acknowledgement). The issue runs as
//! the runtime role, as the transport runs it: at library level
//! (`registry::issue_recovery_challenge` in a transaction of the test's)
//! and over the deployment-local socket (the service's `LocalTransport`
//! served on a Unix socket in a private directory, [`wire::Server`], fed
//! the `issue_challenge` request line of
//! `tests/conformance/fixtures/_wire/local_transport.v1.json`). "Nothing
//! written" is `security::ledger`: every table and the audit chain head.
//! The recorded algorithm of a control's challenge is read with read-only
//! SQL ([`challenge_algorithm`]).
//!
//! Not here: the WARN `signature_algorithm.refused` the issue logs (this
//! package captures no tracing output; `service/tests/registry_recovery.rs`
//! asserts it), and the built server's socket with the built operator
//! (`security::a65_served`).

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::persistence::{
    PgPool,
    registry::{
        self, ChallengeError, ChallengeIssue, DEFAULT_CHALLENGE_TTL, OPERATOR_RESTORATION,
        RecoveryChallenge,
    },
};

use super::{
    a65::{
        NEW_RECOVERY_SEED, NO_ED25519, NO_P256, at, challenge_algorithm, ed25519_spki, hex,
        p256_spki, recoverable, restart, restoration_plan, wire,
    },
    ledger::{assert_unchanged, ledger},
};

/// The reply of every refused request on the socket.
const INVALID_REQUEST: &[u8] = b"{\"error\":\"invalid_request\"}\n";

/// The trust anchor reference of every replacement here (the plan's).
const ANCHOR: &str = "deployment/operator-ca";

/// One case: the setting a start narrows to, the canonical text it
/// mirrors, the refused replacement key with its algorithm, and the
/// allowed one with its algorithm.
struct Case {
    setting: &'static str,
    canonical: &'static str,
    refused: (Vec<u8>, &'static str),
    allowed: (Vec<u8>, &'static str),
}

fn cases() -> [Case; 2] {
    [
        Case {
            setting: "p256=refused",
            canonical: NO_P256,
            refused: (p256_spki(), "p256"),
            allowed: (ed25519_spki(0x6a), "ed25519"),
        },
        Case {
            setting: "ed25519=refused",
            canonical: NO_ED25519,
            refused: (ed25519_spki(0x6b), "ed25519"),
            allowed: (p256_spki(), "p256"),
        },
    ]
}

/// The issue of the restoration challenge `id` of `instance_id` at
/// `epoch` for the replacement key `der`, in `transaction`, as the
/// transport's `issue_challenge` calls it.
async fn issue(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    instance_id: &str,
    (id, epoch): (&str, i64),
    der: &[u8],
) -> Result<RecoveryChallenge, ChallengeError> {
    let mut plan = restoration_plan(instance_id);
    plan.insert("recovery_key_epoch".into(), json!(epoch));
    let audit = format!("aud_{id}");
    registry::issue_recovery_challenge(
        transaction,
        &ChallengeIssue {
            operation_id: id,
            kind: OPERATOR_RESTORATION,
            plan: &plan,
            credential_public_key_der: der,
            ttl: DEFAULT_CHALLENGE_TTL,
            now: at(20),
            audit_event_id: &audit,
        },
    )
    .await
}

/// The socket's `issue_challenge` request line for the replacement key
/// `der`, rotating to the key of [`NEW_RECOVERY_SEED`].
fn issue_line(der: &[u8]) -> Vec<u8> {
    let new_key = SigningKey::from_bytes(&NEW_RECOVERY_SEED)
        .verifying_key()
        .to_bytes();
    format!(
        "{{\"op\":\"issue_challenge\",\"credential_spki\":\"{}\",\"trust_anchor_ref\":\"{ANCHOR}\",\
         \"new_recovery_key_algorithm\":\"ed25519\",\"new_recovery_public_key\":\"{}\"}}\n",
        hex(der),
        hex(&new_key)
    )
    .into_bytes()
}

/// The number of restoration challenges on the instance. Read-only SQL.
async fn challenges(executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM administrative_operation WHERE kind = $1")
        .bind(OPERATOR_RESTORATION)
        .fetch_one(executor)
        .await
        .unwrap()
}

/// A recoverable instance whose policy a start then narrowed to
/// `case.setting`, and a runtime pool.
async fn narrowed(case: &Case) -> (TestDb, PgPool, PgPool, String) {
    let (mut db, pool, instance_id) = recoverable().await;
    restart(&mut db, &pool, case.setting, case.canonical, 2, 5).await;
    let (_, runtime) = db.runtime_pool(2).await;
    (db, pool, runtime, instance_id)
}

/// With `p256` refused, and again with `ed25519` refused, a challenge
/// issued at library level for a replacement key of the refused algorithm
/// is `ChallengeError::AlgorithmRefused`: its savepoint rolls back, so the
/// caller's transaction stays usable, holds no challenge and commits
/// nothing, and nothing is written anywhere. The policy is read at the end
/// of step 1, so a plan that names another recovery key epoch is still
/// `NotIssuable` with the refused key. The control: the same issue with a
/// key of the other, allowed algorithm applies and records that algorithm.
#[tokio::test]
async fn a65_neg_a_challenge_issue_for_a_refused_replacement_key_is_algorithm_refused() {
    for case in cases() {
        let (db, pool, runtime, instance_id) = narrowed(&case).await;
        let before = ledger(&pool).await;
        let (refused, refused_algorithm) = (&case.refused.0, case.refused.1);
        let mut transaction = runtime.begin().await.unwrap();
        match issue(&mut transaction, &instance_id, ("op_refused", 1), refused).await {
            Err(ChallengeError::AlgorithmRefused) => {}
            other => panic!(
                "{refused_algorithm} under {}: expected AlgorithmRefused, got {other:?}",
                case.setting
            ),
        }
        // The savepoint rolled back: the transaction is usable and holds
        // no challenge.
        assert_eq!(challenges(&mut *transaction).await, 0);
        match issue(&mut transaction, &instance_id, ("op_epoch", 7), refused).await {
            Err(ChallengeError::NotIssuable) => {}
            other => panic!("another epoch: expected NotIssuable, got {other:?}"),
        }
        transaction.commit().await.unwrap();
        assert_unchanged(
            &format!("an issue of a refused {refused_algorithm} key"),
            &before,
            &ledger(&pool).await,
        );

        // The control: the allowed algorithm, under the same policy.
        let (allowed, allowed_algorithm) = (&case.allowed.0, case.allowed.1);
        let mut transaction = runtime.begin().await.unwrap();
        let issued = issue(&mut transaction, &instance_id, ("op_allowed", 1), allowed)
            .await
            .unwrap_or_else(|err| panic!("{allowed_algorithm} under {}: {err:?}", case.setting));
        transaction.commit().await.unwrap();
        assert_eq!(issued.operation_id, "op_allowed");
        assert_eq!(
            challenge_algorithm(&pool, "op_allowed").await.as_deref(),
            Some(allowed_algorithm)
        );
        assert_eq!(challenges(&pool).await, 1);
        db.drop([pool, runtime]).await;
    }
}

/// The same refusal over the deployment-local socket: with `p256`
/// refused, and again with `ed25519` refused, the `issue_challenge`
/// request for a replacement key of the refused algorithm is answered
/// `{"error":"invalid_request"}` (the proposal's "Local socket bootstrap
/// and `issue_challenge`" row: `invalid_request`, the v1 wire unchanged)
/// and writes nothing. The control, on the same socket and policy: the
/// request for a key of the allowed algorithm is answered with the issued
/// challenge (exactly the reply's four members), whose row records that
/// algorithm.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a65_neg_a_socket_issue_challenge_for_a_refused_replacement_key_is_an_invalid_request() {
    for case in cases() {
        let (db, pool, runtime, _) = narrowed(&case).await;
        let before = ledger(&pool).await;
        let server = wire::Server::start(&runtime, at(20)).await;
        assert_eq!(
            server.exchange(issue_line(&case.refused.0)).await,
            INVALID_REQUEST,
            "{} under {}",
            case.refused.1,
            case.setting
        );
        assert_unchanged(
            &format!("a socket issue of a refused {} key", case.refused.1),
            &before,
            &ledger(&pool).await,
        );

        // The control: the allowed algorithm, on the same socket.
        let reply = server.exchange(issue_line(&case.allowed.0)).await;
        server.stop().await;
        let reply: Value = serde_json::from_slice(
            reply
                .strip_suffix(b"\n")
                .unwrap_or_else(|| panic!("{reply:?}")),
        )
        .unwrap();
        let mut members: Vec<&str> = reply
            .as_object()
            .unwrap_or_else(|| panic!("{reply}"))
            .keys()
            .map(String::as_str)
            .collect();
        members.sort_unstable();
        assert_eq!(
            members,
            [
                "challenge",
                "expected_revision",
                "expires_at",
                "operation_id"
            ],
            "{reply}"
        );
        let id = reply["operation_id"].as_str().unwrap();
        assert_eq!(
            challenge_algorithm(&pool, id).await.as_deref(),
            Some(case.allowed.1)
        );
        assert_eq!(challenges(&pool).await, 1);
        db.drop([pool, runtime]).await;
    }
}
