//! A32 over the real local socket: a closed bootstrap and a consumed
//! recovery, served by the service's deployment-local transport
//! ([`LocalTransport`](skyoauth_service::local_transport::LocalTransport))
//! on a Unix socket in a private directory, on a database
//! (`security::local_fixture`), and driven by the workstation's own client,
//! `skyoauth_operator::local::LocalClient`, as a real caller drives it.
//!
//! **A32 partial: the served bootstrap and recovery over the socket only;
//! A32 M1a stays planned (scope "full row").** These tests are registered
//! on A32's planned M1a stage, so they are no evidence for it: the reporter
//! lists their results as not counted, and they are no claim. They extend
//! the registry-level tests of `security::a32` to the transport that serves
//! those registry calls, and assert only what crosses the socket: the reply
//! or the refusal's code of the closed set (`conflict`, `not_restorable`,
//! `invalid_request`), never the registry's error behind it, which the wire
//! does not carry (`AlreadyClosed` and `InstanceIdMismatch` are both
//! `conflict`; every reason a restore is refused is `not_restorable`). What
//! a refusal leaves is read with the shared ledger (`security::ledger`):
//! every table of the schema and the audit chain head, unchanged. The rows
//! a success wrote are read through the registry's getters and
//! `authorize_operator`, as `security::a32` reads them. Nothing here needs
//! the `skyoauth-operator` binary (`SKYOAUTH_OPERATOR_BIN`): the client is
//! the library's.
//!
//! The transport generates every ID but the instance's and takes its time
//! from a fixed clock; a bootstrap request names the instance, the first
//! operator's DER `SubjectPublicKeyInfo`, its trust anchor and the recovery
//! public key, so a request over the socket cannot reuse an admin ID: the
//! reuse it can attempt is of the operator key. Operator keys are Ed25519
//! keys of fixed seeds ([`spki`]), recovery keys likewise
//! ([`recovery_seed`]); a challenge is checked and signed by the
//! workstation's library ([`check_challenge`], [`sign_challenge`] with a
//! [`SoftwareSigner`]), as the operator would, but for a signature by the
//! key a plan rotates to, which that signer refuses to make; that one is
//! pure Ed25519 over `M` with the key itself ([`raw_signed`]).
//!
//! - A second bootstrap is `conflict` and writes nothing: the same request,
//!   one with new keys and a new instance ID, one that reuses the first
//!   operator key, and one of the first instance ID with new keys, with the
//!   operator as enrolled and after its identity is disabled, its
//!   credential revoked and its binding disabled (one after another,
//!   through `registry::test_support`), and again through a new transport
//!   on a fresh pool; `status` reports the closed state each time
//!   (`a32_neg_a_second_bootstrap_over_the_socket_is_conflict_and_writes_nothing`).
//! - Of 8 bootstraps with distinct operator and recovery keys (in 2 databases
//!   with distinct instance IDs, in the third with one instance ID), each on
//!   its own connection of one
//!   transport and released together by a barrier, exactly one bootstraps
//!   and 7 are `conflict`; the rows are the winner's and the audit chain is
//!   intact at 1, in 3 fresh databases
//!   (`a32_neg_concurrent_bootstraps_over_the_socket_have_one_winner`).
//! - After a restore, the same signed response, the same challenge signed
//!   by the rotated key, a challenge of the old epoch signed by either key,
//!   and the response another instance's challenge got (same operation ID,
//!   same recovery key) are `not_restorable` at the restore and the preview
//!   and write nothing; the last is refused before the restore too, which
//!   then succeeds. The replacement authorizes, the revoked bootstrap
//!   credential authorizes no role
//!   (`a32_neg_a_replayed_restore_over_the_socket_is_not_restorable_and_writes_nothing`).
//! - A bootstrap of a wrong shape (an instance ID that is not a lowercase
//!   hyphenated UUIDv7, a credential that is a malformed Ed25519 SPKI (empty,
//!   truncated, with a trailing byte, or the raw key without its header; the
//!   transport takes other key kinds, a P-256 key among them), a
//!   trust anchor reference that is empty, over-long or holds a space or a
//!   control character, a recovery key that is not 32 bytes) is
//!   `invalid_request` and writes nothing on an empty database, and a valid
//!   bootstrap then succeeds
//!   (`a32_neg_the_socket_takes_no_bootstrap_of_a_wrong_shape_and_writes_nothing`).
//!   A recovery key of the wrong length cannot be held by the client's
//!   typed request, so those go as the client's own request line with the
//!   key's hexadecimal replaced, and the reply is read with its parser.
//!
//! **Missing, so not a claim.** As for `security::a32`: the service
//! binary's bootstrap command and recovery subcommand (T13.3, T13.4), a
//! restart of the service, the forged IdP admin, the offline workstation
//! legs (A64) and the full chain (A48). A mutation of the registry's
//! closure check or of its replay guard alone is not visible here, by
//! design: the registry's second line (the closing keys of its step 2
//! insert, a challenge's binding to the rotated epoch) refuses with the
//! same wire code. `security::a32` tells those reasons apart.

use std::{
    io::{self, Read as _, Write as _},
    net::Shutdown,
    os::unix::net::UnixStream,
    sync::{Barrier, Mutex},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::security::{
    ledger::{Ledger, assert_unchanged, changed_tables, ledger},
    local_fixture::{Server, T0, TestClock, call},
};
use ed25519_dalek::{Signer as _, SigningKey};
use skyoauth_operator::{
    identity::public_identity_of_spki,
    local::{
        BootstrapRequest, BootstrapVerdict, Bootstrapped, CallError, Connector, ErrorCode,
        IssueChallengeRequest, LocalClient, Op, ResponseRequest, RestoreVerdict, StatusRequest,
        Timeouts, parse_reply,
    },
    recovery::{
        Challenge, Expectations, RecoveryPublicKey, RecoverySigner as _, SoftwareSigner,
        check_challenge, sign_challenge,
    },
};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::persistence::{
    PgPool,
    registry::{
        self, AdminCredential, AdminIdentity, AdminRole, AdminRoleBinding, AdminRoleBindingChanges,
        AuthorizedOperator, OperatorRequest, OperatorScope,
    },
};

/// The instance of the first bootstrap, a lowercase hyphenated UUIDv7.
const INSTANCE: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
/// Another instance, bootstrapped on a database of its own.
const OTHER_INSTANCE: &str = "019a9f3c-5b2e-7c41-9d8e-00000000ffff";
/// The seed of the first bootstrap's recovery key, a test key.
const SEED: [u8; 32] = [0x51; 32];
/// The seed of the key a restore rotates to.
const NEW_SEED: [u8; 32] = [0x52; 32];
const ANCHOR: &str = "deployment/operator-ca";
/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo`.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
/// Every role: a revoked key authorizes none of them.
const ROLES: [AdminRole; 5] = [
    AdminRole::SecurityAdmin,
    AdminRole::TrustAdmin,
    AdminRole::ClientAdmin,
    AdminRole::ProviderAdmin,
    AdminRole::Auditor,
];
/// The read and write timeouts of a raw exchange.
const RAW_WAIT: Duration = Duration::from_secs(30);

/// The transport's time, fixed.
fn now() -> SystemTime {
    UNIX_EPOCH + T0
}

/// The DER `SubjectPublicKeyInfo` of the operator key numbered `n`: the
/// Ed25519 public key of the seed of 32 bytes `n`, a valid point.
fn spki(n: u8) -> Vec<u8> {
    let mut der = ED25519_SPKI_PREFIX.to_vec();
    der.extend_from_slice(SigningKey::from_bytes(&[n; 32]).verifying_key().as_bytes());
    der
}

/// The canonical public identity of operator key `n`, as the registry
/// derives it from the DER key.
fn identity(n: u8) -> String {
    public_identity_of_spki(&spki(n)).unwrap()
}

/// The seed of recovery key number `n`: 31 bytes `0xa3` and `n`, so it is
/// none of [`SEED`], [`NEW_SEED`] and the operator seeds.
fn recovery_seed(n: u8) -> [u8; 32] {
    let mut seed = [0xa3; 32];
    seed[31] = n;
    seed
}

/// The recovery public key of `seed`, as the workstation's signer reports
/// it.
fn recovery_key(seed: [u8; 32]) -> RecoveryPublicKey {
    let mut seed = seed;
    SoftwareSigner::from_seed(&mut seed).unwrap().public_key()
}

/// Instance ID number `n`, a lowercase hyphenated UUIDv7.
fn instance(n: u8) -> String {
    format!("019a9f3c-5b2e-7c41-9d8e-{n:012x}")
}

/// The first bootstrap: operator key 1, the recovery key of [`SEED`].
fn first_request() -> BootstrapRequest {
    BootstrapRequest {
        instance_id: INSTANCE.into(),
        credential_spki: spki(1),
        trust_anchor_ref: ANCHOR.into(),
        recovery_public_key: recovery_key(SEED),
    }
}

/// Bootstrap number `n` for `instance_id`: operator key `n`, recovery key
/// `n`.
fn request(n: u8, instance_id: &str) -> BootstrapRequest {
    BootstrapRequest {
        instance_id: instance_id.into(),
        credential_spki: spki(n),
        trust_anchor_ref: ANCHOR.into(),
        recovery_public_key: recovery_key(recovery_seed(n)),
    }
}

/// `result` is the refusal `code`, matched as the client types it.
#[track_caller]
fn assert_refused<T: std::fmt::Debug>(result: &Result<T, CallError>, code: ErrorCode, what: &str) {
    assert!(
        matches!(result, Err(CallError::Refused(found)) if *found == code),
        "{what}: expected {}: {result:?}",
        code.as_str()
    );
}

/// The row count of `table` in `ledger`.
fn rows(ledger: &Ledger, table: &str) -> i64 {
    ledger
        .tables
        .iter()
        .find(|(name, _, _)| name == table)
        .unwrap_or_else(|| panic!("no table {table}"))
        .1
}

async fn authorize(
    pool: &PgPool,
    public_identity: &str,
    role: AdminRole,
) -> Option<AuthorizedOperator> {
    registry::authorize_operator(
        pool,
        &OperatorRequest {
            public_identity,
            scope: OperatorScope::Instance,
            role,
        },
    )
    .await
    .unwrap()
}

/// The three rows of a bootstrapped operator, as the registry's getters
/// read them.
#[derive(Debug, PartialEq, Eq)]
struct Operator {
    identity: AdminIdentity,
    credential: AdminCredential,
    binding: AdminRoleBinding,
}

impl Operator {
    async fn read(pool: &PgPool, ids: &Bootstrapped) -> Self {
        Self {
            identity: registry::get_admin_identity(pool, &ids.admin_id)
                .await
                .unwrap(),
            credential: registry::get_admin_credential(pool, &ids.credential_id)
                .await
                .unwrap(),
            binding: registry::get_admin_role_binding(pool, &ids.binding_id)
                .await
                .unwrap(),
        }
    }
}

/// `ids` is the bootstrap of operator key `n` and recovery key `key` for
/// `instance_id`, and the database holds its rows and no others: the
/// operator as enrolled (an enabled instance `security_admin`, authorized
/// with exactly those IDs), the policy row and the recovery state of that
/// instance (closed, epoch 1, that key), one row in each table bootstrap
/// writes, no administrative operation, and the audit chain intact at 1.
/// `empty` is the ledger of the database before the bootstrap: of every
/// table of the schema, exactly those six and the audit chain's head table
/// differ from it, so a write to any other table is found too.
async fn assert_only_bootstrap(
    pool: &PgPool,
    empty: &Ledger,
    ids: &Bootstrapped,
    n: u8,
    instance_id: &str,
    key: &RecoveryPublicKey,
) {
    assert_eq!(
        (&ids.instance_id[..], ids.recovery_key_epoch),
        (instance_id, 1)
    );
    assert_eq!(
        Operator::read(pool, ids).await,
        Operator {
            identity: AdminIdentity {
                id: ids.admin_id.clone(),
                status: registry::Status::Enabled,
                created_at: now(),
            },
            credential: AdminCredential {
                id: ids.credential_id.clone(),
                admin_id: ids.admin_id.clone(),
                public_identity: identity(n),
                trust_anchor_ref: ANCHOR.into(),
                status: registry::Status::Enabled,
                revoked_at: None,
            },
            binding: AdminRoleBinding {
                id: ids.binding_id.clone(),
                admin_id: ids.admin_id.clone(),
                role: AdminRole::SecurityAdmin,
                tenant_id: None,
                status: registry::Status::Enabled,
                revision: 1,
            },
        }
    );
    assert_eq!(
        authorize(pool, &identity(n), AdminRole::SecurityAdmin).await,
        Some(AuthorizedOperator {
            admin_id: ids.admin_id.clone(),
            credential_id: ids.credential_id.clone(),
            binding_id: ids.binding_id.clone(),
            role: AdminRole::SecurityAdmin,
        })
    );
    let state = registry::get_recovery_state(pool).await.unwrap().unwrap();
    assert_eq!(
        (
            &state.instance_id[..],
            &state.recovery_public_key[..],
            state.bootstrap_closed,
            state.recovery_key_epoch
        ),
        (instance_id, &key.as_bytes()[..], true, 1)
    );
    assert_eq!(
        registry::get_instance_security_policy(pool)
            .await
            .unwrap()
            .instance_id,
        instance_id
    );
    let written = ledger(pool).await;
    for table in [
        "instance_security_policy",
        "recovery_state",
        "admin_identity",
        "admin_credential",
        "admin_role_binding",
        "audit_event",
    ] {
        assert_eq!(rows(&written, table), 1, "{table}");
    }
    assert_eq!(rows(&written, "administrative_operation"), 0);
    assert_eq!(written.head, 1);
    let mut changed = changed_tables(empty, &written);
    changed.sort();
    assert_eq!(
        changed,
        [
            "admin_credential",
            "admin_identity",
            "admin_role_binding",
            "audit_chain_head",
            "audit_event",
            "instance_security_policy",
            "recovery_state",
        ]
    );
}

/// One change to the bootstrapped operator, through
/// `registry::test_support`; `Enrolled` changes nothing.
#[derive(Debug, Clone, Copy)]
enum Lever {
    Enrolled,
    DisableIdentity,
    RevokeCredential,
    DisableBinding,
}

impl Lever {
    async fn pull(self, pool: &PgPool, operator: &mut Operator) {
        match self {
            Lever::Enrolled => {}
            Lever::DisableIdentity => {
                operator.identity =
                    registry::test_support::disable_admin_identity(pool, &operator.identity.id)
                        .await
                        .unwrap();
                assert_eq!(operator.identity.status, registry::Status::Disabled);
            }
            Lever::RevokeCredential => {
                operator.credential = registry::test_support::revoke_admin_credential(
                    pool,
                    &operator.credential.id,
                    now(),
                )
                .await
                .unwrap();
                assert_eq!(
                    (operator.credential.status, operator.credential.revoked_at),
                    (registry::Status::Disabled, Some(now()))
                );
            }
            Lever::DisableBinding => {
                operator.binding = registry::test_support::update_admin_role_binding(
                    pool,
                    &operator.binding.id,
                    operator.binding.revision,
                    &AdminRoleBindingChanges {
                        status: registry::Status::Disabled,
                    },
                )
                .await
                .unwrap();
                assert_eq!(
                    (operator.binding.status, operator.binding.revision),
                    (registry::Status::Disabled, 2)
                );
            }
        }
    }
}

/// Valid bootstraps against the closed bootstrap of `first`: the same
/// request, one with new keys and a new instance ID, one that reuses the
/// first operator key (with a new instance ID and recovery key), and one
/// of the first instance ID with new keys. `step` keeps each call's new
/// keys apart.
fn attempts(first: &BootstrapRequest, step: u8) -> Vec<(&'static str, BootstrapRequest)> {
    let n = 10 + 4 * step;
    vec![
        ("the same request", first.clone()),
        ("new keys and a new instance ID", request(n, &instance(n))),
        (
            "the first operator key",
            BootstrapRequest {
                credential_spki: first.credential_spki.clone(),
                ..request(n + 1, &instance(n + 1))
            },
        ),
        (
            "the first instance ID with new keys",
            request(n + 2, &first.instance_id),
        ),
    ]
}

/// Every attempt of [`attempts`] over the socket is `conflict` and leaves
/// the ledger as it was; `status` (which writes nothing either) still
/// reports the closed state of `first`: its instance, epoch 1 and recovery
/// key, the reconcile of `first` [`BootstrapVerdict::Matches`] with its
/// credential `enabled` as the registry holds it, and that of every other
/// attempt [`BootstrapVerdict::DoesNotMatch`], never a bootstrap still
/// open.
async fn assert_stays_closed(
    pool: &PgPool,
    client: &LocalClient,
    first: &BootstrapRequest,
    ids: &Bootstrapped,
    enabled: bool,
    step: u8,
) {
    let before = ledger(pool).await;
    for (what, attempt) in attempts(first, step) {
        let what = format!("step {step}: {what}");
        assert_refused(
            &call(|| client.bootstrap(&attempt)),
            ErrorCode::Conflict,
            &what,
        );
        assert_unchanged(&what, &before, &ledger(pool).await);
    }
    let status = call(|| client.status(&StatusRequest::reconciling_bootstrap(first))).unwrap();
    assert_eq!(status.instance_id.as_deref(), Some(INSTANCE), "step {step}");
    assert_eq!(status.recovery_key_epoch, Some(1), "step {step}");
    assert_eq!(
        status.recovery_public_key.as_deref(),
        Some(&recovery_key(SEED).as_bytes()[..]),
        "step {step}"
    );
    assert_eq!(
        (
            status.enrolled_admin_id.as_deref(),
            status.enrolled_credential_id.as_deref()
        ),
        (Some(&ids.admin_id[..]), Some(&ids.credential_id[..])),
        "step {step}"
    );
    assert_eq!(
        BootstrapVerdict::of(first, &status),
        BootstrapVerdict::Matches { enabled },
        "step {step}"
    );
    for (what, attempt) in attempts(first, step).into_iter().skip(1) {
        let status =
            call(|| client.status(&StatusRequest::reconciling_bootstrap(&attempt))).unwrap();
        assert_eq!(
            BootstrapVerdict::of(&attempt, &status),
            BootstrapVerdict::DoesNotMatch,
            "step {step}: {what}"
        );
    }
    assert_unchanged(
        &format!("step {step}: status"),
        &before,
        &ledger(pool).await,
    );
}

/// A bootstrap over the socket closes it: with the operator as enrolled,
/// then after each lever (identity disabled, credential revoked, binding
/// disabled, pulled one after another, so no key authorizes a
/// `security_admin`), every valid bootstrap of [`attempts`] is `conflict`
/// and writes nothing, and `status` reports the closed state. A new
/// transport on a fresh pool of the same database, as after a restart of
/// the transport, is still closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a32_neg_a_second_bootstrap_over_the_socket_is_conflict_and_writes_nothing() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let clock = TestClock::new();
    let server = Server::start(&pool, &clock).await;
    let client = server.client();
    let first = first_request();

    let empty = ledger(&pool).await;
    let ids = call(|| client.bootstrap(&first)).unwrap();
    assert_only_bootstrap(&pool, &empty, &ids, 1, INSTANCE, &first.recovery_public_key).await;
    let mut operator = Operator::read(&pool, &ids).await;

    let levers = [
        Lever::Enrolled,
        Lever::DisableIdentity,
        Lever::RevokeCredential,
        Lever::DisableBinding,
    ];
    for (step, lever) in (0u8..).zip(levers) {
        lever.pull(&pool, &mut operator).await;
        assert_eq!(Operator::read(&pool, &ids).await, operator, "{lever:?}");
        assert_eq!(
            authorize(&pool, &identity(1), AdminRole::SecurityAdmin)
                .await
                .is_some(),
            matches!(lever, Lever::Enrolled),
            "{lever:?}"
        );
        let enabled = operator.credential.status == registry::Status::Enabled
            && operator.credential.revoked_at.is_none();
        assert_stays_closed(&pool, &client, &first, &ids, enabled, step).await;
    }
    server.stop().await;

    // A new transport on a fresh pool of the same database: still closed.
    pool.close().await;
    let pool = db.pool().await;
    let server = Server::start(&pool, &clock).await;
    let client = server.client();
    assert_stays_closed(&pool, &client, &first, &ids, false, 4).await;
    assert_eq!(Operator::read(&pool, &ids).await, operator);
    server.stop().await;
    db.drop([pool]).await;
}

/// A connector that hands out one connection opened before: the test
/// opens every connection first, so the barrier releases requests whose
/// connections have opened. That proves only that the clients connected: the
/// transport may accept after the barrier, and it serializes the
/// transactions of one transport anyway.
struct Preconnected(Mutex<Option<UnixStream>>);

impl Connector for Preconnected {
    type Stream = UnixStream;

    fn connect(&self) -> io::Result<UnixStream> {
        self.0
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| io::Error::other("the one connection was used"))
    }
}

/// Sends each of `requests` as a bootstrap on a connection of its own to
/// `server`, from a thread of its own: every connection is opened (and its
/// socket path checked) first, then a barrier releases all threads
/// together. The outcomes, by request.
fn race(server: &Server, requests: &[BootstrapRequest]) -> Vec<Result<Bootstrapped, CallError>> {
    let barrier = Barrier::new(requests.len());
    let clients: Vec<LocalClient<Preconnected>> = requests
        .iter()
        .map(|_| {
            let stream = server.connector().connect().unwrap();
            LocalClient::with_connector(Preconnected(Mutex::new(Some(stream))), Timeouts::default())
        })
        .collect();
    call(|| {
        thread::scope(|scope| {
            let threads: Vec<_> = clients
                .iter()
                .zip(requests)
                .map(|(client, request)| {
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        client.bootstrap(request)
                    })
                })
                .collect();
            threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .collect()
        })
    })
}

/// 8 clients, each on a connection of its own to one transport (whose pool
/// has 8 connections), released together by a barrier, each with a
/// bootstrap with its own operator key and recovery key, and its own
/// instance ID in 2 of the 3 fresh databases and one instance ID shared by
/// all 8 in the third (so a loser there is refused by the closure, not by an
/// instance mismatch). In each of the 3 databases exactly one
/// bootstraps and the 7 others are `conflict`; the database holds the
/// winner's rows only, no loser's key authorizes, and the audit chain is
/// intact at 1. Which client wins is not asserted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a32_neg_concurrent_bootstraps_over_the_socket_have_one_winner() {
    const CLIENTS: u8 = 8;
    const DATABASES: u8 = 3;
    for round in 0..DATABASES {
        let db = TestDb::create().await;
        let pool = db.pool_with_max_connections(u32::from(CLIENTS)).await;
        let server = Server::start(&pool, &TestClock::new()).await;
        let base = 100 + round * CLIENTS;
        // The last round shares one instance ID, so the 7 losers are refused
        // by the closure and not by an instance mismatch.
        let common_instance = round + 1 == DATABASES;
        let numbers: Vec<u8> = (base..base + CLIENTS).collect();
        let requests: Vec<BootstrapRequest> = numbers
            .iter()
            .map(|&n| request(n, &instance(if common_instance { base } else { n })))
            .collect();

        let empty = ledger(&pool).await;
        let outcomes = race(&server, &requests);
        assert_eq!(outcomes.len(), usize::from(CLIENTS));
        let winners: Vec<usize> = (0..outcomes.len())
            .filter(|&i| outcomes[i].is_ok())
            .collect();
        assert_eq!(winners.len(), 1, "round {round}: {outcomes:?}");
        let winner = winners[0];
        for (i, outcome) in outcomes.iter().enumerate() {
            if i != winner {
                assert_refused(
                    outcome,
                    ErrorCode::Conflict,
                    &format!("round {round}, client {i}"),
                );
            }
        }

        let ids = outcomes[winner].as_ref().unwrap();
        assert_only_bootstrap(
            &pool,
            &empty,
            ids,
            numbers[winner],
            &requests[winner].instance_id,
            &requests[winner].recovery_public_key,
        )
        .await;
        for (i, &n) in numbers.iter().enumerate() {
            if i != winner {
                for role in ROLES {
                    assert_eq!(
                        authorize(&pool, &identity(n), role).await,
                        None,
                        "round {round}, client {i}, {role}"
                    );
                }
            }
        }
        server.stop().await;
        db.drop([pool]).await;
    }
}

/// The issue of a challenge for the replacement with operator key
/// `credential`, rotating to the recovery key of [`NEW_SEED`].
fn issue_request(credential: u8) -> IssueChallengeRequest {
    IssueChallengeRequest {
        credential_spki: spki(credential),
        trust_anchor_ref: ANCHOR.into(),
        new_recovery_public_key: recovery_key(NEW_SEED),
    }
}

/// The response to `challenge` as the workstation makes it: `M` checked
/// against what the operator approves (the instance `instance_id` at epoch
/// 1, the replacement with operator key `credential`, the anchor and the
/// new key of [`NEW_SEED`], at the transport's time), then signed by the
/// [`SoftwareSigner`] of `seed`.
fn signed(
    challenge: &Challenge,
    instance_id: &str,
    credential: u8,
    seed: [u8; 32],
) -> ResponseRequest {
    let identity = identity(credential);
    let new_key = recovery_key(NEW_SEED);
    let verified = check_challenge(
        challenge,
        &Expectations {
            instance_id,
            now_micros: i64::try_from(T0.as_micros()).unwrap(),
            recovery_key_epoch: Some(1),
            replacement_public_identity: Some(&identity),
            trust_anchor_ref: Some(ANCHOR),
            new_recovery_public_key: Some(&new_key),
        },
    )
    .unwrap();
    assert!(verified.replacement_confirmed());
    let mut seed = seed;
    let signer = SoftwareSigner::from_seed(&mut seed).unwrap();
    let response = sign_challenge(&verified, &signer).unwrap();
    ResponseRequest {
        operation_id: response.operation_id().to_owned(),
        signature: *response.signature(),
    }
}

/// The pure Ed25519 signature of the key of `seed` over `challenge`'s `M`,
/// made without the workstation: its signer refuses to sign a plan that
/// rotates to its own key (`RecoveryKeyUnchanged`), so a response signed by
/// the rotated key, the key the plan names, is one only a holder of that
/// key outside the workstation could make. For [`SEED`] it is the
/// workstation's signature ([`signed`]), which the replay test checks.
fn raw_signed(challenge: &Challenge, seed: [u8; 32]) -> ResponseRequest {
    ResponseRequest {
        operation_id: challenge.operation_id().to_owned(),
        signature: SigningKey::from_bytes(&seed)
            .sign(challenge.message())
            .to_bytes(),
    }
}

/// `response` is `not_restorable` at the restore and at the preview, and
/// neither leaves a write behind.
async fn assert_not_restorable(
    pool: &PgPool,
    client: &LocalClient,
    response: &ResponseRequest,
    what: &str,
) {
    let before = ledger(pool).await;
    assert_refused(
        &call(|| client.restore(response)),
        ErrorCode::NotRestorable,
        &format!("{what}: restore"),
    );
    assert_refused(
        &call(|| client.preview(response)),
        ErrorCode::NotRestorable,
        &format!("{what}: preview"),
    );
    assert_unchanged(what, &before, &ledger(pool).await);
}

/// Through the socket: a bootstrap, two challenges issued at epoch 1 (for
/// replacements with operator keys 2 and 3), the first one's response
/// signed by the workstation, previewed and restored. Before the restore,
/// the response another instance's challenge got (the instance
/// bootstrapped with the same recovery key on a database of its own,
/// whose transport generated the same operation ID) is `not_restorable`
/// and writes nothing. After it, the same response, the same challenge
/// signed by the rotated key, the second challenge (of the old epoch)
/// signed by the old key and by the new one, and the other instance's
/// response are each `not_restorable` at the restore and the preview and
/// write nothing. The replacement the restore enrolled authorizes as the
/// instance `security_admin` with the plan's IDs, and the bootstrap
/// credential, which the restore revoked, authorizes no role.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a32_neg_a_replayed_restore_over_the_socket_is_not_restorable_and_writes_nothing() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let clock = TestClock::new();
    let server = Server::start(&pool, &clock).await;
    let client = server.client();
    let first = first_request();
    let ids = call(|| client.bootstrap(&first)).unwrap();

    // Another instance, with the same recovery key, on a database and a
    // transport of its own that is sent the same requests in the same
    // order, so it generates the same IDs.
    let other_db = TestDb::create().await;
    let other_pool = other_db.pool().await;
    let other_server = Server::start(&other_pool, &clock).await;
    let other_client = other_server.client();
    let other = BootstrapRequest {
        instance_id: OTHER_INSTANCE.into(),
        ..first.clone()
    };
    call(|| other_client.bootstrap(&other)).unwrap();
    let other_challenge = call(|| other_client.issue_challenge(&issue_request(2))).unwrap();

    let challenge = call(|| client.issue_challenge(&issue_request(2))).unwrap();
    let stale = call(|| client.issue_challenge(&issue_request(3))).unwrap();
    let plan = challenge.plan().clone();
    assert_eq!(
        (&plan.instance_id[..], plan.recovery_key_epoch),
        (INSTANCE, 1)
    );
    assert_eq!(stale.plan().recovery_key_epoch, 1);
    assert_eq!(other_challenge.plan().instance_id, OTHER_INSTANCE);
    let response = signed(&challenge, INSTANCE, 2, SEED);
    let for_other = signed(&other_challenge, OTHER_INSTANCE, 2, SEED);
    // The same operation ID and the same key, but signed over another `M`.
    assert_eq!(for_other.operation_id, response.operation_id);
    assert_ne!(other_challenge.message(), challenge.message());
    // The raw signer is the workstation's, for the bootstrap key.
    assert!(raw_signed(&challenge, SEED) == response);
    assert_not_restorable(
        &pool,
        &client,
        &for_other,
        "before the restore: another instance's",
    )
    .await;

    let previewed = call(|| client.preview(&response)).unwrap();
    assert_eq!(
        (
            &previewed.admin_id,
            &previewed.credential_id,
            &previewed.binding_id,
            previewed.new_recovery_key_epoch
        ),
        (&plan.admin_id, &plan.credential_id, &plan.binding_id, 2)
    );
    let restored = call(|| client.restore(&response)).unwrap();
    assert_eq!(
        (
            &restored.admin_id,
            &restored.credential_id,
            &restored.binding_id,
            restored.recovery_key_epoch
        ),
        (&plan.admin_id, &plan.credential_id, &plan.binding_id, 2)
    );
    assert_eq!(
        restored.revoked_credential_ids,
        std::slice::from_ref(&ids.credential_id)
    );
    let status = call(|| client.status(&StatusRequest::reconciling_restore(&response))).unwrap();
    assert_eq!(RestoreVerdict::of(&status), RestoreVerdict::Committed);

    for (what, replay) in [
        ("the same response", response.clone()),
        (
            "the same challenge signed by the rotated key",
            raw_signed(&challenge, NEW_SEED),
        ),
        (
            "a challenge of the old epoch signed by the old key",
            signed(&stale, INSTANCE, 3, SEED),
        ),
        (
            "a challenge of the old epoch signed by the new key",
            raw_signed(&stale, NEW_SEED),
        ),
        ("another instance's response", for_other.clone()),
    ] {
        assert_not_restorable(
            &pool,
            &client,
            &replay,
            &format!("after the restore: {what}"),
        )
        .await;
    }

    // The replacement is the instance `security_admin`; the bootstrap
    // credential, revoked by the restore, authorizes no role.
    assert_eq!(
        authorize(&pool, &identity(2), AdminRole::SecurityAdmin).await,
        Some(AuthorizedOperator {
            admin_id: plan.admin_id.clone(),
            credential_id: plan.credential_id.clone(),
            binding_id: plan.binding_id.clone(),
            role: AdminRole::SecurityAdmin,
        })
    );
    for role in ROLES {
        assert_eq!(authorize(&pool, &identity(1), role).await, None, "{role}");
    }
    assert_eq!(
        registry::get_admin_credential(&pool, &ids.credential_id)
            .await
            .unwrap()
            .revoked_at,
        Some(now())
    );
    let state = registry::get_recovery_state(&pool).await.unwrap().unwrap();
    assert_eq!(
        (&state.recovery_public_key[..], state.recovery_key_epoch),
        (&recovery_key(NEW_SEED).as_bytes()[..], 2)
    );

    other_server.stop().await;
    server.stop().await;
    other_db.drop([other_pool]).await;
    db.drop([pool]).await;
}

/// Writes `line` on a connection of its own to `server` (its socket path
/// checked), ends the write half and reads the reply to the end.
fn exchange(server: &Server, line: &[u8]) -> Vec<u8> {
    let mut stream = server.connector().connect().unwrap();
    stream.set_read_timeout(Some(RAW_WAIT)).unwrap();
    stream.set_write_timeout(Some(RAW_WAIT)).unwrap();
    stream.write_all(line).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).unwrap();
    reply
}

/// The client's own request line of `request`, with its recovery key's
/// hexadecimal replaced by `key_hex`.
fn line_with_recovery_key(request: &BootstrapRequest, key_hex: &str) -> Vec<u8> {
    let line = String::from_utf8(operator_line(request)).unwrap();
    let member = format!(
        "\"recovery_public_key\":\"{}\"",
        request.recovery_public_key.to_hex()
    );
    assert_eq!(line.matches(&member).count(), 1);
    line.replace(&member, &format!("\"recovery_public_key\":\"{key_hex}\""))
        .into_bytes()
}

/// The client's request line of the bootstrap `request`.
fn operator_line(request: &BootstrapRequest) -> Vec<u8> {
    skyoauth_operator::local::Request::Bootstrap(request.clone())
        .encode()
        .unwrap()
        .as_bytes()
        .to_vec()
}

/// On an empty database, bootstraps of a wrong shape are each
/// `invalid_request` and write nothing (every table and the audit chain as
/// they were; the tables bootstrap writes still empty, and `status` still
/// sees no instance): an instance ID that is not a lowercase hyphenated
/// UUIDv7, a credential that is a malformed Ed25519
/// `SubjectPublicKeyInfo` (empty, truncated, with a trailing byte, or the raw
/// key without its header; the transport takes other key kinds), a trust
/// anchor reference that is empty, over 2048 bytes or holds a
/// space or a control character, and a recovery key that is not 32 bytes
/// (the client's line with the key replaced, its reply read by the
/// client's parser). Then the valid bootstrap succeeds on the same
/// database and transport.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a32_neg_the_socket_takes_no_bootstrap_of_a_wrong_shape_and_writes_nothing() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let server = Server::start(&pool, &TestClock::new()).await;
    let client = server.client();
    let good = first_request();
    let empty = ledger(&pool).await;
    assert_eq!(empty.head, 0);
    for table in [
        "instance_security_policy",
        "recovery_state",
        "admin_identity",
        "admin_credential",
        "admin_role_binding",
        "audit_event",
        "administrative_operation",
    ] {
        assert_eq!(rows(&empty, table), 0, "{table}");
    }

    let with_instance = |instance_id: &str| BootstrapRequest {
        instance_id: instance_id.into(),
        ..good.clone()
    };
    let with_spki = |credential_spki: Vec<u8>| BootstrapRequest {
        credential_spki,
        ..good.clone()
    };
    let with_anchor = |trust_anchor_ref: String| BootstrapRequest {
        trust_anchor_ref,
        ..good.clone()
    };
    let mut truncated = spki(1);
    truncated.pop();
    let mut trailing = spki(1);
    trailing.push(0);
    let raw_key = spki(1)[ED25519_SPKI_PREFIX.len()..].to_vec();
    let cases = [
        (
            "an uppercase instance ID",
            with_instance(&INSTANCE.to_uppercase()),
        ),
        (
            "a UUIDv4 instance ID",
            with_instance("019a9f3c-5b2e-4c41-9d8e-0123456789ab"),
        ),
        (
            "an instance ID of another variant",
            with_instance("019a9f3c-5b2e-7c41-cd8e-0123456789ab"),
        ),
        (
            "an instance ID without hyphens",
            with_instance("019a9f3c5b2e7c419d8e0123456789ab"),
        ),
        ("an empty instance ID", with_instance("")),
        ("an empty credential", with_spki(Vec::new())),
        ("a truncated SPKI", with_spki(truncated)),
        ("an SPKI with a trailing byte", with_spki(trailing)),
        ("a raw Ed25519 key, not an SPKI", with_spki(raw_key)),
        ("an empty trust anchor", with_anchor(String::new())),
        (
            "a trust anchor with a space",
            with_anchor("deployment/operator ca".into()),
        ),
        (
            "a trust anchor with a control character",
            with_anchor("deployment/operator-ca\n".into()),
        ),
        (
            "a trust anchor of 2049 bytes",
            with_anchor("a".repeat(2049)),
        ),
    ];
    for (what, case) in &cases {
        assert_refused(
            &call(|| client.bootstrap(case)),
            ErrorCode::InvalidRequest,
            what,
        );
        assert_unchanged(what, &empty, &ledger(&pool).await);
    }

    let key = good.recovery_public_key.to_hex();
    for (what, key_hex) in [
        ("an empty recovery key", String::new()),
        ("a recovery key of 31 bytes", key[..62].to_owned()),
        ("a recovery key of 33 bytes", format!("{key}00")),
        ("a recovery key of 64 bytes", key.repeat(2)),
        (
            "a recovery key of 63 hexadecimal digits",
            key[..63].to_owned(),
        ),
    ] {
        let line = line_with_recovery_key(&good, &key_hex);
        let reply = call(|| exchange(&server, &line));
        assert_refused(
            &parse_reply(Op::Bootstrap, &reply),
            ErrorCode::InvalidRequest,
            what,
        );
        assert_unchanged(what, &empty, &ledger(&pool).await);
    }
    // The control line, as the client writes it, is the typed request's.
    assert_eq!(line_with_recovery_key(&good, &key), operator_line(&good));

    // Bootstrap is still open.
    let status = call(|| client.status(&StatusRequest::reconciling_bootstrap(&good))).unwrap();
    assert_eq!(status.instance_id, None);
    assert_eq!(
        BootstrapVerdict::of(&good, &status),
        BootstrapVerdict::RepeatBootstrap
    );

    // The valid bootstrap succeeds on the same database.
    let ids = call(|| client.bootstrap(&good)).unwrap();
    assert_only_bootstrap(&pool, &empty, &ids, 1, INSTANCE, &good.recovery_public_key).await;
    server.stop().await;
    db.drop([pool]).await;
}
