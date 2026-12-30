//! The startup mirror of deployment configuration into the instance
//! security policy row (`persistence::registry::mirror`; S8 of
//! `docs/proposals/mirror-revision-rule.md`, sections 3, 4 and 6, the
//! "Service (S8)" tests) on a real database, as the runtime role: the
//! insert of a missing row and bootstrap's adoption of it, the mirrored
//! write that keeps the revision, the no-op re-sync, the validation time's
//! two-step write and its compare on the digest, the events and their
//! order, pending toggles across a re-sync, the mode a toggle runs in after
//! a restart, and the row lock a mirror write shares with an approve. The
//! signature algorithm policy (`docs/proposals/signature-algorithm-policy.md`,
//! slice 1a): its default, its mirrored write and `change_algorithms`
//! event, and the W1 widening acknowledgement.
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` (see
//! `common/mod.rs`); each creates and drops its own database. They are
//! registry tests, not conformance scenarios.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::TestDb;
use ed25519_dalek::SigningKey;
use skyoauth_service::{
    algorithm_policy::{AlgorithmPolicy, DEFAULT_CANONICAL, PolicyKey},
    ids::test_support::SequentialIds,
    jwk::DEFAULT_ALLOWED_ALGORITHMS,
    operation::{
        Applied, ApprovalEcho, ApprovalError, ApprovalIds, ApprovalScope, Clock, Gated,
        PendingOperation, PreparedApproval, Submission, approve_operation, prepare_approval,
        submit_widening_toggle,
    },
    persistence::{
        self, DatabaseConfig, PgPool, RoleCheckError, RoleSubject, RoleViolation, check_role,
        registry::{
            self, AdminRole, BootstrapError, BootstrapRequest, ChainVerdict,
            InstanceSecurityPolicy, NewAdminCredential, NewAdminIdentity, NewAdminRoleBinding,
            Status, bootstrap_instance,
            mirror::{
                self, Acknowledgement, ConfiguredAlgorithms, Deployment, MirrorError,
                MirrorOutcome, MirroredSink, Recorded, SyncOutcome, Validation,
            },
            test_support::{mirror_sync_in, mirror_sync_in_with_algorithms, record_validation},
            verify_audit_chain,
        },
    },
};
use sqlx::{AssertSqlSafe, Connection, PgConnection, Postgres, Transaction};
use tokio::task::JoinHandle;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
const D1: [u8; 32] = [0xd1; 32];
const D2: [u8; 32] = [0xd2; 32];
const BOUND: Duration = Duration::from_secs(30);

/// `micros` after `T0`, as stored (whole microseconds).
fn at(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0 + micros)
}

fn deployment(single_actor_mode: bool, digest: Option<[u8; 32]>) -> Deployment {
    Deployment {
        single_actor_mode,
        sink: match digest {
            None => MirroredSink::Absent,
            Some(digest) => MirroredSink::Configured { digest },
        },
    }
}

/// A clock fixed at one time.
struct Fixed(SystemTime);

impl Clock for Fixed {
    fn now(&self) -> SystemTime {
        self.0
    }
}

/// A migrated database with no policy row, its owner's pool and a pool of
/// a runtime login.
async fn migrated() -> (TestDb, PgPool, PgPool) {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    let runtime = db.runtime_pool().await;
    (db, pool, runtime)
}

fn recovery_key() -> [u8; 32] {
    SigningKey::from_bytes(&[0x51; 32])
        .verifying_key()
        .to_bytes()
}

fn bootstrap_request(instance_id: &str) -> BootstrapRequest<'_> {
    BootstrapRequest {
        instance_id,
        admin_id: "adm_first",
        credential_id: "crd_first",
        public_identity: "spki-sha256:first",
        trust_anchor_ref: "deployment/operator-ca",
        binding_id: "rb_first",
        recovery_public_key: &RECOVERY_KEY[..],
        audit_event_id: "aud_bootstrap",
        now: at(0),
    }
}

static RECOVERY_KEY: std::sync::LazyLock<[u8; 32]> = std::sync::LazyLock::new(recovery_key);

/// An instance security operator `admin` with the credential
/// `crd_<admin>` (`key`).
async fn security_admin(pool: &PgPool, admin: &str, key: &str) {
    registry::test_support::create_admin_identity(
        pool,
        &NewAdminIdentity {
            id: admin.into(),
            status: Status::Enabled,
            created_at: at(0),
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_credential(
        pool,
        &NewAdminCredential {
            id: format!("crd_{admin}"),
            admin_id: admin.into(),
            public_identity: key.into(),
            trust_anchor_ref: "deployment/operator-ca".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_role_binding(
        pool,
        &NewAdminRoleBinding {
            id: format!("rb_{admin}"),
            admin_id: admin.into(),
            role: AdminRole::SecurityAdmin,
            tenant_id: None,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

/// A bootstrapped instance (the policy row at revision 1, both flags off,
/// no sink) with the instance `security_admin`s `adm_req` (`key_req`),
/// `adm_sec1` (`key_sec1`) and `adm_sec2` (`key_sec2`).
async fn seeded() -> (TestDb, PgPool, PgPool) {
    let (db, pool, runtime) = migrated().await;
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(&mut transaction, &bootstrap_request(INSTANCE_ID))
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    for (admin, key) in [
        ("adm_req", "key_req"),
        ("adm_sec1", "key_sec1"),
        ("adm_sec2", "key_sec2"),
    ] {
        security_admin(&pool, admin, key).await;
    }
    (db, pool, runtime)
}

/// [`mirror::sync`], the test-only mirror of the default signature algorithm
/// policy (the server calls `sync_with_algorithms` with its configured one),
/// at `at(micros)`, with event IDs of `seed`.
async fn sync(runtime: &PgPool, deployment: &Deployment, seed: u64, micros: u64) -> MirrorOutcome {
    mirror::sync(
        runtime,
        deployment,
        &SequentialIds::with_seed(seed),
        at(micros),
        BOUND,
    )
    .await
    .unwrap()
}

async fn record(
    runtime: &PgPool,
    digest: &[u8; 32],
    validation: Validation,
    seed: u64,
) -> Recorded {
    record_validation(
        runtime,
        digest,
        validation,
        &SequentialIds::with_seed(seed),
        at(50),
    )
    .await
    .unwrap()
}

async fn policy(pool: &PgPool) -> InstanceSecurityPolicy {
    registry::get_instance_security_policy(pool).await.unwrap()
}

/// The row's tuple version: an `UPDATE` changes it even when it changes no
/// value.
async fn xmin(pool: &PgPool) -> String {
    sqlx::query_scalar("SELECT xmin::text FROM instance_security_policy")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// An audit event as stored: tenant, actor, action, object, revisions,
/// outcome and microseconds since the epoch.
type Event = (
    Option<String>,
    String,
    String,
    String,
    Option<i64>,
    Option<i64>,
    String,
    i64,
);

/// The events of the instance security policy row's mirror, in sequence
/// order.
async fn mirror_events(pool: &PgPool) -> Vec<Event> {
    sqlx::query_as(
        "SELECT tenant_id, actor, action, object_id, previous_revision, new_revision, \
         outcome, (extract(epoch FROM timestamp) * 1000000)::bigint \
         FROM audit_event WHERE action IN ('instance_security_policy.create', \
         'instance_security_policy.change_sink', 'instance_security_policy.mirror', \
         'instance_security_policy.change_algorithms') \
         ORDER BY sequence",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// A mirror event of `action` on `instance_id`, revisions `previous` and
/// `new`, at `at(micros)`.
fn event(action: &str, instance_id: &str, previous: Option<i64>, new: i64, micros: u64) -> Event {
    (
        None,
        r#"{"id":"system","type":"system"}"#.into(),
        action.into(),
        instance_id.into(),
        previous,
        Some(new),
        "success".into(),
        i64::try_from(T0 + micros).unwrap(),
    )
}

async fn event_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_event")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn assert_chain_intact(pool: &PgPool) {
    let mut connection = pool.acquire().await.unwrap();
    assert!(matches!(
        verify_audit_chain(&mut connection).await.unwrap(),
        ChainVerdict::Intact { .. }
    ));
}

/// The toggle to `value` requested by `key_req` at `revision`, as the
/// operation `op`, committed either way.
async fn request(
    pool: &PgPool,
    op: &str,
    revision: i64,
    value: bool,
) -> Result<Gated<InstanceSecurityPolicy>, ApprovalError> {
    let event_id = format!("evt_{op}");
    let mut transaction = pool.begin().await.unwrap();
    let result = submit_widening_toggle(
        &mut transaction,
        &Submission {
            public_identity: "key_req",
            // Turning it off needs the acknowledgement; on does not.
            acknowledge_widening: !value,
            operation_id: op,
            event_id: &event_id,
            now: at(0),
        },
        revision,
        value,
    )
    .await;
    transaction.commit().await.unwrap();
    result
}

async fn pending(pool: &PgPool, op: &str, revision: i64, value: bool) -> PendingOperation {
    match request(pool, op, revision, value).await.unwrap() {
        Gated::Pending(pending) => pending,
        other => panic!("not pending: {other:?}"),
    }
}

fn echo(pending: &PendingOperation) -> ApprovalEcho {
    ApprovalEcho {
        request_digest: pending.request_digest,
        expected_revision: pending.expected_revision,
    }
}

async fn prepare(pool: &PgPool, key: &str, op: &str) -> PreparedApproval {
    prepare_approval(
        pool,
        key,
        ApprovalScope::Instance,
        op,
        DEFAULT_ALLOWED_ALGORITHMS,
        at(1),
    )
    .await
    .unwrap()
}

async fn approve_in(
    transaction: &mut Transaction<'_, Postgres>,
    key: &str,
    prepared: &PreparedApproval,
    echo: &ApprovalEcho,
) -> Result<Applied, ApprovalError> {
    let tag = format!("{}_{key}", prepared.operation_id());
    let approve_operation_id = format!("appr_{tag}");
    let approve_event_id = format!("evt_appr_{tag}");
    let write_event_id = format!("evt_write_{tag}");
    approve_operation(
        transaction,
        key,
        ApprovalScope::Instance,
        prepared,
        echo,
        &ApprovalIds {
            approve_operation_id: &approve_operation_id,
            approve_event_id: &approve_event_id,
            write_event_id: &write_event_id,
        },
        &Fixed(at(10)),
    )
    .await
}

async fn approve(
    pool: &PgPool,
    key: &str,
    prepared: &PreparedApproval,
    echo: &ApprovalEcho,
) -> Result<Applied, ApprovalError> {
    let mut transaction = pool.begin().await.unwrap();
    let result = approve_in(&mut transaction, key, prepared, echo).await;
    transaction.commit().await.unwrap();
    result
}

/// A detached connection and its backend PID.
async fn connection(pool: &PgPool) -> (PgConnection, i32) {
    let mut connection = pool.acquire().await.unwrap().detach();
    let pid = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut connection)
        .await
        .unwrap();
    (connection, pid)
}

/// Waits until the backend `blocked` waits for a lock `holder` holds.
async fn wait_until_blocked<T>(pool: &PgPool, blocked: i32, holder: i32, task: &JoinHandle<T>) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let waiting: bool = sqlx::query_scalar("SELECT $1 = ANY(pg_blocking_pids($2))")
                .bind(holder)
                .bind(blocked)
                .fetch_one(pool)
                .await
                .unwrap();
            if waiting {
                return;
            }
            assert!(!task.is_finished(), "finished without waiting for the lock");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("never waited for the lock");
}

/// Waits until some backend waits for a lock `holder` holds.
async fn wait_until_any_blocked<T>(pool: &PgPool, holder: i32, task: &JoinHandle<T>) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT FROM pg_stat_activity \
                 WHERE $1 = ANY(pg_blocking_pids(pid)))",
            )
            .bind(holder)
            .fetch_one(pool)
            .await
            .unwrap();
            if waiting {
                return;
            }
            assert!(!task.is_finished(), "finished without waiting for the lock");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("never waited for the lock");
}

async fn finished<T>(task: JoinHandle<T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .expect("the task never finished")
        .unwrap()
}

#[track_caller]
fn stale<T: std::fmt::Debug>(result: Result<T, ApprovalError>) {
    match result {
        Err(err) => assert_eq!(format!("{err:?}"), "StaleRevision"),
        Ok(value) => panic!("expected StaleRevision, got {value:?}"),
    }
}

/// With no row, the mirror inserts it at revision 1 with the configured
/// values, a lowercase UUIDv7 `instance_id` and no validation time, as the
/// runtime role, with one `instance_security_policy.create` event; a
/// bootstrap with another `instance_id` is refused and one with the
/// mirror's adopts the row, which keeps the mirrored values.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn with_no_row_the_mirror_inserts_it_and_bootstrap_adopts_it() {
    let (db, pool, runtime) = migrated().await;
    let outcome = sync(&runtime, &deployment(true, Some(D1)), 1, 5).await;
    let id = outcome.instance_id.clone();
    assert_eq!(
        outcome,
        MirrorOutcome {
            instance_id: id.clone(),
            revision: 1,
            created: true,
            single_actor_mode_changed: false,
            digest_changed: false,
            validated_at_cleared: false,
        }
    );
    assert!(outcome.changed_columns().is_empty());
    // A lowercase hyphenated UUIDv7 of the mirror's clock.
    assert_eq!(id.len(), 36, "{id}");
    assert!(
        id.chars()
            .enumerate()
            .all(|(i, c)| if [8, 13, 18, 23].contains(&i) {
                c == '-'
            } else {
                c.is_ascii_digit() || ('a'..='f').contains(&c)
            }),
        "{id}"
    );
    assert_eq!(&id[14..15], "7");
    assert!("89ab".contains(&id[19..20]), "{id}");
    let millis = (T0 + 5) / 1000;
    assert_eq!(id[..8], format!("{:08x}", millis >> 16));
    assert_eq!(id[9..13], format!("{:04x}", millis & 0xffff));
    assert_eq!(
        policy(&pool).await,
        InstanceSecurityPolicy {
            instance_id: id.clone(),
            widening_second_approver: false,
            single_actor_mode: true,
            audit_sink_config_digest: Some(D1.to_vec()),
            audit_sink_validated_at: None,
            revision: 1,
        }
    );
    assert_eq!(
        mirror_events(&pool).await,
        [event("instance_security_policy.create", &id, None, 1, 5)]
    );
    assert_chain_intact(&runtime).await;

    // Another instance ID is refused; the mirror's is adopted.
    let mut transaction = pool.begin().await.unwrap();
    let other = bootstrap_instance(
        &mut transaction,
        &bootstrap_request("019a9f3c-5b2e-7c41-9d8e-ffffffffffff"),
    )
    .await;
    assert!(
        matches!(other, Err(BootstrapError::InstanceIdMismatch)),
        "{other:?}"
    );
    transaction.rollback().await.unwrap();
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(&mut transaction, &bootstrap_request(&id))
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    let row = policy(&pool).await;
    assert_eq!((row.revision, row.single_actor_mode), (1, true));
    assert_eq!(row.audit_sink_config_digest, Some(D1.to_vec()));
    // A restart with the same configuration then writes nothing.
    let before = (xmin(&pool).await, event_count(&pool).await);
    let again = sync(&runtime, &deployment(true, Some(D1)), 2, 6).await;
    assert!(!again.created && again.changed_columns().is_empty());
    assert_eq!((xmin(&pool).await, event_count(&pool).await), before);
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// A re-sync with nothing to change writes nothing: no `UPDATE` (the row's
/// tuple version is the same), no event, the revision unchanged; and an
/// unchanged digest that validates again is not written (O4).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_resync_with_nothing_to_change_writes_nothing() {
    let (db, pool, runtime) = seeded().await;
    let before = (xmin(&pool).await, event_count(&pool).await);
    let outcome = sync(&runtime, &deployment(false, None), 1, 5).await;
    assert!(!outcome.created && outcome.changed_columns().is_empty());
    assert_eq!(outcome.revision, 1);
    assert_eq!((xmin(&pool).await, event_count(&pool).await), before);

    sync(&runtime, &deployment(false, Some(D1)), 2, 6).await;
    assert_eq!(
        record(&runtime, &D1, Validation::Passed(at(7)), 3).await,
        Recorded::Written
    );
    let before = (xmin(&pool).await, event_count(&pool).await);
    let outcome = sync(&runtime, &deployment(false, Some(D1)), 4, 8).await;
    assert!(outcome.changed_columns().is_empty());
    assert_eq!(
        record(&runtime, &D1, Validation::Passed(at(9)), 5).await,
        Recorded::Unchanged
    );
    assert_eq!((xmin(&pool).await, event_count(&pool).await), before);
    let row = policy(&pool).await;
    assert_eq!(
        (row.revision, row.audit_sink_validated_at),
        (1, Some(at(7)))
    );
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// A changed digest goes in with no validation time, whatever time the
/// row held, keeps the revision and appends one `change_sink` event; a
/// sink taken away clears both columns. The validation's pass then writes
/// the time, with its own `change_sink` event.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_changed_digest_goes_in_without_a_validation_time() {
    let (db, pool, runtime) = seeded().await;
    let first = sync(&runtime, &deployment(false, Some(D1)), 1, 5).await;
    assert_eq!(first.changed_columns(), ["audit_sink_config_digest"]);
    assert_eq!(policy(&pool).await.audit_sink_validated_at, None);
    assert_eq!(
        record(&runtime, &D1, Validation::Passed(at(6)), 2).await,
        Recorded::Written
    );
    assert_eq!(policy(&pool).await.audit_sink_validated_at, Some(at(6)));

    let changed = sync(&runtime, &deployment(false, Some(D2)), 3, 7).await;
    assert!(changed.digest_changed && changed.validated_at_cleared);
    assert_eq!(
        changed.changed_columns(),
        ["audit_sink_config_digest", "audit_sink_validated_at"]
    );
    let row = policy(&pool).await;
    assert_eq!(row.audit_sink_config_digest, Some(D2.to_vec()));
    assert_eq!((row.audit_sink_validated_at, row.revision), (None, 1));
    assert_eq!(
        record(&runtime, &D2, Validation::Passed(at(8)), 4).await,
        Recorded::Written
    );

    let removed = sync(&runtime, &deployment(false, None), 5, 9).await;
    assert_eq!(
        removed.changed_columns(),
        ["audit_sink_config_digest", "audit_sink_validated_at"]
    );
    let row = policy(&pool).await;
    assert_eq!(
        (
            row.audit_sink_config_digest,
            row.audit_sink_validated_at,
            row.revision
        ),
        (None, None, 1)
    );
    let sink = |micros| {
        event(
            "instance_security_policy.change_sink",
            INSTANCE_ID,
            Some(1),
            1,
            micros,
        )
    };
    // The mirror's digest changes read `success`; the validations' own
    // `change_sink` events read `validated` (D6d: the handover anchors on
    // the mirror's alone).
    let validated = {
        let mut event = sink(50);
        event.6 = "validated".into();
        event
    };
    assert_eq!(
        mirror_events(&pool).await,
        [sink(5), validated.clone(), sink(7), validated, sink(9)]
    );
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// A failed validation of an unchanged digest clears a stored validation
/// time, keeps the revision and appends one `change_sink` event; the sink
/// then reads as not configured. A second failure writes nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_failed_validation_of_an_unchanged_digest_clears_the_time() {
    let (db, pool, runtime) = seeded().await;
    sync(&runtime, &deployment(false, Some(D1)), 1, 5).await;
    record(&runtime, &D1, Validation::Passed(at(6)), 2).await;
    let events = event_count(&pool).await;
    assert_eq!(
        record(&runtime, &D1, Validation::Failed, 3).await,
        Recorded::Cleared
    );
    let row = policy(&pool).await;
    assert_eq!(row.audit_sink_config_digest, Some(D1.to_vec()));
    assert_eq!((row.audit_sink_validated_at, row.revision), (None, 1));
    assert_eq!(event_count(&pool).await, events + 1);
    // Its outcome is `validation_cleared`, not the mirror's `success`
    // (D6d).
    let mut cleared = event(
        "instance_security_policy.change_sink",
        INSTANCE_ID,
        Some(1),
        1,
        50,
    );
    cleared.6 = "validation_cleared".into();
    assert_eq!(mirror_events(&pool).await.last().unwrap(), &cleared);
    let before = xmin(&pool).await;
    assert_eq!(
        record(&runtime, &D1, Validation::Failed, 4).await,
        Recorded::Unchanged
    );
    assert_eq!(xmin(&pool).await, before);
    assert_eq!(event_count(&pool).await, events + 1);
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// A validation result is written only under the digest it is for: a pass
/// or a failure for another digest, or with no row, writes nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_validation_time_is_written_only_under_its_digest() {
    let (db, pool, runtime) = migrated().await;
    assert_eq!(
        record(&runtime, &D1, Validation::Passed(at(1)), 1).await,
        Recorded::OtherDigest
    );
    assert_eq!(event_count(&pool).await, 0);
    sync(&runtime, &deployment(false, Some(D1)), 2, 5).await;
    let before = (xmin(&pool).await, event_count(&pool).await);
    assert_eq!(
        record(&runtime, &D2, Validation::Passed(at(6)), 3).await,
        Recorded::OtherDigest
    );
    assert_eq!(policy(&pool).await.audit_sink_validated_at, None);
    record(&runtime, &D1, Validation::Passed(at(7)), 4).await;
    let before_failure = (xmin(&pool).await, event_count(&pool).await);
    assert_ne!(before_failure, before);
    assert_eq!(
        record(&runtime, &D2, Validation::Failed, 5).await,
        Recorded::OtherDigest
    );
    assert_eq!(
        (xmin(&pool).await, event_count(&pool).await),
        before_failure
    );
    assert_eq!(policy(&pool).await.audit_sink_validated_at, Some(at(7)));
    // No digest at all: nothing for either result.
    sync(&runtime, &deployment(false, None), 6, 8).await;
    let before = (xmin(&pool).await, event_count(&pool).await);
    for validation in [Validation::Passed(at(9)), Validation::Failed] {
        assert_eq!(
            record(&runtime, &D1, validation, 7).await,
            Recorded::OtherDigest
        );
    }
    assert_eq!((xmin(&pool).await, event_count(&pool).await), before);
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// The mirror and the validation record run `READ COMMITTED` whatever the
/// connection's default: here the database's `default_transaction_isolation`
/// is `repeatable read`. A mirror whose insert waits for another
/// transaction's insert of the row, which then commits, locks that row and
/// mirrors into it (under `REPEATABLE READ` the insert would fail with
/// `40001` and the start would fail closed for no reason); a record that
/// waits for the row's lock behind a committed mirrored change still
/// writes its time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_mirror_and_the_record_are_read_committed_under_a_repeatable_read_default() {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    sqlx::raw_sql(
        "DO $$ BEGIN EXECUTE format(\
         'ALTER DATABASE %I SET default_transaction_isolation = %L', \
         current_database(), 'repeatable read'); END $$",
    )
    .execute(&pool)
    .await
    .unwrap();
    let runtime = db.runtime_pool().await;
    let default: String = sqlx::query_scalar("SHOW default_transaction_isolation")
        .fetch_one(&runtime)
        .await
        .unwrap();
    assert_eq!(default, "repeatable read");

    // Another inserter (bootstrap's insert, say) holds the row's key.
    let (mut holder, holder_pid) = connection(&pool).await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "BEGIN; INSERT INTO instance_security_policy (instance_id) VALUES ('{INSTANCE_ID}')"
    )))
    .execute(&mut holder)
    .await
    .unwrap();
    let mirror_pool = runtime.clone();
    let task = tokio::spawn(async move {
        mirror::sync(
            &mirror_pool,
            &deployment(true, Some(D1)),
            &SequentialIds::with_seed(1),
            at(5),
            BOUND,
        )
        .await
    });
    wait_until_any_blocked(&pool, holder_pid, &task).await;
    sqlx::raw_sql("COMMIT").execute(&mut holder).await.unwrap();
    let outcome = finished(task).await.unwrap();
    assert_eq!(
        (outcome.instance_id.as_str(), outcome.created),
        (INSTANCE_ID, false)
    );
    assert_eq!(
        outcome.changed_columns(),
        ["single_actor_mode", "audit_sink_config_digest"]
    );

    // A mirrored change in flight; the record waits for it, then writes.
    sqlx::raw_sql("BEGIN; UPDATE instance_security_policy SET single_actor_mode = false")
        .execute(&mut holder)
        .await
        .unwrap();
    let record_pool = runtime.clone();
    let task = tokio::spawn(async move {
        record_validation(
            &record_pool,
            &D1,
            Validation::Passed(at(6)),
            &SequentialIds::with_seed(2),
            at(50),
        )
        .await
    });
    wait_until_any_blocked(&pool, holder_pid, &task).await;
    sqlx::raw_sql("COMMIT").execute(&mut holder).await.unwrap();
    assert_eq!(finished(task).await.unwrap(), Recorded::Written);
    let row = policy(&pool).await;
    assert_eq!(
        (
            row.single_actor_mode,
            row.audit_sink_validated_at,
            row.revision
        ),
        (false, Some(at(6)), 1)
    );
    holder.close().await.unwrap();
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// The events of section 6: the system actor, no tenant, the
/// `instance_id`, previous and new revision both the row's; `change_sink`
/// for the sink columns first, then `mirror`, only for `single_actor_mode`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_mirror_events_have_the_shape_of_section_6_in_order() {
    let (db, pool, runtime) = seeded().await;
    let both = sync(&runtime, &deployment(true, Some(D1)), 1, 5).await;
    assert_eq!(
        both.changed_columns(),
        ["single_actor_mode", "audit_sink_config_digest"]
    );
    let mode_only = sync(&runtime, &deployment(false, Some(D1)), 2, 6).await;
    assert_eq!(mode_only.changed_columns(), ["single_actor_mode"]);
    let sink_only = sync(&runtime, &deployment(false, Some(D2)), 3, 7).await;
    assert_eq!(sink_only.changed_columns(), ["audit_sink_config_digest"]);
    let row = policy(&pool).await;
    assert_eq!(
        (
            row.single_actor_mode,
            row.audit_sink_config_digest,
            row.revision
        ),
        (false, Some(D2.to_vec()), 1)
    );
    let sink = |micros| {
        event(
            "instance_security_policy.change_sink",
            INSTANCE_ID,
            Some(1),
            1,
            micros,
        )
    };
    let mode = |micros| {
        event(
            "instance_security_policy.mirror",
            INSTANCE_ID,
            Some(1),
            1,
            micros,
        )
    };
    assert_eq!(
        mirror_events(&pool).await,
        [sink(5), mode(5), mode(6), sink(7)]
    );
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// A pending toggle at revision N survives a mirror re-sync that changes
/// `single_actor_mode` and the sink: the row stays at N, and the approve
/// then applies and moves it to N + 1. A second pending toggle at N, whose
/// approve comes after, is stale: an operator write still bumps.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_pending_toggle_survives_a_mirror_resync() {
    let (db, pool, runtime) = seeded().await;
    let op_a = pending(&pool, "op_a", 1, true).await;
    let op_b = pending(&pool, "op_b", 1, true).await;
    sync(&runtime, &deployment(true, Some(D1)), 1, 5).await;
    record(&runtime, &D1, Validation::Passed(at(6)), 2).await;
    sync(&runtime, &deployment(false, Some(D2)), 3, 7).await;
    assert_eq!(policy(&pool).await.revision, 1);
    let prepared = prepare(&pool, "key_sec1", "op_a").await;
    approve(&pool, "key_sec1", &prepared, &echo(&op_a))
        .await
        .unwrap();
    let row = policy(&pool).await;
    assert_eq!((row.revision, row.widening_second_approver), (2, true));
    assert_eq!(row.audit_sink_config_digest, Some(D2.to_vec()));
    let prepared = prepare(&pool, "key_sec2", "op_b").await;
    stale(approve(&pool, "key_sec2", &prepared, &echo(&op_b)).await);
    // An operator toggle bumps; the mirror after it keeps the new revision.
    let again = sync(&runtime, &deployment(true, Some(D2)), 4, 8).await;
    assert_eq!(again.revision, 2);
    assert_eq!(policy(&pool).await.revision, 2);
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// A toggle requested at revision N after a restart turned
/// `single_actor_mode` on applies at once with `success_single_actor`; one
/// after a restart turned it off goes pending (section 4).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_toggle_after_a_restart_runs_in_the_mirrored_mode() {
    let (db, pool, runtime) = seeded().await;
    sync(&runtime, &deployment(true, None), 1, 5).await;
    let Gated::Applied(row) = request(&pool, "op_on", 1, true).await.unwrap() else {
        panic!("not applied at once");
    };
    assert_eq!((row.revision, row.widening_second_approver), (2, true));
    let outcome: String =
        sqlx::query_scalar("SELECT outcome FROM audit_event WHERE id = 'evt_op_on'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(outcome, "success_single_actor");
    sync(&runtime, &deployment(false, None), 2, 6).await;
    let pending = pending(&pool, "op_off", 2, false).await;
    assert_eq!(pending.expected_revision, 2);
    let row = policy(&pool).await;
    assert_eq!((row.revision, row.widening_second_approver), (2, true));
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// The mirror never writes an operator-owned column: with
/// `widening_second_approver` on at revision 2, a mirrored change leaves
/// it, the `instance_id` and the revision as they are.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_mirror_never_writes_an_operator_owned_column() {
    let (db, pool, runtime) = seeded().await;
    sync(&runtime, &deployment(true, None), 1, 5).await;
    request(&pool, "op_on", 1, true).await.unwrap();
    for (n, (mode, digest)) in [(false, Some(D1)), (true, Some(D2)), (false, None)]
        .into_iter()
        .enumerate()
    {
        let seed = 2 + u64::try_from(n).unwrap();
        sync(&runtime, &deployment(mode, digest), seed, 6).await;
        let row = policy(&pool).await;
        assert_eq!(
            (
                row.instance_id.as_str(),
                row.widening_second_approver,
                row.revision,
                row.single_actor_mode
            ),
            (INSTANCE_ID, true, 2, mode)
        );
    }
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// A mirror write and a toggle approve that run at once serialize on the
/// policy row's lock, and the one that waits applies on what the first
/// committed: an approve behind a mirror write applies at the unchanged
/// revision; a mirror write behind an approve keeps the approve's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_mirror_write_and_an_approve_serialize_on_the_row_lock() {
    let (db, pool, runtime) = seeded().await;
    let op_a = pending(&pool, "op_a", 1, true).await;
    let prepared = prepare(&pool, "key_sec1", "op_a").await;

    // The mirror first: the approve waits for its lock, then applies.
    let (mut holder, holder_pid) = connection(&runtime).await;
    let mut held = holder.begin().await.unwrap();
    mirror_sync_in(
        &mut held,
        &deployment(false, Some(D1)),
        &SequentialIds::with_seed(1),
        at(5),
        "unused",
    )
    .await
    .unwrap();
    let (mut approver, approver_pid) = connection(&pool).await;
    let echo_a = echo(&op_a);
    let task = tokio::spawn(async move {
        let mut transaction = approver.begin().await.unwrap();
        let result = approve_in(&mut transaction, "key_sec1", &prepared, &echo_a).await;
        transaction.commit().await.unwrap();
        approver.close().await.unwrap();
        result
    });
    wait_until_blocked(&pool, approver_pid, holder_pid, &task).await;
    held.commit().await.unwrap();
    finished(task).await.unwrap();
    let row = policy(&pool).await;
    assert_eq!((row.revision, row.widening_second_approver), (2, true));
    assert_eq!(row.audit_sink_config_digest, Some(D1.to_vec()));

    // The approve first: the mirror waits, then keeps revision 2's write.
    let op_b = pending(&pool, "op_b", 2, false).await;
    let prepared = prepare(&pool, "key_sec2", "op_b").await;
    let mut held = holder.begin().await.unwrap();
    approve_in(&mut held, "key_sec2", &prepared, &echo(&op_b))
        .await
        .unwrap();
    let (mut mirror_connection, mirror_pid) = connection(&runtime).await;
    let task = tokio::spawn(async move {
        let mut transaction = mirror_connection.begin().await.unwrap();
        let outcome = mirror_sync_in(
            &mut transaction,
            &deployment(true, Some(D1)),
            &SequentialIds::with_seed(2),
            at(6),
            "unused",
        )
        .await;
        transaction.commit().await.unwrap();
        mirror_connection.close().await.unwrap();
        outcome
    });
    wait_until_blocked(&pool, mirror_pid, holder_pid, &task).await;
    held.commit().await.unwrap();
    let outcome = finished(task).await.unwrap();
    assert_eq!(outcome.revision, 3);
    assert_eq!(outcome.changed_columns(), ["single_actor_mode"]);
    let row = policy(&pool).await;
    assert_eq!(
        (
            row.revision,
            row.widening_second_approver,
            row.single_actor_mode
        ),
        (3, false, true)
    );
    holder.close().await.unwrap();
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// The mirror takes the policy row's lock before the audit head's, the
/// order every writer of the row takes them (the migrations README,
/// "Order"): a holder that took the row, and then takes the audit head
/// while the mirror waits for the row, gets it, and the mirror writes once
/// the holder commits. A mirror that took the audit head first would
/// deadlock with the holder here (`40P01`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_mirror_locks_the_policy_row_before_the_audit_head() {
    let (db, pool, runtime) = seeded().await;
    let (mut holder, holder_pid) = connection(&pool).await;
    sqlx::raw_sql("BEGIN; SELECT FROM instance_security_policy FOR UPDATE")
        .execute(&mut holder)
        .await
        .unwrap();
    let (mut mirror_connection, mirror_pid) = connection(&runtime).await;
    let task = tokio::spawn(async move {
        let mut transaction = mirror_connection.begin().await.unwrap();
        let outcome = mirror_sync_in(
            &mut transaction,
            &deployment(true, Some(D1)),
            &SequentialIds::with_seed(1),
            at(5),
            "unused",
        )
        .await;
        if outcome.is_ok() {
            transaction.commit().await.unwrap();
        }
        outcome
    });
    wait_until_blocked(&pool, mirror_pid, holder_pid, &task).await;
    // The holder's next lock, the audit head, is free: the mirror holds
    // nothing yet.
    tokio::time::timeout(
        Duration::from_secs(10),
        sqlx::raw_sql("SELECT FROM audit_chain_head FOR UPDATE").execute(&mut holder),
    )
    .await
    .expect("the holder waited for the audit head")
    .unwrap();
    sqlx::raw_sql("COMMIT").execute(&mut holder).await.unwrap();
    let outcome = finished(task).await.unwrap();
    assert_eq!(
        outcome.changed_columns(),
        ["single_actor_mode", "audit_sink_config_digest"]
    );
    holder.close().await.unwrap();
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// Two starts at once with no row: the second one's insert waits for the
/// first one's, finds the row the first committed, locks it and mirrors its
/// own configuration into it, keeping the first one's `instance_id` and the
/// revision; the events are the first one's `create`, then the second
/// one's `change_sink` and `mirror`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn two_starts_at_once_create_one_row_and_the_second_mirrors_into_it() {
    let (db, pool, runtime) = migrated().await;
    let (mut first, first_pid) = connection(&runtime).await;
    let mut held = first.begin().await.unwrap();
    let created = mirror_sync_in(
        &mut held,
        &deployment(false, None),
        &SequentialIds::with_seed(1),
        at(5),
        INSTANCE_ID,
    )
    .await
    .unwrap();
    assert!(created.created);
    let (mut second, second_pid) = connection(&runtime).await;
    let task = tokio::spawn(async move {
        let mut transaction = second.begin().await.unwrap();
        let outcome = mirror_sync_in(
            &mut transaction,
            &deployment(true, Some(D1)),
            &SequentialIds::with_seed(2),
            at(6),
            "019a9f3c-5b2e-7c41-9d8e-ffffffffffff",
        )
        .await;
        transaction.commit().await.unwrap();
        second.close().await.unwrap();
        outcome
    });
    wait_until_blocked(&runtime, second_pid, first_pid, &task).await;
    held.commit().await.unwrap();
    let outcome = finished(task).await.unwrap();
    assert_eq!(
        outcome,
        MirrorOutcome {
            instance_id: INSTANCE_ID.into(),
            revision: 1,
            created: false,
            single_actor_mode_changed: true,
            digest_changed: true,
            validated_at_cleared: false,
        }
    );
    let row = policy(&pool).await;
    assert_eq!(
        (
            row.instance_id.as_str(),
            row.single_actor_mode,
            row.audit_sink_config_digest,
            row.revision
        ),
        (INSTANCE_ID, true, Some(D1.to_vec()), 1)
    );
    assert_eq!(
        mirror_events(&pool).await,
        [
            event("instance_security_policy.create", INSTANCE_ID, None, 1, 5),
            event(
                "instance_security_policy.change_sink",
                INSTANCE_ID,
                Some(1),
                1,
                6
            ),
            event(
                "instance_security_policy.mirror",
                INSTANCE_ID,
                Some(1),
                1,
                6
            ),
        ]
    );
    first.close().await.unwrap();
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// A start racing a bootstrap, bootstrap first: the mirror's insert waits
/// for bootstrap's, then the mirror locks the row bootstrap committed and
/// mirrors the configuration into it at the same revision, keeping
/// bootstrap's `instance_id`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_start_behind_a_bootstrap_mirrors_into_the_bootstrapped_row() {
    let (db, pool, runtime) = migrated().await;
    let (mut bootstrapper, bootstrap_pid) = connection(&pool).await;
    let mut held = bootstrapper.begin().await.unwrap();
    bootstrap_instance(&mut held, &bootstrap_request(INSTANCE_ID))
        .await
        .unwrap();
    let mirror_pool = runtime.clone();
    let task = tokio::spawn(async move {
        mirror::sync(
            &mirror_pool,
            &deployment(true, Some(D1)),
            &SequentialIds::with_seed(1),
            at(5),
            BOUND,
        )
        .await
    });
    wait_until_any_blocked(&pool, bootstrap_pid, &task).await;
    held.commit().await.unwrap();
    let outcome = finished(task).await.unwrap();
    assert_eq!(
        (
            outcome.instance_id.as_str(),
            outcome.created,
            outcome.revision
        ),
        (INSTANCE_ID, false, 1)
    );
    assert_eq!(
        outcome.changed_columns(),
        ["single_actor_mode", "audit_sink_config_digest"]
    );
    let row = policy(&pool).await;
    assert_eq!(
        (
            row.single_actor_mode,
            row.audit_sink_config_digest,
            row.revision
        ),
        (true, Some(D1.to_vec()), 1)
    );
    let actions: Vec<String> = mirror_events(&pool)
        .await
        .into_iter()
        .map(|event| event.2)
        .collect();
    assert_eq!(
        actions,
        [
            "instance_security_policy.change_sink",
            "instance_security_policy.mirror"
        ]
    );
    bootstrapper.close().await.unwrap();
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// A start racing a bootstrap, the start first: bootstrap's insert waits
/// for the mirror's, then bootstrap adopts the row the mirror committed
/// (the same `instance_id`), which keeps the mirrored configuration at
/// revision 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_bootstrap_behind_a_start_adopts_the_mirrored_row() {
    let (db, pool, runtime) = migrated().await;
    let (mut starter, start_pid) = connection(&runtime).await;
    let mut held = starter.begin().await.unwrap();
    let created = mirror_sync_in(
        &mut held,
        &deployment(true, Some(D1)),
        &SequentialIds::with_seed(1),
        at(5),
        INSTANCE_ID,
    )
    .await
    .unwrap();
    assert!(created.created);
    let (mut bootstrapper, bootstrap_pid) = connection(&pool).await;
    let task = tokio::spawn(async move {
        let mut transaction = bootstrapper.begin().await.unwrap();
        let result = bootstrap_instance(&mut transaction, &bootstrap_request(INSTANCE_ID)).await;
        if result.is_ok() {
            transaction.commit().await.unwrap();
        }
        result.map(|_| ())
    });
    wait_until_blocked(&pool, bootstrap_pid, start_pid, &task).await;
    held.commit().await.unwrap();
    finished(task).await.unwrap();
    assert_eq!(
        policy(&pool).await,
        InstanceSecurityPolicy {
            instance_id: INSTANCE_ID.into(),
            widening_second_approver: false,
            single_actor_mode: true,
            audit_sink_config_digest: Some(D1.to_vec()),
            audit_sink_validated_at: None,
            revision: 1,
        }
    );
    assert_eq!(
        mirror_events(&pool).await,
        [event(
            "instance_security_policy.create",
            INSTANCE_ID,
            None,
            1,
            5
        )]
    );
    starter.close().await.unwrap();
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// The canonical text with `p256` refused, every other key allowed.
const NO_P256: &str =
    "ed25519=allowed,p256=refused,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";
/// The canonical text with `p256` flagged, every other key allowed.
const P256_FLAGGED: &str =
    "ed25519=allowed,p256=flagged,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed";

/// `SKYOAUTH_SIGNATURE_ALGORITHMS` set to `setting` and the widening
/// acknowledgement to `acknowledge`.
fn configured(setting: &str, acknowledge: Option<&str>) -> ConfiguredAlgorithms {
    ConfiguredAlgorithms {
        policy: AlgorithmPolicy::parse_setting(setting).unwrap(),
        acknowledge_widening: acknowledge.map(Into::into),
    }
}

/// [`mirror::sync_with_algorithms`] as the server calls it, with no sink
/// and single-actor mode off, at `at(micros)`, with event IDs of `seed`.
async fn sync_algorithms(
    runtime: &PgPool,
    setting: &str,
    acknowledge: Option<&str>,
    seed: u64,
    micros: u64,
) -> Result<SyncOutcome, MirrorError> {
    mirror::sync_with_algorithms(
        runtime,
        &deployment(false, None),
        &configured(setting, acknowledge),
        &SequentialIds::with_seed(seed),
        at(micros),
        BOUND,
    )
    .await
}

/// The row's `signature_algorithm_policy`, as stored.
async fn stored_algorithms(pool: &PgPool) -> String {
    sqlx::query_scalar("SELECT signature_algorithm_policy FROM instance_security_policy")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The IDs of the `change_algorithms` events, in sequence order.
async fn algorithm_events(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT id FROM audit_event \
         WHERE action = 'instance_security_policy.change_algorithms' ORDER BY sequence",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn latest_algorithm_event(pool: &PgPool) -> String {
    algorithm_events(pool)
        .await
        .pop()
        .expect("no change_algorithms event")
}

/// The W1 refusal's widened keys and the acknowledgement it says would
/// pass.
#[track_caller]
fn not_acknowledged(result: Result<SyncOutcome, MirrorError>) -> (Vec<PolicyKey>, String) {
    match result {
        Err(MirrorError::WideningNotAcknowledged {
            keys,
            acknowledgement,
        }) => (keys, acknowledgement),
        other => panic!("expected WideningNotAcknowledged, got {other:?}"),
    }
}

/// The column's default is every key `allowed`: the row bootstrap inserts
/// after a fresh migrate holds it, and so does the row a mirror with no
/// configured policy inserts; a start configured with the default (unset
/// or empty) then writes nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_algorithm_policy_defaults_to_every_key_allowed() {
    let (db, pool, runtime) = seeded().await;
    assert_eq!(
        DEFAULT_CANONICAL,
        AlgorithmPolicy::default().canonical(),
        "the column default is the policy's default"
    );
    assert_eq!(stored_algorithms(&pool).await, DEFAULT_CANONICAL);
    let before = xmin(&pool).await;
    for setting in ["", DEFAULT_CANONICAL] {
        let outcome = sync_algorithms(&runtime, setting, None, 1, 5)
            .await
            .unwrap();
        assert_eq!(
            (
                outcome.algorithms_changed_from,
                outcome.acknowledgement,
                outcome.changed_columns().len()
            ),
            (None, Acknowledgement::NotSet, 0)
        );
    }
    assert_eq!(xmin(&pool).await, before, "nothing was written");
    db.drop([pool, runtime]).await;

    let (db, pool, runtime) = migrated().await;
    let outcome = sync(&runtime, &deployment(false, None), 1, 5).await;
    assert!(outcome.created);
    assert_eq!(stored_algorithms(&pool).await, DEFAULT_CANONICAL);
    db.drop([pool, runtime]).await;
}

/// A changed policy is mirrored as canonical text at the same revision,
/// with one `instance_security_policy.change_algorithms` event by `system`
/// after `change_sink` and `mirror`; a narrowing needs no acknowledgement
/// and a configured one is ignored; a re-sync writes nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_changed_algorithm_policy_is_mirrored_at_the_same_revision_after_the_other_events() {
    let (db, pool, runtime) = seeded().await;
    let narrowing = configured("rsa=refused,p256=flagged", Some("initial;a;b"));
    let outcome = mirror::sync_with_algorithms(
        &runtime,
        &deployment(true, Some(D1)),
        &narrowing,
        &SequentialIds::with_seed(1),
        at(5),
        BOUND,
    )
    .await
    .unwrap();
    assert_eq!(
        outcome,
        SyncOutcome {
            mirror: MirrorOutcome {
                instance_id: INSTANCE_ID.into(),
                revision: 1,
                created: false,
                single_actor_mode_changed: true,
                digest_changed: true,
                validated_at_cleared: false,
            },
            algorithms_changed_from: Some(AlgorithmPolicy::default()),
            unknown_algorithm_keys: Vec::new(),
            acknowledgement: Acknowledgement::Ignored,
        }
    );
    assert_eq!(
        outcome.changed_columns(),
        [
            "single_actor_mode",
            "audit_sink_config_digest",
            "signature_algorithm_policy"
        ]
    );
    assert_eq!(
        (stored_algorithms(&pool).await, policy(&pool).await.revision),
        (
            "ed25519=allowed,p256=flagged,p384=allowed,p521=allowed,rsa=refused,rsa2048=allowed"
                .to_owned(),
            1
        )
    );
    assert_eq!(
        mirror_events(&pool).await,
        [
            event(
                "instance_security_policy.change_sink",
                INSTANCE_ID,
                Some(1),
                1,
                5
            ),
            event(
                "instance_security_policy.mirror",
                INSTANCE_ID,
                Some(1),
                1,
                5
            ),
            event(
                "instance_security_policy.change_algorithms",
                INSTANCE_ID,
                Some(1),
                1,
                5
            ),
        ]
    );
    // The same configuration again writes nothing.
    let before = xmin(&pool).await;
    let again = mirror::sync_with_algorithms(
        &runtime,
        &deployment(true, Some(D1)),
        &narrowing,
        &SequentialIds::with_seed(2),
        at(6),
        BOUND,
    )
    .await
    .unwrap();
    assert_eq!(
        (again.algorithms_changed_from, again.acknowledgement),
        (None, Acknowledgement::Ignored)
    );
    assert_eq!(xmin(&pool).await, before);
    assert_eq!(mirror_events(&pool).await.len(), 3);
    // Only the policy changes: one event, still at revision 1.
    let outcome = mirror::sync_with_algorithms(
        &runtime,
        &deployment(true, Some(D1)),
        &configured("rsa=refused", None),
        &SequentialIds::with_seed(3),
        at(7),
        BOUND,
    )
    .await
    .unwrap();
    assert_eq!(outcome.changed_columns(), ["signature_algorithm_policy"]);
    assert_eq!(
        mirror_events(&pool).await.last().unwrap(),
        &event(
            "instance_security_policy.change_algorithms",
            INSTANCE_ID,
            Some(1),
            1,
            7
        )
    );
    assert_eq!(mirror_events(&pool).await.len(), 4);
    assert_eq!(policy(&pool).await.revision, 1);
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// W1: a widening applies only with the acknowledgement of exactly its
/// transition, `<event>;<from>;<to>` with the latest `change_algorithms`
/// event; another event, origin or destination (wider or narrower) is
/// refused and writes nothing, naming the acknowledgement that would pass;
/// the applied one is audited as `system`, and it passes no later start,
/// also not a second visit to the same text.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_widening_needs_the_acknowledgement_of_exactly_its_transition_once() {
    let (db, pool, runtime) = seeded().await;
    // A narrowing needs none.
    let narrowed = sync_algorithms(&runtime, "p256=refused", None, 1, 5)
        .await
        .unwrap();
    assert_eq!(narrowed.acknowledgement, Acknowledgement::NotSet);
    let first = latest_algorithm_event(&pool).await;
    let expected = format!("{first};{NO_P256};{DEFAULT_CANONICAL}");

    let before = (xmin(&pool).await, event_count(&pool).await);
    let refused = |result: Result<SyncOutcome, MirrorError>| {
        let (keys, acknowledgement) = not_acknowledged(result);
        assert_eq!(keys, [PolicyKey::P256]);
        acknowledgement
    };
    // None, another event, another origin.
    for acknowledge in [
        None,
        Some(format!("initial;{NO_P256};{DEFAULT_CANONICAL}")),
        Some(format!("{first};{DEFAULT_CANONICAL};{DEFAULT_CANONICAL}")),
        Some(format!("{first};{NO_P256};{DEFAULT_CANONICAL} ")),
        Some(expected.to_uppercase()),
    ] {
        let result = sync_algorithms(&runtime, "", acknowledge.as_deref(), 2, 6).await;
        assert_eq!(refused(result), expected, "{acknowledge:?}");
    }
    // A narrower destination than the acknowledged one.
    let result = sync_algorithms(&runtime, "p256=flagged", Some(&expected), 2, 6).await;
    assert_eq!(refused(result), format!("{first};{NO_P256};{P256_FLAGGED}"));
    // A wider destination than the acknowledged one.
    let to_flagged = format!("{first};{NO_P256};{P256_FLAGGED}");
    let result = sync_algorithms(&runtime, "", Some(&to_flagged), 2, 6).await;
    assert_eq!(refused(result), expected);
    assert_eq!(
        (xmin(&pool).await, event_count(&pool).await),
        before,
        "a refusal writes nothing"
    );
    assert_eq!(stored_algorithms(&pool).await, NO_P256);

    // The acknowledgement of this transition applies it, once.
    let widened = sync_algorithms(&runtime, "", Some(&expected), 3, 7)
        .await
        .unwrap();
    assert_eq!(
        (
            widened.algorithms_changed_from.map(|from| from.canonical()),
            widened.acknowledgement
        ),
        (Some(NO_P256.to_owned()), Acknowledgement::Applied)
    );
    assert_eq!(stored_algorithms(&pool).await, DEFAULT_CANONICAL);
    assert_eq!(
        mirror_events(&pool).await.last().unwrap(),
        &event(
            "instance_security_policy.change_algorithms",
            INSTANCE_ID,
            Some(1),
            1,
            7
        ),
        "audited as system"
    );
    // A replay finds nothing to widen: ignored.
    let replayed = sync_algorithms(&runtime, "", Some(&expected), 4, 8)
        .await
        .unwrap();
    assert_eq!(
        (replayed.algorithms_changed_from, replayed.acknowledgement),
        (None, Acknowledgement::Ignored)
    );

    // A second visit to the same text: narrowed back by another start,
    // then the same widening with the same value is refused.
    sync_algorithms(&runtime, "p256=refused", None, 5, 9)
        .await
        .unwrap();
    let third = latest_algorithm_event(&pool).await;
    let result = sync_algorithms(&runtime, "", Some(&expected), 6, 10).await;
    assert_eq!(
        refused(result),
        format!("{third};{NO_P256};{DEFAULT_CANONICAL}")
    );
    assert_eq!(stored_algorithms(&pool).await, NO_P256);
    assert_eq!(algorithm_events(&pool).await.len(), 3);
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// `initial` names the transition from a row no `change_algorithms` event
/// has changed (here one a narrower start inserted) and matches only
/// before the first change; an acknowledgement at the insert is ignored.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_initial_acknowledgement_matches_only_before_the_first_change() {
    let (db, pool, runtime) = migrated().await;
    let initial = format!("initial;{NO_P256};{DEFAULT_CANONICAL}");
    let created = sync_algorithms(&runtime, "p256=refused", Some(&initial), 1, 5)
        .await
        .unwrap();
    assert_eq!(
        (created.mirror.created, created.acknowledgement),
        (true, Acknowledgement::Ignored)
    );
    assert_eq!(stored_algorithms(&pool).await, NO_P256);
    assert!(algorithm_events(&pool).await.is_empty());
    let result = sync_algorithms(&runtime, "", None, 2, 6).await;
    assert_eq!(not_acknowledged(result).1, initial);
    let widened = sync_algorithms(&runtime, "", Some(&initial), 3, 7)
        .await
        .unwrap();
    assert_eq!(widened.acknowledgement, Acknowledgement::Applied);
    sync_algorithms(&runtime, "p256=refused", None, 4, 8)
        .await
        .unwrap();
    let latest = latest_algorithm_event(&pool).await;
    let result = sync_algorithms(&runtime, "", Some(&initial), 5, 9).await;
    assert_eq!(
        not_acknowledged(result).1,
        format!("{latest};{NO_P256};{DEFAULT_CANONICAL}")
    );
    db.drop([pool, runtime]).await;
}

/// A value that matches the widening the row would allow, configured with
/// a narrowing instead, is ignored: the narrowing applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_matching_acknowledgement_with_a_narrowing_is_ignored() {
    let (db, pool, runtime) = seeded().await;
    sync_algorithms(&runtime, "p256=refused", None, 1, 5)
        .await
        .unwrap();
    let first = latest_algorithm_event(&pool).await;
    let matching = format!("{first};{NO_P256};{DEFAULT_CANONICAL}");
    let narrowed = sync_algorithms(&runtime, "p256=refused,rsa=refused", Some(&matching), 2, 6)
        .await
        .unwrap();
    assert_eq!(
        (
            narrowed
                .algorithms_changed_from
                .map(|from| from.canonical()),
            narrowed.acknowledgement
        ),
        (Some(NO_P256.to_owned()), Acknowledgement::Ignored)
    );
    assert_eq!(
        stored_algorithms(&pool).await,
        "ed25519=allowed,p256=refused,p384=allowed,p521=allowed,rsa=refused,rsa2048=allowed"
    );
    assert_eq!(algorithm_events(&pool).await.len(), 2);
    db.drop([pool, runtime]).await;
}

/// W1's lookup of the instance's latest `change_algorithms` event, which
/// runs under the policy row's lock and the start's bound, reads the
/// `0002` partial index `audit_event_instance_action_object_id_sequence_idx`
/// rather than the instance's history: over 5,000 more instance events
/// (other actions, and `change_algorithms` events of another object), its
/// plan is a scan of that index with no sort, it finds the latest event of
/// this instance, and the acknowledgement naming that event applies the
/// widening.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_latest_change_algorithms_lookup_reads_the_instance_event_index() {
    let (db, pool, runtime) = seeded().await;
    sync_algorithms(&runtime, "p256=refused", None, 1, 5)
        .await
        .unwrap();
    // Chained as the triggers require; the hashes are not the service's,
    // which no step here verifies.
    sqlx::raw_sql(AssertSqlSafe(format!(
        "DO $seed$
         DECLARE
             head audit_chain_head;
         BEGIN
             FOR i IN 1..5000 LOOP
                 SELECT * INTO head FROM audit_chain_head FOR UPDATE;
                 INSERT INTO audit_event (id, tenant_id, sequence, prev_hash, timestamp, actor,
                     action, object_id, previous_revision, new_revision, outcome)
                 VALUES ('bulk_evt_' || i, NULL, head.sequence + 1, head.head_hash,
                     timestamptz '2026-12-01 00:00:00+00', 'system',
                     CASE WHEN i % 1000 IN (0, 500)
                         THEN 'instance_security_policy.change_algorithms'
                         ELSE 'instance_security_policy.mirror' END,
                     CASE WHEN i % 1000 = 0 THEN 'another-instance' ELSE '{INSTANCE_ID}' END,
                     1, 1, 'success');
                 UPDATE audit_chain_head
                     SET sequence = head.sequence + 1,
                         head_hash = sha256(convert_to('bulk_evt_' || i, 'UTF8'));
             END LOOP;
         END
         $seed$;
         ANALYZE audit_event;"
    )))
    .execute(&pool)
    .await
    .unwrap();
    // The last change_algorithms event of this instance; one of another
    // instance follows it.
    let latest = "bulk_evt_4500";

    let mut transaction = runtime.begin().await.unwrap();
    sqlx::query("SET LOCAL enable_seqscan = off")
        .execute(&mut *transaction)
        .await
        .unwrap();
    let plan: Vec<String> = sqlx::query_scalar(AssertSqlSafe(format!(
        "EXPLAIN {}",
        registry::test_support::LATEST_CHANGE_ALGORITHMS
    )))
    .bind(mirror::CHANGE_ALGORITHMS)
    .bind(INSTANCE_ID)
    .fetch_all(&mut *transaction)
    .await
    .unwrap();
    let plan = plan.join("\n");
    assert!(
        plan.contains("Index Scan using audit_event_instance_action_object_id_sequence_idx"),
        "{plan}"
    );
    assert!(!plan.contains("Sort"), "{plan}");
    let found: String = sqlx::query_scalar(registry::test_support::LATEST_CHANGE_ALGORITHMS)
        .bind(mirror::CHANGE_ALGORITHMS)
        .bind(INSTANCE_ID)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(found, latest);
    transaction.rollback().await.unwrap();

    let expected = format!("{latest};{NO_P256};{DEFAULT_CANONICAL}");
    let result = sync_algorithms(&runtime, "", None, 2, 6).await;
    assert_eq!(not_acknowledged(result).1, expected);
    let widened = sync_algorithms(&runtime, "", Some(&expected), 3, 7)
        .await
        .unwrap();
    assert_eq!(widened.acknowledgement, Acknowledgement::Applied);
    db.drop([pool, runtime]).await;
}

/// Two starts racing with the same widening and acknowledgement apply it
/// once: the second waits for the first's row lock, then finds nothing to
/// widen and ignores the value.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn racing_starts_apply_a_widening_once() {
    let (db, pool, runtime) = seeded().await;
    sync_algorithms(&runtime, "p256=refused", None, 1, 5)
        .await
        .unwrap();
    let first_event = latest_algorithm_event(&pool).await;
    let acknowledge = format!("{first_event};{NO_P256};{DEFAULT_CANONICAL}");
    let (mut first, first_pid) = connection(&runtime).await;
    let mut held = first.begin().await.unwrap();
    let applied = mirror_sync_in_with_algorithms(
        &mut held,
        &deployment(false, None),
        &configured("", Some(&acknowledge)),
        &SequentialIds::with_seed(2),
        at(6),
        INSTANCE_ID,
    )
    .await
    .unwrap();
    assert_eq!(applied.acknowledgement, Acknowledgement::Applied);
    let (mut second, second_pid) = connection(&runtime).await;
    let racing = acknowledge.clone();
    let task = tokio::spawn(async move {
        let mut transaction = second.begin().await.unwrap();
        let outcome = mirror_sync_in_with_algorithms(
            &mut transaction,
            &deployment(false, None),
            &configured("", Some(&racing)),
            &SequentialIds::with_seed(3),
            at(7),
            INSTANCE_ID,
        )
        .await;
        transaction.commit().await.unwrap();
        second.close().await.unwrap();
        outcome
    });
    wait_until_blocked(&runtime, second_pid, first_pid, &task).await;
    held.commit().await.unwrap();
    let outcome = finished(task).await.unwrap();
    assert_eq!(
        (outcome.algorithms_changed_from, outcome.acknowledgement),
        (None, Acknowledgement::Ignored)
    );
    assert_eq!(algorithm_events(&pool).await.len(), 2, "applied once");
    assert_eq!(stored_algorithms(&pool).await, DEFAULT_CANONICAL);
    first.close().await.unwrap();
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// A row another release wrote, holding keys this one does not know: the
/// mirror starts over it, names those keys and keeps their entries through a
/// write of another column, a narrowing and an acknowledged widening, and
/// they never count as widened.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_mirror_keeps_the_entries_of_unknown_algorithm_keys() {
    let (db, pool, runtime) = seeded().await;
    let with_unknown = |known: &str| format!("a1=blocked,{known},x448=refused");
    sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
        .bind(with_unknown(DEFAULT_CANONICAL))
        .execute(&pool)
        .await
        .unwrap();

    // The same known keys: nothing written, though the configuration names
    // neither unknown one.
    let before = (xmin(&pool).await, event_count(&pool).await);
    let same = sync_algorithms(&runtime, "", None, 1, 5).await.unwrap();
    assert_eq!(same.unknown_algorithm_keys, ["a1", "x448"]);
    assert_eq!(same.algorithms_changed_from, None);
    assert_eq!((xmin(&pool).await, event_count(&pool).await), before);

    // A write of another column leaves the policy byte for byte.
    let toggled = mirror::sync_with_algorithms(
        &runtime,
        &deployment(true, None),
        &configured("", None),
        &SequentialIds::with_seed(9),
        at(5),
        BOUND,
    )
    .await
    .unwrap();
    assert_eq!(toggled.unknown_algorithm_keys, ["a1", "x448"]);
    assert_eq!(toggled.algorithms_changed_from, None);
    assert_ne!(xmin(&pool).await, before.0);
    assert_eq!(
        stored_algorithms(&pool).await,
        with_unknown(DEFAULT_CANONICAL)
    );

    let narrowed = sync_algorithms(&runtime, "p256=refused", None, 2, 6)
        .await
        .unwrap();
    assert_eq!(narrowed.unknown_algorithm_keys, ["a1", "x448"]);
    assert_eq!(stored_algorithms(&pool).await, with_unknown(NO_P256));

    // The acknowledgement carries the unknown entries in both texts.
    let (keys, expected) = not_acknowledged(sync_algorithms(&runtime, "", None, 3, 7).await);
    assert_eq!(keys, [PolicyKey::P256]);
    let latest = latest_algorithm_event(&pool).await;
    assert_eq!(
        expected,
        format!(
            "{latest};{};{}",
            with_unknown(NO_P256),
            with_unknown(DEFAULT_CANONICAL)
        )
    );
    let widened = sync_algorithms(&runtime, "", Some(&expected), 4, 8)
        .await
        .unwrap();
    assert_eq!(widened.acknowledgement, Acknowledgement::Applied);
    assert_eq!(
        stored_algorithms(&pool).await,
        with_unknown(DEFAULT_CANONICAL)
    );
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// The violations of the role check of `subject` on a connection of `pool`.
async fn role_violations(pool: &PgPool, subject: RoleSubject<'_>) -> Vec<RoleViolation> {
    let mut conn = pool.acquire().await.unwrap();
    match check_role(&mut conn, subject).await {
        Ok(_) => Vec::new(),
        Err(RoleCheckError::Violations(violations)) => violations,
        Err(err) => panic!("the role check failed: {err}"),
    }
}

/// With `PUBLIC`'s default `EXECUTE` on the `CHECK`'s function revoked, the
/// runtime role still writes the policy: the grants step grants it. Without
/// that grant the role check refuses the role, by name and as the login,
/// until the grants step runs again.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_runtime_role_writes_the_policy_without_publics_execute() {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    sqlx::raw_sql(
        "REVOKE EXECUTE ON FUNCTION skyoauth_is_signature_algorithm_policy(text) FROM PUBLIC",
    )
    .execute(&pool)
    .await
    .unwrap();
    let group = db.runtime_role().await;
    let (login, connect) = db.runtime_login().await;
    let config = DatabaseConfig::new(connect, None, 2, Duration::from_secs(10)).unwrap();
    let runtime = persistence::connect(&config).await.unwrap();

    sync_algorithms(&runtime, "p256=refused", None, 1, 5)
        .await
        .unwrap();
    assert_eq!(stored_algorithms(&pool).await, NO_P256);
    assert_eq!(
        role_violations(&runtime, RoleSubject::CurrentUser).await,
        []
    );

    sqlx::raw_sql(AssertSqlSafe(format!(
        "REVOKE EXECUTE ON FUNCTION skyoauth_is_signature_algorithm_policy(text) FROM {group}"
    )))
    .execute(&pool)
    .await
    .unwrap();
    let schema: String = sqlx::query_scalar("SELECT format('%I', current_schema())")
        .fetch_one(&pool)
        .await
        .unwrap();
    let function = format!("{schema}.skyoauth_is_signature_algorithm_policy(text)");
    for (subject, conn, role) in [
        (RoleSubject::CurrentUser, &runtime, &login),
        (RoleSubject::Named(&group), &pool, &group),
    ] {
        assert_eq!(
            role_violations(conn, subject).await,
            [RoleViolation::ExecuteMissing {
                role: role.clone(),
                function: function.clone(),
            }]
        );
    }

    persistence::apply_runtime_privileges(&pool, &group)
        .await
        .unwrap();
    for (subject, conn) in [
        (RoleSubject::CurrentUser, &runtime),
        (RoleSubject::Named(&group), &pool),
    ] {
        assert_eq!(role_violations(conn, subject).await, []);
    }
    db.drop([pool, runtime]).await;
}

/// A stored text that is not a canonical policy (its `CHECK` dropped by
/// hand) refuses the mirror, never read as the default, and the error does
/// not repeat it: one that does not parse, and ones that parse as a setting
/// but are not the canonical text (a key missing, keys out of order, empty),
/// so the row is never read as the setting would read it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_unreadable_stored_algorithm_policy_refuses_the_mirror() {
    let (db, pool, runtime) = seeded().await;
    sqlx::raw_sql(
        "ALTER TABLE instance_security_policy \
         DROP CONSTRAINT instance_security_policy_signature_algorithm_policy_check",
    )
    .execute(&pool)
    .await
    .unwrap();
    for stored in [
        "p256=blocked",
        "p256=refused",
        "p256=refused,ed25519=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed",
        "",
    ] {
        sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
            .bind(stored)
            .execute(&pool)
            .await
            .unwrap();
        let before = (xmin(&pool).await, event_count(&pool).await);
        for setting in ["", "p256=refused"] {
            let err = sync_algorithms(&runtime, setting, None, 1, 5)
                .await
                .unwrap_err();
            assert!(
                matches!(err, MirrorError::UnreadableAlgorithmPolicy),
                "{stored:?}, {setting:?}: {err:?}"
            );
            assert!(!err.to_string().contains("p256"), "{err}");
            assert!(!err.to_string().contains("blocked"), "{err}");
        }
        assert_eq!(
            (xmin(&pool).await, event_count(&pool).await),
            before,
            "{stored:?}"
        );
    }
    db.drop([pool, runtime]).await;
}
