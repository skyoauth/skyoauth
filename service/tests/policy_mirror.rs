//! The startup mirror of deployment configuration into the instance
//! security policy row (`persistence::registry::mirror`; S8 of
//! `docs/proposals/mirror-revision-rule.md`, sections 3, 4 and 6, the
//! "Service (S8)" tests) on a real database, as the runtime role: the
//! insert of a missing row and bootstrap's adoption of it, the mirrored
//! write that keeps the revision, the no-op re-sync, the validation time's
//! two-step write and its compare on the digest, the events and their
//! order, pending toggles across a re-sync, the mode a toggle runs in after
//! a restart, and the row lock a mirror write shares with an approve.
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
    ids::test_support::SequentialIds,
    jwk::DEFAULT_ALLOWED_ALGORITHMS,
    operation::{
        Applied, ApprovalEcho, ApprovalError, ApprovalIds, ApprovalScope, Clock, Gated,
        PendingOperation, PreparedApproval, Submission, approve_operation, prepare_approval,
        submit_widening_toggle,
    },
    persistence::{
        self, PgPool,
        registry::{
            self, AdminRole, BootstrapError, BootstrapRequest, ChainVerdict,
            InstanceSecurityPolicy, NewAdminCredential, NewAdminIdentity, NewAdminRoleBinding,
            Status, bootstrap_instance,
            mirror::{self, Deployment, MirrorOutcome, MirroredSink, Recorded, Validation},
            test_support::{mirror_sync_in, record_validation},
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

/// [`mirror::sync`] as the server calls it, at `at(micros)`, with event IDs
/// of `seed`.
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
         'instance_security_policy.change_sink', 'instance_security_policy.mirror') \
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
    assert_eq!(
        mirror_events(&pool).await,
        [sink(5), sink(50), sink(7), sink(50), sink(9)]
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
    assert_eq!(
        mirror_events(&pool).await.last().unwrap(),
        &event(
            "instance_security_policy.change_sink",
            INSTANCE_ID,
            Some(1),
            1,
            50
        )
    );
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
