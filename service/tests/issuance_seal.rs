//! The sealing of issuance records (M2 WP19, part 5b) against a real
//! PostgreSQL server: `persistence::registry::seal_issuance_records` under
//! the runtime role, the cadence of `audit_sink::SealTask`, and its removal
//! of records past their retention (part 5d).
//!
//! The tests need `SKYOAUTH_IT_DATABASE_URL` with `CREATEROLE` (see
//! `common/mod.rs`); each creates and drops its own database.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::time::Duration;

use common::TestDb;
use sha2::{Digest, Sha256};
use skyoauth_service::{
    audit_sink::SealTask,
    ids::{IdError, IdGenerator, IdKind, RandomIds},
    persistence::{
        self, PgPool,
        registry::{
            ChainVerdict, IssuanceBound, SealError, test_support::seal_issuance_records,
            verify_audit_chain,
        },
    },
};
use sqlx::AssertSqlSafe;
use tokio::{sync::oneshot, time::sleep};

/// A database migrated, its owner's pool and a pool of a login of the
/// runtime role.
async fn migrated() -> (TestDb, PgPool, PgPool) {
    let mut db = TestDb::create().await;
    let owner = db.pool().await;
    persistence::migrate(&owner).await.unwrap();
    let runtime = db.runtime_pool().await;
    (db, owner, runtime)
}

/// Inserts `count` records as the table's owner, some with an actor and a
/// GitHub run.
async fn insert(owner: &PgPool, prefix: &str, count: i64) {
    sqlx::query(
        "INSERT INTO issuance_record (issued_at, expires_at, kid, jti, tenant_id, grant_id, \
             mode, sub, act_sub, audience, policy_revision_id, signing_input_sha256, \
             github_run_id, github_run_attempt) \
         SELECT now(), now() + interval '5 minutes', 'key_1', $1 || n, 'ten_a', 'grn_a', \
             CASE WHEN n % 2 = 0 THEN 'delegation' ELSE 'direct' END, 'prn_a', \
             CASE WHEN n % 2 = 0 THEN 'svc_a' END, E'https://api.example/\"\\\\\\u00e9', 'pr_1', \
             sha256(convert_to($1 || n, 'UTF8')), \
             CASE WHEN n % 2 = 0 THEN 12 END, CASE WHEN n % 2 = 0 THEN 1 END \
         FROM generate_series(1, $2) AS n",
    )
    .bind(prefix)
    .bind(count)
    .execute(owner)
    .await
    .unwrap();
}

async fn unsealed(owner: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM issuance_record WHERE seal_sequence IS NULL")
        .fetch_one(owner)
        .await
        .unwrap()
}

/// The digest a receiver computes for the records of `sequence`, from the
/// rows as the database renders them and `serde_json`'s sorted members.
async fn receivers_digest(owner: &PgPool, sequence: i64) -> (usize, String) {
    let records: Vec<String> = sqlx::query_scalar(
        "SELECT (to_jsonb(r) - 'seal_sequence' - 'delivered_at' \
             || jsonb_build_object( \
                 'issued_at', to_char(r.issued_at AT TIME ZONE 'UTC', \
                     'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), \
                 'expires_at', to_char(r.expires_at AT TIME ZONE 'UTC', \
                     'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), \
                 'signing_input_sha256', encode(r.signing_input_sha256, 'hex')))::text \
         FROM issuance_record r WHERE seal_sequence = $1 ORDER BY id",
    )
    .bind(sequence)
    .fetch_all(owner)
    .await
    .unwrap();
    let mut batch = Sha256::new();
    batch.update(b"skyoauth.issuance.v1\0");
    for record in &records {
        let value: serde_json::Value = serde_json::from_str(record).unwrap();
        batch.update(Sha256::digest(serde_json::to_vec(&value).unwrap()));
    }
    let digest = batch
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    (records.len(), digest)
}

/// Every seal event's `object_id` is the digest of the rows that name it;
/// returns the batches' sizes in chain order.
async fn checked_batches(owner: &PgPool) -> Vec<usize> {
    let events: Vec<(i64, String, bool)> = sqlx::query_as(
        "SELECT sequence, object_id, \
             tenant_id IS NULL AND previous_revision IS NULL AND new_revision IS NULL \
                 AND outcome = 'success' AND actor = '{\"id\":\"system\",\"type\":\"system\"}' \
         FROM audit_event WHERE action = 'issuance_record.seal' ORDER BY sequence",
    )
    .fetch_all(owner)
    .await
    .unwrap();
    let mut sizes = Vec::new();
    for (sequence, object_id, as_specified) in events {
        assert!(as_specified, "{sequence}");
        let (size, digest) = receivers_digest(owner, sequence).await;
        assert_eq!(object_id, digest, "{sequence}");
        sizes.push(size);
    }
    let mut conn = owner.acquire().await.unwrap();
    let verdict = verify_audit_chain(&mut conn).await.unwrap();
    assert!(
        matches!(verdict, ChainVerdict::Intact { .. }),
        "{verdict:?}"
    );
    sizes
}

struct NoIds;

impl IdGenerator for NoIds {
    fn new_id(&self, _: IdKind) -> Result<String, IdError> {
        Err(IdError::SourceFailed)
    }
}

/// Fewer records than asked for, and a failed append, seal nothing; a
/// batch is at most 100 records, in `id` order, and its event carries
/// their digest.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_batch_is_sealed_with_the_digest_of_its_records() {
    let (db, owner, runtime) = migrated().await;
    let ids = RandomIds::new();
    let sealed = seal_issuance_records(&runtime, &ids, 1).await.unwrap();
    assert_eq!(sealed, None);

    insert(&owner, "a", 3).await;
    let sealed = seal_issuance_records(&runtime, &ids, 100).await.unwrap();
    assert_eq!(sealed, None);
    let failed = seal_issuance_records(&runtime, &NoIds, 1).await;
    assert!(matches!(failed, Err(SealError::Id(_))), "{failed:?}");
    assert_eq!(unsealed(&owner).await, 3);
    assert_eq!(checked_batches(&owner).await, Vec::<usize>::new());

    insert(&owner, "b", 98).await;
    let sealed = seal_issuance_records(&runtime, &ids, 100).await.unwrap();
    assert_eq!(sealed, Some(100));
    let sealed = seal_issuance_records(&runtime, &ids, 1).await.unwrap();
    assert_eq!(sealed, Some(1));
    assert_eq!(checked_batches(&owner).await, [100, 1]);
    let in_order: bool = sqlx::query_scalar(
        "SELECT (SELECT max(id) FROM issuance_record WHERE seal_sequence = 1) \
             < (SELECT min(id) FROM issuance_record WHERE seal_sequence = 2)",
    )
    .fetch_one(&owner)
    .await
    .unwrap();
    assert!(in_order);
    db.drop([owner, runtime]).await;
}

/// A failure after the event is appended rolls the event back with the
/// rows: a trigger of the test's own fails the seal's update.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_failed_seal_update_rolls_the_event_back() {
    let (db, owner, runtime) = migrated().await;
    let ids = RandomIds::new();
    insert(&owner, "a", 3).await;
    sqlx::raw_sql(
        "CREATE FUNCTION test_refuse_update() RETURNS trigger LANGUAGE plpgsql \
             AS $$ BEGIN RAISE EXCEPTION 'test: refused'; END $$; \
         CREATE TRIGGER test_refuse_update BEFORE UPDATE ON issuance_record \
             FOR EACH ROW EXECUTE FUNCTION test_refuse_update();",
    )
    .execute(&owner)
    .await
    .unwrap();
    let head = || async {
        sqlx::query_as::<_, (i64, Option<Vec<u8>>)>(
            "SELECT sequence, head_hash FROM audit_chain_head",
        )
        .fetch_one(&owner)
        .await
        .unwrap()
    };
    let before = head().await;

    let failed = seal_issuance_records(&runtime, &ids, 1).await;
    let err = failed.expect_err("the update is refused");
    assert!(!err.is_retry(), "{err}");
    assert_eq!(head().await, before);
    assert_eq!(unsealed(&owner).await, 3);
    assert_eq!(checked_batches(&owner).await, Vec::<usize>::new());

    sqlx::query("DROP TRIGGER test_refuse_update ON issuance_record")
        .execute(&owner)
        .await
        .unwrap();
    let sealed = seal_issuance_records(&runtime, &ids, 1).await.unwrap();
    assert_eq!(sealed, Some(3));
    assert_eq!(checked_batches(&owner).await, [3]);
    db.drop([owner, runtime]).await;
}

/// Rows another transaction holds are skipped, and two sealers at once
/// seal each row once.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn sealers_share_the_rows_and_seal_each_once() {
    let (db, owner, runtime) = migrated().await;
    let ids = RandomIds::new();
    insert(&owner, "a", 5).await;
    let mut held = owner.begin().await.unwrap();
    sqlx::query("SELECT id FROM issuance_record ORDER BY id LIMIT 2 FOR UPDATE")
        .execute(&mut *held)
        .await
        .unwrap();
    let sealed = seal_issuance_records(&runtime, &ids, 1).await.unwrap();
    assert_eq!(sealed, Some(3));
    held.rollback().await.unwrap();

    insert(&owner, "b", 398).await;
    let drain = || async {
        let mut total = 0;
        while let Some(sealed) = seal_issuance_records(&runtime, &ids, 1).await.unwrap() {
            total += sealed;
        }
        total
    };
    let (one, other) = tokio::join!(drain(), drain());
    assert_eq!(one + other, 400);
    assert_eq!(unsealed(&owner).await, 0);
    let sizes = checked_batches(&owner).await;
    assert_eq!(sizes.iter().sum::<usize>(), 403);
    db.drop([owner, runtime]).await;
}

/// While another write holds the chain's head, a batch is not sealed and
/// the failure is one to retry.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_held_chain_head_is_a_failure_to_retry() {
    let (db, owner, runtime) = migrated().await;
    insert(&owner, "a", 1).await;
    let mut held = owner.begin().await.unwrap();
    sqlx::query("SELECT sequence FROM audit_chain_head FOR UPDATE")
        .execute(&mut *held)
        .await
        .unwrap();
    let err = seal_issuance_records(&runtime, &RandomIds::new(), 1)
        .await
        .unwrap_err();
    assert!(err.is_retry(), "{err}");
    assert_eq!(unsealed(&owner).await, 1);
    held.rollback().await.unwrap();
    db.drop([owner, runtime]).await;
}

/// An insert of one record as the table's owner, with `id`, `issued_at`,
/// `expires_at` and the run's integers as given.
fn extreme(id: &str, issued_at: &str, expires_at: &str, run: &str) -> String {
    format!(
        "INSERT INTO issuance_record (id, issued_at, expires_at, kid, jti, tenant_id, grant_id, \
             mode, sub, audience, policy_revision_id, signing_input_sha256, \
             github_run_id, github_run_attempt) \
         OVERRIDING SYSTEM VALUE VALUES ({id}, '{issued_at}', '{expires_at}', 'key_1', \
             E'\\u0001\\u001f\\u007f\\U0010ffff', 'ten_a', 'grn_a', 'direct', 'prn_a', \
             'https://api.example', 'pr_1', sha256('x'), {run}, {run})"
    )
}

/// The `CHECK`s of `0022` admit no row without a canonical JSON, so none can
/// hold up the oldest batch: the values past them are refused, and rows at
/// their limits are sealed. The trigger that holds an insert's times near
/// the database's is off, as it does not bind the table's owner for good.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_row_the_table_admits_can_be_sealed() {
    let (db, owner, runtime) = migrated().await;
    sqlx::query("ALTER TABLE issuance_record DISABLE TRIGGER issuance_record_transition")
        .execute(&owner)
        .await
        .unwrap();

    let max = "9007199254740991";
    let past = "9007199254740992";
    let time = "2027-01-01 00:00:00+00";
    let later = "2027-01-01 00:05:00+00";
    for (id, issued_at, expires_at, run) in [
        (past, time, later, "1"),
        ("1", time, later, past),
        ("1", "-infinity", later, "1"),
        ("1", time, "infinity", "1"),
        ("1", time, "10000-01-01 00:00:00+00", "1"),
        ("1", "0002-12-31 23:59:59+00 BC", later, "1"),
    ] {
        let sql = extreme(id, issued_at, expires_at, run);
        let err = sqlx::raw_sql(AssertSqlSafe(sql.clone()))
            .execute(&owner)
            .await
            .expect_err(&sql);
        let code = err.as_database_error().and_then(|err| err.code());
        assert_eq!(code.as_deref(), Some("23514"), "{sql}: {err}");
    }
    for (id, issued_at, expires_at) in [
        (
            "1",
            "0001-01-01 00:00:00+00 BC",
            "0001-01-01 00:05:00+00 BC",
        ),
        (
            max,
            "9999-12-31 23:59:58+00",
            "9999-12-31 23:59:59.999999+00",
        ),
    ] {
        sqlx::raw_sql(AssertSqlSafe(extreme(id, issued_at, expires_at, max)))
            .execute(&owner)
            .await
            .unwrap();
    }
    // Sealing goes through the trigger again.
    sqlx::query("ALTER TABLE issuance_record ENABLE ALWAYS TRIGGER issuance_record_transition")
        .execute(&owner)
        .await
        .unwrap();
    let sealed = seal_issuance_records(&runtime, &RandomIds::new(), 1)
        .await
        .unwrap();
    assert_eq!(sealed, Some(2));
    db.drop([owner, runtime]).await;
}

/// Waits until `unsealed` records are left, at most `limit`.
async fn waiting(owner: &PgPool, count: i64, limit: Duration) -> bool {
    tokio::time::timeout(limit, async {
        while unsealed(owner).await != count {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .is_ok()
}

/// The task seals a first record at once, a smaller batch no sooner than
/// 10 seconds after its last seal, a full batch at once, and stops.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_task_seals_a_small_batch_each_ten_seconds_and_a_full_one_at_once() {
    let (db, owner, runtime) = migrated().await;
    insert(&owner, "a", 1).await;
    let (stop, stopped) = oneshot::channel::<()>();
    let task = SealTask::spawn(runtime.clone(), IssuanceBound::default(), async {
        let _ = stopped.await;
    });
    assert!(waiting(&owner, 0, Duration::from_secs(5)).await);

    insert(&owner, "b", 1).await;
    sleep(Duration::from_secs(7)).await;
    assert_eq!(unsealed(&owner).await, 1);
    assert!(waiting(&owner, 0, Duration::from_secs(8)).await);

    insert(&owner, "c", 201).await;
    assert!(waiting(&owner, 1, Duration::from_secs(5)).await);

    stop.send(()).unwrap();
    task.wait().await;
    assert_eq!(checked_batches(&owner).await, [1, 1, 100, 100]);
    db.drop([owner, runtime]).await;
}

/// Holds every seal's `COMMIT` for `seconds`, by a deferred trigger on its
/// audit event.
async fn hold_commits(owner: &PgPool, seconds: u32) {
    sqlx::raw_sql(AssertSqlSafe(format!(
        "CREATE FUNCTION test_hold_commit() RETURNS trigger LANGUAGE plpgsql \
             AS $$ BEGIN PERFORM pg_sleep({seconds}); RETURN NULL; END $$; \
         CREATE CONSTRAINT TRIGGER test_hold_commit AFTER INSERT ON audit_event \
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION test_hold_commit();"
    )))
    .execute(owner)
    .await
    .unwrap();
}

/// Waits until a session of the database is held in its `COMMIT`.
async fn a_commit_is_held(pool: &PgPool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname = current_database() \
                 AND wait_event = 'PgSleep' AND query = 'COMMIT')",
        )
        .fetch_one(pool)
        .await
        .unwrap()
        {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("no COMMIT was held");
}

/// A stop while a seal's `COMMIT` is in flight waits for its reply, so that
/// no `ROLLBACK` follows it; one that takes longer than the grace is left.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_stop_waits_for_a_commit_in_flight_at_most_the_grace() {
    for (held, finishes) in [(1, true), (4, false)] {
        let (db, owner, runtime) = migrated().await;
        hold_commits(&owner, held).await;
        insert(&owner, "a", 1).await;
        let (stop, stopped) = oneshot::channel::<()>();
        let task = SealTask::spawn(runtime.clone(), IssuanceBound::default(), async {
            let _ = stopped.await;
        });
        // Asked as the seal's login, which may read its sessions' queries.
        a_commit_is_held(&runtime).await;
        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), task.wait())
            .await
            .expect("the stop is bounded");
        assert_eq!(unsealed(&owner).await == 0, finishes, "held {held} s");
        db.drop([owner, runtime]).await;
    }
}

/// A task whose stop has come before it first runs starts no transaction.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_task_already_stopped_seals_nothing() {
    let (db, owner, runtime) = migrated().await;
    insert(&owner, "a", 1).await;
    let stopped = std::future::ready(());
    SealTask::spawn(runtime.clone(), IssuanceBound::default(), stopped)
        .wait()
        .await;
    assert_eq!(unsealed(&owner).await, 1);
    db.drop([owner, runtime]).await;
}

/// The `jti`s' first letters and counts of the records, by letter.
async fn kept(owner: &PgPool) -> Vec<(String, i64)> {
    sqlx::query_as("SELECT left(jti, 1), count(*) FROM issuance_record GROUP BY 1 ORDER BY 1")
        .fetch_all(owner)
        .await
        .unwrap()
}

/// The task, under the runtime role, removes every record delivered more
/// than 30 days ago, here more than one prune takes, and keeps a record
/// delivered since and an undelivered one.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_task_prunes_the_records_past_their_retention() {
    let (db, owner, runtime) = migrated().await;
    insert(&owner, "o", 1500).await;
    insert(&owner, "y", 3).await;
    insert(&owner, "u", 3).await;
    // The transition trigger stamps the times itself.
    sqlx::raw_sql(
        "ALTER TABLE issuance_record DISABLE TRIGGER issuance_record_transition; \
         UPDATE issuance_record SET seal_sequence = 1, \
             delivered_at = CASE left(jti, 1) \
                 WHEN 'o' THEN now() - interval '721 hours' \
                 WHEN 'y' THEN now() - interval '719 hours' END; \
         ALTER TABLE issuance_record ENABLE ALWAYS TRIGGER issuance_record_transition;",
    )
    .execute(&owner)
    .await
    .unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let task = SealTask::spawn(runtime.clone(), IssuanceBound::default(), async {
        let _ = stopped.await;
    });
    let left = [("u".to_owned(), 3), ("y".to_owned(), 3)];
    // Well within the interval between two prunes of an emptied table.
    let pruned = tokio::time::timeout(Duration::from_secs(20), async {
        while kept(&owner).await != left {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(pruned.is_ok(), "{:?}", kept(&owner).await);
    stop.send(()).unwrap();
    task.wait().await;
    db.drop([owner, runtime]).await;
}
