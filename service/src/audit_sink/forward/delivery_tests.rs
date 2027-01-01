//! The delivery of issuance records with their seal events (M2 WP19, part
//! 5c), against a real PostgreSQL server and a test sink.

use std::{net::SocketAddr, time::Duration};

use sha2::{Digest as _, Sha256};
use sqlx::{AssertSqlSafe, PgPool, postgres::types::PgInterval};
use tokio::time::Instant;

use super::{
    Cycle, Forwarder,
    tests::{Db, append, cursor_row, forwarder, frames_of, policy, quick, run},
};
use crate::{
    audit_sink::{
        SealTask,
        cursor::{self, Lease},
        seal::alert_unheld_backlog,
        test_acceptor::{Acceptor, Acceptors, Behaviour, Fixture},
        test_logs::Capture,
        validate::StepKind,
    },
    ids::RandomIds,
    persistence::registry::{
        AuditActor, BACKLOG, Delivered, IssuanceBound, NewAuditEvent, PASSED, PRUNE, WAITING,
        seal_issuance_records, test_support,
    },
};

/// Inserts `count` records, `jti`s from `prefix`, for `audience` (SQL).
pub(super) async fn insert(pool: &PgPool, prefix: &str, count: i64, audience: &str) {
    let sql = format!(
        "INSERT INTO issuance_record (issued_at, expires_at, kid, jti, tenant_id, grant_id, \
             mode, sub, audience, policy_revision_id, signing_input_sha256) \
         SELECT now(), now() + interval '5 minutes', 'key_1', '{prefix}' || n, 'ten_a', \
             'grn_a', 'direct', 'prn_a', {audience}, 'pr_1', \
             sha256(convert_to('{prefix}' || n, 'UTF8')) \
         FROM generate_series(1, {count}) AS n"
    );
    sqlx::raw_sql(AssertSqlSafe(sql))
        .execute(pool)
        .await
        .unwrap();
}

const AUDIENCE: &str = "'https://api.example'";

/// Seals the next batch and returns its event's `sequence`.
pub(super) async fn seal(pool: &PgPool) -> i64 {
    seal_issuance_records(pool, &RandomIds::new(), 1)
        .await
        .unwrap()
        .expect("records wait");
    sqlx::query_scalar(
        "SELECT max(sequence) FROM audit_event WHERE action = 'issuance_record.seal'",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The `jti`s of the delivered records, in `id` order.
pub(super) async fn delivered(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT jti FROM issuance_record WHERE delivered_at IS NOT NULL ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// Each frame's `MSGID` and JSON.
pub(super) fn messages(data: &[u8]) -> Vec<(String, serde_json::Value)> {
    frames_of(data)
        .iter()
        .map(|frame| {
            let mut parts = frame.splitn(8, ' ');
            let msgid = parts.nth(5).unwrap().to_owned();
            let json = parts.nth(1).unwrap();
            (msgid, serde_json::from_str(json).unwrap())
        })
        .collect()
}

/// A receiver's reading of `data`: for each seal event, the `jti`s of the
/// records that came just before it (a stub's `id`), and whether their
/// digest is the event's.
pub(super) fn groups(data: &[u8]) -> Vec<(Vec<String>, bool)> {
    let mut records: Vec<serde_json::Value> = Vec::new();
    let mut groups = Vec::new();
    for (msgid, value) in messages(data) {
        if msgid == "issuance" {
            records.push(value);
            continue;
        }
        if value["action"] != "issuance_record.seal" {
            assert!(records.is_empty(), "records without their event");
            continue;
        }
        let mut batch = Sha256::new();
        batch.update(b"skyoauth.issuance.v1\0");
        let mut names = Vec::new();
        for record in records.drain(..) {
            assert_eq!(record["seal_sequence"], value["sequence"]);
            if let Some(hash) = record["record_sha256"].as_str() {
                let bytes: Vec<u8> = (0..32)
                    .map(|i| u8::from_str_radix(&hash[2 * i..2 * i + 2], 16).unwrap())
                    .collect();
                batch.update(bytes);
                names.push(format!("stub {}", record["id"]));
            } else {
                let json = serde_json::to_vec(&record["record"]).unwrap();
                batch.update(Sha256::digest(json));
                names.push(record["record"]["jti"].as_str().unwrap().to_owned());
            }
        }
        let digest: String = batch
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        groups.push((names, value["object_id"] == digest.as_str()));
    }
    assert!(records.is_empty(), "records without their event");
    groups
}

fn names(prefix: &str, range: std::ops::RangeInclusive<i64>) -> Vec<String> {
    range.map(|n| format!("{prefix}{n}")).collect()
}

/// A forwarder to `address` whose digest the policy row holds.
async fn ready(pool: &PgPool, fixture: &Fixture, address: SocketAddr) -> Forwarder {
    let forwarder = forwarder(pool, fixture, address, quick());
    policy(pool, Some(forwarder.holder.digest)).await;
    forwarder
}

fn forwarded(through: i64, events: usize, caught_up: bool) -> Cycle {
    Cycle::Forwarded {
        through,
        events,
        caught_up,
    }
}

/// A seal's records go before its event, in `id` order, on one connection,
/// with its batch size, and are marked delivered with the cursor's advance.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn records_go_before_their_seal_event_and_are_marked() {
    let db = Db::create().await;
    let pool = db.pool();
    let fixture = Fixture::load();
    let acceptor = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
    let mut forwarder = ready(pool, &fixture, acceptor.address).await;
    append(pool, "success").await;
    insert(pool, "a", 3, AUDIENCE).await;
    assert_eq!(seal(pool).await, 2);
    // Not sealed yet: not sent, not marked.
    insert(pool, "late", 1, AUDIENCE).await;
    assert_eq!(forwarder.run_once().await, forwarded(2, 2, true));
    let data = acceptor.report().await.data;
    let sent = messages(&data);
    let msgids: Vec<&str> = sent.iter().map(|(msgid, _)| msgid.as_str()).collect();
    assert_eq!(
        msgids,
        ["audit", "issuance", "issuance", "issuance", "audit"]
    );
    assert_eq!(sent[1].1["batch_size"], 3);
    assert_eq!(sent[1].1["record"]["kid"], "key_1");
    assert_eq!(groups(&data), [(names("a", 1..=3), true)]);
    assert_eq!(delivered(pool).await, names("a", 1..=3));
    db.drop().await;
}

/// A group that does not fit a batch ends it before; a batch with nothing
/// yet takes a group larger than its limits whole.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_group_is_never_split_across_batches() {
    let db = Db::create().await;
    let pool = db.pool();
    let fixture = Fixture::load();
    let behaviours = vec![Behaviour::Clean; 5];
    let acceptors = Acceptors::start(&fixture, "server_localhost", behaviours).await;
    let mut forwarder = ready(pool, &fixture, acceptors.address).await;
    append(pool, "success").await;
    insert(pool, "a", 3, AUDIENCE).await;
    seal(pool).await;
    // Four messages do not fit after one in a batch of four.
    forwarder.settings.batch_events = 4;
    assert_eq!(forwarder.run_once().await, forwarded(1, 1, false));
    assert_eq!(delivered(pool).await, Vec::<String>::new());
    assert_eq!(forwarder.run_once().await, forwarded(2, 1, true));
    // Nor in a batch of one, which still takes them.
    forwarder.settings.batch_events = 1;
    insert(pool, "b", 3, AUDIENCE).await;
    seal(pool).await;
    assert_eq!(forwarder.run_once().await, forwarded(3, 1, true));
    // The byte limit counts the records.
    forwarder.settings.batch_events = 500;
    append(pool, "success").await;
    insert(pool, "c", 3, AUDIENCE).await;
    seal(pool).await;
    forwarder.settings.batch_bytes = 1_000;
    assert_eq!(forwarder.run_once().await, forwarded(4, 1, false));
    assert_eq!(forwarder.run_once().await, forwarded(5, 1, true));
    let counts: Vec<usize> = acceptors
        .reports()
        .await
        .iter()
        .map(|report| messages(&report.data).len())
        .collect();
    assert_eq!(counts, [1, 4, 4, 1, 4]);
    assert_eq!(delivered(pool).await.len(), 9);
    db.drop().await;
}

/// Records that are not the ones sealed (one removed behind the database's
/// guard) and a record without a frame are alerted and neither stalls: the
/// record without a frame goes as its `id` and hash, and counts as
/// delivered.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_mismatch_and_a_stub_are_alerted_and_do_not_stall() {
    let db = Db::create().await;
    let pool = db.pool();
    let fixture = Fixture::load();
    let acceptor = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
    let mut forwarder = ready(pool, &fixture, acceptor.address).await;
    insert(pool, "a", 2, AUDIENCE).await;
    seal(pool).await;
    run(
        pool,
        "ALTER TABLE issuance_record DISABLE TRIGGER issuance_record_delete_after_delivery",
    )
    .await;
    run(pool, "DELETE FROM issuance_record WHERE jti = 'a2'").await;
    // 2048 control characters are six bytes each in the JSON.
    insert(pool, "big", 1, "repeat(chr(1), 2048)").await;
    seal(pool).await;
    let big: i64 = sqlx::query_scalar("SELECT id FROM issuance_record WHERE jti = 'big1'")
        .fetch_one(pool)
        .await
        .unwrap();
    let capture = Capture::start();
    assert_eq!(forwarder.run_once().await, forwarded(2, 2, true));
    let logs = capture.logs();
    drop(capture);
    let data = acceptor.report().await.data;
    assert_eq!(
        groups(&data),
        [
            (names("a", 1..=1), false),
            (vec![format!("stub {big}")], true)
        ]
    );
    let mismatches: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains("issuance_record.seal_mismatch"))
        .collect();
    assert_eq!(mismatches.len(), 1, "{logs}");
    assert!(mismatches[0].contains("sequence=1"), "{logs}");
    assert!(mismatches[0].contains("records=1"), "{logs}");
    assert!(
        logs.contains("issuance_record.unframeable") && logs.contains("stubbed=1"),
        "{logs}"
    );
    assert!(!logs.contains("big1"), "{logs}");
    assert_eq!(delivered(pool).await, ["a1", "big1"]);
    db.drop().await;
}

/// Seals every unsealed record with one event `id`, as no sealer does: any
/// number of records, and a digest that is not theirs. Returns the event's
/// `sequence`.
async fn seal_unsealed(pool: &PgPool, id: &str) -> i64 {
    let mut transaction = pool.begin().await.unwrap();
    let event = test_support::append_audit_event(
        &mut transaction,
        &NewAuditEvent {
            id: id.into(),
            tenant_id: None,
            timestamp: std::time::SystemTime::now(),
            actor: AuditActor::System,
            action: "issuance_record.seal".into(),
            object_id: "0".repeat(64),
            previous_revision: None,
            new_revision: None,
            outcome: "success".into(),
        },
    )
    .await
    .unwrap();
    sqlx::query("UPDATE issuance_record SET seal_sequence = $1 WHERE seal_sequence IS NULL")
        .bind(event.sequence)
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    event.sequence
}

/// A seal naming more records than one group carries (written behind the
/// sealer's back) sends a group's worth and marks those; the sealer takes
/// the rest again once the cursor passed their event.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_records_past_a_groups_size_are_sealed_again() {
    let db = Db::create().await;
    let pool = db.pool();
    let fixture = Fixture::load();
    let behaviours = vec![Behaviour::Clean; 2];
    let acceptors = Acceptors::start(&fixture, "server_localhost", behaviours).await;
    let mut forwarder = ready(pool, &fixture, acceptors.address).await;
    insert(pool, "a", 103, AUDIENCE).await;
    seal_unsealed(pool, "aud_1").await;
    // Nothing waits while the event is ahead of the cursor.
    assert_eq!(
        seal_issuance_records(pool, &RandomIds::new(), 1)
            .await
            .unwrap(),
        None
    );
    let capture = Capture::start();
    assert_eq!(forwarder.run_once().await, forwarded(1, 1, true));
    assert!(
        capture.logs().contains("more_than_a_seal=true"),
        "{}",
        capture.logs()
    );
    drop(capture);
    assert_eq!(delivered(pool).await, names("a", 1..=100));
    assert_eq!(seal(pool).await, 2);
    assert_eq!(forwarder.run_once().await, forwarded(2, 1, true));
    let reports = acceptors.reports().await;
    assert_eq!(groups(&reports[1].data), [(names("a", 101..=103), true)]);
    assert_eq!(delivered(pool).await.len(), 103);
    db.drop().await;
}

/// A batch the sink did not confirm, and a lost lease, mark nothing; the
/// failure names the undelivered records.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_unconfirmed_batch_and_a_lost_lease_mark_nothing() {
    let db = Db::create().await;
    let pool = db.pool();
    let fixture = Fixture::load();
    let behaviours = vec![Behaviour::NeverReplyToClose];
    let acceptors = Acceptors::start(&fixture, "server_localhost", behaviours).await;
    let mut forwarder = ready(pool, &fixture, acceptors.address).await;
    insert(pool, "a", 3, AUDIENCE).await;
    let sealed = seal(pool).await;
    let capture = Capture::start();
    assert_eq!(
        forwarder.run_once().await,
        Cycle::Failed(StepKind::PeerSilent)
    );
    assert!(
        capture.logs().contains("undelivered_records=3"),
        "{}",
        capture.logs()
    );
    drop(capture);
    assert_eq!(delivered(pool).await, Vec::<String>::new());

    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM issuance_record")
        .fetch_all(pool)
        .await
        .unwrap();
    let marks = [Delivered {
        seal_sequence: sealed,
        ids,
    }];
    let holder = &forwarder.holder;
    let Lease::Held(_, bound) = cursor::acquire(pool, holder).await.unwrap() else {
        panic!("the lease is held");
    };
    // The policy row moved on: nothing is marked, and the lease is not
    // extended.
    let expiry = "SELECT lease_expires_at::text FROM audit_sink_cursor";
    let before: String = sqlx::query_scalar(expiry).fetch_one(pool).await.unwrap();
    policy(pool, Some([7; 32])).await;
    assert!(!cursor::confirm_drained(pool, holder, &marks).await.unwrap());
    let after: String = sqlx::query_scalar(expiry).fetch_one(pool).await.unwrap();
    assert_eq!(after, before);
    assert_eq!(delivered(pool).await, Vec::<String>::new());
    policy(pool, Some(holder.digest)).await;
    run(
        pool,
        "UPDATE audit_sink_cursor SET lease_expires_at = now() - interval '1 second'",
    )
    .await;
    let hash = bound.hash.unwrap();
    assert!(
        !cursor::advance(pool, holder, 0, 1, &hash, &marks)
            .await
            .unwrap()
    );
    assert!(!cursor::confirm_drained(pool, holder, &marks).await.unwrap());
    assert_eq!(delivered(pool).await, Vec::<String>::new());
    assert_eq!(cursor_row(pool).await.acked_sequence, 0);
    db.drop().await;
}

/// The report of the undelivered records, read past the cycle, changes no
/// outcome: with the records locked, a confirmed batch is forwarded and a
/// failed one keeps its step and counts once.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_locked_record_table_changes_no_cycles_outcome() {
    let db = Db::create().await;
    let pool = db.pool();
    let fixture = Fixture::load();
    let behaviours = vec![Behaviour::Clean, Behaviour::NeverReplyToClose];
    let acceptors = Acceptors::start(&fixture, "server_localhost", behaviours).await;
    let mut forwarder = ready(pool, &fixture, acceptors.address).await;
    // The report's read waits longer than the whole cycle may take.
    forwarder.settings.batch_total = Duration::from_secs(2);
    forwarder.settings.close = Duration::from_millis(500);
    forwarder.settings.timeouts.statement = Duration::from_secs(3);
    let mut lock = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE issuance_record IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    append(pool, "success").await;
    assert_eq!(forwarder.run_once().await, forwarded(1, 1, true));
    append(pool, "success").await;
    assert_eq!(
        forwarder.run_once().await,
        Cycle::Failed(StepKind::PeerSilent)
    );
    assert_eq!(forwarder.status().consecutive_failures, 1);
    lock.rollback().await.unwrap();
    db.drop().await;
}

/// A seal event the cursor passed without its records (as a forwarder
/// older than part 5c sent it) has them sealed again, counted as waiting.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn records_the_cursor_passed_are_sealed_and_sent_again() {
    let db = Db::create().await;
    let pool = db.pool();
    let fixture = Fixture::load();
    let behaviours = vec![Behaviour::Clean];
    let acceptors = Acceptors::start(&fixture, "server_localhost", behaviours).await;
    let mut forwarder = ready(pool, &fixture, acceptors.address).await;
    insert(pool, "a", 2, AUDIENCE).await;
    assert_eq!(seal(pool).await, 1);
    // Passed: the cursor stands on the event and nothing is marked.
    let Lease::Held(_, bound) = cursor::acquire(pool, &forwarder.holder).await.unwrap() else {
        panic!("the lease is free");
    };
    assert!(
        cursor::advance(pool, &forwarder.holder, 0, 1, &bound.hash.unwrap(), &[])
            .await
            .unwrap()
    );
    insert(pool, "b", 1, AUDIENCE).await;
    assert_eq!(
        seal_issuance_records(pool, &RandomIds::new(), 3)
            .await
            .unwrap(),
        Some(3)
    );
    assert_eq!(forwarder.run_once().await, forwarded(2, 1, true));
    let reports = acceptors.reports().await;
    let mut both = names("a", 1..=2);
    both.push("b1".into());
    assert_eq!(groups(&reports[0].data), [(both.clone(), true)]);
    assert_eq!(delivered(pool).await, both);
    db.drop().await;
}

/// An old undelivered record is alerted when the cursor advances past
/// events, once in the repeat interval.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_record_left_undelivered_behind_an_advancing_cursor_is_alerted() {
    let db = Db::create().await;
    let pool = db.pool();
    let fixture = Fixture::load();
    let behaviours = vec![Behaviour::Clean; 3];
    let acceptors = Acceptors::start(&fixture, "server_localhost", behaviours).await;
    let mut forwarder = ready(pool, &fixture, acceptors.address).await;
    // Never sealed here: it stays undelivered.
    insert(pool, "a", 1, AUDIENCE).await;
    let stale = |logs: &str| logs.matches("issuance_record.delivery_stale").count();
    let capture = Capture::start();
    append(pool, "success").await;
    assert_eq!(forwarder.run_once().await, forwarded(1, 1, true));
    assert_eq!(stale(&capture.logs()), 0, "{}", capture.logs());
    forwarder.settings.stale_after = Duration::ZERO;
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    append(pool, "success").await;
    assert_eq!(forwarder.run_once().await, forwarded(2, 1, true));
    append(pool, "success").await;
    assert_eq!(forwarder.run_once().await, forwarded(3, 1, true));
    assert_eq!(stale(&capture.logs()), 1, "{}", capture.logs());
    assert!(
        capture.logs().contains("undelivered_records=1"),
        "{}",
        capture.logs()
    );
    drop(capture);
    db.drop().await;
}

/// Undelivered records at half the bound are alerted by the lease holder,
/// also when its delivery fails, once in the repeat interval. A forwarder
/// without the lease alerts nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_lease_holder_alerts_a_backlog_at_half_the_bound() {
    let db = Db::create().await;
    let pool = db.pool();
    let fixture = Fixture::load();
    let mut behaviours = vec![Behaviour::NeverReplyToClose; 4];
    behaviours.push(Behaviour::Clean);
    let acceptors = Acceptors::start(&fixture, "server_localhost", behaviours).await;
    let mut forwarder = ready(pool, &fixture, acceptors.address).await;
    insert(pool, "a", 3, AUDIENCE).await;
    seal(pool).await;
    let half = |logs: &str| logs.matches("issuance_record.backlog_half_bound").count();
    let bound = |rows| IssuanceBound::new(rows, Duration::from_secs(3600)).unwrap();
    let failed = Cycle::Failed(StepKind::PeerSilent);
    let capture = Capture::start();
    // Three records are under half of seven, and at half of six.
    forwarder.settings.bound = bound(7);
    assert_eq!(forwarder.run_once().await, failed);
    assert_eq!(half(&capture.logs()), 0, "{}", capture.logs());
    forwarder.settings.bound = bound(6);
    assert_eq!(forwarder.run_once().await, failed);
    assert_eq!(forwarder.run_once().await, failed);
    assert_eq!(half(&capture.logs()), 1, "{}", capture.logs());
    assert!(
        capture.logs().contains("max_records=6"),
        "{}",
        capture.logs()
    );
    drop(capture);

    // Few records, and the oldest past half of the bound's age.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    forwarder.settings.bound = IssuanceBound::new(1_000, Duration::from_secs(2)).unwrap();
    forwarder.settings.repeat = Duration::ZERO;
    let capture = Capture::start();
    assert_eq!(forwarder.run_once().await, failed);
    assert_eq!(half(&capture.logs()), 1, "{}", capture.logs());
    drop(capture);

    let mut other = super::tests::forwarder(pool, &fixture, acceptors.address, quick());
    other.settings.bound = bound(6);
    let capture = Capture::start();
    assert_eq!(other.run_once().await, Cycle::Busy);
    assert_eq!(half(&capture.logs()), 0, "{}", capture.logs());
    // Nor does one whose lease ran out before the cursor advanced.
    forwarder.holder.ttl = Duration::from_millis(1);
    forwarder.settings.bound = bound(6);
    assert_eq!(forwarder.run_once().await, Cycle::LeaseLost);
    assert_eq!(half(&capture.logs()), 0, "{}", capture.logs());
    drop(capture);
    db.drop().await;
}

/// While no lease is live, the sealing task's look raises the half-bound
/// alert, by number or by age; while one is, it leaves it to the holder.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_backlog_no_lease_covers_is_alerted() {
    let db = Db::create().await;
    let pool = db.pool();
    let fixture = Fixture::load();
    let acceptors = Acceptors::start(&fixture, "server_localhost", Vec::new()).await;
    let forwarder = ready(pool, &fixture, acceptors.address).await;
    insert(pool, "a", 3, AUDIENCE).await;
    let half = |logs: &str| logs.matches("issuance_record.backlog_half_bound").count();
    let bound = |rows, seconds| IssuanceBound::new(rows, Duration::from_secs(seconds)).unwrap();
    let capture = Capture::start();
    alert_unheld_backlog(pool, &bound(7, 3600)).await;
    assert_eq!(half(&capture.logs()), 0, "{}", capture.logs());
    alert_unheld_backlog(pool, &bound(6, 3600)).await;
    assert_eq!(half(&capture.logs()), 1, "{}", capture.logs());
    // Past half of 3 s only with the age's fraction of a second kept.
    tokio::time::sleep(Duration::from_millis(1_600)).await;
    alert_unheld_backlog(pool, &bound(1_000, 3)).await;
    assert_eq!(half(&capture.logs()), 2, "{}", capture.logs());

    let Lease::Held(..) = cursor::acquire(pool, &forwarder.holder).await.unwrap() else {
        panic!("the lease is free");
    };
    alert_unheld_backlog(pool, &bound(6, 3600)).await;
    assert_eq!(half(&capture.logs()), 2, "{}", capture.logs());
    run(
        pool,
        "UPDATE audit_sink_cursor SET lease_expires_at = now() - interval '1 second'",
    )
    .await;
    alert_unheld_backlog(pool, &bound(6, 3600)).await;
    assert_eq!(half(&capture.logs()), 3, "{}", capture.logs());
    drop(capture);

    // The task raises it on its own, with the bound it is given: here for a
    // record past half of 25 hours.
    run(pool, "ALTER TABLE issuance_record DISABLE TRIGGER USER").await;
    run(
        pool,
        "UPDATE issuance_record SET issued_at = now() - interval '13 hours'",
    )
    .await;
    let capture = Capture::start();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = SealTask::spawn(pool.clone(), bound(1_000, 25 * 3600), async {
        let _ = stopped.await;
    });
    let alerted = tokio::time::timeout(Duration::from_secs(10), async {
        while half(&capture.logs()) == 0 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(alerted.is_ok(), "{}", capture.logs());
    assert!(
        capture.logs().contains("max_seconds=90000"),
        "{}",
        capture.logs()
    );
    stop.send(()).unwrap();
    task.wait().await;
    drop(capture);
    db.drop().await;
}

/// With delivered records behind the cursor and a backlog sealed ahead of
/// it, the sealer finds that no record was passed from the
/// `(seal_sequence, id)` index of the undelivered rows, reading neither; and
/// the pruning reads the records past their retention by `delivered_at`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_sealers_look_for_passed_records_uses_its_index() {
    let db = Db::create().await;
    let pool = db.pool();
    // 20,000 delivered records, 5,000 of them past their retention, and a
    // backlog of 5,000 above the cursor, 100 to a seal, written past the
    // triggers. With `id` as a second column
    // of `0023`'s index, the planner already reads the delivered history of a
    // table this small.
    insert(pool, "a", 25_000, AUDIENCE).await;
    run(pool, "ALTER TABLE issuance_record DISABLE TRIGGER USER").await;
    run(
        pool,
        "UPDATE issuance_record SET seal_sequence = (id - 1) / 100 + 1, \
             delivered_at = CASE WHEN id <= 5000 THEN now() - interval '721 hours' \
                 WHEN id <= 20000 THEN now() END",
    )
    .await;
    run(pool, "ALTER TABLE audit_sink_cursor DISABLE TRIGGER USER").await;
    run(
        pool,
        "UPDATE audit_sink_cursor SET acked_sequence = 200, \
             acked_hash = sha256(''::bytea)",
    )
    .await;
    run(pool, "ANALYZE issuance_record").await;
    for (sql, limit) in [(PASSED, 100), (WAITING, 100)] {
        let plan: Vec<String> = sqlx::query_scalar(AssertSqlSafe(format!(
            "EXPLAIN (COSTS OFF) {}",
            sql.replace("$1", &limit.to_string())
        )))
        .fetch_all(pool)
        .await
        .unwrap();
        let plan = plan.join("\n");
        assert!(
            plan.contains("issuance_record_undelivered_seal_idx")
                && !plan.contains("issuance_record_seal_sequence_idx"),
            "{plan}"
        );
    }
    let plan: Vec<String> = sqlx::query_scalar(AssertSqlSafe(format!(
        "EXPLAIN (COSTS OFF) {}",
        PRUNE.replace("$1", "1000")
    )))
    .fetch_all(pool)
    .await
    .unwrap();
    let plan = plan.join("\n");
    assert!(
        plan.contains("issuance_record_delivered_at_idx") && !plan.contains("Seq Scan"),
        "{plan}"
    );
    db.drop().await;
}

/// The variable that makes
/// [`the_bound_and_the_pruning_under_a_held_snapshot`] run.
const MEASURE_VAR: &str = "SKYOAUTH_MEASURE_ISSUANCE";

/// A measurement, not a check (condition 8 of the issuance log proposal):
/// the time of the bound's query and of one prune batch over 1,000,000
/// records while a `REPEATABLE READ` snapshot keeps the dead index entries
/// of 900,000 of them, delivered since. It runs only with [`MEASURE_VAR`]
/// set.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_bound_and_the_pruning_under_a_held_snapshot() {
    if std::env::var_os(MEASURE_VAR).is_none() {
        return;
    }
    let db = Db::create().await;
    let pool = db.pool();
    insert(pool, "a", 1_000_000, AUDIENCE).await;
    // Only the guard that would refuse the synthetic update: the prune runs
    // with its own row trigger.
    run(
        pool,
        "ALTER TABLE issuance_record DISABLE TRIGGER issuance_record_transition",
    )
    .await;
    run(pool, "ANALYZE issuance_record").await;
    let bound = async |state: &str| {
        for _ in 0..3 {
            let started = Instant::now();
            sqlx::query(BACKLOG)
                .bind(PgInterval {
                    months: 0,
                    days: 0,
                    microseconds: 1_800_000_000_000_000,
                })
                .bind(PgInterval {
                    months: 0,
                    days: 1,
                    microseconds: 0,
                })
                .fetch_one(pool)
                .await
                .unwrap();
            eprintln!("the bound's query, {state}: {:?}", started.elapsed());
        }
    };
    let prune = async |state: &str| {
        let started = Instant::now();
        let deleted = sqlx::query(PRUNE)
            .bind(1000_i64)
            .execute(pool)
            .await
            .unwrap()
            .rows_affected();
        eprintln!(
            "a prune of {deleted} records, {state}: {:?}",
            started.elapsed()
        );
    };
    bound("1,000,000 undelivered").await;

    let mut held = pool.begin().await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *held)
        .await
        .unwrap();
    sqlx::query("SELECT 1 FROM issuance_record LIMIT 1")
        .execute(&mut *held)
        .await
        .unwrap();
    run(
        pool,
        "UPDATE issuance_record SET seal_sequence = 1, \
             delivered_at = now() - interval '721 hours' WHERE id <= 900000",
    )
    .await;
    run(pool, "ANALYZE issuance_record").await;
    bound("900,000 delivered under the snapshot").await;
    prune("first").await;
    for _ in 0..200 {
        sqlx::query(PRUNE)
            .bind(1000_i64)
            .execute(pool)
            .await
            .unwrap();
    }
    prune("after 200,000 more under the snapshot").await;
    bound("201,000 pruned under the snapshot").await;
    held.commit().await.unwrap();
    bound("the snapshot released").await;
    run(pool, "VACUUM issuance_record").await;
    bound("vacuumed").await;
    db.drop().await;
}
