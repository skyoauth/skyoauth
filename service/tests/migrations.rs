//! Migration runner safety properties against a real PostgreSQL server.
//!
//! These tests need `SKYOAUTH_IT_DATABASE_URL`, a URL for a role that may
//! create databases; each test creates and drops its own database. They are
//! `#[ignore]`d, so runs without a database report them as ignored; run them
//! with `cargo nextest run --run-ignored all` (as the `service-nextest` CI
//! job does) or `cargo test -- --include-ignored`. An ignored test that is
//! run without the variable fails loudly instead of passing vacuously.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::time::Duration;

use common::TestDb;
use skyoauth_service::persistence::{self, MIGRATOR, MigrateError, PgPool};
use sqlx::migrate::Migrate;

async fn applied(pool: &PgPool) -> Vec<(i64, bool, String)> {
    sqlx::query_as(
        "SELECT version, success, installed_on::text FROM _sqlx_migrations ORDER BY version",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

fn embedded_versions() -> Vec<i64> {
    MIGRATOR.iter().map(|m| m.version).collect()
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn applies_in_order_exactly_once_and_rerun_is_a_no_op() {
    let db = TestDb::create().await;
    let pool = db.pool().await;

    persistence::migrate(&pool).await.unwrap();
    let first = applied(&pool).await;
    let versions: Vec<i64> = first.iter().map(|(v, _, _)| *v).collect();
    assert_eq!(versions, embedded_versions());
    assert!(first.iter().all(|(_, success, _)| *success));

    persistence::migrate(&pool).await.unwrap();
    assert_eq!(applied(&pool).await, first);

    let product: String = sqlx::query_scalar("SELECT product FROM schema_info")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(product, "skyoauth");
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn modified_applied_migration_is_refused() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();

    sqlx::query("UPDATE _sqlx_migrations SET checksum = '\\x00' WHERE version = 1")
        .execute(&pool)
        .await
        .unwrap();
    let err = persistence::migrate(&pool).await.unwrap_err();
    assert!(matches!(err, MigrateError::VersionMismatch(1)), "{err:?}");
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn refused_run_releases_the_migration_lock() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let replica = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    sqlx::query("UPDATE _sqlx_migrations SET checksum = '\\x00' WHERE version = 1")
        .execute(&pool)
        .await
        .unwrap();

    // A refused run must not leave the advisory lock held by a pooled
    // connection: retries on the same pool and runs by another replica would
    // then wait forever.
    for pool in [&pool, &pool, &replica, &pool] {
        let result = tokio::time::timeout(Duration::from_secs(10), persistence::migrate(pool))
            .await
            .expect("migrate hung: the advisory lock is still held");
        assert!(
            matches!(result, Err(MigrateError::VersionMismatch(1))),
            "{result:?}"
        );
    }
    db.drop([pool, replica]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn database_newer_than_the_binary_is_refused() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();

    // As if a newer binary had applied one more migration.
    let newer = embedded_versions().last().unwrap() + 1;
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
         VALUES ($1, 'from a newer binary', true, '\\x00', 0)",
    )
    .bind(newer)
    .execute(&pool)
    .await
    .unwrap();
    let err = persistence::migrate(&pool).await.unwrap_err();
    assert!(
        matches!(err, MigrateError::VersionMissing(v) if v == newer),
        "{err:?}"
    );
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn partially_applied_migration_is_refused() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();

    // As if migration 1 had failed part-way on a store without
    // transactional DDL.
    sqlx::query("UPDATE _sqlx_migrations SET success = false WHERE version = 1")
        .execute(&pool)
        .await
        .unwrap();
    let err = persistence::migrate(&pool).await.unwrap_err();
    assert!(matches!(err, MigrateError::Dirty(1)), "{err:?}");
    db.drop([pool]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn concurrent_runners_apply_each_migration_once() {
    let db = TestDb::create().await;
    let mut pools = Vec::new();
    for _ in 0..4 {
        pools.push(db.pool().await);
    }

    // Each runner uses its own pool, as separate replicas would.
    let runs: Vec<_> = pools
        .iter()
        .cloned()
        .map(|pool| tokio::spawn(async move { persistence::migrate(&pool).await }))
        .collect();
    for run in runs {
        run.await.unwrap().unwrap();
    }
    let versions: Vec<i64> = applied(&pools[0])
        .await
        .iter()
        .map(|(v, _, _)| *v)
        .collect();
    assert_eq!(versions, embedded_versions());
    db.drop(pools).await;
}

fn sqlstate(err: Option<&sqlx::Error>) -> Option<String> {
    let code = err?.as_database_error()?.code()?;
    Some(code.into_owned())
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_held_migration_lock_fails_the_run_after_the_bounded_wait() {
    let db = TestDb::create().await;
    let holder_pool = db.pool().await;
    let pool = db.pool().await;
    let wait = Duration::from_millis(200);

    // sqlx's own lock call, so this holds the lock a runner takes.
    let mut holder = holder_pool.acquire().await.unwrap();
    holder.lock().await.unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(20),
        persistence::migrate_within(&pool, wait),
    )
    .await
    .expect("the wait for the migration lock is not bounded");
    let Err(MigrateError::Execute(err)) = result else {
        panic!("{result:?}");
    };
    assert_eq!(sqlstate(Some(&err)).as_deref(), Some("55P03"), "{err}");

    holder.unlock().await.unwrap();
    drop(holder);
    persistence::migrate_within(&pool, wait).await.unwrap();
    db.drop([holder_pool, pool]).await;
}

/// The grants step takes its own advisory lock before it looks at anything
/// else, so the role named here does not need to exist.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_held_grants_lock_fails_the_grants_step_after_the_bounded_wait() {
    let db = TestDb::create().await;
    let holder_pool = db.pool().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();

    let mut holder = holder_pool.begin().await.unwrap();
    // The key at the head of `runtime_privileges.sql`.
    sqlx::query("SELECT pg_advisory_xact_lock(8316874656153171048)")
        .execute(&mut *holder)
        .await
        .unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(20),
        persistence::apply_runtime_privileges_within(
            &pool,
            "no_such_runtime_role",
            Duration::from_millis(200),
        ),
    )
    .await
    .expect("the wait for the grants lock is not bounded");
    let err = result.unwrap_err();
    assert_eq!(
        sqlstate(err.database_error()).as_deref(),
        Some("55P03"),
        "{err}"
    );
    holder.rollback().await.unwrap();
    db.drop([holder_pool, pool]).await;
}

/// Runs each write on one connection, after `setup`, and checks that the
/// append-only guard rejects it with SQLSTATE SK001 and leaves the row.
async fn assert_append_only(pool: &PgPool, setup: &'static str) {
    let mut conn = pool.acquire().await.unwrap();
    sqlx::raw_sql(setup).execute(&mut *conn).await.unwrap();
    for statement in [
        "UPDATE schema_info SET created_at = now()",
        "DELETE FROM schema_info",
        "TRUNCATE schema_info",
    ] {
        let err = sqlx::query(statement)
            .execute(&mut *conn)
            .await
            .unwrap_err();
        let code = err.as_database_error().and_then(|e| e.code());
        assert_eq!(code.as_deref(), Some("SK001"), "{setup} {statement}: {err}");
    }
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM schema_info")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(rows, 1);
    conn.close().await.unwrap();
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn append_only_guard_rejects_update_delete_and_truncate() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    // No session setup: this runs in the default replication mode and
    // needs no superuser.
    assert_append_only(&pool, "SELECT 1").await;
    db.drop([pool]).await;
}

/// `ENABLE ALWAYS` keeps the guard firing in replica mode, which would
/// otherwise skip ordinary triggers. Setting the mode needs a superuser or
/// `SET` on the parameter.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn append_only_guard_holds_under_replica_role() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    assert_append_only(&pool, "SET session_replication_role = replica").await;
    db.drop([pool]).await;
}
