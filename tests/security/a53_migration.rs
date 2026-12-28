//! A53's M1b stage, forward migration
//! (docs/testing/conformance-layout.md, Q4): the dormant impersonation
//! record is unchanged by a migration over the repository's own chain, from
//! a database seeded at an earlier version to head, and the database still
//! refuses an active copy of it.
//!
//! The start is [`SEEDED_AT`], the first version that holds grants. The
//! rows are those the registry's writers store on a database at head, in
//! the tables and columns version [`SEEDED_AT`] has, inserted as a data
//! restore inserts them (`session_replication_role = replica`: the checks
//! and the `ENABLE ALWAYS` triggers still run). Then `persistence::migrate`,
//! as `skyoauth-service migrate` runs it, applies the rest, so a migration
//! added later is covered without an edit here.
//!
//! Not covered: an upgrade from a released schema (there is no tagged
//! release; `run_to` applies the migrations' current text,
//! service/migrations/README.md, "Conventions"), and the startup and import
//! refusal of an active record after the migration (A53's M2 stage).

use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::persistence::{
    self, MIGRATOR, PgPool,
    registry::{ActivationState, Status},
};
use sqlx::AssertSqlSafe;

use super::a53::restore_copy;
use super::grant_fixture::{CREATE_REFUSALS, assert_stored, assert_unchanged, dormant, tenant};

/// The version the old database is seeded at: `0004` creates the grants.
const SEEDED_AT: i64 = 4;

/// The record's tables, each with its column of the grant's ID.
const RECORD: [(&str, &str); 3] = [
    ("service_grant", "id"),
    ("service_grant_binding", "grant_id"),
    ("service_grant_resource_server", "grant_id"),
];

/// The tables of `pool`, without sqlx's own and the audit chain's: no grant
/// refers to an event, and an event is stored only onto its chain's head.
async fn tables(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT tablename::text FROM pg_tables \
         WHERE schemaname = 'public' AND tablename <> '_sqlx_migrations' AND NOT starts_with(tablename, 'audit_') \
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Copies every row of `from` into the tables `to` has, each row's columns
/// those of `to`'s table, in one transaction. A row the migrations
/// themselves stored is kept.
async fn restore_rows(from: &PgPool, to: &PgPool) {
    let mut transaction = to.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *transaction)
        .await
        .unwrap();
    for table in tables(to).await {
        let rows: String = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT coalesce(jsonb_agg(to_jsonb(t)), '[]')::text FROM \"{table}\" t"
        )))
        .fetch_one(from)
        .await
        .unwrap();
        sqlx::query(AssertSqlSafe(format!(
            "INSERT INTO \"{table}\" \
             SELECT * FROM jsonb_populate_recordset(NULL::\"{table}\", $1::jsonb) \
             ON CONFLICT DO NOTHING"
        )))
        .bind(rows)
        .execute(&mut *transaction)
        .await
        .unwrap_or_else(|error| panic!("{table}: {error}"));
    }
    transaction.commit().await.unwrap();
}

/// The columns of `table`.
async fn columns(pool: &PgPool, table: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns \
         WHERE table_schema = 'public' AND table_name = $1 ORDER BY 1",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The rows of `table` whose `key` is the grant `id`, as `columns` only, in
/// a fixed order. A column that is gone reads as JSON `null`.
async fn rows(pool: &PgPool, table: &str, key: &str, id: &str, columns: &[String]) -> Vec<String> {
    sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT (SELECT jsonb_object_agg(c, to_jsonb(t) -> c) FROM unnest($2::text[]) c)::text \
         FROM \"{table}\" t WHERE t.{key} = $1 ORDER BY 1"
    )))
    .bind(id)
    .bind(columns)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Each [`RECORD`] table's columns and rows of the grant `id`.
async fn snapshot(pool: &PgPool, id: &str) -> Vec<(Vec<String>, Vec<String>)> {
    let mut snapshot = Vec::new();
    for (table, key) in RECORD {
        let columns = columns(pool, table).await;
        let rows = rows(pool, table, key, id, &columns).await;
        assert_eq!(rows.len(), 1, "{table}");
        snapshot.push((columns, rows));
    }
    snapshot
}

/// The versions applied to `pool`'s database.
async fn applied(pool: &PgPool) -> Vec<i64> {
    sqlx::query_scalar("SELECT version FROM _sqlx_migrations ORDER BY 1")
        .fetch_all(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn a53_pos_dormant_record_unchanged_across_a_forward_migration() {
    // The record and all it refers to, as the registry writes them.
    let (donor, donor_pool) = tenant().await;
    let stored = assert_stored(&donor_pool, &dormant("grt_imp")).await;

    let old = TestDb::create_unmigrated().await;
    let pool = old.pool().await;
    MIGRATOR.run_to(SEEDED_AT, &pool).await.unwrap();
    restore_rows(&donor_pool, &pool).await;
    donor.drop([donor_pool]).await;
    let before = snapshot(&pool, "grt_imp").await;
    assert_eq!(applied(&pool).await.last(), Some(&SEEDED_AT));

    persistence::migrate(&pool).await.unwrap();
    let head: Vec<i64> = MIGRATOR.iter().map(|migration| migration.version).collect();
    assert_eq!(applied(&pool).await, head);
    assert!(head.last() > Some(&SEEDED_AT), "nothing was migrated");

    for ((table, key), (columns, old_rows)) in RECORD.into_iter().zip(before) {
        assert_eq!(
            rows(&pool, table, key, "grt_imp", &columns).await,
            old_rows,
            "{table}"
        );
    }
    // The service at head reads the same record.
    assert_unchanged(&pool, &stored).await;

    // It still cannot be made active, by a restore that skips triggers
    // either; the control is the same copy left dormant.
    for (index, (status, activation_state, constraint)) in CREATE_REFUSALS.into_iter().enumerate() {
        for replica in [false, true] {
            let id = format!("grt_restored_{index}_{replica}");
            let error = restore_copy(&pool, &id, status, activation_state, replica)
                .await
                .expect_err("an active record was stored");
            let refused = error.as_database_error().expect("a database error");
            assert_eq!(refused.constraint(), Some(constraint), "{id}: {error}");
        }
    }
    restore_copy(
        &pool,
        "grt_restored_dormant",
        Status::Disabled,
        ActivationState::RequiresReapproval,
        true,
    )
    .await
    .unwrap();
    old.drop([pool]).await;
}
