//! The monotonic trigger of the `0012_audit_sink_cursor` migration against a
//! real PostgreSQL server (D6b of `docs/proposals/audit-sink-forwarder.md`,
//! "The monotonic trigger"): `audit_sink_cursor_monotonic` refuses, with
//! `SK001`, an `UPDATE` of the cursor that changes `acked_sequence`
//!
//! - to a value above the audit chain head's `sequence`, or at all when the
//!   head row is missing, a decrease included; and
//! - to a lower value while `config_digest` is not distinct from its old
//!   value, `NULL` before and after included.
//!
//! A decrease that changes the digest (to another one, to `NULL` or from
//! `NULL`) is the one decrease allowed, and an update that leaves
//! `acked_sequence` as it is (a lease acquire, renewal or release) is not
//! checked and reads no table. The trigger is `ENABLE ALWAYS`, so the rules
//! hold in replica mode; its function pins `search_path` and names the
//! head with its schema, so neither a temporary table nor operators on the
//! caller's `search_path` change what it sees; it runs with the caller's
//! privileges; and it reads the head without a lock, so it neither waits
//! for nor sees an append that has not committed. The row is never deleted
//! or truncated, in either replication mode.
//!
//! Every refusal is checked for its code, its message (the migration's
//! own text) and the function that raised it, by its identifier, never by
//! PostgreSQL's wording, which `lc_messages` translates; the row is read
//! back unchanged.
//!
//! A missing head row, and a cursor above an existing head, cannot be
//! reached through the guards: the head is a singleton seeded by `0002`
//! that only advances by one (`audit_chain_head_advance`), and
//! `audit_chain_head_no_delete` and `_no_truncate` are `ENABLE ALWAYS`.
//! The tests reach them as the table owner, in a transaction that disables
//! the head's delete or advance guard, deletes the row or lowers the head,
//! and is always rolled back.
//!
//! The function names the head with the schema the migration ran in; one
//! test migrates into a schema whose quoted name needs `%I` and holds `$$`.
//!
//! These tests need `SKYOAUTH_IT_DATABASE_URL` (see `common/mod.rs`); each
//! test creates and drops its own database. The two tests that run in
//! replica mode (`replica_mode_keeps_every_rule` and
//! `the_cursor_row_is_never_deleted_or_truncated`) need `SET` on
//! `session_replication_role`, and the shadowing and privilege tests
//! `CREATEROLE` (`common/mod.rs`).
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use common::TestDb;
use skyoauth_service::persistence::{self, PgPool};
use sqlx::{
    AssertSqlSafe, Connection, Executor, PgConnection, Postgres, postgres::PgDatabaseError,
};

/// The function and trigger `0012` adds for the rule.
const FUNCTION: &str = "skyoauth_audit_sink_cursor_monotonic";
const TRIGGER: &str = "audit_sink_cursor_monotonic";

/// The audit chain head of [`migrated`]: events 1 to 5.
const HEAD: i64 = 5;

/// Sink configuration digests: `A` and `B` the cursor is put under,
/// `SCRATCH` only by [`put`] on its way.
const A: u8 = 0xa1;
const B: u8 = 0xb2;
const SCRATCH: u8 = 0xff;

/// Opens a transaction in which the audit chain head row is missing: the
/// table owner disables the head's delete guard and deletes the row. The
/// transaction is always rolled back. The head is named with its schema,
/// since some tests shadow it with a temporary table.
const NO_HEAD: &str = "BEGIN;
    ALTER TABLE public.audit_chain_head DISABLE TRIGGER audit_chain_head_no_delete;
    DELETE FROM public.audit_chain_head; ";

/// The head [`LOWER_HEAD`] lowers it to.
const LOWERED: i64 = 3;

/// Opens a transaction in which the audit chain head is at [`LOWERED`],
/// below [`HEAD`]: the table owner disables the head's advance guard and
/// sets it back. The transaction is always rolled back.
const LOWER_HEAD: &str = r"BEGIN;
    ALTER TABLE public.audit_chain_head DISABLE TRIGGER audit_chain_head_advance;
    UPDATE public.audit_chain_head SET sequence = 3,
        head_hash = '\x0303030303030303030303030303030303030303030303030303030303030303'; ";

/// A schema whose name only a quoted identifier keeps (upper case, a
/// space) and that holds `$$`, as in `schema_foundation.rs`.
const ODD_SCHEMA: &str = "Audit $$2026";

/// A migrated database with the audit chain at [`HEAD`].
async fn migrated() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    migrate(&pool).await;
    let mut conn = pool.acquire().await.unwrap();
    for sequence in 1..=HEAD {
        append(&mut conn, sequence).await;
    }
    assert_eq!(head(&mut conn).await, Some(HEAD));
    drop(conn);
    (db, pool)
}

async fn migrate(pool: &PgPool) {
    persistence::migrate(pool).await.unwrap();
}

/// Appends event `sequence` and advances the head to it, committed. Its
/// hash is [`event_hash`].
async fn append(conn: &mut PgConnection, sequence: i64) {
    let mut tx = conn.begin().await.unwrap();
    append_uncommitted(&mut tx, sequence).await;
    tx.commit().await.unwrap();
}

/// Appends event `sequence` and advances the head to it in the current
/// transaction, in the session's current schema (never under a shadow).
async fn append_uncommitted(conn: &mut PgConnection, sequence: i64) {
    let prev_hash = (sequence > 1).then(|| event_hash(sequence - 1));
    sqlx::query(
        "INSERT INTO audit_event
             (id, sequence, prev_hash, timestamp, actor, action, object_id, outcome)
         VALUES ($1, $2, $3, now(), 'adm_1', 'tenant.update', 'ten_a', 'success')",
    )
    .bind(format!("evt_{sequence}"))
    .bind(sequence)
    .bind(prev_hash)
    .execute(&mut *conn)
    .await
    .unwrap();
    sqlx::query("UPDATE audit_chain_head SET sequence = $1, head_hash = $2")
        .bind(sequence)
        .bind(event_hash(sequence))
        .execute(&mut *conn)
        .await
        .unwrap();
}

/// The hash recorded for event `sequence`: 32 bytes of `sequence`.
fn event_hash(sequence: i64) -> Vec<u8> {
    vec![u8::try_from(sequence).unwrap(); 32]
}

/// The head's `sequence`, `None` when the row is missing.
async fn head(conn: &mut PgConnection) -> Option<i64> {
    sqlx::query_scalar("SELECT sequence FROM public.audit_chain_head")
        .fetch_optional(&mut *conn)
        .await
        .unwrap()
}

async fn run<'c>(executor: impl Executor<'c, Database = Postgres>, sql: &str) {
    if let Err(err) = sqlx::raw_sql(AssertSqlSafe(sql.to_string()))
        .execute(executor)
        .await
    {
        panic!("{sql}: {err}");
    }
}

async fn try_run<'c>(
    executor: impl Executor<'c, Database = Postgres>,
    sql: &str,
) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(AssertSqlSafe(sql.to_string()))
        .execute(executor)
        .await
        .map(|_| ())
}

/// A `bytea` literal of 32 bytes of `byte`.
fn bytes32(byte: u8) -> String {
    format!(r"'\x{}'", format!("{byte:02x}").repeat(32))
}

/// The `acked_hash` the table's checks pair with `sequence`: `NULL` at 0.
fn hash_literal(sequence: i64) -> String {
    if sequence == 0 {
        "NULL".to_string()
    } else {
        bytes32(u8::try_from(sequence).unwrap())
    }
}

fn digest_literal(digest: Option<u8>) -> String {
    digest.map_or_else(|| "NULL".to_string(), bytes32)
}

/// The `SET` list of an update that moves the cursor to `sequence` and
/// sets `config_digest` to `digest`, the same value included.
fn to(sequence: i64, digest: Option<u8>) -> String {
    format!(
        "acked_sequence = {sequence}, acked_hash = {}, config_digest = {}",
        hash_literal(sequence),
        digest_literal(digest)
    )
}

/// The `SET` list of an update that moves the cursor to `sequence` and
/// leaves `config_digest` out.
fn to_keeping_digest(sequence: i64) -> String {
    format!(
        "acked_sequence = {sequence}, acked_hash = {}",
        hash_literal(sequence)
    )
}

fn update(set: &str) -> String {
    format!("UPDATE audit_sink_cursor SET {set}")
}

/// The refusal of a move past the head (or with no head row).
fn past_head(to: i64) -> String {
    format!("audit sink cursor cannot pass the audit chain head (to {to})")
}

/// The refusal of a decrease under the same digest.
fn moved_back(from: i64, to: i64) -> String {
    format!(
        "audit sink cursor cannot move back from {from} to {to} under the same sink configuration"
    )
}

/// The whole cursor row as text: every column, the lease and `updated_at`
/// included.
async fn row(conn: &mut PgConnection) -> String {
    sqlx::query_scalar("SELECT c::text FROM audit_sink_cursor c")
        .fetch_one(&mut *conn)
        .await
        .unwrap()
}

/// `(acked_sequence, acked_hash, config_digest)`.
type State = (i64, Option<Vec<u8>>, Option<Vec<u8>>);

async fn state(conn: &mut PgConnection) -> State {
    sqlx::query_as("SELECT acked_sequence, acked_hash, config_digest FROM audit_sink_cursor")
        .fetch_one(&mut *conn)
        .await
        .unwrap()
}

fn expected(sequence: i64, digest: Option<u8>) -> State {
    (
        sequence,
        (sequence > 0).then(|| vec![u8::try_from(sequence).unwrap(); 32]),
        digest.map(|byte| vec![byte; 32]),
    )
}

/// Puts the cursor at `sequence` under `digest` through updates the
/// trigger allows: first a change of digest alone, then the move with the
/// target digest, a decrease under a changed digest or an increase within
/// the head.
async fn put(conn: &mut PgConnection, sequence: i64, digest: Option<u8>) {
    run(
        &mut *conn,
        &update(&format!("config_digest = {}", bytes32(SCRATCH))),
    )
    .await;
    run(&mut *conn, &update(&to(sequence, digest))).await;
    assert_eq!(state(conn).await, expected(sequence, digest));
}

/// `err` is the trigger's refusal: `SK001` and `message`, the migration's
/// own text, raised in the function. The error's context (`PG_DIAG_CONTEXT`)
/// is PostgreSQL's wording, which `lc_messages` translates, so only the
/// function's identifier, `<name>()`, is looked for in it.
#[track_caller]
fn assert_trigger_error(err: &sqlx::Error, message: &str, case: &str) {
    let database = err
        .as_database_error()
        .unwrap_or_else(|| panic!("{case}: not a database error: {err}"));
    let pg = database.downcast_ref::<PgDatabaseError>();
    assert_eq!(
        (pg.code(), pg.message()),
        ("SK001", message),
        "{case}: {err}"
    );
    let context = pg.r#where().unwrap_or_default();
    assert!(
        context.contains(&format!("{FUNCTION}()")),
        "{case}: {context}"
    );
}

/// Runs `sql` and checks that the trigger refuses it with `message` and
/// that the row is unchanged afterwards. A transaction that `sql` opens is
/// rolled back.
async fn refused(conn: &mut PgConnection, sql: &str, message: &str) {
    let before = row(conn).await;
    let err = try_run(&mut *conn, sql).await.expect_err(sql);
    assert_trigger_error(&err, message, sql);
    if sql.starts_with("BEGIN") {
        run(&mut *conn, "ROLLBACK").await;
    }
    assert_eq!(row(conn).await, before, "{sql}: the row changed");
}

/// Runs the update `set` and checks the cursor's state afterwards.
async fn passes(conn: &mut PgConnection, set: &str, after: State) {
    run(&mut *conn, &update(set)).await;
    assert_eq!(state(conn).await, after, "{set}");
}

// The rules, each run on `conn` as it is (its role, replication mode and
// temporary tables). The head is at [`HEAD`] when each starts.

/// Case 1: a decrease with `config_digest` `NULL` before and after, the
/// digest left out of the update or set to `NULL` again, by one or to 0.
async fn check_null_digest_decrease_is_refused(conn: &mut PgConnection) {
    for (to_sequence, set) in [
        (1, to_keeping_digest(1)),
        (1, to(1, None)),
        (2, to(2, None)),
        (0, to_keeping_digest(0)),
        (0, to(0, None)),
    ] {
        put(conn, 3, None).await;
        refused(conn, &update(&set), &moved_back(3, to_sequence)).await;
    }
}

/// Case 2: a decrease under the same non-`NULL` digest, (a) left out of
/// the update and (b) set to the same value again.
async fn check_same_digest_decrease_is_refused(conn: &mut PgConnection) {
    for (to_sequence, set) in [
        (2, to_keeping_digest(2)),
        (2, to(2, Some(A))),
        (3, to(3, Some(A))),
        (0, to_keeping_digest(0)),
        (0, to(0, Some(A))),
    ] {
        put(conn, 4, Some(A)).await;
        refused(conn, &update(&set), &moved_back(4, to_sequence)).await;
    }
}

/// Case 3: a move above the head is refused, whatever the digest does; a
/// move to the head and an increase within it pass.
async fn check_the_head_bounds_the_cursor(conn: &mut PgConnection) {
    put(conn, 2, Some(A)).await;
    for (to_sequence, set) in [
        (HEAD + 1, to(HEAD + 1, Some(A))),
        (HEAD + 1, to_keeping_digest(HEAD + 1)),
        (HEAD + 1, to(HEAD + 1, Some(B))),
        (HEAD + 1, to(HEAD + 1, None)),
        (100, to(100, Some(A))),
        (i64::MAX, format!("acked_sequence = {}", i64::MAX)),
    ] {
        refused(conn, &update(&set), &past_head(to_sequence)).await;
    }
    passes(conn, &to(HEAD - 1, Some(A)), expected(HEAD - 1, Some(A))).await;
    passes(conn, &to_keeping_digest(HEAD), expected(HEAD, Some(A))).await;
    // From NULL, to the head at once.
    put(conn, 0, None).await;
    passes(conn, &to(HEAD, None), expected(HEAD, None)).await;
}

/// Case 4: with the head row missing, every change of `acked_sequence` is
/// refused: an increase, a decrease under the same digest (the head rule
/// comes first) and the decreases a changed digest otherwise allows. An
/// update that leaves `acked_sequence` as it is still passes (case 7).
/// Needs the table owner.
async fn check_a_missing_head_refuses_every_move(conn: &mut PgConnection) {
    put(conn, 3, Some(A)).await;
    for (to_sequence, set) in [
        (4, to(4, Some(A))),
        (HEAD, to_keeping_digest(HEAD)),
        (1, to(1, Some(A))),
        (1, to(1, Some(B))),
        (0, to(0, None)),
    ] {
        refused(
            conn,
            &format!("{NO_HEAD}{}", update(&set)),
            &past_head(to_sequence),
        )
        .await;
    }
    run(&mut *conn, NO_HEAD).await;
    assert_eq!(head(conn).await, None);
    lease_updates(conn, 3).await;
    run(&mut *conn, "ROLLBACK").await;
    // The rollback restored the head and the guard.
    assert_eq!(head(conn).await, Some(HEAD));
    assert_eq!(head_guard(conn, "audit_chain_head_no_delete").await, "A");
    assert_eq!(state(conn).await, expected(3, Some(A)));
}

/// Case 3, a cursor above an existing head: the head bound applies to a
/// decrease too. With the head lowered to [`LOWERED`] below a cursor at
/// [`HEAD`], a decrease that stays above the head is refused with the head
/// rule whatever the digest does, a changed one included; a decrease under
/// the same digest to below the head is refused with the decrease rule; a
/// decrease with a changed digest to exactly the head passes. Needs the
/// table owner.
async fn check_the_head_bounds_a_decrease(conn: &mut PgConnection) {
    put(conn, HEAD, Some(A)).await;
    for (set, message) in [
        (to(LOWERED + 1, Some(B)), past_head(LOWERED + 1)),
        (to(LOWERED + 1, None), past_head(LOWERED + 1)),
        (to_keeping_digest(LOWERED + 1), past_head(LOWERED + 1)),
        (to(LOWERED - 1, Some(A)), moved_back(HEAD, LOWERED - 1)),
    ] {
        refused(conn, &format!("{LOWER_HEAD}{}", update(&set)), &message).await;
    }
    run(&mut *conn, LOWER_HEAD).await;
    assert_eq!(head(conn).await, Some(LOWERED));
    passes(conn, &to(LOWERED, Some(B)), expected(LOWERED, Some(B))).await;
    run(&mut *conn, "ROLLBACK").await;
    // The rollback restored the head, the guard and the cursor.
    assert_eq!(head(conn).await, Some(HEAD));
    assert_eq!(head_guard(conn, "audit_chain_head_advance").await, "A");
    assert_eq!(state(conn).await, expected(HEAD, Some(A)));
}

/// `tgenabled` of the head's guard `name`.
async fn head_guard(conn: &mut PgConnection, name: &str) -> String {
    sqlx::query_scalar(
        "SELECT tgenabled::text FROM pg_trigger
         WHERE tgname = $1 AND tgrelid = 'public.audit_chain_head'::regclass",
    )
    .bind(name)
    .fetch_one(&mut *conn)
    .await
    .unwrap()
}

/// Case 7: a decrease that changes the digest passes: to another digest,
/// from a digest to `NULL` (the full reset) and from `NULL` to a digest.
async fn check_a_changed_digest_allows_a_decrease(conn: &mut PgConnection) {
    put(conn, 4, Some(A)).await;
    passes(conn, &to(2, Some(B)), expected(2, Some(B))).await;
    put(conn, 4, Some(A)).await;
    passes(conn, &to(0, None), expected(0, None)).await;
    put(conn, 4, Some(A)).await;
    passes(conn, &to(3, None), expected(3, None)).await;
    put(conn, 3, None).await;
    passes(conn, &to(1, Some(A)), expected(1, Some(A))).await;
    put(conn, HEAD, None).await;
    passes(conn, &to(0, Some(B)), expected(0, Some(B))).await;
}

/// Case 7: updates that leave `acked_sequence` as it is pass.
async fn check_an_unchanged_sequence_passes(conn: &mut PgConnection) {
    put(conn, 3, Some(A)).await;
    lease_updates(conn, 3).await;
}

/// The lease expiry an acquire in [`lease_updates`] sets,
/// 2100-01-01T00:00:00Z, in Unix seconds; a renewal moves it a minute on.
const LEASE_EXPIRY: i64 = 4_102_444_800;

/// The lease as `(lease_owner, lease_expires_at in Unix seconds)`.
async fn lease(conn: &mut PgConnection) -> (Option<String>, Option<i64>) {
    sqlx::query_as(
        "SELECT lease_owner, extract(epoch FROM lease_expires_at)::bigint FROM audit_sink_cursor",
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap()
}

/// Updates shaped as the forwarder's lease acquire, renewal and release
/// (`service/src/audit_sink/cursor.rs`, with fixed expiries in place of
/// `now()` plus the TTL), and others that leave `acked_sequence` at `at`
/// (the cursor is there, under [`A`], with no lease): the same value
/// written again, a touch of `updated_at` and a re-key of the digest. Each
/// passes and takes effect: the lease is held after the acquire, extended
/// by the renewal and cleared by the release, and the cursor ends at `at`
/// under [`B`].
async fn lease_updates(conn: &mut PgConnection, at: i64) {
    assert_eq!(lease(conn).await, (None, None));
    let owner = Some("fwd_1".to_string());
    run(
        &mut *conn,
        &update(&format!(
            "lease_owner = 'fwd_1', lease_expires_at = to_timestamp({LEASE_EXPIRY})"
        )),
    )
    .await;
    assert_eq!(lease(conn).await, (owner.clone(), Some(LEASE_EXPIRY)));
    run(
        &mut *conn,
        &format!(
            "{} WHERE lease_owner = 'fwd_1'",
            update(&format!(
                "lease_expires_at = to_timestamp({})",
                LEASE_EXPIRY + 60
            ))
        ),
    )
    .await;
    assert_eq!(lease(conn).await, (owner, Some(LEASE_EXPIRY + 60)));
    for set in [
        format!("acked_sequence = {at}, updated_at = now()"),
        "acked_sequence = acked_sequence, acked_hash = acked_hash".to_string(),
        format!("config_digest = {}", bytes32(B)),
    ] {
        run(&mut *conn, &update(&set)).await;
    }
    assert_eq!(state(conn).await, expected(at, Some(B)));
    // The release matches the held lease, which the three writes above
    // left alone: without this, a write that cleared it would leave the
    // release matching no row and the final assertion true all the same.
    assert_eq!(
        lease(conn).await,
        (Some("fwd_1".to_string()), Some(LEASE_EXPIRY + 60))
    );
    run(
        &mut *conn,
        &format!(
            "{} WHERE lease_owner = 'fwd_1'",
            update("lease_owner = NULL, lease_expires_at = NULL")
        ),
    )
    .await;
    assert_eq!(lease(conn).await, (None, None));
    assert_eq!(state(conn).await, expected(at, Some(B)));
}

/// Every rule above, on `conn` as it is; the missing head only when `conn`
/// is the table owner's.
async fn check_every_rule(conn: &mut PgConnection, owner: bool) {
    check_null_digest_decrease_is_refused(conn).await;
    check_same_digest_decrease_is_refused(conn).await;
    check_the_head_bounds_the_cursor(conn).await;
    if owner {
        check_the_head_bounds_a_decrease(conn).await;
        check_a_missing_head_refuses_every_move(conn).await;
    }
    check_a_changed_digest_allows_a_decrease(conn).await;
    check_an_unchanged_sequence_passes(conn).await;
}

/// The migration's record, and catalog properties the behaviour tests
/// cannot see directly: the trigger (`BEFORE UPDATE`, each row, on every
/// update rather than `UPDATE OF` columns, `ENABLE ALWAYS`, the only
/// update trigger of the table) and its function (`SECURITY
/// INVOKER`, `search_path` pinned to `pg_catalog, pg_temp`, the head named
/// with its schema and never without, two `SK001` raises).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn catalog_pins_the_monotonic_trigger_and_its_function() {
    let (db, pool) = migrated().await;
    let recorded: Vec<(i64, String, bool)> = sqlx::query_as(
        "SELECT version, description, success FROM _sqlx_migrations ORDER BY version",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        recorded.contains(&(12, "audit sink cursor".into(), true)),
        "{recorded:?}"
    );

    // tgtype bits: 1 row, 2 before, 4 insert, 8 delete, 16 update.
    let triggers: Vec<(String, String, String, i16, String, bool)> = sqlx::query_as(
        "SELECT c.relname::text, t.tgname::text, p.proname::text, t.tgtype, t.tgenabled::text,
                t.tgattr::text = ''
         FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid JOIN pg_class c ON c.oid = t.tgrelid
         WHERE NOT t.tgisinternal
           AND (t.tgfoid = to_regproc($1)::oid
                OR (t.tgrelid = 'audit_sink_cursor'::regclass AND t.tgtype & 16 <> 0))",
    )
    .bind(FUNCTION)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        triggers,
        [(
            "audit_sink_cursor".to_string(),
            TRIGGER.to_string(),
            FUNCTION.to_string(),
            1 | 2 | 16,
            "A".to_string(),
            true
        )]
    );

    let (config, definer, source): (Option<Vec<String>>, bool, String) = sqlx::query_as(
        "SELECT p.proconfig, p.prosecdef, p.prosrc FROM pg_proc p
         WHERE p.pronamespace = to_regnamespace(quote_ident(current_schema()))
           AND p.proname = $1",
    )
    .bind(FUNCTION)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        config.as_deref(),
        Some(&["search_path=pg_catalog, pg_temp".to_string()][..])
    );
    assert!(!definer);
    assert_eq!(source.matches("audit_chain_head").count(), 1, "{source}");
    let schema: String = sqlx::query_scalar("SELECT quote_ident(current_schema())")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        source
            .matches(&format!(" {schema}.audit_chain_head ")[..])
            .count(),
        1,
        "{source}"
    );
    assert_eq!(
        source.matches("USING ERRCODE = 'SK001'").count(),
        2,
        "{source}"
    );
    db.drop([pool]).await;
}

/// Case 1, the case the proposal leaves to this test: with
/// `config_digest` `NULL` before and after, a decrease is refused.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_decrease_with_no_digest_before_or_after_is_refused() {
    let (db, pool) = migrated().await;
    let mut conn = pool.acquire().await.unwrap();
    check_null_digest_decrease_is_refused(&mut conn).await;
    drop(conn);
    db.drop([pool]).await;
}

/// Case 2: a decrease under an unchanged digest, or the same digest set
/// again, is refused.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_decrease_under_the_same_digest_is_refused() {
    let (db, pool) = migrated().await;
    let mut conn = pool.acquire().await.unwrap();
    check_same_digest_decrease_is_refused(&mut conn).await;
    drop(conn);
    db.drop([pool]).await;
}

/// Case 3: the cursor never passes the chain head; it may reach it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_cursor_never_passes_the_chain_head() {
    let (db, pool) = migrated().await;
    let mut conn = pool.acquire().await.unwrap();
    check_the_head_bounds_the_cursor(&mut conn).await;
    drop(conn);
    db.drop([pool]).await;
}

/// Case 4: a missing head row refuses every change of `acked_sequence`,
/// and nothing else.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_missing_head_row_refuses_every_move_of_the_cursor() {
    let (db, pool) = migrated().await;
    let mut conn = pool.acquire().await.unwrap();
    check_a_missing_head_refuses_every_move(&mut conn).await;
    drop(conn);
    db.drop([pool]).await;
}

/// Case 3, a cursor above an existing head: a decrease that stays above it
/// is refused, a changed digest notwithstanding; one to the head passes.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_cursor_above_the_head_may_only_come_down_to_it() {
    let (db, pool) = migrated().await;
    let mut conn = pool.acquire().await.unwrap();
    check_the_head_bounds_a_decrease(&mut conn).await;
    drop(conn);
    db.drop([pool]).await;
}

/// Migrated into [`ODD_SCHEMA`], the function names that schema's head,
/// quoted, and the rule reads it there (the database has no table in
/// `public`): a move to the head passes, one past it and a decrease under
/// the same digest are refused.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_rule_reads_the_head_of_the_schema_it_was_migrated_into() {
    let db = TestDb::create().await;
    let admin = db.pool().await;
    let quoted = format!("\"{ODD_SCHEMA}\"");
    run(&admin, &format!("CREATE SCHEMA {quoted}")).await;
    let pool = db.pool_with_search_path(&quoted).await;
    migrate(&pool).await;
    let mut conn = pool.acquire().await.unwrap();
    let schema: String = sqlx::query_scalar("SELECT current_schema()::text")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(schema, ODD_SCHEMA);
    let public: i64 =
        sqlx::query_scalar("SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    assert_eq!(public, 0);
    let source: String = sqlx::query_scalar(
        "SELECT p.prosrc FROM pg_proc p
         WHERE p.pronamespace = to_regnamespace(quote_ident(current_schema()))
           AND p.proname = $1",
    )
    .bind(FUNCTION)
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert_eq!(source.matches("audit_chain_head").count(), 1, "{source}");
    assert_eq!(
        source
            .matches(&format!(" {quoted}.audit_chain_head ")[..])
            .count(),
        1,
        "{source}"
    );
    append(&mut conn, 1).await;
    append(&mut conn, 2).await;
    passes(&mut conn, &to(2, None), expected(2, None)).await;
    refused(&mut conn, &update(&to(3, None)), &past_head(3)).await;
    refused(&mut conn, &update(&to(1, None)), &moved_back(2, 1)).await;
    drop(conn);
    db.drop([admin, pool]).await;
}

/// Case 7: a decrease that comes with a changed digest passes.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_decrease_with_a_changed_digest_passes() {
    let (db, pool) = migrated().await;
    let mut conn = pool.acquire().await.unwrap();
    check_a_changed_digest_allows_a_decrease(&mut conn).await;
    drop(conn);
    db.drop([pool]).await;
}

/// Case 7: an update that leaves `acked_sequence` as it is reads no table.
/// A role that may update the cursor but not read the head can acquire,
/// renew and release the lease and re-key the digest; only a move of
/// `acked_sequence` reads the head, with that role's privileges (`SECURITY
/// INVOKER`), and is refused for lack of them. With the head row missing,
/// the same updates pass too ([`check_a_missing_head_refuses_every_move`]).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_update_that_keeps_the_sequence_reads_no_table() {
    let (mut db, pool) = migrated().await;
    let (role, connect) = db.create_login_role().await;
    run(
        &pool,
        &format!("GRANT SELECT, UPDATE ON audit_sink_cursor TO {role}"),
    )
    .await;
    put(&mut pool.acquire().await.unwrap(), 3, Some(A)).await;
    let mut writer = PgConnection::connect_with(&connect).await.unwrap();
    let readable: bool =
        sqlx::query_scalar("SELECT has_table_privilege('public.audit_chain_head', 'SELECT')")
            .fetch_one(&mut writer)
            .await
            .unwrap();
    assert!(!readable);
    lease_updates(&mut writer, 3).await;
    // A decrease under a changed digest, and an increase, read the head.
    for set in [to(1, Some(A)), to(4, Some(B))] {
        let before = row(&mut writer).await;
        let err = try_run(&mut writer, &update(&set)).await.expect_err(&set);
        let code = err.as_database_error().and_then(|e| e.code());
        assert_eq!(code.as_deref(), Some("42501"), "{set}: {err}");
        assert_eq!(row(&mut writer).await, before, "{set}");
    }
    writer.close().await.unwrap();
    db.drop([pool]).await;
}

/// Case 5: the trigger is `ENABLE ALWAYS`, so every rule holds under
/// `session_replication_role = replica` too.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn replica_mode_keeps_every_rule() {
    let (db, pool) = migrated().await;
    let mut conn = pool.acquire().await.unwrap();
    run(&mut *conn, "SET session_replication_role = replica").await;
    let mode: String = sqlx::query_scalar("SHOW session_replication_role")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(mode, "replica");
    check_every_rule(&mut conn, true).await;
    run(&mut *conn, "SET session_replication_role = origin").await;
    drop(conn);
    db.drop([pool]).await;
}

/// The temporary table `audit_chain_head` that shadows the head: a row
/// whose `sequence` is `sequence`, or no row.
async fn shadow_head(conn: &mut PgConnection, sequence: Option<i64>) {
    run(
        &mut *conn,
        "CREATE TEMP TABLE IF NOT EXISTS audit_chain_head
             (singleton boolean, sequence bigint, head_hash bytea);
         DELETE FROM pg_temp.audit_chain_head",
    )
    .await;
    if let Some(sequence) = sequence {
        sqlx::query("INSERT INTO pg_temp.audit_chain_head VALUES (true, $1, '\\x01')")
            .bind(sequence)
            .execute(&mut *conn)
            .await
            .unwrap();
    }
    // The shadow is what the caller's own unqualified name finds.
    let seen: Option<i64> = sqlx::query_scalar("SELECT sequence FROM audit_chain_head")
        .fetch_optional(&mut *conn)
        .await
        .unwrap();
    assert_eq!(seen, sequence);
}

/// Case 6: a temporary table named `audit_chain_head` shadows the head for
/// the caller's unqualified names, never for the trigger, which names the
/// head with its schema and pins `search_path`. As the runtime role of the
/// grants file (not the owner, may create temporary tables), with a shadow
/// far above the real head, one at 0 and an empty one, every rule holds as
/// against the real head; as the owner with a shadow far above, a missing
/// real head row still refuses.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_temporary_table_does_not_shadow_the_head() {
    let (mut db, pool) = migrated().await;
    let (role, connect) = db.runtime_login().await;
    let mut writer = PgConnection::connect_with(&connect).await.unwrap();
    let (superuser, owner): (bool, String) = sqlx::query_as(
        "SELECT r.rolsuper, t.tableowner::text FROM pg_roles r, pg_tables t
         WHERE r.rolname = current_user AND t.tablename = 'audit_chain_head'",
    )
    .fetch_one(&mut writer)
    .await
    .unwrap();
    assert!(!superuser);
    assert_ne!(owner, role);
    for shadow in [Some(1_000_000), Some(0), None] {
        shadow_head(&mut writer, shadow).await;
        check_every_rule(&mut writer, false).await;
    }
    writer.close().await.unwrap();

    let mut conn = pool.acquire().await.unwrap();
    shadow_head(&mut conn, Some(1_000_000)).await;
    check_every_rule(&mut conn, true).await;
    run(&mut *conn, "DROP TABLE pg_temp.audit_chain_head").await;
    drop(conn);
    db.drop([pool]).await;
}

/// Case 6, the other names the function resolves: its operators. A login
/// role that puts its own `=`, `<` and `>=` on `bigint` and `=` on `bytea`
/// ahead of `pg_catalog` (each would let a refused move through) changes
/// nothing: the function's pinned `search_path` resolves the built-in ones.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn operators_on_the_callers_search_path_do_not_change_the_rules() {
    let (mut db, pool) = migrated().await;
    let (role, connect) = db.create_login_role().await;
    run(
        &pool,
        &format!(
            "GRANT SELECT, UPDATE ON audit_sink_cursor TO {role};
             GRANT SELECT ON audit_chain_head TO {role};
             CREATE SCHEMA evil;
             GRANT USAGE, CREATE ON SCHEMA evil TO {role}"
        ),
    )
    .await;
    let mut writer = PgConnection::connect_with(&connect).await.unwrap();
    run(
        &mut writer,
        "CREATE FUNCTION evil.yes(bigint, bigint) RETURNS boolean LANGUAGE sql AS 'SELECT true';
         CREATE FUNCTION evil.no(bigint, bigint) RETURNS boolean LANGUAGE sql AS 'SELECT false';
         CREATE FUNCTION evil.no(bytea, bytea) RETURNS boolean LANGUAGE sql AS 'SELECT false';
         CREATE OPERATOR evil.= (LEFTARG = bigint, RIGHTARG = bigint, FUNCTION = evil.no);
         CREATE OPERATOR evil.< (LEFTARG = bigint, RIGHTARG = bigint, FUNCTION = evil.no);
         CREATE OPERATOR evil.>= (LEFTARG = bigint, RIGHTARG = bigint, FUNCTION = evil.yes);
         CREATE OPERATOR evil.= (LEFTARG = bytea, RIGHTARG = bytea, FUNCTION = evil.no);
         SET search_path = evil, pg_catalog, public",
    )
    .await;
    // The shadow is in effect for the caller's own expressions.
    let shadowed: bool = sqlx::query_scalar(
        r"SELECT NOT (1::bigint = 1::bigint) AND NOT (1::bigint < 2::bigint)
             AND 1::bigint >= 2::bigint AND NOT ('\x01'::bytea = '\x01'::bytea)
             AND '\x01'::bytea IS DISTINCT FROM '\x01'::bytea",
    )
    .fetch_one(&mut writer)
    .await
    .unwrap();
    assert!(shadowed);
    check_every_rule(&mut writer, false).await;
    writer.close().await.unwrap();
    db.drop([pool]).await;
}

/// The head is read with a plain `SELECT`, no row lock: while an appender
/// holds the head's row lock, in a transaction that has not committed, a
/// move within the committed head passes without waiting for it (a wait
/// would end at `lock_timeout` with `55P03`), and a move to the appended
/// event is refused, since under `READ COMMITTED` the append is not seen.
/// After the commit, the move passes.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_append_that_has_not_committed_is_neither_seen_nor_waited_for() {
    let (db, pool) = migrated().await;
    let mut appender = pool.acquire().await.unwrap();
    let mut conn = pool.acquire().await.unwrap();
    put(&mut conn, 3, Some(A)).await;
    run(&mut *appender, "BEGIN").await;
    append_uncommitted(&mut appender, HEAD + 1).await;
    run(&mut *conn, "SET lock_timeout = '1s'").await;
    passes(&mut conn, &to(4, Some(A)), expected(4, Some(A))).await;
    passes(&mut conn, &to(HEAD, Some(A)), expected(HEAD, Some(A))).await;
    refused(
        &mut conn,
        &update(&to(HEAD + 1, Some(A))),
        &past_head(HEAD + 1),
    )
    .await;
    run(&mut *appender, "COMMIT").await;
    passes(
        &mut conn,
        &to(HEAD + 1, Some(A)),
        expected(HEAD + 1, Some(A)),
    )
    .await;
    drop((appender, conn));
    db.drop([pool]).await;
}

/// Case 8: the row is never deleted or truncated, in either replication
/// mode (`schema_registry_guards.rs` pins the two guards in the catalog;
/// `service/src/audit_sink/forward.rs` shows the runtime role holds neither
/// privilege).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_cursor_row_is_never_deleted_or_truncated() {
    let (db, pool) = migrated().await;
    let mut conn = pool.acquire().await.unwrap();
    put(&mut conn, 3, Some(A)).await;
    for mode in ["origin", "replica"] {
        run(
            &mut *conn,
            &format!("SET session_replication_role = {mode}"),
        )
        .await;
        for (sql, message) in [
            (
                "DELETE FROM audit_sink_cursor",
                "DELETE is not allowed on audit_sink_cursor",
            ),
            (
                "TRUNCATE audit_sink_cursor",
                "TRUNCATE is not allowed on audit_sink_cursor",
            ),
        ] {
            let before = row(&mut conn).await;
            let err = try_run(&mut *conn, sql).await.expect_err(sql);
            let database = err.as_database_error().unwrap();
            assert_eq!(
                (database.code().as_deref(), database.message()),
                (Some("SK001"), message),
                "{mode}: {sql}"
            );
            assert_eq!(row(&mut conn).await, before, "{mode}: {sql}");
        }
    }
    run(&mut *conn, "SET session_replication_role = origin").await;
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_sink_cursor")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(rows, 1);
    drop(conn);
    db.drop([pool]).await;
}
