//! The signature issuance record of `0022_issuance_record.sql` (M2 WP19,
//! part 5a) against a real PostgreSQL server: the trigger that lets a
//! record be sealed only by a seal event of the sealing transaction,
//! savepoints both ways, moved only past the sink cursor and delivered once
//! by the database's clock; the grants of the exchange and runtime roles
//! and the role check of the exchange role's column reads; and the writer
//! `persistence::registry::record_issuance` under the exchange role, with
//! no sink, over the bound and with a record too large for its frame.
//!
//! The tests need `SKYOAUTH_IT_DATABASE_URL` with `CREATEROLE` (see
//! `common/mod.rs`); each creates and drops its own database.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::{
    marker::PhantomData,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use common::TestDb;
use skyoauth_core::{
    exchange::Proposed,
    issuance::{Allowlist, ExchangeMode},
    opaque::{Opaque, PolicyRevisionId, Seconds},
};
use skyoauth_service::persistence::{
    self, DatabaseConfig, PgPool,
    registry::{
        AuditActor, Backlog, GithubRun, IssuanceBound, IssuanceRecordError, NewAuditEvent,
        NewIssuanceRecord, RegistryError, record_issuance, test_support::append_audit_event,
    },
};
use sqlx::{
    AssertSqlSafe, Connection, PgConnection, Postgres, Transaction, postgres::PgConnectOptions,
};

/// A database migrated, its owner's pool, a pool of a login of the runtime
/// role and the options of a login of the exchange role, as `migrate`
/// grants them.
async fn migrated() -> (TestDb, PgPool, PgPool, PgConnectOptions) {
    let mut db = TestDb::create().await;
    let owner = db.pool().await;
    persistence::migrate(&owner).await.unwrap();
    let runtime = db.runtime_pool().await;
    let runtime_role = db.runtime_role_name();
    let (exchange, options) = db.create_login_role().await;
    persistence::apply_exchange_privileges(&owner, &exchange, &runtime_role)
        .await
        .unwrap();
    (db, owner, runtime, options)
}

fn sqlstate(err: &sqlx::Error) -> String {
    err.as_database_error()
        .and_then(|e| e.code())
        .map(|code| code.into_owned())
        .unwrap_or_else(|| panic!("not a database error: {err}"))
}

/// Runs `sql` and checks that it fails with `code` and, if given, a
/// message that contains `message`.
async fn refused(conn: &mut PgConnection, sql: &str, code: &str, message: &str) {
    let err = sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
        .execute(&mut *conn)
        .await
        .expect_err(sql);
    assert_eq!(sqlstate(&err), code, "{sql}: {err}");
    let text = err.as_database_error().unwrap().message().to_owned();
    assert!(text.contains(message), "{sql}: {text}");
}

/// Inserts a record as the table's owner; returns its `id`.
async fn insert(conn: &mut PgConnection, jti: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO issuance_record (issued_at, expires_at, kid, jti, tenant_id, grant_id, \
             mode, sub, audience, policy_revision_id, signing_input_sha256) \
         VALUES (now(), now() + interval '5 minutes', 'key_1', $1, 'ten_a', 'grn_a', \
             'direct', 'prn_a', 'https://api.example', 'pr_1', sha256('x')) \
         RETURNING id",
    )
    .bind(jti)
    .fetch_one(conn)
    .await
    .unwrap()
}

/// Appends an instance event of `action`; returns its `sequence`.
async fn event(transaction: &mut Transaction<'_, Postgres>, id: &str, action: &str) -> i64 {
    append_audit_event(
        transaction,
        &NewAuditEvent {
            id: id.into(),
            tenant_id: None,
            timestamp: SystemTime::now(),
            actor: AuditActor::System,
            action: action.into(),
            object_id: "ab".repeat(32),
            previous_revision: None,
            new_revision: None,
            outcome: "success".into(),
        },
    )
    .await
    .unwrap()
    .sequence
}

async fn seal(
    transaction: &mut PgConnection,
    id: i64,
    sequence: Option<i64>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE issuance_record SET seal_sequence = $1 WHERE id = $2")
        .bind(sequence)
        .bind(id)
        .execute(transaction)
        .await
        .map(|done| assert_eq!(done.rows_affected(), 1))
}

fn refused_with(result: Result<(), sqlx::Error>, message: &str) {
    let err = result.expect_err(message);
    assert_eq!(sqlstate(&err), "SK001", "{err}");
    let text = err.as_database_error().unwrap().message().to_owned();
    assert!(text.contains(message), "{text}");
}

async fn seal_sequence(pool: &PgPool, id: i64) -> Option<i64> {
    sqlx::query_scalar("SELECT seal_sequence FROM issuance_record WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// `seal_sequence` is set only to a seal event the same transaction
/// inserted: at the top level, in a released savepoint, in a still open
/// one, and under `REPEATABLE READ`; never to one a rolled-back savepoint
/// inserted, one committed before, one another transaction has not
/// committed, or an event of another action. The runtime role seals, as
/// the sealing loop does.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_record_is_sealed_only_by_a_seal_event_of_its_own_transaction() {
    let (db, owner, runtime, _) = migrated().await;
    let mut conn = owner.acquire().await.unwrap();
    let mut ids = Vec::new();
    for jti in ["j1", "j2", "j3", "j4", "j5", "j6", "j7"] {
        ids.push(insert(&mut conn, jti).await);
    }
    drop(conn);
    let mut conn = runtime.acquire().await.unwrap();

    // The top level.
    let mut tx = conn.begin().await.unwrap();
    let first = event(&mut tx, "aud_1", "issuance_record.seal").await;
    seal(&mut tx, ids[0], Some(first)).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(seal_sequence(&owner, ids[0]).await, Some(first));

    // Committed before.
    let mut tx = conn.begin().await.unwrap();
    refused_with(
        seal(&mut tx, ids[1], Some(first)).await,
        "is not of this transaction",
    );
    tx.rollback().await.unwrap();

    // Another action.
    let mut tx = conn.begin().await.unwrap();
    let other = event(&mut tx, "aud_2", "instance_security_policy.mirror").await;
    refused_with(
        seal(&mut tx, ids[1], Some(other)).await,
        "no issuance_record.seal event",
    );
    tx.rollback().await.unwrap();

    // A released savepoint, sealed in another.
    let mut tx = conn.begin().await.unwrap();
    let mut savepoint = tx.begin().await.unwrap();
    let released = event(&mut savepoint, "aud_3", "issuance_record.seal").await;
    savepoint.commit().await.unwrap();
    let mut savepoint = tx.begin().await.unwrap();
    seal(&mut savepoint, ids[1], Some(released)).await.unwrap();
    savepoint.commit().await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(seal_sequence(&owner, ids[1]).await, Some(released));

    // A savepoint still open, sealed in one nested in it.
    let mut tx = conn.begin().await.unwrap();
    let mut outer = tx.begin().await.unwrap();
    let open = event(&mut outer, "aud_4", "issuance_record.seal").await;
    let mut inner = outer.begin().await.unwrap();
    seal(&mut inner, ids[2], Some(open)).await.unwrap();
    inner.commit().await.unwrap();
    outer.commit().await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(seal_sequence(&owner, ids[2]).await, Some(open));

    // A rolled-back savepoint's event is gone.
    let mut tx = conn.begin().await.unwrap();
    let mut savepoint = tx.begin().await.unwrap();
    let gone = event(&mut savepoint, "aud_5", "issuance_record.seal").await;
    savepoint.rollback().await.unwrap();
    refused_with(
        seal(&mut tx, ids[3], Some(gone)).await,
        "no issuance_record.seal event",
    );
    tx.rollback().await.unwrap();

    // REPEATABLE READ, its snapshot taken before the event.
    let mut tx = conn
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
        .await
        .unwrap();
    sqlx::query("SELECT 1").execute(&mut *tx).await.unwrap();
    let repeatable = event(&mut tx, "aud_6", "issuance_record.seal").await;
    seal(&mut tx, ids[3], Some(repeatable)).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(seal_sequence(&owner, ids[3]).await, Some(repeatable));

    // Another transaction's event, before and after its commit.
    let mut appender = runtime.acquire().await.unwrap();
    let mut pending = appender.begin().await.unwrap();
    let theirs = event(&mut pending, "aud_7", "issuance_record.seal").await;
    let mut tx = conn.begin().await.unwrap();
    refused_with(
        seal(&mut tx, ids[4], Some(theirs)).await,
        "no issuance_record.seal event",
    );
    tx.rollback().await.unwrap();
    pending.commit().await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    refused_with(
        seal(&mut tx, ids[4], Some(theirs)).await,
        "is not of this transaction",
    );
    tx.rollback().await.unwrap();
    // Committed after the sealing transaction took its ID, so its xmin
    // comes after it: only its status tells it is another's.
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SELECT pg_current_xact_id()")
        .execute(&mut *tx)
        .await
        .unwrap();
    let mut later = appender.begin().await.unwrap();
    let after = event(&mut later, "aud_8", "issuance_record.seal").await;
    later.commit().await.unwrap();
    refused_with(
        seal(&mut tx, ids[5], Some(after)).await,
        "is not of this transaction",
    );
    tx.rollback().await.unwrap();
    // Outside a transaction block, the statement's own.
    refused_with(
        seal(&mut conn, ids[4], Some(theirs)).await,
        "is not of this transaction",
    );
    refused_with(
        seal(&mut conn, ids[4], Some(9_999)).await,
        "no issuance_record.seal event",
    );
    drop(appender);
    drop(conn);
    db.drop([owner, runtime]).await;
}

/// A sealed row moves to another seal, or back to none, only once the sink
/// cursor acknowledged its old seal and only while undelivered;
/// `delivered_at` is set once, on a sealed row, by the database's clock.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_seal_moves_only_past_the_cursor_and_a_delivery_is_stamped_once() {
    let (db, owner, runtime, _) = migrated().await;
    let mut conn = owner.acquire().await.unwrap();
    let mut ids = Vec::new();
    for jti in ["j1", "j2", "j3"] {
        ids.push(insert(&mut conn, jti).await);
    }
    drop(conn);
    let mut conn = runtime.acquire().await.unwrap();

    refused(
        &mut conn,
        &format!(
            "UPDATE issuance_record SET delivered_at = now() WHERE id = {}",
            ids[0]
        ),
        "SK001",
        "set only on a sealed record",
    )
    .await;
    let mut tx = conn.begin().await.unwrap();
    let first = event(&mut tx, "aud_1", "issuance_record.seal").await;
    // Sealed and delivered in one statement: not sealed before it.
    let both = format!(
        "UPDATE issuance_record SET delivered_at = now(), seal_sequence = {first} WHERE id = {}",
        ids[0]
    );
    let mut savepoint = tx.begin().await.unwrap();
    refused(
        &mut savepoint,
        &both,
        "SK001",
        "set only on a sealed record",
    )
    .await;
    savepoint.rollback().await.unwrap();
    for id in &ids {
        seal(&mut tx, *id, Some(first)).await.unwrap();
    }
    tx.commit().await.unwrap();

    // Moved or cleared before the cursor passed it.
    refused_with(
        seal(&mut conn, ids[1], None).await,
        "only once the sink cursor",
    );

    // Delivered: the writer's value is replaced by the clock.
    let stamped: bool = sqlx::query_scalar(
        "UPDATE issuance_record SET delivered_at = timestamptz '2000-01-01 00:00:00+00' \
         WHERE id = $1 RETURNING delivered_at > statement_timestamp() - interval '1 minute'",
    )
    .bind(ids[0])
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert!(stamped);
    refused(&mut conn, &both, "SK001", "never changes once set").await;
    refused(
        &mut conn,
        &format!(
            "UPDATE issuance_record SET delivered_at = NULL WHERE id = {}",
            ids[0]
        ),
        "SK001",
        "never changes once set",
    )
    .await;

    // The cursor acknowledges the seal (its hash is not compared here).
    sqlx::query("UPDATE audit_sink_cursor SET acked_sequence = $1, acked_hash = $2")
        .bind(first)
        .bind([1_u8; 32].as_slice())
        .execute(&mut *conn)
        .await
        .unwrap();
    // A delivered row keeps its seal; an undelivered one is cleared, or
    // moved to a seal of the moving transaction.
    refused_with(
        seal(&mut conn, ids[0], None).await,
        "never changes once delivered",
    );
    seal(&mut conn, ids[1], None).await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    let second = event(&mut tx, "aud_2", "issuance_record.seal").await;
    seal(&mut tx, ids[1], Some(second)).await.unwrap();
    seal(&mut tx, ids[2], Some(second)).await.unwrap();
    tx.commit().await.unwrap();
    // The new seal is past the cursor again.
    refused_with(
        seal(&mut conn, ids[2], None).await,
        "only once the sink cursor",
    );
    // A delivery while the seal changes in the same statement.
    refused(
        &mut conn,
        &format!(
            "UPDATE issuance_record SET delivered_at = now(), seal_sequence = NULL WHERE id = {}",
            ids[2]
        ),
        "SK001",
        "which stays sealed",
    )
    .await;
    drop(conn);
    db.drop([owner, runtime]).await;
}

/// No column but the seal and the delivery changes; a record is inserted
/// unsealed and undelivered, deleted only 30 days after its delivery, and
/// never truncated.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_record_is_otherwise_fixed_and_kept_30_days_after_its_delivery() {
    let (db, owner, runtime, _) = migrated().await;
    let mut conn = owner.acquire().await.unwrap();
    let id = insert(&mut conn, "j1").await;
    for (sql, message) in [
        ("UPDATE issuance_record SET kid = 'key_2'", "is immutable"),
        (
            "UPDATE issuance_record SET github_run_id = 1, github_run_attempt = 1",
            "is immutable",
        ),
        ("DELETE FROM issuance_record", "30 days after its delivery"),
        ("TRUNCATE issuance_record", "TRUNCATE is not allowed"),
        (
            "INSERT INTO issuance_record (issued_at, expires_at, kid, jti, tenant_id, grant_id, \
                 mode, sub, audience, policy_revision_id, signing_input_sha256, seal_sequence) \
             VALUES (now(), now() + interval '5 minutes', 'k', 'j2', 't', 'g', 'direct', 's', \
                 'a', 'p', sha256('x'), 1)",
            "inserted unsealed and undelivered",
        ),
    ] {
        refused(&mut conn, sql, "SK001", message).await;
    }
    // A token is issued about now and lives at most 300 seconds.
    for (issued_at, expires_at, message) in [
        (
            "now() - interval '301 seconds'",
            "now()",
            "not within 300 seconds",
        ),
        (
            "now() + interval '301 seconds'",
            "now() + interval '400 seconds'",
            "not within 300 seconds",
        ),
        (
            "now()",
            "now() + interval '301 seconds'",
            "more than 300 seconds after",
        ),
    ] {
        let sql = format!(
            "INSERT INTO issuance_record (issued_at, expires_at, kid, jti, tenant_id, grant_id, \
                 mode, sub, audience, policy_revision_id, signing_input_sha256) \
             VALUES ({issued_at}, {expires_at}, 'k', 'j8', 't', 'g', 'direct', 's', 'a', 'p', \
                 sha256('x'))"
        );
        refused(&mut conn, &sql, "SK001", message).await;
    }
    // Without the triggers too, both times lie in the years the canonical
    // JSON writes.
    for (issued_at, expires_at) in [
        ("timestamptz '0002-12-31 00:00:00+00 BC'", "now()"),
        ("now()", "timestamptz '10000-01-01 00:00:00+00'"),
    ] {
        let mut tx = conn.begin().await.unwrap();
        sqlx::query("ALTER TABLE issuance_record DISABLE TRIGGER issuance_record_transition")
            .execute(&mut *tx)
            .await
            .unwrap();
        let sql = format!(
            "INSERT INTO issuance_record (issued_at, expires_at, kid, jti, tenant_id, grant_id, \
                 mode, sub, audience, policy_revision_id, signing_input_sha256) \
             VALUES ({issued_at}, {expires_at}, 'k', 'j9', 't', 'g', 'direct', 's', 'a', 'p', \
                 sha256('x'))"
        );
        refused(&mut tx, &sql, "23514", "issuance_record_years_check").await;
        tx.rollback().await.unwrap();
    }

    // The identity is the database's; a delegation names its actor; a
    // token is valid for some time; a run has its attempt; the digest is
    // 32 bytes.
    for (sql, code) in [
        ("UPDATE issuance_record SET id = id", "428C9"),
        (
            "INSERT INTO issuance_record (issued_at, expires_at, kid, jti, tenant_id, grant_id, \
                 mode, sub, audience, policy_revision_id, signing_input_sha256) \
             VALUES (now(), now() + interval '5 minutes', 'k', 'j3', 't', 'g', 'delegation', \
                 's', 'a', 'p', sha256('x'))",
            "23514",
        ),
        (
            "INSERT INTO issuance_record (issued_at, expires_at, kid, jti, tenant_id, grant_id, \
                 mode, sub, audience, policy_revision_id, signing_input_sha256) \
             VALUES (now(), now(), 'k', 'j4', 't', 'g', 'direct', 's', 'a', 'p', sha256('x'))",
            "23514",
        ),
        (
            "INSERT INTO issuance_record (issued_at, expires_at, kid, jti, tenant_id, grant_id, \
                 mode, sub, audience, policy_revision_id, signing_input_sha256, github_run_id) \
             VALUES (now(), now() + interval '5 minutes', 'k', 'j5', 't', 'g', 'direct', 's', \
                 'a', 'p', sha256('x'), 1)",
            "23514",
        ),
        (
            "INSERT INTO issuance_record (issued_at, expires_at, kid, jti, tenant_id, grant_id, \
                 mode, sub, audience, policy_revision_id, signing_input_sha256) \
             VALUES (now(), now() + interval '5 minutes', 'k', 'j6', 't', 'g', 'direct', 's', \
                 'a', 'p', '\\x01')",
            "23514",
        ),
        (
            "INSERT INTO issuance_record (id, issued_at, expires_at, kid, jti, tenant_id, \
                 grant_id, mode, sub, audience, policy_revision_id, signing_input_sha256) \
             VALUES (5, now(), now() + interval '5 minutes', 'k', 'j7', 't', 'g', 'direct', \
                 's', 'a', 'p', sha256('x'))",
            "428C9",
        ),
    ] {
        refused(&mut conn, sql, code, "").await;
    }

    // Sealed and delivered, then dated back by the owner with the trigger
    // off: a recent delivery stays, an old one may go.
    drop(conn);
    let mut sealing = runtime.acquire().await.unwrap();
    let mut tx = sealing.begin().await.unwrap();
    let sequence = event(&mut tx, "aud_1", "issuance_record.seal").await;
    seal(&mut tx, id, Some(sequence)).await.unwrap();
    sqlx::query("UPDATE issuance_record SET delivered_at = now() WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    drop(sealing);
    let mut conn = owner.acquire().await.unwrap();
    refused(
        &mut conn,
        "DELETE FROM issuance_record",
        "SK001",
        "30 days after its delivery",
    )
    .await;
    sqlx::raw_sql(
        "BEGIN; \
         ALTER TABLE issuance_record DISABLE TRIGGER issuance_record_transition; \
         UPDATE issuance_record SET delivered_at = now() - interval '721 hours'; \
         ALTER TABLE issuance_record ENABLE ALWAYS TRIGGER issuance_record_transition; \
         COMMIT",
    )
    .execute(&mut *conn)
    .await
    .unwrap();
    let deleted = sqlx::query("DELETE FROM issuance_record")
        .execute(&mut *conn)
        .await
        .unwrap();
    assert_eq!(deleted.rows_affected(), 1);
    drop(conn);
    db.drop([owner, runtime]).await;
}

/// The exchange role inserts the record's claims and reads the bound's
/// columns and the sink digest, nothing more; the runtime role reads
/// records, changes only the seal and the delivery and deletes only as the
/// trigger allows; the role check
/// refuses the exchange role a column read its list does not name.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_roles_hold_only_their_columns_of_the_record() {
    let (db, owner, runtime, exchange) = migrated().await;
    let mut conn = PgConnection::connect_with(&exchange).await.unwrap();
    let claims = "issued_at, expires_at, kid, jti, tenant_id, grant_id, mode, sub, audience, \
                  policy_revision_id, signing_input_sha256";
    let values = "now(), now() + interval '5 minutes', 'k', 'j1', 't', 'g', 'direct', 's', 'a', \
                  'p', sha256('x')";
    let id: i64 = sqlx::query_scalar(AssertSqlSafe(format!(
        "INSERT INTO issuance_record ({claims}) VALUES ({values}) RETURNING id"
    )))
    .fetch_one(&mut conn)
    .await
    .unwrap();
    sqlx::query("SELECT id, issued_at, delivered_at FROM issuance_record")
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::query("SELECT audit_sink_config_digest FROM instance_security_policy")
        .execute(&mut conn)
        .await
        .unwrap();
    for sql in [
        format!("INSERT INTO issuance_record ({claims}, seal_sequence) VALUES ({values}, 1)"),
        format!("INSERT INTO issuance_record ({claims}, delivered_at) VALUES ({values}, now())"),
        "SELECT kid FROM issuance_record".to_owned(),
        "SELECT * FROM issuance_record".to_owned(),
        "UPDATE issuance_record SET seal_sequence = NULL".to_owned(),
        "DELETE FROM issuance_record".to_owned(),
        "SELECT 1 FROM issuance_record FOR SHARE".to_owned(),
        "SELECT instance_id FROM instance_security_policy".to_owned(),
        "SELECT audit_sink_config_digest FROM instance_security_policy FOR SHARE".to_owned(),
    ] {
        refused(&mut conn, &sql, "42501", "permission denied").await;
    }
    conn.close().await.unwrap();

    let mut conn = runtime.acquire().await.unwrap();
    sqlx::query("SELECT * FROM issuance_record")
        .execute(&mut *conn)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE issuance_record SET seal_sequence = NULL, delivered_at = NULL WHERE id = $1",
    )
    .bind(id)
    .execute(&mut *conn)
    .await
    .unwrap();
    for sql in [
        format!("INSERT INTO issuance_record ({claims}) VALUES ({values})"),
        "UPDATE issuance_record SET kid = kid".to_owned(),
        "TRUNCATE issuance_record".to_owned(),
    ] {
        refused(&mut conn, &sql, "42501", "permission denied").await;
    }
    // The grant allows a delete; the trigger still keeps an undelivered row.
    let sql = "DELETE FROM issuance_record";
    refused(&mut conn, sql, "SK001", "30 days after its delivery").await;
    drop(conn);

    // A column read beyond the exchange role's list refuses it at start.
    let login = exchange.get_username().to_owned();
    for (column, named) in [
        (
            "(instance_id) ON instance_security_policy",
            "instance_security_policy.instance_id",
        ),
        ("(kid) ON issuance_record", "issuance_record.kid"),
    ] {
        let config =
            DatabaseConfig::new(exchange.clone(), None, 2, Duration::from_secs(10)).unwrap();
        let pool = persistence::open_exchange(&config).await.unwrap();
        pool.check().await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!("GRANT SELECT {column} TO {login}")))
            .execute(&owner)
            .await
            .unwrap();
        let err = pool.check().await.unwrap_err().to_string();
        assert!(
            err.contains(&format!("has SELECT on {named}")),
            "{column}: {err}"
        );
        pool.into_pool().close().await;
        sqlx::raw_sql(AssertSqlSafe(format!(
            "REVOKE SELECT {column} FROM {login}"
        )))
        .execute(&owner)
        .await
        .unwrap();
    }
    db.drop([owner, runtime]).await;
}

fn opaque<Kind>(text: &str) -> Opaque<Kind> {
    Opaque {
        bytes: text.as_bytes().to_vec(),
        kind: PhantomData,
    }
}

/// A direct token issued `age` ago, valid for 5 minutes from its issue.
fn proposed(jti: &str, age: Duration) -> Proposed {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let iat = i64::try_from((now - age).as_secs()).unwrap();
    let exp = iat + 300;
    Proposed {
        tenant: opaque("ten_a"),
        grant: opaque("grn_a"),
        mode: ExchangeMode::Direct,
        workload: opaque("prn_a"),
        service: None,
        sub: opaque("prn_a"),
        aud: opaque("https://api.example"),
        iat: Seconds(iat),
        nbf: Seconds(iat),
        exp: Seconds(exp),
        jti: opaque(jti),
        scope: Vec::new(),
        constraints: Allowlist {
            version: 1,
            dimensions: Vec::new(),
        },
    }
}

/// Records `proposed` in a transaction of its own on `conn`, committed
/// when recorded.
async fn record(
    conn: &mut PgConnection,
    proposed: &Proposed,
    bound: IssuanceBound,
) -> Result<i64, IssuanceRecordError> {
    let snapshot: PolicyRevisionId = opaque("pr_1");
    let digest = [7; 32];
    let mut tx = conn.begin().await.unwrap();
    let recorded = record_issuance(
        &mut tx,
        &NewIssuanceRecord {
            proposed,
            snapshot: &snapshot,
            kid: "key_1",
            signing_input_sha256: &digest,
            github_run: Some(GithubRun { id: 12, attempt: 1 }),
        },
        bound,
    )
    .await;
    if recorded.is_ok() {
        tx.commit().await.unwrap();
    } else {
        tx.rollback().await.unwrap();
    }
    recorded
}

/// The writer under the exchange role: no instance policy or no sink
/// digest refuses; a digest set but unvalidated records; the bound counts
/// the new row and the gaps, and the oldest `issued_at` whatever the insert
/// order; delivered rows no longer count; a record too large for its frame
/// is refused before any statement.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_writer_needs_a_sink_and_holds_the_backlog_to_its_bound() {
    let (db, owner, runtime, exchange) = migrated().await;
    let mut conn = PgConnection::connect_with(&exchange).await.unwrap();
    let fresh = Duration::ZERO;
    let wide = IssuanceBound::default();

    let refused = record(&mut conn, &proposed("j0", fresh), wide).await;
    assert!(
        matches!(refused, Err(IssuanceRecordError::NoSink)),
        "{refused:?}"
    );
    sqlx::query("INSERT INTO instance_security_policy (instance_id) VALUES ('inst_1')")
        .execute(&owner)
        .await
        .unwrap();
    let refused = record(&mut conn, &proposed("j0", fresh), wide).await;
    assert!(
        matches!(refused, Err(IssuanceRecordError::NoSink)),
        "{refused:?}"
    );
    sqlx::query("UPDATE instance_security_policy SET audit_sink_config_digest = sha256('sink')")
        .execute(&owner)
        .await
        .unwrap();

    // Two rows at most: the first counts 1, the second 2, the third 3.
    let rows = |most| IssuanceBound::new(most, Duration::from_secs(86_400)).unwrap();
    let two = rows(2);
    let first = record(&mut conn, &proposed("j1", fresh), two)
        .await
        .unwrap();
    let stored: (Option<i64>, Option<i64>, String) = sqlx::query_as(
        "SELECT github_run_id, github_run_attempt, jti FROM issuance_record WHERE id = $1",
    )
    .bind(first)
    .fetch_one(&owner)
    .await
    .unwrap();
    assert_eq!(stored, (Some(12), Some(1), "j1".to_owned()));
    record(&mut conn, &proposed("j2", fresh), two)
        .await
        .unwrap();
    let refused = record(&mut conn, &proposed("j3", fresh), two).await;
    assert!(
        matches!(refused, Err(IssuanceRecordError::Backlog(Backlog::Rows))),
        "{refused:?}"
    );

    // A gap counts: a rolled-back insert took an id.
    let four = rows(4);
    let mut tx = conn.begin().await.unwrap();
    let snapshot: PolicyRevisionId = opaque("pr_1");
    let proposal = proposed("j4", fresh);
    record_issuance(
        &mut tx,
        &NewIssuanceRecord {
            proposed: &proposal,
            snapshot: &snapshot,
            kid: "key_1",
            signing_input_sha256: &[0; 32],
            github_run: None,
        },
        four,
    )
    .await
    .unwrap();
    tx.rollback().await.unwrap();
    // Rows 1, 2 and the gap at 3 pass the check before the insert; the
    // assigned id, 4, is past the third place. The insert is undone even
    // though the caller commits.
    let proposal = proposed("j5", fresh);
    let mut tx = conn.begin().await.unwrap();
    let refused = record_issuance(
        &mut tx,
        &NewIssuanceRecord {
            proposed: &proposal,
            snapshot: &snapshot,
            kid: "key_1",
            signing_input_sha256: &[0; 32],
            github_run: None,
        },
        rows(3),
    )
    .await;
    assert!(
        matches!(refused, Err(IssuanceRecordError::Backlog(Backlog::Rows))),
        "{refused:?}"
    );
    tx.commit().await.unwrap();
    let recorded: i64 = sqlx::query_scalar("SELECT count(id) FROM issuance_record")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(recorded, 2);
    // That insert took id 4 too, so the next is 5: the fifth place.
    let fifth = record(&mut conn, &proposed("j6", fresh), rows(5))
        .await
        .unwrap();
    assert_eq!(fifth, first + 4);
    let refused = record(&mut conn, &proposed("j6b", fresh), rows(5)).await;
    assert!(
        matches!(refused, Err(IssuanceRecordError::Backlog(Backlog::Rows))),
        "{refused:?}"
    );

    // Delivered rows no longer count.
    let mut sealing = runtime.acquire().await.unwrap();
    let mut tx = sealing.begin().await.unwrap();
    let sequence = event(&mut tx, "aud_1", "issuance_record.seal").await;
    sqlx::query("UPDATE issuance_record SET seal_sequence = $1")
        .bind(sequence)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE issuance_record SET delivered_at = now()")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    drop(sealing);
    let one = rows(1);
    record(&mut conn, &proposed("j7", fresh), one)
        .await
        .unwrap();

    // The age: the oldest undelivered row, inserted after a younger one. A
    // record is inserted at most 300 seconds old, so the ages are small.
    let age = |seconds| IssuanceBound::new(1_000_000, Duration::from_secs(seconds)).unwrap();
    record(
        &mut conn,
        &proposed("j8", Duration::from_secs(200)),
        age(250),
    )
    .await
    .unwrap();
    let refused = record(&mut conn, &proposed("j9", fresh), age(150)).await;
    assert!(
        matches!(refused, Err(IssuanceRecordError::Backlog(Backlog::Age))),
        "{refused:?}"
    );
    // A new row that is itself too old.
    let refused = record(
        &mut conn,
        &proposed("j10", Duration::from_secs(280)),
        age(250),
    )
    .await;
    assert!(
        matches!(refused, Err(IssuanceRecordError::Backlog(Backlog::Age))),
        "{refused:?}"
    );

    // Too large for its frame: refused before any statement, so the
    // transaction goes on.
    let mut large = proposed("j11", fresh);
    large.aud = opaque(&"\u{1}".repeat(2_048));
    let mut tx = conn.begin().await.unwrap();
    let refused = record_issuance(
        &mut tx,
        &NewIssuanceRecord {
            proposed: &large,
            snapshot: &snapshot,
            kid: "key_1",
            signing_input_sha256: &[0; 32],
            github_run: None,
        },
        wide,
    )
    .await;
    assert!(
        matches!(refused, Err(IssuanceRecordError::TooLarge)),
        "{refused:?}"
    );
    sqlx::query("SELECT 1").execute(&mut *tx).await.unwrap();
    tx.rollback().await.unwrap();

    // An `iat` past the database's 300 seconds: the insert is refused, and
    // its savepoint leaves the transaction usable, for the caller to roll
    // back.
    let stale = proposed("j12", Duration::from_secs(301));
    let mut tx = conn.begin().await.unwrap();
    let refused = record_issuance(
        &mut tx,
        &NewIssuanceRecord {
            proposed: &stale,
            snapshot: &snapshot,
            kid: "key_1",
            signing_input_sha256: &[0; 32],
            github_run: None,
        },
        wide,
    )
    .await;
    assert!(
        matches!(
            refused,
            Err(IssuanceRecordError::Store(RegistryError::Guard))
        ),
        "{refused:?}"
    );
    sqlx::query("SELECT 1").execute(&mut *tx).await.unwrap();
    tx.rollback().await.unwrap();
    conn.close().await.unwrap();
    db.drop([owner, runtime]).await;
}
