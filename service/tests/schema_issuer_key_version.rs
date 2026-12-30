//! The `0013_issuer_key_version` table against a real PostgreSQL server: its
//! `CHECK`s and its guards, and the life-cycle rules of
//! `0019_issuer_key_rules`. The service's writes of it are tested in
//! `admin_issuer_key.rs`.
//!
//! These tests need `SKYOAUTH_IT_DATABASE_URL`, a URL for a role that may
//! create databases; each test creates and drops its own database. They are
//! `#[ignore]`d, so runs without a database report them as ignored.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use common::TestDb;
use skyoauth_service::persistence::{self, PgPool};
use sqlx::AssertSqlSafe;

/// An `INSERT` of one valid row, with `column` given the SQL value `value`
/// instead of its own.
fn insert(kid: &str, column: &str, value: &str) -> String {
    let mut row = [
        ("kid", format!("'{kid}'")),
        ("algorithm", "'EdDSA'".into()),
        // Each kid's own bytes: no two rows hold one public key (0019).
        ("public_key", format!("convert_to('{kid}', 'UTF8')")),
        ("signing_key_reference", "'kms/issuer/1'".into()),
        ("published_at", "'2027-01-01T00:00:00Z'".into()),
        ("activate_after", "'2027-01-01T00:07:00Z'".into()),
        ("signing_state", "'standby'".into()),
        ("valid_until", "NULL".into()),
        ("status", "'enabled'".into()),
        ("revision", "1".into()),
    ];
    for (name, own) in &mut row {
        if *name == column {
            *own = value.into();
        }
    }
    let names: Vec<&str> = row.iter().map(|(name, _)| *name).collect();
    let values: Vec<&str> = row.iter().map(|(_, value)| value.as_str()).collect();
    format!(
        "INSERT INTO issuer_key_version ({}) VALUES ({})",
        names.join(", "),
        values.join(", ")
    )
}

/// The SQLSTATE and constraint name of the refusal of `sql`.
async fn refusal(pool: &PgPool, sql: &str) -> (String, Option<String>) {
    let err = sqlx::query(AssertSqlSafe(sql.to_owned()))
        .execute(pool)
        .await
        .expect_err(sql);
    let db = err.as_database_error().expect(sql);
    (
        db.code().expect(sql).into_owned(),
        db.constraint().map(str::to_owned),
    )
}

async fn run(pool: &PgPool, sql: &str) {
    sqlx::query(AssertSqlSafe(sql.to_owned()))
        .execute(pool)
        .await
        .expect(sql);
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_row_must_satisfy_every_check() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();

    run(&pool, &insert("kid_1", "", "")).await;
    assert_eq!(refusal(&pool, &insert("kid_1", "", "")).await.0, "23505");

    // Each value breaks one CHECK.
    let too_long = format!(r"decode(repeat('00', {}), 'hex')", 8193);
    let long_kid = format!("'{}'", "k".repeat(256));
    for (column, value) in [
        ("kid", "''"),
        ("kid", long_kid.as_str()),
        ("algorithm", "''"),
        ("public_key", r"'\x'"),
        ("public_key", too_long.as_str()),
        ("signing_key_reference", "''"),
        ("published_at", "'infinity'"),
        ("activate_after", "'2026-12-31T23:59:59Z'"),
        // A microsecond short of the publication wait (0019).
        ("activate_after", "'2027-01-01T00:06:59.999999Z'"),
        ("signing_state", "'pending'"),
        ("valid_until", "'2027-01-01T00:07:00Z'"),
        ("status", "'revoked'"),
    ] {
        let sql = insert("kid_2", column, value);
        assert_eq!(refusal(&pool, &sql).await.0, "23514", "{sql}");
    }
    // The bounds themselves are kept.
    for (kid, column, value) in [
        ("kid_3", "public_key", "decode(repeat('00', 8192), 'hex')"),
        ("kid_4", "activate_after", "'2027-01-01T00:07:00Z'"),
        ("kid_5", "valid_until", "'2027-01-01T00:07:00.000001Z'"),
    ] {
        run(&pool, &insert(kid, column, value)).await;
    }
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn only_the_states_change_and_a_row_is_never_removed() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();

    let (code, _) = refusal(&pool, &insert("kid_1", "revision", "2")).await;
    assert_eq!(code, "SK001");
    run(&pool, &insert("kid_1", "", "")).await;

    for set in [
        "kid = 'kid_2'",
        "algorithm = 'ES256'",
        r"public_key = '\x03'",
        "signing_key_reference = 'kms/issuer/2'",
        "published_at = published_at - interval '1 second'",
        "activate_after = published_at",
        "valid_until = activate_after + interval '1 day'",
    ] {
        let sql = format!("UPDATE issuer_key_version SET {set}, revision = revision + 1");
        assert_eq!(refusal(&pool, &sql).await.0, "SK001", "{sql}");
    }
    // A change that does not advance the revision by one is refused.
    for sql in [
        "UPDATE issuer_key_version SET signing_state = 'active'",
        "UPDATE issuer_key_version SET signing_state = 'active', revision = 3",
    ] {
        assert_eq!(refusal(&pool, sql).await.0, "SK001", "{sql}");
    }
    run(
        &pool,
        "UPDATE issuer_key_version SET signing_state = 'active', revision = 2",
    )
    .await;
    run(
        &pool,
        "UPDATE issuer_key_version SET status = 'disabled', revision = 3",
    )
    .await;

    for sql in [
        "DELETE FROM issuer_key_version",
        "TRUNCATE issuer_key_version",
    ] {
        assert_eq!(refusal(&pool, sql).await.0, "SK001", "{sql}");
    }
    let row: (String, String, i64) =
        sqlx::query_as("SELECT signing_state, status, revision FROM issuer_key_version")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(row, ("active".into(), "disabled".into(), 3));
    db.drop([pool]).await;
}

/// The rules of 0019, over any writer: one active row, one row per public
/// key, `retired` and `disabled` final, and no way from `active` back to
/// `standby`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_life_cycle_rules_hold() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();

    // A row starts as an enabled standby.
    for (column, value) in [
        ("signing_state", "'active'"),
        ("signing_state", "'retired'"),
        ("status", "'disabled'"),
    ] {
        let sql = insert("kid_1", column, value);
        assert_eq!(refusal(&pool, &sql).await.0, "SK001", "{sql}");
    }
    run(&pool, &insert("kid_1", "", "")).await;
    run(&pool, &insert("kid_2", "", "")).await;
    let activate = |kid: &str| {
        format!(
            "UPDATE issuer_key_version SET signing_state = 'active', revision = revision + 1 \
             WHERE kid = '{kid}'"
        )
    };
    run(&pool, &activate("kid_1")).await;
    // A second active key, beside an enabled or a disabled one.
    let one_active = (
        "23505".into(),
        Some("issuer_key_version_one_active_key".into()),
    );
    assert_eq!(refusal(&pool, &activate("kid_2")).await, one_active);
    // A disabled standby does not become active.
    run(&pool, &insert("kid_3", "", "")).await;
    run(
        &pool,
        "UPDATE issuer_key_version SET status = 'disabled', revision = 2 WHERE kid = 'kid_3'",
    )
    .await;
    assert_eq!(refusal(&pool, &activate("kid_3")).await.0, "SK001");
    // Another kid with kid_1's public key.
    let same_key = insert("kid_4", "public_key", "convert_to('kid_1', 'UTF8')");
    assert_eq!(
        refusal(&pool, &same_key).await,
        (
            "23505".into(),
            Some("issuer_key_version_public_key_key".into())
        )
    );

    let update = |set: &str| {
        format!("UPDATE issuer_key_version SET {set}, revision = revision + 1 WHERE kid = 'kid_1'")
    };
    let refused = async |set: &str| {
        let sql = update(set);
        assert_eq!(refusal(&pool, &sql).await.0, "SK001", "{sql}");
    };
    refused("signing_state = 'standby'").await;
    run(&pool, &update("status = 'disabled'")).await;
    refused("status = 'enabled'").await;
    assert_eq!(refusal(&pool, &activate("kid_2")).await, one_active);
    run(&pool, &update("signing_state = 'retired'")).await;
    refused("signing_state = 'active'").await;
    refused("signing_state = 'standby'").await;
    // A retired or disabled row still takes a write that keeps both.
    run(&pool, &update("status = 'disabled'")).await;
    db.drop([pool]).await;
}
