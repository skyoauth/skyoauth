//! The exchange role (Q-roles; M2 PR 3): what `migrate`'s exchange grants
//! step gives it and refuses, and the server's start with
//! `SKYOAUTH_DATABASE_EXCHANGE_URL`, which a token-issuing replica needs.
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` with `CREATEROLE`
//! (see `common/mod.rs`).
//!
//! No test here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`.

#![cfg(unix)]

mod common;
mod runtime_server;

use std::{process::Stdio, time::Duration};

use runtime_server::{RuntimeDb, login_url, server_command, spawn_until_listening};
use skyoauth_service::persistence::{self, BesideError, DatabaseConfig};
use sqlx::{AssertSqlSafe, Connection as _, PgConnection, postgres::PgPoolOptions};

const DIR_VAR: &str = "SKYOAUTH_SIGNING_KEY_DIR";
const EXCHANGE_VAR: &str = "SKYOAUTH_DATABASE_EXCHANGE_URL";

/// The output of a server that refuses to start as a token-issuing replica
/// of `runtime`, with `exchange` as its exchange URL.
fn refusal(runtime: &RuntimeDb, exchange: Option<&str>) -> String {
    let mut command = server_command(Some(&runtime.url));
    command.env(DIR_VAR, "/nonexistent/keys");
    if let Some(url) = exchange {
        command.env(EXCHANGE_VAR, url);
    }
    let output = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    runtime_server::all_output(&output)
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_token_issuing_replica_needs_a_login_held_to_the_exchange_matrix() {
    let mut runtime = RuntimeDb::create().await;
    let text = refusal(&runtime, None);
    assert!(
        text.contains("SKYOAUTH_DATABASE_EXCHANGE_URL is not set"),
        "{text}"
    );
    // The runtime login holds far more than the matrix.
    let text = refusal(&runtime, Some(&runtime.url));
    assert!(
        text.contains("SKYOAUTH_DATABASE_EXCHANGE_URL") && text.contains("UPDATE"),
        "{text}"
    );
    // A login without the grants lacks them.
    let (login, _) = runtime.db.create_login_role().await;
    let (_, bare) = login_url(&runtime.db, &runtime.pool, &login).await;
    let text = refusal(&runtime, Some(&bare));
    assert!(
        text.contains("SKYOAUTH_DATABASE_EXCHANGE_URL") && text.contains("permission denied"),
        "{text}"
    );

    let exchange = runtime.exchange_url().await;
    let mut command = server_command(Some(&runtime.url));
    command
        .env(DIR_VAR, "/nonexistent/keys")
        .env(EXCHANGE_VAR, &exchange);
    let (_server, lines) = spawn_until_listening(command);
    assert!(!lines.contains("exchange role:"), "{lines}");
    runtime.drop().await;
}

/// What refuses the exchange pool beyond the matrix: another database, and
/// a privilege the matrix does not list, a `SELECT` included.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_exchange_login_must_be_beside_the_runtime_one_and_hold_no_more() {
    let mut runtime = RuntimeDb::create().await;
    let mut other = RuntimeDb::create().await;
    let elsewhere = other.exchange_url().await;
    let text = refusal(&runtime, Some(&elsewhere));
    assert!(text.contains("must reach the same database"), "{text}");
    other.drop().await;

    let exchange = runtime.exchange_url().await;
    let login = login_of(&exchange).await;
    let grant = format!("GRANT SELECT ON audit_event TO {login}");
    sqlx::query(AssertSqlSafe(grant))
        .execute(&runtime.pool)
        .await
        .unwrap();
    let text = refusal(&runtime, Some(&exchange));
    assert!(
        text.contains("SKYOAUTH_DATABASE_EXCHANGE_URL")
            && text.contains("has SELECT on audit_event"),
        "{text}"
    );
    runtime.drop().await;
}

/// The runtime role's start and grants step warn of a role that can insert a
/// consumed assertion unless it is the exchange role they know of, whether
/// or not the sessions quote every identifier.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn only_the_known_exchange_role_is_an_expected_writer() {
    let mut runtime = RuntimeDb::create().await;
    let exchange = runtime.exchange_url().await;
    let ours = login_of(&exchange).await;
    let former = login_of(&runtime.exchange_url().await).await;
    // For the runtime and migrate sessions opened from here on; the exchange
    // login's do not quote, so the two write the same name differently.
    let database: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&runtime.pool)
        .await
        .unwrap();
    let quoting = format!("ALTER DATABASE \"{database}\" SET quote_all_identifiers = on");
    sqlx::query(AssertSqlSafe(quoting))
        .execute(&runtime.pool)
        .await
        .unwrap();
    let unquoted = format!("ALTER ROLE {ours} SET quote_all_identifiers = off");
    sqlx::query(AssertSqlSafe(unquoted))
        .execute(&runtime.pool)
        .await
        .unwrap();
    let migrating = runtime.db.pool().await;
    let report = persistence::apply_runtime_privileges_beside(
        &migrating,
        &runtime.runtime_role,
        Some(&ours),
    )
    .await
    .unwrap();
    let warnings = format!("{:?}", report.notices);
    assert!(warnings.contains(&former), "{warnings}");
    assert!(!warnings.contains(&ours), "{warnings}");
    migrating.close().await;
    let mut command = server_command(Some(&runtime.url));
    command
        .env(DIR_VAR, "/nonexistent/keys")
        .env(EXCHANGE_VAR, &exchange);
    let (server, lines) = spawn_until_listening(command);
    assert!(lines.contains(&former), "{lines}");
    assert!(!lines.contains(&ours), "{lines}");
    drop(server);
    // A replica that issues no token learns of the role from its variable.
    let mut command = server_command(Some(&runtime.url));
    command.env("SKYOAUTH_DATABASE_EXCHANGE_ROLE", &ours);
    let (server, lines) = spawn_until_listening(command);
    assert!(lines.contains(&former), "{lines}");
    assert!(!lines.contains(&ours), "{lines}");
    drop(server);
    // Only the matrix's columns are expected: another column, or the whole
    // of the snapshot table, is warned of.
    for excess in ["INSERT (invalidated_at)", "INSERT"] {
        let change = |verb: &str, preposition: &str| {
            AssertSqlSafe(format!(
                "{verb} {excess} ON policy_revision {preposition} {ours}"
            ))
        };
        sqlx::query(change("GRANT", "TO"))
            .execute(&runtime.pool)
            .await
            .unwrap();
        let mut command = server_command(Some(&runtime.url));
        command.env("SKYOAUTH_DATABASE_EXCHANGE_ROLE", &ours);
        let (server, lines) = spawn_until_listening(command);
        assert!(lines.contains(&ours), "{excess}: {lines}");
        drop(server);
        sqlx::query(change("REVOKE", "FROM"))
            .execute(&runtime.pool)
            .await
            .unwrap();
    }
    runtime.drop().await;
}

/// Where the variable names the exchange group role, another group of the
/// exchange login, such as the one being rotated out, is still a warning.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_named_group_is_the_only_expected_writer() {
    let mut runtime = RuntimeDb::create().await;
    let current = runtime.db.create_role("NOLOGIN").await;
    let former = runtime.db.create_role("NOLOGIN").await;
    let (login, _) = runtime.db.create_login_role().await;
    for group in [&current, &former] {
        persistence::apply_exchange_privileges(&runtime.pool, group, &runtime.runtime_role)
            .await
            .unwrap();
        let grant = format!("GRANT {group} TO {login}");
        sqlx::query(AssertSqlSafe(grant))
            .execute(&runtime.pool)
            .await
            .unwrap();
    }
    let exchange = login_url(&runtime.db, &runtime.pool, &login).await.1;
    let mut command = server_command(Some(&runtime.url));
    command
        .env(DIR_VAR, "/nonexistent/keys")
        .env(EXCHANGE_VAR, &exchange)
        .env("SKYOAUTH_DATABASE_EXCHANGE_ROLE", &current);
    let (_server, lines) = spawn_until_listening(command);
    assert!(lines.contains(&former), "{lines}");
    assert!(!lines.contains(&current), "{lines}");
    runtime.drop().await;
}

/// The two pools are refused for different current schemas, and when the
/// check does not finish within the acquire timeout.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_probe_of_both_pools_refuses_another_schema_and_gives_up_in_time() {
    let mut runtime = RuntimeDb::create().await;
    let url = runtime.exchange_url().await;
    let config = DatabaseConfig::new(url.parse().unwrap(), None, 2, Duration::from_secs(2));
    let exchange = persistence::open_exchange(&config.unwrap()).await.unwrap();

    sqlx::query("CREATE SCHEMA other")
        .execute(&runtime.pool)
        .await
        .unwrap();
    let elsewhere = runtime.db.pool_with_search_path("other").await;
    let err = exchange.check_beside(&elsewhere).await.unwrap_err();
    assert!(matches!(err, BesideError::Schema), "{err}");

    // A pool whose only connection is held keeps the check waiting.
    let busy = PgPoolOptions::new()
        .max_connections(1)
        .connect(&runtime.url)
        .await
        .unwrap();
    let held = busy.acquire().await.unwrap();
    let err = exchange.check_beside(&busy).await.unwrap_err();
    assert!(matches!(err, BesideError::Timeout(_)), "{err}");
    drop(held);

    exchange.pool().close().await;
    elsewhere.close().await;
    busy.close().await;
    runtime.drop().await;
}

/// The role `url` logs in as.
async fn login_of(url: &str) -> String {
    let mut connection = PgConnection::connect(url).await.unwrap();
    let login: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(&mut connection)
        .await
        .unwrap();
    connection.close().await.unwrap();
    login
}

/// `migrate` refuses an exchange role that could grant itself more before it
/// touches the schema.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn migrate_refuses_an_exchange_role_before_it_migrates() {
    let mut db = common::TestDb::create().await;
    // Not `runtime_role`, which grants and so needs a migrated database.
    let runtime_role = db.create_role("NOLOGIN").await;
    let exchange = db.create_role("NOLOGIN CREATEROLE").await;
    let output = server_command(None)
        .arg("migrate")
        .env("SKYOAUTH_DATABASE_MIGRATE_URL", db.database_url())
        .env("SKYOAUTH_DATABASE_RUNTIME_ROLE", &runtime_role)
        .env("SKYOAUTH_DATABASE_EXCHANGE_ROLE", &exchange)
        .output()
        .unwrap();
    let text = runtime_server::all_output(&output);
    assert!(!output.status.success(), "{text}");
    assert!(
        text.contains("SKYOAUTH_DATABASE_EXCHANGE_ROLE names a role with CREATEROLE")
            && text.contains("nothing was migrated"),
        "{text}"
    );
    let pool = db.pool().await;
    let tables: i64 =
        sqlx::query_scalar("SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname = 'public'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(tables, 0);
    db.drop([pool]).await;
}

/// The exchange role inserts a consumed assertion and reads authority rows;
/// it reads no consumed assertion and changes nothing. The grants step
/// refuses the runtime role, a member of it and a missing role, and leaves
/// the runtime role's grants as they were.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_exchange_grants_are_the_matrix_and_separate_from_the_runtime_role() {
    let mut runtime = RuntimeDb::create().await;
    let exchange = runtime.exchange_url().await;
    let mut connection = PgConnection::connect(&exchange).await.unwrap();
    sqlx::query("SELECT count(*) FROM trust_source")
        .execute(&mut connection)
        .await
        .unwrap();
    // No row, and so no constraint: the insert privilege alone is asked.
    sqlx::query(
        "INSERT INTO consumed_assertion (tenant_id, trust_source_id) \
         SELECT tenant_id, id FROM trust_source WHERE false",
    )
    .execute(&mut connection)
    .await
    .unwrap();
    for sql in [
        "SELECT count(*) FROM consumed_assertion",
        "UPDATE trust_source SET name = name",
        "DELETE FROM principal_binding",
        "SELECT count(*) FROM audit_event",
    ] {
        let error = sqlx::query(AssertSqlSafe(sql))
            .execute(&mut connection)
            .await
            .expect_err(sql);
        let code = error.as_database_error().and_then(|err| err.code());
        assert_eq!(code.as_deref(), Some("42501"), "{sql}: {error}");
    }
    connection.close().await.unwrap();

    for (role, reason) in [
        (runtime.runtime_role.clone(), "must be separate"),
        (runtime.login.clone(), "must be separate"),
        ("skyoauth_no_such_role".to_owned(), "does not exist"),
    ] {
        let error =
            persistence::apply_exchange_privileges(&runtime.pool, &role, &runtime.runtime_role)
                .await
                .expect_err(&role);
        assert!(error.to_string().contains(reason), "{error}");
        // `migrate` asks the same before it migrates.
        let error = persistence::check_exchange_role(&runtime.pool, &role, &runtime.runtime_role)
            .await
            .expect_err(&role);
        assert!(
            error.to_string().contains("nothing was migrated"),
            "{error}"
        );
    }
    // The migrate role itself, however the test's role is set up.
    let migrate: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(&runtime.pool)
        .await
        .unwrap();
    let error = persistence::check_exchange_role(&runtime.pool, &migrate, &runtime.runtime_role)
        .await
        .expect_err("the migrate role");
    assert!(
        error.to_string().contains("nothing was migrated"),
        "{error}"
    );
    persistence::apply_runtime_privileges(&runtime.pool, &runtime.runtime_role)
        .await
        .unwrap();
    runtime.drop().await;
}

/// The exchange role inserts a policy snapshot by its columns, never one
/// that is already invalidated or dated by the caller, and updates, deletes
/// and locks no row.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_exchange_role_inserts_a_snapshot_by_its_columns_and_locks_no_row() {
    let mut runtime = RuntimeDb::create().await;
    let exchange = runtime.exchange_url().await;
    let mut connection = PgConnection::connect(&exchange).await.unwrap();
    let insert = |column: &str, value: &str| {
        format!(
            "INSERT INTO policy_revision (id, tenant_id, profile, resource_server_id, \
                 dependency_revisions, effective_scopes, effective_constraints, \
                 snapshot_digest, {column}) \
             VALUES ('pr_1', 'ten_a', 'wif', 'rs_1', '[]', '[]', '{{}}', sha256('1'), {value})"
        )
    };
    let mut refused = vec![
        insert("invalidated_at", "statement_timestamp()"),
        insert("created_at", "statement_timestamp()"),
        insert("human_access_policy_id", "'hap_1'"),
        "DELETE FROM policy_revision".to_owned(),
    ];
    for table in ["tenant", "service_grant", "policy_revision"] {
        refused.push(format!("UPDATE {table} SET id = id"));
        refused.push(format!("SELECT 1 FROM {table} FOR SHARE"));
    }
    for sql in refused {
        let err = sqlx::query(AssertSqlSafe(sql.clone()))
            .execute(&mut connection)
            .await
            .expect_err(&sql);
        let code = err.as_database_error().and_then(|err| err.code());
        assert_eq!(code.as_deref(), Some("42501"), "{sql}: {err}");
    }
    connection.close().await.unwrap();
    runtime.drop().await;
}

/// `migrate` grants the exchange role it is given, without warning of that
/// role's insert when it runs again, and refuses a missing one before it
/// migrates.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn migrate_grants_the_exchange_role_it_is_given() {
    let mut runtime = RuntimeDb::create().await;
    let exchange = runtime.db.create_role("NOLOGIN").await;
    let url = runtime.db.database_url();
    let migrate = |exchange: &str| {
        let mut command = server_command(None);
        command
            .arg("migrate")
            .env("SKYOAUTH_DATABASE_MIGRATE_URL", &url)
            .env("SKYOAUTH_DATABASE_RUNTIME_ROLE", &runtime.runtime_role)
            .env("SKYOAUTH_DATABASE_EXCHANGE_ROLE", exchange);
        let output = command.output().unwrap();
        (output.status.success(), runtime_server::all_output(&output))
    };
    for run in ["first", "again"] {
        let (success, text) = migrate(&exchange);
        assert!(success, "{run}: {text}");
        assert!(
            text.contains("exchange role privileges applied"),
            "{run}: {text}"
        );
        assert!(!text.contains("can write"), "{run}: {text}");
        assert!(!text.contains("consumed_assertion"), "{run}: {text}");
    }
    let (success, text) = migrate("skyoauth_no_such_role");
    assert!(!success, "{text}");
    assert!(
        text.contains("SKYOAUTH_DATABASE_EXCHANGE_ROLE names a role that does not exist")
            && text.contains("nothing was migrated"),
        "{text}"
    );
    runtime.drop().await;
}

/// `PGHOSTADDR` would redirect the exchange connection and the runtime one
/// alike.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_token_issuing_replica_refuses_pghostaddr() {
    let runtime = RuntimeDb::create().await;
    let mut command = server_command(Some(&runtime.url));
    command
        .env("PGHOSTADDR", "127.0.0.1")
        .env(DIR_VAR, "/nonexistent/keys")
        .env(EXCHANGE_VAR, &runtime.url);
    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let text = runtime_server::all_output(&output);
    assert!(text.contains("PGHOSTADDR is set"), "{text}");
    runtime.drop().await;
}
