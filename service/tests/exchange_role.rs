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
    let (_server, lines) = spawn_until_listening(command);
    assert!(lines.contains(&former), "{lines}");
    assert!(!lines.contains(&ours), "{lines}");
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

/// One row of each table whose rows the finalize transaction locks
/// (`persistence::registry::read_authority`), in one tenant.
const LOCK_SEED: &str = r#"
    INSERT INTO tenant VALUES ('ten_a', 'a', 'ns_a', 'enabled');
    INSERT INTO principal VALUES
        ('wld_a', 'ten_a', 'workload', 'deployer', 'enabled'),
        ('svc_1', 'ten_a', 'service', 'deploy-api', 'enabled');
    INSERT INTO resource_server VALUES
        ('rs_1', 'api-1', 'API 1', '["wif"]', '["read"]', '[{"version": 1, "dimensions": {}}]',
         'enabled');
    INSERT INTO audience_tenant_assignment VALUES
        ('ata_1', 'rs_1', 'ten_a', '["wif"]', '["read"]', '[1]', 'enabled');
    INSERT INTO service_identity VALUES
        ('svc_1', 'ten_a', 'deploy-api', '["read"]', '{}', 'enabled');
    INSERT INTO trust_keyset VALUES ('ks_a', 'ten_a', 'keys-a', 'enabled');
    INSERT INTO trust_keyset_version
        (id, tenant_id, keyset_id, public_jwks, fingerprint, effective_at, expires_at, status,
         provenance)
        VALUES ('ksv_1', 'ten_a', 'ks_a',
            '{"keys": [{"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}',
            'fp-1', timestamptz '2026-01-01 00:00:00+00', NULL, 'enabled', '{}');
    INSERT INTO trust_source VALUES
        ('src_up', 'ten_a', 'uploaded', 'uploaded_jwks', 'https://jobs.example.com',
         NULL, 'ks_a', NULL, NULL, NULL, NULL, NULL, NULL,
         '["https://identity.example.com"]', '["RS256"]', '{}', 'on_demand_jwt', NULL, 'single_use',
         'enabled');
    INSERT INTO principal_binding VALUES
        ('bnd_1', 'ten_a', 'one', 'src_up', 'generic_production', '{"sub": "job"}', 'wld_a', 'enabled');
    INSERT INTO service_grant VALUES
        ('grt_1', 'ten_a', 'one', 'wld_a', NULL, 'direct', '["read"]', NULL, '{}', 300, NULL,
         'enabled', 'not_required');
    INSERT INTO service_grant_binding VALUES ('grt_1', 'bnd_1', 'ten_a', 'wld_a');
"#;

/// The rows of [`LOCK_SEED`], each with its table, in the finalize
/// transaction's lock order.
const LOCKED: [(&str, &str); 10] = [
    ("tenant", "ten_a"),
    ("audience_tenant_assignment", "ata_1"),
    ("principal", "wld_a"),
    ("principal_binding", "bnd_1"),
    ("resource_server", "rs_1"),
    ("service_grant", "grt_1"),
    ("service_identity", "svc_1"),
    ("trust_keyset", "ks_a"),
    ("trust_keyset_version", "ksv_1"),
    ("trust_source", "src_up"),
];

/// The revisions of the rows of [`LOCKED`], in its order.
async fn revisions(pool: &sqlx::PgPool) -> Vec<i64> {
    let mut revisions = Vec::new();
    for (table, id) in LOCKED {
        let sql = format!("SELECT revision FROM {table} WHERE id = '{id}'");
        let revision: i64 = sqlx::query_scalar(AssertSqlSafe(sql))
            .fetch_one(pool)
            .await
            .unwrap();
        revisions.push(revision);
    }
    revisions
}

/// The SQLSTATE `sql` fails with on `connection`.
async fn failure(connection: &mut PgConnection, sql: String) -> String {
    let error = sqlx::query(AssertSqlSafe(sql.clone()))
        .execute(connection)
        .await
        .expect_err(&sql);
    let code = error.as_database_error().and_then(|err| err.code());
    code.map(|code| code.into_owned()).unwrap_or_default()
}

/// The finalize transaction's privileges (M2 WP6): the exchange role locks
/// the authority's rows `FOR SHARE`, inserts a policy snapshot and reads it
/// back locked. Its lock-only `UPDATE (id)` changes no value: an update of
/// `id`, to itself or not, fails the tables' revision or immutability
/// check (`SK001`), any other column is refused (`42501`), as is a delete,
/// and a lock of a list table, where it holds no `UPDATE`. On
/// `policy_revision`, which has no revision, `SET id = id` is a no-op that
/// succeeds; `invalidated_at` is refused. `FOR UPDATE`, which the grant
/// also allows, only makes writers wait.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_exchange_role_locks_rows_and_writes_snapshots_but_changes_no_value() {
    let mut runtime = RuntimeDb::create().await;
    sqlx::raw_sql(LOCK_SEED)
        .execute(&runtime.pool)
        .await
        .unwrap();
    let exchange = runtime.exchange_url().await;
    let mut connection = PgConnection::connect(&exchange).await.unwrap();

    let mut tx = connection.begin().await.unwrap();
    for (table, id) in LOCKED {
        let sql = format!("SELECT id FROM {table} WHERE id = '{id}' FOR SHARE");
        let locked: Option<String> = sqlx::query_scalar(AssertSqlSafe(sql))
            .fetch_optional(&mut *tx)
            .await
            .unwrap_or_else(|err| panic!("{table}: {err}"));
        assert_eq!(locked.as_deref(), Some(id), "{table}");
    }
    let inserted: String = sqlx::query_scalar(
        "INSERT INTO policy_revision (id, tenant_id, profile, resource_server_id, \
             dependency_revisions, selected_binding_id, grant_id, effective_scopes, \
             effective_constraints, snapshot_digest) \
         VALUES ('pr_1', 'ten_a', 'wif', 'rs_1', '[{\"role\": \"tenant\"}]', 'bnd_1', 'grt_1', \
             '[\"read\"]', '{\"version\": 1, \"authorization\": \"allowlist\"}', sha256('pr_1')) \
         ON CONFLICT (tenant_id, snapshot_digest) WHERE invalidated_at IS NULL DO NOTHING \
         RETURNING id",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(inserted, "pr_1");
    let invalidated: bool = sqlx::query_scalar(
        "SELECT invalidated_at IS NOT NULL FROM policy_revision WHERE id = 'pr_1' FOR SHARE",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(!invalidated);
    tx.commit().await.unwrap();

    let before = revisions(&runtime.pool).await;
    for (table, id) in LOCKED {
        for (sql, code) in [
            (
                format!("UPDATE {table} SET id = id WHERE id = '{id}'"),
                "SK001",
            ),
            (
                format!("UPDATE {table} SET id = 'moved' WHERE id = '{id}'"),
                "SK001",
            ),
            (
                format!("UPDATE {table} SET revision = revision + 1 WHERE id = '{id}'"),
                "42501",
            ),
            (
                format!("UPDATE {table} SET status = 'disabled' WHERE id = '{id}'"),
                "42501",
            ),
            (format!("DELETE FROM {table} WHERE id = '{id}'"), "42501"),
        ] {
            let found = failure(&mut connection, sql.clone()).await;
            assert_eq!(found, code, "{sql}");
        }
    }
    assert_eq!(revisions(&runtime.pool).await, before);
    for sql in [
        "SELECT 1 FROM service_grant_binding FOR SHARE",
        "SELECT 1 FROM service_grant_resource_server FOR SHARE",
        "SELECT 1 FROM service_identity_resource_server FOR SHARE",
        "SELECT 1 FROM egress_allowlist_entry FOR SHARE",
        "SELECT 1 FROM resource_action FOR SHARE",
        "UPDATE policy_revision SET invalidated_at = statement_timestamp()",
        "DELETE FROM policy_revision",
    ] {
        assert_eq!(
            failure(&mut connection, sql.to_owned()).await,
            "42501",
            "{sql}"
        );
    }
    assert_eq!(
        failure(
            &mut connection,
            "UPDATE policy_revision SET id = 'moved'".to_owned()
        )
        .await,
        "SK001"
    );
    let unchanged = sqlx::query("UPDATE policy_revision SET id = id WHERE id = 'pr_1'")
        .execute(&mut connection)
        .await
        .unwrap();
    assert_eq!(unchanged.rows_affected(), 1);
    sqlx::query("SELECT 1 FROM tenant FOR UPDATE")
        .execute(&mut connection)
        .await
        .unwrap();
    let stored: (String, bool) =
        sqlx::query_as("SELECT id, invalidated_at IS NULL FROM policy_revision")
            .fetch_one(&runtime.pool)
            .await
            .unwrap();
    assert_eq!(stored, ("pr_1".to_owned(), true));
    connection.close().await.unwrap();
    runtime.drop().await;
}

/// `migrate` grants the exchange role it is given, without warning of that
/// role's writes when it runs again, and refuses a missing one before it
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
