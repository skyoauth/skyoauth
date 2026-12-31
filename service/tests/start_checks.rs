//! R8's start checks against a real PostgreSQL server
//! (`docs/proposals/runtime-role-split.md`, R8; T10.1 PR 3): `check_schema`,
//! `check_role`, and the grants step of `migrate`, which runs `check_role`
//! on the runtime role before it commits (R2 step 4).
//!
//! One test per refusal class that can be set up here, the warnings and the
//! clean accept (PR 3), and R8's negatives of PR 4: the refusal paths PR 3's
//! tests did not reach (`TRUNCATE`, `TRIGGER` and `REFERENCES` by every
//! route, missing `DELETE` and `UPDATE`, sequences, the routes through a
//! membership without `INHERIT`, column-level `PUBLIC` grants, and the
//! `ROLE ALL` stored settings), each asserting the exact violations.
//! `MAINTAIN` and `pg_maintain` exist from PostgreSQL 17 on: their two
//! tests return at once on an older server, and
//! `maintain_is_asked_only_from_postgresql_17_on` runs its refusal half on
//! 17 or later only (on an older server it shows the check never asks).
//!
//! These tests need `SKYOAUTH_IT_DATABASE_URL` (see `common/mod.rs`), with
//! `CREATEROLE`: each creates and drops its own databases and roles. A role
//! that is not a superuser makes itself a member of a role it created when
//! a test gives that role an object (`ALTER … OWNER` needs `SET ROLE` to
//! the new owner). The three stored-setting tests that commit a setting
//! (for a role, a role in the test's database, or every role in it) also
//! need `SET` on `session_replication_role` (the privilege of the
//! replica-role tests). Six need a superuser, to grant membership in
//! `pg_execute_server_program` and `pg_write_server_files`, `SET` on
//! `session_replication_role` to another role (two tests), to create a
//! `SUPERUSER` role, to store a setting for every role in every database
//! (`ALTER ROLE ALL SET`, in a transaction that is never committed), and
//! (PostgreSQL 17 or later only) to grant
//! `pg_maintain`: without one they print a notice and pass, or fail when
//! `SKYOAUTH_IT_REQUIRE_SUPERUSER` is set (as CI sets it). The notice shows
//! only with nextest's `--no-capture` or `--success-output`.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::{
    process::{Command, Output},
    time::Duration,
};

use common::TestDb;
use skyoauth_service::persistence::{
    self, DatabaseConfig, GrantsStepError, PgPool, RoleCheckError, RoleReport, RoleSubject,
    RoleViolation, RoleWarning, SchemaCheckError, SchemaProblem, apply_runtime_privileges,
    check_role, check_runtime_role, check_schema,
};
use sqlx::{AssertSqlSafe, postgres::PgConnectOptions};

/// A fresh database migrated by the role of `SKYOAUTH_IT_DATABASE_URL` (the
/// owner of every table), and a `NOLOGIN` group role for the runtime role.
async fn migrated_with_runtime_role() -> (TestDb, PgPool, String) {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    let runtime_role = db.create_role("NOLOGIN").await;
    (db, pool, runtime_role)
}

/// As [`migrated_with_runtime_role`], with the grants step applied.
async fn granted() -> (TestDb, PgPool, String) {
    let (db, pool, runtime_role) = migrated_with_runtime_role().await;
    let report = apply_runtime_privileges(&pool, &runtime_role)
        .await
        .unwrap();
    assert_eq!(report, RoleReport::default());
    (db, pool, runtime_role)
}

async fn pool_for(connect: PgConnectOptions) -> PgPool {
    let config = DatabaseConfig::new(connect, None, 2, Duration::from_secs(30)).unwrap();
    persistence::connect(&config).await.unwrap()
}

/// Runs `sql`, fixed test SQL with role names spliced in, on `pool`.
async fn run(pool: &PgPool, sql: &str) {
    sqlx::raw_sql(AssertSqlSafe(sql.to_string()))
        .execute(pool)
        .await
        .unwrap_or_else(|err| panic!("{sql}: {err}"));
}

/// The role check of `subject` on a connection of `pool`.
async fn check(pool: &PgPool, subject: RoleSubject<'_>) -> Result<RoleReport, RoleCheckError> {
    let mut conn = pool.acquire().await.unwrap();
    check_role(&mut conn, subject).await
}

/// The violations of the role check of `role`, which must refuse it.
async fn violations(pool: &PgPool, role: &str) -> Vec<RoleViolation> {
    match check(pool, RoleSubject::Named(role)).await {
        Err(RoleCheckError::Violations(violations)) => violations,
        other => panic!("{role} must be refused: {other:?}"),
    }
}

/// The violations of a grants step that the role check refused.
fn refused(result: Result<RoleReport, GrantsStepError>) -> Vec<RoleViolation> {
    match result {
        Err(GrantsStepError::Refused(violations)) => violations,
        other => panic!("the grants step must be refused by the role check: {other:?}"),
    }
}

/// Set (non-empty) to make the superuser tests fail rather than skip when
/// the role of `SKYOAUTH_IT_DATABASE_URL` is not a superuser, as in
/// `runtime_privileges.rs`.
const REQUIRE_SUPERUSER_VAR: &str = "SKYOAUTH_IT_REQUIRE_SUPERUSER";

/// Whether the role of `SKYOAUTH_IT_DATABASE_URL` is a superuser; when it is
/// not, prints a notice naming `what`, or fails when
/// `SKYOAUTH_IT_REQUIRE_SUPERUSER` is set.
async fn superuser_or_notice(pool: &PgPool, what: &str) -> bool {
    let superuser: bool =
        sqlx::query_scalar("SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = current_user")
            .fetch_one(pool)
            .await
            .unwrap();
    if !superuser {
        let required = std::env::var_os(REQUIRE_SUPERUSER_VAR).is_some_and(|v| !v.is_empty());
        assert!(
            !required,
            "{REQUIRE_SUPERUSER_VAR} is set, but the role of SKYOAUTH_IT_DATABASE_URL is not a \
             superuser and cannot grant {what}"
        );
        eprintln!(
            "NOTICE: the role of SKYOAUTH_IT_DATABASE_URL is not a superuser: {what} was NOT \
             tested (set {REQUIRE_SUPERUSER_VAR} to fail instead)"
        );
    }
    superuser
}

// ---------------------------------------------------------------------------
// The clean accept and the warnings.
// ---------------------------------------------------------------------------

/// After the grants step the runtime role passes the role check by name,
/// with no warning, and so does an inheriting login member of it as
/// `current_user`, whose `session_replication_role` probe is refused; the
/// schema check passes on the login's connection (it has `SELECT` on
/// `_sqlx_migrations`).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_granted_runtime_role_and_its_login_pass_both_checks() {
    let (mut db, pool, runtime_role) = granted().await;
    assert_eq!(
        check(&pool, RoleSubject::Named(&runtime_role))
            .await
            .unwrap(),
        RoleReport::default()
    );
    let (login, connect) = db.create_login_role().await;
    run(&pool, &format!("GRANT {runtime_role} TO {login}")).await;
    let login_pool = pool_for(connect).await;
    assert_eq!(
        check(&login_pool, RoleSubject::CurrentUser).await.unwrap(),
        RoleReport::default()
    );
    let mut conn = login_pool.acquire().await.unwrap();
    check_schema(&mut conn).await.unwrap();
    // The check left nothing behind: the probe's setting was rolled back.
    let setting: String = sqlx::query_scalar("SHOW session_replication_role")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(setting, "origin");
    // In a transaction of the caller, the check runs in a savepoint and
    // leaves the transaction usable.
    let mut tx = login_pool.begin().await.unwrap();
    check_role(&mut tx, RoleSubject::CurrentUser).await.unwrap();
    sqlx::query("SELECT 1").execute(&mut *tx).await.unwrap();
    tx.rollback().await.unwrap();
    drop(conn);
    db.drop([pool, login_pool]).await;
}

/// Another role that can write the tables (the stale grants of a renamed
/// runtime role), and an extra `SELECT` through a membership, are warnings:
/// the grants step succeeds and returns them.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn stale_grants_of_another_role_and_an_extra_select_are_warnings() {
    let (mut db, pool, runtime_role) = migrated_with_runtime_role().await;
    let old = db.create_role("NOLOGIN").await;
    let reader = db.create_role("NOLOGIN").await;
    run(
        &pool,
        &format!(
            "GRANT INSERT, DELETE ON tenant TO {old}; \
             GRANT UPDATE (status) ON principal TO {old}; \
             GRANT SELECT (tenant_id) ON consumed_assertion TO {reader}; \
             GRANT {reader} TO {runtime_role}"
        ),
    )
    .await;
    let report = apply_runtime_privileges(&pool, &runtime_role)
        .await
        .unwrap();
    assert_eq!(
        report.notices,
        [
            RoleWarning::ExtraSelect {
                role: runtime_role.clone(),
                table: "consumed_assertion".into(),
                columns: vec!["tenant_id".into()],
            },
            RoleWarning::OtherWriter {
                grantee: old.clone(),
                table: "principal".into(),
                privileges: vec!["UPDATE".into()],
            },
            RoleWarning::OtherWriter {
                grantee: old.clone(),
                table: "tenant".into(),
                privileges: vec!["DELETE".into(), "INSERT".into()],
            },
        ]
    );
    assert!(
        report.notices[2]
            .to_string()
            .contains(&format!("REVOKE ... FROM {old}, or DROP ROLE {old}")),
        "{}",
        report.notices[2]
    );
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// Refusals through the grants step (the PR 1 known window, now closed).
// ---------------------------------------------------------------------------

/// The table owner is not the migrate role: the migrate role inherits the
/// owner's privileges, and runtime roles that are members of the owner,
/// with and without `INHERIT`, pass R3's refusals (they are no member of
/// the migrate role) but the grants step's role check refuses them as
/// owners.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_grants_step_refuses_a_member_of_the_table_owner_with_or_without_inherit() {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let (owner, owner_connect) = db.create_login_role().await;
    let (migrator, migrator_connect) = db.create_login_role().await;
    let inheriting = db.create_role("NOLOGIN").await;
    let not_inheriting = db.create_role("NOLOGIN NOINHERIT").await;
    run(
        &pool,
        &format!(
            "GRANT CREATE, USAGE ON SCHEMA public TO {owner}; \
             GRANT {owner} TO {migrator}; \
             GRANT {owner} TO {inheriting}; \
             GRANT {owner} TO {not_inheriting}"
        ),
    )
    .await;
    let owner_pool = pool_for(owner_connect).await;
    persistence::migrate(&owner_pool).await.unwrap();
    let migrate_pool = pool_for(migrator_connect).await;
    for runtime_role in [&inheriting, &not_inheriting] {
        check_runtime_role(&migrate_pool, runtime_role)
            .await
            .unwrap();
        let violations = refused(apply_runtime_privileges(&migrate_pool, runtime_role).await);
        let owns = violations
            .iter()
            .find_map(|violation| match violation {
                RoleViolation::OwnsObjects {
                    role,
                    through,
                    objects,
                } if role == runtime_role && through == &owner => Some(objects),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{runtime_role}: {violations:?}"));
        assert!(owns.contains(&"audit_event".to_string()), "{owns:?}");
        assert!(
            owns.contains(&"skyoauth_reject_mutation()".to_string()),
            "{owns:?}"
        );
        // Rolled back: nothing of the grants file was granted. Read from the
        // ACL, since the inheriting member holds the owner's privileges.
        let granted: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM pg_catalog.pg_class AS c, \
             pg_catalog.aclexplode(c.relacl) AS a \
             WHERE c.oid = 'tenant'::regclass AND a.grantee = $1::regrole)",
        )
        .bind(runtime_role)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!granted, "{runtime_role}");
    }
    db.drop([pool, owner_pool, migrate_pool]).await;
}

/// The database owner used as the runtime role is refused, as the owner of
/// the database and (through `pg_database_owner`) of the `public` schema.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_grants_step_refuses_the_database_owner() {
    let (db, pool, runtime_role) = migrated_with_runtime_role().await;
    let database: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&pool)
        .await
        .unwrap();
    // A new owner must be a role the test role can SET ROLE to: the
    // membership lets a role that is not a superuser give the database
    // away (and still drop it), and adds nothing to the runtime role's R.
    run(
        &pool,
        &format!(
            "GRANT {runtime_role} TO CURRENT_USER; \
             ALTER DATABASE {database} OWNER TO {runtime_role}"
        ),
    )
    .await;
    let violations = refused(apply_runtime_privileges(&pool, &runtime_role).await);
    assert!(
        violations.contains(&RoleViolation::OwnsDatabase {
            role: runtime_role.clone(),
            through: runtime_role.clone(),
            database: database.clone(),
        }),
        "{violations:?}"
    );
    assert!(
        violations.contains(&RoleViolation::OwnsObjects {
            role: runtime_role.clone(),
            through: "pg_database_owner".into(),
            objects: vec!["schema public".into()],
        }),
        "{violations:?}"
    );
    db.drop([pool]).await;
}

/// `CREATE` on the schema, through `PUBLIC` and through a stale grant of
/// the runtime role, is refused, naming the grantee to revoke it from.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_grants_step_refuses_create_on_the_schema_through_public_or_a_stale_grant() {
    let (db, pool, runtime_role) = migrated_with_runtime_role().await;
    run(&pool, "GRANT CREATE ON SCHEMA public TO PUBLIC").await;
    let violations = refused(apply_runtime_privileges(&pool, &runtime_role).await);
    assert_eq!(
        violations,
        [RoleViolation::CreateOnSchema {
            role: runtime_role.clone(),
            schema: "public".into(),
            via: vec!["PUBLIC".into()],
        }]
    );
    assert!(
        violations[0]
            .to_string()
            .contains("REVOKE CREATE ON SCHEMA public FROM PUBLIC"),
        "{}",
        violations[0]
    );
    run(
        &pool,
        &format!(
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC; \
             GRANT CREATE ON SCHEMA public TO {runtime_role}"
        ),
    )
    .await;
    let violations = refused(apply_runtime_privileges(&pool, &runtime_role).await);
    assert_eq!(
        violations,
        [RoleViolation::CreateOnSchema {
            role: runtime_role.clone(),
            schema: "public".into(),
            via: vec![runtime_role.clone()],
        }]
    );
    db.drop([pool]).await;
}

/// Membership in `pg_execute_server_program` or `pg_write_server_files`,
/// direct or through another role, is refused. Granting it needs a
/// superuser.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_grants_step_refuses_members_of_the_server_file_and_program_roles() {
    let (mut db, pool, runtime_role) = migrated_with_runtime_role().await;
    if !superuser_or_notice(&pool, "membership in pg_execute_server_program").await {
        db.drop([pool]).await;
        return;
    }
    let middle = db.create_role("NOLOGIN NOINHERIT").await;
    let other = db.create_role("NOLOGIN").await;
    run(
        &pool,
        &format!(
            "GRANT pg_execute_server_program TO {runtime_role}; \
             GRANT pg_write_server_files TO {middle}; \
             GRANT {middle} TO {other}"
        ),
    )
    .await;
    let violations = refused(apply_runtime_privileges(&pool, &runtime_role).await);
    assert_eq!(
        violations,
        [RoleViolation::ServerRole {
            role: runtime_role.clone(),
            server_role: "pg_execute_server_program".into(),
        }]
    );
    let violations = refused(apply_runtime_privileges(&pool, &other).await);
    assert_eq!(
        violations,
        [RoleViolation::ServerRole {
            role: other.clone(),
            server_role: "pg_write_server_files".into(),
        }]
    );
    db.drop([pool]).await;
}

/// A role that may set `session_replication_role` is refused: by name
/// through `has_parameter_privilege`, and as `current_user` also through
/// the probe. Granting `SET` on the parameter needs a superuser.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_role_check_refuses_a_role_that_may_set_session_replication_role() {
    let (mut db, pool, runtime_role) = granted().await;
    if !superuser_or_notice(&pool, "SET on session_replication_role").await {
        db.drop([pool]).await;
        return;
    }
    let (login, connect) = db.create_login_role().await;
    run(
        &pool,
        &format!(
            "GRANT SET ON PARAMETER session_replication_role TO {runtime_role}; \
             GRANT {runtime_role} TO {login}"
        ),
    )
    .await;
    let login_pool = pool_for(connect).await;
    // The checks run in their own task, so that the grant, which is
    // cluster-wide and keeps the role from being dropped, is revoked
    // whether or not they pass.
    let checks = {
        let (pool, login_pool, runtime_role) =
            (pool.clone(), login_pool.clone(), runtime_role.clone());
        tokio::spawn(async move {
            assert_eq!(
                violations(&pool, &runtime_role).await,
                [RoleViolation::SessionReplicationRole {
                    role: runtime_role.clone(),
                    through: runtime_role.clone(),
                }]
            );
            let Err(RoleCheckError::Violations(as_login)) =
                check(&login_pool, RoleSubject::CurrentUser).await
            else {
                panic!("the login must be refused");
            };
            assert_eq!(
                as_login,
                [
                    RoleViolation::SessionReplicationRole {
                        role: login.clone(),
                        through: runtime_role.clone(),
                    },
                    RoleViolation::SessionReplicationRole {
                        role: login.clone(),
                        through: login.clone(),
                    },
                ]
            );
            let refused = refused(apply_runtime_privileges(&pool, &runtime_role).await);
            assert_eq!(refused.len(), 1, "{refused:?}");
        })
    };
    let outcome = checks.await;
    run(
        &pool,
        &format!("REVOKE SET ON PARAMETER session_replication_role FROM {runtime_role}"),
    )
    .await;
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic.into_panic());
    }
    db.drop([pool, login_pool]).await;
}

/// A runtime role that holds privileges in another database of the cluster
/// (here `SELECT` on a table there) is refused, naming that database.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_grants_step_refuses_a_role_with_privileges_in_another_database() {
    let (db, pool, runtime_role) = migrated_with_runtime_role().await;
    let other_db = TestDb::create().await;
    let other_pool = other_db.pool().await;
    run(
        &other_pool,
        &format!("CREATE TABLE elsewhere (id int); GRANT SELECT ON elsewhere TO {runtime_role}"),
    )
    .await;
    let other_name: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&other_pool)
        .await
        .unwrap();
    let violations = refused(apply_runtime_privileges(&pool, &runtime_role).await);
    assert_eq!(
        violations,
        [RoleViolation::OtherDatabase {
            role: runtime_role.clone(),
            through: runtime_role.clone(),
            database: other_name,
        }]
    );
    // The other database goes first: the role cannot be dropped while it
    // holds privileges there.
    other_db.drop([other_pool]).await;
    db.drop([pool]).await;
}

/// A member of a `CREATEROLE` role, which R3 refuses before migrating, is
/// refused by the role check too.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_role_check_refuses_a_member_of_a_createrole_role() {
    let (mut db, pool, runtime_role) = granted().await;
    let creator = db.create_role("NOLOGIN CREATEROLE").await;
    run(&pool, &format!("GRANT {creator} TO {runtime_role}")).await;
    assert_eq!(
        violations(&pool, &runtime_role).await,
        [RoleViolation::CreateRole {
            role: runtime_role.clone(),
            through: creator,
        }]
    );
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// The privilege comparison.
// ---------------------------------------------------------------------------

/// An extra column-only grant, directly and through a membership without
/// `INHERIT` (which `SET ROLE` can use), and a missing grant, are refused.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_role_check_refuses_an_extra_column_grant_and_a_missing_grant() {
    let (mut db, pool, runtime_role) = granted().await;
    run(
        &pool,
        &format!("GRANT UPDATE (id) ON tenant TO {runtime_role}"),
    )
    .await;
    assert_eq!(
        violations(&pool, &runtime_role).await,
        [RoleViolation::Extra {
            role: runtime_role.clone(),
            privilege: "UPDATE".into(),
            table: "tenant".into(),
            columns: vec!["id".into()],
        }]
    );
    let writer = db.create_role("NOLOGIN").await;
    let login = db.create_role("NOLOGIN NOINHERIT").await;
    run(
        &pool,
        &format!(
            "REVOKE UPDATE (id) ON tenant FROM {runtime_role}; \
             GRANT INSERT (sequence) ON audit_chain_head TO {writer}; \
             GRANT {writer} TO {login}"
        ),
    )
    .await;
    assert_eq!(
        violations(&pool, &login).await.first(),
        Some(&RoleViolation::Extra {
            role: login.clone(),
            privilege: "INSERT".into(),
            table: "audit_chain_head".into(),
            columns: vec!["sequence".into()],
        })
    );
    run(
        &pool,
        &format!("REVOKE INSERT ON tenant FROM {runtime_role}"),
    )
    .await;
    let refused = violations(&pool, &runtime_role).await;
    let [
        RoleViolation::Missing {
            privilege, table, ..
        },
    ] = refused.as_slice()
    else {
        panic!("{refused:?}");
    };
    assert_eq!((privilege.as_str(), table.as_str()), ("INSERT", "tenant"));
    db.drop([pool]).await;
}

/// A `PUBLIC` grant of a write privilege is refused as a `PUBLIC` grant,
/// and as the privilege the runtime role gets from it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_role_check_refuses_a_public_grant() {
    let (db, pool, runtime_role) = granted().await;
    run(&pool, "GRANT DELETE ON audit_event TO PUBLIC").await;
    assert_eq!(
        violations(&pool, &runtime_role).await,
        [
            RoleViolation::Extra {
                role: runtime_role.clone(),
                privilege: "DELETE".into(),
                table: "audit_event".into(),
                columns: Vec::new(),
            },
            RoleViolation::PublicGrant {
                privilege: "DELETE".into(),
                table: "audit_event".into(),
                columns: Vec::new(),
            },
        ]
    );
    db.drop([pool]).await;
}

/// The columns of `table` (of the schema), quoted as the role check quotes
/// them, in table order; never empty.
async fn table_columns(pool: &PgPool, table: &str) -> Vec<String> {
    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT format('%I', attname) FROM pg_catalog.pg_attribute \
         WHERE attrelid = to_regclass($1) AND attnum > 0 AND NOT attisdropped \
         ORDER BY attnum",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .unwrap();
    assert!(!columns.is_empty(), "{table} has no columns");
    columns
}

/// A missing `SELECT` (listed for every column of `tenant`) is refused,
/// column by column, in table order.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_role_check_refuses_a_missing_select() {
    let (db, pool, runtime_role) = granted().await;
    run(
        &pool,
        &format!("REVOKE SELECT ON tenant FROM {runtime_role}"),
    )
    .await;
    let columns = table_columns(&pool, "tenant").await;
    assert_eq!(
        violations(&pool, &runtime_role).await,
        [RoleViolation::Missing {
            role: runtime_role.clone(),
            privilege: "SELECT".into(),
            table: "tenant".into(),
            columns,
        }]
    );
    db.drop([pool]).await;
}

/// A column-level `PUBLIC` grant of a write privilege is refused as a
/// `PUBLIC` grant on those columns, and as the extra privilege the runtime
/// role gets from it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_role_check_refuses_a_column_level_public_grant() {
    let (db, pool, runtime_role) = granted().await;
    run(
        &pool,
        "GRANT INSERT (sequence) ON audit_chain_head TO PUBLIC",
    )
    .await;
    let refused = violations(&pool, &runtime_role).await;
    assert_eq!(
        refused,
        [
            RoleViolation::Extra {
                role: runtime_role.clone(),
                privilege: "INSERT".into(),
                table: "audit_chain_head".into(),
                columns: vec!["sequence".into()],
            },
            RoleViolation::PublicGrant {
                privilege: "INSERT".into(),
                table: "audit_chain_head".into(),
                columns: vec!["sequence".into()],
            },
        ]
    );
    assert!(
        refused[1]
            .to_string()
            .starts_with("PUBLIC holds INSERT on audit_chain_head.sequence, "),
        "{}",
        refused[1]
    );
    db.drop([pool]).await;
}

/// A superuser is refused as one, and its privileges are not compared; a
/// member of a superuser is refused through it. Creating a superuser needs
/// a superuser.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_role_check_refuses_a_superuser_and_a_member_of_one() {
    let (mut db, pool, runtime_role) = granted().await;
    if !superuser_or_notice(&pool, "a SUPERUSER role").await {
        db.drop([pool]).await;
        return;
    }
    let superuser = db.create_role("NOLOGIN SUPERUSER").await;
    assert_eq!(
        violations(&pool, &superuser).await,
        [RoleViolation::Superuser {
            role: superuser.clone(),
            through: superuser.clone(),
        }]
    );
    run(&pool, &format!("GRANT {superuser} TO {runtime_role}")).await;
    let refused = violations(&pool, &runtime_role).await;
    assert!(
        refused.contains(&RoleViolation::Superuser {
            role: runtime_role.clone(),
            through: superuser.clone(),
        }),
        "{refused:?}"
    );
    db.drop([pool]).await;
}

/// The server version of `pool`'s server (`server_version_num`).
async fn server_version_num(pool: &PgPool) -> i32 {
    sqlx::query_scalar("SELECT current_setting('server_version_num')::int4")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// `MAINTAIN` (PostgreSQL 17 or later), granted to the runtime role or to
/// `PUBLIC`, is refused. Before 17 the privilege does not exist and the
/// test returns at once.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_role_check_refuses_maintain_from_postgresql_17_on() {
    let (db, pool, runtime_role) = granted().await;
    if server_version_num(&pool).await < 170_000 {
        db.drop([pool]).await;
        return;
    }
    run(
        &pool,
        &format!("GRANT MAINTAIN ON tenant TO {runtime_role}"),
    )
    .await;
    assert_eq!(
        violations(&pool, &runtime_role).await,
        [RoleViolation::Extra {
            role: runtime_role.clone(),
            privilege: "MAINTAIN".into(),
            table: "tenant".into(),
            columns: Vec::new(),
        }]
    );
    run(
        &pool,
        &format!(
            "REVOKE MAINTAIN ON tenant FROM {runtime_role}; \
             GRANT MAINTAIN ON audit_event TO PUBLIC"
        ),
    )
    .await;
    assert_eq!(
        violations(&pool, &runtime_role).await,
        [
            RoleViolation::Extra {
                role: runtime_role.clone(),
                privilege: "MAINTAIN".into(),
                table: "audit_event".into(),
                columns: Vec::new(),
            },
            RoleViolation::PublicGrant {
                privilege: "MAINTAIN".into(),
                table: "audit_event".into(),
                columns: Vec::new(),
            },
        ]
    );
    db.drop([pool]).await;
}

/// Membership in `pg_maintain` (PostgreSQL 17 or later) is refused.
/// Before 17 the role does not exist and the test returns at once;
/// granting it needs a superuser.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_role_check_refuses_a_member_of_pg_maintain_from_postgresql_17_on() {
    let (db, pool, runtime_role) = granted().await;
    if server_version_num(&pool).await < 170_000
        || !superuser_or_notice(&pool, "membership in pg_maintain").await
    {
        db.drop([pool]).await;
        return;
    }
    run(&pool, &format!("GRANT pg_maintain TO {runtime_role}")).await;
    let refused = violations(&pool, &runtime_role).await;
    assert!(
        refused.contains(&RoleViolation::ServerRole {
            role: runtime_role.clone(),
            server_role: "pg_maintain".into(),
        }),
        "{refused:?}"
    );
    assert!(
        refused.contains(&RoleViolation::Extra {
            role: runtime_role.clone(),
            privilege: "MAINTAIN".into(),
            table: "tenant".into(),
            columns: Vec::new(),
        }),
        "{refused:?}"
    );
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// The login, the schema, replica mode, types and the database's CREATE.
// ---------------------------------------------------------------------------

/// A login whose sessions start as the runtime role (`ALTER ROLE login SET
/// role`) is checked as the login, which `SET ROLE NONE` returns to: its
/// `CREATEROLE` is refused, while the grants are found on the runtime role
/// the queries run as (the login does not inherit them).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_login_whose_session_starts_as_the_runtime_role_is_checked_as_the_login() {
    let (mut db, pool, runtime_role) = granted().await;
    let (login, connect) = db.create_login_role().await;
    run(
        &pool,
        &format!(
            "ALTER ROLE {login} NOINHERIT CREATEROLE; \
             GRANT {runtime_role} TO {login}; \
             ALTER ROLE {login} SET role = '{runtime_role}'"
        ),
    )
    .await;
    let login_pool = pool_for(connect).await;
    let users: (String, String) = sqlx::query_as("SELECT session_user::text, current_user::text")
        .fetch_one(&login_pool)
        .await
        .unwrap();
    assert_eq!(users, (login.clone(), runtime_role.clone()));
    assert_eq!(
        match check(&login_pool, RoleSubject::CurrentUser).await {
            Err(RoleCheckError::Violations(violations)) => violations,
            other => panic!("the login must be refused: {other:?}"),
        },
        [RoleViolation::CreateRole {
            role: login.clone(),
            through: login.clone(),
        }]
    );
    db.drop([pool, login_pool]).await;
}

/// An empty schema first in the login's `search_path` (one named after
/// the login, `$user`) is the schema both checks look at: the role check
/// refuses the tables of the grants file it lacks, and the schema check
/// reports every migration as not applied, instead of comparing nothing
/// and reading `public`'s `_sqlx_migrations`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_empty_schema_first_in_the_search_path_is_refused_by_both_checks() {
    let (mut db, pool, runtime_role) = granted().await;
    let (login, connect) = db.create_login_role().await;
    run(
        &pool,
        &format!(
            "GRANT {runtime_role} TO {login}; \
             CREATE SCHEMA {login}; \
             GRANT USAGE ON SCHEMA {login} TO {login}"
        ),
    )
    .await;
    let login_pool = pool_for(connect).await;
    let schema: Option<String> = sqlx::query_scalar("SELECT current_schema()::text")
        .fetch_one(&login_pool)
        .await
        .unwrap();
    assert_eq!(schema.as_deref(), Some(login.as_str()));
    let refused = match check(&login_pool, RoleSubject::CurrentUser).await {
        Err(RoleCheckError::Violations(violations)) => violations,
        other => panic!("the login must be refused: {other:?}"),
    };
    let [RoleViolation::TablesMissing { schema, tables }] = refused.as_slice() else {
        panic!("{refused:?}");
    };
    assert_eq!(schema, &login);
    for table in ["_sqlx_migrations", "audit_event", "tenant"] {
        assert!(tables.contains(&table.to_string()), "{tables:?}");
    }
    assert!(
        refused[0].to_string().starts_with(&format!(
            "schema {login}, the checked schema, has no table _sqlx_migrations, "
        )),
        "{}",
        refused[0]
    );
    let mut conn = login_pool.acquire().await.unwrap();
    let Err(SchemaCheckError::Mismatch(problems)) = check_schema(&mut conn).await else {
        panic!("the schema check must not read another schema's _sqlx_migrations");
    };
    assert!(
        problems
            .iter()
            .all(|problem| matches!(problem, SchemaProblem::NotApplied(_))),
        "{problems:?}"
    );
    assert_eq!(problems.len(), persistence::MIGRATOR.iter().count());
    drop(conn);
    db.drop([pool, login_pool]).await;
}

/// A role that does not exist is refused by name as `NotFound`, and with
/// nothing else: no other row of the check has a role to report.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_role_check_refuses_a_role_that_does_not_exist() {
    let (db, pool, _) = granted().await;
    // Roles are cluster-wide; `TestDb` names its roles `<database>_role<n>`,
    // so this name is no role of any test.
    let absent = format!("{}_absent", database_name(&pool).await);
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = $1)")
            .bind(&absent)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!exists, "{absent} exists");
    let found = violations(&pool, &absent).await;
    assert_eq!(
        found,
        [RoleViolation::NotFound {
            role: absent.clone()
        }]
    );
    assert_eq!(
        found[0].to_string(),
        format!("role {absent} does not exist; create it first")
    );
    db.drop([pool]).await;
}

/// A login with `USAGE` on no schema of its `search_path` has no
/// `current_schema()`: the role check refuses it as `NoSchema`, and with
/// nothing else (it compares no table). The test revokes `USAGE` on the
/// schema the migrations use from `PUBLIC` and from the runtime role (the
/// grants step grants it when the migrate role holds the grant option), in
/// the test's own database, dropped with it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_login_with_usage_on_no_schema_is_refused_as_no_schema() {
    let (mut db, pool, runtime_role) = granted().await;
    let rt = runtime_role.as_str();
    let schema: String = sqlx::query_scalar("SELECT current_schema()::text")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (login, connect) = db.create_login_role().await;
    run(
        &pool,
        &format!(
            "GRANT {rt} TO {login}; \
             REVOKE USAGE ON SCHEMA {schema} FROM PUBLIC, {rt}"
        ),
    )
    .await;
    let login_pool = pool_for(connect).await;
    let selected: Option<String> = sqlx::query_scalar("SELECT current_schema()::text")
        .fetch_one(&login_pool)
        .await
        .unwrap();
    assert_eq!(selected, None, "{login} still selects a schema");
    let found = match check(&login_pool, RoleSubject::CurrentUser).await {
        Err(RoleCheckError::Violations(violations)) => violations,
        other => panic!("the login must be refused: {other:?}"),
    };
    assert_eq!(
        found,
        [RoleViolation::NoSchema {
            role: login.clone()
        }]
    );
    assert_eq!(
        found[0].to_string(),
        format!(
            "no schema is selected for role {login}: it has USAGE on no schema of its \
             search_path; grant it USAGE on the application schema"
        )
    );
    db.drop([pool, login_pool]).await;
}

/// A session that a stored setting puts in replica mode is refused, though
/// the login may not set the parameter itself: as `current_user` through
/// the session's value, and by name through the setting of the role in the
/// database or of the database. Storing the setting needs `SET` on the
/// parameter (the replica-role tests' privilege) or a superuser.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_role_check_refuses_a_stored_replica_session_replication_role() {
    let (mut db, pool, runtime_role) = granted().await;
    let (login, connect) = db.create_login_role().await;
    let database: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&pool)
        .await
        .unwrap();
    run(
        &pool,
        &format!(
            "GRANT {runtime_role} TO {login}; \
             ALTER ROLE {login} SET session_replication_role = replica"
        ),
    )
    .await;
    let login_pool = pool_for(connect).await;
    let refused = match check(&login_pool, RoleSubject::CurrentUser).await {
        Err(RoleCheckError::Violations(violations)) => violations,
        other => panic!("the login must be refused: {other:?}"),
    };
    assert_eq!(
        refused,
        [RoleViolation::ReplicationRoleSetting {
            role: login.clone(),
            value: "replica".into(),
            source: None,
        }]
    );
    login_pool.close().await;
    run(
        &pool,
        &format!(
            "ALTER ROLE {runtime_role} IN DATABASE {database} \
             SET session_replication_role = replica"
        ),
    )
    .await;
    let refused = violations(&pool, &runtime_role).await;
    assert_eq!(
        refused,
        [RoleViolation::ReplicationRoleSetting {
            role: runtime_role.clone(),
            value: "replica".into(),
            source: Some(format!("ROLE {runtime_role} IN DATABASE {database}")),
        }]
    );
    assert!(
        refused[0].to_string().contains(&format!(
            "(ALTER ROLE {runtime_role} IN DATABASE {database} RESET \
             session_replication_role)"
        )),
        "{}",
        refused[0]
    );
    run(
        &pool,
        &format!(
            "ALTER ROLE {runtime_role} IN DATABASE {database} \
             RESET session_replication_role; \
             ALTER DATABASE {database} SET session_replication_role = local"
        ),
    )
    .await;
    assert_eq!(
        violations(&pool, &runtime_role).await,
        [RoleViolation::ReplicationRoleSetting {
            role: runtime_role.clone(),
            value: "local".into(),
            source: Some(format!("DATABASE {database}")),
        }]
    );
    run(
        &pool,
        &format!("ALTER DATABASE {database} SET session_replication_role = origin"),
    )
    .await;
    check(&pool, RoleSubject::Named(&runtime_role))
        .await
        .unwrap();
    db.drop([pool, login_pool]).await;
}

/// A type of the schema (here the domain `skyoauth_scope_list`, whose
/// owner can drop it with every column that uses it) counts as an owned
/// object: the grants step refuses a migrate role that does not own it,
/// and the role check refuses a member of its owner.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_owned_domain_is_refused_by_the_grants_step_and_the_role_check() {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let runtime_role = db.create_role("NOLOGIN").await;
    let owner = db.create_role("NOLOGIN").await;
    let (migrator, connect) = db.create_login_role().await;
    run(
        &pool,
        &format!("GRANT CREATE, USAGE ON SCHEMA public TO {migrator}"),
    )
    .await;
    let migrate_pool = pool_for(connect).await;
    persistence::migrate(&migrate_pool).await.unwrap();
    apply_runtime_privileges(&migrate_pool, &runtime_role)
        .await
        .unwrap();
    // The migrate role gives the domain away (the new owner needs CREATE on
    // the schema then), and keeps neither the membership nor the CREATE.
    run(
        &pool,
        &format!(
            "GRANT {owner} TO {migrator}; \
             GRANT CREATE ON SCHEMA public TO {owner}"
        ),
    )
    .await;
    run(
        &migrate_pool,
        &format!("ALTER DOMAIN skyoauth_scope_list OWNER TO {owner}"),
    )
    .await;
    run(
        &pool,
        &format!(
            "REVOKE CREATE ON SCHEMA public FROM {owner}; \
             REVOKE {owner} FROM {migrator}; \
             GRANT {owner} TO {runtime_role}"
        ),
    )
    .await;
    let err = apply_runtime_privileges(&migrate_pool, &runtime_role)
        .await
        .expect_err("a migrate role that does not own the domain must be refused");
    let code = err
        .database_error()
        .and_then(|err| err.as_database_error())
        .and_then(|err| err.code())
        .map(|code| code.into_owned());
    assert_eq!(code.as_deref(), Some("P0001"), "{err}");
    assert!(
        err.to_string().contains(
            "does not own (and has no privileges of the owner of) type skyoauth_scope_list \
             in schema public"
        ),
        "{err}"
    );
    assert_eq!(
        violations(&pool, &runtime_role).await,
        [RoleViolation::OwnsObjects {
            role: runtime_role.clone(),
            through: owner.clone(),
            objects: vec!["type skyoauth_scope_list".into()],
        }]
    );
    db.drop([pool, migrate_pool]).await;
}

/// `CREATE` on the current database, granted to the runtime role or to
/// `PUBLIC`, is refused, naming the grantee; `CONNECT` and `TEMPORARY`,
/// which `PUBLIC` holds by default, are not.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_role_check_refuses_create_on_the_database_but_not_connect_or_temporary() {
    let (db, pool, runtime_role) = granted().await;
    let database: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&pool)
        .await
        .unwrap();
    run(
        &pool,
        &format!("GRANT CONNECT, TEMPORARY ON DATABASE {database} TO {runtime_role}"),
    )
    .await;
    check(&pool, RoleSubject::Named(&runtime_role))
        .await
        .unwrap();
    run(
        &pool,
        &format!("GRANT CREATE ON DATABASE {database} TO {runtime_role}"),
    )
    .await;
    let refused = violations(&pool, &runtime_role).await;
    assert_eq!(
        refused,
        [RoleViolation::CreateOnDatabase {
            role: runtime_role.clone(),
            database: database.clone(),
            via: vec![runtime_role.clone()],
        }]
    );
    assert!(
        refused[0].to_string().contains(&format!(
            "(REVOKE CREATE ON DATABASE {database} FROM {runtime_role})"
        )),
        "{}",
        refused[0]
    );
    run(
        &pool,
        &format!(
            "REVOKE CREATE ON DATABASE {database} FROM {runtime_role}; \
             GRANT CREATE ON DATABASE {database} TO PUBLIC"
        ),
    )
    .await;
    assert_eq!(
        violations(&pool, &runtime_role).await,
        [RoleViolation::CreateOnDatabase {
            role: runtime_role.clone(),
            database: database.clone(),
            via: vec!["PUBLIC".into()],
        }]
    );
    db.drop([pool]).await;
}

/// `CREATE` on the database held through a membership without `INHERIT`
/// (which `SET ROLE` can use) is refused, naming the member role it is
/// granted to.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_role_check_refuses_create_on_the_database_through_a_membership() {
    let (mut db, pool, runtime_role) = granted().await;
    let creator = db.create_role("NOLOGIN").await;
    let database: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&pool)
        .await
        .unwrap();
    run(
        &pool,
        &format!(
            "ALTER ROLE {runtime_role} NOINHERIT; \
             GRANT CREATE ON DATABASE {database} TO {creator}; \
             GRANT {creator} TO {runtime_role}"
        ),
    )
    .await;
    assert_eq!(
        violations(&pool, &runtime_role).await,
        [RoleViolation::CreateOnDatabase {
            role: runtime_role.clone(),
            database,
            via: vec![creator],
        }]
    );
    db.drop([pool]).await;
}

/// A privilege on another database of the cluster, `CONNECT` or `CREATE`
/// (kept in that database's ACL, not in `pg_shdepend` rows of it), is
/// refused, naming that database.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_role_check_refuses_a_privilege_on_another_database() {
    let (db, pool, runtime_role) = granted().await;
    let other_db = TestDb::create().await;
    let other_pool = other_db.pool().await;
    let other_name: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&other_pool)
        .await
        .unwrap();
    let refusal = [RoleViolation::OtherDatabase {
        role: runtime_role.clone(),
        through: runtime_role.clone(),
        database: other_name.clone(),
    }];
    for privilege in ["CONNECT", "CREATE"] {
        run(
            &pool,
            &format!("GRANT {privilege} ON DATABASE {other_name} TO {runtime_role}"),
        )
        .await;
        assert_eq!(
            violations(&pool, &runtime_role).await,
            refusal,
            "{privilege}"
        );
        run(
            &pool,
            &format!("REVOKE {privilege} ON DATABASE {other_name} FROM {runtime_role}"),
        )
        .await;
    }
    check(&pool, RoleSubject::Named(&runtime_role))
        .await
        .unwrap();
    other_db.drop([other_pool]).await;
    db.drop([pool]).await;
}

/// A stored setting of the role for every database is refused by name,
/// whatever the case of its value: `'REPLICA'` is refused as stored, and
/// `'ORIGIN'` is accepted.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_role_wide_stored_replica_setting_is_refused_whatever_its_case() {
    let (db, pool, runtime_role) = granted().await;
    run(
        &pool,
        &format!("ALTER ROLE {runtime_role} SET session_replication_role = 'REPLICA'"),
    )
    .await;
    assert_eq!(
        violations(&pool, &runtime_role).await,
        [RoleViolation::ReplicationRoleSetting {
            role: runtime_role.clone(),
            value: "REPLICA".into(),
            source: Some(format!("ROLE {runtime_role}")),
        }]
    );
    run(
        &pool,
        &format!("ALTER ROLE {runtime_role} SET session_replication_role = 'ORIGIN'"),
    )
    .await;
    check(&pool, RoleSubject::Named(&runtime_role))
        .await
        .unwrap();
    db.drop([pool]).await;
}

/// An enum, a range and a standalone composite type of the schema count as
/// owned objects; the range's multirange type and the array types do not
/// (and the range's constructor functions belong to the bootstrap
/// superuser).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn owned_enum_range_and_composite_types_are_refused() {
    let (mut db, pool, runtime_role) = granted().await;
    let owner = db.create_role("NOLOGIN").await;
    // The owner creates the types (it needs CREATE on the schema for that
    // only), and the runtime role becomes a member of it.
    run(
        &pool,
        &format!(
            "GRANT {owner} TO CURRENT_USER; \
             GRANT CREATE ON SCHEMA public TO {owner}; \
             SET ROLE {owner}; \
             CREATE TYPE check_enum AS ENUM ('a'); \
             CREATE TYPE check_range AS RANGE (subtype = int4); \
             CREATE TYPE check_composite AS (a int4); \
             RESET ROLE; \
             REVOKE CREATE ON SCHEMA public FROM {owner}; \
             GRANT {owner} TO {runtime_role}"
        ),
    )
    .await;
    let refused = violations(&pool, &runtime_role).await;
    let [
        RoleViolation::OwnsObjects {
            role,
            through,
            objects,
        },
    ] = refused.as_slice()
    else {
        panic!("{refused:?}");
    };
    assert_eq!((role, through), (&runtime_role, &owner));
    assert_eq!(
        objects,
        &[
            "type check_composite",
            "type check_enum",
            "type check_range"
        ]
    );
    db.drop([pool]).await;
}

/// The probe of a login whose session starts as the runtime role runs as
/// that role, and its refusal names the login with the role it ran as.
/// The login does not inherit, so only the runtime role may set the
/// parameter. Granting `SET` on it to another role needs a superuser.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_probe_refusal_names_the_login_and_the_role_it_ran_as() {
    let (mut db, pool, runtime_role) = granted().await;
    if !superuser_or_notice(&pool, "SET on session_replication_role").await {
        db.drop([pool]).await;
        return;
    }
    let (login, connect) = db.create_login_role().await;
    run(
        &pool,
        &format!(
            "ALTER ROLE {login} NOINHERIT; \
             GRANT {runtime_role} TO {login}; \
             ALTER ROLE {login} SET role = '{runtime_role}'; \
             GRANT SET ON PARAMETER session_replication_role TO {runtime_role}"
        ),
    )
    .await;
    let login_pool = pool_for(connect).await;
    // As in the test above, the cluster-wide grant is revoked whether or
    // not the check passes.
    let checks = {
        let (login_pool, login, runtime_role) =
            (login_pool.clone(), login.clone(), runtime_role.clone());
        tokio::spawn(async move {
            let Err(RoleCheckError::Violations(refused)) =
                check(&login_pool, RoleSubject::CurrentUser).await
            else {
                panic!("the login must be refused");
            };
            assert_eq!(
                refused,
                [RoleViolation::SessionReplicationRole {
                    role: login,
                    through: runtime_role,
                }]
            );
        })
    };
    let outcome = checks.await;
    run(
        &pool,
        &format!("REVOKE SET ON PARAMETER session_replication_role FROM {runtime_role}"),
    )
    .await;
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic.into_panic());
    }
    db.drop([pool, login_pool]).await;
}

// ---------------------------------------------------------------------------
// R8's negatives (PR 4 of the proposal): the refusal paths that PR 3's tests
// did not reach, each with the exact violations.
// ---------------------------------------------------------------------------

/// [`RoleViolation::Extra`]: on the table when `columns` is empty.
fn extra(role: &str, privilege: &str, table: &str, columns: &[&str]) -> RoleViolation {
    RoleViolation::Extra {
        role: role.into(),
        privilege: privilege.into(),
        table: table.into(),
        columns: columns.iter().map(ToString::to_string).collect(),
    }
}

/// [`RoleViolation::Missing`]: on the table when `columns` is empty.
fn missing(role: &str, privilege: &str, table: &str, columns: &[&str]) -> RoleViolation {
    RoleViolation::Missing {
        role: role.into(),
        privilege: privilege.into(),
        table: table.into(),
        columns: columns.iter().map(ToString::to_string).collect(),
    }
}

/// [`RoleViolation::PublicGrant`]: on the table when `columns` is empty.
fn public_grant(privilege: &str, table: &str, columns: &[&str]) -> RoleViolation {
    RoleViolation::PublicGrant {
        privilege: privilege.into(),
        table: table.into(),
        columns: columns.iter().map(ToString::to_string).collect(),
    }
}

/// A new `NOLOGIN` role that `runtime_role` becomes a member of without
/// `INHERIT`: what the member holds is not the runtime role's own privilege
/// (`has_*_privilege` of the runtime role does not count it), but `SET ROLE`
/// reaches it, so the role check must look at every role in _R_ to see it.
/// The runtime role's own grants are unchanged. The membership is asserted
/// to be one `SET ROLE` reaches and whose privileges are not inherited
/// (`pg_has_role` `MEMBER` but not `USAGE`, on every version), and from
/// PostgreSQL 16 on to be granted with `INHERIT FALSE` (`pg_auth_members`).
async fn non_inheriting_member(db: &mut TestDb, pool: &PgPool, runtime_role: &str) -> String {
    let member = db.create_role("NOLOGIN").await;
    // From PostgreSQL 16 on a membership keeps the INHERIT of the member at
    // the time of the grant; on 15 it follows the attribute.
    run(
        pool,
        &format!(
            "ALTER ROLE {runtime_role} NOINHERIT; \
             GRANT {member} TO {runtime_role}"
        ),
    )
    .await;
    let (reaches, inherits): (bool, bool) = sqlx::query_as(
        "SELECT pg_catalog.pg_has_role($1, $2, 'MEMBER'), \
                pg_catalog.pg_has_role($1, $2, 'USAGE')",
    )
    .bind(runtime_role)
    .bind(&member)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        (reaches, inherits),
        (true, false),
        "{runtime_role} must be a member of {member} without inheriting its privileges"
    );
    if server_version_num(pool).await >= 160_000 {
        let inherit_option: bool = sqlx::query_scalar(
            "SELECT m.inherit_option FROM pg_catalog.pg_auth_members AS m \
             WHERE m.roleid = to_regrole($2) AND m.member = to_regrole($1)",
        )
        .bind(runtime_role)
        .bind(&member)
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(
            !inherit_option,
            "{runtime_role}'s membership in {member} is granted WITH INHERIT TRUE"
        );
    }
    member
}

/// The name of the database `pool` connects to.
async fn database_name(pool: &PgPool) -> String {
    sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// `TRUNCATE`, `TRIGGER` and `REFERENCES`, which the grants file gives no
/// table, are refused on tables it gives other privileges to and on one it
/// gives nothing: granted to the runtime role (`REFERENCES` also on one
/// column only, which `has_table_privilege` does not see), to `PUBLIC`
/// (refused also as a `PUBLIC` grant), and to a role the runtime role is a
/// member of without `INHERIT`. The grants step revokes the first two
/// routes, and is refused, rolled back, for the third, which it cannot
/// revoke.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn truncate_trigger_and_references_are_refused_by_every_route() {
    let (mut db, pool, runtime_role) = granted().await;
    let rt = runtime_role.as_str();
    run(
        &pool,
        &format!(
            "GRANT TRUNCATE ON tenant TO {rt}; \
             GRANT TRIGGER ON service_grant TO {rt}; \
             GRANT REFERENCES ON schema_info TO {rt}; \
             GRANT REFERENCES (id) ON audit_event TO {rt}"
        ),
    )
    .await;
    let found = violations(&pool, rt).await;
    assert_eq!(
        found,
        [
            extra(rt, "REFERENCES", "audit_event", &[]),
            extra(rt, "REFERENCES", "schema_info", &[]),
            extra(rt, "TRIGGER", "service_grant", &[]),
            extra(rt, "TRUNCATE", "tenant", &[]),
        ]
    );
    assert_eq!(
        found[3].to_string(),
        format!(
            "role {rt} has TRUNCATE on tenant (directly, through PUBLIC or through a role it \
             is a member of), which the grants file does not list; revoke it"
        )
    );
    assert_eq!(
        apply_runtime_privileges(&pool, rt).await.unwrap(),
        RoleReport::default()
    );

    run(
        &pool,
        "GRANT TRUNCATE ON audit_event TO PUBLIC; \
         GRANT TRIGGER ON tenant TO PUBLIC; \
         GRANT REFERENCES ON service_grant_binding TO PUBLIC",
    )
    .await;
    let found = violations(&pool, rt).await;
    assert_eq!(
        found,
        [
            extra(rt, "REFERENCES", "service_grant_binding", &[]),
            extra(rt, "TRIGGER", "tenant", &[]),
            extra(rt, "TRUNCATE", "audit_event", &[]),
            public_grant("REFERENCES", "service_grant_binding", &[]),
            public_grant("TRIGGER", "tenant", &[]),
            public_grant("TRUNCATE", "audit_event", &[]),
        ]
    );
    assert_eq!(
        found[5].to_string(),
        "PUBLIC holds TRUNCATE on audit_event, so every role can use it; revoke it (REVOKE \
         TRUNCATE ON audit_event FROM PUBLIC)"
    );
    assert_eq!(
        apply_runtime_privileges(&pool, rt).await.unwrap(),
        RoleReport::default()
    );

    let member = non_inheriting_member(&mut db, &pool, rt).await;
    run(
        &pool,
        &format!(
            "GRANT TRUNCATE ON trust_source TO {member}; \
             GRANT TRIGGER ON consumed_assertion TO {member}; \
             GRANT REFERENCES (tenant_id) ON principal TO {member}"
        ),
    )
    .await;
    let through_member = [
        extra(rt, "REFERENCES", "principal", &[]),
        extra(rt, "TRIGGER", "consumed_assertion", &[]),
        extra(rt, "TRUNCATE", "trust_source", &[]),
    ];
    assert_eq!(violations(&pool, rt).await, through_member);
    assert_eq!(
        refused(apply_runtime_privileges(&pool, rt).await),
        through_member
    );
    db.drop([pool]).await;
}

/// `DELETE` on tables whose entry does not list it, held through a
/// membership without `INHERIT`, is refused like any extra table-level
/// privilege, and the grants step, which cannot revoke it, is refused. A
/// `DELETE` the grants file lists, held by that member role only, is still
/// missing: the runtime role itself must hold it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_delete_held_through_a_membership_is_refused() {
    let (mut db, pool, runtime_role) = granted().await;
    let rt = runtime_role.as_str();
    let member = non_inheriting_member(&mut db, &pool, rt).await;
    run(
        &pool,
        &format!(
            "GRANT DELETE ON audit_event, tenant TO {member}; \
             REVOKE DELETE ON service_grant FROM {rt}; \
             GRANT DELETE ON service_grant TO {member}"
        ),
    )
    .await;
    let found = violations(&pool, rt).await;
    assert_eq!(
        found,
        [
            extra(rt, "DELETE", "audit_event", &[]),
            extra(rt, "DELETE", "tenant", &[]),
            missing(rt, "DELETE", "service_grant", &[]),
        ]
    );
    // The grants step grants the listed DELETE again; the member's stay.
    assert_eq!(
        refused(apply_runtime_privileges(&pool, rt).await),
        found[..2]
    );
    db.drop([pool]).await;
}

/// A `DELETE` missing on each table whose entry lists it, an `UPDATE`
/// missing on listed columns, and a missing `INSERT`, are refused, each with
/// its table and columns in table order and the step that restores it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_missing_delete_update_or_insert_is_refused_with_its_columns() {
    let (db, pool, runtime_role) = granted().await;
    let rt = runtime_role.as_str();
    // The tables the grants file gives DELETE (its unit tests pin the set).
    let deletable = [
        "resource_server_checker_tenant",
        "service_grant",
        "service_grant_binding",
        "service_grant_resource_server",
        "service_identity_resource_server",
    ];
    run(
        &pool,
        &format!("REVOKE DELETE ON {} FROM {rt}", deletable.join(", ")),
    )
    .await;
    let found = violations(&pool, rt).await;
    let expected: Vec<RoleViolation> = deletable
        .iter()
        .map(|table| missing(rt, "DELETE", table, &[]))
        .collect();
    assert_eq!(found, expected);
    assert_eq!(
        found[0].to_string(),
        format!(
            "role {rt} lacks DELETE on resource_server_checker_tenant, which the grants file \
             lists; rerun `skyoauth-service migrate`"
        )
    );
    apply_runtime_privileges(&pool, rt).await.unwrap();

    run(
        &pool,
        &format!("REVOKE UPDATE (revision, name) ON tenant FROM {rt}"),
    )
    .await;
    let found = violations(&pool, rt).await;
    assert_eq!(
        found,
        [missing(rt, "UPDATE", "tenant", &["name", "revision"])]
    );
    assert_eq!(
        found[0].to_string(),
        format!(
            "role {rt} lacks UPDATE on tenant.name, tenant.revision, which the grants file \
             lists; rerun `skyoauth-service migrate`"
        )
    );
    apply_runtime_privileges(&pool, rt).await.unwrap();

    run(&pool, &format!("REVOKE INSERT ON principal FROM {rt}")).await;
    let columns = table_columns(&pool, "principal").await;
    let columns: Vec<&str> = columns.iter().map(String::as_str).collect();
    assert_eq!(
        violations(&pool, rt).await,
        [missing(rt, "INSERT", "principal", &columns)]
    );
    db.drop([pool]).await;
}

/// The migrations create no sequence; a sequence of the schema (here one the
/// table owner creates) is refused with every privilege on it the runtime
/// role can reach: `USAGE`, `SELECT` and `UPDATE`, each alone, granted to
/// the runtime role, to `PUBLIC`, and to a role it is a member of without
/// `INHERIT`, which the grants step cannot revoke. A sequence the runtime
/// role owns is refused as an owned object too.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn sequence_privileges_and_ownership_are_refused() {
    let (mut db, pool, runtime_role) = granted().await;
    let rt = runtime_role.as_str();
    run(&pool, "CREATE SEQUENCE check_sequence").await;
    // An unprivileged sequence passes.
    check(&pool, RoleSubject::Named(rt)).await.unwrap();
    let on_sequence = |privileges: &[&str]| RoleViolation::SequencePrivilege {
        role: rt.into(),
        sequence: "check_sequence".into(),
        privileges: privileges.iter().map(ToString::to_string).collect(),
    };
    for privilege in ["USAGE", "SELECT", "UPDATE"] {
        for grantee in [rt, "PUBLIC"] {
            run(
                &pool,
                &format!("GRANT {privilege} ON SEQUENCE check_sequence TO {grantee}"),
            )
            .await;
            assert_eq!(
                violations(&pool, rt).await,
                [on_sequence(&[privilege])],
                "{privilege} to {grantee}"
            );
            run(
                &pool,
                &format!("REVOKE {privilege} ON SEQUENCE check_sequence FROM {grantee}"),
            )
            .await;
        }
    }
    run(
        &pool,
        &format!("GRANT USAGE, SELECT, UPDATE ON SEQUENCE check_sequence TO {rt}"),
    )
    .await;
    let found = violations(&pool, rt).await;
    assert_eq!(found, [on_sequence(&["SELECT", "UPDATE", "USAGE"])]);
    assert_eq!(
        found[0].to_string(),
        format!(
            "role {rt} has SELECT, UPDATE, USAGE on sequence check_sequence, which the grants \
             file does not grant; revoke it"
        )
    );
    // The grants step revokes the runtime role's own.
    apply_runtime_privileges(&pool, rt).await.unwrap();

    // Each privilege alone through a membership without INHERIT, which the
    // grants step cannot revoke.
    let member = non_inheriting_member(&mut db, &pool, rt).await;
    for privilege in ["USAGE", "SELECT", "UPDATE"] {
        run(
            &pool,
            &format!("GRANT {privilege} ON SEQUENCE check_sequence TO {member}"),
        )
        .await;
        assert_eq!(
            violations(&pool, rt).await,
            [on_sequence(&[privilege])],
            "{privilege} through {member}"
        );
        assert_eq!(
            refused(apply_runtime_privileges(&pool, rt).await),
            [on_sequence(&[privilege])],
            "{privilege} through {member}"
        );
        run(
            &pool,
            &format!("REVOKE {privilege} ON SEQUENCE check_sequence FROM {member}"),
        )
        .await;
    }
    run(&pool, &format!("REVOKE {member} FROM {rt}")).await;
    check(&pool, RoleSubject::Named(rt)).await.unwrap();

    // The owner gives the sequence to the runtime role: the test role must
    // be able to SET ROLE to it, and the new owner needs CREATE on the
    // schema for that only. Neither adds to the runtime role's R.
    run(
        &pool,
        &format!(
            "GRANT {rt} TO CURRENT_USER; \
             GRANT CREATE ON SCHEMA public TO {rt}; \
             ALTER SEQUENCE check_sequence OWNER TO {rt}; \
             REVOKE CREATE ON SCHEMA public FROM {rt}"
        ),
    )
    .await;
    assert_eq!(
        violations(&pool, rt).await,
        [
            RoleViolation::OwnsObjects {
                role: rt.into(),
                through: rt.into(),
                objects: vec!["check_sequence".into()],
            },
            on_sequence(&["SELECT", "UPDATE", "USAGE"]),
        ]
    );
    db.drop([pool]).await;
}

/// `CREATE` on the schema held through a membership without `INHERIT` is
/// refused, naming the member role it is granted to; the grants step, which
/// does not revoke it, is refused.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn create_on_the_schema_through_a_membership_is_refused() {
    let (mut db, pool, runtime_role) = granted().await;
    let rt = runtime_role.as_str();
    let member = non_inheriting_member(&mut db, &pool, rt).await;
    run(&pool, &format!("GRANT CREATE ON SCHEMA public TO {member}")).await;
    let expected = [RoleViolation::CreateOnSchema {
        role: rt.into(),
        schema: "public".into(),
        via: vec![member.clone()],
    }];
    let found = violations(&pool, rt).await;
    assert_eq!(found, expected);
    assert_eq!(
        found[0].to_string(),
        format!(
            "role {rt} has CREATE on schema public (granted to {member}); revoke it (REVOKE \
             CREATE ON SCHEMA public FROM {member})"
        )
    );
    assert_eq!(refused(apply_runtime_privileges(&pool, rt).await), expected);
    db.drop([pool]).await;
}

/// A role the runtime role is a member of without `INHERIT` that holds
/// `CONNECT`, `TEMPORARY` or `CREATE` on another database (that database's
/// ACL), a privilege on a table there (`pg_shdepend`), or owns another
/// database, is refused, naming the member role and that database; the
/// grants step is refused too.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn privileges_in_another_database_through_a_membership_are_refused() {
    let (mut db, pool, runtime_role) = granted().await;
    let rt = runtime_role.as_str();
    let member = non_inheriting_member(&mut db, &pool, rt).await;
    let other_db = TestDb::create().await;
    let other_pool = other_db.pool().await;
    let other_name = database_name(&other_pool).await;
    let expected = [RoleViolation::OtherDatabase {
        role: rt.into(),
        through: member.clone(),
        database: other_name.clone(),
    }];
    for privilege in ["CONNECT", "TEMPORARY", "CREATE"] {
        run(
            &pool,
            &format!("GRANT {privilege} ON DATABASE {other_name} TO {member}"),
        )
        .await;
        assert_eq!(violations(&pool, rt).await, expected, "{privilege}");
        // The grants step revokes nothing in another database: it is
        // refused while the member holds it.
        assert_eq!(
            refused(apply_runtime_privileges(&pool, rt).await),
            expected,
            "{privilege}"
        );
        run(
            &pool,
            &format!("REVOKE {privilege} ON DATABASE {other_name} FROM {member}"),
        )
        .await;
    }
    check(&pool, RoleSubject::Named(rt)).await.unwrap();
    run(
        &other_pool,
        &format!("CREATE TABLE elsewhere (id int); GRANT SELECT ON elsewhere TO {member}"),
    )
    .await;
    let found = violations(&pool, rt).await;
    assert_eq!(found, expected);
    assert_eq!(
        found[0].to_string(),
        format!(
            "role {member} (role {rt} is a member of it) owns objects or holds privileges in \
             database {other_name}; each of the server's database roles serves one database: \
             use a role of its own for each instance, or remove them (REASSIGN OWNED, DROP \
             OWNED in that database)"
        )
    );
    assert_eq!(refused(apply_runtime_privileges(&pool, rt).await), expected);
    run(&other_pool, "DROP TABLE elsewhere").await;
    check(&pool, RoleSubject::Named(rt)).await.unwrap();
    other_db.drop([other_pool]).await;
    // Owning a database whose ACL was never set (null `datacl`: the owner
    // is named only by `datdba`; a GRANT would write the owner into the
    // ACL). The test role gives it away (it must be able to SET ROLE to the
    // new owner) and can still drop it as a member of its owner.
    let owned_db = TestDb::create().await;
    let owned_pool = owned_db.pool().await;
    let owned_name = database_name(&owned_pool).await;
    let acl_set: bool = sqlx::query_scalar(
        "SELECT datacl IS NOT NULL FROM pg_catalog.pg_database WHERE datname = $1",
    )
    .bind(&owned_name)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!acl_set, "{owned_name} has an ACL");
    run(
        &pool,
        &format!(
            "GRANT {member} TO CURRENT_USER; \
             ALTER DATABASE {owned_name} OWNER TO {member}"
        ),
    )
    .await;
    let owns = [RoleViolation::OtherDatabase {
        role: rt.into(),
        through: member.clone(),
        database: owned_name,
    }];
    assert_eq!(violations(&pool, rt).await, owns);
    assert_eq!(refused(apply_runtime_privileges(&pool, rt).await), owns);
    // The owned database goes first: the role cannot be dropped while it
    // owns it.
    owned_db.drop([owned_pool]).await;
    db.drop([pool]).await;
}

/// Column-level `PUBLIC` grants are refused as `PUBLIC` grants on those
/// columns: an `UPDATE` of a column the grants file lists for the runtime
/// role (no extra privilege, but every role can use it), an `UPDATE` it does
/// not list, and a `REFERENCES` (an extra table-level privilege for the
/// runtime role).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn column_level_public_grants_are_refused() {
    let (db, pool, runtime_role) = granted().await;
    let rt = runtime_role.as_str();
    run(&pool, "GRANT UPDATE (status) ON tenant TO PUBLIC").await;
    let found = violations(&pool, rt).await;
    assert_eq!(found, [public_grant("UPDATE", "tenant", &["status"])]);
    assert_eq!(
        found[0].to_string(),
        "PUBLIC holds UPDATE on tenant.status, so every role can use it; revoke it (REVOKE \
         UPDATE ON tenant FROM PUBLIC)"
    );
    run(
        &pool,
        "GRANT UPDATE (tenant_id, id) ON audit_event TO PUBLIC; \
         GRANT REFERENCES (tenant_id) ON principal TO PUBLIC",
    )
    .await;
    assert_eq!(
        violations(&pool, rt).await,
        [
            extra(rt, "REFERENCES", "principal", &[]),
            extra(rt, "UPDATE", "audit_event", &["id", "tenant_id"]),
            public_grant("REFERENCES", "principal", &["tenant_id"]),
            public_grant("UPDATE", "audit_event", &["id", "tenant_id"]),
            public_grant("UPDATE", "tenant", &["status"]),
        ]
    );
    db.drop([pool]).await;
}

/// `MAINTAIN` exists from PostgreSQL 17 on. Before 17 `has_table_privilege(…,
/// 'MAINTAIN')` is an error, so the role check must not evaluate it: here it
/// is shown to be an error on this server, and the checks by name and as a
/// login, which evaluate the comparison for every table, pass. From 17 on
/// (that half runs only on PostgreSQL 17 or later, as CI's 17.12) a
/// `MAINTAIN` held through a membership without `INHERIT` is refused, by the
/// role check and by the grants step, which cannot revoke it; the direct and
/// `PUBLIC` grants are `the_role_check_refuses_maintain_from_postgresql_17_on`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn maintain_is_asked_only_from_postgresql_17_on() {
    let (mut db, pool, runtime_role) = granted().await;
    let rt = runtime_role.as_str();
    if server_version_num(&pool).await < 170_000 {
        let err = sqlx::query("SELECT has_table_privilege(current_user, 'tenant', 'MAINTAIN')")
            .execute(&pool)
            .await
            .expect_err("MAINTAIN is not a privilege before PostgreSQL 17");
        let code = err
            .as_database_error()
            .and_then(|err| err.code())
            .map(|code| code.into_owned());
        assert_eq!(code.as_deref(), Some("22023"), "{err}");
        check(&pool, RoleSubject::Named(rt)).await.unwrap();
        let (login, connect) = db.create_login_role().await;
        run(&pool, &format!("GRANT {rt} TO {login}")).await;
        let login_pool = pool_for(connect).await;
        check(&login_pool, RoleSubject::CurrentUser).await.unwrap();
        db.drop([pool, login_pool]).await;
        return;
    }
    // PostgreSQL 17 or later only.
    let member = non_inheriting_member(&mut db, &pool, rt).await;
    run(&pool, &format!("GRANT MAINTAIN ON audit_event TO {member}")).await;
    let expected = [extra(rt, "MAINTAIN", "audit_event", &[])];
    assert_eq!(violations(&pool, rt).await, expected);
    // The grants step does not revoke the member's grant: it is refused.
    assert_eq!(refused(apply_runtime_privileges(&pool, rt).await), expected);
    db.drop([pool]).await;
}

/// A stored setting for every role in the test's database (`ALTER ROLE ALL
/// IN DATABASE`, the same `pg_db_role_setting` row as `ALTER DATABASE …
/// SET`), scoped to that database and dropped with it: a login's session
/// then runs in replica mode and is refused as `current_user`, and the
/// runtime role is refused by name, the message naming `ALTER DATABASE …
/// RESET`, which removes it. Storing it needs the database's ownership and
/// `SET` on the parameter (the replica-role tests' privilege) or a
/// superuser.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_stored_replica_setting_for_every_role_in_the_database_is_refused() {
    let (mut db, pool, runtime_role) = granted().await;
    let rt = runtime_role.as_str();
    let database = database_name(&pool).await;
    let value = "replica";
    let (login, connect) = db.create_login_role().await;
    run(
        &pool,
        &format!(
            "GRANT {rt} TO {login}; \
             ALTER ROLE ALL IN DATABASE {database} SET session_replication_role = {value}"
        ),
    )
    .await;
    let login_pool = pool_for(connect.clone()).await;
    let found = match check(&login_pool, RoleSubject::CurrentUser).await {
        Err(RoleCheckError::Violations(violations)) => violations,
        other => panic!("the login must be refused: {other:?}"),
    };
    assert_eq!(
        found,
        [RoleViolation::ReplicationRoleSetting {
            role: login.clone(),
            value: value.into(),
            source: None,
        }]
    );
    assert_eq!(
        found[0].to_string(),
        format!(
            "the session of role {login} runs with session_replication_role = {value}; the \
             server requires origin: remove the setting that sets it (ALTER ROLE {login} \
             RESET session_replication_role, or the database's)"
        )
    );
    login_pool.close().await;
    let found = violations(&pool, rt).await;
    assert_eq!(
        found,
        [RoleViolation::ReplicationRoleSetting {
            role: rt.into(),
            value: value.into(),
            source: Some(format!("DATABASE {database}")),
        }]
    );
    assert_eq!(
        found[0].to_string(),
        format!(
            "the sessions of role {rt} get session_replication_role = {value} from a stored \
             setting; the server requires origin: remove it (ALTER DATABASE {database} \
             RESET session_replication_role)"
        )
    );
    run(
        &pool,
        &format!("ALTER DATABASE {database} RESET session_replication_role"),
    )
    .await;
    check(&pool, RoleSubject::Named(rt)).await.unwrap();
    let login_pool = pool_for(connect).await;
    check(&login_pool, RoleSubject::CurrentUser).await.unwrap();
    db.drop([pool, login_pool]).await;
}

/// The `session_replication_role` entries stored for every role in every
/// database (`pg_db_role_setting` with neither role nor database), as
/// `session_replication_role=<value>`, sorted: the key compared exactly
/// (PostgreSQL stores a parameter's canonical name), not with `LIKE`, whose
/// `_` matches any character.
const STORED_FOR_EVERY_ROLE_EVERYWHERE: &str = "\
    SELECT coalesce(array_agg(c.cfg ORDER BY c.cfg), '{}'::text[]) \
    FROM pg_catalog.pg_db_role_setting AS rs, unnest(rs.setconfig) AS c(cfg) \
    WHERE rs.setrole = 0 AND rs.setdatabase = 0 \
      AND split_part(c.cfg, '=', 1) = 'session_replication_role'";

/// A stored setting for every role in every database (`ALTER ROLE ALL SET`,
/// `pg_db_role_setting` with neither role nor database) is refused by name,
/// the message naming `ALTER ROLE ALL RESET`. That setting is cluster-wide:
/// committed, it would be the default of every new session of every
/// concurrently running test (where no role or database setting overrides
/// it), and the role check would refuse every role by name. It is
/// therefore made in a transaction that is never committed, and the check
/// runs inside it (in a savepoint), where the uncommitted row is visible.
/// Another session's view of the stored entry is read before the
/// transaction, while it is open and after it, and must not change:
/// absent, or an `origin` the cluster stores itself, stays as it was. A
/// failed test's transaction ends with its connection. The role check
/// refuses a stored value other than `origin` (`local` too), so on a
/// cluster that already stores one there every grants step is refused; the
/// test fails first, reporting the stored value. The session-value refusal of `RoleSubject::CurrentUser`,
/// which needs a committed setting and a new session, is the same row for
/// every source and is tested with the role and database forms above.
/// Storing a setting for all databases needs a superuser.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_stored_replica_setting_for_every_role_everywhere_is_refused_by_name() {
    let (db, pool, runtime_role) = migrated_with_runtime_role().await;
    if !superuser_or_notice(&pool, "an ALTER ROLE ALL SET setting").await {
        db.drop([pool]).await;
        return;
    }
    let rt = runtime_role.as_str();
    let stored = || async {
        sqlx::query_scalar::<_, Vec<String>>(STORED_FOR_EVERY_ROLE_EVERYWHERE)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let before = stored().await;
    assert!(
        before
            .iter()
            .all(|cfg| cfg.eq_ignore_ascii_case("session_replication_role=origin")),
        "this cluster stores {before:?} for every role in every database (ALTER ROLE ALL \
         SET); the role check refuses a stored session_replication_role other than origin, \
         so it refuses every grants step here; remove it (ALTER ROLE ALL RESET \
         session_replication_role) or store origin before running the database tests"
    );
    assert_eq!(
        apply_runtime_privileges(&pool, rt).await.unwrap(),
        RoleReport::default()
    );
    let value = "replica";
    let mut tx = pool.begin().await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(format!(
        "ALTER ROLE ALL SET session_replication_role = {value}"
    )))
    .execute(&mut *tx)
    .await
    .unwrap();
    let found = match check_role(&mut tx, RoleSubject::Named(rt)).await {
        Err(RoleCheckError::Violations(violations)) => violations,
        other => panic!("{rt} must be refused: {other:?}"),
    };
    // Not committed: another session sees what was stored before.
    let during = stored().await;
    tx.rollback().await.unwrap();
    assert_eq!(
        during, before,
        "another session saw the uncommitted setting"
    );
    assert_eq!(
        found,
        [RoleViolation::ReplicationRoleSetting {
            role: rt.into(),
            value: value.into(),
            source: Some("ROLE ALL".into()),
        }]
    );
    assert_eq!(
        found[0].to_string(),
        format!(
            "the sessions of role {rt} get session_replication_role = {value} from a stored \
             setting; the server requires origin: remove it (ALTER ROLE ALL RESET \
             session_replication_role)"
        )
    );
    assert_eq!(
        stored().await,
        before,
        "the setting outlived its transaction"
    );
    check(&pool, RoleSubject::Named(rt)).await.unwrap();
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// The schema check.
// ---------------------------------------------------------------------------

/// A pending, a changed, an unknown and a failed migration are each
/// refused; an unmigrated database reports every migration as pending.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_schema_check_refuses_pending_changed_unknown_and_failed_migrations() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let mut conn = pool.acquire().await.unwrap();
    let Err(SchemaCheckError::Mismatch(problems)) = check_schema(&mut conn).await else {
        panic!("an unmigrated database must be refused");
    };
    let embedded: Vec<SchemaProblem> = persistence::MIGRATOR
        .iter()
        .map(|m| SchemaProblem::NotApplied(m.version))
        .collect();
    assert_eq!(problems, embedded);
    drop(conn);
    persistence::migrate(&pool).await.unwrap();
    let mut conn = pool.acquire().await.unwrap();
    check_schema(&mut conn).await.unwrap();
    run(
        &pool,
        "DELETE FROM _sqlx_migrations WHERE version = 11; \
         UPDATE _sqlx_migrations SET checksum = '\\x00' WHERE version = 2; \
         UPDATE _sqlx_migrations SET success = false WHERE version = 3; \
         INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) \
         VALUES (9999, 'future', true, '\\x00', 0)",
    )
    .await;
    let Err(err) = check_schema(&mut conn).await else {
        panic!("the changed migrations must be refused");
    };
    let SchemaCheckError::Mismatch(problems) = &err else {
        panic!("{err}");
    };
    assert_eq!(
        problems,
        &[
            SchemaProblem::NotApplied(11),
            SchemaProblem::Failed(3),
            SchemaProblem::ChecksumMismatch(2),
            SchemaProblem::Unknown(9999),
        ]
    );
    assert!(
        err.to_string()
            .contains("migration 11 is not applied: run `skyoauth-service migrate`"),
        "{err}"
    );
    drop(conn);
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// USAGE on the schema (R2 step 3) and the migrate role's schema privileges.
// ---------------------------------------------------------------------------

/// A migrate role that owns the tables but not the schema, with `USAGE`
/// `WITH GRANT OPTION` on it, grants the runtime role `USAGE`, so the step
/// succeeds after `PUBLIC`'s `USAGE` is revoked. Asking for the owner's
/// privileges instead (`pg_has_role(…, 'USAGE')`) would skip the grant and
/// the role check would refuse the missing `USAGE`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_migrate_role_with_the_grant_option_grants_usage_on_the_schema() {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let runtime_role = db.create_role("NOLOGIN").await;
    let (migrator, connect) = db.create_login_role().await;
    run(
        &pool,
        &format!(
            "GRANT CREATE ON SCHEMA public TO {migrator}; \
             GRANT USAGE ON SCHEMA public TO {migrator} WITH GRANT OPTION; \
             REVOKE USAGE ON SCHEMA public FROM PUBLIC"
        ),
    )
    .await;
    let migrate_pool = pool_for(connect).await;
    persistence::migrate(&migrate_pool).await.unwrap();
    apply_runtime_privileges(&migrate_pool, &runtime_role)
        .await
        .unwrap();
    let grantor: Option<String> = sqlx::query_scalar(
        "SELECT g.rolname::text FROM pg_catalog.pg_namespace AS n, \
         aclexplode(n.nspacl) AS a JOIN pg_catalog.pg_roles AS g ON g.oid = a.grantor \
         WHERE n.nspname = 'public' AND a.privilege_type = 'USAGE' \
           AND a.grantee = $1::regrole",
    )
    .bind(&runtime_role)
    .fetch_optional(&pool)
    .await
    .unwrap();
    assert_eq!(grantor.as_deref(), Some(migrator.as_str()));
    db.drop([pool, migrate_pool]).await;
}

/// A migrate role that cannot grant `USAGE` on the schema (a member of the
/// schema's owner that does not inherit its privileges, with `USAGE` of its
/// own but no grant option) skips the grant: the step neither fails nor
/// grants it, and the runtime role relies on `PUBLIC`'s `USAGE`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_migrate_role_without_the_grant_option_skips_the_usage_grant() {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let runtime_role = db.create_role("NOLOGIN").await;
    let schema_owner = db.create_role("NOLOGIN").await;
    let (migrator, connect) = db.create_login_role().await;
    // The test role must be able to SET ROLE to the new owner; the
    // membership is the test role's, not the migrate role's.
    run(
        &pool,
        &format!(
            "GRANT {schema_owner} TO CURRENT_USER; \
             ALTER SCHEMA public OWNER TO {schema_owner}; \
             GRANT CREATE, USAGE ON SCHEMA public TO {migrator}; \
             ALTER ROLE {migrator} NOINHERIT; \
             GRANT {schema_owner} TO {migrator}"
        ),
    )
    .await;
    let migrate_pool = pool_for(connect).await;
    persistence::migrate(&migrate_pool).await.unwrap();
    apply_runtime_privileges(&migrate_pool, &runtime_role)
        .await
        .unwrap();
    let explicit: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM pg_catalog.pg_namespace AS n, aclexplode(n.nspacl) AS a \
         WHERE n.nspname = 'public' AND a.grantee = $1::regrole)",
    )
    .bind(&runtime_role)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!explicit, "USAGE was granted to the runtime role");
    db.drop([pool, migrate_pool]).await;
}

/// A migrate role without `USAGE` on the schema has no schema selected
/// (`current_schema()` skips it): the step fails before revoking anything,
/// with a message that names the privilege to grant, not the `42501` of the
/// `REVOKE`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_grants_step_names_the_missing_usage_of_the_migrate_role() {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let runtime_role = db.create_role("NOLOGIN").await;
    let (migrator, connect) = db.create_login_role().await;
    run(
        &pool,
        &format!("GRANT CREATE, USAGE ON SCHEMA public TO {migrator}"),
    )
    .await;
    let migrate_pool = pool_for(connect.clone()).await;
    persistence::migrate(&migrate_pool).await.unwrap();
    // The migrate role owns the tables, so it makes the grant that must
    // survive the refused step.
    run(
        &migrate_pool,
        &format!("GRANT DELETE ON tenant TO {runtime_role}"),
    )
    .await;
    migrate_pool.close().await;
    run(
        &pool,
        &format!("REVOKE USAGE ON SCHEMA public FROM {migrator}, PUBLIC"),
    )
    .await;
    let migrate_pool = pool_for(connect).await;
    let err = apply_runtime_privileges(&migrate_pool, &runtime_role)
        .await
        .expect_err("a migrate role without USAGE on the schema must be refused");
    let code = err
        .database_error()
        .and_then(|err| err.as_database_error())
        .and_then(|err| err.code())
        .map(|code| code.into_owned());
    assert_eq!(code.as_deref(), Some("P0001"), "{err}");
    // sqlx appends the statement's position (" at line N").
    assert!(
        err.to_string().starts_with(&format!(
            "error returned from database: grants step: no schema is selected: the migrate \
             role {migrator} has no USAGE on any schema of its search_path; grant it USAGE \
             and CREATE on the application schema as the schema's owner (GRANT USAGE, \
             CREATE ON SCHEMA <schema> TO {migrator}) at line "
        )),
        "{err}"
    );
    // Nothing was revoked.
    let held: bool = sqlx::query_scalar("SELECT has_table_privilege($1, 'tenant', 'DELETE')")
        .bind(&runtime_role)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(held);
    db.drop([pool, migrate_pool]).await;
}

// ---------------------------------------------------------------------------
// `migrate`: the check on every path.
// ---------------------------------------------------------------------------

/// `skyoauth-service migrate` with the migrate URL `url` and the runtime
/// role `runtime_role`, and without the runtime URL of the test environment
/// (`SKYOAUTH_DATABASE_URL`).
fn migrate_command(url: &str, runtime_role: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_skyoauth-service"));
    command
        .arg("migrate")
        // `PGHOSTADDR` is inherited. `MigrateConfig` refuses it only when
        // both `SKYOAUTH_DATABASE_URL` and `SKYOAUTH_DATABASE_MIGRATE_URL`
        // are set (`persistence/config.rs`), and the next line removes the
        // first. An inherited one therefore reaches the child as it reaches
        // the fixture's own connections (`TestDb`, parsed with
        // `PgConnectOptions::from_str`), which honour it: sqlx dials it
        // for a URL without `hostaddr`, and `url` keeps the admin URL's
        // query, so both reach the same server.
        .env_remove("SKYOAUTH_DATABASE_URL")
        .env("SKYOAUTH_DATABASE_MIGRATE_URL", url)
        .env("SKYOAUTH_DATABASE_RUNTIME_ROLE", runtime_role)
        .env("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "30")
        .env("NO_COLOR", "1")
        .env("RUST_LOG", "info");
    command
}

fn all_output(output: &Output) -> String {
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    text
}

/// `migrate` runs the role check on a fresh database and on a migrated one:
/// it exits non-zero, granting nothing, while the runtime role has `CREATE`
/// on the schema through `PUBLIC`, and succeeds once that is revoked.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn migrate_runs_the_role_check_on_a_fresh_and_a_migrated_database() {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let runtime_role = db.create_role("NOLOGIN").await;
    let url = db.database_url();
    let refusal =
        format!("role {runtime_role} has CREATE on schema public (granted to PUBLIC); revoke it");
    run(&pool, "GRANT CREATE ON SCHEMA public TO PUBLIC").await;
    for state in ["fresh", "migrated"] {
        let output = migrate_command(&url, &runtime_role).output().unwrap();
        let text = all_output(&output);
        assert_eq!(output.status.code(), Some(1), "{state}: {text}");
        assert!(text.contains(&refusal), "{state}: {text}");
        assert!(text.contains("nothing was granted"), "{state}: {text}");
        let granted: bool =
            sqlx::query_scalar("SELECT has_table_privilege($1, 'tenant', 'INSERT')")
                .bind(&runtime_role)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(!granted, "{state}");
    }
    run(&pool, "REVOKE CREATE ON SCHEMA public FROM PUBLIC").await;
    let output = migrate_command(&url, &runtime_role).output().unwrap();
    let text = all_output(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("runtime role privileges applied"), "{text}");
    db.drop([pool]).await;
}
