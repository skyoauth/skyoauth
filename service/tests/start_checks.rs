//! R8's start checks against a real PostgreSQL server
//! (`docs/proposals/runtime-role-split.md`, R8; T10.1 PR 3): `check_schema`,
//! `check_role`, and the grants step of `migrate`, which runs `check_role`
//! on the runtime role before it commits (R2 step 4).
//!
//! One positive test per refusal class that can be set up here, the
//! warnings and the clean accept; the negative suite with the exact
//! messages of every class is PR 4 of the proposal. `MAINTAIN` and
//! `pg_maintain` exist from PostgreSQL 17 on and are not exercised here.
//!
//! These tests need `SKYOAUTH_IT_DATABASE_URL` (see `common/mod.rs`), with
//! `CREATEROLE`: each creates and drops its own databases and roles. Three
//! need a superuser, to grant membership in `pg_execute_server_program` and
//! `pg_write_server_files` and `SET` on `session_replication_role` to a
//! role: without one they print a notice and pass, or fail when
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
        // Rolled back: nothing of the grants file was granted.
        let held: bool = sqlx::query_scalar("SELECT has_table_privilege($1, 'tenant', 'INSERT')")
            .bind(&not_inheriting)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(!held);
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
    run(
        &pool,
        &format!("ALTER DATABASE {database} OWNER TO {runtime_role}"),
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
    run(
        &pool,
        &format!(
            "ALTER SCHEMA public OWNER TO {schema_owner}; \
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
    migrate_pool.close().await;
    run(
        &pool,
        &format!(
            "REVOKE USAGE ON SCHEMA public FROM {migrator}, PUBLIC; \
             GRANT DELETE ON tenant TO {runtime_role}"
        ),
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
/// role `runtime_role`, and none of the database variables of the test
/// environment.
fn migrate_command(url: &str, runtime_role: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_skyoauth-service"));
    command
        .arg("migrate")
        .env_remove("SKYOAUTH_DATABASE_URL")
        .env_remove("PGHOSTADDR")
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
