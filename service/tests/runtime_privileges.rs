//! The runtime role's grants step and the refusals of `migrate` against a
//! real PostgreSQL server (`docs/proposals/runtime-role-split.md`, R2, R3
//! and section 4; T10.1 PR 2a): `apply_runtime_privileges` and
//! `check_runtime_role`, and the `migrate` command with
//! `SKYOAUTH_DATABASE_MIGRATE_URL` set.
//!
//! The expected privileges are read from the grants file itself
//! (`service/src/persistence/runtime_privileges.sql`, its `$expected$`
//! table), so these tests check that the database ends up with what the
//! file says, not that the file says what section 4 says. The unit tests
//! next to the file check only part of that: the set of 47 tables; that
//! `audit_event` gets no `UPDATE` or `DELETE`, `audit_chain_head` no
//! `INSERT` or `DELETE` and `UPDATE` of `sequence` and `head_hash` only,
//! `consumed_assertion` `INSERT` only, `schema_info` nothing and
//! `_sqlx_migrations` `SELECT` only; that `DELETE` goes to exactly seven
//! tables, the four list tables, `service_grant`, `principal_binding` and
//! `issuance_record`; that `issuance_record` gets `SELECT`, `DELETE`, no
//! `INSERT` and `UPDATE` of `seal_sequence` and `delivered_at` only; that every other table
//! gets `SELECT` and `INSERT`; and that `service_grant_binding`'s `UPDATE`
//! is `grant_id` only. The `UPDATE` lists of the other tables are checked
//! only for naming existing columns and for listing `revision` where the
//! table has one (the ignored unit test): a list that drops a column a
//! writer updates passes here, and is caught only by running the writers as
//! the runtime role (PR 2b of the proposal: the `*_runtime_role` tests of
//! the writers' own files, through `TestDb::runtime_pool`). Two catalog
//! tests here belong to PR 2b too: no function of the schema is
//! `SECURITY DEFINER`, and the harness's runtime login holds exactly the
//! grants file. One belongs to PR 4 (R13): the grants step leaves its
//! pooled connection's own `skyoauth.runtime_role` as it found it.
//!
//! These tests need `SKYOAUTH_IT_DATABASE_URL` (see `common/mod.rs`), with
//! `CREATEROLE`: each creates and drops its own database and its own
//! roles. One needs a superuser, to create a superuser role:
//! `the_runtime_role_check_refuses_members_of_a_superuser_role`, which
//! without one prints a notice and passes, or fails when
//! `SKYOAUTH_IT_REQUIRE_SUPERUSER` is set (as CI sets it). The others need
//! none: the refusal of a superuser names the cluster's bootstrap
//! superuser, which always exists. The notice is on the test's standard
//! error, which nextest and libtest capture for a test that passes: it
//! shows only with nextest's `--no-capture` or `--success-output` (libtest:
//! `--nocapture` or `--show-output`).
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::{
    collections::{BTreeMap, BTreeSet},
    process::{Command, Output},
    str::FromStr,
    time::{Duration, Instant},
};

use common::TestDb;
use serde::Deserialize;
use skyoauth_service::persistence::{
    self, ConfigError, DatabaseConfig, GrantsStepError, MIGRATE_URL_VAR, MigrateConfig, PgPool,
    RUNTIME_ROLE_VAR, RuntimeRoleError, apply_runtime_privileges, check_runtime_role,
    registry::{RegistryError, test_support::delete_service_grant},
};
use sqlx::{
    AssertSqlSafe,
    postgres::{PgConnectOptions, PgPoolOptions},
};

/// The grants file, as `persistence::runtime_privileges` embeds it.
const GRANTS_FILE: &str = include_str!("../src/persistence/runtime_privileges.sql");

/// One entry of the grants file's privilege table.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    select: bool,
    insert: bool,
    delete: bool,
    update: Vec<String>,
}

/// The privilege table of the grants file, parsed from its `$expected$`
/// literal.
fn grants_file_entries() -> BTreeMap<String, Entry> {
    let (_, rest) = GRANTS_FILE
        .split_once("$expected$\n")
        .expect("the grants file has an $expected$ literal");
    let (json, _) = rest
        .split_once("\n$expected$")
        .expect("the $expected$ literal is closed");
    serde_json::from_str(json).expect("the privilege table is JSON")
}

/// A fresh database with every migration applied by the role of
/// `SKYOAUTH_IT_DATABASE_URL` (the migrate role here, which owns every
/// table), and a `NOLOGIN` group role for the runtime role, which holds
/// nothing yet.
async fn migrated_with_runtime_role() -> (TestDb, PgPool, String) {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    let runtime_role = db.create_role("NOLOGIN").await;
    (db, pool, runtime_role)
}

/// A pool of at most `max_connections` for `connect`.
async fn pool_for(connect: PgConnectOptions, max_connections: u32) -> PgPool {
    let config =
        DatabaseConfig::new(connect, None, max_connections, Duration::from_secs(30)).unwrap();
    persistence::connect(&config).await.unwrap()
}

/// Runs `sql`, fixed test SQL with role names spliced in, on `pool`.
async fn run(pool: &PgPool, sql: &str) {
    sqlx::raw_sql(AssertSqlSafe(sql.to_string()))
        .execute(pool)
        .await
        .unwrap_or_else(|err| panic!("{sql}: {err}"));
}

fn sqlstate(err: &sqlx::Error) -> String {
    err.as_database_error()
        .and_then(|e| e.code())
        .map(|code| code.into_owned())
        .unwrap_or_else(|| panic!("not a database error: {err}"))
}

/// The tables of the schema, as the grants step counts them (relkinds `r`,
/// `p`, `v`, `m` and `f`), each with its columns.
async fn schema_columns(pool: &PgPool) -> BTreeMap<String, BTreeSet<String>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT c.relname::text, a.attname::text \
         FROM pg_catalog.pg_class AS c \
         JOIN pg_catalog.pg_attribute AS a \
           ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped \
         WHERE c.relnamespace = to_regnamespace(current_schema()) \
           AND c.relkind IN ('r', 'p', 'v', 'm', 'f')",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut tables: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (table, column) in rows {
        tables.entry(table).or_default().insert(column);
    }
    tables
}

/// The table-level privileges `has_table_privilege` knows on this server:
/// `MAINTAIN` exists from PostgreSQL 17 on.
async fn table_privilege_names(pool: &PgPool) -> Vec<&'static str> {
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
        .fetch_one(pool)
        .await
        .unwrap();
    let mut names = vec![
        "SELECT",
        "INSERT",
        "UPDATE",
        "DELETE",
        "TRUNCATE",
        "REFERENCES",
        "TRIGGER",
    ];
    if version >= 170_000 {
        names.push("MAINTAIN");
    }
    names
}

const COLUMN_PRIVILEGES: [&str; 4] = ["SELECT", "INSERT", "UPDATE", "REFERENCES"];
const SEQUENCE_PRIVILEGES: [&str; 3] = ["USAGE", "SELECT", "UPDATE"];

/// What `role` holds in the schema, computed from the catalog with
/// `has_table_privilege`, `has_column_privilege`, `has_sequence_privilege`
/// and `has_schema_privilege`, which count inherited and `PUBLIC`
/// privileges: every table-level privilege on every table, every column
/// privilege on every column of every table, every sequence privilege, and
/// `USAGE` and `CREATE` on the schema. Each is a line such as `DELETE on
/// t`, `UPDATE on t.c` or `USAGE on schema`.
async fn effective_privileges(pool: &PgPool, role: &str) -> BTreeSet<String> {
    let table_privileges = table_privilege_names(pool).await;
    let mut held: BTreeSet<String> = BTreeSet::new();
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT p.privilege || ' on ' || c.relname \
         FROM pg_catalog.pg_class AS c CROSS JOIN unnest($2::text[]) AS p(privilege) \
         WHERE c.relnamespace = to_regnamespace(current_schema()) \
           AND c.relkind IN ('r', 'p', 'v', 'm', 'f') \
           AND pg_catalog.has_table_privilege($1, c.oid, p.privilege)",
    )
    .bind(role)
    .bind(&table_privileges)
    .fetch_all(pool)
    .await
    .unwrap();
    held.extend(tables);
    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT p.privilege || ' on ' || c.relname || '.' || a.attname \
         FROM pg_catalog.pg_class AS c \
         JOIN pg_catalog.pg_attribute AS a \
           ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped \
         CROSS JOIN unnest($2::text[]) AS p(privilege) \
         WHERE c.relnamespace = to_regnamespace(current_schema()) \
           AND c.relkind IN ('r', 'p', 'v', 'm', 'f') \
           AND pg_catalog.has_column_privilege($1, c.oid, a.attnum, p.privilege)",
    )
    .bind(role)
    .bind(&COLUMN_PRIVILEGES[..])
    .fetch_all(pool)
    .await
    .unwrap();
    held.extend(columns);
    let sequences: Vec<String> = sqlx::query_scalar(
        "SELECT p.privilege || ' on sequence ' || c.relname \
         FROM pg_catalog.pg_class AS c CROSS JOIN unnest($2::text[]) AS p(privilege) \
         WHERE c.relnamespace = to_regnamespace(current_schema()) AND c.relkind = 'S' \
           AND pg_catalog.has_sequence_privilege($1, c.oid, p.privilege)",
    )
    .bind(role)
    .bind(&SEQUENCE_PRIVILEGES[..])
    .fetch_all(pool)
    .await
    .unwrap();
    held.extend(sequences);
    let schema: Vec<String> = sqlx::query_scalar(
        "SELECT p.privilege || ' on schema' \
         FROM unnest(ARRAY['USAGE', 'CREATE']) AS p(privilege) \
         WHERE pg_catalog.has_schema_privilege($1, current_schema(), p.privilege)",
    )
    .bind(role)
    .fetch_all(pool)
    .await
    .unwrap();
    held.extend(schema);
    held
}

/// What the grants file says the runtime role holds, in the lines of
/// [`effective_privileges`], for the tables and columns of the schema:
/// `SELECT`, `INSERT` and `DELETE` on the table where listed, `SELECT` and
/// `INSERT` on each of its columns with them, `UPDATE` on the listed columns
/// only (never on the table), `USAGE` on the schema, and nothing else (no
/// `TRUNCATE`, `TRIGGER`, `REFERENCES`, `MAINTAIN`, `CREATE` or sequence
/// privilege).
fn privileges_of_the_grants_file(
    entries: &BTreeMap<String, Entry>,
    schema: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut expected = BTreeSet::from(["USAGE on schema".to_string()]);
    for (table, columns) in schema {
        let entry = entries
            .get(table)
            .unwrap_or_else(|| panic!("table {table} has no entry in the grants file"));
        for (granted, privilege) in [
            (entry.select, "SELECT"),
            (entry.insert, "INSERT"),
            (entry.delete, "DELETE"),
        ] {
            if granted {
                expected.insert(format!("{privilege} on {table}"));
            }
        }
        for column in columns {
            for (granted, privilege) in [
                (entry.select, "SELECT"),
                (entry.insert, "INSERT"),
                (entry.update.contains(column), "UPDATE"),
            ] {
                if granted {
                    expected.insert(format!("{privilege} on {table}.{column}"));
                }
            }
        }
    }
    expected
}

/// Asserts that `role`'s effective privileges equal the grants file's, in
/// both directions, and returns the number of tables and columns compared.
async fn assert_privileges_are_the_grants_file(pool: &PgPool, role: &str) -> (usize, usize) {
    let entries = grants_file_entries();
    let schema = schema_columns(pool).await;
    let tables: BTreeSet<&String> = schema.keys().collect();
    let listed: BTreeSet<&String> = entries.keys().collect();
    assert_eq!(tables, listed, "the schema's tables and the grants file's");
    let expected = privileges_of_the_grants_file(&entries, &schema);
    let held = effective_privileges(pool, role).await;
    let extra: Vec<&String> = held.difference(&expected).collect();
    let missing: Vec<&String> = expected.difference(&held).collect();
    assert!(
        extra.is_empty() && missing.is_empty(),
        "{role}: held but not in the grants file: {extra:?}; \
         in the grants file but not held: {missing:?}"
    );
    let columns = schema.values().map(BTreeSet::len).sum();
    (schema.len(), columns)
}

/// Grants the runtime role to a fresh login role that inherits it, as the
/// server's login would (R1), and returns its name and a pool connected as it.
async fn runtime_login(db: &mut TestDb, pool: &PgPool, runtime_role: &str) -> (String, PgPool) {
    let (login, connect) = db.create_login_role().await;
    run(pool, &format!("GRANT {runtime_role} TO {login}")).await;
    (login, pool_for(connect, 2).await)
}

// ---------------------------------------------------------------------------
// The grants step: what it grants (R2 step 3, section 4).
// ---------------------------------------------------------------------------

/// After the grants step the runtime role holds exactly the grants file's
/// privileges, table by table and column by column, for every column of
/// every table, and so does a login role that inherits it; a second run
/// converges on the same privileges.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_grants_step_gives_the_runtime_role_exactly_the_grants_file() {
    let (mut db, pool, runtime_role) = migrated_with_runtime_role().await;
    apply_runtime_privileges(&pool, &runtime_role)
        .await
        .unwrap();
    let (tables, columns) = assert_privileges_are_the_grants_file(&pool, &runtime_role).await;
    println!("compared {columns} columns of {tables} tables");
    assert_eq!(tables, grants_file_entries().len());
    let (login, login_pool) = runtime_login(&mut db, &pool, &runtime_role).await;
    assert_privileges_are_the_grants_file(&pool, &login).await;
    apply_runtime_privileges(&pool, &runtime_role)
        .await
        .unwrap();
    assert_privileges_are_the_grants_file(&pool, &runtime_role).await;
    assert_privileges_are_the_grants_file(&pool, &login).await;
    db.drop([pool, login_pool]).await;
}

/// No function or procedure of the schema is `SECURITY DEFINER`
/// (`docs/proposals/runtime-role-split.md`, section 5; PR 2b): a definer
/// function would run with the owner's privileges, so the runtime role
/// could reach through it what the grants file withholds. The guards are
/// `SECURITY INVOKER` and resolve their tables through a pinned
/// `search_path` instead. Known limit: it reads the functions of the
/// current schema only, which is where the migrations create them, so a
/// definer function in another schema is not seen.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn no_function_of_the_schema_is_security_definer() {
    let (db, pool, _) = migrated_with_runtime_role().await;
    let functions: Vec<(String, bool)> = sqlx::query_as(
        "SELECT p.oid::regprocedure::text, p.prosecdef FROM pg_proc p
         WHERE p.pronamespace = to_regnamespace(quote_ident(current_schema()))
         ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    // The migrations create the guard and chain functions here; an empty
    // list would mean the query looked in the wrong schema.
    assert!(functions.len() >= 10, "{functions:?}");
    let definers: Vec<&str> = functions
        .iter()
        .filter(|(_, definer)| *definer)
        .map(|(name, _)| name.as_str())
        .collect();
    assert!(definers.is_empty(), "SECURITY DEFINER: {definers:?}");
    db.drop([pool]).await;
}

/// The runtime role the harness gives every PR 2b test
/// (`TestDb::runtime_pool`, `common/mod.rs`) holds exactly the grants
/// file's privileges, through its inheriting login, and passes the
/// runtime role check; so a writer test that passes as it shows the grants
/// file is enough for that writer. It is the test database's own role and
/// holds privileges in no other database.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_harness_runtime_login_holds_exactly_the_grants_file() {
    let (mut db, pool, _) = migrated_with_runtime_role().await;
    let (login, _) = db.runtime_login().await;
    let (tables, _) = assert_privileges_are_the_grants_file(&pool, &login).await;
    assert_eq!(tables, grants_file_entries().len());
    check_runtime_role(&pool, &login).await.unwrap();
    let group = db.runtime_role_name();
    check_runtime_role(&pool, &group).await.unwrap();
    let (inherit, login_ok, member): (bool, bool, bool) = sqlx::query_as(
        "SELECT r.rolinherit, r.rolcanlogin, pg_has_role(r.rolname, $2, 'USAGE')
         FROM pg_roles r WHERE r.rolname = $1",
    )
    .bind(&login)
    .bind(&group)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(inherit && login_ok && member, "{login} of {group}");
    // One role per test database, reaching no other database of the
    // cluster (`pg_shdepend`), which R8 refuses.
    let (database, reached): (String, Vec<String>) = sqlx::query_as(
        "SELECT current_database()::text, ARRAY(
             SELECT d.datname::text FROM pg_database d
             WHERE d.datdba = to_regrole($1) OR EXISTS (
                 SELECT FROM pg_shdepend sd
                 WHERE sd.refclassid = 'pg_authid'::regclass
                   AND sd.refobjid = to_regrole($1) AND sd.dbid = d.oid))",
    )
    .bind(&group)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(group, format!("{database}_runtime"));
    assert_eq!(reached, [database]);
    db.drop([pool]).await;
}

/// The columns each `skyoauth_reject_immutable_change` trigger of the
/// schema guards, by table, read from `pg_trigger`.
async fn immutable_columns(pool: &PgPool) -> BTreeMap<String, BTreeSet<String>> {
    let rows: Vec<(String, String, i16, Vec<u8>)> = sqlx::query_as(
        "SELECT c.relname::text, t.tgname::text, t.tgnargs, t.tgargs \
         FROM pg_catalog.pg_trigger AS t \
         JOIN pg_catalog.pg_class AS c ON c.oid = t.tgrelid \
         JOIN pg_catalog.pg_proc AS p ON p.oid = t.tgfoid \
         WHERE c.relnamespace = to_regnamespace(current_schema()) \
           AND p.pronamespace = to_regnamespace(current_schema()) \
           AND p.proname = 'skyoauth_reject_immutable_change'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut guarded: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (table, trigger, count, args) in rows {
        // `tgargs` is each argument followed by a NUL byte.
        let args: Vec<String> = args
            .split(|byte| *byte == 0)
            .filter(|arg| !arg.is_empty())
            .map(|arg| String::from_utf8(arg.to_vec()).unwrap())
            .collect();
        assert_eq!(
            args.len(),
            usize::try_from(count).unwrap(),
            "{table}.{trigger}"
        );
        guarded.entry(table).or_default().extend(args);
    }
    guarded
}

/// No `UPDATE` the grants file lists, and none the runtime role holds after
/// the grants step, is on a column an immutability trigger guards, except
/// the lock-only `service_grant_binding.grant_id` (F5): the privilege, not
/// only the trigger, refuses a change of an immutable column (section 4,
/// "Must not hold").
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn update_grants_avoid_immutable_columns_but_the_lock_only_grant_id() {
    let (db, pool, runtime_role) = migrated_with_runtime_role().await;
    let guarded = immutable_columns(&pool).await;
    assert!(
        guarded.len() >= 20,
        "found the immutability triggers of {} tables only",
        guarded.len()
    );
    let lock_only = BTreeSet::from([("service_grant_binding".to_string(), "grant_id".to_string())]);
    let listed: BTreeSet<(String, String)> = grants_file_entries()
        .into_iter()
        .flat_map(|(table, entry)| entry.update.into_iter().map(move |c| (table.clone(), c)))
        .filter(|(table, column)| guarded.get(table).is_some_and(|g| g.contains(column)))
        .collect();
    assert_eq!(listed, lock_only, "UPDATE listed on immutable columns");
    apply_runtime_privileges(&pool, &runtime_role)
        .await
        .unwrap();
    let held: BTreeSet<(String, String)> = effective_privileges(&pool, &runtime_role)
        .await
        .into_iter()
        .filter_map(|line| {
            let (table, column) = line.strip_prefix("UPDATE on ")?.split_once('.')?;
            Some((table.to_string(), column.to_string()))
        })
        .filter(|(table, column)| guarded.get(table).is_some_and(|g| g.contains(column)))
        .collect();
    assert_eq!(held, lock_only, "UPDATE held on immutable columns");
    db.drop([pool]).await;
}

/// A sequence of the schema with every privilege granted to `grantees`.
async fn create_granted_sequence(pool: &PgPool, grantees: &str) {
    run(
        pool,
        &format!(
            "CREATE SEQUENCE stale_sequence; \
             GRANT USAGE, SELECT, UPDATE ON SEQUENCE stale_sequence TO {grantees}"
        ),
    )
    .await;
}

/// Grants the runtime role held before the step, of every kind section 4
/// rules out, are gone after it: table-level, column-level and sequence
/// privileges, an extra `SELECT` (only a `WARNING` for the verify step)
/// among them.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_grants_step_revokes_stale_grants_of_the_runtime_role() {
    let (db, pool, runtime_role) = migrated_with_runtime_role().await;
    run(
        &pool,
        &format!(
            "GRANT DELETE, TRUNCATE, TRIGGER, REFERENCES ON audit_event TO {runtime_role}; \
             GRANT UPDATE (id) ON tenant TO {runtime_role}; \
             GRANT UPDATE ON audit_chain_head TO {runtime_role}; \
             GRANT SELECT ON consumed_assertion, schema_info TO {runtime_role}; \
             GRANT INSERT ON _sqlx_migrations TO {runtime_role}"
        ),
    )
    .await;
    create_granted_sequence(&pool, &runtime_role).await;
    apply_runtime_privileges(&pool, &runtime_role)
        .await
        .unwrap();
    assert_privileges_are_the_grants_file(&pool, &runtime_role).await;
    db.drop([pool]).await;
}

/// `PUBLIC` grants on the schema's tables and sequences are revoked: a
/// revoke from the runtime role alone would leave them, and every role
/// holds them.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_grants_step_revokes_public_grants() {
    let (db, pool, runtime_role) = migrated_with_runtime_role().await;
    run(
        &pool,
        "GRANT UPDATE, DELETE ON audit_event TO PUBLIC; \
         GRANT INSERT (sequence) ON audit_chain_head TO PUBLIC; \
         GRANT SELECT ON schema_info, consumed_assertion TO PUBLIC",
    )
    .await;
    create_granted_sequence(&pool, "PUBLIC").await;
    apply_runtime_privileges(&pool, &runtime_role)
        .await
        .unwrap();
    assert_privileges_are_the_grants_file(&pool, &runtime_role).await;
    assert_eq!(public_acl_entries(&pool).await, (vec![], vec![]));
    db.drop([pool]).await;
}

/// The ACL entries naming `PUBLIC` (grantee 0) of the schema's tables and
/// sequences, as `relation: PRIVILEGE`, then of their columns, as
/// `relation.column: PRIVILEGE`. Two queries, so that a relation's column
/// ACLs never hide its own ACL.
async fn public_acl_entries(pool: &PgPool) -> (Vec<String>, Vec<String>) {
    let relations = sqlx::query_scalar(
        "SELECT c.relname || ': ' || acl.privilege_type \
         FROM pg_catalog.pg_class AS c \
         CROSS JOIN LATERAL aclexplode(c.relacl) AS acl \
         WHERE c.relnamespace = to_regnamespace(current_schema()) \
           AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S') AND acl.grantee = 0 \
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let columns = sqlx::query_scalar(
        "SELECT c.relname || '.' || a.attname || ': ' || acl.privilege_type \
         FROM pg_catalog.pg_class AS c \
         JOIN pg_catalog.pg_attribute AS a \
           ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped AND a.attacl IS NOT NULL \
         CROSS JOIN LATERAL aclexplode(a.attacl) AS acl \
         WHERE c.relnamespace = to_regnamespace(current_schema()) \
           AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S') AND acl.grantee = 0 \
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    (relations, columns)
}

/// `PUBLIC` grants that the grants file also gives the runtime role are
/// revoked too, at the table and at the column level of one table: the
/// verify step cannot see them (the runtime role is meant to hold them),
/// so only the ACLs show they survived. `audit_chain_head` is such a table,
/// and it has column ACLs after the step, which must not hide its table
/// ACL.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_grants_step_revokes_public_grants_the_runtime_role_may_hold() {
    let (db, pool, runtime_role) = migrated_with_runtime_role().await;
    run(
        &pool,
        "GRANT SELECT ON audit_chain_head TO PUBLIC; \
         GRANT UPDATE (sequence) ON audit_chain_head TO PUBLIC",
    )
    .await;
    assert_eq!(
        public_acl_entries(&pool).await,
        (
            vec!["audit_chain_head: SELECT".to_string()],
            vec!["audit_chain_head.sequence: UPDATE".to_string()]
        ),
        "the setup"
    );
    apply_runtime_privileges(&pool, &runtime_role)
        .await
        .unwrap();
    assert_privileges_are_the_grants_file(&pool, &runtime_role).await;
    assert_eq!(public_acl_entries(&pool).await, (vec![], vec![]));
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// The grants step: its checks (R2 steps 2 and 4).
// ---------------------------------------------------------------------------

/// A migrate role that does not own the tables is refused before anything
/// is revoked or granted, even when the runtime role already holds the
/// right privileges: a non-owner's `GRANT` and `REVOKE` only warn, so
/// without the check it would succeed having changed nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_grants_step_refuses_a_migrate_role_that_owns_nothing() {
    let (mut db, pool, runtime_role) = migrated_with_runtime_role().await;
    apply_runtime_privileges(&pool, &runtime_role)
        .await
        .unwrap();
    // A role with some privilege on every table, so that its REVOKE and
    // GRANT warn instead of failing outright, and one stale grant of the
    // runtime role that a successful step would revoke.
    let (other, connect) = db.create_login_role().await;
    run(
        &pool,
        &format!(
            "GRANT SELECT ON ALL TABLES IN SCHEMA public TO {other}; \
             GRANT SELECT ON consumed_assertion TO {runtime_role}"
        ),
    )
    .await;
    let other_pool = pool_for(connect, 2).await;
    let err = apply_runtime_privileges(&other_pool, &runtime_role)
        .await
        .expect_err("a migrate role that owns nothing must be refused");
    let message = err.to_string();
    assert_eq!(
        sqlstate(err.database_error().unwrap()),
        "P0001",
        "{message}"
    );
    assert!(
        message.contains(&format!("the migrate role {other} does not own")),
        "{message}"
    );
    assert!(message.contains("audit_event"), "{message}");
    // Nothing changed: the stale grant is still there.
    let still: bool =
        sqlx::query_scalar("SELECT has_table_privilege($1, 'consumed_assertion', 'SELECT')")
            .bind(&runtime_role)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(still);
    db.drop([pool, other_pool]).await;
}

/// The ownership check covers the schema's functions and sequences, not
/// only its tables: a migrate role that owns every table but not
/// `skyoauth_reject_mutation()`, nor a sequence of the schema, is refused,
/// with both named, although it is a member (without `INHERIT`) of their
/// owner: membership without the owner's privileges is not enough. The
/// migrations create no sequence (no `serial` or identity column), so the
/// test creates one. Once the migrate role has the privileges of their
/// owner the step succeeds.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_grants_step_refuses_a_migrate_role_that_does_not_own_a_function_or_sequence() {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let runtime_role = db.create_role("NOLOGIN").await;
    let other = db.create_role("NOLOGIN").await;
    // The migrate role is not a superuser (a superuser has the privileges
    // of every owner) and owns the tables but not the schema.
    let (migrator, connect) = db.create_login_role().await;
    run(
        &pool,
        &format!(
            "GRANT CREATE, USAGE ON SCHEMA public TO {migrator}; \
             GRANT CREATE ON SCHEMA public TO {other}"
        ),
    )
    .await;
    let migrate_pool = pool_for(connect, 2).await;
    persistence::migrate(&migrate_pool).await.unwrap();
    apply_runtime_privileges(&migrate_pool, &runtime_role)
        .await
        .unwrap();
    // Giving an object away needs membership in the new owner (from
    // PostgreSQL 16 on, the right to `SET ROLE` to it), not its privileges.
    // The migrate role becomes a member of `other` that does not inherit its
    // privileges, and stays one: the ownership check asks for the owner's
    // privileges (`pg_has_role` with `USAGE`), not for membership
    // (`MEMBER`), so the membership alone must not pass it.
    run(
        &pool,
        &format!("ALTER ROLE {migrator} NOINHERIT; GRANT {other} TO {migrator}"),
    )
    .await;
    run(
        &migrate_pool,
        &format!(
            "ALTER FUNCTION skyoauth_reject_mutation() OWNER TO {other}; \
             CREATE SEQUENCE foreign_sequence; \
             ALTER SEQUENCE foreign_sequence OWNER TO {other}"
        ),
    )
    .await;
    // A stale grant that a successful step would revoke.
    run(
        &migrate_pool,
        &format!("GRANT DELETE ON tenant TO {runtime_role}"),
    )
    .await;
    let err = apply_runtime_privileges(&migrate_pool, &runtime_role)
        .await
        .expect_err("a migrate role that does not own a function or a sequence must be refused");
    let message = err.to_string();
    assert_eq!(
        sqlstate(err.database_error().unwrap()),
        "P0001",
        "{message}"
    );
    assert!(
        message.contains(&format!(
            "the migrate role {migrator} does not own (and has no privileges of the owner of) \
             foreign_sequence, skyoauth_reject_mutation() in schema public"
        )),
        "{message}"
    );
    // Nothing changed: the stale grant is still there.
    let held = effective_privileges(&pool, &runtime_role).await;
    assert!(held.contains("DELETE on tenant"), "{held:?}");
    // A membership that inherits the owner's privileges. From PostgreSQL 16
    // on a grant keeps the inheritance of when it was made, so it is made
    // again after the attribute changes.
    run(
        &pool,
        &format!(
            "REVOKE {other} FROM {migrator}; \
             ALTER ROLE {migrator} INHERIT; \
             GRANT {other} TO {migrator}"
        ),
    )
    .await;
    apply_runtime_privileges(&migrate_pool, &runtime_role)
        .await
        .unwrap();
    assert_privileges_are_the_grants_file(&pool, &runtime_role).await;
    db.drop([pool, migrate_pool]).await;
}

/// The verify step rolls back the whole step when a membership gives the
/// runtime role a privilege the grants file does not list, which the
/// revoke cannot reach (it revokes only the role's and `PUBLIC`'s own
/// grants).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_grants_step_rolls_back_when_a_membership_gives_more() {
    let (mut db, pool, runtime_role) = migrated_with_runtime_role().await;
    let writer = db.create_role("NOLOGIN").await;
    run(
        &pool,
        &format!(
            "GRANT UPDATE ON audit_event TO {writer}; \
             GRANT {writer} TO {runtime_role}; \
             GRANT DELETE ON tenant TO {runtime_role}"
        ),
    )
    .await;
    let err = apply_runtime_privileges(&pool, &runtime_role)
        .await
        .expect_err("an inherited UPDATE on audit_event must fail the step");
    let message = err.to_string();
    assert!(matches!(err, GrantsStepError::Refused(_)), "{message}");
    assert!(
        message.contains("privileges differ from the grants file"),
        "{message}"
    );
    assert!(message.contains("UPDATE on audit_event.id"), "{message}");
    // Rolled back: the stale DELETE the step revokes is still held, and
    // nothing of the grants file was granted.
    let held = effective_privileges(&pool, &runtime_role).await;
    assert!(held.contains("DELETE on tenant"), "{held:?}");
    assert!(!held.contains("INSERT on tenant"), "{held:?}");
    db.drop([pool]).await;
}

/// A migrate role that owns the tables but not the schema, with only
/// `CREATE` and `USAGE` on it (the README's minimum), cannot grant `USAGE`
/// on the schema: the runtime role relies on `PUBLIC`'s, and once that is
/// revoked the verify step fails the step for the missing `USAGE`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_grants_step_rolls_back_when_the_runtime_role_lacks_usage_on_the_schema() {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let runtime_role = db.create_role("NOLOGIN").await;
    let (migrator, connect) = db.create_login_role().await;
    run(
        &pool,
        &format!("GRANT CREATE, USAGE ON SCHEMA public TO {migrator}"),
    )
    .await;
    let migrate_pool = pool_for(connect, 2).await;
    persistence::migrate(&migrate_pool).await.unwrap();
    apply_runtime_privileges(&migrate_pool, &runtime_role)
        .await
        .unwrap();
    assert_privileges_are_the_grants_file(&pool, &runtime_role).await;
    run(&pool, "REVOKE USAGE ON SCHEMA public FROM PUBLIC").await;
    let err = apply_runtime_privileges(&migrate_pool, &runtime_role)
        .await
        .expect_err("a runtime role without USAGE on the schema must fail the step");
    assert!(matches!(err, GrantsStepError::Refused(_)), "{err:?}");
    assert_eq!(
        err.to_string(),
        format!(
            "grants step: after granting, the role check refuses the runtime role, or its \
             privileges differ from the grants file; rolled back, nothing was granted: role \
             {runtime_role} lacks USAGE on schema public; grant it (GRANT USAGE ON SCHEMA \
             public TO {runtime_role}) as the schema's owner, or give the migrate role USAGE \
             WITH GRANT OPTION on it and rerun `skyoauth-service migrate`"
        )
    );
    // A migrate role with the schema owner's privileges grants it: the role
    // of the test URL, which created the database, once it also has the
    // privileges of the tables' owner.
    run(&pool, &format!("GRANT {migrator} TO CURRENT_USER")).await;
    apply_runtime_privileges(&pool, &runtime_role)
        .await
        .unwrap();
    assert_privileges_are_the_grants_file(&pool, &runtime_role).await;
    db.drop([pool, migrate_pool]).await;
}

/// A table of the schema without an entry in the grants file, and an entry
/// that names no table of the schema, each fail the step (R2 step 2): an
/// unlisted table would otherwise keep whatever it was granted, unchecked.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_grants_step_refuses_a_schema_the_grants_file_does_not_classify() {
    let (db, pool, runtime_role) = migrated_with_runtime_role().await;
    run(
        &pool,
        &format!(
            "CREATE TABLE unlisted (id text); \
             GRANT ALL ON unlisted TO {runtime_role}"
        ),
    )
    .await;
    let err = apply_runtime_privileges(&pool, &runtime_role)
        .await
        .expect_err("a table without an entry must fail the step");
    assert!(
        err.to_string()
            .contains("the grants file classifies no privileges for table(s) unlisted"),
        "{err}"
    );
    run(
        &pool,
        "DROP TABLE unlisted; DROP TABLE consumed_assertion CASCADE",
    )
    .await;
    let err = apply_runtime_privileges(&pool, &runtime_role)
        .await
        .expect_err("an entry without a table must fail the step");
    assert!(
        err.to_string().contains(
            "the grants file names table(s) consumed_assertion that schema public does not have"
        ),
        "{err}"
    );
    db.drop([pool]).await;
}

/// The backend and the value of `skyoauth.runtime_role` of the one
/// connection of `pool`.
async fn runtime_role_setting(pool: &PgPool) -> (i32, Option<String>) {
    sqlx::query_as(
        "SELECT pg_catalog.pg_backend_pid(), \
         pg_catalog.current_setting('skyoauth.runtime_role', true)",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// R13 (`docs/proposals/runtime-role-split.md`, rollout item 4): the grants
/// step passes the runtime role to the grants file in the
/// transaction-local `skyoauth.runtime_role`, which ends with the
/// transaction and restores the session's own value, so a pooled
/// connection that ran the step neither carries the runtime role's name
/// into its next use nor loses a value its session had set: after a
/// committed step, after one the role check refused (rolled back) and
/// after one the grants file's own check failed (`P0001`), the session
/// value set first (`prior`) is back. The pool has one connection, so each
/// read is on the connection that ran the step (its backend is compared
/// too). A session-level value (`set_config(…, false)`) would leave the
/// role's name after the commit; a step that cleared the setting (`RESET`,
/// or an empty value) would leave none.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_grants_step_leaves_no_runtime_role_setting_on_its_connection() {
    const PRIOR: &str = "prior";
    let (mut db, pool, runtime_role) = migrated_with_runtime_role().await;
    let one = pool_for(db.connect_options(), 1).await;
    sqlx::query("SELECT pg_catalog.set_config('skyoauth.runtime_role', $1, false)")
        .bind(PRIOR)
        .execute(&one)
        .await
        .unwrap();
    let (backend, before) = runtime_role_setting(&one).await;
    assert_eq!(before.as_deref(), Some(PRIOR));
    assert_ne!(runtime_role, PRIOR);

    apply_runtime_privileges(&one, &runtime_role).await.unwrap();
    let (after, setting) = runtime_role_setting(&one).await;
    assert_eq!(after, backend, "the pool replaced its connection");
    assert_eq!(setting.as_deref(), Some(PRIOR), "after a committed step");

    let writer = db.create_role("NOLOGIN").await;
    run(
        &pool,
        &format!(
            "GRANT DELETE ON tenant TO {writer}; \
             GRANT {writer} TO {runtime_role}"
        ),
    )
    .await;
    let err = apply_runtime_privileges(&one, &runtime_role)
        .await
        .expect_err("an inherited DELETE on tenant must refuse the step");
    assert!(matches!(err, GrantsStepError::Refused(_)), "{err}");
    let (after, setting) = runtime_role_setting(&one).await;
    assert_eq!(after, backend, "the pool replaced its connection");
    assert_eq!(setting.as_deref(), Some(PRIOR), "after a refused step");

    run(&pool, "CREATE TABLE unlisted (id text)").await;
    let err = apply_runtime_privileges(&one, &runtime_role)
        .await
        .expect_err("a table without an entry must fail the step");
    assert_eq!(sqlstate(err.database_error().unwrap()), "P0001", "{err}");
    let (after, setting) = runtime_role_setting(&one).await;
    assert_eq!(after, backend, "the pool replaced its connection");
    assert_eq!(setting.as_deref(), Some(PRIOR), "after a failed step");
    db.drop([pool, one]).await;
}

// ---------------------------------------------------------------------------
// Concurrent runs (R2 step 1).
// ---------------------------------------------------------------------------

/// A grants step started while another is in progress, its catalog changes
/// uncommitted, waits for it and then succeeds. Without the step's advisory
/// lock the second one updates the same catalog rows, waits for the first
/// transaction, and fails with `tuple concurrently updated` (XX000) once it
/// commits; the interleaving is forced here, not left to chance.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_grants_step_waits_for_one_in_progress_and_succeeds() {
    let (db, pool, runtime_role) = migrated_with_runtime_role().await;
    // The first step, run from the grants file as `apply_runtime_privileges`
    // runs it, and left uncommitted.
    let mut first = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_catalog.set_config('skyoauth.runtime_role', $1, true)")
        .bind(&runtime_role)
        .execute(&mut *first)
        .await
        .unwrap();
    sqlx::raw_sql(GRANTS_FILE)
        .execute(&mut *first)
        .await
        .unwrap();
    let second_pool = pool_for(db.connect_options(), 1).await;
    let second = {
        let (pool, role) = (second_pool.clone(), runtime_role.clone());
        tokio::spawn(async move { apply_runtime_privileges(&pool, &role).await })
    };
    // Wait until the second step is blocked on a lock: a bounded wait on an
    // observed condition, not a sleep that stands in for one.
    let deadline = Instant::now() + Duration::from_secs(30);
    let wait_event = loop {
        assert!(
            !second.is_finished(),
            "the second grants step finished while the first was in progress: {:?}",
            second.await.unwrap()
        );
        // The first step's session is idle in its transaction, so the one
        // other client backend of this database is the second step's.
        let waiting: Option<String> = sqlx::query_scalar(
            "SELECT wait_event FROM pg_catalog.pg_stat_activity \
             WHERE datname = current_database() AND backend_type = 'client backend' \
               AND pid <> pg_backend_pid() AND wait_event_type = 'Lock'",
        )
        .fetch_optional(&pool)
        .await
        .unwrap();
        if let Some(event) = waiting {
            break event;
        }
        if Instant::now() >= deadline {
            let activity: Vec<(Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
                "SELECT state, wait_event_type, wait_event FROM pg_catalog.pg_stat_activity \
                 WHERE datname = current_database() AND pid <> pg_backend_pid()",
            )
            .fetch_all(&pool)
            .await
            .unwrap();
            panic!("the second grants step never waited on a lock: {activity:?}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    first.commit().await.unwrap();
    let outcome = tokio::time::timeout(Duration::from_secs(30), second)
        .await
        .expect("the second grants step hung after the first committed")
        .unwrap();
    if let Err(err) = outcome {
        panic!("the second grants step (it waited on a {wait_event} lock) failed: {err}");
    }
    assert_privileges_are_the_grants_file(&pool, &runtime_role).await;
    db.drop([pool, second_pool]).await;
}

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

/// The URL `migrate` gets ([`TestDb::database_url`]) names the test's
/// database as sqlx parses it, which is how `migrate` reads it, whatever
/// `dbname` pairs the admin URL carries; the other pairs are kept, in order.
/// Needs no database.
#[test]
fn the_migrate_url_names_the_test_database_whatever_the_admin_url_says() {
    const DB: &str = "skyoauth_test_1_2_3";
    // The premise: sqlx takes a `dbname` pair over the path.
    let premise = PgConnectOptions::from_str("postgres://u@127.0.0.1:5432/a?dbname=b").unwrap();
    assert_eq!(premise.get_database(), Some("b"));
    for (admin_url, expected) in migrate_url_cases(DB) {
        let url = common::url_with_database(&admin_url, DB);
        assert_eq!(url, expected, "from {admin_url}");
        let parsed = PgConnectOptions::from_str(&url).unwrap();
        assert_eq!(parsed.get_database(), Some(DB), "from {admin_url}");
    }
}

/// Admin URLs and the migrate URL [`common::url_with_database`] makes of
/// each for the database `db`.
fn migrate_url_cases(db: &str) -> Vec<(String, String)> {
    let base = "postgres://u:p@127.0.0.1:5432";
    vec![
        (format!("{base}/admin"), format!("{base}/{db}")),
        (base.to_string(), format!("{base}/{db}")),
        (format!("{base}/admin?dbname=other"), format!("{base}/{db}")),
        (format!("{base}?dbname=other"), format!("{base}/{db}")),
        (
            format!("{base}/admin?db%6Eame=other"),
            format!("{base}/{db}"),
        ),
        (
            format!(
                "{base}/admin?sslmode=disable&dbname=other&application_name=a%20b\
                 &dbname=again&options[search_path]=x"
            ),
            format!("{base}/{db}?sslmode=disable&application_name=a%20b&options[search_path]=x"),
        ),
        (
            format!("{base}/admin?application_name=x&dbname=other"),
            format!("{base}/{db}?application_name=x"),
        ),
        // sqlx matches keys case-sensitively and ignores `DBNAME`.
        (
            format!("{base}/admin?DBNAME=other"),
            format!("{base}/{db}?DBNAME=other"),
        ),
    ]
}

/// [`MigrateConfig::from_lookup`], as `migrate` reads the URL, with
/// `migrate_url` as the migrate URL, a runtime role and nothing else: no
/// runtime URL, so an ambient `PGHOSTADDR` cannot make it a refusal.
fn migrate_config(migrate_url: &str) -> Result<MigrateConfig, ConfigError> {
    MigrateConfig::from_lookup(|var| match var {
        MIGRATE_URL_VAR => Some(migrate_url.to_string()),
        RUNTIME_ROLE_VAR => Some("skyoauth_runtime".to_string()),
        _ => None,
    })
}

/// `migrate` accepts the URL `migrate_command` gives it
/// ([`TestDb::database_url`]), read by [`MigrateConfig::from_lookup`] as the
/// child reads it, and connects to the test's database. The one exception
/// is an admin URL with a `DBNAME` pair: sqlx ignores it, so the URL keeps
/// it, and `MigrateConfig` refuses it as a query parameter it does not
/// support, so such a run fails at once instead of migrating. A `dbname`
/// pair, which `MigrateConfig` accepts and sqlx acts on, never reaches it:
/// the URL drops it. Needs no database.
#[test]
fn migrate_reads_the_migrate_url_and_refuses_a_dbname_pair_it_keeps() {
    const DB: &str = "skyoauth_test_1_2_3";
    // The premise: a `dbname` pair is accepted, and it wins over the path.
    let raw = migrate_config("postgres://u:p@127.0.0.1:5432/admin?dbname=other").unwrap();
    let debug = format!("{raw:?}");
    assert!(debug.contains(r#"database: Some("other")"#), "{debug}");
    let mut refused = 0;
    for (admin_url, _) in migrate_url_cases(DB) {
        let url = common::url_with_database(&admin_url, DB);
        match migrate_config(&url) {
            Ok(config) => {
                let debug = format!("{config:?}");
                assert!(
                    debug.contains("purpose: migrate")
                        && debug.contains(&format!("database: Some({DB:?})")),
                    "from {admin_url}: {debug}"
                );
                assert_eq!(config.runtime_role(), Some("skyoauth_runtime"));
            }
            Err(err) => {
                assert!(admin_url.contains("DBNAME="), "from {admin_url}: {err}");
                assert_eq!(err, ConfigError::UnsupportedQueryParameter(MIGRATE_URL_VAR));
                refused += 1;
            }
        }
    }
    assert_eq!(refused, 1);
}

fn all_output(output: &Output) -> String {
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    text
}

/// Concurrent `migrate` runs on a fresh database, then on a migrated one,
/// all succeed: sqlx's lock serializes the migrations, and the grants
/// step's own lock serializes the grants (R2 step 1). Without the latter
/// about a third of such runs fail with `tuple concurrently updated`.
#[test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
fn concurrent_migrate_runs_with_the_grants_step_all_succeed() {
    const RUNNERS: usize = 8;
    const ROUNDS: usize = 3;
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (mut db, pool) = runtime.block_on(async {
        let db = TestDb::create().await;
        let pool = db.pool().await;
        (db, pool)
    });
    let runtime_role = runtime.block_on(db.create_role("NOLOGIN"));
    let url = db.database_url();
    let mut failures = Vec::new();
    for round in 0..ROUNDS {
        let children: Vec<_> = (0..RUNNERS)
            .map(|_| {
                migrate_command(&url, &runtime_role)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .unwrap()
            })
            .collect();
        for child in children {
            let output = child.wait_with_output().unwrap();
            if !output.status.success() {
                failures.push(format!("round {round}: {}", all_output(&output)));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} concurrent migrate runs failed; the first: {}",
        failures.len(),
        RUNNERS * ROUNDS,
        failures[0]
    );
    runtime.block_on(async {
        assert_privileges_are_the_grants_file(&pool, &runtime_role).await;
        db.drop([pool]).await;
    });
}

// ---------------------------------------------------------------------------
// `migrate` with the migrate URL (R3).
// ---------------------------------------------------------------------------

/// `migrate` with the migrate URL grants the runtime role its privileges
/// after migrating, and re-applies them on every run, so a later run
/// revokes a grant added in between.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn migrate_with_the_migrate_url_applies_the_grants_on_every_run() {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let runtime_role = db.create_role("NOLOGIN").await;
    let url = db.database_url();
    let output = migrate_command(&url, &runtime_role).output().unwrap();
    let text = all_output(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("runtime role privileges applied"), "{text}");
    assert_privileges_are_the_grants_file(&pool, &runtime_role).await;
    run(
        &pool,
        &format!("GRANT DELETE ON audit_event TO {runtime_role}"),
    )
    .await;
    let output = migrate_command(&url, &runtime_role).output().unwrap();
    assert!(output.status.success(), "{}", all_output(&output));
    assert_privileges_are_the_grants_file(&pool, &runtime_role).await;
    db.drop([pool]).await;
}

/// `migrate` with the migrate URL exits non-zero, with the grants step's
/// error, when the step fails after migrating: here for a table the grants
/// file does not classify.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn migrate_exits_non_zero_when_the_grants_step_fails() {
    let (db, pool, runtime_role) = migrated_with_runtime_role().await;
    run(&pool, "CREATE TABLE unlisted (id text)").await;
    let output = migrate_command(&db.database_url(), &runtime_role)
        .output()
        .unwrap();
    let text = all_output(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(
        text.contains("granting the runtime role its privileges failed"),
        "{text}"
    );
    assert!(text.contains("classifies no privileges"), "{text}");
    assert!(!text.contains("runtime role privileges applied"), "{text}");
    db.drop([pool]).await;
}

/// `migrate` refuses a runtime role that is missing, is the migrate role or
/// has `CREATEROLE` before it migrates anything (R3), and says so.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn migrate_refuses_the_runtime_role_before_migrating() {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let migrate_role: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(&pool)
        .await
        .unwrap();
    let createrole = db.create_role("NOLOGIN CREATEROLE").await;
    let missing = format!("{createrole}_missing");
    let url = db.database_url();
    for (role, problem) in [
        (missing.as_str(), "names a role that does not exist"),
        (migrate_role.as_str(), "names the role of the migrate URL"),
        (
            createrole.as_str(),
            "names a role with CREATEROLE or a member of one",
        ),
    ] {
        let output = migrate_command(&url, role).output().unwrap();
        let text = all_output(&output);
        assert_eq!(output.status.code(), Some(1), "{role}: {text}");
        assert!(
            text.contains(&format!("SKYOAUTH_DATABASE_RUNTIME_ROLE {problem}")),
            "{role}: {text}"
        );
        assert!(text.contains("nothing was migrated"), "{role}: {text}");
        let migrated: Option<String> =
            sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations')::text")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(migrated, None, "{role}: the database was migrated");
    }
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// The runtime role refusals of `check_runtime_role` (R3).
// ---------------------------------------------------------------------------

/// A fresh database, a login role that is not a superuser and has no
/// attribute to stand for the migrate role (the check reads only the
/// catalog), and a pool connected as it.
async fn with_migrate_login() -> (TestDb, PgPool, PgPool, String) {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let (migrate_role, connect) = db.create_login_role().await;
    let migrate_pool = pool_for(connect, 2).await;
    (db, pool, migrate_pool, migrate_role)
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_runtime_role_check_accepts_a_role_that_is_none_of_the_refused() {
    let (mut db, pool, migrate_pool, _) = with_migrate_login().await;
    for attributes in ["NOLOGIN", "NOLOGIN NOINHERIT", "LOGIN"] {
        let role = db.create_role(attributes).await;
        let result = check_runtime_role(&migrate_pool, &role).await;
        assert!(result.is_ok(), "{attributes}: {result:?}");
    }
    db.drop([pool, migrate_pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_runtime_role_check_refuses_a_missing_role() {
    let (db, pool, migrate_pool, migrate_role) = with_migrate_login().await;
    let result = check_runtime_role(&migrate_pool, &format!("{migrate_role}_missing")).await;
    assert!(
        matches!(result, Err(RuntimeRoleError::NotFound)),
        "{result:?}"
    );
    db.drop([pool, migrate_pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_runtime_role_check_refuses_the_migrate_role() {
    let (db, pool, migrate_pool, migrate_role) = with_migrate_login().await;
    let result = check_runtime_role(&migrate_pool, &migrate_role).await;
    assert!(
        matches!(result, Err(RuntimeRoleError::IsMigrateRole)),
        "{result:?}"
    );
    db.drop([pool, migrate_pool]).await;
}

/// The cluster's bootstrap superuser (OID 10), which is also a member of
/// every role and has `CREATEROLE`: the superuser refusal is the one
/// reported.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_runtime_role_check_refuses_a_superuser() {
    let (db, pool, migrate_pool, _) = with_migrate_login().await;
    let superuser: String =
        sqlx::query_scalar("SELECT rolname::text FROM pg_catalog.pg_roles WHERE oid = 10")
            .fetch_one(&pool)
            .await
            .unwrap();
    let result = check_runtime_role(&migrate_pool, &superuser).await;
    assert!(
        matches!(result, Err(RuntimeRoleError::Superuser)),
        "{result:?}"
    );
    db.drop([pool, migrate_pool]).await;
}

/// Set (non-empty) to make
/// `the_runtime_role_check_refuses_members_of_a_superuser_role` fail rather
/// than skip when the role of `SKYOAUTH_IT_DATABASE_URL` is not a
/// superuser. CI sets it in `service-nextest` and `rust-coverage`, whose
/// role is the image's superuser.
const REQUIRE_SUPERUSER_VAR: &str = "SKYOAUTH_IT_REQUIRE_SUPERUSER";

/// A superuser role other than the bootstrap superuser, and members of it
/// with and without `INHERIT`: a member is refused as a superuser too.
/// Creating a superuser role needs a superuser, the one test here that
/// does; run by another role it prints a notice and passes, unless
/// `SKYOAUTH_IT_REQUIRE_SUPERUSER` is set. The notice goes to standard
/// error, which nextest shows only with `--no-capture` or
/// `--success-output`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_runtime_role_check_refuses_members_of_a_superuser_role() {
    let (mut db, pool, migrate_pool, _) = with_migrate_login().await;
    let can_create_superusers: bool =
        sqlx::query_scalar("SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = current_user")
            .fetch_one(&pool)
            .await
            .unwrap();
    if !can_create_superusers {
        db.drop([pool, migrate_pool]).await;
        let required = std::env::var_os(REQUIRE_SUPERUSER_VAR).is_some_and(|v| !v.is_empty());
        assert!(
            !required,
            "{REQUIRE_SUPERUSER_VAR} is set, but the role of SKYOAUTH_IT_DATABASE_URL is not a \
             superuser and cannot create the superuser role this test needs"
        );
        eprintln!(
            "NOTICE: the role of SKYOAUTH_IT_DATABASE_URL is not a superuser: the refusal of members of a superuser role was NOT tested (set SKYOAUTH_IT_REQUIRE_SUPERUSER to fail instead)"
        );
        return;
    }
    let superuser = db.create_role("NOLOGIN SUPERUSER").await;
    let inheriting = db.create_role("NOLOGIN").await;
    let not_inheriting = db.create_role("NOLOGIN NOINHERIT").await;
    run(
        &pool,
        &format!(
            "GRANT {superuser} TO {inheriting}; \
             GRANT {superuser} TO {not_inheriting}"
        ),
    )
    .await;
    for role in [&superuser, &inheriting, &not_inheriting] {
        let result = check_runtime_role(&migrate_pool, role).await;
        assert!(
            matches!(result, Err(RuntimeRoleError::Superuser)),
            "{role}: {result:?}"
        );
    }
    db.drop([pool, migrate_pool]).await;
}

/// A role with `CREATEROLE`, and a member (without `INHERIT`) of one.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_runtime_role_check_refuses_createrole_and_its_members() {
    let (mut db, pool, migrate_pool, _) = with_migrate_login().await;
    let creator = db.create_role("NOLOGIN CREATEROLE").await;
    let member = db.create_role("NOLOGIN NOINHERIT").await;
    run(&pool, &format!("GRANT {creator} TO {member}")).await;
    for role in [&creator, &member] {
        let result = check_runtime_role(&migrate_pool, role).await;
        assert!(
            matches!(result, Err(RuntimeRoleError::CreateRole)),
            "{role}: {result:?}"
        );
    }
    db.drop([pool, migrate_pool]).await;
}

/// A member of the migrate role: directly with and without `INHERIT`, and
/// through another role.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_runtime_role_check_refuses_members_of_the_migrate_role() {
    let (mut db, pool, migrate_pool, migrate_role) = with_migrate_login().await;
    let inheriting = db.create_role("NOLOGIN").await;
    let not_inheriting = db.create_role("NOLOGIN NOINHERIT").await;
    let middle = db.create_role("NOLOGIN").await;
    let indirect = db.create_role("NOLOGIN").await;
    run(
        &pool,
        &format!(
            "GRANT {migrate_role} TO {inheriting}; \
             GRANT {migrate_role} TO {not_inheriting}; \
             GRANT {migrate_role} TO {middle}; \
             GRANT {middle} TO {indirect}"
        ),
    )
    .await;
    for role in [&inheriting, &not_inheriting, &indirect] {
        let result = check_runtime_role(&migrate_pool, role).await;
        assert!(
            matches!(result, Err(RuntimeRoleError::MemberOfMigrateRole)),
            "{role}: {result:?}"
        );
    }
    db.drop([pool, migrate_pool]).await;
}

// ---------------------------------------------------------------------------
// DELETE on service_grant (section 4, F6; ADR-008 item 3).
// ---------------------------------------------------------------------------

/// A tenant with a workload and a service principal, a source, one enabled
/// binding, an audience and three grants with their list rows: a disabled
/// direct grant (`grt_off`), an enabled direct grant (`grt_on`) and a
/// disabled, dormant impersonation grant (`grt_imp`).
const GRANT_SEED: &str = r#"
    INSERT INTO tenant VALUES ('ten_a', 'a', 'ns_a', 'enabled');
    INSERT INTO principal VALUES
        ('wld_1', 'ten_a', 'workload', 'w1', 'enabled'),
        ('svc_1', 'ten_a', 'service', 's1', 'enabled');
    INSERT INTO egress_allowlist_entry VALUES
        ('egr_seed_1', 'oidc_discovery', 'https://token.actions.githubusercontent.com/.well-known/openid-configuration', 'enabled');
    INSERT INTO resource_server VALUES ('rs_1', 'api-1', 'API 1', '["wif"]', '["read"]', '[]', 'enabled');
    INSERT INTO audience_tenant_assignment VALUES ('ata_1', 'rs_1', 'ten_a', '["wif"]', '["read"]', '[]', 'enabled');
    INSERT INTO trust_source VALUES
        ('src_gh', 'ten_a', 'github', 'oidc_discovery', 'https://token.actions.githubusercontent.com',
         'https://token.actions.githubusercontent.com/.well-known/openid-configuration',
         NULL, NULL, NULL, NULL, NULL, NULL, NULL,
         '["https://identity.example.com"]', '["RS256"]', '{}', 'on_demand_jwt', NULL, 'single_use', 'enabled');
    INSERT INTO principal_binding VALUES
        ('bnd_1', 'ten_a', 'live', 'src_gh', 'generic_production', '{"sub": "repo:1"}', 'wld_1', 'enabled');
    INSERT INTO service_identity VALUES ('svc_1', 'ten_a', 'deployer', '["read"]', '{}', 'enabled');
    INSERT INTO service_identity_resource_server VALUES ('svc_1', 'ten_a', 'rs_1');
    INSERT INTO service_grant VALUES
        ('grt_off', 'ten_a', 'retired', 'wld_1', NULL, 'direct', '["read"]', NULL, '{}', 300, NULL, 'disabled', 'not_required'),
        ('grt_on', 'ten_a', 'live', 'wld_1', NULL, 'direct', '["read"]', NULL, '{}', 300, NULL, 'enabled', 'not_required'),
        ('grt_imp', 'ten_a', 'dormant', 'wld_1', 'svc_1', 'impersonation', '["read"]', NULL, '{}', 300, NULL, 'disabled', 'requires_reapproval');
    INSERT INTO service_grant_binding VALUES
        ('grt_off', 'bnd_1', 'ten_a', 'wld_1'),
        ('grt_on', 'bnd_1', 'ten_a', 'wld_1'),
        ('grt_imp', 'bnd_1', 'ten_a', 'wld_1');
    INSERT INTO service_grant_resource_server VALUES
        ('grt_off', 'ten_a', 'rs_1'), ('grt_on', 'ten_a', 'rs_1'), ('grt_imp', 'ten_a', 'rs_1')"#;

/// Deletes the row of grant `id` alone as the login of `pool`. The privilege
/// is checked first, then the `0006` row guard, which runs before the
/// foreign keys that the grant's list rows hold (they are checked after the
/// row is deleted); the `0009` guard keeps an impersonation grant's list
/// rows, so its grant row is deleted alone.
async fn delete_grant_row(pool: &PgPool, id: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM service_grant WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .map(drop)
}

/// The runtime role deletes service grants as section 4 and F6 say, now
/// that the grant delete writer exists (#235): the registry's
/// `delete_service_grant`, run as the runtime role, deletes a disabled
/// grant other than an impersonation grant with its list rows, and refuses
/// an enabled or an impersonation grant with the guards' `SK001`
/// ([`RegistryError::Guard`]), never a missing privilege (`42501`). The
/// expectation is section 4's, not the grants file's: a grants file
/// without `DELETE` on `service_grant` fails here. A delete by the runtime
/// role also needs the tenant's authority lock (`0021`), so the deletes
/// after the first run on a session that holds it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_runtime_role_deletes_service_grants_as_section_4_says() {
    let (mut db, pool, runtime_role) = migrated_with_runtime_role().await;
    run(&pool, GRANT_SEED).await;
    apply_runtime_privileges(&pool, &runtime_role)
        .await
        .unwrap();
    let (_, login_pool) = runtime_login(&mut db, &pool, &runtime_role).await;
    let revision_of = |id: &'static str| {
        let pool = &pool;
        async move {
            sqlx::query_scalar::<_, i64>("SELECT revision FROM service_grant WHERE id = $1")
                .bind(id)
                .fetch_one(pool)
                .await
                .unwrap()
        }
    };
    let list_rows = |table: &'static str| {
        let pool = &pool;
        async move {
            sqlx::query_scalar::<_, String>(AssertSqlSafe(format!(
                "SELECT grant_id FROM {table} ORDER BY grant_id"
            )))
            .fetch_all(pool)
            .await
            .unwrap()
        }
    };
    // Without the tenant's authority lock the delete is refused, before the
    // row guard.
    let err = delete_grant_row(&login_pool, "grt_off").await.unwrap_err();
    assert_eq!(sqlstate(&err), "SK001", "{err}");
    assert_eq!(
        err.as_database_error().unwrap().message(),
        "a write of service_grant without its authority lock"
    );
    // One connection, holding the lock for its session: it covers
    // `delete_service_grant`'s own transaction too.
    let locked_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with((*login_pool.connect_options()).clone())
        .await
        .unwrap();
    run(
        &locked_pool,
        "SELECT pg_advisory_lock(1397446996, hashtext('ten_a'))",
    )
    .await;
    // The `0006` row guard, not the privilege, refuses the grant row of an
    // enabled or an impersonation grant.
    for (id, message) in [
        (
            "grt_on",
            "only a disabled row of service_grant may be deleted",
        ),
        (
            "grt_imp",
            "an impersonation grant of service_grant is never deleted",
        ),
    ] {
        let err = delete_grant_row(&locked_pool, id).await.unwrap_err();
        assert_eq!(sqlstate(&err), "SK001", "{id}: {err}");
        assert_eq!(err.as_database_error().unwrap().message(), message, "{id}");
    }
    // The writer: the same two refused by a guard, whole, and the disabled
    // direct grant deleted with its list rows.
    for id in ["grt_on", "grt_imp"] {
        let revision = revision_of(id).await;
        let result = delete_service_grant(&locked_pool, "ten_a", id, revision).await;
        assert!(
            matches!(result, Err(RegistryError::Guard)),
            "{id}: {result:?}"
        );
    }
    let revision = revision_of("grt_off").await;
    delete_service_grant(&locked_pool, "ten_a", "grt_off", revision)
        .await
        .unwrap();
    let grants: Vec<String> = sqlx::query_scalar("SELECT id FROM service_grant ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(grants, ["grt_imp", "grt_on"]);
    for table in ["service_grant_binding", "service_grant_resource_server"] {
        assert_eq!(list_rows(table).await, ["grt_imp", "grt_on"], "{table}");
    }
    db.drop([pool, login_pool, locked_pool]).await;
}
