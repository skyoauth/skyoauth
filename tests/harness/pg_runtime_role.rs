//! Tests of the harness's runtime role (`tests/src/pg.rs`;
//! `docs/proposals/runtime-role-split.md`, PR 2b): one role per test
//! database, which holds the grants file's privileges in that database and
//! in no other, so that R8's refusal of a role with privileges in another
//! database of the cluster does not fire in the template's copies, their
//! sibling databases or a rebuilt template; and a runtime pool whose login
//! inherits it. They test the harness, not the service, so they are not
//! scenario tests: no name here matches `a\d\d_`, and no stage of
//! `tests/conformance/scenarios.toml` lists them (layout §3: the registry
//! checks only scenario-named tests).

use std::collections::BTreeSet;

use skyoauth_scenarios::pg::{INSUFFICIENT_PRIVILEGE, TestDb};
use skyoauth_service::persistence::{self, PgPool};

/// Every privilege `grantee` holds directly on the schema of `pool`, its
/// tables and their columns, as `schema privilege`, `table privilege` or
/// `table.column privilege`.
async fn direct_privileges(pool: &PgPool, grantee: &str) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname || ' ' || a.privilege_type
         FROM pg_class c, aclexplode(c.relacl) a
         WHERE c.relnamespace = to_regnamespace(quote_ident(current_schema()))
           AND a.grantee = to_regrole(quote_ident($1))
         UNION ALL
         SELECT c.relname || '.' || t.attname || ' ' || a.privilege_type
         FROM pg_class c
         JOIN pg_attribute t ON t.attrelid = c.oid, aclexplode(t.attacl) a
         WHERE c.relnamespace = to_regnamespace(quote_ident(current_schema()))
           AND a.grantee = to_regrole(quote_ident($1))
         UNION ALL
         SELECT 'schema ' || a.privilege_type
         FROM pg_namespace n, aclexplode(n.nspacl) a
         WHERE n.oid = to_regnamespace(quote_ident(current_schema()))
           AND a.grantee = to_regrole(quote_ident($1))",
    )
    .bind(grantee)
    .fetch_all(pool)
    .await
    .unwrap();
    rows.into_iter().collect()
}

/// The databases of the cluster in which `role` owns objects or holds
/// privileges (`pg_shdepend`), or which it owns: the catalog R8 reads for
/// its refusal of a role that reaches another database.
async fn databases_of(pool: &PgPool, role: &str) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT d.datname::text FROM pg_database d
         WHERE d.datdba = to_regrole(quote_ident($1)) OR EXISTS (
             SELECT FROM pg_shdepend sd
             WHERE sd.refclassid = 'pg_authid'::regclass
               AND sd.refobjid = to_regrole(quote_ident($1)) AND sd.dbid = d.oid)",
    )
    .bind(role)
    .fetch_all(pool)
    .await
    .unwrap();
    rows.into_iter().collect()
}

/// The roles whose privileges a database holds in the schema, as ACL
/// grantees of the schema itself, its tables and its columns; `PUBLIC`, the
/// current user and the schema's owner are left out. The ACLs are read
/// independently: a table whose every column has an ACL of its own still
/// shows its table ACL.
async fn grantees(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT g.rolname::text
         FROM pg_class c, aclexplode(c.relacl) a
         JOIN pg_roles g ON g.oid = a.grantee
         WHERE c.relnamespace = to_regnamespace(quote_ident(current_schema()))
           AND g.rolname <> current_user
         UNION
         SELECT g.rolname::text
         FROM pg_class c
         JOIN pg_attribute t ON t.attrelid = c.oid AND t.attnum > 0, aclexplode(t.attacl) a
         JOIN pg_roles g ON g.oid = a.grantee
         WHERE c.relnamespace = to_regnamespace(quote_ident(current_schema()))
           AND g.rolname <> current_user
         UNION
         SELECT g.rolname::text
         FROM pg_namespace n, aclexplode(n.nspacl) a
         JOIN pg_roles g ON g.oid = a.grantee
         WHERE n.oid = to_regnamespace(quote_ident(current_schema()))
           AND g.oid <> n.nspowner AND g.rolname <> current_user",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    rows.into_iter().collect()
}

/// `grantees` and `direct_privileges` see a table-level grantee of a table
/// whose every column has an ACL of its own, a column-level grantee of the
/// same table, and a role that holds only `USAGE` on the schema.
#[tokio::test]
async fn the_grantees_scan_reads_schema_table_and_column_acls_independently() {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let (table_role, table_pool) = db.create_login_role(&[], 1).await;
    let (column_role, column_pool) = db.create_login_role(&[], 1).await;
    let (schema_role, schema_pool) = db.create_login_role(&[], 1).await;
    let schema: String = sqlx::query_scalar("SELECT current_schema()::text")
        .fetch_one(&pool)
        .await
        .unwrap();
    for statement in [
        "CREATE TABLE grantee_probe (a int, b int)".to_string(),
        format!("GRANT SELECT ON grantee_probe TO {table_role}"),
        format!("GRANT UPDATE (a, b) ON grantee_probe TO {column_role}"),
        format!("GRANT USAGE ON SCHEMA {schema} TO {schema_role}"),
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
            .execute(&pool)
            .await
            .unwrap();
    }
    for (role, expected) in [
        (&table_role, vec!["grantee_probe SELECT"]),
        (
            &column_role,
            vec!["grantee_probe.a UPDATE", "grantee_probe.b UPDATE"],
        ),
        (&schema_role, vec!["schema USAGE"]),
    ] {
        assert_eq!(
            direct_privileges(&pool, role).await,
            expected.into_iter().map(String::from).collect(),
            "{role}"
        );
    }
    assert_eq!(
        grantees(&pool).await,
        BTreeSet::from([table_role, column_role, schema_role])
    );
    db.drop([pool, table_pool, column_pool, schema_pool]).await;
}

/// Two sibling copies of the template each get their own runtime role,
/// named after the database, which holds the grants file's privileges in
/// that database and reaches no other: not the sibling, not the template.
/// The template, and a fresh copy made after both, hold no privileges of
/// any role but the owner's, so a rebuilt template has none either. The
/// grants step converges, both roles pass the server's runtime role check,
/// and the role is dropped with its database.
#[tokio::test]
async fn each_database_has_its_own_runtime_role_and_reaches_no_other() {
    let mut first = TestDb::create().await;
    let mut second = TestDb::create().await;
    let first_pool = first.pool().await;
    let second_pool = second.pool().await;
    let first_role = first.runtime_role().await;
    let second_role = second.runtime_role().await;
    let first_name: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&first_pool)
        .await
        .unwrap();
    let second_name: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&second_pool)
        .await
        .unwrap();
    assert_eq!(first_role, format!("{first_name}_runtime"));
    assert_eq!(second_role, format!("{second_name}_runtime"));

    assert_eq!(
        databases_of(&first_pool, &first_role).await,
        BTreeSet::from([first_name.clone()])
    );
    assert_eq!(
        databases_of(&first_pool, &second_role).await,
        BTreeSet::from([second_name.clone()])
    );
    assert_eq!(
        grantees(&first_pool).await,
        BTreeSet::from([first_role.clone()])
    );
    assert_eq!(
        grantees(&second_pool).await,
        BTreeSet::from([second_role.clone()])
    );
    persistence::check_runtime_role(&first_pool, &first_role)
        .await
        .unwrap();
    persistence::check_runtime_role(&second_pool, &second_role)
        .await
        .unwrap();

    // The template, and a copy made now, hold no runtime grants.
    let third = TestDb::create().await;
    let third_pool = third.pool().await;
    assert_eq!(grantees(&third_pool).await, BTreeSet::new());
    let templates: Vec<String> = sqlx::query_scalar(
        "SELECT datname::text FROM pg_database WHERE starts_with(datname, 'skyoauth_scn_tpl_')",
    )
    .fetch_all(&third_pool)
    .await
    .unwrap();
    assert!(!templates.is_empty());
    for role in [&first_role, &second_role] {
        let reached = databases_of(&third_pool, role).await;
        assert!(
            templates.iter().all(|template| !reached.contains(template)),
            "{role} reaches a template: {reached:?}"
        );
    }

    let copied = direct_privileges(&first_pool, &first_role).await;
    assert!(copied.contains("tenant SELECT"), "{copied:?}");
    assert_eq!(first.runtime_role().await, first_role);
    assert_eq!(direct_privileges(&first_pool, &first_role).await, copied);

    first.drop([first_pool]).await;
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_roles WHERE rolname = $1")
        .bind(&first_role)
        .fetch_one(&second_pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
    second.drop([second_pool]).await;
    third.drop([third_pool]).await;
}

/// The runtime pool connects as a login that inherits its database's
/// runtime role and holds nothing directly; both pass the server's runtime
/// role check, and the login is refused what the grants file withholds.
#[tokio::test]
async fn the_runtime_pool_inherits_the_grants_file() {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let (login, runtime) = db.runtime_pool(2).await;
    // The name only: `runtime_role()` would reapply the grants and could
    // repair a pool that was initialized wrongly before the assertions.
    let group = db.runtime_role_name();
    let (current, inherit, can_login, member): (String, bool, bool, bool) = sqlx::query_as(
        "SELECT current_user::text, r.rolinherit, r.rolcanlogin,
                pg_has_role(current_user, $1, 'USAGE')
         FROM pg_roles r WHERE r.rolname = current_user",
    )
    .bind(&group)
    .fetch_one(&runtime)
    .await
    .unwrap();
    assert_eq!(
        (current.as_str(), inherit, can_login, member),
        (login.as_str(), true, true, true)
    );
    assert!(direct_privileges(&pool, &login).await.is_empty());
    let group_login: bool =
        sqlx::query_scalar("SELECT rolcanlogin FROM pg_roles WHERE rolname = $1")
            .bind(&group)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!group_login);
    persistence::check_runtime_role(&pool, &group)
        .await
        .unwrap();
    persistence::check_runtime_role(&pool, &login)
        .await
        .unwrap();

    let tenants: i64 = sqlx::query_scalar("SELECT count(*) FROM tenant")
        .fetch_one(&runtime)
        .await
        .unwrap();
    assert_eq!(tenants, 0);
    for sql in [
        "DELETE FROM audit_event",
        "SELECT count(*) FROM consumed_assertion",
        "UPDATE tenant SET secret_namespace = secret_namespace",
    ] {
        let err = sqlx::raw_sql(sql).execute(&runtime).await.expect_err(sql);
        let code = err
            .as_database_error()
            .and_then(|e| e.code())
            .map(|code| code.into_owned());
        assert_eq!(
            code.as_deref(),
            Some(INSUFFICIENT_PRIVILEGE),
            "{sql}: {err}"
        );
    }
    db.drop([pool, runtime]).await;
}
