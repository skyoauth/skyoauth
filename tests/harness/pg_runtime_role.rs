//! Tests of the harness's runtime role (`tests/src/pg.rs`;
//! `docs/proposals/runtime-role-split.md`, PR 2b): one role per test
//! database, which holds the grants file's privileges in that database and
//! in no other, so that R8's refusal of a role with privileges in another
//! database of the cluster does not fire in the template's copies, their
//! sibling databases or a rebuilt template; and a runtime pool whose login
//! inherits it, and of the URL rewrite that gives a server process that
//! login (`login_url`, which needs no database). They test the harness, not the service, so they are not
//! scenario tests: no name here matches `a\d\d_`, and no stage of
//! `tests/conformance/scenarios.toml` lists them (layout §3: the registry
//! checks only scenario-named tests).

use std::collections::BTreeSet;

use skyoauth_scenarios::pg::{INSUFFICIENT_PRIVILEGE, TestDb, login_url};
use skyoauth_service::persistence::{self, PgPool, RoleSubject};
use sqlx::postgres::PgConnectOptions;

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

/// The roles, other than the current user, that an ACL of the application
/// schema (`current_schema()`) or of the current database names: on the
/// schema, a table, a column, a sequence, a function or a type of it, a
/// default privilege (for the schema or global), or the database itself
/// (`CONNECT`, `TEMP`). `PUBLIC` is not a role, the owner's own entry is
/// left out, and so is the schema owner's.
///
/// Two scans, joined. `pg_shdepend` (`deptype` `a`, one row for each object
/// and role an ACL names) finds a kind of object that nobody thought of, but
/// PostgreSQL records no dependency on a pinned role, and every predefined
/// role (`pg_monitor`, `pg_read_all_data`, ...) is pinned; so the ACL
/// column of each catalog that holds one is read directly as well, for the
/// application schema and the current database only. A predefined role
/// named by an ACL in another schema of the database is therefore not
/// found; the migrations create no other schema.
async fn grantees(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT r.rolname::text
         FROM pg_shdepend sd
         JOIN pg_roles r ON r.oid = sd.refobjid
         WHERE sd.refclassid = 'pg_authid'::regclass
           AND sd.deptype = 'a'
           AND (sd.dbid = (SELECT oid FROM pg_database WHERE datname = current_database())
                OR (sd.classid = 'pg_database'::regclass
                    AND sd.objid = (SELECT oid FROM pg_database
                                    WHERE datname = current_database())))
           AND r.rolname <> current_user
         UNION
         SELECT g.rolname::text
         FROM pg_class c, aclexplode(c.relacl) a JOIN pg_roles g ON g.oid = a.grantee
         WHERE c.relnamespace = to_regnamespace(quote_ident(current_schema()))
           AND g.rolname <> current_user
         UNION
         SELECT g.rolname::text
         FROM pg_class c JOIN pg_attribute t ON t.attrelid = c.oid AND t.attnum > 0,
              aclexplode(t.attacl) a JOIN pg_roles g ON g.oid = a.grantee
         WHERE c.relnamespace = to_regnamespace(quote_ident(current_schema()))
           AND g.rolname <> current_user
         UNION
         SELECT g.rolname::text
         FROM pg_namespace n, aclexplode(n.nspacl) a JOIN pg_roles g ON g.oid = a.grantee
         WHERE n.oid = to_regnamespace(quote_ident(current_schema()))
           AND g.oid <> n.nspowner AND g.rolname <> current_user
         UNION
         SELECT g.rolname::text
         FROM pg_proc p, aclexplode(p.proacl) a JOIN pg_roles g ON g.oid = a.grantee
         WHERE p.pronamespace = to_regnamespace(quote_ident(current_schema()))
           AND g.rolname <> current_user
         UNION
         SELECT g.rolname::text
         FROM pg_type t, aclexplode(t.typacl) a JOIN pg_roles g ON g.oid = a.grantee
         WHERE t.typnamespace = to_regnamespace(quote_ident(current_schema()))
           AND g.rolname <> current_user
         UNION
         SELECT g.rolname::text
         FROM pg_default_acl d, aclexplode(d.defaclacl) a JOIN pg_roles g ON g.oid = a.grantee
         WHERE d.defaclnamespace IN (0, to_regnamespace(quote_ident(current_schema())))
           AND g.rolname <> current_user
         UNION
         SELECT g.rolname::text
         FROM pg_database d, aclexplode(d.datacl) a JOIN pg_roles g ON g.oid = a.grantee
         WHERE d.datname = current_database()
           AND g.oid <> d.datdba AND g.rolname <> current_user",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    rows.into_iter().collect()
}

/// The roles, other than the owner, that the database-level ACL of
/// `template` names: the template the test's database was copied from
/// ([`TestDb::template`]). PostgreSQL does not copy that ACL when it clones
/// a database, and the dependency a database-level grant records has no
/// database of its own, so neither a fresh copy nor the per-database
/// dependency check can see a stale grant on a template. Only that one:
/// the cluster retains the templates of other roles and other migration
/// sets, which this run neither builds nor copies.
async fn template_acl_grantees(pool: &PgPool, template: &str) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT g.rolname::text
         FROM pg_database d, aclexplode(d.datacl) a JOIN pg_roles g ON g.oid = a.grantee
         WHERE d.datname = $1 AND g.oid <> d.datdba",
    )
    .bind(template)
    .fetch_all(pool)
    .await
    .unwrap();
    rows.into_iter().collect()
}

/// The number of ACL entries that name `role`, in any database of the
/// cluster and on any kind of object (`pg_shdepend`, `deptype` `a`).
async fn acl_entries_naming(pool: &PgPool, role: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_shdepend
         WHERE refclassid = 'pg_authid'::regclass
           AND refobjid = to_regrole(quote_ident($1)) AND deptype = 'a'",
    )
    .bind(role)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// `grantees` finds a role of every kind of ACL entry: on a table, a column
/// of a table whose every column has an ACL, the schema, a sequence, a
/// function, a type, a default privilege and the database; for a login role
/// and for a predefined role, which `pg_shdepend` does not record (it is
/// pinned); and `direct_privileges` reads the exact relation, column and
/// schema entries.
#[tokio::test]
async fn the_grantees_scan_finds_a_role_of_every_kind_of_acl_entry() {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let schema: String = sqlx::query_scalar("SELECT current_schema()::text")
        .fetch_one(&pool)
        .await
        .unwrap();
    let database: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&pool)
        .await
        .unwrap();
    for statement in [
        "CREATE TABLE grantee_probe (a int, b int)",
        "CREATE SEQUENCE grantee_sequence",
        "CREATE FUNCTION grantee_function() RETURNS int LANGUAGE sql AS 'SELECT 1'",
        "CREATE TYPE grantee_type AS ENUM ('x')",
    ] {
        sqlx::raw_sql(statement).execute(&pool).await.unwrap();
    }
    // One predefined role for each kind, so that a missing scan names it.
    let kinds = [
        (
            "table",
            "GRANT SELECT ON grantee_probe TO {role}",
            "pg_monitor",
        ),
        (
            "column",
            "GRANT UPDATE (a, b) ON grantee_probe TO {role}",
            "pg_read_all_data",
        ),
        (
            "schema",
            "GRANT USAGE ON SCHEMA {schema} TO {role}",
            "pg_write_all_data",
        ),
        (
            "sequence",
            "GRANT USAGE ON SEQUENCE grantee_sequence TO {role}",
            "pg_read_all_settings",
        ),
        (
            "function",
            "GRANT EXECUTE ON FUNCTION grantee_function() TO {role}",
            "pg_read_all_stats",
        ),
        (
            "type",
            "GRANT USAGE ON TYPE grantee_type TO {role}",
            "pg_stat_scan_tables",
        ),
        (
            "default",
            "ALTER DEFAULT PRIVILEGES IN SCHEMA {schema} GRANT SELECT ON TABLES TO {role}",
            "pg_signal_backend",
        ),
        (
            "database",
            "GRANT CONNECT ON DATABASE {database} TO {role}",
            "pg_read_server_files",
        ),
    ];
    let mut roles = std::collections::BTreeMap::new();
    let mut predefined = BTreeSet::new();
    let mut pools = vec![pool.clone()];
    for (kind, statement, predefined_role) in kinds {
        let (role, role_pool) = db.create_login_role(&[], 1).await;
        for grantee in [role.as_str(), predefined_role] {
            let statement = statement
                .replace("{role}", grantee)
                .replace("{schema}", &schema)
                .replace("{database}", &database);
            sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
                .execute(&pool)
                .await
                .unwrap();
        }
        assert!(acl_entries_naming(&pool, &role).await > 0, "{kind}");
        // Pinned: the dependency scan cannot see this one.
        assert_eq!(
            acl_entries_naming(&pool, predefined_role).await,
            0,
            "{predefined_role} is no longer pinned"
        );
        roles.insert(kind, role);
        predefined.insert(predefined_role.to_string());
        pools.push(role_pool);
    }
    assert_eq!(
        grantees(&pool).await,
        roles
            .values()
            .cloned()
            .chain(predefined)
            .collect::<BTreeSet<_>>()
    );
    for (kind, expected) in [
        ("table", vec!["grantee_probe SELECT"]),
        (
            "column",
            vec!["grantee_probe.a UPDATE", "grantee_probe.b UPDATE"],
        ),
        ("schema", vec!["schema USAGE"]),
    ] {
        assert_eq!(
            direct_privileges(&pool, &roles[kind]).await,
            expected.into_iter().map(String::from).collect(),
            "{kind}"
        );
    }
    db.drop(pools).await;
}

/// Two sibling copies of the template each get their own runtime role,
/// named after the database, which holds the grants file's privileges in
/// that database and reaches no other: not the sibling, not the template.
/// The template, and a fresh copy made after both, have no ACL entry that
/// names a role but the owner's, on any kind of object, so a rebuilt
/// template has none either. The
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

    // The template, and a copy made now, hold no runtime grants. The ACL
    // read is of the template these copies come from; the runtime roles
    // reach no template at all.
    let third = TestDb::create().await;
    let third_pool = third.pool().await;
    assert_eq!(grantees(&third_pool).await, BTreeSet::new());
    let templates: Vec<String> = sqlx::query_scalar(
        "SELECT datname::text FROM pg_database WHERE starts_with(datname, 'skyoauth_scn_tpl_')",
    )
    .fetch_all(&third_pool)
    .await
    .unwrap();
    let template = third.template();
    assert_eq!((first.template(), second.template()), (template, template));
    assert!(
        templates.iter().any(|name| name == template),
        "{template} is not among {templates:?}"
    );
    assert_eq!(
        template_acl_grantees(&third_pool, template).await,
        BTreeSet::new()
    );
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
/// runtime role and is named by no ACL entry of any kind (`pg_shdepend`);
/// both pass the server's runtime role check, a connection of the pool
/// passes R8's role check of its login (`check_role`,
/// `RoleSubject::CurrentUser`) with no warning, and the login is refused
/// what the grants file withholds.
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
    // The login is named by no ACL entry of any kind, anywhere in the
    // cluster; the group is the only role an ACL of this database names.
    assert_eq!(acl_entries_naming(&pool, &login).await, 0);
    assert_eq!(grantees(&pool).await, BTreeSet::from([group.clone()]));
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
    // R8's role check as the server runs it, on a connection of the runtime
    // pool: the login (`session_user`), its session's settings, and the
    // probe of `session_replication_role`, which only a session of the
    // login can run.
    let mut conn = runtime.acquire().await.unwrap();
    let report = persistence::check_role(&mut conn, RoleSubject::CurrentUser)
        .await
        .unwrap_or_else(|err| panic!("the role check of {login} on the runtime pool: {err}"));
    assert_eq!(report.notices, [], "{login}");
    drop(conn);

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

// `TestDb::runtime_login_url`'s rewrite of the database URL, read back as
// sqlx reads it: the server binary a test starts must reach the test's own
// database as the runtime login, whatever the query of
// `SKYOAUTH_IT_DATABASE_URL` says. No database is needed.

const URL_DATABASE: &str = "test_database";
const URL_LOGIN: &str = "test_login";
const URL_PASSWORD: &str = "0123456789abcdef";

/// The options sqlx parses from the rewrite of `admin_url`, after asserting
/// they name [`URL_DATABASE`], [`URL_LOGIN`] and [`URL_PASSWORD`].
fn rewritten(admin_url: &str) -> (String, PgConnectOptions) {
    let url = login_url(admin_url, URL_DATABASE, URL_LOGIN, URL_PASSWORD);
    let options: PgConnectOptions = url.parse().unwrap();
    assert_eq!(options.get_database(), Some(URL_DATABASE), "{admin_url}");
    assert_eq!(options.get_username(), URL_LOGIN, "{admin_url}");
    // There is no getter for the password.
    assert!(
        format!("{options:?}").contains(&format!("password: Some(\"{URL_PASSWORD}\")")),
        "{admin_url}"
    );
    (url, options)
}

#[test]
fn login_url_replaces_the_path_and_the_user_information() {
    let (url, options) = rewritten("postgres://admin:secret@db.test:6432/admin_db");
    assert_eq!(
        url,
        format!("postgres://{URL_LOGIN}:{URL_PASSWORD}@db.test:6432/{URL_DATABASE}")
    );
    assert_eq!((options.get_host(), options.get_port()), ("db.test", 6432));
    rewritten("postgres://db.test");
}

#[test]
fn login_url_removes_query_overrides_and_keeps_other_pairs() {
    let (url, options) = rewritten(
        "postgres://admin:secret@db.test/admin_db?dbname=a&user=b&application_name=kept\
         &password=c&db%6Eame=d&us%65r=e&pass%77ord=f&dbname=g&DBNAME=h",
    );
    assert_eq!(
        url,
        format!(
            "postgres://{URL_LOGIN}:{URL_PASSWORD}@db.test/{URL_DATABASE}?application_name=kept&DBNAME=h"
        )
    );
    assert_eq!(options.get_application_name(), Some("kept"));
}

#[test]
fn login_url_carries_the_login_of_a_hostless_url_in_its_query() {
    let (_, options) =
        rewritten("postgres:///admin_db?host=/run/postgresql&user=admin&password=secret");
    assert_eq!(
        options.get_socket().map(|path| path.to_str().unwrap()),
        Some("/run/postgresql")
    );
}
