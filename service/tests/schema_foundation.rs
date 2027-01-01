//! Constraints and guards of the `0002_foundation` migration against a real
//! PostgreSQL server: tenants, principals, the instance security policy, the
//! egress allowlist and the audit hash chain.
//!
//! These tests need `SKYOAUTH_IT_DATABASE_URL` (see `common/mod.rs`); each
//! test creates and drops its own database, and the search-path tests also a
//! login role. The URL's role therefore needs `CREATEROLE` too, and the
//! replica-role test `SET` on `session_replication_role` (`common/mod.rs`).
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::time::Duration;

use common::TestDb;
use skyoauth_service::algorithm_policy::{
    ALGORITHM_STATES, AlgorithmPolicy, AlgorithmState, DEFAULT_CANONICAL, POLICY_KEYS, PolicyKey,
};
use skyoauth_service::persistence::{self, PgPool};
use sqlx::{
    AssertSqlSafe, Connection, Executor, PgConnection, Postgres, postgres::PgConnectOptions,
};

const TENANTS: &str = "INSERT INTO tenant VALUES
    ('ten_a', 'a', 'ns_a', 'enabled'), ('ten_b', 'b', 'ns_b', 'enabled')";
const POLICY: &str = "INSERT INTO instance_security_policy
    (instance_id, audit_sink_config_digest) VALUES ('inst_1', '\\x01')";

async fn migrated() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    (db, pool)
}

async fn run<'c>(executor: impl Executor<'c, Database = Postgres>, sql: &'static str) {
    if let Err(err) = sqlx::raw_sql(sql).execute(executor).await {
        panic!("{sql}: {err}");
    }
}

fn sqlstate(err: &sqlx::Error) -> String {
    err.as_database_error()
        .and_then(|e| e.code())
        .map(|code| code.into_owned())
        .unwrap_or_else(|| panic!("not a database error: {err}"))
}

/// Runs each case on its own and checks that it fails with its SQLSTATE.
/// A case is one line, `<SQLSTATE> <statement>`; blank lines are skipped.
/// SK001 is the guard triggers' state; 23502 is `not_null_violation`, 23503
/// `foreign_key_violation`, 23505 `unique_violation` and 23514
/// `check_violation`.
async fn assert_rejected(conn: &mut PgConnection, cases: &'static str) {
    for case in cases.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let (code, sql) = case.split_once(' ').unwrap();
        let err = sqlx::raw_sql(sql).execute(&mut *conn).await.expect_err(sql);
        assert_eq!(sqlstate(&err), code, "{sql}: {err}");
    }
}

async fn rejects(pool: &PgPool, cases: &'static str) {
    assert_rejected(&mut pool.acquire().await.unwrap(), cases).await;
}

/// As one [`assert_rejected`] case, and also checks the error message, so a
/// statement that names several tables shows which one rejected it.
async fn assert_rejected_with_message(
    conn: &mut PgConnection,
    code: &str,
    sql: &'static str,
    message: &str,
) {
    let err = sqlx::raw_sql(sql).execute(&mut *conn).await.expect_err(sql);
    assert_eq!(sqlstate(&err), code, "{sql}: {err}");
    let text = err.as_database_error().unwrap().message().to_string();
    assert_eq!(text, message, "{sql}");
}

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

/// Inserts audit event `sequence`, without advancing the chain head.
async fn insert_event(
    conn: &mut PgConnection,
    sequence: i64,
    prev_hash: Option<&[u8]>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO audit_event
             (id, sequence, prev_hash, timestamp, actor, action, object_id, outcome)
         VALUES ($1, $2, $3, now(), 'adm_1', 'tenant_create', 'ten_a', 'success')",
    )
    .bind(format!("evt_{sequence}"))
    .bind(sequence)
    .bind(prev_hash)
    .execute(&mut *conn)
    .await
    .map(drop)
}

async fn advance_head(
    conn: &mut PgConnection,
    sequence: i64,
    hash: &[u8],
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE audit_chain_head SET sequence = $1, head_hash = $2")
        .bind(sequence)
        .bind(hash)
        .execute(&mut *conn)
        .await
        .map(drop)
}

/// Appends audit event `sequence` and advances the chain head to it in one
/// transaction, as the service does.
async fn append(
    pool: &PgPool,
    sequence: i64,
    prev_hash: Option<&[u8]>,
    hash: &[u8],
) -> Result<(), sqlx::Error> {
    append_on(&mut *pool.acquire().await?, sequence, prev_hash, hash).await
}

/// [`append`] on a given connection.
async fn append_on(
    conn: &mut PgConnection,
    sequence: i64,
    prev_hash: Option<&[u8]>,
    hash: &[u8],
) -> Result<(), sqlx::Error> {
    let mut tx = conn.begin().await?;
    insert_event(&mut tx, sequence, prev_hash).await?;
    advance_head(&mut tx, sequence, hash).await?;
    tx.commit().await
}

async fn head(pool: &PgPool) -> (i64, Option<Vec<u8>>) {
    sqlx::query_as("SELECT sequence, head_hash FROM audit_chain_head")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn foundation_migration_is_recorded_once_and_rerun_is_a_no_op() {
    let (db, pool) = migrated().await;
    let recorded = || async {
        sqlx::query_as::<_, (i64, String, bool)>(
            "SELECT version, description, success FROM _sqlx_migrations ORDER BY version",
        )
        .fetch_all(&pool)
        .await
        .unwrap()
    };
    let first = recorded().await;
    assert!(first.contains(&(2, "foundation".into(), true)), "{first:?}");

    persistence::migrate(&pool).await.unwrap();
    assert_eq!(recorded().await, first);
    assert_eq!(head(&pool).await, (0, None));
    assert_eq!(
        count(&pool, "SELECT count(*) FROM audit_chain_head").await,
        1
    );
    db.drop([pool]).await;
}

const FOUNDATION_TABLES: [&str; 6] = [
    "tenant",
    "principal",
    "instance_security_policy",
    "egress_allowlist_entry",
    "audit_event",
    "audit_chain_head",
];

/// Functions of the `0001` migration that pin no `search_path`. Each
/// must resolve no names through the caller's path: `skyoauth_reject_mutation`
/// only raises with `TG_OP` and `TG_TABLE_NAME`.
const UNPINNED_FROZEN_FUNCTIONS: [&str; 1] = ["skyoauth_reject_mutation"];

/// Functions that read tables, so pin the migration's schema too.
const TABLE_READING_FUNCTIONS: [&str; 3] = [
    "skyoauth_audit_chain_head_advance",
    "skyoauth_audit_event_extends_head",
    "skyoauth_audit_event_head_reached",
];

const BUILTIN_ONLY_FUNCTIONS: [&str; 5] = [
    "skyoauth_check_policy_revision",
    "skyoauth_check_revision",
    "skyoauth_check_sink_validation",
    "skyoauth_is_signature_algorithm_policy",
    "skyoauth_reject_immutable_change",
];

/// Every function the migrations created in the current schema, other than
/// extension members and [`UNPINNED_FROZEN_FUNCTIONS`], pins `search_path`
/// to `pg_catalog`, optionally the schema, and `pg_temp` last; functions that
/// read tables name each one with the schema.
async fn assert_functions_pin_search_path(pool: &PgPool) {
    let schema: String = sqlx::query_scalar("SELECT quote_ident(current_schema())")
        .fetch_one(pool)
        .await
        .unwrap();
    let functions: Vec<(String, Option<Vec<String>>, String)> = sqlx::query_as(
        "SELECT p.proname::text, p.proconfig, p.prosrc FROM pg_proc p
         WHERE p.pronamespace = (SELECT oid FROM pg_namespace WHERE nspname = current_schema())
           AND p.proowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
           AND NOT EXISTS (
               SELECT 1 FROM pg_depend d
               WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let names: Vec<&str> = functions.iter().map(|(name, _, _)| name.as_str()).collect();
    for name in UNPINNED_FROZEN_FUNCTIONS
        .iter()
        .chain(&TABLE_READING_FUNCTIONS)
        .chain(&BUILTIN_ONLY_FUNCTIONS)
    {
        assert!(names.contains(name), "{name} missing from {names:?}");
    }
    for (name, config, source) in &functions {
        if UNPINNED_FROZEN_FUNCTIONS.contains(&name.as_str()) {
            assert_eq!(config, &None, "{name}");
            continue;
        }
        let path = config
            .iter()
            .flatten()
            .find_map(|setting| setting.strip_prefix("search_path="))
            .unwrap_or_else(|| panic!("{name} does not pin search_path: {config:?}"));
        let path: Vec<&str> = path.split(", ").collect();
        assert_eq!(path.first(), Some(&"pg_catalog"), "{name}: {path:?}");
        assert_eq!(path.last(), Some(&"pg_temp"), "{name}: {path:?}");
        if TABLE_READING_FUNCTIONS.contains(&name.as_str()) {
            assert_eq!(path, ["pg_catalog", &schema, "pg_temp"], "{name}");
            let mut tables = 0;
            for table in ["audit_chain_head", "audit_event"] {
                for (at, _) in source.match_indices(table) {
                    assert!(
                        source[..at].ends_with(&format!("{schema}.")),
                        "{name} names {table} without its schema: {source}"
                    );
                    tables += 1;
                }
            }
            assert!(tables > 0, "{name}: {source}");
        } else if BUILTIN_ONLY_FUNCTIONS.contains(&name.as_str()) {
            assert_eq!(path, ["pg_catalog", "pg_temp"], "{name}");
        } else {
            assert!(
                path.len() == 2 || path == ["pg_catalog", &schema, "pg_temp"],
                "{name}: {path:?}"
            );
        }
    }
}

/// Catalog properties that behaviour tests cannot see directly.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn foundation_catalog_pins_collation_triggers_indexes_and_search_path() {
    let (db, pool) = migrated().await;
    let tables: Vec<String> = FOUNDATION_TABLES.iter().map(|t| t.to_string()).collect();

    // Every guard trigger fires in every session_replication_role.
    let triggers: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT c.relname::text, t.tgname::text, t.tgenabled::text
         FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
         WHERE NOT t.tgisinternal AND c.relnamespace = to_regnamespace(current_schema())
           AND c.relname = ANY($1)
         ORDER BY 1, 2",
    )
    .bind(&tables)
    .fetch_all(&pool)
    .await
    .unwrap();
    for table in FOUNDATION_TABLES {
        assert!(
            triggers.iter().any(|(t, _, _)| t == table),
            "{table}: {triggers:?}"
        );
    }
    let not_always: Vec<_> = triggers.iter().filter(|(_, _, e)| e != "A").collect();
    assert!(not_always.is_empty(), "{not_always:?}");

    // IDs, keys and references compare byte-wise; only human text does not.
    let not_c: Vec<(String, String)> = sqlx::query_as(
        "SELECT table_name::text, column_name::text FROM information_schema.columns
         WHERE table_schema = current_schema() AND table_name = ANY($1)
           AND data_type = 'text' AND collation_name IS DISTINCT FROM 'C'
         ORDER BY 1, 2",
    )
    .bind(&tables)
    .fetch_all(&pool)
    .await
    .unwrap();
    let human_text = [
        ("audit_event", "outcome"),
        ("principal", "name"),
        ("tenant", "name"),
    ];
    let human_text: Vec<(String, String)> = human_text
        .iter()
        .map(|(t, c)| (t.to_string(), c.to_string()))
        .collect();
    assert_eq!(not_c, human_text);

    let index: String = sqlx::query_scalar(
        "SELECT pg_get_indexdef('audit_event_tenant_id_sequence_idx'::regclass)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        index.ends_with("USING btree (tenant_id, sequence)"),
        "{index}"
    );
    // The policy mirror's W1 lookup of an instance's latest event of an
    // action: instance-scope events only, newest first.
    let index: String = sqlx::query_scalar(
        "SELECT pg_get_indexdef('audit_event_instance_action_object_id_sequence_idx'::regclass)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        index.ends_with("USING btree (action, object_id, sequence DESC) WHERE (tenant_id IS NULL)"),
        "{index}"
    );

    // The service supplies the hashed timestamp.
    let default: Option<String> = sqlx::query_scalar(
        "SELECT column_default::text FROM information_schema.columns
         WHERE table_schema = current_schema() AND table_name = 'audit_event'
           AND column_name = 'timestamp'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(default, None);

    // The policy revision guard diffs rows with to_jsonb(), which writes SQL
    // NULL and JSON null alike and normalises a json value (key order,
    // duplicate keys, white space), so the policy row has no json column,
    // and a jsonb column must be NOT NULL or named as mirrored. There is
    // neither.
    assert!(
        unversioned_json_policy_columns(&pool).await.is_empty(),
        "a json, or a nullable jsonb, column on instance_security_policy"
    );

    assert_functions_pin_search_path(&pool).await;
    db.drop([pool]).await;
}

/// The columns of `instance_security_policy` whose change the policy
/// revision guard's `to_jsonb()` diff can miss: every column of type
/// `json`, and every column of type `jsonb` that allows `NULL`, a domain
/// resolved to its base type through any number of domains (a `NOT NULL`
/// on the column or on any domain of the chain counts).
async fn unversioned_json_policy_columns<'c>(
    executor: impl Executor<'c, Database = Postgres>,
) -> Vec<String> {
    sqlx::query_scalar(
        "WITH RECURSIVE chain (attnum, attname, not_null, typ) AS (
             SELECT a.attnum, a.attname::text, a.attnotnull, a.atttypid
             FROM pg_attribute a
             WHERE a.attrelid = to_regclass(
                       quote_ident(current_schema()) || '.instance_security_policy')
               AND a.attnum > 0 AND NOT a.attisdropped
             UNION ALL
             SELECT c.attnum, c.attname, c.not_null OR t.typnotnull, t.typbasetype
             FROM chain c JOIN pg_type t ON t.oid = c.typ
             WHERE t.typtype = 'd'
         )
         SELECT c.attname FROM chain c JOIN pg_type t ON t.oid = c.typ
         WHERE t.typtype <> 'd'
           AND (c.typ = 'json'::regtype OR (c.typ = 'jsonb'::regtype AND NOT c.not_null))
         ORDER BY c.attnum",
    )
    .fetch_all(executor)
    .await
    .unwrap()
}

/// The catalog check above finds every `json` column of the policy row
/// and every nullable `jsonb` one, through domains over domains too, and
/// such columns are the gaps it guards: in one UPDATE with a mirrored
/// column, a change of a nullable `jsonb` column from SQL `NULL` to JSON
/// `null`, or of a `NOT NULL` `json` column in key order only, is not
/// seen, so the operator-owned change keeps the revision. All in a
/// transaction that is rolled back.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_json_or_nullable_jsonb_policy_column_is_found_by_the_catalog_check() {
    let (db, pool) = migrated().await;
    run(&pool, POLICY).await;
    let mut transaction = pool.begin().await.unwrap();
    run(
        &mut *transaction,
        "CREATE DOMAIN maybe_jsonb AS jsonb;
         CREATE DOMAIN some_jsonb AS jsonb NOT NULL;
         CREATE DOMAIN over_maybe_jsonb AS maybe_jsonb;
         CREATE DOMAIN over_some_jsonb AS some_jsonb;
         CREATE DOMAIN some_json AS json NOT NULL;
         CREATE DOMAIN over_some_json AS some_json;
         ALTER TABLE instance_security_policy
             ADD COLUMN extra jsonb,
             ADD COLUMN required jsonb NOT NULL DEFAULT '{}',
             ADD COLUMN via_domain maybe_jsonb,
             ADD COLUMN via_strict_domain some_jsonb DEFAULT '{}',
             ADD COLUMN via_two_domains over_maybe_jsonb,
             ADD COLUMN via_strict_inner_domain over_some_jsonb DEFAULT '{}',
             ADD COLUMN plain_json json NOT NULL DEFAULT '{\"a\": 1, \"b\": 2}',
             ADD COLUMN json_via_domains over_some_json DEFAULT '{}',
             ADD COLUMN note text",
    )
    .await;
    assert_eq!(
        unversioned_json_policy_columns(&mut *transaction).await,
        [
            "extra",
            "via_domain",
            "via_two_domains",
            "plain_json",
            "json_via_domains"
        ]
    );
    run(
        &mut *transaction,
        "UPDATE instance_security_policy SET extra = 'null', single_actor_mode = true",
    )
    .await;
    let row: (bool, i64) =
        sqlx::query_as("SELECT extra IS NOT NULL, revision FROM instance_security_policy")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(row, (true, 1), "the change of extra went unversioned");
    run(
        &mut *transaction,
        "UPDATE instance_security_policy \
         SET plain_json = '{\"b\": 2, \"a\": 1}', single_actor_mode = false",
    )
    .await;
    let row: (String, i64) =
        sqlx::query_as("SELECT plain_json::text, revision FROM instance_security_policy")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(
        row,
        (r#"{"b": 2, "a": 1}"#.to_owned(), 1),
        "the change of plain_json went unversioned"
    );
    transaction.rollback().await.unwrap();
    assert!(unversioned_json_policy_columns(&pool).await.is_empty());
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn tenant_secret_namespace_is_unique_non_null_and_immutable() {
    let (db, pool) = migrated().await;
    run(&pool, TENANTS).await;
    rejects(
        &pool,
        "
        23505 INSERT INTO tenant VALUES ('ten_c', 'c', 'ns_a', 'enabled')
        23502 INSERT INTO tenant VALUES ('ten_c', 'c', NULL, 'enabled')
        23514 INSERT INTO tenant VALUES ('ten_c', 'c', '', 'enabled')
        23514 INSERT INTO tenant VALUES ('', 'c', 'ns_c', 'enabled')
        23514 INSERT INTO tenant VALUES ('ten_c', '', 'ns_c', 'enabled')
        23514 INSERT INTO tenant VALUES ('ten_c', 'c', 'ns_c', 'active')
        SK001 UPDATE tenant SET secret_namespace = 'ns_z', revision = revision + 1 WHERE id = 'ten_a'
        SK001 UPDATE tenant SET id = 'ten_z', revision = revision + 1 WHERE id = 'ten_a'
        SK001 UPDATE tenant SET created_at = now() - interval '1 day', revision = revision + 1
    ",
    )
    .await;
    // Name and status stay writable, each update advancing the revision
    // (0007).
    run(
        &pool,
        "UPDATE tenant SET name = 'x', status = 'disabled', revision = revision + 1",
    )
    .await;
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn principal_belongs_to_one_tenant_and_backs_composite_references() {
    let (db, pool) = migrated().await;
    run(&pool, TENANTS).await;
    run(
        &pool,
        "INSERT INTO principal VALUES
             ('wld_1', 'ten_a', 'workload', 'deployer', 'enabled'),
             ('svc_1', 'ten_a', 'service', 'billing', 'enabled'),
             ('usr_1', 'ten_b', 'human', 'alice', 'enabled');
         -- A later tenant-owned table references (tenant_id, id).
         CREATE TABLE owned (
             tenant_id text COLLATE \"C\" NOT NULL,
             principal_id text COLLATE \"C\" NOT NULL,
             FOREIGN KEY (tenant_id, principal_id) REFERENCES principal (tenant_id, id)
         );
         INSERT INTO owned VALUES ('ten_a', 'wld_1')",
    )
    .await;
    rejects(
        &pool,
        "
        23503 INSERT INTO principal VALUES ('wld_2', 'ten_x', 'workload', 'w', 'enabled')
        23514 INSERT INTO principal VALUES ('adm_1', 'ten_a', 'operator', 'o', 'enabled')
        23514 INSERT INTO principal VALUES ('wld_2', 'ten_a', 'workload', '', 'enabled')
        23514 INSERT INTO principal VALUES ('wld_2', 'ten_a', 'workload', 'w', 'active')
        23503 INSERT INTO owned VALUES ('ten_b', 'wld_1')
        SK001 UPDATE principal SET tenant_id = 'ten_b', revision = revision + 1 WHERE id = 'svc_1'
        SK001 UPDATE principal SET kind = 'workload', revision = revision + 1 WHERE id = 'svc_1'
        SK001 UPDATE principal SET id = 'svc_2', revision = revision + 1 WHERE id = 'svc_1'
        SK001 UPDATE principal SET created_at = now() - interval '1 day', revision = revision + 1
    ",
    )
    .await;
    run(
        &pool,
        "UPDATE principal SET name = 'x', status = 'disabled', revision = revision + 1",
    )
    .await;
    db.drop([pool]).await;
}

/// A principal's name is unique within its tenant and kind, disabled rows
/// included, and at most 2048 bytes, so the largest key, an incompressible
/// 2048-byte name next to a 255-byte tenant ID, fits its index, and an
/// over-long name fails with the named check, never with the btree error
/// `54000`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn principal_name_is_unique_per_tenant_and_kind_and_bounded() {
    let (db, pool) = migrated().await;
    run(&pool, TENANTS).await;
    run(
        &pool,
        "INSERT INTO principal VALUES
             ('wld_1', 'ten_a', 'workload', 'deployer', 'disabled'),
             ('svc_1', 'ten_a', 'service', 'deployer', 'enabled'),
             ('usr_1', 'ten_a', 'human', 'deployer', 'enabled'),
             ('wld_b', 'ten_b', 'workload', 'deployer', 'enabled'),
             ('wld_2', 'ten_a', 'workload', 'Deployer', 'enabled'),
             ('wld_3', 'ten_a', 'workload', 'deployer ', 'enabled')",
    )
    .await;
    rejects(
        &pool,
        "
        23505 INSERT INTO principal VALUES ('wld_4', 'ten_a', 'workload', 'deployer', 'enabled')
        23505 INSERT INTO principal VALUES ('usr_2', 'ten_a', 'human', 'deployer', 'enabled')
        23505 UPDATE principal SET name = 'deployer', revision = revision + 1 WHERE id = 'wld_2'
        23514 INSERT INTO principal VALUES ('wld_4', 'ten_a', 'workload', repeat('a', 2049), 'enabled')
        23514 INSERT INTO principal VALUES ('wld_4', 'ten_a', 'workload', repeat('é', 1025), 'enabled')
    ",
    )
    .await;
    let mut conn = pool.acquire().await.unwrap();
    for (sql, constraint) in [
        (
            "INSERT INTO principal VALUES ('wld_4', 'ten_a', 'workload', 'deployer', 'enabled')",
            "principal_tenant_id_kind_name_key",
        ),
        (
            "INSERT INTO principal VALUES ('wld_4', 'ten_a', 'workload', repeat('a', 2049), 'enabled')",
            "principal_name_octet_length_check",
        ),
    ] {
        let err = sqlx::raw_sql(sql).execute(&mut *conn).await.expect_err(sql);
        assert_eq!(
            err.as_database_error().and_then(|e| e.constraint()),
            Some(constraint),
            "{sql}: {err}"
        );
    }
    drop(conn);
    // The largest key: 255 + 8 + 2048 incompressible bytes.
    let tenant = "left((SELECT string_agg(md5(i::text), '' ORDER BY i) \
                  FROM generate_series(1000, 1007) i), 255)";
    let name =
        "(SELECT string_agg(md5(i::text), '' ORDER BY i) FROM generate_series(2000, 2063) i)";
    sqlx::raw_sql(AssertSqlSafe(format!(
        "INSERT INTO tenant VALUES ({tenant}, 'big', 'ns_big', 'enabled');
         INSERT INTO principal VALUES ('wld_big', {tenant}, 'workload', {name}, 'enabled')"
    )))
    .execute(&pool)
    .await
    .unwrap();
    let lengths: (i32, i32) = sqlx::query_as(
        "SELECT octet_length(tenant_id), octet_length(name) FROM principal WHERE id = 'wld_big'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(lengths, (255, 2048));
    db.drop([pool]).await;
}

/// Names with a control character, C0 or C1 (U+0000–U+001F, U+007F–U+009F),
/// such as a trailing newline or an ANSI escape sequence, are refused on
/// insert and on rename by the named check
/// `principal_name_no_control_check`, judged under `"C"`. Format
/// characters are not controls and pass, as in `0004`: a right-to-left
/// override (U+202E) and a zero-width space (U+200B), which display
/// surfaces must escape. So are the line and paragraph separators U+2028
/// and U+2029 (categories Zl and Zp), accepted on insert and on rename.
/// Spaces that are not controls have no rule.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn principal_name_has_no_control_character_but_may_hold_format_characters() {
    let (db, pool) = migrated().await;
    run(&pool, TENANTS).await;
    run(
        &pool,
        "INSERT INTO principal VALUES ('wld_1', 'ten_a', 'workload', 'deployer', 'enabled')",
    )
    .await;
    let definition: String = sqlx::query_scalar(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint
         WHERE conrelid = 'principal'::regclass AND conname = 'principal_name_no_control_check'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        definition,
        r#"CHECK (((name COLLATE "C") !~ '[[:cntrl:]]'::text))"#
    );
    let mut conn = pool.acquire().await.unwrap();
    for value in [
        // A trailing newline.
        r"E'deployer\n'",
        // An ANSI escape sequence (ESC is U+001B).
        r"E'\x1b[31mdeployer\x1b[0m'",
        r"E'deploy\ter'",
        r"E'deployer\r'",
        "'deployer' || chr(1)",
        "'deployer' || chr(127)",
        // U+0085 and U+009F, the C1 controls.
        "'deployer' || chr(133)",
        "'deployer' || chr(159)",
    ] {
        for sql in [
            format!(
                "INSERT INTO principal VALUES ('wld_2', 'ten_a', 'workload', {value}, 'enabled')"
            ),
            format!(
                "UPDATE principal SET name = {value}, revision = revision + 1 WHERE id = 'wld_1'"
            ),
        ] {
            let err = sqlx::raw_sql(AssertSqlSafe(sql.clone()))
                .execute(&mut *conn)
                .await
                .expect_err(&sql);
            let db_err = err.as_database_error().unwrap();
            assert_eq!(
                (db_err.code().as_deref(), db_err.constraint()),
                (Some("23514"), Some("principal_name_no_control_check")),
                "{sql}: {err}"
            );
        }
    }
    drop(conn);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM principal WHERE name <> 'deployer'"
        )
        .await,
        0
    );
    for (id, value, expected) in [
        // U+202E RIGHT-TO-LEFT OVERRIDE, a bidirectional format character.
        (
            "wld_rlo",
            "'deploy' || chr(8238) || 'er'",
            "deploy\u{202e}er",
        ),
        // U+200B ZERO WIDTH SPACE.
        (
            "wld_zwsp",
            "'deploy' || chr(8203) || 'er'",
            "deploy\u{200b}er",
        ),
        // U+2028 LINE SEPARATOR (Zl) and U+2029 PARAGRAPH SEPARATOR (Zp).
        (
            "wld_ls",
            "'deploy' || chr(8232) || 'er'",
            "deploy\u{2028}er",
        ),
        (
            "wld_ps",
            "'deploy' || chr(8233) || 'er'",
            "deploy\u{2029}er",
        ),
        // U+00A0, the first code point after the C1 controls.
        ("wld_nbsp", "'deploy' || chr(160) || 'er'", "deploy\u{a0}er"),
        // Spaces that are not controls have no rule.
        ("wld_space", "' deploy er '", " deploy er "),
    ] {
        sqlx::raw_sql(AssertSqlSafe(format!(
            "INSERT INTO principal VALUES ('{id}', 'ten_a', 'workload', {value}, 'enabled')"
        )))
        .execute(&pool)
        .await
        .unwrap();
        // A rename of `wld_1` to the value followed by `1` (the value itself
        // is taken).
        sqlx::raw_sql(AssertSqlSafe(format!(
            "UPDATE principal SET name = {value} || '1', revision = revision + 1 \
             WHERE id = 'wld_1'"
        )))
        .execute(&pool)
        .await
        .unwrap();
        for (id, expected) in [(id, expected.to_owned()), ("wld_1", format!("{expected}1"))] {
            let stored: String = sqlx::query_scalar("SELECT name FROM principal WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(stored, expected, "{id}");
        }
    }
    db.drop([pool]).await;
}

/// A guard argument that names no column is a plain error, not SK001, so a
/// typo in a later migration fails the first update instead of passing it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn immutable_column_guard_with_an_unknown_column_is_an_error() {
    let (db, pool) = migrated().await;
    run(
        &pool,
        "CREATE TABLE typo (id text PRIMARY KEY, name text);
         CREATE TRIGGER typo_immutable BEFORE UPDATE ON typo
             FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_immutable_change('id', 'nmae');
         INSERT INTO typo VALUES ('x', 'n')",
    )
    .await;
    let err = sqlx::raw_sql("UPDATE typo SET name = 'm'")
        .execute(&pool)
        .await
        .unwrap_err();
    // P0001 is raise_exception, PL/pgSQL's default.
    assert_eq!(sqlstate(&err), "P0001", "{err}");
    assert!(
        err.to_string().contains("names unknown column nmae"),
        "{err}"
    );
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn instance_security_policy_is_one_row_with_safe_defaults() {
    let (db, pool) = migrated().await;
    rejects(&pool, r"
        23514 INSERT INTO instance_security_policy (instance_id, audit_sink_config_digest) VALUES ('inst_1', '\x')
        23514 INSERT INTO instance_security_policy (instance_id, audit_sink_validated_at) VALUES ('inst_1', now())
        SK001 INSERT INTO instance_security_policy (instance_id, audit_sink_config_digest, revision) VALUES ('inst_1', '\x01', 2)
        23514 INSERT INTO instance_security_policy (instance_id, signature_algorithm_policy) VALUES ('inst_1', '')
        23514 INSERT INTO instance_security_policy (instance_id, signature_algorithm_policy) VALUES ('inst_1', 'ed25519=allowed,p256=Blocked,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed')
        23514 INSERT INTO instance_security_policy (instance_id, signature_algorithm_policy) VALUES ('inst_1', 'ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa2048=allowed,rsa=allowed')
        23514 INSERT INTO instance_security_policy (instance_id, signature_algorithm_policy) VALUES ('inst_1', 'ed25519=allowed,p256=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed')
        23514 INSERT INTO instance_security_policy (instance_id, signature_algorithm_policy) VALUES ('inst_1', 'ED25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed')
        23514 INSERT INTO instance_security_policy (instance_id, signature_algorithm_policy) VALUES ('inst_1', 'ed25519=allowed, p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed')
        23514 INSERT INTO instance_security_policy (instance_id, signature_algorithm_policy) VALUES ('inst_1', E'ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed\n')
        23502 INSERT INTO instance_security_policy (instance_id, signature_algorithm_policy) VALUES ('inst_1', NULL)
    ").await;
    run(&pool, POLICY).await;
    let row: (bool, bool, bool, String, i64) = sqlx::query_as(
        "SELECT widening_second_approver, single_actor_mode,
                audit_sink_validated_at IS NULL, signature_algorithm_policy, revision
         FROM instance_security_policy",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    // Every signature algorithm policy key allowed, as canonical text.
    assert_eq!(
        row,
        (
            false,
            false,
            true,
            "ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed"
                .into(),
            1
        )
    );
    run(
        &pool,
        "UPDATE instance_security_policy SET signature_algorithm_policy = \
         'ed25519=flagged,p256=refused,p384=refused,p521=refused,rsa=refused,rsa2048=refused'",
    )
    .await;
    rejects(&pool, r"
        23505 INSERT INTO instance_security_policy (instance_id, audit_sink_config_digest) VALUES ('inst_2', '\x02')
        23505 INSERT INTO instance_security_policy (instance_id) VALUES ('inst_2')
    ").await;
    db.drop([pool]).await;
}

/// The policy column's `CHECK` names no key: it admits any keys in strictly
/// increasing byte order, so a release that adds one needs no migration, and
/// refuses a repeated key, another order and an empty or malformed entry,
/// for keys it has never heard of as for the service's own.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_signature_algorithm_policy_check_orders_any_keys() {
    let (db, pool) = migrated().await;
    run(&pool, POLICY).await;
    let update = |text: &'static str| {
        sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
            .bind(text)
            .execute(&pool)
    };
    for text in [
        "a1=blocked,ed25519=allowed,mldsa65=refused,p256=allowed,x448=flagged",
        "mldsa65=allowed",
        // Byte-wise, a digit is before a letter and a prefix before a longer
        // key.
        "a=allowed,a1=allowed,a10=allowed,a2=allowed,aa=allowed",
    ] {
        assert_eq!(update(text).await.unwrap().rows_affected(), 1, "{text}");
    }
    for text in [
        "b=allowed,a=allowed",
        "a1=allowed,a=allowed",
        "a=allowed,a=refused",
        "a=allowed,b=allowed,a=allowed",
        "a=allowed,",
        ",a=allowed",
        "a=allowed,,b=allowed",
        "a=allowed b=allowed",
        "a-1=allowed",
        "A=allowed",
        "=allowed",
        "a=",
        "a=allowed=refused",
    ] {
        let err = update(text).await.unwrap_err();
        assert_eq!(sqlstate(&err), "23514", "{text:?}: {err}");
        assert_eq!(
            err.as_database_error().unwrap().constraint(),
            Some("instance_security_policy_signature_algorithm_policy_check"),
            "{text:?}"
        );
    }
    db.drop([pool]).await;
}

/// The policy column's states (slice 4, the owner, 2026-12-12): its
/// `CHECK` admits each key in each of the service's four states,
/// `blocked` included, and no other state text; a row
/// inserted without it holds every key `allowed`, the state of a key added
/// later.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_signature_algorithm_policy_check_admits_blocked_and_no_other_state() {
    let (db, pool) = migrated().await;
    run(&pool, POLICY).await;
    let stored: String =
        sqlx::query_scalar("SELECT signature_algorithm_policy FROM instance_security_policy")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored, DEFAULT_CANONICAL);
    assert_eq!(
        AlgorithmPolicy::parse_canonical(&stored),
        Ok(AlgorithmPolicy::default())
    );
    let text = |key: PolicyKey, state: &str| {
        DEFAULT_CANONICAL.replace(&format!("{key}=allowed"), &format!("{key}={state}"))
    };
    let update = |text: String| {
        sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
            .bind(text)
            .execute(&pool)
    };
    // In reverse, `blocked` first and `allowed` last, so no update rewrites
    // the stored text unchanged (an unchanged mirror write is an operator
    // write without its revision).
    let states = ALGORITHM_STATES.map(AlgorithmState::name);
    assert_eq!(states, ["allowed", "flagged", "refused", "blocked"]);
    for key in POLICY_KEYS {
        for state in states.into_iter().rev() {
            let updated = update(text(key, state)).await.unwrap();
            assert_eq!(updated.rows_affected(), 1, "{key}={state}");
        }
        for state in [
            "Blocked",
            "BLOCKED",
            "block",
            "blocked ",
            "blockedx",
            "unblocked",
            "deny",
            "",
        ] {
            let err = update(text(key, state)).await.unwrap_err();
            assert_eq!(sqlstate(&err), "23514", "{key}={state:?}: {err}");
            assert_eq!(
                err.as_database_error().unwrap().constraint(),
                Some("instance_security_policy_signature_algorithm_policy_check"),
                "{key}={state:?}"
            );
        }
    }
    let every_blocked = POLICY_KEYS
        .into_iter()
        .fold(DEFAULT_CANONICAL.to_owned(), |row, key| {
            row.replace(&format!("{key}=allowed"), &format!("{key}=blocked"))
        });
    update(every_blocked.clone()).await.unwrap();
    // The service reads the stored text back as the policy it names.
    assert_eq!(
        AlgorithmPolicy::parse_canonical(&every_blocked),
        Ok(POLICY_KEYS
            .into_iter()
            .fold(AlgorithmPolicy::default(), |policy, key| {
                policy.with(key, AlgorithmState::Blocked)
            }))
    );
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn instance_security_policy_revision_advances_by_one_and_row_is_kept() {
    let (db, pool) = migrated().await;
    run(&pool, POLICY).await;
    run(
        &pool,
        "UPDATE instance_security_policy
         SET widening_second_approver = true, revision = revision + 1",
    )
    .await;
    rejects(
        &pool,
        "
        SK001 UPDATE instance_security_policy SET widening_second_approver = false
        SK001 UPDATE instance_security_policy SET revision = revision + 2
        SK001 UPDATE instance_security_policy SET revision = 1
        SK001 UPDATE instance_security_policy SET instance_id = 'x', revision = revision + 1
        SK001 DELETE FROM instance_security_policy
    ",
    )
    .await;
    // 0005 makes the policy row a foreign-key target, so the truncate names
    // the referencing recovery_state; the policy's own guard rejects it.
    assert_rejected_with_message(
        &mut pool.acquire().await.unwrap(),
        "SK001",
        "TRUNCATE instance_security_policy, recovery_state",
        "TRUNCATE on append-only table instance_security_policy is not allowed",
    )
    .await;
    let row: (bool, i64) =
        sqlx::query_as("SELECT widening_second_approver, revision FROM instance_security_policy")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(row, (true, 2));
    db.drop([pool]).await;
}

/// A NULL digest means no sink is configured; `audit_sink_validated_at`
/// needs a digest and cannot outlive a change of it (IR-053).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn audit_sink_validation_belongs_to_the_current_digest() {
    let (db, pool) = migrated().await;
    run(
        &pool,
        "INSERT INTO instance_security_policy (instance_id) VALUES ('inst_1')",
    )
    .await;
    rejects(
        &pool,
        "
        23514 UPDATE instance_security_policy SET audit_sink_validated_at = now()
    ",
    )
    .await;
    // From no validation, any validation time may come with the digest.
    run(
        &pool,
        r"UPDATE instance_security_policy SET audit_sink_config_digest = '\x01',
              audit_sink_validated_at = '2026-01-01T00:00:00Z'",
    )
    .await;
    // Without a digest change the validation time may stay as it is.
    run(
        &pool,
        "UPDATE instance_security_policy SET widening_second_approver = true,
             revision = revision + 1",
    )
    .await;
    rejects(&pool, r"
        SK001 UPDATE instance_security_policy SET audit_sink_config_digest = '\x02'
        SK001 UPDATE instance_security_policy SET audit_sink_config_digest = '\x02', audit_sink_validated_at = '2026-01-01T00:00:00Z'
        SK001 UPDATE instance_security_policy SET audit_sink_config_digest = '\x02', audit_sink_validated_at = '2025-12-31T00:00:00Z'
        SK001 UPDATE instance_security_policy SET audit_sink_config_digest = NULL
        23514 UPDATE instance_security_policy SET audit_sink_config_digest = NULL, audit_sink_validated_at = '2026-01-02T00:00:00Z'
        23514 UPDATE instance_security_policy SET audit_sink_config_digest = '\x', audit_sink_validated_at = NULL
    ").await;
    run(
        &pool,
        r"UPDATE instance_security_policy SET audit_sink_config_digest = '\x02',
              audit_sink_validated_at = '2026-01-02T00:00:00Z';
          UPDATE instance_security_policy SET audit_sink_config_digest = '\x03',
              audit_sink_validated_at = NULL;
          UPDATE instance_security_policy SET audit_sink_validated_at = '2026-01-03T00:00:00Z'",
    )
    .await;
    let row: (Option<Vec<u8>>, bool, i64) = sqlx::query_as(
        "SELECT audit_sink_config_digest, audit_sink_validated_at IS NOT NULL, revision
         FROM instance_security_policy",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    // Only the widening toggle moved the revision: the sink columns are
    // mirrored, and their updates keep it.
    assert_eq!(row, (Some(vec![3]), true, 2));
    // Removing the sink clears the validation with it.
    run(
        &pool,
        "UPDATE instance_security_policy SET audit_sink_config_digest = NULL,
             audit_sink_validated_at = NULL",
    )
    .await;
    db.drop([pool]).await;
}

/// One step of [`assert_policy_revision_rule`]: the statement and either
/// the row's revision after it or the SQLSTATE and a fragment of the
/// message it fails with.
type PolicyStep = (&'static str, Result<i64, (&'static str, &'static str)>);

/// The refusals of `skyoauth_check_policy_revision()` and of the
/// sink-validation guard, by message fragment, so a case shows which rule
/// refused it.
const COMBINED: (&str, &str) = (
    "SK001",
    "cannot change an operator-owned and a mirrored column",
);
const MIRROR_BUMP: (&str, &str) = ("SK001", "changes only mirrored columns must keep revision");
const NO_BUMP: (&str, &str) = ("SK001", "must advance revision");
const SINK_TIME: (&str, &str) = (
    "SK001",
    "a changed audit sink digest cannot keep validation time",
);

/// Runs `steps` in order on one connection, each on its own, and checks
/// its outcome and the revision it leaves.
async fn assert_policy_steps(conn: &mut PgConnection, steps: &[PolicyStep]) {
    for (sql, expected) in steps {
        let result = sqlx::raw_sql(*sql).execute(&mut *conn).await;
        match (expected, result) {
            (Ok(revision), Ok(_)) => {
                let now: i64 = sqlx::query_scalar("SELECT revision FROM instance_security_policy")
                    .fetch_one(&mut *conn)
                    .await
                    .unwrap();
                assert_eq!(now, *revision, "{sql}");
            }
            (Err((code, message)), Err(err)) => {
                assert_eq!(sqlstate(&err), *code, "{sql}: {err}");
                assert!(err.to_string().contains(message), "{sql}: {err}");
            }
            (expected, result) => panic!("{sql}: expected {expected:?}, got {result:?}"),
        }
    }
}

/// The policy row's `revision` versions its operator-owned columns only
/// (`docs/proposals/mirror-revision-rule.md`, section 5): an UPDATE of
/// mirrored columns only (`single_actor_mode`, `audit_sink_config_digest`,
/// `audit_sink_validated_at`, `signature_algorithm_policy`) keeps it, one of
/// operator-owned columns only
/// advances it by exactly 1, one of both kinds is refused, and one that
/// changes nothing advances it by 1. Every other column, one added later
/// included, is operator-owned. The sink-validation guard still applies to
/// a mirrored write. Runs on one connection after `setup`.
async fn assert_policy_revision_rule(pool: &PgPool, setup: &'static str) {
    run(pool, POLICY).await;
    let mut conn = pool.acquire().await.unwrap();
    run(&mut *conn, setup).await;
    assert_policy_steps(&mut conn, &[
        // single_actor_mode alone.
        ("UPDATE instance_security_policy SET single_actor_mode = true", Ok(1)),
        ("UPDATE instance_security_policy SET single_actor_mode = false, revision = revision + 1", Err(MIRROR_BUMP)),
        ("UPDATE instance_security_policy SET single_actor_mode = false, revision = 7", Err(MIRROR_BUMP)),
        ("UPDATE instance_security_policy SET single_actor_mode = false, revision = revision - 1", Err(MIRROR_BUMP)),
        // audit_sink_validated_at alone.
        ("UPDATE instance_security_policy SET audit_sink_validated_at = '2026-01-01T00:00:00Z'", Ok(1)),
        ("UPDATE instance_security_policy SET audit_sink_validated_at = '2026-01-02T00:00:00Z', revision = revision + 1", Err(MIRROR_BUMP)),
        // The digest with a later validation time.
        (r"UPDATE instance_security_policy SET audit_sink_config_digest = '\x02', audit_sink_validated_at = '2026-01-03T00:00:00Z'", Ok(1)),
        (r"UPDATE instance_security_policy SET audit_sink_config_digest = '\x03', audit_sink_validated_at = '2026-01-04T00:00:00Z', revision = revision + 1", Err(MIRROR_BUMP)),
        // The digest with a NULL validation time.
        (r"UPDATE instance_security_policy SET audit_sink_config_digest = '\x03', audit_sink_validated_at = NULL", Ok(1)),
        (r"UPDATE instance_security_policy SET audit_sink_config_digest = '\x04', revision = revision + 1", Err(MIRROR_BUMP)),
        // The sink-validation guard still refuses a changed digest that
        // keeps the old validation time, or moves it back.
        ("UPDATE instance_security_policy SET audit_sink_validated_at = '2026-01-05T00:00:00Z'", Ok(1)),
        (r"UPDATE instance_security_policy SET audit_sink_config_digest = '\x04'", Err(SINK_TIME)),
        (r"UPDATE instance_security_policy SET audit_sink_config_digest = '\x04', audit_sink_validated_at = '2026-01-04T00:00:00Z'", Err(SINK_TIME)),
        // signature_algorithm_policy alone, and with the other mirrored
        // columns.
        ("UPDATE instance_security_policy SET signature_algorithm_policy = 'ed25519=allowed,p256=refused,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed'", Ok(1)),
        ("UPDATE instance_security_policy SET signature_algorithm_policy = 'ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed', revision = revision + 1", Err(MIRROR_BUMP)),
        ("UPDATE instance_security_policy SET signature_algorithm_policy = 'ed25519=allowed,p256=flagged,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed', single_actor_mode = false", Ok(1)),
        ("UPDATE instance_security_policy SET widening_second_approver = true, signature_algorithm_policy = 'ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed', revision = revision + 1", Err(COMBINED)),
        ("UPDATE instance_security_policy SET single_actor_mode = true", Ok(1)),
        // widening_second_approver still needs exactly OLD.revision + 1.
        ("UPDATE instance_security_policy SET widening_second_approver = true", Err(NO_BUMP)),
        ("UPDATE instance_security_policy SET widening_second_approver = true, revision = revision + 2", Err(NO_BUMP)),
        ("UPDATE instance_security_policy SET widening_second_approver = true, revision = revision + 1", Ok(2)),
        // Both kinds in one UPDATE, with or without a bump.
        ("UPDATE instance_security_policy SET widening_second_approver = false, single_actor_mode = false", Err(COMBINED)),
        ("UPDATE instance_security_policy SET widening_second_approver = false, single_actor_mode = false, revision = revision + 1", Err(COMBINED)),
        ("UPDATE instance_security_policy SET widening_second_approver = false, audit_sink_validated_at = NULL, revision = revision + 1", Err(COMBINED)),
        (r"UPDATE instance_security_policy SET widening_second_approver = false, audit_sink_config_digest = '\x05', audit_sink_validated_at = NULL", Err(COMBINED)),
        // An UPDATE that changes nothing: refused without a bump, accepted
        // with one, a same-value write of a mirrored column included.
        ("UPDATE instance_security_policy SET widening_second_approver = widening_second_approver", Err(NO_BUMP)),
        ("UPDATE instance_security_policy SET single_actor_mode = true", Err(NO_BUMP)),
        ("UPDATE instance_security_policy SET revision = revision", Err(NO_BUMP)),
        ("UPDATE instance_security_policy SET revision = revision + 1", Ok(3)),
        ("UPDATE instance_security_policy SET single_actor_mode = true, revision = revision + 1", Ok(4)),
    ]).await;
    // A column added later and not named as mirrored is operator-owned.
    run(
        &mut *conn,
        "ALTER TABLE instance_security_policy ADD COLUMN note text",
    )
    .await;
    assert_policy_steps(&mut conn, &[
        ("UPDATE instance_security_policy SET note = 'x'", Err(NO_BUMP)),
        ("UPDATE instance_security_policy SET note = 'x', single_actor_mode = false", Err(COMBINED)),
        ("UPDATE instance_security_policy SET note = 'x', single_actor_mode = false, revision = revision + 1", Err(COMBINED)),
        ("UPDATE instance_security_policy SET note = 'x', revision = revision + 1", Ok(5)),
        ("UPDATE instance_security_policy SET single_actor_mode = false", Ok(5)),
    ]).await;
    conn.close().await.unwrap();
    let row: (bool, bool, Option<Vec<u8>>, bool, i64, String) = sqlx::query_as(
        "SELECT widening_second_approver, single_actor_mode, audit_sink_config_digest,
                audit_sink_validated_at = '2026-01-05T00:00:00Z', revision, note
         FROM instance_security_policy",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(row, (true, false, Some(vec![3]), true, 5, "x".into()));
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn policy_revision_versions_operator_owned_columns_only() {
    let (db, pool) = migrated().await;
    // No session setup: the default replication mode.
    assert_policy_revision_rule(&pool, "SELECT 1").await;
    db.drop([pool]).await;
}

/// The insert path of `skyoauth_check_policy_revision()` holds in replica
/// mode too: a row starts at revision 1.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn policy_revision_insert_starts_at_revision_1_under_replica_role() {
    let (db, pool) = migrated().await;
    let mut conn = pool.acquire().await.unwrap();
    run(&mut *conn, "SET session_replication_role = replica").await;
    assert_rejected_with_message(
        &mut conn,
        "SK001",
        r"INSERT INTO instance_security_policy (instance_id, audit_sink_config_digest, revision) VALUES ('inst_1', '\x01', 2)",
        "instance_security_policy rows start at revision 1, not 2",
    )
    .await;
    conn.close().await.unwrap();
    let mut conn = pool.acquire().await.unwrap();
    run(
        &mut *conn,
        r"SET session_replication_role = replica;
          INSERT INTO instance_security_policy (instance_id, audit_sink_config_digest, revision) VALUES ('inst_1', '\x01', 1)",
    )
    .await;
    conn.close().await.unwrap();
    let revision: i64 = sqlx::query_scalar("SELECT revision FROM instance_security_policy")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(revision, 1);
    db.drop([pool]).await;
}

/// `instance_security_policy_revision` is `ENABLE ALWAYS`, so the rule
/// holds in replica mode too.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn policy_revision_versions_operator_owned_columns_only_under_replica_role() {
    let (db, pool) = migrated().await;
    assert_policy_revision_rule(&pool, "SET session_replication_role = replica").await;
    db.drop([pool]).await;
}

/// A mirrored-column argument that names no column is a plain error, not
/// SK001, on the first write, as for the immutable-column guard: a typo
/// cannot silently make a column operator-owned.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn policy_revision_guard_with_an_unknown_column_is_an_error() {
    let (db, pool) = migrated().await;
    run(
        &pool,
        "CREATE TABLE typo (id text PRIMARY KEY, flag boolean, revision bigint NOT NULL);
         INSERT INTO typo VALUES ('x', false, 1);
         CREATE TRIGGER typo_revision BEFORE INSERT OR UPDATE ON typo
             FOR EACH ROW EXECUTE FUNCTION skyoauth_check_policy_revision('flag', 'flg')",
    )
    .await;
    for sql in [
        "INSERT INTO typo VALUES ('y', false, 1)",
        "UPDATE typo SET flag = true",
        "UPDATE typo SET id = 'z', revision = revision + 1",
    ] {
        let err = sqlx::raw_sql(sql).execute(&pool).await.unwrap_err();
        // P0001 is raise_exception, PL/pgSQL's default.
        assert_eq!(sqlstate(&err), "P0001", "{sql}: {err}");
        assert!(
            err.to_string().contains("names unknown column flg"),
            "{sql}: {err}"
        );
    }
    // With the typo fixed the same writes apply.
    run(
        &pool,
        "DROP TRIGGER typo_revision ON typo;
         CREATE TRIGGER typo_revision BEFORE INSERT OR UPDATE ON typo
             FOR EACH ROW EXECUTE FUNCTION skyoauth_check_policy_revision('flag');
         INSERT INTO typo VALUES ('y', false, 1);
         UPDATE typo SET flag = true WHERE id = 'x';
         UPDATE typo SET id = 'z', revision = revision + 1 WHERE id = 'y'",
    )
    .await;
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM typo WHERE (id, flag, revision) IN (('x', true, 1), ('z', false, 2))"
        )
        .await,
        2
    );
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn egress_entry_purpose_is_checked_and_unique_per_destination() {
    let (db, pool) = migrated().await;
    // The same destination under another purpose is a separate entry.
    run(
        &pool,
        "INSERT INTO egress_allowlist_entry VALUES
             ('egr_1', 'oidc_discovery', 'https://idp.example:443/.well-known/x', 'enabled'),
             ('egr_2', 'jwks', 'https://idp.example:443/.well-known/x', 'enabled')",
    )
    .await;
    rejects(&pool, "
        23505 INSERT INTO egress_allowlist_entry VALUES ('egr_3', 'oidc_discovery', 'https://idp.example:443/.well-known/x', 'disabled')
        23514 INSERT INTO egress_allowlist_entry VALUES ('egr_3', 'webhook', 'https://hook.example:443/', 'enabled')
        23514 INSERT INTO egress_allowlist_entry VALUES ('egr_3', 'jwks', 'https://keys.example:443/', 'degraded')
        23514 INSERT INTO egress_allowlist_entry VALUES ('egr_3', 'token_review', '', 'enabled')
        SK001 INSERT INTO egress_allowlist_entry VALUES ('egr_3', 'jwks', 'https://keys.example:443/', 'enabled', 3)
        23514 ALTER TABLE egress_allowlist_entry DISABLE TRIGGER USER; INSERT INTO egress_allowlist_entry VALUES ('egr_3', 'jwks', 'https://keys.example:443/', 'enabled', 0)
    ").await;
    db.drop([pool]).await;
}

/// The database keeps whitespace, control characters and oversized values
/// out of the unique destination; URL syntax is the service's.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn egress_destination_has_no_whitespace_or_controls_and_is_bounded() {
    let (db, pool) = migrated().await;
    rejects(&pool, r"
        23514 INSERT INTO egress_allowlist_entry VALUES ('egr_1', 'jwks', ' https://keys.example:443/', 'enabled')
        23514 INSERT INTO egress_allowlist_entry VALUES ('egr_1', 'jwks', 'https://keys.example:443/ ', 'enabled')
        23514 INSERT INTO egress_allowlist_entry VALUES ('egr_1', 'jwks', 'https://keys.example:443/a b', 'enabled')
        23514 INSERT INTO egress_allowlist_entry VALUES ('egr_1', 'jwks', E'https://keys.example:443/\t', 'enabled')
        23514 INSERT INTO egress_allowlist_entry VALUES ('egr_1', 'jwks', E'https://keys.example:443/\r\n', 'enabled')
        23514 INSERT INTO egress_allowlist_entry VALUES ('egr_1', 'jwks', E'https://keys.example:443/\x01', 'enabled')
        23514 INSERT INTO egress_allowlist_entry VALUES ('egr_1', 'jwks', E'https://keys.example:443/\x7f', 'enabled')
        23514 INSERT INTO egress_allowlist_entry VALUES ('egr_1', 'jwks', 'https://k.example/' || repeat('a', 2031), 'enabled')
        23514 INSERT INTO egress_allowlist_entry VALUES ('egr_1', 'jwks', 'https://k.example/' || repeat('é', 1016), 'enabled')
    ").await;
    // 2048 bytes is the largest accepted value.
    run(
        &pool,
        "INSERT INTO egress_allowlist_entry VALUES
             ('egr_1', 'jwks', 'https://k.example/' || repeat('a', 2030), 'enabled')",
    )
    .await;
    assert_eq!(
        count(
            &pool,
            "SELECT octet_length(exact_destination)::bigint FROM egress_allowlist_entry"
        )
        .await,
        2048
    );
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn egress_entry_changes_only_status_and_is_never_deleted() {
    let (db, pool) = migrated().await;
    run(
        &pool,
        "INSERT INTO egress_allowlist_entry VALUES
             ('egr_1', 'token_review', 'https://k8s.example:6443/', 'enabled');
         UPDATE egress_allowlist_entry SET status = 'disabled', revision = revision + 1",
    )
    .await;
    rejects(&pool, "
        SK001 UPDATE egress_allowlist_entry SET exact_destination = 'https://k9s.example:6443/', revision = revision + 1
        SK001 UPDATE egress_allowlist_entry SET purpose = 'jwks', revision = revision + 1
        SK001 UPDATE egress_allowlist_entry SET id = 'egr_2', revision = revision + 1
        SK001 UPDATE egress_allowlist_entry SET status = 'enabled'
        SK001 UPDATE egress_allowlist_entry SET status = 'enabled', revision = 1
        SK001 DELETE FROM egress_allowlist_entry
        SK001 TRUNCATE egress_allowlist_entry
    ").await;
    let row: (String, i64) = sqlx::query_as("SELECT status, revision FROM egress_allowlist_entry")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(row, ("disabled".into(), 2));
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn audit_chain_appends_in_order_and_head_tracks_the_last_event() {
    let (db, pool) = migrated().await;
    let first_with_prev = append(&pool, 1, Some(b"h0"), b"h1").await.unwrap_err();
    assert_eq!(sqlstate(&first_with_prev), "SK001");

    append(&pool, 1, None, b"h1").await.unwrap();
    append(&pool, 2, Some(b"h1"), b"h2").await.unwrap();
    assert_eq!(head(&pool).await, (2, Some(b"h2".to_vec())));

    for (sequence, prev_hash) in [
        (4, Some(&b"h2"[..])), // gap
        (2, Some(&b"h2"[..])), // reused sequence
        (1, None),             // older sequence
        (3, Some(&b"h1"[..])), // wrong previous hash
        (3, None),             // missing previous hash
    ] {
        let err = append(&pool, sequence, prev_hash, b"hx").await.unwrap_err();
        assert_eq!(sqlstate(&err), "SK001", "{sequence} {prev_hash:?}: {err}");
    }

    // The head moves one step at a time, only to an event that exists.
    rejects(
        &pool,
        r"
        SK001 UPDATE audit_chain_head SET sequence = 3, head_hash = '\x03'
        SK001 UPDATE audit_chain_head SET sequence = 1, head_hash = '\x01'
        SK001 UPDATE audit_chain_head SET head_hash = '\x09'
        23514 INSERT INTO audit_event (id, sequence, prev_hash, timestamp, actor, action, object_id, outcome) VALUES ('evt_3', 3, '\x6832', now(), 'adm_1', 'x', 'ten_a', 'success'); UPDATE audit_chain_head SET sequence = 3, head_hash = NULL
        23514 INSERT INTO audit_event (id, sequence, prev_hash, timestamp, actor, action, object_id, outcome) VALUES ('evt_3', 3, '\x6832', now(), 'adm_1', 'x', 'ten_a', 'success'); UPDATE audit_chain_head SET sequence = 3, head_hash = '\x'
        23514 INSERT INTO audit_chain_head (sequence, head_hash) VALUES (3, '\x')
        SK001 DELETE FROM audit_chain_head
        SK001 TRUNCATE audit_chain_head
    ",
    )
    .await;
    assert_eq!(head(&pool).await, (2, Some(b"h2".to_vec())));
    assert_eq!(count(&pool, "SELECT count(*) FROM audit_event").await, 2);
    db.drop([pool]).await;
}

/// The insert itself is checked against the head, inside the open
/// transaction; the head and commit checks are not the only line.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn audit_event_insert_must_extend_the_head_before_commit() {
    let (db, pool) = migrated().await;
    append(&pool, 1, None, b"h1").await.unwrap();
    append(&pool, 2, Some(b"h1"), b"h2").await.unwrap();

    for (sequence, prev_hash) in [
        (4, Some(&b"h3"[..])), // ahead of the head
        (4, Some(&b"h2"[..])), // ahead of the head, right previous hash
        (2, Some(&b"h2"[..])), // the head's own sequence, right previous hash
        (3, Some(&b"h1"[..])), // next sequence, wrong previous hash
        (3, None),             // next sequence, no previous hash
    ] {
        let mut tx = pool.begin().await.unwrap();
        let err = insert_event(&mut tx, sequence, prev_hash)
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&err), "SK001", "{sequence} {prev_hash:?}: {err}");
        tx.rollback().await.unwrap();
    }

    // Out of order: 4 first, then 3 with a wrong previous hash, then the
    // head through both. The first insert must already fail.
    let mut tx = pool.begin().await.unwrap();
    let steps = async {
        insert_event(&mut tx, 4, Some(b"h3"))
            .await
            .map_err(|e| (1, e))?;
        insert_event(&mut tx, 3, Some(b"hx"))
            .await
            .map_err(|e| (2, e))?;
        advance_head(&mut tx, 3, b"h3").await.map_err(|e| (3, e))?;
        advance_head(&mut tx, 4, b"h4").await.map_err(|e| (4, e))?;
        Ok::<_, (u32, sqlx::Error)>(())
    };
    let (step, err) = steps.await.unwrap_err();
    assert_eq!((step, sqlstate(&err)), (1, "SK001".into()), "{err}");
    tx.rollback().await.unwrap();

    assert_eq!(head(&pool).await, (2, Some(b"h2".to_vec())));
    assert_eq!(count(&pool, "SELECT count(*) FROM audit_event").await, 2);
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn audit_event_without_head_advance_fails_at_commit() {
    let (db, pool) = migrated().await;
    let mut tx = pool.begin().await.unwrap();
    run(
        &mut *tx,
        "INSERT INTO audit_event (id, sequence, timestamp, actor, action, object_id, outcome)
         VALUES ('evt_1', 1, now(), 'adm_1', 'tenant_create', 'ten_a', 'success')",
    )
    .await;
    let err = tx.commit().await.unwrap_err();
    assert_eq!(sqlstate(&err), "SK001", "{err}");
    assert_eq!(count(&pool, "SELECT count(*) FROM audit_event").await, 0);
    assert_eq!(head(&pool).await, (0, None));
    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn audit_event_references_its_tenant_and_needs_a_unique_sequence_and_timestamp() {
    let (db, pool) = migrated().await;
    run(&pool, TENANTS).await;
    rejects(&pool, "
        23503 INSERT INTO audit_event (id, tenant_id, sequence, timestamp, actor, action, object_id, outcome) VALUES ('evt_1', 'ten_x', 1, now(), 'adm_1', 'principal_create', 'wld_1', 'success')
        23502 INSERT INTO audit_event (id, tenant_id, sequence, actor, action, object_id, outcome) VALUES ('evt_1', 'ten_a', 1, 'adm_1', 'principal_create', 'wld_1', 'success')
        23502 INSERT INTO audit_event (id, tenant_id, sequence, timestamp, actor, action, object_id, outcome) VALUES ('evt_1', 'ten_a', 1, now(), NULL, 'principal_create', 'wld_1', 'success')
    ").await;
    let mut tx = pool.begin().await.unwrap();
    run(
        &mut *tx,
        "INSERT INTO audit_event (id, tenant_id, sequence, timestamp, actor, action, object_id, outcome)
         VALUES ('evt_1', 'ten_a', 1, now(), 'adm_1', 'principal_create', 'wld_1', 'success');
         UPDATE audit_chain_head SET sequence = 1, head_hash = '\\x01'",
    )
    .await;
    tx.commit().await.unwrap();
    // Each case is one implicit transaction, so the error also rolls back
    // the owner's DISABLE TRIGGER, which lets a case reach a CHECK that the
    // chain trigger would otherwise reject first.
    rejects(&pool, r"
        23514 INSERT INTO audit_event (id, sequence, prev_hash, timestamp, actor, action, object_id, outcome) VALUES ('evt_2', 2, '\x01', now(), 'adm_1', 'x', 'ten_a', '')
        23514 INSERT INTO audit_event (id, sequence, prev_hash, timestamp, actor, action, object_id, previous_revision, outcome) VALUES ('evt_2', 2, '\x01', now(), 'adm_1', 'x', 'ten_a', 0, 'success')
        23514 INSERT INTO audit_event (id, sequence, prev_hash, timestamp, actor, action, object_id, new_revision, outcome) VALUES ('evt_2', 2, '\x01', now(), 'adm_1', 'x', 'ten_a', 0, 'success')
        23514 ALTER TABLE audit_event DISABLE TRIGGER USER; INSERT INTO audit_event (id, sequence, timestamp, actor, action, object_id, outcome) VALUES ('evt_2', 2, now(), 'adm_1', 'x', 'ten_a', 'success')
        23514 ALTER TABLE audit_event DISABLE TRIGGER USER; INSERT INTO audit_event (id, sequence, prev_hash, timestamp, actor, action, object_id, outcome) VALUES ('evt_2', 1, '\x01', now(), 'adm_1', 'x', 'ten_a', 'success')
    ").await;

    // The chain trigger rejects a reused sequence first; with the owner's
    // user triggers disabled, the unique constraint still does.
    let mut tx = pool.begin().await.unwrap();
    run(&mut *tx, "ALTER TABLE audit_event DISABLE TRIGGER USER").await;
    assert_rejected(&mut tx, "
        23505 INSERT INTO audit_event (id, sequence, timestamp, actor, action, object_id, outcome) VALUES ('evt_2', 1, now(), 'adm_1', 'x', 'ten_a', 'success')
    ").await;
    tx.rollback().await.unwrap();
    assert_eq!(count(&pool, "SELECT count(*) FROM audit_event").await, 1);
    db.drop([pool]).await;
}

/// SQL for incompressible text: the md5 hex digests of `blocks` consecutive
/// integers from `first`, 32 bytes each.
fn md5_hex(first: u32, blocks: u32) -> String {
    format!(
        "(SELECT string_agg(md5(i::text), '' ORDER BY i) FROM generate_series({first}, {}) i)",
        first + blocks - 1
    )
}

/// `audit_event.action` and `object_id` are keys of the instance event
/// index, so each has a named 255-byte bound (amended in place, 2026-12-10):
/// 256 or 3008 incompressible bytes, the second over the btree limit, or
/// 256 bytes in 128 characters fail with `23514` from the named check,
/// never with the btree error `54000`, in an instance-scope event (a row of
/// the partial index) and in a tenant-scope one. An instance-scope event
/// with an incompressible 255-byte action and object ID fits the index.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn audit_event_action_and_object_id_are_bounded_below_the_index_limit() {
    let (db, pool) = migrated().await;
    run(&pool, TENANTS).await;
    let event = |tenant: &str, action: &str, object_id: &str| {
        format!(
            "INSERT INTO audit_event
                 (id, tenant_id, sequence, timestamp, actor, action, object_id, outcome)
             VALUES ('evt_1', {tenant}, 1, now(), 'adm_1', {action}, {object_id}, 'success');
             UPDATE audit_chain_head SET sequence = 1, head_hash = '\\x01'"
        )
    };
    let mut conn = pool.acquire().await.unwrap();
    for value in [
        md5_hex(1, 8),
        md5_hex(1, 94),
        "repeat('é', 128)".to_string(),
    ] {
        for tenant in ["NULL", "'ten_a'"] {
            for (sql, constraint) in [
                (
                    event(tenant, &value, "'ten_a'"),
                    "audit_event_action_octet_length_check",
                ),
                (
                    event(tenant, "'tenant.update'", &value),
                    "audit_event_object_id_octet_length_check",
                ),
            ] {
                let err = sqlx::raw_sql(AssertSqlSafe(sql.clone()))
                    .execute(&mut *conn)
                    .await
                    .expect_err(&sql);
                assert_eq!(sqlstate(&err), "23514", "{sql}: {err}");
                assert_eq!(
                    err.as_database_error().and_then(|e| e.constraint()),
                    Some(constraint),
                    "{sql}: {err}"
                );
            }
        }
    }
    drop(conn);
    assert_eq!(count(&pool, "SELECT count(*) FROM audit_event").await, 0);
    let (action, object_id) = (
        format!("left({}, 255)", md5_hex(1000, 8)),
        format!("left({}, 255)", md5_hex(2000, 8)),
    );
    sqlx::raw_sql(AssertSqlSafe(event("NULL", &action, &object_id)))
        .execute(&pool)
        .await
        .unwrap();
    let lengths: (i32, i32) = sqlx::query_as(
        "SELECT octet_length(action), octet_length(object_id) FROM audit_event
         WHERE tenant_id IS NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(lengths, (255, 255));
    db.drop([pool]).await;
}

/// Waits until the backend `blocked` waits for a lock held by `holder`.
async fn wait_until_blocked(pool: &PgPool, blocked: i32, holder: i32) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let waiting: bool = sqlx::query_scalar("SELECT $1 = ANY(pg_blocking_pids($2))")
                .bind(holder)
                .bind(blocked)
                .fetch_one(pool)
                .await
                .unwrap();
            if waiting {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the second appender never waited for the head lock");
}

async fn backend_pid(conn: &mut PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(conn)
        .await
        .unwrap()
}

/// The chain trigger locks the head, so a second appender waits for the
/// first to commit and is then checked against the committed head (READ
/// COMMITTED, the default): a sequence taken from the old head fails with
/// SK001, and one taken by locking the head first succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn audit_appenders_queue_on_the_chain_head() {
    let (db, pool) = migrated().await;
    append(&pool, 1, None, b"h1").await.unwrap();
    let mut first = pool.acquire().await.unwrap().detach();
    let mut second = pool.acquire().await.unwrap().detach();
    let (first_pid, second_pid) = (
        backend_pid(&mut first).await,
        backend_pid(&mut second).await,
    );

    // A stale appender: it read head 1 before the first appender moved it.
    run(&mut first, "BEGIN").await;
    insert_event(&mut first, 2, Some(b"h1")).await.unwrap();
    run(&mut second, "BEGIN").await;
    let stale = tokio::spawn(async move {
        let result = insert_event(&mut second, 2, Some(b"h1")).await;
        (second, result)
    });
    wait_until_blocked(&pool, second_pid, first_pid).await;
    assert!(!stale.is_finished());
    advance_head(&mut first, 2, b"h2").await.unwrap();
    run(&mut first, "COMMIT").await;
    let (mut second, result) = stale.await.unwrap();
    let err = result.unwrap_err();
    assert_eq!(sqlstate(&err), "SK001", "{err}");
    run(&mut second, "ROLLBACK").await;

    // The service's way: lock the head, then take the next sequence.
    run(&mut first, "BEGIN").await;
    let locked: (i64, Vec<u8>) =
        sqlx::query_as("SELECT sequence, head_hash FROM audit_chain_head FOR UPDATE")
            .fetch_one(&mut first)
            .await
            .unwrap();
    assert_eq!(locked, (2, b"h2".to_vec()));
    insert_event(&mut first, 3, Some(b"h2")).await.unwrap();
    run(&mut second, "BEGIN").await;
    let queued = tokio::spawn(async move {
        let result: Result<(i64, Vec<u8>), _> =
            sqlx::query_as("SELECT sequence, head_hash FROM audit_chain_head FOR UPDATE")
                .fetch_one(&mut second)
                .await;
        (second, result)
    });
    wait_until_blocked(&pool, second_pid, first_pid).await;
    advance_head(&mut first, 3, b"h3").await.unwrap();
    run(&mut first, "COMMIT").await;
    let (mut second, locked) = queued.await.unwrap();
    let (sequence, hash) = locked.unwrap();
    assert_eq!((sequence, &hash[..]), (3, &b"h3"[..]));
    insert_event(&mut second, sequence + 1, Some(&hash))
        .await
        .unwrap();
    advance_head(&mut second, sequence + 1, b"h4")
        .await
        .unwrap();
    run(&mut second, "COMMIT").await;

    assert_eq!(head(&pool).await, (4, Some(b"h4".to_vec())));
    assert_eq!(count(&pool, "SELECT count(*) FROM audit_event").await, 4);
    first.close().await.unwrap();
    second.close().await.unwrap();
    db.drop([pool]).await;
}

/// The chain functions resolve their tables through a pinned search_path,
/// not the caller's: a role with only DML grants cannot shadow them with
/// temporary tables, and an empty search_path (logical-replication apply,
/// data-only restore) still works.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn audit_chain_guards_ignore_the_callers_search_path() {
    let (mut db, pool) = migrated().await;
    let (role, connect) = db.create_login_role().await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "GRANT SELECT, INSERT, UPDATE ON audit_event, audit_chain_head TO {role}"
    )))
    .execute(&pool)
    .await
    .unwrap();
    audit_chain_shadow(&pool, &role, &connect).await;
    db.drop([pool]).await;
}

/// The same shadowing attempts as
/// [`audit_chain_guards_ignore_the_callers_search_path`], made by the
/// runtime role of `docs/proposals/runtime-role-split.md` (PR 2b), which
/// holds only the grants file's privileges: it may create temporary tables
/// and holds `INSERT` on `audit_event` and `UPDATE (sequence, head_hash)` on
/// `audit_chain_head`, and the guards refuse it all the same.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn audit_chain_guards_ignore_the_runtime_roles_search_path() {
    let (mut db, pool) = migrated().await;
    let (role, connect) = db.runtime_login().await;
    audit_chain_shadow(&pool, &role, &connect).await;
    db.drop([pool]).await;
}

/// Shadows the chain table as the login `role`, which is not the owner,
/// and checks that the guards see the real tables; then appends one event
/// with an empty search_path.
async fn audit_chain_shadow(pool: &PgPool, role: &str, connect: &PgConnectOptions) {
    let mut writer = PgConnection::connect_with(connect).await.unwrap();
    let superuser: bool =
        sqlx::query_scalar("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
            .fetch_one(&mut writer)
            .await
            .unwrap();
    assert!(!superuser);
    let owner: String = sqlx::query_scalar(
        "SELECT tableowner::text FROM pg_tables WHERE tablename = 'audit_chain_head'",
    )
    .fetch_one(&mut writer)
    .await
    .unwrap();
    assert_ne!(owner, role);

    // Rule 1: a forged head in pg_temp does not make event 42 extend it.
    // The insert itself fails, inside the transaction, not only the commit.
    run(
        &mut writer,
        r"CREATE TEMP TABLE audit_chain_head (singleton boolean, sequence bigint, head_hash bytea);
          INSERT INTO pg_temp.audit_chain_head VALUES (true, 41, '\x41')",
    )
    .await;
    run(&mut writer, "BEGIN").await;
    let err = insert_event(&mut writer, 42, Some(b"\x41"))
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err), "SK001", "{err}");
    run(&mut writer, "ROLLBACK").await;

    // Rule 3: advancing only the shadow head does not pass the commit check.
    run(&mut writer, "BEGIN").await;
    insert_event(&mut writer, 1, None).await.unwrap();
    run(
        &mut writer,
        r"UPDATE audit_chain_head SET sequence = 1, head_hash = '\x01'",
    )
    .await;
    let err = sqlx::raw_sql("COMMIT")
        .execute(&mut writer)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err), "SK001", "{err}");

    // Rule 2: a shadow event does not let the real head advance.
    run(
        &mut writer,
        "CREATE TEMP TABLE audit_event (sequence bigint);
         INSERT INTO pg_temp.audit_event VALUES (1)",
    )
    .await;
    assert_rejected(
        &mut writer,
        r"SK001 UPDATE public.audit_chain_head SET sequence = 1, head_hash = '\x01'",
    )
    .await;
    writer.close().await.unwrap();
    assert_eq!(head(pool).await, (0, None));
    assert_eq!(count(pool, "SELECT count(*) FROM audit_event").await, 0);

    // An empty search_path, as logical-replication apply and pg_dump set.
    let mut writer = PgConnection::connect_with(connect).await.unwrap();
    run(
        &mut writer,
        r"SET search_path = '';
          BEGIN;
          INSERT INTO public.audit_event (id, sequence, timestamp, actor, action, object_id, outcome)
              VALUES ('evt_1', 1, now(), 'adm_1', 'x', 'inst_1', 'success');
          UPDATE public.audit_chain_head SET sequence = 1, head_hash = '\x01';
          COMMIT",
    )
    .await;
    writer.close().await.unwrap();
    assert_eq!(head(pool).await, (1, Some(vec![1])));
}

/// Seeds one row in each table with an update guard and returns a login role
/// that may only read and update them.
async fn update_guard_writer(db: &mut TestDb, pool: &PgPool) -> PgConnection {
    run(pool, TENANTS).await;
    run(pool, POLICY).await;
    run(
        pool,
        "INSERT INTO egress_allowlist_entry VALUES
             ('egr_1', 'jwks', 'https://keys.example:443/', 'enabled')",
    )
    .await;
    let (role, connect) = db.create_login_role().await;
    // The writer takes no authority key: `0021`'s row guard would refuse
    // it before the update guard under test.
    run(
        pool,
        "ALTER TABLE tenant DISABLE TRIGGER tenant_authority_lock",
    )
    .await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "GRANT SELECT, UPDATE ON tenant, instance_security_policy, egress_allowlist_entry
         TO {role}"
    )))
    .execute(pool)
    .await
    .unwrap();
    let mut writer = PgConnection::connect_with(&connect).await.unwrap();
    let superuser: bool =
        sqlx::query_scalar("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
            .fetch_one(&mut writer)
            .await
            .unwrap();
    assert!(!superuser);
    writer
}

/// A temporary table named `jsonb` is also a type that the caller's
/// search_path finds before `pg_catalog.jsonb`; the immutable-column guard
/// must still use the built-in type.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn update_guards_ignore_a_temporary_jsonb_type() {
    let (mut db, pool) = migrated().await;
    let mut writer = update_guard_writer(&mut db, &pool).await;
    // Before any guard runs in this session, so none is compiled yet.
    run(&mut writer, "CREATE TEMP TABLE jsonb (x int)").await;
    assert_rejected(
        &mut writer,
        "SK001 UPDATE tenant SET secret_namespace = 'ns_z', revision = revision + 1 WHERE id = 'ten_a'",
    )
    .await;
    run(
        &mut writer,
        "UPDATE tenant SET name = 'x', revision = revision + 1 WHERE id = 'ten_a'",
    )
    .await;
    writer.close().await.unwrap();
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM tenant WHERE secret_namespace = 'ns_a' AND name = 'x'"
        )
        .await,
        1
    );
    db.drop([pool]).await;
}

/// The runtime role of `docs/proposals/runtime-role-split.md` (PR 2b) may
/// create temporary tables too. With a temporary `jsonb` created before any
/// guard is compiled in its session, the guards of the three tables still
/// use the built-in type: the updates the grants file allows apply, an
/// update without a revision bump is refused by the guard (`SK001`), and an
/// immutable column is refused before any guard runs (`42501`).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn update_guards_ignore_a_temporary_jsonb_type_of_the_runtime_role() {
    let (mut db, pool) = migrated().await;
    run(&pool, TENANTS).await;
    run(&pool, POLICY).await;
    run(
        &pool,
        "INSERT INTO egress_allowlist_entry VALUES
             ('egr_1', 'jwks', 'https://keys.example:443/', 'enabled')",
    )
    .await;
    // The writer takes no authority key: `0021`'s row guard would refuse
    // it before the update guard under test.
    run(
        &pool,
        "ALTER TABLE tenant DISABLE TRIGGER tenant_authority_lock",
    )
    .await;
    let (_, connect) = db.runtime_login().await;
    let mut writer = PgConnection::connect_with(&connect).await.unwrap();
    run(&mut writer, "CREATE TEMP TABLE jsonb (x int)").await;
    run(
        &mut writer,
        "UPDATE tenant SET name = 'x', revision = revision + 1 WHERE id = 'ten_a';
         UPDATE instance_security_policy
             SET widening_second_approver = NOT widening_second_approver,
                 revision = revision + 1;
         UPDATE egress_allowlist_entry SET status = 'disabled', revision = revision + 1",
    )
    .await;
    assert_rejected(
        &mut writer,
        "SK001 UPDATE tenant SET name = 'y' WHERE id = 'ten_a'
         SK001 UPDATE egress_allowlist_entry SET status = 'enabled'
         42501 UPDATE tenant SET secret_namespace = 'ns_z', revision = revision + 1 WHERE id = 'ten_a'",
    )
    .await;
    writer.close().await.unwrap();
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM tenant
             WHERE id = 'ten_a' AND secret_namespace = 'ns_a' AND name = 'x' AND revision = 2"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM egress_allowlist_entry WHERE status = 'disabled' AND revision = 2"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM instance_security_policy WHERE revision = 2"
        )
        .await,
        1
    );
    db.drop([pool]).await;
}

/// A role that can create objects in some schema puts it ahead of
/// `pg_catalog` with an `=` that calls everything equal. The guards compare
/// with the built-in operators all the same.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn update_guards_ignore_operators_on_the_callers_search_path() {
    let (mut db, pool) = migrated().await;
    let mut writer = update_guard_writer(&mut db, &pool).await;
    run(
        &pool,
        "UPDATE instance_security_policy SET audit_sink_validated_at = '2026-01-01T00:00:00Z'",
    )
    .await;
    let role: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(&mut writer)
        .await
        .unwrap();
    run(&pool, "CREATE SCHEMA evil").await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "GRANT USAGE, CREATE ON SCHEMA evil TO {role}"
    )))
    .execute(&pool)
    .await
    .unwrap();
    run(
        &mut writer,
        "CREATE FUNCTION evil.same(jsonb, jsonb) RETURNS boolean LANGUAGE sql AS 'SELECT true';
         CREATE OPERATOR evil.= (LEFTARG = jsonb, RIGHTARG = jsonb, FUNCTION = evil.same);
         CREATE FUNCTION evil.same(bigint, bigint) RETURNS boolean LANGUAGE sql AS 'SELECT true';
         CREATE OPERATOR evil.= (LEFTARG = bigint, RIGHTARG = bigint, FUNCTION = evil.same);
         CREATE FUNCTION evil.same(bytea, bytea) RETURNS boolean LANGUAGE sql AS 'SELECT true';
         CREATE OPERATOR evil.= (LEFTARG = bytea, RIGHTARG = bytea, FUNCTION = evil.same);
         SET search_path = evil, pg_catalog, public",
    )
    .await;
    // The shadow is in effect for the caller's own expressions.
    let shadowed: bool = sqlx::query_scalar("SELECT 1::bigint = 2::bigint")
        .fetch_one(&mut writer)
        .await
        .unwrap();
    assert!(shadowed);
    assert_rejected(&mut writer, r"
        SK001 UPDATE tenant SET secret_namespace = 'ns_z', revision = revision + 1 WHERE id = 'ten_a'
        SK001 UPDATE egress_allowlist_entry SET purpose = 'token_review', revision = revision + 1
        SK001 UPDATE instance_security_policy SET widening_second_approver = true, revision = 7
        SK001 UPDATE instance_security_policy SET widening_second_approver = true
        SK001 UPDATE instance_security_policy SET revision = revision
        SK001 UPDATE instance_security_policy SET single_actor_mode = true, revision = revision + 1
        SK001 UPDATE instance_security_policy SET widening_second_approver = true, single_actor_mode = true, revision = revision + 1
        SK001 UPDATE egress_allowlist_entry SET status = 'disabled', revision = 7
        SK001 UPDATE instance_security_policy SET audit_sink_config_digest = '\x02'
    ").await;
    run(
        &mut writer,
        "UPDATE tenant SET name = 'x', revision = revision + 1 WHERE id = 'ten_a'",
    )
    .await;
    writer.close().await.unwrap();
    let row: (Option<Vec<u8>>, bool, i64) = sqlx::query_as(
        "SELECT audit_sink_config_digest, widening_second_approver, revision
         FROM instance_security_policy",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row, (Some(vec![1]), false, 1));
    db.drop([pool]).await;
}

/// The chain guards compare with the built-in operators too: a login role
/// that puts its own `=` and `>=` ahead of `pg_catalog` can neither append
/// out of order nor leave the head behind.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn audit_chain_guards_ignore_operators_on_the_callers_search_path() {
    let (mut db, pool) = migrated().await;
    let (role, connect) = db.create_login_role().await;
    run(&pool, "CREATE SCHEMA evil").await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "GRANT SELECT, INSERT, UPDATE ON audit_event, audit_chain_head TO {role};
         GRANT USAGE, CREATE ON SCHEMA evil TO {role}"
    )))
    .execute(&pool)
    .await
    .unwrap();
    let mut writer = PgConnection::connect_with(&connect).await.unwrap();
    let superuser: bool =
        sqlx::query_scalar("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
            .fetch_one(&mut writer)
            .await
            .unwrap();
    assert!(!superuser);
    run(
        &mut writer,
        "CREATE FUNCTION evil.same(bigint, bigint) RETURNS boolean LANGUAGE sql AS 'SELECT true';
         CREATE OPERATOR evil.= (LEFTARG = bigint, RIGHTARG = bigint, FUNCTION = evil.same);
         CREATE OPERATOR evil.>= (LEFTARG = bigint, RIGHTARG = bigint, FUNCTION = evil.same);
         CREATE FUNCTION evil.same(bytea, bytea) RETURNS boolean LANGUAGE sql AS 'SELECT true';
         CREATE OPERATOR evil.= (LEFTARG = bytea, RIGHTARG = bytea, FUNCTION = evil.same);
         SET search_path = evil, pg_catalog, public",
    )
    .await;
    // The shadow is in effect for the caller's own expressions.
    let shadowed: bool = sqlx::query_scalar(
        r"SELECT 1::bigint = 2::bigint AND 1::bigint >= 2::bigint AND '\x01'::bytea = '\x02'::bytea",
    )
    .fetch_one(&mut writer)
    .await
    .unwrap();
    assert!(shadowed);

    append_on(&mut writer, 1, None, b"h1").await.unwrap();
    // Rule 1: the insert itself fails.
    for (sequence, prev_hash) in [
        (3, Some(&b"h1"[..])), // gap
        (2, Some(&b"hx"[..])), // wrong previous hash
    ] {
        let mut tx = writer.begin().await.unwrap();
        let err = insert_event(&mut tx, sequence, prev_hash)
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&err), "SK001", "{sequence} {prev_hash:?}: {err}");
        tx.rollback().await.unwrap();
    }
    // Rule 2: the head does not skip an event.
    let mut tx = writer.begin().await.unwrap();
    insert_event(&mut tx, 2, Some(b"h1")).await.unwrap();
    let err = advance_head(&mut tx, 3, b"h3").await.unwrap_err();
    assert_eq!(sqlstate(&err), "SK001", "{err}");
    tx.rollback().await.unwrap();
    // Rule 3: the commit fails while the head is behind.
    let mut tx = writer.begin().await.unwrap();
    insert_event(&mut tx, 2, Some(b"h1")).await.unwrap();
    let err = tx.commit().await.unwrap_err();
    assert_eq!(sqlstate(&err), "SK001", "{err}");

    append_on(&mut writer, 2, Some(b"h1"), b"h2").await.unwrap();
    writer.close().await.unwrap();
    assert_eq!(head(&pool).await, (2, Some(b"h2".to_vec())));
    assert_eq!(count(&pool, "SELECT count(*) FROM audit_event").await, 2);
    db.drop([pool]).await;
}

/// A schema name may contain `$$`, which must not end a function body early,
/// and upper case and spaces, which only a quoted identifier (`%I`, not
/// `%s`) keeps. The migration runs in that schema, and the chain works there.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn foundation_migrates_and_chains_in_a_schema_named_with_dollar_quotes() {
    let db = TestDb::create().await;
    let admin = db.pool().await;
    run(&admin, r#"CREATE SCHEMA "Audit $$2026""#).await;
    let pool = db.pool_with_search_path(r#""Audit $$2026""#).await;
    persistence::migrate(&pool).await.unwrap();
    let schema: String = sqlx::query_scalar("SELECT current_schema()")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(schema, "Audit $$2026");
    assert_eq!(
        count(&admin, "SELECT count(*) FROM pg_tables WHERE tablename = 'audit_event' AND schemaname = 'Audit $$2026'").await,
        1
    );
    assert_eq!(
        count(
            &admin,
            "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'"
        )
        .await,
        0
    );
    assert_functions_pin_search_path(&pool).await;
    append(&pool, 1, None, b"h1").await.unwrap();
    let err = append(&pool, 3, Some(b"h1"), b"h3").await.unwrap_err();
    assert_eq!(sqlstate(&err), "SK001", "{err}");
    assert_eq!(head(&pool).await, (1, Some(b"h1".to_vec())));
    db.drop([admin, pool]).await;
}

/// Once 0005 is applied, audit_event and instance_security_policy are
/// foreign-key targets: a bare TRUNCATE of either fails with 0A000
/// (`feature_not_supported`, a table referenced in a foreign key) before the
/// truncate guard runs, also under `session_replication_role = replica`.
/// The guard tests above therefore name the referencing tables too.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn bare_truncate_of_a_referenced_foundation_table_fails_before_its_guard() {
    let (db, pool) = migrated().await;
    run(&pool, POLICY).await;
    let mut conn = pool.acquire().await.unwrap();
    for setup in [
        "SET session_replication_role = origin",
        "SET session_replication_role = replica",
    ] {
        run(&mut *conn, setup).await;
        for (sql, message) in [
            (
                "TRUNCATE audit_event",
                "cannot truncate a table referenced in a foreign key constraint",
            ),
            (
                "TRUNCATE instance_security_policy",
                "cannot truncate a table referenced in a foreign key constraint",
            ),
        ] {
            assert_rejected_with_message(&mut conn, "0A000", sql, message).await;
        }
    }
    conn.close().await.unwrap();
    assert_eq!(
        count(&pool, "SELECT count(*) FROM instance_security_policy").await,
        1
    );
    db.drop([pool]).await;
}

/// Runs, on one connection after `setup`, writes that the foundation guards
/// must reject with SK001.
async fn assert_guards_hold(pool: &PgPool, setup: &'static str) {
    run(pool, TENANTS).await;
    run(
        pool,
        r"INSERT INTO instance_security_policy
              (instance_id, audit_sink_config_digest, audit_sink_validated_at)
          VALUES ('inst_1', '\x01', now())",
    )
    .await;
    run(
        pool,
        "INSERT INTO egress_allowlist_entry VALUES
             ('egr_1', 'jwks', 'https://keys.example:443/', 'enabled')",
    )
    .await;
    append(pool, 1, None, b"h1").await.unwrap();

    let mut conn = pool.acquire().await.unwrap();
    run(&mut *conn, setup).await;
    assert_rejected(&mut conn, r"
        SK001 UPDATE audit_event SET outcome = 'denied'
        SK001 DELETE FROM audit_event
        SK001 INSERT INTO audit_event (id, sequence, prev_hash, timestamp, actor, action, object_id, outcome) VALUES ('evt_9', 9, '\x09', now(), 'adm_1', 'x', 'ten_a', 'success')
        SK001 UPDATE audit_chain_head SET sequence = 5, head_hash = '\x05'
        SK001 DELETE FROM audit_chain_head
        SK001 UPDATE tenant SET secret_namespace = 'ns_z', revision = revision + 1 WHERE id = 'ten_a'
        SK001 UPDATE instance_security_policy SET single_actor_mode = true, revision = revision + 1
        SK001 UPDATE instance_security_policy SET audit_sink_config_digest = '\x02'
        SK001 DELETE FROM instance_security_policy
        SK001 UPDATE egress_allowlist_entry SET purpose = 'token_review', revision = 2
        SK001 DELETE FROM egress_allowlist_entry
    ").await;
    // 0005 makes audit events foreign-key targets, so the truncate names the
    // referencing administrative_operation; the event guard rejects it.
    assert_rejected_with_message(
        &mut conn,
        "SK001",
        "TRUNCATE audit_event, administrative_operation",
        "TRUNCATE on append-only table audit_event is not allowed",
    )
    .await;
    conn.close().await.unwrap();
    assert_eq!(count(pool, "SELECT count(*) FROM audit_event").await, 1);
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn foundation_guards_reject_forbidden_writes() {
    let (db, pool) = migrated().await;
    // No session setup: this runs in the default replication mode and
    // needs no superuser.
    assert_guards_hold(&pool, "SELECT 1").await;
    db.drop([pool]).await;
}

/// `ENABLE ALWAYS` keeps the guards firing in replica mode, which would
/// otherwise skip ordinary triggers. Setting the mode needs a superuser or
/// `SET` on the parameter.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn foundation_guards_hold_under_replica_role() {
    let (db, pool) = migrated().await;
    assert_guards_hold(&pool, "SET session_replication_role = replica").await;
    // Foreign keys, unlike the guards, are not enforced in replica mode
    // (a limit recorded in migrations/README.md).
    let mut conn = pool.acquire().await.unwrap();
    run(
        &mut *conn,
        "SET session_replication_role = replica;
         INSERT INTO principal VALUES ('wld_9', 'ten_missing', 'workload', 'w', 'enabled')",
    )
    .await;
    conn.close().await.unwrap();
    db.drop([pool]).await;
}
