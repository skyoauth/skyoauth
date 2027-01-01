//! R8's start checks (`docs/proposals/runtime-role-split.md`, R8): the
//! schema check ([`check_schema`]) and the role check ([`check_role`]).
//!
//! The grants step of `migrate` runs [`check_role`] on the runtime role in
//! its own transaction before it commits
//! ([`apply_runtime_privileges`](super::apply_runtime_privileges), R2 step
//! 4), and the server runs both checks once before serving, in one
//! transaction on one connection of its runtime pool ([`open_runtime`] and
//! [`RuntimePool::check`], PR 5 of the proposal), which then keeps every
//! connection on the checked schema and role.
//!
//! Every message names the problem and the step to run or the privilege to
//! remove, with identifiers only (role, schema, table, column, database
//! and migration names, quoted as SQL identifiers where needed), never a URL
//! or a password. All violations are collected, sorted and reported
//! together.
//!
//! Both checks look at one schema, `current_schema()` of the connection:
//! the schema check reads `_sqlx_migrations` only when that table is in it,
//! and the role check refuses a grants-file entry that names no table of
//! it, so an empty schema earlier in the `search_path` (such as a `$user`
//! schema) cannot make them compare nothing.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::{Arc, OnceLock},
    time::Duration,
};

use sqlx::{
    Connection, PgConnection, PgPool, Postgres, pool::PoolConnection, postgres::PgPoolOptions,
};

use super::{
    ACQUIRE_TIMEOUT_VAR, DATABASE_URL_VAR, DatabaseConfig, EXCHANGE_URL_VAR, MIGRATOR,
    runtime_privileges::{expected_exchange_privileges_json, expected_privileges_json},
};

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

/// One difference between the applied migrations and the embedded ones.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SchemaProblem {
    /// An embedded migration that the database has not applied.
    NotApplied(i64),
    /// A migration recorded as not successful (left partially applied).
    Failed(i64),
    /// An applied migration whose checksum differs from the embedded file.
    ChecksumMismatch(i64),
    /// An applied migration this binary does not know.
    Unknown(i64),
}

impl fmt::Display for SchemaProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotApplied(version) => write!(
                f,
                "migration {version} is not applied: run `skyoauth-service migrate`"
            ),
            Self::Failed(version) => write!(
                f,
                "migration {version} was left partially applied: repair the database, \
                 then run `skyoauth-service migrate`"
            ),
            Self::ChecksumMismatch(version) => write!(
                f,
                "migration {version} differs from the file that was applied (it was edited \
                 after being applied): before the first tagged release, recreate the \
                 database and run `skyoauth-service migrate`"
            ),
            Self::Unknown(version) => write!(
                f,
                "the database records migration {version}, which this binary does not know \
                 (the schema is newer than the binary): run the binary that applied it"
            ),
        }
    }
}

/// Why [`check_schema`] refuses.
#[derive(Debug)]
pub enum SchemaCheckError {
    /// The applied migrations differ from the embedded ones, sorted.
    Mismatch(Vec<SchemaProblem>),
    /// The check itself failed (for example without `SELECT` on
    /// `_sqlx_migrations`).
    Database(sqlx::Error),
}

impl fmt::Display for SchemaCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mismatch(problems) => {
                write!(f, "the database schema does not match this binary: ")?;
                write_list(f, problems)
            }
            Self::Database(err) => write!(f, "cannot check the database schema: {err}"),
        }
    }
}

impl std::error::Error for SchemaCheckError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(err) => Some(err),
            Self::Mismatch(_) => None,
        }
    }
}

impl From<sqlx::Error> for SchemaCheckError {
    fn from(err: sqlx::Error) -> Self {
        Self::Database(err)
    }
}

/// The table sqlx records applied migrations in ([`MIGRATOR`] uses the
/// default name; a unit test pins it), counted only when the name resolves
/// to the table of `current_schema()`, the schema the role check compares:
/// a `_sqlx_migrations` of another schema of the `search_path` (or a
/// temporary one) is not this schema's record.
const MIGRATIONS_TABLE_EXISTS: &str = "\
    SELECT EXISTS (SELECT FROM pg_catalog.pg_class AS c \
        JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace \
        WHERE c.oid = pg_catalog.to_regclass('_sqlx_migrations') \
          AND n.nspname = current_schema())";
const APPLIED_MIGRATIONS: &str =
    "SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version";

/// R8's schema check: the applied rows of `_sqlx_migrations` against the
/// embedded [`MIGRATOR`]. An embedded migration not applied or not
/// successful, a checksum mismatch, and an applied migration the binary
/// does not know are refusals, the conditions `migrate` refuses or
/// resolves. Needs `SELECT` on `_sqlx_migrations` (the runtime role has
/// it); without the table in `current_schema()`, every migration is
/// reported as not applied.
pub async fn check_schema(conn: &mut PgConnection) -> Result<(), SchemaCheckError> {
    let exists: bool = sqlx::query_scalar(MIGRATIONS_TABLE_EXISTS)
        .fetch_one(&mut *conn)
        .await?;
    let applied: Vec<(i64, bool, Vec<u8>)> = if exists {
        sqlx::query_as(APPLIED_MIGRATIONS)
            .fetch_all(&mut *conn)
            .await?
    } else {
        Vec::new()
    };
    let embedded = MIGRATOR
        .iter()
        .filter(|migration| !migration.migration_type.is_down_migration())
        .map(|migration| (migration.version, &*migration.checksum));
    let problems = compare_migrations(embedded, &applied);
    if problems.is_empty() {
        Ok(())
    } else {
        Err(SchemaCheckError::Mismatch(problems))
    }
}

/// The problems of `applied` (version, success, checksum) against
/// `embedded` (version, checksum), sorted.
fn compare_migrations<'a>(
    embedded: impl IntoIterator<Item = (i64, &'a [u8])>,
    applied: &[(i64, bool, Vec<u8>)],
) -> Vec<SchemaProblem> {
    let embedded: BTreeMap<i64, &[u8]> = embedded.into_iter().collect();
    let mut problems = BTreeSet::new();
    for (version, success, checksum) in applied {
        match embedded.get(version) {
            None => problems.insert(SchemaProblem::Unknown(*version)),
            Some(_) if !success => problems.insert(SchemaProblem::Failed(*version)),
            Some(expected) if *expected != checksum.as_slice() => {
                problems.insert(SchemaProblem::ChecksumMismatch(*version))
            }
            Some(_) => false,
        };
    }
    for version in embedded.keys() {
        if !applied.iter().any(|(applied, ..)| applied == version) {
            problems.insert(SchemaProblem::NotApplied(*version));
        }
    }
    problems.into_iter().collect()
}

// ---------------------------------------------------------------------------
// Role
// ---------------------------------------------------------------------------

/// The role [`check_role`] checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleSubject<'a> {
    /// The login of the connection (`session_user`): the server's login.
    /// _R_ and the refusals are built from it, not from `current_user`,
    /// which a stored `ALTER ROLE … SET role` can make another role that
    /// `SET ROLE NONE` leaves again; the privileges the grants file lists
    /// must be held by `current_user`, the role the queries run as. Also
    /// refuses a session whose `session_replication_role` is not `origin`,
    /// and probes `SET LOCAL session_replication_role` in a transaction
    /// that is rolled back.
    CurrentUser,
    /// A role by name: the runtime group role in `migrate`'s grants step.
    /// A `NOLOGIN` group role cannot be probed from another session, so
    /// only `has_parameter_privilege` speaks for `session_replication_role`,
    /// with the stored settings (`pg_db_role_setting`) of the role and of
    /// the database.
    Named(&'a str),
}

/// What the role check accepts with a warning.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum RoleWarning {
    /// The role has `SELECT` on columns of a table whose entry in the grants
    /// file lists none.
    ExtraSelect {
        role: String,
        table: String,
        columns: Vec<String>,
    },
    /// Another role (not the table's owner, not the checked role nor one it
    /// is a member of) holds `INSERT`, `UPDATE` or `DELETE` on a table of
    /// the schema, for example the stale grants of a renamed runtime role.
    OtherWriter {
        grantee: String,
        table: String,
        privileges: Vec<String>,
    },
}

impl fmt::Display for RoleWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExtraSelect {
                role,
                table,
                columns,
            } => {
                write!(f, "role {role} has SELECT on ")?;
                write_columns(f, table, columns)?;
                write!(
                    f,
                    ", which the grants file does not list; revoke it unless intended"
                )
            }
            Self::OtherWriter {
                grantee,
                table,
                privileges,
            } => write!(
                f,
                "role {grantee}, which is not the checked role, holds {} on {table} (a \
                 renamed runtime role keeps its grants); remove them (REVOKE ... FROM \
                 {grantee}, or DROP ROLE {grantee})",
                privileges.join(", ")
            ),
        }
    }
}

/// What [`check_role`] accepted, with its warnings (`notices`), sorted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoleReport {
    pub notices: Vec<RoleWarning>,
}

/// One refusal of the role check. `role` is the checked role; `through` is
/// the role of _R_ (the checked role and every role it is a member of,
/// with or without `INHERIT`) that carries the problem, the checked role
/// itself when it is its own.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum RoleViolation {
    /// No role of that name exists.
    NotFound { role: String },
    /// `current_schema()` is null: no schema of the search path exists or
    /// the role has `USAGE` on none.
    NoSchema { role: String },
    /// Tables the grants file lists are not in the checked schema
    /// (`current_schema()`): another schema of the `search_path` (such as an
    /// empty `$user` schema) comes first, or the migrations are not applied.
    TablesMissing { schema: String, tables: Vec<String> },
    /// A role in _R_ is a superuser.
    Superuser { role: String, through: String },
    /// A role in _R_ has `CREATEROLE` (on PostgreSQL 15 it can grant itself
    /// membership in the owner's role).
    CreateRole { role: String, through: String },
    /// A role in _R_ owns the schema or objects of it (tables, views,
    /// sequences, functions, and types: domains, enums, ranges and
    /// standalone composite types), listed.
    OwnsObjects {
        role: String,
        through: String,
        objects: Vec<String>,
    },
    /// A role in _R_ owns the current database.
    OwnsDatabase {
        role: String,
        through: String,
        database: String,
    },
    /// The role is a member of `pg_execute_server_program`,
    /// `pg_write_server_files` or (PostgreSQL 17 or later) `pg_maintain`.
    ServerRole { role: String, server_role: String },
    /// A role in _R_ owns objects of, or holds privileges in, another
    /// database of the cluster (`pg_shdepend`), owns one, or holds a
    /// privilege on one (`CONNECT`, `CREATE`, `TEMPORARY` in its ACL).
    OtherDatabase {
        role: String,
        through: String,
        database: String,
    },
    /// A role in _R_ may set `session_replication_role`, which turns off
    /// the foreign keys and ordinary triggers.
    SessionReplicationRole { role: String, through: String },
    /// `session_replication_role` is not `origin`: for
    /// [`RoleSubject::CurrentUser`] in the session (`source` is `None`),
    /// for [`RoleSubject::Named`] in a stored setting of the role or of
    /// the database (`source` is the `ALTER` target that resets it, such
    /// as `ROLE r IN DATABASE d` or `DATABASE d`). The server requires
    /// `origin`, which the role cannot set back; `replica` would turn the
    /// foreign keys and ordinary triggers off (`local` does not, but is
    /// refused all the same), so the message names the value found and
    /// the requirement, not an effect.
    ReplicationRoleSetting {
        role: String,
        value: String,
        source: Option<String>,
    },
    /// The role, or a role in _R_, has `CREATE` on the schema; `via` lists
    /// the grantees of the schema's ACL that give it (`PUBLIC` or roles in
    /// _R_).
    CreateOnSchema {
        role: String,
        schema: String,
        via: Vec<String>,
    },
    /// The role, or a role in _R_, has `CREATE` on the current database
    /// (it can create schemas, and install trusted extensions); `via` lists
    /// the grantees of the database's ACL that give it (`PUBLIC` or roles
    /// in _R_). `CONNECT` and `TEMPORARY`, which `PUBLIC` holds by default,
    /// are not refused.
    CreateOnDatabase {
        role: String,
        database: String,
        via: Vec<String>,
    },
    /// The role lacks `USAGE` on the schema.
    SchemaUsageMissing { role: String, schema: String },
    /// The role lacks `EXECUTE` on the function the `CHECK` on
    /// `signature_algorithm_policy` calls, so a write of the policy would
    /// fail (for [`RoleSubject::CurrentUser`], `role` is `current_user`).
    ExecuteMissing { role: String, function: String },
    /// The role, or a role in _R_, has a privilege the grants file does not
    /// list: on the table when `columns` is empty (`DELETE`, `TRUNCATE`,
    /// `TRIGGER`, `REFERENCES`, `MAINTAIN`), else on those columns
    /// (`INSERT`, `UPDATE`).
    Extra {
        role: String,
        privilege: String,
        table: String,
        columns: Vec<String>,
    },
    /// The role lacks a privilege the grants file lists, on the table or on
    /// those columns (for [`RoleSubject::CurrentUser`], `role` is
    /// `current_user`, the role the queries run as).
    Missing {
        role: String,
        privilege: String,
        table: String,
        columns: Vec<String>,
    },
    /// The role, or a role in _R_, has privileges on a sequence of the
    /// schema (none is granted).
    SequencePrivilege {
        role: String,
        sequence: String,
        privileges: Vec<String>,
    },
    /// `PUBLIC` holds a write privilege (or `TRUNCATE`, `TRIGGER`,
    /// `REFERENCES`, `MAINTAIN`) on a table of the schema, or on those
    /// columns of it: every role of the cluster can use it.
    PublicGrant {
        privilege: String,
        table: String,
        columns: Vec<String>,
    },
}

/// "role R" when `through` is `role`, else "role T (role R is a member of
/// it)".
fn who(role: &str, through: &str) -> String {
    if role == through {
        format!("role {role}")
    } else {
        format!("role {through} (role {role} is a member of it)")
    }
}

/// `table` when `columns` is empty, else `table.c1, table.c2`.
fn write_columns(f: &mut fmt::Formatter<'_>, table: &str, columns: &[String]) -> fmt::Result {
    if columns.is_empty() {
        return write!(f, "{table}");
    }
    for (index, column) in columns.iter().enumerate() {
        if index > 0 {
            write!(f, ", ")?;
        }
        write!(f, "{table}.{column}")?;
    }
    Ok(())
}

/// At most this many owned objects are named in a message.
const OBJECTS_SHOWN: usize = 5;

impl fmt::Display for RoleViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound { role } => write!(f, "role {role} does not exist; create it first"),
            Self::NoSchema { role } => write!(
                f,
                "no schema is selected for role {role}: it has USAGE on no schema of its \
                 search_path; grant it USAGE on the application schema"
            ),
            Self::TablesMissing { schema, tables } => {
                write!(f, "schema {schema}, the checked schema, has no table ")?;
                let shown = tables.len().min(OBJECTS_SHOWN);
                write!(f, "{}", tables[..shown].join(", "))?;
                if tables.len() > shown {
                    write!(f, " and {} more", tables.len() - shown)?;
                }
                write!(
                    f,
                    " of the grants file; put the application schema first in the role's \
                     search_path (another schema, such as one named after the role, comes \
                     first), or run `skyoauth-service migrate`"
                )
            }
            Self::Superuser { role, through } => write!(
                f,
                "{} is a superuser; use a role that is not one and is not a member of one",
                who(role, through)
            ),
            Self::CreateRole { role, through } => write!(
                f,
                "{} has CREATEROLE; remove it (ALTER ROLE {through} NOCREATEROLE) or the \
                 membership",
                who(role, through)
            ),
            Self::OwnsObjects {
                role,
                through,
                objects,
            } => {
                write!(f, "{} owns ", who(role, through))?;
                let shown = objects.len().min(OBJECTS_SHOWN);
                write!(f, "{}", objects[..shown].join(", "))?;
                if objects.len() > shown {
                    write!(f, " and {} more", objects.len() - shown)?;
                }
                write!(
                    f,
                    "; the server's database roles must own nothing and be no member of an owner: \
                     revoke the membership, or reassign the objects to the migrate role"
                )
            }
            Self::OwnsDatabase {
                role,
                through,
                database,
            } => write!(
                f,
                "{} owns database {database}; the server's database roles must own \
                 nothing: make another role its owner (ALTER DATABASE {database} OWNER TO \
                 ...) or give the server another role",
                who(role, through)
            ),
            Self::ServerRole { role, server_role } => write!(
                f,
                "role {role} is a member of {server_role}; revoke the membership (REVOKE \
                 {server_role} FROM {role}, or from the role it is granted through)"
            ),
            Self::OtherDatabase {
                role,
                through,
                database,
            } => write!(
                f,
                "{} owns objects or holds privileges in database {database}; each of the \
                 server's database roles serves one database: use a role of its own for each \
                 instance, or remove \
                 them (REASSIGN OWNED, DROP OWNED in that database)",
                who(role, through)
            ),
            Self::SessionReplicationRole { role, through } => write!(
                f,
                "{} may set session_replication_role, which turns off the foreign keys; \
                 revoke it (REVOKE SET ON PARAMETER session_replication_role FROM {through})",
                who(role, through)
            ),
            Self::ReplicationRoleSetting {
                role,
                value,
                source: None,
            } => write!(
                f,
                "the session of role {role} runs with session_replication_role = {value}; the \
                 server requires origin: remove the setting that sets it (ALTER ROLE {role} \
                 RESET session_replication_role, or the database's)"
            ),
            Self::ReplicationRoleSetting {
                role,
                value,
                source: Some(source),
            } => write!(
                f,
                "the sessions of role {role} get session_replication_role = {value} from a \
                 stored setting; the server requires origin: remove it (ALTER {source} RESET \
                 session_replication_role)"
            ),
            Self::CreateOnSchema { role, schema, via } => {
                write!(f, "role {role} has CREATE on schema {schema}")?;
                if via.is_empty() {
                    write!(f, "; revoke it from the role that holds it")
                } else {
                    let via = via.join(", ");
                    write!(
                        f,
                        " (granted to {via}); revoke it (REVOKE CREATE ON SCHEMA {schema} \
                         FROM {via})"
                    )
                }
            }
            Self::CreateOnDatabase {
                role,
                database,
                via,
            } => {
                write!(f, "role {role} has CREATE on database {database}")?;
                if via.is_empty() {
                    write!(f, "; revoke it from the role that holds it")
                } else {
                    let via = via.join(", ");
                    write!(
                        f,
                        " (granted to {via}); revoke it (REVOKE CREATE ON DATABASE {database} \
                         FROM {via})"
                    )
                }
            }
            Self::SchemaUsageMissing { role, schema } => write!(
                f,
                "role {role} lacks USAGE on schema {schema}; grant it (GRANT USAGE ON SCHEMA \
                 {schema} TO {role}) as the schema's owner, or give the migrate role USAGE \
                 WITH GRANT OPTION on it and rerun `skyoauth-service migrate`"
            ),
            Self::ExecuteMissing { role, function } => write!(
                f,
                "role {role} lacks EXECUTE on function {function}; rerun \
                 `skyoauth-service migrate`, which grants it, or grant it (GRANT EXECUTE \
                 ON FUNCTION {function} TO {role}) as the function's owner"
            ),
            Self::Extra {
                role,
                privilege,
                table,
                columns,
            } => {
                write!(f, "role {role} has {privilege} on ")?;
                write_columns(f, table, columns)?;
                write!(
                    f,
                    " (directly, through PUBLIC or through a role it is a member of), which \
                     the grants file does not list; revoke it"
                )
            }
            Self::Missing {
                role,
                privilege,
                table,
                columns,
            } => {
                write!(f, "role {role} lacks {privilege} on ")?;
                write_columns(f, table, columns)?;
                write!(
                    f,
                    ", which the grants file lists; rerun `skyoauth-service migrate`"
                )
            }
            Self::SequencePrivilege {
                role,
                sequence,
                privileges,
            } => write!(
                f,
                "role {role} has {} on sequence {sequence}, which the grants file does not \
                 grant; revoke it",
                privileges.join(", ")
            ),
            Self::PublicGrant {
                privilege,
                table,
                columns,
            } => {
                write!(f, "PUBLIC holds {privilege} on ")?;
                write_columns(f, table, columns)?;
                write!(
                    f,
                    ", so every role can use it; revoke it (REVOKE {privilege} ON {table} \
                     FROM PUBLIC)"
                )
            }
        }
    }
}

/// Why [`check_role`] refuses.
#[derive(Debug)]
pub enum RoleCheckError {
    /// The role violates R8, every violation, sorted.
    Violations(Vec<RoleViolation>),
    /// The check itself failed.
    Database(sqlx::Error),
}

impl fmt::Display for RoleCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Violations(violations) => {
                write!(f, "the role check refuses the role: ")?;
                write_list(f, violations)
            }
            Self::Database(err) => write!(f, "cannot check the role: {err}"),
        }
    }
}

impl std::error::Error for RoleCheckError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(err) => Some(err),
            Self::Violations(_) => None,
        }
    }
}

impl From<sqlx::Error> for RoleCheckError {
    fn from(err: sqlx::Error) -> Self {
        Self::Database(err)
    }
}

/// Writes `items` separated by "; ".
pub(super) fn write_list<T: fmt::Display>(f: &mut fmt::Formatter<'_>, items: &[T]) -> fmt::Result {
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            write!(f, "; ")?;
        }
        write!(f, "{item}")?;
    }
    Ok(())
}

/// Whether the server knows the `MAINTAIN` table privilege (and the
/// `pg_maintain` role): PostgreSQL 17 or later. `has_table_privilege(…,
/// 'MAINTAIN')` is an error before that, so the role check asks only then.
fn maintain_exists(server_version_num: u32) -> bool {
    server_version_num >= 170_000
}

/// R8's role check as one catalog query. `$1` is the checked role's name,
/// or null for the connection's login (`session_user`); `$2` the grants
/// file's privilege table (jsonb text); `$3` whether to ask for `MAINTAIN`
/// ([`maintain_exists`]). Each row is (kind, role, through, object,
/// privilege, column, via, ord), identifiers quoted with `format('%I')`;
/// `ord` orders a table's columns.
///
/// `subject` is the checked role; `actor` is the role the queries run as
/// (the named role, or `current_user`), which must hold what the grants
/// file lists. They differ only when a login's session switched role
/// (`ALTER ROLE login SET role`), and `actor` is then in _R_ of `subject`.
///
/// _R_ (`held`) is the role and every role it is a member of:
/// `pg_has_role(…, 'MEMBER')`, which counts a membership without `INHERIT`
/// that `SET ROLE` can still use. A superuser is a member of every role, so
/// its _R_ is itself, and its privileges are not compared (`checked`): it
/// has them all and is refused as a superuser. A privilege the grants file
/// does not list is refused when any role in _R_ holds it (`has_*_privilege`
/// counts inherited and `PUBLIC` grants); one it lists must be held by the
/// role itself. The `MAINTAIN` call sits in a `CASE` on `$3`, which is
/// evaluated first: the function is not immutable, so it is not folded at
/// plan time.
const ROLE_CHECK: &str = r#"
WITH subject AS (
    SELECT r.oid, r.rolname, r.rolsuper
    FROM pg_catalog.pg_roles AS r
    WHERE r.rolname = coalesce($1::text, session_user::text)::name
),
actor AS (
    SELECT r.oid, r.rolname
    FROM pg_catalog.pg_roles AS r, subject AS s
    WHERE NOT s.rolsuper AND r.rolname = coalesce($1::text, current_user::text)::name
),
held AS (
    SELECT r.oid, r.rolname, r.rolsuper, r.rolcreaterole
    FROM pg_catalog.pg_roles AS r, subject AS s
    WHERE r.oid = s.oid
       OR (NOT s.rolsuper AND pg_catalog.pg_has_role(s.oid, r.oid, 'MEMBER'))
),
checked AS (
    SELECT s.oid, s.rolname FROM subject AS s WHERE NOT s.rolsuper
),
nsp AS (
    SELECT n.oid, n.nspname, n.nspowner,
        coalesce(n.nspacl, pg_catalog.acldefault('n', n.nspowner)) AS acl
    FROM pg_catalog.pg_namespace AS n
    WHERE n.nspname = current_schema()
),
tables AS (
    SELECT c.oid, c.relname, c.relowner, c.relacl,
        coalesce($2::jsonb -> c.relname::text, '{}'::jsonb) AS entry
    FROM pg_catalog.pg_class AS c JOIN nsp AS n ON c.relnamespace = n.oid
    WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
),
cols AS (
    SELECT t.oid AS relid, t.relname, t.relowner, t.entry, a.attnum, a.attname, a.attacl
    FROM tables AS t
    JOIN pg_catalog.pg_attribute AS a
      ON a.attrelid = t.oid AND a.attnum > 0 AND NOT a.attisdropped
)
SELECT 'not_found' AS kind, format('%I', coalesce($1::text, session_user::text)) AS role,
    NULL::text AS through, NULL::text AS object, NULL::text AS privilege,
    NULL::text AS col, NULL::text[] AS via, 0 AS ord
WHERE NOT EXISTS (SELECT FROM subject)
UNION ALL
SELECT 'no_schema', format('%I', s.rolname), NULL, NULL, NULL, NULL, NULL, 0
FROM subject AS s WHERE NOT EXISTS (SELECT FROM nsp)
UNION ALL
SELECT 'table_missing', NULL, NULL, format('%I', n.nspname), NULL, format('%I', listed.name),
    NULL, 0
FROM nsp AS n, jsonb_object_keys($2::jsonb) AS listed(name)
WHERE NOT EXISTS (SELECT FROM tables AS t WHERE t.relname::text = listed.name)
UNION ALL
SELECT 'superuser', format('%I', s.rolname), format('%I', h.rolname), NULL, NULL, NULL, NULL, 0
FROM subject AS s, held AS h WHERE h.rolsuper
UNION ALL
SELECT 'createrole', format('%I', s.rolname), format('%I', h.rolname), NULL, NULL, NULL, NULL, 0
FROM subject AS s, held AS h WHERE h.rolcreaterole
UNION ALL
SELECT 'owner', format('%I', s.rolname), format('%I', h.rolname), o.name, NULL, NULL, NULL, 0
FROM subject AS s, held AS h JOIN (
    SELECT format('schema %I', n.nspname) AS name, n.nspowner AS owner FROM nsp AS n
    UNION ALL
    SELECT format('%I', c.relname), c.relowner
    FROM pg_catalog.pg_class AS c JOIN nsp AS n ON c.relnamespace = n.oid
    WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
    UNION ALL
    SELECT format('%I()', p.proname), p.proowner
    FROM pg_catalog.pg_proc AS p JOIN nsp AS n ON p.pronamespace = n.oid
    UNION ALL
    SELECT format('type %I', t.typname), t.typowner
    FROM pg_catalog.pg_type AS t JOIN nsp AS n ON t.typnamespace = n.oid
    LEFT JOIN pg_catalog.pg_class AS c ON c.oid = t.typrelid
    WHERE t.typtype IN ('d', 'e', 'r') OR (t.typtype = 'c' AND c.relkind = 'c')
) AS o ON o.owner = h.oid
UNION ALL
SELECT 'database_owner', format('%I', s.rolname), format('%I', h.rolname),
    format('%I', d.datname), NULL, NULL, NULL, 0
FROM subject AS s, held AS h JOIN pg_catalog.pg_database AS d ON d.datdba = h.oid
WHERE d.datname = current_database()
UNION ALL
SELECT 'server_role', format('%I', s.rolname), format('%I', h.rolname), NULL, NULL, NULL, NULL, 0
FROM subject AS s, held AS h
WHERE h.rolname IN ('pg_execute_server_program', 'pg_write_server_files', 'pg_maintain')
UNION ALL
SELECT 'other_database', format('%I', s.rolname), format('%I', h.rolname),
    format('%I', d.datname), NULL, NULL, NULL, 0
FROM checked AS s, held AS h, pg_catalog.pg_database AS d
WHERE d.datname <> current_database()
  AND (d.datdba = h.oid OR EXISTS (
      SELECT FROM pg_catalog.pg_shdepend AS sd
      WHERE sd.refclassid = 'pg_catalog.pg_authid'::regclass
        AND sd.refobjid = h.oid AND sd.dbid = d.oid)
    OR EXISTS (SELECT FROM pg_catalog.aclexplode(d.datacl) AS da WHERE da.grantee = h.oid))
UNION ALL
SELECT 'session_replication_role', format('%I', s.rolname), format('%I', h.rolname),
    NULL, NULL, NULL, NULL, 0
FROM checked AS s, held AS h
WHERE pg_catalog.has_parameter_privilege(h.oid, 'session_replication_role', 'SET')
UNION ALL
SELECT 'replication_role_setting', format('%I', s.rolname), NULL, NULL,
    current_setting('session_replication_role'), NULL, NULL, 0
FROM subject AS s
WHERE $1::text IS NULL AND current_setting('session_replication_role') <> 'origin'
UNION ALL
SELECT 'replication_role_setting', format('%I', s.rolname), NULL,
    CASE WHEN rs.setrole = 0 AND rs.setdatabase <> 0
             THEN format('DATABASE %I', current_database())
         WHEN rs.setrole = 0 THEN 'ROLE ALL'
         WHEN rs.setdatabase = 0 THEN format('ROLE %I', s.rolname)
         ELSE format('ROLE %I IN DATABASE %I', s.rolname, current_database()) END,
    substr(c.cfg, strpos(c.cfg, '=') + 1), NULL, NULL, 0
FROM subject AS s, pg_catalog.pg_db_role_setting AS rs, unnest(rs.setconfig) AS c(cfg)
WHERE $1::text IS NOT NULL
  AND rs.setrole IN (0, s.oid)
  AND rs.setdatabase IN (0, (SELECT d.oid FROM pg_catalog.pg_database AS d
                             WHERE d.datname = current_database()))
  AND lower(split_part(c.cfg, '=', 1)) = 'session_replication_role'
  AND lower(substr(c.cfg, strpos(c.cfg, '=') + 1)) <> 'origin'
UNION ALL
SELECT 'create_on_database', format('%I', s.rolname), NULL, format('%I', d.datname), 'CREATE',
    NULL,
    ARRAY(SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE format('%I', g.rolname) END
          FROM pg_catalog.aclexplode(
              coalesce(d.datacl, pg_catalog.acldefault('d', d.datdba))) AS a
          LEFT JOIN pg_catalog.pg_roles AS g ON g.oid = a.grantee
          WHERE a.privilege_type = 'CREATE'
            AND (a.grantee = 0 OR a.grantee IN (SELECT h.oid FROM held AS h))
          ORDER BY 1),
    0
FROM checked AS s, pg_catalog.pg_database AS d
WHERE d.datname = current_database()
  AND EXISTS (SELECT FROM held AS h
              WHERE pg_catalog.has_database_privilege(h.oid, d.oid, 'CREATE'))
UNION ALL
SELECT 'create_on_schema', format('%I', s.rolname), NULL, format('%I', n.nspname), 'CREATE',
    NULL,
    ARRAY(SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE format('%I', g.rolname) END
          FROM pg_catalog.aclexplode(n.acl) AS a
          LEFT JOIN pg_catalog.pg_roles AS g ON g.oid = a.grantee
          WHERE a.privilege_type = 'CREATE'
            AND (a.grantee = 0 OR a.grantee IN (SELECT h.oid FROM held AS h))
          ORDER BY 1),
    0
FROM checked AS s, nsp AS n
WHERE EXISTS (SELECT FROM held AS h
              WHERE pg_catalog.has_schema_privilege(h.oid, n.oid, 'CREATE'))
UNION ALL
SELECT 'schema_usage_missing', format('%I', a.rolname), NULL, format('%I', n.nspname), 'USAGE',
    NULL, NULL, 0
FROM actor AS a, nsp AS n
WHERE NOT pg_catalog.has_schema_privilege(a.oid, n.oid, 'USAGE')
UNION ALL
SELECT 'execute_missing', format('%I', a.rolname), NULL,
    format('%I.%I(text)', n.nspname, p.proname), 'EXECUTE', NULL, NULL, 0
FROM actor AS a, nsp AS n
JOIN pg_catalog.pg_proc AS p ON p.pronamespace = n.oid
WHERE p.proname = 'skyoauth_is_signature_algorithm_policy'
  AND p.pronargs = 1 AND p.proargtypes[0] = 'pg_catalog.text'::pg_catalog.regtype
  AND NOT pg_catalog.has_function_privilege(a.oid, p.oid, 'EXECUTE')
UNION ALL
SELECT CASE WHEN x.listed THEN 'missing' ELSE 'extra' END,
    format('%I', CASE WHEN x.listed THEN a.rolname ELSE s.rolname END), NULL,
    format('%I', t.relname), x.privilege, NULL, NULL, 0
FROM checked AS s, actor AS a, tables AS t,
    LATERAL (VALUES
        ('DELETE', coalesce((t.entry ->> 'delete')::boolean, false)),
        ('TRUNCATE', false), ('TRIGGER', false), ('REFERENCES', false), ('MAINTAIN', false)
    ) AS x(privilege, listed)
WHERE CASE WHEN x.listed
    THEN NOT pg_catalog.has_table_privilege(a.oid, t.oid, x.privilege)
    ELSE EXISTS (SELECT FROM held AS h WHERE CASE x.privilege
        WHEN 'MAINTAIN' THEN
            CASE WHEN $3 THEN pg_catalog.has_table_privilege(h.oid, t.oid, 'MAINTAIN')
                 ELSE false END
        WHEN 'REFERENCES' THEN
            pg_catalog.has_any_column_privilege(h.oid, t.oid, 'REFERENCES')
        ELSE pg_catalog.has_table_privilege(h.oid, t.oid, x.privilege) END)
    END
UNION ALL
SELECT CASE WHEN x.listed THEN 'missing'
        WHEN x.privilege = 'SELECT' AND c.entry ? 'select_columns' THEN 'extra_column'
        ELSE 'extra' END,
    format('%I', CASE WHEN x.listed THEN a.rolname ELSE s.rolname END), NULL,
    format('%I', c.relname), x.privilege, format('%I', c.attname), NULL, c.attnum
FROM checked AS s, actor AS a, cols AS c,
    LATERAL (VALUES
        ('INSERT', coalesce((c.entry ->> 'insert')::boolean, false)
            OR coalesce((c.entry -> 'insert_columns') ? c.attname::text, false)),
        ('UPDATE', coalesce((c.entry -> 'update') ? c.attname::text, false)),
        ('SELECT', coalesce((c.entry ->> 'select')::boolean, false)
            OR coalesce((c.entry -> 'select_columns') ? c.attname::text, false))
    ) AS x(privilege, listed)
WHERE CASE WHEN x.listed
    THEN NOT pg_catalog.has_column_privilege(a.oid, c.relid, c.attnum, x.privilege)
    ELSE EXISTS (SELECT FROM held AS h
        WHERE pg_catalog.has_column_privilege(h.oid, c.relid, c.attnum, x.privilege))
    END
UNION ALL
SELECT 'sequence', format('%I', s.rolname), NULL, format('%I', c.relname), p.privilege,
    NULL, NULL, 0
FROM checked AS s, pg_catalog.pg_class AS c JOIN nsp AS n ON c.relnamespace = n.oid,
    unnest(ARRAY['USAGE', 'SELECT', 'UPDATE']) AS p(privilege)
WHERE c.relkind = 'S'
  AND EXISTS (SELECT FROM held AS h
              WHERE pg_catalog.has_sequence_privilege(h.oid, c.oid, p.privilege))
UNION ALL
SELECT 'public_grant', NULL, NULL, format('%I', t.relname), a.privilege_type, NULL, NULL, 0
FROM tables AS t, pg_catalog.aclexplode(t.relacl) AS a
WHERE a.grantee = 0 AND a.privilege_type IN
    ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'TRIGGER', 'REFERENCES', 'MAINTAIN')
UNION ALL
SELECT 'public_grant', NULL, NULL, format('%I', c.relname), a.privilege_type,
    format('%I', c.attname), NULL, c.attnum
FROM cols AS c, pg_catalog.aclexplode(c.attacl) AS a
WHERE a.grantee = 0 AND a.privilege_type IN ('INSERT', 'UPDATE', 'REFERENCES')
UNION ALL
SELECT 'other_writer', NULL, format('%I', g.rolname), format('%I', t.relname),
    a.privilege_type, NULL, NULL, 0
FROM tables AS t, pg_catalog.aclexplode(t.relacl) AS a
JOIN pg_catalog.pg_roles AS g ON g.oid = a.grantee
WHERE a.privilege_type IN ('INSERT', 'UPDATE', 'DELETE')
  AND a.grantee <> t.relowner AND a.grantee NOT IN (SELECT h.oid FROM held AS h)
UNION ALL
SELECT 'other_writer', NULL, format('%I', g.rolname), format('%I', c.relname),
    CASE a.privilege_type WHEN 'INSERT' THEN format('INSERT(%I)', c.attname)
        ELSE a.privilege_type END, NULL, NULL, 0
FROM cols AS c, pg_catalog.aclexplode(c.attacl) AS a
JOIN pg_catalog.pg_roles AS g ON g.oid = a.grantee
WHERE a.privilege_type IN ('INSERT', 'UPDATE')
  AND a.grantee <> c.relowner AND a.grantee NOT IN (SELECT h.oid FROM held AS h)
"#;

/// The probe of [`RoleSubject::CurrentUser`]: it succeeds only for a role
/// that may set `session_replication_role`.
const REPLICA_PROBE: &str = "SET LOCAL session_replication_role = replica";

/// One row of [`ROLE_CHECK`].
type CheckRow = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<Vec<String>>,
    i32,
);

/// R8's role check of `subject`, in the schema of `current_schema()`,
/// against the grants file's privilege table. Let _R_ be the role (for
/// [`RoleSubject::CurrentUser`], the login, `session_user`) and every role
/// it is a member of, with or without `INHERIT`. It refuses when the schema
/// lacks a table the grants file lists; when any role in _R_ is a
/// superuser, has `CREATEROLE`, owns the schema or a table, view,
/// sequence, function or type (domain, enum, range, standalone composite)
/// of it, owns the database, is `pg_execute_server_program`,
/// `pg_write_server_files` or (PostgreSQL 17 or later) `pg_maintain`, owns
/// objects or holds privileges in another database of the cluster, or may
/// set `session_replication_role`; when `session_replication_role` is not
/// `origin` in the session ([`RoleSubject::CurrentUser`]) or in a stored
/// setting of the role or the database ([`RoleSubject::Named`]); when the
/// role or a role in _R_ has `CREATE` on the schema or on the database,
/// `TRUNCATE`, `TRIGGER`, `REFERENCES` or (17 or later) `MAINTAIN` on a
/// table, a privilege on a sequence, or an `INSERT`, `UPDATE` (column by
/// column) or `DELETE` the grants file does not list; when the role the
/// queries run as lacks `USAGE` on the schema, `EXECUTE` on the policy
/// `CHECK`'s function
/// (`skyoauth_is_signature_algorithm_policy(text)`) or a privilege the
/// grants file lists (`SELECT` included); when the role or a role in _R_
/// can read a column of a table whose entry lists its readable columns
/// (`select_columns`) and the list does not name it; and when `PUBLIC` holds
/// a write privilege on a table. Any other extra `SELECT`, and a role
/// outside _R_ that is not the owner and can write a table, are warnings.
///
/// The catalog is read in one statement, in a transaction (a savepoint
/// when `conn` is already in one) that is rolled back. For
/// [`RoleSubject::CurrentUser`] the same transaction probes `SET LOCAL
/// session_replication_role = replica`.
pub async fn check_role(
    conn: &mut PgConnection,
    subject: RoleSubject<'_>,
) -> Result<RoleReport, RoleCheckError> {
    check_role_against(conn, subject, Privileges::Runtime).await
}

/// Which grants file a role is checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Privileges {
    /// `runtime_privileges.sql`.
    Runtime,
    /// `exchange_privileges.sql`.
    Exchange,
}

impl Privileges {
    fn expected_json(self) -> &'static str {
        match self {
            Self::Runtime => expected_privileges_json(),
            Self::Exchange => expected_exchange_privileges_json(),
        }
    }
}

/// Whether `row` is kept. The runtime role writes most tables, so the
/// exchange role's check reports no other writer: the runtime role's check
/// covers them.
fn keeps_row(row: &CheckRow, privileges: Privileges) -> bool {
    privileges == Privileges::Runtime || row.0 != "other_writer"
}

/// Whether `warning` is an insert the exchange matrix lists, held by one of
/// `intended` (role names, unquoted): the exchange role the caller knows of.
/// That is `INSERT` on the whole of a table whose entry grants `insert`
/// (`consumed_assertion`), or on columns a table's `insert_columns` lists
/// (`policy_revision`, `issuance_record`), each written `INSERT(column)`.
/// Any other write stays a warning: of another role, such as a former
/// exchange role, on another column or table, or on the whole of a table
/// whose entry lists columns.
pub fn is_intended_writer(warning: &RoleWarning, intended: &[String]) -> bool {
    let RoleWarning::OtherWriter {
        grantee,
        table,
        privileges,
    } = warning
    else {
        return false;
    };
    if !intended.iter().any(|name| *name == unquoted(grantee)) {
        return false;
    }
    let matrix: serde_json::Value = serde_json::from_str(expected_exchange_privileges_json())
        .expect("the privilege table is JSON");
    let entry = &matrix[&*unquoted(table)];
    if entry["insert"].as_bool() == Some(true) {
        return privileges.len() == 1 && privileges[0] == "INSERT";
    }
    let Some(listed) = entry["insert_columns"].as_array() else {
        return false;
    };
    !privileges.is_empty()
        && privileges.iter().all(|privilege| {
            privilege
                .strip_prefix("INSERT(")
                .and_then(|rest| rest.strip_suffix(')'))
                .is_some_and(|column| {
                    let column = unquoted(column);
                    listed.iter().any(|name| *name == *column)
                })
        })
}

/// The name that `format('%I')` wrote as `identifier`. Which names it quotes
/// depends on the session's `quote_all_identifiers`; a name that holds a
/// quote is always quoted.
fn unquoted(identifier: &str) -> Cow<'_, str> {
    match identifier
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        Some(inner) => inner.replace("\"\"", "\"").into(),
        None => identifier.into(),
    }
}

/// [`check_role`], against the privilege table of `privileges`.
pub(super) async fn check_role_against(
    conn: &mut PgConnection,
    subject: RoleSubject<'_>,
    privileges: Privileges,
) -> Result<RoleReport, RoleCheckError> {
    let version = match conn.server_version_num() {
        Some(version) => version,
        None => {
            let version: i32 =
                sqlx::query_scalar("SELECT current_setting('server_version_num')::int4")
                    .fetch_one(&mut *conn)
                    .await?;
            u32::try_from(version).unwrap_or(0)
        }
    };
    let name = match subject {
        RoleSubject::CurrentUser => None,
        RoleSubject::Named(name) => Some(name),
    };
    let mut tx = conn.begin().await?;
    let mut rows: Vec<CheckRow> = sqlx::query_as(ROLE_CHECK)
        .bind(name)
        .bind(privileges.expected_json())
        .bind(maintain_exists(version))
        .fetch_all(&mut *tx)
        .await?;
    rows.retain(|row| keeps_row(row, privileges));
    let probed = if subject == RoleSubject::CurrentUser {
        match sqlx::query(REPLICA_PROBE).execute(&mut *tx).await {
            Ok(_) => Some(true),
            Err(err) if is_insufficient_privilege(&err) => Some(false),
            Err(err) => return Err(err.into()),
        }
    } else {
        None
    };
    tx.rollback().await?;
    let (mut violations, mut notices) = classify(rows)?;
    // The exchange role holds exactly its matrix: a privilege that is only a
    // warning on the runtime role refuses it.
    if privileges == Privileges::Exchange {
        notices.retain(|warning| match warning {
            RoleWarning::ExtraSelect {
                role,
                table,
                columns,
            } => {
                violations.push(RoleViolation::Extra {
                    role: role.clone(),
                    privilege: "SELECT".to_owned(),
                    table: table.clone(),
                    columns: columns.clone(),
                });
                false
            }
            RoleWarning::OtherWriter { .. } => true,
        });
        violations.sort();
        violations.dedup();
    }
    if probed == Some(true) {
        // The probe ran as current_user, a role in R of the login
        // (session_user), which the not-found row would have named had it
        // been missing.
        let (role, through): (String, String) =
            sqlx::query_as("SELECT format('%I', session_user), format('%I', current_user)")
                .fetch_one(&mut *conn)
                .await?;
        violations.push(RoleViolation::SessionReplicationRole { role, through });
        violations.sort();
        violations.dedup();
    }
    if violations.is_empty() {
        Ok(RoleReport { notices })
    } else {
        Err(RoleCheckError::Violations(violations))
    }
}

fn is_insufficient_privilege(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|err| err.code())
        .is_some_and(|code| code == "42501")
}

/// Groups the rows of [`ROLE_CHECK`] into sorted violations and warnings.
fn classify(rows: Vec<CheckRow>) -> Result<(Vec<RoleViolation>, Vec<RoleWarning>), sqlx::Error> {
    type Key = (String, String, String);
    let mut violations = BTreeSet::new();
    let mut owned: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut extra: BTreeMap<Key, BTreeSet<(i32, String)>> = BTreeMap::new();
    let mut missing: BTreeMap<Key, BTreeSet<(i32, String)>> = BTreeMap::new();
    let mut select: BTreeMap<(String, String), BTreeSet<(i32, String)>> = BTreeMap::new();
    let mut public: BTreeMap<(String, String), BTreeSet<(i32, String)>> = BTreeMap::new();
    let mut sequences: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut writers: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut tables_missing: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (kind, role, through, object, privilege, column, via, ord) in rows {
        let role = role.unwrap_or_default();
        let through = through.unwrap_or_default();
        let object = object.unwrap_or_default();
        let privilege = privilege.unwrap_or_default();
        let column = column.map(|column| (ord, column));
        match kind.as_str() {
            "not_found" => {
                violations.insert(RoleViolation::NotFound { role });
            }
            "no_schema" => {
                violations.insert(RoleViolation::NoSchema { role });
            }
            "table_missing" => {
                tables_missing
                    .entry(object)
                    .or_default()
                    .extend(column.map(|(_, table)| table));
            }
            "replication_role_setting" => {
                violations.insert(RoleViolation::ReplicationRoleSetting {
                    role,
                    value: privilege,
                    source: (!object.is_empty()).then_some(object),
                });
            }
            "create_on_database" => {
                violations.insert(RoleViolation::CreateOnDatabase {
                    role,
                    database: object,
                    via: via.unwrap_or_default(),
                });
            }
            "superuser" => {
                violations.insert(RoleViolation::Superuser { role, through });
            }
            "createrole" => {
                violations.insert(RoleViolation::CreateRole { role, through });
            }
            "owner" => {
                owned.entry((role, through)).or_default().insert(object);
            }
            "database_owner" => {
                violations.insert(RoleViolation::OwnsDatabase {
                    role,
                    through,
                    database: object,
                });
            }
            "server_role" => {
                violations.insert(RoleViolation::ServerRole {
                    role,
                    server_role: through,
                });
            }
            "other_database" => {
                violations.insert(RoleViolation::OtherDatabase {
                    role,
                    through,
                    database: object,
                });
            }
            "session_replication_role" => {
                violations.insert(RoleViolation::SessionReplicationRole { role, through });
            }
            "create_on_schema" => {
                violations.insert(RoleViolation::CreateOnSchema {
                    role,
                    schema: object,
                    via: via.unwrap_or_default(),
                });
            }
            "schema_usage_missing" => {
                violations.insert(RoleViolation::SchemaUsageMissing {
                    role,
                    schema: object,
                });
            }
            "execute_missing" => {
                violations.insert(RoleViolation::ExecuteMissing {
                    role,
                    function: object,
                });
            }
            "extra" if privilege == "SELECT" => {
                let columns = select.entry((role, object)).or_default();
                columns.extend(column);
            }
            // A `SELECT` on a column of a table whose entry lists its
            // readable columns: the list is the whole of what the role may
            // read, so more is refused, not a warning.
            "extra" | "extra_column" => {
                let columns = extra.entry((role, privilege, object)).or_default();
                columns.extend(column);
            }
            "missing" => {
                let columns = missing.entry((role, privilege, object)).or_default();
                columns.extend(column);
            }
            "sequence" => {
                sequences
                    .entry((role, object))
                    .or_default()
                    .insert(privilege);
            }
            "public_grant" => {
                let columns = public.entry((privilege, object)).or_default();
                columns.extend(column);
            }
            "other_writer" => {
                writers
                    .entry((through, object))
                    .or_default()
                    .insert(privilege);
            }
            other => {
                return Err(sqlx::Error::Decode(
                    format!("the role check returned an unknown row kind {other}").into(),
                ));
            }
        }
    }
    let names = |columns: BTreeSet<(i32, String)>| -> Vec<String> {
        columns.into_iter().map(|(_, name)| name).collect()
    };
    violations.extend(tables_missing.into_iter().map(|(schema, tables)| {
        RoleViolation::TablesMissing {
            schema,
            tables: tables.into_iter().collect(),
        }
    }));
    violations.extend(owned.into_iter().map(|((role, through), objects)| {
        RoleViolation::OwnsObjects {
            role,
            through,
            objects: objects.into_iter().collect(),
        }
    }));
    violations.extend(
        extra
            .into_iter()
            .map(|((role, privilege, table), columns)| RoleViolation::Extra {
                role,
                privilege,
                table,
                columns: names(columns),
            }),
    );
    violations.extend(
        missing.into_iter().map(
            |((role, privilege, table), columns)| RoleViolation::Missing {
                role,
                privilege,
                table,
                columns: names(columns),
            },
        ),
    );
    violations.extend(sequences.into_iter().map(|((role, sequence), privileges)| {
        RoleViolation::SequencePrivilege {
            role,
            sequence,
            privileges: privileges.into_iter().collect(),
        }
    }));
    violations.extend(public.into_iter().map(|((privilege, table), columns)| {
        RoleViolation::PublicGrant {
            privilege,
            table,
            columns: names(columns),
        }
    }));
    let mut notices: Vec<RoleWarning> = select
        .into_iter()
        .map(|((role, table), columns)| RoleWarning::ExtraSelect {
            role,
            table,
            columns: names(columns),
        })
        .collect();
    notices.extend(writers.into_iter().map(|((grantee, table), privileges)| {
        RoleWarning::OtherWriter {
            grantee,
            table,
            privileges: privileges.into_iter().collect(),
        }
    }));
    notices.sort();
    Ok((violations.into_iter().collect(), notices))
}

// ---------------------------------------------------------------------------
// The server's start
// ---------------------------------------------------------------------------

/// What the server's start checks accepted ([`RuntimePool::check`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartReport {
    /// The checked schema, `current_schema()` of the checked connection,
    /// quoted as an SQL identifier where needed (for display only: the pool
    /// compares the unquoted name). Every connection of the runtime pool
    /// has it as its current schema.
    pub schema: String,
    /// The role check's warnings ([`RoleReport::notices`]), sorted.
    pub notices: Vec<RoleWarning>,
}

/// A connection of the runtime pool whose session differs from the pinned
/// one, that of the pool's first connection, which the start checks check
/// (the checked connection included, as their transaction begins and at
/// its end). Names are quoted as SQL identifiers where needed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionMoved {
    /// Its current schema differs: `expected` is the pinned one, `None`
    /// when the first connection had none (the role check then refuses).
    Schema {
        expected: Option<String>,
        found: Option<String>,
    },
    /// Its queries run as another role (`current_user`), for example after
    /// an `ALTER ROLE … SET role` made after the checks.
    User { expected: String, found: String },
    /// Its `session_replication_role` is not `origin`.
    ReplicationRole { found: String },
}

impl fmt::Display for SessionMoved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Schema { expected, found } => {
                let name = |schema: &Option<String>| match schema {
                    Some(schema) => format!("schema {schema}"),
                    None => "no schema".to_owned(),
                };
                write!(
                    f,
                    "a database connection selects {}, not {}, the one the server's first \
                     database connection selected; give every session of the runtime role the \
                     same search_path, then restart the server",
                    name(found),
                    name(expected)
                )
            }
            Self::User { expected, found } => write!(
                f,
                "a database connection runs as role {found}, not role {expected}, the role of \
                 the server's first database connection; remove the stored setting that \
                 changed it (ALTER ROLE … RESET role), then restart the server"
            ),
            Self::ReplicationRole { found } => write!(
                f,
                "a database connection runs with session_replication_role = {found}; the \
                 server requires origin: remove the setting that sets it (ALTER ROLE … RESET \
                 session_replication_role, or the database's or the server's), then restart \
                 the server"
            ),
        }
    }
}

impl std::error::Error for SessionMoved {}

/// Why the server's start checks refuse ([`open_runtime`],
/// [`RuntimePool::check`], [`connect_runtime`]).
#[derive(Debug)]
pub enum StartError {
    /// No connection could be established.
    Connect(sqlx::Error),
    /// The schema check refused, or failed, in `schema`
    /// (`current_schema()`, quoted; `None` when there is none).
    Schema {
        schema: Option<String>,
        error: SchemaCheckError,
    },
    /// The role check refused, or failed, in `schema`.
    Role {
        schema: Option<String>,
        error: RoleCheckError,
    },
    /// The check transaction failed: its `BEGIN`, the session read that
    /// follows it, the savepoint the checks run in, the session read after
    /// them, or the rollback.
    Database(sqlx::Error),
    /// The checked connection's session is not the pinned one, as the check
    /// transaction begins or at its end (it changed during the checks), or
    /// its `session_replication_role` is not `origin`.
    SessionMoved(SessionMoved),
    /// The checked connection selects no schema (the role check refuses one
    /// that selects none first).
    NoSchema,
    /// The checks did not finish within this time, the configured acquire
    /// timeout ([`DatabaseConfig::acquire_timeout`]).
    Timeout(Duration),
    /// Any of the above, on the exchange pool
    /// (`SKYOAUTH_DATABASE_EXCHANGE_URL`).
    Exchange(Box<StartError>),
}

/// Writes which schema the checks compared, so that a refusal caused by a
/// `search_path` that selects another schema than `migrate` ran on is not
/// mistaken for one that `migrate` fixes.
fn write_checked_schema(
    f: &mut fmt::Formatter<'_>,
    schema: Option<&str>,
    url_var: &str,
) -> fmt::Result {
    match schema {
        Some(schema) => write!(
            f,
            " (checked in schema {schema}, the current schema of the sessions of \
             {url_var}; if migrate ran on another schema, fix the login's \
             search_path instead)"
        ),
        None => write!(
            f,
            " (the sessions of {url_var} select no schema; fix the login's \
             search_path)"
        ),
    }
}

impl StartError {
    /// The message, naming `url_var` as the variable of the refused pool.
    fn write(&self, f: &mut fmt::Formatter<'_>, url_var: &str) -> fmt::Result {
        match self {
            Self::Exchange(error) => error.write(f, EXCHANGE_URL_VAR),
            Self::Connect(err) => {
                write!(f, "cannot connect to the database of {url_var}: {err}")
            }
            Self::Schema { schema, error } => {
                write!(f, "{error}")?;
                write_checked_schema(f, schema.as_deref(), url_var)
            }
            Self::Role { schema, error } => {
                write!(f, "{error}")?;
                write_checked_schema(f, schema.as_deref(), url_var)
            }
            Self::Database(err) => write!(f, "cannot run the start checks: {err}"),
            Self::SessionMoved(err) => write!(f, "{err}"),
            Self::NoSchema => {
                let role = if url_var == EXCHANGE_URL_VAR {
                    "exchange"
                } else {
                    "runtime"
                };
                write!(
                    f,
                    "the database connection selects no schema; grant the {role} role \
                     USAGE on the application schema"
                )
            }
            Self::Timeout(limit) => write!(
                f,
                "the start checks did not finish within {} s ({ACQUIRE_TIMEOUT_VAR}); a \
                 lock on a table they read, such as one that a running migrate holds, makes \
                 them wait: start the server again once it is released",
                limit.as_secs()
            ),
        }
    }
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write(f, DATABASE_URL_VAR)
    }
}

impl std::error::Error for StartError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(err) | Self::Database(err) => Some(err),
            Self::Schema { error, .. } => Some(error),
            Self::Role { error, .. } => Some(error),
            Self::SessionMoved(err) => Some(err),
            Self::Exchange(error) => error.source(),
            Self::NoSchema | Self::Timeout(_) => None,
        }
    }
}

/// The session state every connection of the runtime pool must share with
/// the checked one. The comparison is on the unquoted names: `quote_ident`
/// depends on `quote_all_identifiers`, which a role or database setting can
/// change per session.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Session {
    /// `current_schema()`; `None` when no schema of the `search_path`
    /// exists or is usable.
    schema: Option<String>,
    /// `schema` quoted as an identifier where needed, for messages.
    schema_shown: Option<String>,
    /// `current_user`, the role the queries run as.
    user: String,
    /// `user` quoted, for messages.
    user_shown: String,
    /// `current_setting('session_replication_role')`.
    replication_role: String,
}

const SESSION: &str = "SELECT pg_catalog.current_schema()::text, \
    pg_catalog.quote_ident(pg_catalog.current_schema()), current_user::text, \
    pg_catalog.quote_ident(current_user), \
    pg_catalog.current_setting('session_replication_role')";

async fn read_session(conn: &mut PgConnection) -> Result<Session, sqlx::Error> {
    let (schema, schema_shown, user, user_shown, replication_role) =
        sqlx::query_as(SESSION).fetch_one(conn).await?;
    Ok(Session {
        schema,
        schema_shown,
        user,
        user_shown,
        replication_role,
    })
}

/// [`SESSION`], with the schema read through `pg_namespace` in the same
/// statement, for the read at the end of the check transaction.
const SESSION_AGAIN: &str = "SELECT n.nspname::text, pg_catalog.quote_ident(n.nspname), \
    current_user::text, pg_catalog.quote_ident(current_user), \
    pg_catalog.current_setting('session_replication_role') \
    FROM (SELECT pg_catalog.current_schema() AS name) AS s \
    LEFT JOIN pg_catalog.pg_namespace AS n ON n.nspname = s.name";

/// Reads the session at the end of the check transaction, as
/// [`read_session`] does, but in a statement that opens `pg_namespace`.
/// Inside a transaction, PostgreSQL takes in the catalog changes that
/// other sessions committed (a schema created ahead of the checked one in
/// the `search_path`, say) only at points such as a statement opening a
/// relation, never for a statement that only calls `current_schema()`: on
/// its own, [`SESSION`] returns the schema as of the checks' last catalog
/// access, and a schema committed after it would pass. Opening
/// `pg_namespace` takes them in before `current_schema()` is evaluated:
/// when the statement is parsed, and when a statement already prepared on
/// the connection runs again (a later check on it), by locking
/// `pg_namespace`, which takes in nothing if the transaction holds that
/// lock already. It holds none here: the read after `BEGIN` opens no
/// relation (were it to open `pg_namespace`, a prepared read at the end
/// would miss the new schema), and the checks' locks are released when
/// their savepoint is rolled back. Checked on PostgreSQL 16 by
/// `the_read_at_the_end_of_the_checks_resolves_the_schema_again`.
async fn read_session_again(conn: &mut PgConnection) -> Result<Session, sqlx::Error> {
    let (schema, schema_shown, user, user_shown, replication_role) =
        sqlx::query_as(SESSION_AGAIN).fetch_one(conn).await?;
    Ok(Session {
        schema,
        schema_shown,
        user,
        user_shown,
        replication_role,
    })
}

/// The session a runtime pool's connections must have: set by the first
/// connection the pool opens, which the start checks then check.
type PinnedSession = Arc<OnceLock<Session>>;

/// Pins `found` when nothing is pinned yet, whatever its
/// `session_replication_role`: the first connection's session is what the
/// start checks check, and they refuse one that is not `origin`
/// ([`checked_session`]), so that the pool's first connection is not refused
/// before they can say why. Otherwise accepts `found` only when its schema and its role equal the
/// pinned ones and its `session_replication_role` is `origin`. Returns the
/// pinned session.
fn pin_session(pinned: &OnceLock<Session>, found: Session) -> Result<&Session, SessionMoved> {
    let mut first = false;
    let expected = pinned.get_or_init(|| {
        first = true;
        found.clone()
    });
    if first {
        Ok(expected)
    } else if found.schema != expected.schema {
        Err(SessionMoved::Schema {
            expected: expected.schema_shown.clone(),
            found: found.schema_shown,
        })
    } else if found.user != expected.user {
        Err(SessionMoved::User {
            expected: expected.user_shown.clone(),
            found: found.user_shown,
        })
    } else if found.replication_role != "origin" {
        Err(SessionMoved::ReplicationRole {
            found: found.replication_role,
        })
    } else {
        Ok(expected)
    }
}

/// The server's runtime pool, opened by [`open_runtime`]; R8's start checks
/// run on it with [`RuntimePool::check`].
///
/// An after-connect hook reads the session of each new connection, the
/// first one included: its `current_schema()`, `current_user` and
/// `session_replication_role`. The first connection's session is pinned (it
/// is the one [`RuntimePool::check`] checks), and a later connection is
/// refused (closed) when its schema or its role differs from the pinned
/// one, compared unquoted, or its `session_replication_role` is not
/// `origin`. The hook sets nothing: through a pooler in transaction mode a
/// `SET` would apply to whichever server connection ran it. A refused
/// connection is logged by sqlx (`error returned from after_connect`, with
/// [`SessionMoved`]'s message) and the acquire that needed it times out.
/// The session is checked once per connection: a stored setting changed
/// later (`ALTER ROLE`, `ALTER DATABASE`, `ALTER SYSTEM`), a grant changed
/// after the checks, or a failover to another server reaches a connection
/// opened afterwards only through what the hook compares.
#[derive(Debug)]
pub struct RuntimePool {
    pool: PgPool,
    pinned: PinnedSession,
    deadline: Duration,
    privileges: Privileges,
}

/// Opens the server's exchange pool, a [`RuntimePool`] whose check holds
/// the login to the exchange matrix (`exchange_privileges.sql`), unchecked.
pub async fn open_exchange(config: &DatabaseConfig) -> Result<RuntimePool, StartError> {
    open_pool(config, Privileges::Exchange).await
}

/// Opens the server's runtime pool ([`RuntimePool`]), unchecked. The
/// pool's first connection is opened here, and its session pinned.
pub async fn open_runtime(config: &DatabaseConfig) -> Result<RuntimePool, StartError> {
    open_pool(config, Privileges::Runtime).await
}

async fn open_pool(
    config: &DatabaseConfig,
    privileges: Privileges,
) -> Result<RuntimePool, StartError> {
    let pinned = PinnedSession::default();
    let pool = pinned_options(
        config.max_connections(),
        config.acquire_timeout(),
        Arc::clone(&pinned),
    )
    .connect_with(config.connect_options().clone())
    .await
    .map_err(StartError::Connect)?;
    Ok(RuntimePool {
        pool,
        pinned,
        deadline: config.acquire_timeout(),
        privileges,
    })
}

/// The options of a pool of `connections` whose connections must have the
/// session `pinned` ([`pin_session`], in an after-connect hook).
fn pinned_options(connections: u32, acquire: Duration, pinned: PinnedSession) -> PgPoolOptions {
    PgPoolOptions::new()
        .max_connections(connections)
        .acquire_timeout(acquire)
        .after_connect(move |conn, _| {
            let pinned = Arc::clone(&pinned);
            Box::pin(async move {
                let found = read_session(conn).await?;
                pin_session(&pinned, found)
                    .map(|_| ())
                    .map_err(|err| sqlx::Error::Configuration(err.into()))
            })
        })
}

impl RuntimePool {
    /// The pool, checked or not.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Checks that this pool, the exchange one, reaches the database that
    /// `runtime`, the checked runtime pool, does, in the same schema, and on
    /// a server that is not in recovery. Names alone would accept another
    /// cluster, and the cluster's identifier and the database's OID a clone
    /// of it: instead the runtime connection takes an advisory lock of a
    /// random key in a transaction, and this pool's connection must see it
    /// held. Returns the roles this login is a member of, itself
    /// included ([`is_intended_writer`]). Bounded by the acquire timeout and
    /// cancel-safe, as [`RuntimePool::check`] is.
    pub async fn check_beside(&self, runtime: &PgPool) -> Result<Vec<String>, BesideError> {
        tokio::time::timeout(self.deadline, self.check_beside_once(runtime))
            .await
            .map_err(|_| BesideError::Timeout(self.deadline))?
    }

    async fn check_beside_once(&self, runtime: &PgPool) -> Result<Vec<String>, BesideError> {
        let mut ours = CloseUnlessKept {
            conn: runtime.acquire().await?,
            kept: false,
        };
        let mut theirs = CloseUnlessKept {
            conn: self.pool.acquire().await?,
            kept: false,
        };
        let mut held = ours.conn.begin().await?;
        let (first, second, locked, schema, ours_recovering): (
            i32,
            i32,
            bool,
            Option<String>,
            bool,
        ) = sqlx::query_as(TAKE_PROBE_LOCK)
            .fetch_one(&mut *held)
            .await?;
        if !locked {
            return Err(BesideError::Database(sqlx::Error::Protocol(
                "the probe's advisory lock is taken".to_owned(),
            )));
        }
        let (recovering, seen, their_schema): (bool, bool, Option<String>) =
            sqlx::query_as(SEE_PROBE_LOCK)
                .bind(first)
                .bind(second)
                .fetch_one(&mut *theirs.conn)
                .await?;
        let roles: Vec<String> = sqlx::query_scalar(MEMBER_ROLES)
            .fetch_all(&mut *theirs.conn)
            .await?;
        held.rollback().await?;
        ours.kept = true;
        theirs.kept = true;
        if ours_recovering {
            Err(BesideError::Recovery(DATABASE_URL_VAR))
        } else if recovering {
            Err(BesideError::Recovery(EXCHANGE_URL_VAR))
        } else if !seen {
            Err(BesideError::Different)
        } else if schema != their_schema {
            Err(BesideError::Schema)
        } else {
            Ok(roles)
        }
    }

    /// Another pool of at most `connections`, to the same database as the
    /// same login, none of them opened before a query asks for one. Each is
    /// held to this pool's pinned session, as this pool's own later
    /// connections are, so what the start checks found holds for it.
    pub fn side_pool(&self, connections: u32) -> PgPool {
        pinned_options(connections, self.deadline, Arc::clone(&self.pinned))
            .connect_lazy_with((*self.pool.connect_options()).clone())
    }

    /// The pool, for a caller that ran [`RuntimePool::check`].
    pub fn into_pool(self) -> PgPool {
        self.pool
    }

    /// Runs R8's start checks on one connection of the pool, in one
    /// transaction that is rolled back (the role check's own transaction is
    /// a savepoint in it), so that a pooler in transaction mode keeps them
    /// on one server connection. The connection's session is read as the
    /// transaction begins and must be the pinned one, with
    /// `session_replication_role` `origin`; then [`check_schema`], then
    /// [`check_role`] with [`RoleSubject::CurrentUser`], both in the schema
    /// that read found, which a refusal names, in a savepoint that is
    /// rolled back; then the session is read again, after a refusal too
    /// (the savepoint keeps the transaction usable after a check that
    /// failed in the database), in a statement that opens
    /// `pg_catalog.pg_namespace`, so that it sees a schema committed after
    /// the checks' last catalog access, and must still be the pinned one,
    /// else
    /// [`StartError::SessionMoved`] replaces the checks' result. The whole
    /// check must finish
    /// within the configured acquire timeout ([`StartError::Timeout`]),
    /// since a query waiting on a lock (`migrate` holding one on
    /// `_sqlx_migrations`, say) has no deadline of its own.
    ///
    /// Cancel-safe: when this future is dropped, or the checks fail or time
    /// out, the checked connection is closed instead of returned to the
    /// pool, so closing the pool does not wait for a query still running.
    /// The pool is not closed on a refusal; [`connect_runtime`] closes it.
    pub async fn check(&self) -> Result<StartReport, StartError> {
        tokio::time::timeout(self.deadline, self.check_once())
            .await
            .map_err(|_| StartError::Timeout(self.deadline))?
    }

    async fn check_once(&self) -> Result<StartReport, StartError> {
        let mut guard = CloseUnlessKept {
            conn: self.pool.acquire().await.map_err(StartError::Connect)?,
            kept: false,
        };
        let report = check_session(&mut guard.conn, &self.pinned, self.privileges).await?;
        guard.kept = true;
        Ok(report)
    }
}

/// A pool connection that is closed when dropped, unless `kept` is set: a
/// connection dropped in the middle of a query would otherwise be returned
/// to the pool, which pings it and so waits for that query to end.
struct CloseUnlessKept {
    conn: PoolConnection<Postgres>,
    kept: bool,
}

impl Drop for CloseUnlessKept {
    fn drop(&mut self) {
        if !self.kept {
            self.conn.close_on_drop();
        }
    }
}

/// Why [`RuntimePool::check_beside`] refuses.
#[derive(Debug)]
pub enum BesideError {
    /// The exchange connection does not see the runtime connection's lock:
    /// it reaches another database, or another server.
    Different,
    /// The server that the named variable's URL reaches is in recovery, a
    /// standby.
    Recovery(&'static str),
    /// The two connections have different current schemas.
    Schema,
    /// A query or an acquire failed: nothing is known either way.
    Database(sqlx::Error),
    /// The check did not finish within this time, the acquire timeout.
    Timeout(Duration),
}

impl fmt::Display for BesideError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const BOTH: &str = "SKYOAUTH_DATABASE_EXCHANGE_URL and SKYOAUTH_DATABASE_URL";
        match self {
            Self::Different => write!(f, "{BOTH} must reach the same database"),
            Self::Recovery(var) => write!(
                f,
                "{var} reaches a server in recovery (a standby); {BOTH} must \
                 reach the same primary"
            ),
            Self::Schema => write!(f, "{BOTH} must select the same schema"),
            Self::Database(err) => write!(f, "cannot check that {BOTH} agree: {err}"),
            Self::Timeout(limit) => write!(
                f,
                "the check that {BOTH} agree did not finish within {} s \
                 ({ACQUIRE_TIMEOUT_VAR})",
                limit.as_secs()
            ),
        }
    }
}

impl std::error::Error for BesideError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(err) => Some(err),
            _ => None,
        }
    }
}

impl From<sqlx::Error> for BesideError {
    fn from(err: sqlx::Error) -> Self {
        Self::Database(err)
    }
}

/// Takes the probe's lock: two random keys, the lock on them, the schema.
const TAKE_PROBE_LOCK: &str = "SELECT k.a, k.b, \
    pg_catalog.pg_try_advisory_xact_lock(k.a, k.b), pg_catalog.current_schema()::text, \
    pg_catalog.pg_is_in_recovery() \
    FROM (SELECT (pg_catalog.random() * 2147483647)::int4 AS a, \
    (pg_catalog.random() * 2147483647)::int4 AS b OFFSET 0) AS k";

/// Whether this server is in recovery, whether the lock on the keys `$1`
/// and `$2` is held in this database, and the schema.
const SEE_PROBE_LOCK: &str = "SELECT pg_catalog.pg_is_in_recovery(), \
    EXISTS (SELECT FROM pg_catalog.pg_locks AS l \
    WHERE l.locktype = 'advisory' AND l.granted AND l.objsubid = 2 \
    AND l.database = (SELECT d.oid FROM pg_catalog.pg_database AS d \
    WHERE d.datname = pg_catalog.current_database()) \
    AND l.classid::int8 = $1::int8 AND l.objid::int8 = $2::int8), \
    pg_catalog.current_schema()::text";

/// The roles `current_user` is a member of, itself included.
const MEMBER_ROLES: &str = "SELECT r.rolname::text FROM pg_catalog.pg_roles AS r \
    WHERE pg_catalog.pg_has_role(current_user, r.oid, 'MEMBER')";

/// The session the start checks run in, `found`, read as their transaction
/// begins: it must be the pinned one ([`pin_session`], which pins it when
/// nothing is pinned yet), and the pinned session's
/// `session_replication_role` must be `origin`, which [`pin_session`] does
/// not ask of the session it pins. Returns the pinned session.
fn checked_session(pinned: &OnceLock<Session>, found: Session) -> Result<&Session, SessionMoved> {
    let session = pin_session(pinned, found)?;
    if session.replication_role != "origin" {
        return Err(SessionMoved::ReplicationRole {
            found: session.replication_role.clone(),
        });
    }
    Ok(session)
}

/// The start checks on `conn`, a connection of the pool whose session is
/// `pinned`, in one transaction that is rolled back. The session is read
/// as the transaction begins ([`checked_session`]); its schema is the one
/// a refusal names. The checks run in a savepoint, rolled back before the
/// session is read again ([`read_session_again`], which resolves the
/// schema anew), so that it is read after a refusal too, one in the
/// database included, and must still be the pinned one: a session that
/// changed during the checks or after their last catalog access (a schema
/// created ahead of the checked one in the `search_path`, say) is refused
/// as [`StartError::SessionMoved`], in place of what the checks found in
/// it.
async fn check_session(
    conn: &mut PgConnection,
    pinned: &OnceLock<Session>,
    privileges: Privileges,
) -> Result<StartReport, StartError> {
    let mut tx = conn.begin().await.map_err(StartError::Database)?;
    let found = read_session(&mut tx).await.map_err(StartError::Database)?;
    let schema = checked_session(pinned, found)
        .map_err(StartError::SessionMoved)?
        .schema_shown
        .clone();
    // In a savepoint, so that a check that fails in the database does not
    // abort the transaction before the session is read again.
    let mut savepoint = tx.begin().await.map_err(StartError::Database)?;
    let checked = run_checks(&mut savepoint, &schema, privileges).await;
    savepoint.rollback().await.map_err(StartError::Database)?;
    let found = read_session_again(&mut tx)
        .await
        .map_err(StartError::Database)?;
    pin_session(pinned, found).map_err(StartError::SessionMoved)?;
    let report = checked?;
    tx.rollback().await.map_err(StartError::Database)?;
    Ok(report)
}

/// [`check_schema`], then [`check_role`] with [`RoleSubject::CurrentUser`],
/// on `conn`, whose current schema is `schema` (quoted).
async fn run_checks(
    conn: &mut PgConnection,
    schema: &Option<String>,
    privileges: Privileges,
) -> Result<StartReport, StartError> {
    if let Err(error) = check_schema(&mut *conn).await {
        return Err(StartError::Schema {
            schema: schema.clone(),
            error,
        });
    }
    let checked = check_role_against(&mut *conn, RoleSubject::CurrentUser, privileges).await;
    let report = match checked {
        Ok(report) => report,
        Err(error) => {
            return Err(StartError::Role {
                schema: schema.clone(),
                error,
            });
        }
    };
    Ok(StartReport {
        schema: schema.clone().ok_or(StartError::NoSchema)?,
        notices: report.notices,
    })
}

/// Opens the server's runtime pool and runs R8's start checks before it is
/// used ([`open_runtime`], then [`RuntimePool::check`]). Returns the pool
/// and what the checks accepted; on a refusal the pool is closed.
///
/// Unlike [`connect`](super::connect), which `migrate` uses, this pool is
/// for the runtime role only. The server runs the two steps itself, so
/// that a stop signal can interrupt either.
pub async fn connect_runtime(config: &DatabaseConfig) -> Result<(PgPool, StartReport), StartError> {
    let runtime = open_runtime(config).await?;
    match runtime.check().await {
        Ok(report) => Ok((runtime.into_pool(), report)),
        Err(err) => {
            runtime.pool.close().await;
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maintain_is_asked_from_postgresql_17_on() {
        assert!(!maintain_exists(150_000));
        assert!(!maintain_exists(160_015));
        assert!(!maintain_exists(169_999));
        assert!(maintain_exists(170_000));
        assert!(maintain_exists(170_012));
        assert!(maintain_exists(180_000));
    }

    /// The one `MAINTAIN` privilege call of the query sits behind the
    /// version flag: on PostgreSQL 16 it is an error.
    #[test]
    fn the_maintain_privilege_is_asked_only_behind_the_version_flag() {
        assert_eq!(
            ROLE_CHECK.matches("'MAINTAIN')").count(),
            2,
            "the call and the ACL list"
        );
        assert_eq!(
            ROLE_CHECK
                .matches("privilege(h.oid, t.oid, 'MAINTAIN')")
                .count(),
            1
        );
        assert!(ROLE_CHECK.contains(
            "CASE WHEN $3 THEN pg_catalog.has_table_privilege(h.oid, t.oid, 'MAINTAIN')"
        ));
        assert!(ROLE_CHECK.contains("'REFERENCES', 'MAINTAIN')"));
    }

    #[test]
    fn the_migrations_table_is_sqlx_default() {
        assert_eq!(MIGRATOR.table_name, "_sqlx_migrations");
    }

    #[test]
    fn schema_problems_cover_the_three_conditions_sorted() {
        let embedded = [(1, &b"a"[..]), (2, &b"b"[..]), (3, &b"c"[..])];
        let applied = vec![
            (1, true, b"a".to_vec()),
            (2, true, b"x".to_vec()),
            (4, true, b"d".to_vec()),
        ];
        assert_eq!(
            compare_migrations(embedded, &applied),
            [
                SchemaProblem::NotApplied(3),
                SchemaProblem::ChecksumMismatch(2),
                SchemaProblem::Unknown(4),
            ]
        );
        let failed = vec![
            (1, true, b"a".to_vec()),
            (2, false, b"b".to_vec()),
            (3, true, b"c".to_vec()),
        ];
        assert_eq!(
            compare_migrations(embedded, &failed),
            [SchemaProblem::Failed(2)]
        );
        let all = vec![
            (1, true, b"a".to_vec()),
            (2, true, b"b".to_vec()),
            (3, true, b"c".to_vec()),
        ];
        assert!(compare_migrations(embedded, &all).is_empty());
    }

    #[test]
    fn schema_refusals_name_the_step_to_run() {
        let err = SchemaCheckError::Mismatch(vec![
            SchemaProblem::NotApplied(3),
            SchemaProblem::Unknown(12),
        ]);
        assert_eq!(
            err.to_string(),
            "the database schema does not match this binary: migration 3 is not applied: \
             run `skyoauth-service migrate`; the database records migration 12, which this \
             binary does not know (the schema is newer than the binary): run the binary \
             that applied it"
        );
        for problem in [
            SchemaProblem::NotApplied(1),
            SchemaProblem::Failed(1),
            SchemaProblem::ChecksumMismatch(1),
        ] {
            assert!(
                problem
                    .to_string()
                    .contains("run `skyoauth-service migrate`"),
                "{problem}"
            );
        }
    }

    fn row(
        kind: &str,
        through: Option<&str>,
        object: Option<&str>,
        privilege: Option<&str>,
        column: Option<(&str, i32)>,
    ) -> CheckRow {
        (
            kind.to_string(),
            Some("runtime".to_string()),
            through.map(str::to_string),
            object.map(str::to_string),
            privilege.map(str::to_string),
            column.map(|(name, _)| name.to_string()),
            None,
            column.map_or(0, |(_, ord)| ord),
        )
    }

    /// Rows group into one violation per role and table, columns in table
    /// order, everything sorted and stable whatever the row order; an extra
    /// `SELECT` and another writer are warnings.
    #[test]
    fn rows_group_into_sorted_violations_and_warnings() {
        let mut rows = vec![
            row(
                "extra",
                None,
                Some("audit_event"),
                Some("UPDATE"),
                Some(("sequence", 3)),
            ),
            row("superuser", Some("admin"), None, None, None),
            row(
                "extra",
                None,
                Some("audit_event"),
                Some("UPDATE"),
                Some(("id", 1)),
            ),
            row("owner", Some("owner"), Some("tenant"), None, None),
            row("owner", Some("owner"), Some("schema public"), None, None),
            row(
                "extra",
                None,
                Some("consumed_assertion"),
                Some("SELECT"),
                Some(("id", 1)),
            ),
            row(
                "other_writer",
                Some("old_runtime"),
                Some("tenant"),
                Some("UPDATE"),
                None,
            ),
            row(
                "other_writer",
                Some("old_runtime"),
                Some("tenant"),
                Some("INSERT"),
                None,
            ),
            row(
                "schema_usage_missing",
                None,
                Some("public"),
                Some("USAGE"),
                None,
            ),
        ];
        let (violations, notices) = classify(rows.clone()).unwrap();
        rows.reverse();
        assert_eq!(
            classify(rows).unwrap(),
            (violations.clone(), notices.clone())
        );
        let messages: Vec<String> = violations.iter().map(ToString::to_string).collect();
        assert_eq!(
            messages,
            [
                "role admin (role runtime is a member of it) is a superuser; use a role that \
                 is not one and is not a member of one",
                "role owner (role runtime is a member of it) owns schema public, tenant; the \
                 server's database roles must own nothing and be no member of an owner: \
                 revoke the membership, or reassign the objects to the migrate role",
                "role runtime lacks USAGE on schema public; grant it (GRANT USAGE ON SCHEMA \
                 public TO runtime) as the schema's owner, or give the migrate role USAGE \
                 WITH GRANT OPTION on it and rerun `skyoauth-service migrate`",
                "role runtime has UPDATE on audit_event.id, audit_event.sequence (directly, \
                 through PUBLIC or through a role it is a member of), which the grants file \
                 does not list; revoke it",
            ]
        );
        assert_eq!(
            notices,
            [
                RoleWarning::ExtraSelect {
                    role: "runtime".into(),
                    table: "consumed_assertion".into(),
                    columns: vec!["id".into()],
                },
                RoleWarning::OtherWriter {
                    grantee: "old_runtime".into(),
                    table: "tenant".into(),
                    privileges: vec!["INSERT".into(), "UPDATE".into()],
                },
            ]
        );
        assert!(classify(vec![row("bogus", None, None, None, None)]).is_err());
        // The tables a schema lacks group into one violation, sorted; a
        // stored setting keeps its source, the session's value has none.
        let (violations, _) = classify(vec![
            row(
                "table_missing",
                None,
                Some("app"),
                None,
                Some(("tenant", 0)),
            ),
            row(
                "table_missing",
                None,
                Some("app"),
                None,
                Some(("_sqlx_migrations", 0)),
            ),
            row(
                "replication_role_setting",
                None,
                None,
                Some("replica"),
                None,
            ),
            row(
                "replication_role_setting",
                None,
                Some("DATABASE d"),
                Some("local"),
                None,
            ),
        ])
        .unwrap();
        assert_eq!(
            violations,
            [
                RoleViolation::TablesMissing {
                    schema: "app".into(),
                    tables: vec!["_sqlx_migrations".into(), "tenant".into()],
                },
                RoleViolation::ReplicationRoleSetting {
                    role: "runtime".into(),
                    value: "local".into(),
                    source: Some("DATABASE d".into()),
                },
                RoleViolation::ReplicationRoleSetting {
                    role: "runtime".into(),
                    value: "replica".into(),
                    source: None,
                },
            ]
        );
    }

    /// A column `SELECT` on a table whose entry lists its readable columns
    /// refuses the role; the row kind comes from the query's `CASE`.
    #[test]
    fn a_select_beyond_the_listed_columns_is_a_violation() {
        assert!(ROLE_CHECK.contains(
            "WHEN x.privilege = 'SELECT' AND c.entry ? 'select_columns' THEN 'extra_column'"
        ));
        assert!(
            ROLE_CHECK
                .contains("OR coalesce((c.entry -> 'select_columns') ? c.attname::text, false))")
        );
        let (violations, notices) = classify(vec![
            row(
                "extra_column",
                None,
                Some("instance_security_policy"),
                Some("SELECT"),
                Some(("single_actor_mode", 4)),
            ),
            row(
                "extra_column",
                None,
                Some("instance_security_policy"),
                Some("SELECT"),
                Some(("one", 1)),
            ),
        ])
        .unwrap();
        assert!(notices.is_empty());
        assert_eq!(
            violations,
            [RoleViolation::Extra {
                role: "runtime".into(),
                privilege: "SELECT".into(),
                table: "instance_security_policy".into(),
                columns: vec!["one".into(), "single_actor_mode".into()],
            }]
        );
    }

    /// The exchange role's inserts are not another writer to the runtime
    /// role's check: the whole of a table with `insert`, the listed columns
    /// of one with `insert_columns`; anything else of it still is.
    #[test]
    fn the_exchange_roles_listed_inserts_are_intended() {
        let intended = ["exchange".to_owned()];
        let writer = |table: &str, privileges: &[&str]| RoleWarning::OtherWriter {
            grantee: "exchange".into(),
            table: table.into(),
            privileges: privileges.iter().map(|p| (*p).to_owned()).collect(),
        };
        for (table, privileges, expected) in [
            ("consumed_assertion", &["INSERT"][..], true),
            ("consumed_assertion", &["INSERT", "UPDATE"][..], false),
            (
                "policy_revision",
                &["INSERT(id)", "INSERT(grant_id)"][..],
                true,
            ),
            ("policy_revision", &["INSERT(invalidated_at)"][..], false),
            ("policy_revision", &["INSERT"][..], false),
            (
                "issuance_record",
                &["INSERT(jti)", "INSERT(signing_input_sha256)"][..],
                true,
            ),
            ("issuance_record", &["INSERT(id)"][..], false),
            ("issuance_record", &["INSERT(seal_sequence)"][..], false),
            ("issuance_record", &["UPDATE"][..], false),
            ("issuance_record", &["INSERT"][..], false),
            ("instance_security_policy", &["INSERT"][..], false),
            ("tenant", &["INSERT"][..], false),
        ] {
            assert_eq!(
                is_intended_writer(&writer(table, privileges), &intended),
                expected,
                "{table} {privileges:?}"
            );
        }
        let other = RoleWarning::OtherWriter {
            grantee: "old_exchange".into(),
            table: "issuance_record".into(),
            privileges: vec!["INSERT(jti)".into()],
        };
        assert!(!is_intended_writer(&other, &intended));
    }

    /// Every message is built from identifiers and fixed text; a long list
    /// of owned objects is cut.
    #[test]
    fn violation_messages_name_the_fix_with_identifiers_only() {
        let objects: Vec<String> = (0..8).map(|i| format!("t{i}")).collect();
        let owns = RoleViolation::OwnsObjects {
            role: "r".into(),
            through: "r".into(),
            objects,
        };
        assert!(
            owns.to_string()
                .starts_with("role r owns t0, t1, t2, t3, t4 and 3 more; "),
            "{owns}"
        );
        let create = RoleViolation::CreateOnSchema {
            role: "r".into(),
            schema: "public".into(),
            via: vec!["PUBLIC".into()],
        };
        assert_eq!(
            create.to_string(),
            "role r has CREATE on schema public (granted to PUBLIC); revoke it (REVOKE \
             CREATE ON SCHEMA public FROM PUBLIC)"
        );
        let err = RoleCheckError::Violations(vec![
            RoleViolation::ServerRole {
                role: "r".into(),
                server_role: "pg_write_server_files".into(),
            },
            RoleViolation::SessionReplicationRole {
                role: "r".into(),
                through: "g".into(),
            },
        ]);
        assert_eq!(
            err.to_string(),
            "the role check refuses the role: role r is a member of pg_write_server_files; \
             revoke the membership (REVOKE pg_write_server_files FROM r, or from the role \
             it is granted through); role g (role r is a member of it) may set \
             session_replication_role, which turns off the foreign keys; revoke it (REVOKE \
             SET ON PARAMETER session_replication_role FROM g)"
        );
        let missing = RoleViolation::TablesMissing {
            schema: "app".into(),
            tables: (0..7).map(|i| format!("t{i}")).collect(),
        };
        assert!(
            missing
                .to_string()
                .starts_with("schema app, the checked schema, has no table t0, t1, t2, t3, t4 and 2 more of the grants file; "),
            "{missing}"
        );
        let session = RoleViolation::ReplicationRoleSetting {
            role: "r".into(),
            value: "replica".into(),
            source: None,
        };
        assert_eq!(
            session.to_string(),
            "the session of role r runs with session_replication_role = replica; the server \
             requires origin: remove the setting that sets it (ALTER ROLE r RESET \
             session_replication_role, or the database's)"
        );
        // `local` is named as found, with nothing said of what it turns off
        // (it leaves the foreign keys on).
        let stored = RoleViolation::ReplicationRoleSetting {
            role: "r".into(),
            value: "local".into(),
            source: Some("DATABASE d".into()),
        };
        assert_eq!(
            stored.to_string(),
            "the sessions of role r get session_replication_role = local from a stored \
             setting; the server requires origin: remove it (ALTER DATABASE d RESET \
             session_replication_role)"
        );
        let database = RoleViolation::CreateOnDatabase {
            role: "r".into(),
            database: "d".into(),
            via: vec!["PUBLIC".into(), "g".into()],
        };
        assert_eq!(
            database.to_string(),
            "role r has CREATE on database d (granted to PUBLIC, g); revoke it (REVOKE CREATE \
             ON DATABASE d FROM PUBLIC, g)"
        );
        for message in [
            owns.to_string(),
            create.to_string(),
            err.to_string(),
            missing.to_string(),
            session.to_string(),
            stored.to_string(),
            database.to_string(),
        ] {
            assert!(
                !message.contains("://") && !message.contains("password"),
                "{message}"
            );
        }
    }

    fn session(schema: Option<&str>, user: &str, replication_role: &str) -> Session {
        let quote = |name: &str| {
            if name.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
                name.to_owned()
            } else {
                format!("\"{name}\"")
            }
        };
        Session {
            schema: schema.map(str::to_owned),
            schema_shown: schema.map(quote),
            user: user.to_owned(),
            user_shown: quote(user),
            replication_role: replication_role.to_owned(),
        }
    }

    /// The first session seen is pinned, whatever its replication role (the
    /// role check refuses that one); a later one must have the same schema
    /// (`None`, no schema, included) and role, and `origin`.
    #[test]
    fn the_first_session_is_pinned_and_a_different_one_refused() {
        let pinned = OnceLock::new();
        let public = session(Some("public"), "login", "origin");
        assert_eq!(pin_session(&pinned, public.clone()), Ok(&public));
        assert_eq!(pin_session(&pinned, public.clone()), Ok(&public));
        let moved = pin_session(&pinned, session(Some("Other"), "login", "origin")).unwrap_err();
        assert_eq!(
            moved,
            SessionMoved::Schema {
                expected: Some("public".into()),
                found: Some("\"Other\"".into()),
            }
        );
        assert_eq!(
            moved.to_string(),
            "a database connection selects schema \"Other\", not schema public, the one the \
             server's first database connection selected; give every session of the runtime \
             role the same search_path, then restart the server"
        );
        assert_eq!(
            pin_session(&pinned, session(None, "login", "origin")),
            Err(SessionMoved::Schema {
                expected: Some("public".into()),
                found: None,
            })
        );
        let moved = pin_session(&pinned, session(Some("public"), "Other", "origin")).unwrap_err();
        assert_eq!(
            moved,
            SessionMoved::User {
                expected: "login".into(),
                found: "\"Other\"".into(),
            }
        );
        assert!(
            moved.to_string().starts_with(
                "a database connection runs as role \"Other\", not role login, the role of \
                 the server's first database connection;"
            ),
            "{moved}"
        );
        let moved = pin_session(&pinned, session(Some("public"), "login", "replica")).unwrap_err();
        assert_eq!(
            moved,
            SessionMoved::ReplicationRole {
                found: "replica".into()
            }
        );
        assert_eq!(
            moved.to_string(),
            "a database connection runs with session_replication_role = replica; the server \
             requires origin: remove the setting that sets it (ALTER ROLE … RESET \
             session_replication_role, or the database's or the server's), then restart the \
             server"
        );
        // `local` is named as found, with nothing said of what it turns off.
        let local = pin_session(&pinned, session(Some("public"), "login", "local")).unwrap_err();
        assert!(
            local.to_string().starts_with(
                "a database connection runs with session_replication_role = local; the server \
                 requires origin:"
            ),
            "{local}"
        );
        assert!(!local.to_string().contains("foreign keys"), "{local}");
        assert_eq!(pinned.get(), Some(&public));

        // Only the unquoted names are compared: the same schema and role
        // quoted otherwise (`quote_all_identifiers`) are accepted.
        let mut quoted = public.clone();
        quoted.schema_shown = Some("\"public\"".into());
        quoted.user_shown = "\"login\"".into();
        assert_eq!(pin_session(&pinned, quoted), Ok(&public));

        let none = OnceLock::new();
        let unset = session(None, "login", "replica");
        assert_eq!(pin_session(&none, unset.clone()), Ok(&unset));
        let moved = pin_session(&none, public).unwrap_err();
        assert!(
            moved
                .to_string()
                .starts_with("a database connection selects schema public, not no schema,"),
            "{moved}"
        );
    }

    /// The start checks refuse a pinned session whose
    /// `session_replication_role` is not `origin`, the one this read pins
    /// included, and a session that is not the pinned one.
    #[test]
    fn the_checked_session_is_the_pinned_one_with_the_origin_replication_role() {
        let replica = OnceLock::new();
        let refused = Err(SessionMoved::ReplicationRole {
            found: "replica".into(),
        });
        assert_eq!(
            checked_session(&replica, session(Some("public"), "login", "replica")),
            refused
        );
        assert_eq!(
            checked_session(&replica, session(Some("public"), "login", "origin")),
            refused
        );
        let pinned = OnceLock::new();
        let public = session(Some("public"), "login", "origin");
        assert_eq!(checked_session(&pinned, public.clone()), Ok(&public));
        assert_eq!(checked_session(&pinned, public.clone()), Ok(&public));
        assert_eq!(
            checked_session(&pinned, session(Some("other"), "login", "origin")),
            Err(SessionMoved::Schema {
                expected: Some("public".into()),
                found: Some("other".into()),
            })
        );
    }

    /// The read at the end of the check transaction resolves the schema
    /// again: a schema created ahead of the checked one by another session
    /// after the checks' last catalog access (here a read of
    /// `pg_namespace` in the checks' savepoint, rolled back) is the one it
    /// finds, and the session is refused as moved. Needs only `CREATEDB`.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn the_read_at_the_end_of_the_checks_resolves_the_schema_again() {
        use std::str::FromStr;

        use sqlx::{AssertSqlSafe, postgres::PgConnectOptions};

        let admin_url = std::env::var("SKYOAUTH_IT_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty())
            .expect("SKYOAUTH_IT_DATABASE_URL must be set to run this database test");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let name = format!("skyoauth_test_{}_end_read_{nanos}", std::process::id());
        let mut admin = PgConnection::connect(&admin_url).await.unwrap();
        // The name is digits, letters and underscores.
        sqlx::raw_sql(AssertSqlSafe(format!(
            "CREATE DATABASE {name} TEMPLATE template0 ENCODING 'UTF8'"
        )))
        .execute(&mut admin)
        .await
        .unwrap();
        // Dropped by the end of the test, or, when an assertion fails
        // before it, by the guard.
        let mut guard = DropOnFailure {
            admin_url: admin_url.clone(),
            name: name.clone(),
        };
        let options = PgConnectOptions::from_str(&admin_url)
            .unwrap()
            .database(&name);
        let mut checked =
            PgConnection::connect_with(&options.clone().options([("search_path", "ahead,public")]))
                .await
                .unwrap();
        let mut other = PgConnection::connect_with(&options).await.unwrap();

        // Once before, so that the read at the end runs as a statement
        // prepared on this connection already, as in a later check on it.
        read_session_again(&mut checked).await.unwrap();
        let pinned = OnceLock::new();
        let mut tx = checked.begin().await.unwrap();
        let found = read_session(&mut tx).await.unwrap();
        assert_eq!(found.schema.as_deref(), Some("public"));
        checked_session(&pinned, found).unwrap();
        let mut savepoint = tx.begin().await.unwrap();
        sqlx::query("SELECT count(*) FROM pg_catalog.pg_namespace")
            .execute(&mut *savepoint)
            .await
            .unwrap();
        savepoint.rollback().await.unwrap();
        sqlx::raw_sql("CREATE SCHEMA ahead")
            .execute(&mut other)
            .await
            .unwrap();
        let found = read_session_again(&mut tx).await.unwrap();
        assert_eq!(
            pin_session(&pinned, found),
            Err(SessionMoved::Schema {
                expected: Some("public".into()),
                found: Some("ahead".into()),
            })
        );
        tx.rollback().await.unwrap();
        checked.close().await.unwrap();
        other.close().await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!("DROP DATABASE {name} WITH (FORCE)")))
            .execute(&mut admin)
            .await
            .unwrap();
        guard.name.clear();
        admin.close().await.unwrap();
    }

    /// Drops the test database `name` when dropped with a name, as after a
    /// failed assertion: on a thread of its own with a runtime of its own,
    /// since `Drop` cannot wait, and printing a failure to standard error
    /// instead of panicking, which would abort a test already unwinding
    /// (as the audit sink forwarder's test databases do).
    struct DropOnFailure {
        admin_url: String,
        name: String,
    }

    impl Drop for DropOnFailure {
        fn drop(&mut self) {
            use sqlx::AssertSqlSafe;

            if self.name.is_empty() {
                return;
            }
            let (admin_url, name) = (self.admin_url.clone(), self.name.clone());
            let cleanup = std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|error| error.to_string())?;
                runtime.block_on(async {
                    let mut admin = PgConnection::connect(&admin_url)
                        .await
                        .map_err(|error| error.to_string())?;
                    // The name is digits, letters and underscores.
                    sqlx::raw_sql(AssertSqlSafe(format!(
                        "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
                    )))
                    .execute(&mut admin)
                    .await
                    .map_err(|error| error.to_string())?;
                    let _ = admin.close().await;
                    Ok::<(), String>(())
                })
            });
            match cleanup.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    eprintln!("test database {} was not dropped: {error}", self.name);
                }
                Err(_) => eprintln!("test database {} was not dropped", self.name),
            }
        }
    }

    #[test]
    fn start_errors_carry_the_check_messages_and_the_checked_schema() {
        let schema = StartError::Schema {
            schema: Some("elsewhere".into()),
            error: SchemaCheckError::Mismatch(vec![SchemaProblem::NotApplied(1)]),
        };
        assert_eq!(
            schema.to_string(),
            "the database schema does not match this binary: migration 1 is not applied: \
             run `skyoauth-service migrate` (checked in schema elsewhere, the current schema \
             of the sessions of SKYOAUTH_DATABASE_URL; if migrate ran on another schema, fix \
             the login's search_path instead)"
        );
        let role = StartError::Role {
            schema: None,
            error: RoleCheckError::Violations(vec![RoleViolation::Superuser {
                role: "r".into(),
                through: "r".into(),
            }]),
        };
        assert_eq!(
            role.to_string(),
            "the role check refuses the role: role r is a superuser; use a role that is not \
             one and is not a member of one (the sessions of SKYOAUTH_DATABASE_URL select no \
             schema; fix the login's search_path)"
        );
        let connect = StartError::Connect(sqlx::Error::PoolTimedOut);
        assert!(
            connect
                .to_string()
                .starts_with("cannot connect to the database of SKYOAUTH_DATABASE_URL: "),
            "{connect}"
        );
        assert_eq!(
            StartError::Timeout(Duration::from_secs(7)).to_string(),
            "the start checks did not finish within 7 s \
             (SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS); a lock on a table they read, such as \
             one that a running migrate holds, makes them wait: start the server again once \
             it is released"
        );
    }
}
