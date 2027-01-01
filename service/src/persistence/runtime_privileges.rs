//! The runtime role's privileges: the refusals `migrate` applies to the
//! runtime role before migrating, and the grants step it runs after the
//! migrations (`docs/proposals/runtime-role-split.md`, R2, R3, R8 and
//! section 4).
//!
//! Both run only when `SKYOAUTH_DATABASE_MIGRATE_URL` is set, on the migrate
//! role's connection, for the runtime group role named by
//! `SKYOAUTH_DATABASE_RUNTIME_ROLE` ([`MigrateConfig`](super::MigrateConfig)).
//! The grants live in `runtime_privileges.sql` next to this file, which is
//! not a migration: it is embedded here, re-applied on every run, and keeps
//! deployment role names out of the checksummed migrations. Its privilege
//! table (the `$expected$` literal) is also the expectation of R8's role
//! check ([`check_role`]), which verifies the step before it commits.

use std::fmt;

use sqlx::{Connection, PgPool};

use std::time::Duration;

use super::config::{EXCHANGE_ROLE_VAR, RUNTIME_ROLE_VAR};
use super::start_checks::{
    Privileges, RoleCheckError, RoleReport, RoleSubject, RoleViolation, check_role,
    check_role_against, is_intended_writer,
};
use super::{MIGRATE_LOCK_WAIT, lock_timeout_setting};

/// The grants step's SQL, run in one transaction: a dedicated
/// transaction-level advisory lock; a check that a schema is selected,
/// that every table of the schema is classified and that the migrate role
/// owns every table, sequence, function and type; `REVOKE ALL` on every
/// table and sequence from the runtime role and from `PUBLIC`, then the
/// grants (see the file). [`apply_runtime_privileges`] then runs [`check_role`] in the
/// same transaction.
const RUNTIME_PRIVILEGES_SQL: &str = include_str!("runtime_privileges.sql");

/// The exchange role's grants step (the Q-roles matrix; see the file).
const EXCHANGE_PRIVILEGES_SQL: &str = include_str!("exchange_privileges.sql");

/// The privilege table of the grants file: the JSON text of its
/// `$expected$` literal, one entry per table of the schema with `select`,
/// `insert` and `delete` (table-level) and `update` (the columns granted
/// `UPDATE`). The grants step reads it in SQL, and [`check_role`] passes
/// it to its catalog query as its expectation, so the file is the one
/// source of truth for both.
pub(super) fn expected_privileges_json() -> &'static str {
    expected_literal(RUNTIME_PRIVILEGES_SQL)
}

/// The privilege table of the exchange grants file, in the same shape; a
/// table it does not list is one the exchange role holds nothing on.
pub(super) fn expected_exchange_privileges_json() -> &'static str {
    expected_literal(EXCHANGE_PRIVILEGES_SQL)
}

fn expected_literal(sql: &'static str) -> &'static str {
    // The literal is part of the embedded file, so this either always
    // finds it or never does; the unit tests below pin that it does.
    sql.split_once("$expected$\n")
        .and_then(|(_, rest)| rest.split_once("\n$expected$"))
        .map(|(json, _)| json)
        .expect("the grants file has a closed $expected$ literal")
}

/// Why `migrate` refuses the runtime role before migrating.
#[derive(Debug)]
pub enum RuntimeRoleError {
    /// No role of that name exists.
    NotFound,
    /// The runtime role is the role `migrate` connects as.
    IsMigrateRole,
    /// The runtime role is a superuser, or a member of one.
    Superuser,
    /// The runtime role has `CREATEROLE`, or is a member of a role that
    /// has it (on PostgreSQL 15 it could grant itself the owner's role).
    CreateRole,
    /// The runtime role is a member of the migrate role, so it has, or can
    /// take with `SET ROLE`, the owner's privileges.
    MemberOfMigrateRole,
    /// The check itself failed.
    Database(sqlx::Error),
}

impl fmt::Display for RuntimeRoleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let problem = match self {
            Self::NotFound => {
                "names a role that does not exist; create it first \
                               (a NOLOGIN group role)"
            }
            Self::IsMigrateRole => {
                "names the role of the migrate URL; the runtime \
                                    role must be a separate role that owns nothing"
            }
            Self::Superuser => "names a superuser or a member of one",
            Self::CreateRole => "names a role with CREATEROLE or a member of one",
            Self::MemberOfMigrateRole => "names a member of the migrate URL's role",
            Self::Database(err) => {
                return write!(f, "cannot check {RUNTIME_ROLE_VAR}: {err}");
            }
        };
        write!(f, "{RUNTIME_ROLE_VAR} {problem}; nothing was migrated")
    }
}

impl std::error::Error for RuntimeRoleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(err) => Some(err),
            _ => None,
        }
    }
}

impl From<sqlx::Error> for RuntimeRoleError {
    fn from(err: sqlx::Error) -> Self {
        Self::Database(err)
    }
}

/// The refusals of R3, in the order they are reported. "Member" is
/// `pg_has_role(…, 'MEMBER')`, which also counts a membership without
/// `INHERIT` that `SET ROLE` can still use; a role is a member of itself,
/// and a superuser of every role.
const CHECK_RUNTIME_ROLE: &str = "\
    SELECT r.oid = m.oid AS is_migrate_role, \
        EXISTS (SELECT FROM pg_catalog.pg_roles AS s \
            WHERE s.rolsuper AND pg_catalog.pg_has_role(r.oid, s.oid, 'MEMBER')) AS superuser, \
        EXISTS (SELECT FROM pg_catalog.pg_roles AS c \
            WHERE c.rolcreaterole AND pg_catalog.pg_has_role(r.oid, c.oid, 'MEMBER')) AS createrole, \
        pg_catalog.pg_has_role(r.oid, m.oid, 'MEMBER') AS member_of_migrate_role \
    FROM pg_catalog.pg_roles AS r, pg_catalog.pg_roles AS m \
    WHERE r.rolname = $1 AND m.rolname = current_user";

/// Refuses a runtime role that does not exist, is the migrate role (the
/// role `pool` connects as), is a superuser, has `CREATEROLE`, or is a
/// member of the migrate role, or of a role that is a superuser or has
/// `CREATEROLE`. `migrate` calls it before migrating.
pub async fn check_runtime_role(pool: &PgPool, runtime_role: &str) -> Result<(), RuntimeRoleError> {
    let row: Option<(bool, bool, bool, bool)> = sqlx::query_as(CHECK_RUNTIME_ROLE)
        .bind(runtime_role)
        .fetch_optional(pool)
        .await?;
    match row {
        None => Err(RuntimeRoleError::NotFound),
        Some((true, ..)) => Err(RuntimeRoleError::IsMigrateRole),
        Some((_, true, ..)) => Err(RuntimeRoleError::Superuser),
        Some((_, _, true, _)) => Err(RuntimeRoleError::CreateRole),
        Some((.., true)) => Err(RuntimeRoleError::MemberOfMigrateRole),
        Some(_) => Ok(()),
    }
}

/// Why `migrate` refuses the exchange role before migrating.
#[derive(Debug)]
pub enum ExchangeRoleError {
    /// No role of that name exists.
    NotFound,
    /// The exchange role is the runtime role, or one is a member of the
    /// other.
    NotSeparate,
    /// The exchange role is the migrate role or a member of it.
    MemberOfMigrateRole,
    /// The exchange role is a superuser, or a member of one.
    Superuser,
    /// The exchange role has `CREATEROLE`, or is a member of a role that
    /// has it.
    CreateRole,
    /// The check itself failed.
    Database(sqlx::Error),
}

impl fmt::Display for ExchangeRoleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let problem = match self {
            Self::NotFound => {
                "names a role that does not exist; create it first (a NOLOGIN group role)"
            }
            Self::NotSeparate => {
                "and SKYOAUTH_DATABASE_RUNTIME_ROLE name the same role, or one is a member \
                 of the other; the exchange role must be separate"
            }
            Self::MemberOfMigrateRole => "names the migrate URL's role or a member of it",
            Self::Superuser => "names a superuser or a member of one",
            Self::CreateRole => "names a role with CREATEROLE or a member of one",
            Self::Database(err) => {
                return write!(f, "cannot check {EXCHANGE_ROLE_VAR}: {err}");
            }
        };
        write!(f, "{EXCHANGE_ROLE_VAR} {problem}; nothing was migrated")
    }
}

impl std::error::Error for ExchangeRoleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(err) => Some(err),
            _ => None,
        }
    }
}

impl From<sqlx::Error> for ExchangeRoleError {
    fn from(err: sqlx::Error) -> Self {
        Self::Database(err)
    }
}

const CHECK_EXCHANGE_ROLE: &str = "\
    SELECT pg_catalog.pg_has_role(e.oid, r.oid, 'MEMBER') \
            OR pg_catalog.pg_has_role(r.oid, e.oid, 'MEMBER') AS shared \
    FROM pg_catalog.pg_roles AS e, pg_catalog.pg_roles AS r \
    WHERE e.rolname = $1 AND r.rolname = $2";

/// Refuses an exchange role that [`check_runtime_role`] would refuse as the
/// runtime role, or that is not separate from `runtime_role` (which it
/// accepted). `migrate` calls it before migrating.
pub async fn check_exchange_role(
    pool: &PgPool,
    exchange_role: &str,
    runtime_role: &str,
) -> Result<(), ExchangeRoleError> {
    check_runtime_role(pool, exchange_role)
        .await
        .map_err(|err| match err {
            RuntimeRoleError::NotFound => ExchangeRoleError::NotFound,
            RuntimeRoleError::IsMigrateRole | RuntimeRoleError::MemberOfMigrateRole => {
                ExchangeRoleError::MemberOfMigrateRole
            }
            RuntimeRoleError::Superuser => ExchangeRoleError::Superuser,
            RuntimeRoleError::CreateRole => ExchangeRoleError::CreateRole,
            RuntimeRoleError::Database(err) => ExchangeRoleError::Database(err),
        })?;
    let shared: Option<bool> = sqlx::query_scalar(CHECK_EXCHANGE_ROLE)
        .bind(exchange_role)
        .bind(runtime_role)
        .fetch_optional(pool)
        .await?;
    match shared {
        None => Err(ExchangeRoleError::NotFound),
        Some(true) => Err(ExchangeRoleError::NotSeparate),
        Some(false) => Ok(()),
    }
}

/// Why the grants step failed. Either way it granted nothing: the
/// transaction was rolled back.
#[derive(Debug)]
pub enum GrantsStepError {
    /// The grants step's SQL failed, its own refusals included (SQLSTATE
    /// `P0001`: no schema selected, a table the grants file does not
    /// classify, a migrate role that does not own the schema's objects).
    /// The message is the database's.
    Database(sqlx::Error),
    /// R8's role check ([`check_role`]) refused the runtime role after the
    /// grants, in the same transaction: its privileges differ from the
    /// grants file, or it could reach the tables by another route.
    Refused(Vec<RoleViolation>),
    /// The same for the exchange role, against the exchange matrix.
    ExchangeRefused(Vec<RoleViolation>),
}

impl GrantsStepError {
    /// The database error, for [`GrantsStepError::Database`].
    pub fn database_error(&self) -> Option<&sqlx::Error> {
        match self {
            Self::Database(err) => Some(err),
            Self::Refused(_) | Self::ExchangeRefused(_) => None,
        }
    }
}

impl fmt::Display for GrantsStepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(err) => write!(f, "{err}"),
            Self::Refused(violations) => {
                write!(
                    f,
                    "grants step: after granting, the role check refuses the runtime role, \
                     or its privileges differ from the grants file; rolled back, nothing \
                     was granted: "
                )?;
                super::start_checks::write_list(f, violations)
            }
            Self::ExchangeRefused(violations) => {
                write!(
                    f,
                    "exchange grants step: after granting, the role check refuses the \
                     exchange role, or its privileges differ from the exchange grants \
                     file; rolled back, nothing was granted: "
                )?;
                super::start_checks::write_list(f, violations)
            }
        }
    }
}

impl std::error::Error for GrantsStepError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(err) => err.source(),
            Self::Refused(_) | Self::ExchangeRefused(_) => None,
        }
    }
}

impl From<sqlx::Error> for GrantsStepError {
    fn from(err: sqlx::Error) -> Self {
        Self::Database(err)
    }
}

/// Applies the grants step to `runtime_role` in one transaction, on the
/// migrate role's connection, and verifies it with R8's role check
/// ([`check_role`] for [`RoleSubject::Named`]) in the same transaction
/// before it commits. It fails, and grants nothing, when no schema is
/// selected, when a table of the schema has no entry in the grants file,
/// when the migrate role does not own (or have the privileges of the owner
/// of) every table, sequence, function and type of the schema, or when the
/// role check refuses the runtime role. The role check's warnings (an extra
/// `SELECT`, another role that can write the tables) are logged and
/// returned. `migrate` calls it after the migrations, on every run. Each
/// lock wait in the transaction is bounded by [`MIGRATE_LOCK_WAIT`].
pub async fn apply_runtime_privileges(
    pool: &PgPool,
    runtime_role: &str,
) -> Result<RoleReport, GrantsStepError> {
    apply_runtime_privileges_within(pool, runtime_role, MIGRATE_LOCK_WAIT).await
}

/// [`apply_runtime_privileges`] with `lock_wait` as the bound of each lock
/// wait.
pub async fn apply_runtime_privileges_within(
    pool: &PgPool,
    runtime_role: &str,
    lock_wait: Duration,
) -> Result<RoleReport, GrantsStepError> {
    grant_runtime(pool, runtime_role, None, lock_wait).await
}

/// [`apply_runtime_privileges`] beside the exchange role `exchange_role`,
/// whose inserts of the exchange matrix are then not a warning
/// ([`is_intended_writer`]).
pub async fn apply_runtime_privileges_beside(
    pool: &PgPool,
    runtime_role: &str,
    exchange_role: Option<&str>,
) -> Result<RoleReport, GrantsStepError> {
    grant_runtime(pool, runtime_role, exchange_role, MIGRATE_LOCK_WAIT).await
}

async fn grant_runtime(
    pool: &PgPool,
    runtime_role: &str,
    exchange_role: Option<&str>,
    lock_wait: Duration,
) -> Result<RoleReport, GrantsStepError> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    sqlx::query("SELECT pg_catalog.set_config('lock_timeout', $1, true)")
        .bind(lock_timeout_setting(lock_wait))
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_catalog.set_config('skyoauth.runtime_role', $1, true)")
        .bind(runtime_role)
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(RUNTIME_PRIVILEGES_SQL)
        .execute(&mut *tx)
        .await?;
    // R2 step 4: R8's role check, on the grants just made, before commit.
    let mut report = match check_role(&mut tx, RoleSubject::Named(runtime_role)).await {
        Ok(report) => report,
        Err(RoleCheckError::Violations(violations)) => {
            // Dropping the transaction would roll it back too; a failed
            // rollback leaves it to the server, which never commits it.
            let _ = tx.rollback().await;
            return Err(GrantsStepError::Refused(violations));
        }
        Err(RoleCheckError::Database(err)) => return Err(err.into()),
    };
    if let Some(exchange_role) = exchange_role {
        let intended = [exchange_role.to_owned()];
        report
            .notices
            .retain(|warning| !is_intended_writer(warning, &intended));
    }
    tx.commit().await?;
    for warning in &report.notices {
        tracing::warn!(runtime_role, "grants step: {warning}");
    }
    Ok(report)
}

/// Applies the exchange grants step to `exchange_role` in one transaction,
/// on the migrate role's connection, after [`apply_runtime_privileges`] has
/// granted `runtime_role`, and verifies it with the role check against the
/// exchange matrix before it commits. It fails, and grants nothing, for an
/// exchange role that does not exist, is not separate from the runtime and
/// migrate roles, or that the role check refuses.
pub async fn apply_exchange_privileges(
    pool: &PgPool,
    exchange_role: &str,
    runtime_role: &str,
) -> Result<RoleReport, GrantsStepError> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    for (setting, value) in [
        ("lock_timeout", lock_timeout_setting(MIGRATE_LOCK_WAIT)),
        ("skyoauth.exchange_role", exchange_role.to_owned()),
        ("skyoauth.runtime_role", runtime_role.to_owned()),
    ] {
        sqlx::query("SELECT pg_catalog.set_config($1, $2, true)")
            .bind(setting)
            .bind(value)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::raw_sql(EXCHANGE_PRIVILEGES_SQL)
        .execute(&mut *tx)
        .await?;
    let checked = check_role_against(
        &mut tx,
        RoleSubject::Named(exchange_role),
        Privileges::Exchange,
    )
    .await;
    let report = match checked {
        Ok(report) => report,
        Err(RoleCheckError::Violations(violations)) => {
            let _ = tx.rollback().await;
            return Err(GrantsStepError::ExchangeRefused(violations));
        }
        Err(RoleCheckError::Database(err)) => return Err(err.into()),
    };
    tx.commit().await?;
    for warning in &report.notices {
        tracing::warn!(exchange_role, "exchange grants step: {warning}");
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use serde::Deserialize;

    use super::*;

    /// One entry of the grants file's privilege table.
    #[derive(Debug, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct Entry {
        select: bool,
        insert: bool,
        delete: bool,
        update: Vec<String>,
        /// The exchange file only: a column-level `INSERT`.
        #[serde(default)]
        insert_columns: Vec<String>,
        /// A column-level `SELECT`, the whole of what the role may read.
        #[serde(default)]
        select_columns: Vec<String>,
    }

    /// The privilege table of the grants file, parsed from its
    /// `$expected$` literal, as [`check_role`] receives it.
    fn grants_file_entries() -> BTreeMap<String, Entry> {
        serde_json::from_str(expected_privileges_json()).expect("the privilege table is JSON")
    }

    #[test]
    fn the_expected_literal_is_the_whole_json_object() {
        let json = expected_privileges_json();
        assert!(json.starts_with("{\n") && json.ends_with("\n}"), "{json}");
        assert!(!json.contains("$expected$"));
    }

    /// The tables of section 4 of the proposal.
    const CLASSIFIED: [&str; 47] = [
        "_sqlx_migrations",
        "admin_credential",
        "admin_identity",
        "admin_role_binding",
        "administrative_operation",
        "application_origin",
        "audience_tenant_assignment",
        "audit_chain_head",
        "audit_event",
        "audit_sink_cursor",
        "browser_flow_binding",
        "cli_refresh_credential",
        "cli_refresh_family",
        "consumed_assertion",
        "egress_allowlist_entry",
        "human_access_policy",
        "human_authentication",
        "human_provider",
        "instance_security_policy",
        "issuance_record",
        "issuer_key_version",
        "oauth_authorization_code",
        "oauth_authorization_request",
        "oauth_client",
        "oauth_client_resource_server",
        "oidc_transaction",
        "policy_revision",
        "principal",
        "principal_binding",
        "recovery_key_history",
        "recovery_state",
        "resource_action",
        "resource_server",
        "resource_server_checker",
        "resource_server_checker_tenant",
        "schema_info",
        "service_grant",
        "service_grant_binding",
        "service_grant_resource_server",
        "service_identity",
        "service_identity_resource_server",
        "session",
        "tenant",
        "tenant_login_state",
        "trust_keyset",
        "trust_keyset_version",
        "trust_source",
    ];

    /// Q-roles: the exchange role reads authority rows, inserts consumed
    /// assertions, which it cannot read, policy snapshots and issuance
    /// records, column by column, reads the sink digest of the instance
    /// policy, the bound's columns of the records and whether a signing key
    /// may sign, and nothing else.
    #[test]
    fn the_exchange_matrix_writes_only_assertions_snapshots_and_records() {
        let entries: BTreeMap<String, Entry> =
            serde_json::from_str(expected_exchange_privileges_json()).expect("JSON");
        for (name, entry) in &entries {
            assert!(CLASSIFIED.contains(&name.as_str()), "{name}");
            assert!(!entry.delete && entry.update.is_empty(), "{name}");
            let consumed = name == "consumed_assertion";
            let by_column = [
                "instance_security_policy",
                "issuance_record",
                "issuer_key_version",
            ]
            .contains(&name.as_str());
            assert_eq!(
                (entry.select, entry.insert),
                (!consumed && !by_column, consumed),
                "{name}"
            );
            // Never `invalidated_at`, `created_at` or the human policy; never
            // the record's `id`, `seal_sequence` or `delivered_at`.
            let columns: &[&str] = match name.as_str() {
                "policy_revision" => &[
                    "id",
                    "tenant_id",
                    "profile",
                    "resource_server_id",
                    "dependency_revisions",
                    "selected_binding_id",
                    "grant_id",
                    "effective_scopes",
                    "effective_constraints",
                    "snapshot_digest",
                ],
                "issuance_record" => &[
                    "issued_at",
                    "expires_at",
                    "kid",
                    "jti",
                    "tenant_id",
                    "grant_id",
                    "mode",
                    "sub",
                    "act_sub",
                    "audience",
                    "policy_revision_id",
                    "signing_input_sha256",
                    "github_run_id",
                    "github_run_attempt",
                ],
                _ => &[],
            };
            assert_eq!(entry.insert_columns, columns, "{name}");
            let read: &[&str] = match name.as_str() {
                "instance_security_policy" => &["audit_sink_config_digest"],
                "issuance_record" => &["id", "issued_at", "delivered_at"],
                "issuer_key_version" => &["kid", "signing_state", "status", "valid_until"],
                _ => &[],
            };
            assert_eq!(entry.select_columns, read, "{name}");
        }
        let names: Vec<&str> = entries.keys().map(String::as_str).collect();
        assert_eq!(
            names,
            [
                "_sqlx_migrations",
                "audience_tenant_assignment",
                "consumed_assertion",
                "egress_allowlist_entry",
                "instance_security_policy",
                "issuance_record",
                "issuer_key_version",
                "policy_revision",
                "principal",
                "principal_binding",
                "resource_action",
                "resource_server",
                "service_grant",
                "service_grant_binding",
                "service_grant_resource_server",
                "service_identity",
                "service_identity_resource_server",
                "tenant",
                "trust_keyset",
                "trust_keyset_version",
                "trust_source",
            ]
        );
    }

    #[test]
    fn the_grants_file_classifies_the_tables_of_section_4() {
        let entries = grants_file_entries();
        let names: Vec<&str> = entries.keys().map(String::as_str).collect();
        assert_eq!(names, CLASSIFIED);
    }

    /// The "Must not hold" list of section 4, and F6.
    #[test]
    fn the_grants_file_grants_nothing_section_4_rules_out() {
        let entries = grants_file_entries();
        let audit_event = &entries["audit_event"];
        assert!(audit_event.update.is_empty() && !audit_event.delete);
        let head = &entries["audit_chain_head"];
        assert!(!head.insert && !head.delete);
        assert_eq!(head.update, ["sequence", "head_hash"]);
        let consumed = &entries["consumed_assertion"];
        assert_eq!(
            consumed,
            &Entry {
                select: false,
                insert: true,
                delete: false,
                update: Vec::new(),
                insert_columns: Vec::new(),
                select_columns: Vec::new(),
            }
        );
        let nothing = Entry {
            select: false,
            insert: false,
            delete: false,
            update: Vec::new(),
            insert_columns: Vec::new(),
            select_columns: Vec::new(),
        };
        assert_eq!(entries["schema_info"], nothing);
        assert_eq!(
            entries["_sqlx_migrations"],
            Entry {
                select: true,
                ..nothing
            }
        );
        // DELETE only on the list tables, whose rows the 0006 guards do not
        // keep, on service_grant, whose writer (S3b) deletes a disabled,
        // non-impersonation grant, and on principal_binding, whose writer
        // (S3c-1) deletes a disabled, unreferenced binding (F6: not on
        // consumed_assertion until a writer exists), and on issuance_record,
        // whose pruning (WP19 5d) deletes what the 0022 trigger lets go.
        let deletable: BTreeSet<&str> = entries
            .iter()
            .filter(|(_, entry)| entry.delete)
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(
            deletable,
            BTreeSet::from([
                "issuance_record",
                "principal_binding",
                "resource_server_checker_tenant",
                "service_grant",
                "service_grant_binding",
                "service_grant_resource_server",
                "service_identity_resource_server",
            ])
        );
        // The audit sink cursor: seeded by its migration, never inserted
        // or deleted by the runtime role (D6 proposal, "The cursor, the
        // lease and replicas").
        let cursor = &entries["audit_sink_cursor"];
        assert!(cursor.select && !cursor.insert && !cursor.delete);
        // The issuance record (0022): inserted by the exchange role only;
        // the runtime role seals, delivers and prunes it.
        let record = &entries["issuance_record"];
        assert!(record.select && !record.insert && record.delete);
        // Every table gets INSERT but these six (only the provider
        // transition, T13.9, will write the login state of 0014), and SELECT
        // but the two of the second list.
        for (name, entry) in &entries {
            if ![
                "schema_info",
                "_sqlx_migrations",
                "audit_chain_head",
                "audit_sink_cursor",
                "tenant_login_state",
                "issuance_record",
            ]
            .contains(&name.as_str())
            {
                assert!(entry.insert, "{name}");
            }
            if !["schema_info", "consumed_assertion"].contains(&name.as_str()) {
                assert!(entry.select, "{name}");
            }
            // Column reads are the exchange file's only.
            assert!(entry.select_columns.is_empty(), "{name}");
        }
        assert_eq!(entries["service_grant_binding"].update, ["grant_id"]);
        // The login state of 0014 is read only until T13.9 lands.
        assert_eq!(
            entries["tenant_login_state"],
            Entry {
                select: true,
                insert: false,
                delete: false,
                update: Vec::new(),
                insert_columns: Vec::new(),
                select_columns: Vec::new(),
            }
        );
    }

    /// The `UPDATE` columns of section 4's table, written out here and not
    /// read from the grants file: the grants file's privilege table is the
    /// only source R8's role check (step 4) and the runtime-role tests
    /// compare the database with, so an entry that gained a column (`recovery_state`'s
    /// `bootstrap_closed`, say) would pass them all. Widening an entry takes
    /// a second edit, here, and a reviewer sees both. Every list includes
    /// `revision` where the table has one (section 4's header sentence), and
    /// `service_grant_binding`'s `grant_id` is the lock-only grant of F5.
    #[test]
    fn the_grants_file_updates_exactly_the_columns_of_section_4() {
        let pinned: [(&str, &[&str]); 47] = [
            ("_sqlx_migrations", &[]),
            ("admin_credential", &["status", "revoked_at"]),
            ("admin_identity", &["status"]),
            ("admin_role_binding", &["status", "revision"]),
            (
                "administrative_operation",
                &[
                    "consumed_at",
                    "revoked_at",
                    "revocation_operation_id",
                    "outcome",
                    "revision",
                ],
            ),
            // The security write of `persistence::human` (0014): the
            // origin's compare-and-set counter is `security_revision`.
            (
                "application_origin",
                &["security_status", "security_reason", "security_revision"],
            ),
            (
                "audience_tenant_assignment",
                &[
                    "allowed_profiles",
                    "allowed_scopes",
                    "constraint_versions",
                    "status",
                    "revision",
                ],
            ),
            ("audit_chain_head", &["sequence", "head_hash"]),
            ("audit_event", &[]),
            (
                "audit_sink_cursor",
                &[
                    "acked_sequence",
                    "acked_hash",
                    "config_digest",
                    "sink_identity",
                    "lease_owner",
                    "lease_expires_at",
                    "updated_at",
                ],
            ),
            // The one-time consumptions of `persistence::human` (0015).
            ("browser_flow_binding", &["consumed_at"]),
            // The rotation, retry receipt and envelope purge of
            // `persistence::human` (0016).
            (
                "cli_refresh_credential",
                &[
                    "consumed_at",
                    "retry_request_id_hash",
                    "retry_payload_hash",
                    "retry_until",
                    "retry_successor_generation",
                    "retry_policy_revision",
                    "encrypted_retry_response",
                    "retry_encryption_key_ref",
                ],
            ),
            // The generation, the narrowed limits and the revocation of
            // `persistence::human` (0016).
            (
                "cli_refresh_family",
                &[
                    "absolute_expires_at",
                    "idle_timeout_seconds",
                    "idle_expires_at",
                    "current_generation",
                    "last_issued_at",
                    "revoked_at",
                ],
            ),
            ("consumed_assertion", &[]),
            ("egress_allowlist_entry", &["status", "revision"]),
            // The status writes and the revocation of `persistence::human`.
            ("human_access_policy", &["status", "revision"]),
            ("human_authentication", &["revoked_at"]),
            ("human_provider", &["status", "revision"]),
            (
                "instance_security_policy",
                &[
                    "widening_second_approver",
                    "single_actor_mode",
                    "audit_sink_config_digest",
                    "audit_sink_validated_at",
                    "signature_algorithm_policy",
                    "revision",
                ],
            ),
            // The sealer and the forwarder of parts 5b and 5c (0022); the trigger
            // stamps `delivered_at` with the database's clock.
            ("issuance_record", &["seal_sequence", "delivered_at"]),
            // The promotion, retirement and disable of
            // `crate::admin::issuer_key`.
            (
                "issuer_key_version",
                &["signing_state", "status", "revision"],
            ),
            // The one-time code consumption of `persistence::human` (0016).
            ("oauth_authorization_code", &["consumed_at"]),
            // The binding, approval and consumption of `persistence::human`
            // (0016).
            (
                "oauth_authorization_request",
                &[
                    "browser_flow_hash",
                    "principal_id",
                    "human_authentication_id",
                    "confirmation_status",
                    "approved_at",
                    "consumed_at",
                ],
            ),
            ("oauth_client", &["status", "revision"]),
            ("oauth_client_resource_server", &[]),
            ("oidc_transaction", &["consumed_at"]),
            // The snapshots of `0017`: no writer yet, so no `UPDATE`, not
            // even of `invalidated_at`.
            ("policy_revision", &[]),
            ("principal", &["name", "status", "revision"]),
            (
                "principal_binding",
                &[
                    "name",
                    "profile",
                    "claim_match_policy",
                    "status",
                    "revision",
                ],
            ),
            // Append-only: inserted with each key, never updated.
            ("recovery_key_history", &[]),
            (
                "recovery_state",
                &[
                    "recovery_key_algorithm",
                    "recovery_public_key",
                    "recovery_key_epoch",
                    "revision",
                ],
            ),
            (
                "resource_action",
                &[
                    "required_scopes",
                    "accepted_profiles",
                    "required_resource_dimensions",
                    "live_check_required",
                    "stream_capable",
                    "max_stream_duration_seconds",
                    "max_session_lease_seconds",
                    "status",
                    "revision",
                ],
            ),
            (
                "resource_server",
                &[
                    "name",
                    "allowed_profiles",
                    "scopes",
                    "constraint_versions",
                    "status",
                    "revision",
                ],
            ),
            (
                "resource_server_checker",
                &[
                    "public_mtls_identity",
                    "key_algorithm",
                    "status",
                    "revision",
                ],
            ),
            ("resource_server_checker_tenant", &[]),
            ("schema_info", &[]),
            (
                "service_grant",
                &[
                    "name",
                    "scopes",
                    "default_scopes",
                    "resource_constraints",
                    "max_ttl",
                    "valid_until",
                    "status",
                    "activation_state",
                    "revision",
                ],
            ),
            ("service_grant_binding", &["grant_id"]),
            ("service_grant_resource_server", &[]),
            (
                "service_identity",
                &[
                    "name",
                    "max_scopes",
                    "max_resource_constraints",
                    "status",
                    "revision",
                ],
            ),
            ("service_identity_resource_server", &[]),
            // The touch and the revocation of `persistence::human` (0015):
            // never the absolute deadline.
            (
                "session",
                &["last_seen_at", "idle_expires_at", "revoked_at"],
            ),
            ("tenant", &["name", "status", "revision"]),
            // Read only until the provider transition (T13.9) lands.
            ("tenant_login_state", &[]),
            ("trust_keyset", &["name", "status", "revision"]),
            ("trust_keyset_version", &["status", "revision"]),
            (
                "trust_source",
                &[
                    "name",
                    "exact_issuer",
                    "discovery_url",
                    "token_review_endpoint",
                    "ca_bundle_ref",
                    "ca_fingerprint",
                    "reviewer_credential_ref",
                    "review_timeout_ms",
                    "audiences",
                    "algorithms",
                    "proof_bounds",
                    "assertion_profile",
                    "stale_revocation_acknowledged",
                    "replay_mode",
                    "status",
                    "revision",
                ],
            ),
        ];
        let entries = grants_file_entries();
        let pinned_tables: Vec<&str> = pinned.iter().map(|(table, _)| *table).collect();
        assert_eq!(pinned_tables, CLASSIFIED);
        for (table, columns) in pinned {
            assert_eq!(entries[table].update, columns, "{table}");
        }
    }

    #[test]
    fn runtime_role_refusals_name_the_variable_and_no_value() {
        for err in [
            RuntimeRoleError::NotFound,
            RuntimeRoleError::IsMigrateRole,
            RuntimeRoleError::Superuser,
            RuntimeRoleError::CreateRole,
            RuntimeRoleError::MemberOfMigrateRole,
        ] {
            let message = err.to_string();
            assert!(
                message.starts_with("SKYOAUTH_DATABASE_RUNTIME_ROLE "),
                "{message}"
            );
            assert!(message.ends_with("; nothing was migrated"), "{message}");
        }
    }

    /// Every table of the migrated schema has an entry in the grants file,
    /// and every entry names a table of it: a migration that adds a table
    /// without an entry fails here (and fails the grants step). Each
    /// `UPDATE` column exists, and `revision` is listed wherever a table
    /// with one gets `UPDATE`. Needs only `CREATEDB`.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn every_table_of_the_schema_is_classified_in_the_grants_file() {
        use std::{str::FromStr, time::Duration};

        use sqlx::{AssertSqlSafe, PgConnection, postgres::PgConnectOptions};

        use crate::persistence::{DatabaseConfig, connect, migrate};

        let admin_url = std::env::var("SKYOAUTH_IT_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty())
            .expect("SKYOAUTH_IT_DATABASE_URL must be set to run this database test");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let name = format!("skyoauth_test_{}_grants_{nanos}", std::process::id());
        let mut admin = PgConnection::connect(&admin_url).await.unwrap();
        // The name is digits and underscores.
        sqlx::raw_sql(AssertSqlSafe(format!(
            "CREATE DATABASE {name} TEMPLATE template0 ENCODING 'UTF8'"
        )))
        .execute(&mut admin)
        .await
        .unwrap();
        let connect_options = PgConnectOptions::from_str(&admin_url)
            .unwrap()
            .database(&name);
        let config =
            DatabaseConfig::new(connect_options, None, 2, Duration::from_secs(10)).unwrap();
        let pool = connect(&config).await.unwrap();
        let checked = pool.clone();
        let result = async move {
            let pool = checked;
            migrate(&pool).await.unwrap();
            let columns: Vec<(String, String)> = sqlx::query_as(
                "SELECT c.relname::text, a.attname::text \
                 FROM pg_catalog.pg_class AS c \
                 JOIN pg_catalog.pg_attribute AS a \
                   ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped \
                 WHERE c.relnamespace = to_regnamespace(current_schema()) \
                   AND c.relkind IN ('r', 'p', 'v', 'm', 'f')",
            )
            .fetch_all(&pool)
            .await
            .unwrap();
            let mut schema: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for (table, column) in columns {
                schema.entry(table).or_default().insert(column);
            }
            let entries = grants_file_entries();
            let classified: BTreeSet<&String> = entries.keys().collect();
            let tables: BTreeSet<&String> = schema.keys().collect();
            assert_eq!(
                tables.difference(&classified).collect::<Vec<_>>(),
                Vec::<&&String>::new(),
                "tables of the schema without an entry in the grants file"
            );
            assert_eq!(
                classified.difference(&tables).collect::<Vec<_>>(),
                Vec::<&&String>::new(),
                "entries of the grants file that name no table of the schema"
            );
            for (table, entry) in &entries {
                let columns = &schema[table];
                for column in &entry.update {
                    assert!(columns.contains(column), "{table}.{column}");
                }
                if !entry.update.is_empty() && columns.contains("revision") {
                    assert!(entry.update.iter().any(|c| c == "revision"), "{table}");
                }
            }
        };
        // Drop the database whether or not the checks passed.
        let outcome = tokio::spawn(result).await;
        pool.close().await;
        sqlx::raw_sql(AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
        )))
        .execute(&mut admin)
        .await
        .unwrap();
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic.into_panic());
        }
    }
}
