//! PostgreSQL connection pool, schema migrations and the typed registry
//! surface ([`registry`], and [`human`] for the human-login anchors of
//! `0014`).
//!
//! PostgreSQL is the authoritative store. The schema is defined by the
//! versioned SQL files in `service/migrations/` (no down migrations),
//! embedded into the binary at build time. Migrations are an explicit deploy
//! step (`skyoauth-service migrate`); the server never runs them on start,
//! and refuses to start until they are applied ([`RuntimePool::check`]).
//!
//! [`migrate`] refuses to proceed when:
//!
//! - an applied migration's checksum differs from the embedded file (it was
//!   edited after being applied);
//! - the database records a migration this binary does not know (the schema
//!   is newer than the binary);
//! - an earlier migration was left partially applied.
//!
//! Upgrades are supported only between tagged public releases, starting with
//! the first tagged release (the first beta). The runner and the refusals
//! above are provided and tested now, as the upgrade contract from that
//! release on. Before it there is no upgrade path: an existing migration may
//! be amended in place, so a database that applied an earlier text of an
//! amended migration fails the checksum check above and is recreated, not
//! migrated. The forward-only rule (a migration in a tagged release is never
//! edited; fix forward with a new file) applies from the first tagged release
//! (`service/migrations/README.md`, "Conventions").
//!
//! Concurrent runners, such as several replicas started at once, serialize on
//! a session-level PostgreSQL advisory lock held for the whole run, so each
//! migration is applied exactly once. The run uses a dedicated connection
//! that is closed afterwards, so a refused or failed run cannot leave the
//! lock held by a pooled connection. The lock needs a direct connection, not
//! a transaction-pooling proxy such as PgBouncer in transaction mode.
//!
//! No lock wait of a `migrate` run is unbounded: the migration session and
//! the grants transaction set `lock_timeout` to [`MIGRATE_LOCK_WAIT`]. It
//! bounds the wait for either advisory lock, and each wait of a migration or
//! of the grants for a table or row lock that another session holds. A wait
//! that runs out fails the run with SQLSTATE `55P03`; run `migrate` again
//! once the other session is done.
//!
//! The deployment has two roles (`docs/proposals/runtime-role-split.md`):
//! the migrate role, which runs [`migrate`] and owns every table and
//! function, and the runtime role, a group role that owns nothing. With
//! `SKYOAUTH_DATABASE_MIGRATE_URL` set ([`MigrateConfig`]), the `migrate`
//! command refuses, before migrating, a runtime role that is missing, is
//! the migrate role or could become it ([`check_runtime_role`]), and after
//! the migrations it re-applies the runtime role's grants on every run
//! ([`apply_runtime_privileges`]): one transaction under its own advisory
//! lock, which fails, granting nothing, when the migrate role does not own
//! the schema's objects or when R8's role check ([`check_role`]), run on
//! the runtime role in the same transaction, refuses it. Without it,
//! `migrate` falls back to `SKYOAUTH_DATABASE_URL` as the deployment's one
//! role and grants nothing; the guard triggers are then a tripwire only.
//!
//! R8's start checks: [`check_schema`] compares the applied migrations with
//! the embedded ones, and [`check_role`] refuses a role that owns or can
//! become an owner, or whose privileges differ from the grants file. The
//! server opens its pool with [`open_runtime`] and runs both with
//! [`RuntimePool::check`], in one transaction on one connection of the
//! runtime URL (`SKYOAUTH_DATABASE_URL`), before it binds its listener; the
//! pool keeps every connection on the schema and role that were checked.
//!
//! TLS to the database is strict by default, for each URL on its own: without
//! `sslmode` in the URL, a remote host gets `verify-full` and a loopback or
//! Unix-socket host gets `prefer`, whatever `PGSSLMODE` says (see
//! [`DatabaseConfig`]). "Remote" is
//! judged on the `hostaddr` when one is set (in the URL, through `PGHOSTADDR`
//! or as [`DatabaseConfig::new`]'s argument), because sqlx dials it instead of
//! the host name, and on the host name otherwise. An explicit weaker mode for
//! a remote host is accepted with a WARN log. sqlx's `sslmode=allow` is
//! plaintext only: it never negotiates TLS. Under `verify-ca` and
//! `verify-full` the server certificate must not be a CA: the self-signed
//! `CA:TRUE` certificate a default `openssl req -x509` produces fails with
//! `CaUsedAsEndEntity`, so issue the server a leaf certificate from a
//! separate CA and name that CA in `sslrootcert`.
//!
//! [`DatabaseConfig`]'s `Debug` shows the purpose (`migrate` or `runtime`),
//! the SSL mode and the `hostaddr` and omits the password and the URL, and a
//! URL whose user-info password has an unencoded `@`, `/`, `?` or `#` is
//! rejected before sqlx parses it, so a password in the user-info part
//! cannot surface as a database name or an unrecognized query parameter. A `password` in the query string is a value like any
//! other, so the query is checked as well: a `#` fragment, a second `?`, a
//! key sqlx does not act on (sqlx logs it with its value; see
//! [`QUERY_KEYS`]) and a `?` in the user or database name are rejected, with
//! errors that repeat nothing from the URL. An unencoded `&` in a query
//! `password` followed by a supported key (`?password=a&user=b`) still
//! splits there undetected; percent-encode `&` as `%26`. The
//! connection-failure tests in `service/tests/redaction.rs` check that
//! errors and trace-level logs do not contain the password.

mod config;
pub mod human;
pub mod registry;
mod runtime_privileges;
mod start_checks;

pub use config::{
    ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR, ACQUIRE_TIMEOUT_VAR, ConfigError, DATABASE_URL_VAR,
    DatabaseConfig, EXCHANGE_MAX_CONNECTIONS_VAR, EXCHANGE_ROLE_VAR, EXCHANGE_URL_VAR,
    MAX_CONNECTIONS_VAR, MIGRATE_URL_VAR, MigrateConfig, Purpose, QUERY_KEYS, RUNTIME_ROLE_VAR,
    SIGNATURE_ALGORITHMS_VAR, SINGLE_ACTOR_MODE_VAR, acknowledge_algorithms_widening_from_env,
    acknowledge_algorithms_widening_from_lookup, signature_algorithms_from_env,
    signature_algorithms_from_lookup, single_actor_mode_from_env, single_actor_mode_from_lookup,
};
// The server runtime's sizing test (`crate::runtime`).
#[cfg(test)]
pub(crate) use config::MAX_CONNECTIONS;
pub use runtime_privileges::{
    ExchangeRoleError, GrantsStepError, RuntimeRoleError, apply_exchange_privileges,
    apply_runtime_privileges, apply_runtime_privileges_beside, apply_runtime_privileges_within,
    check_exchange_role, check_runtime_role,
};
pub use sqlx::{PgPool, migrate::MigrateError};
pub use start_checks::{
    BesideError, RoleCheckError, RoleReport, RoleSubject, RoleViolation, RoleWarning, RuntimePool,
    SchemaCheckError, SchemaProblem, SessionMoved, StartError, StartReport, check_role,
    check_schema, connect_runtime, is_intended_writer, open_exchange, open_runtime,
};

use std::{
    sync::{LazyLock, Mutex, PoisonError},
    time::Duration,
};

use sqlx::{Postgres, migrate::Migrator, pool::PoolConnection, postgres::PgPoolOptions};
use tokio::time::{Instant, timeout};

use crate::http_bounds::Throttled;

/// The longest a connection given back to its pool is tested before it is
/// dropped. Well above the server's bounds, as the dropped connection frees
/// its place in the pool.
const RELEASE_DEADLINE: Duration = Duration::from_secs(10);

/// Gives `connection` back to its pool, in a task of its own.
///
/// A plain drop pings the connection before its place in the pool is free,
/// and waits for a lost reply as long as the operating system keeps the
/// socket. Here a ping past [`RELEASE_DEADLINE`] drops the connection.
///
/// Used for the reads and transactions of the public routes. The admin
/// writes and the other holders of a connection, a transaction begun on a
/// pool (`pool.begin()`) among them, still drop plainly: a follow-up.
pub(crate) fn release(mut connection: PoolConnection<Postgres>) {
    release_in_place(&mut connection);
}

/// [`release`] for a holder that cannot move its connection out: it is left
/// empty, and must not be used again.
fn release_in_place(connection: &mut PoolConnection<Postgres>) {
    // Hidden in sqlx's documentation; its version is pinned exactly.
    let returned = connection.return_to_pool();
    tokio::spawn(async move {
        if timeout(RELEASE_DEADLINE, returned).await.is_ok() {
            return;
        }
        let unlogged = TIMED_OUT
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .note(Instant::now());
        if let Some(unlogged) = unlogged {
            tracing::warn!(
                unlogged,
                "a database connection was dropped: its pool's test of it got no reply in time"
            );
        }
    });
}

/// For the log lines of releases past their deadline.
static TIMED_OUT: LazyLock<Mutex<Throttled>> = LazyLock::new(Mutex::default);

/// How long a `migrate` run waits for one lock before it fails.
pub const MIGRATE_LOCK_WAIT: Duration = Duration::from_secs(60);

/// `wait` as a `lock_timeout` setting. PostgreSQL reads `0` as no timeout,
/// so a shorter wait than a millisecond becomes one millisecond.
fn lock_timeout_setting(wait: Duration) -> String {
    format!("{}ms", wait.as_millis().max(1))
}

/// The embedded migrations, in version order.
///
/// This uses sqlx's defaults, which [`migrate`] relies on: the advisory lock
/// is taken and applied migrations missing from the binary are an error.
pub static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// Opens a connection pool and verifies it by establishing one connection.
/// `migrate` and the tests use it; the server uses [`open_runtime`].
pub async fn connect(config: &DatabaseConfig) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .max_connections(config.max_connections())
        .acquire_timeout(config.acquire_timeout())
        .connect_with(config.connect_options().clone())
        .await
}

/// Applies every embedded migration not yet applied, in version order.
///
/// sqlx releases its session-level advisory lock only when a run succeeds.
/// The run therefore gets its own connection, which never returns to the
/// pool: it is closed here, or on drop if this future is cancelled, and
/// closing the session releases the lock.
///
/// Each lock wait of the run is bounded by [`MIGRATE_LOCK_WAIT`].
pub async fn migrate(pool: &PgPool) -> Result<(), MigrateError> {
    migrate_within(pool, MIGRATE_LOCK_WAIT).await
}

/// [`migrate`] with `lock_wait` as the bound of each lock wait.
pub async fn migrate_within(pool: &PgPool, lock_wait: Duration) -> Result<(), MigrateError> {
    let mut conn = pool.acquire().await?;
    conn.close_on_drop();
    // For the whole session, which ends with this run.
    sqlx::query("SELECT pg_catalog.set_config('lock_timeout', $1, false)")
        .bind(lock_timeout_setting(lock_wait))
        .execute(&mut *conn)
        .await?;
    // `run_direct` is what `Migrator::run` calls; `run(&mut *conn)` would
    // make this future not `Send` ("`Acquire` is not general enough"). It
    // is `#[doc(hidden)]`, so sqlx is pinned exactly in Cargo.toml.
    let result = MIGRATOR.run_direct(None, &mut *conn, false).await;
    // A failed close only delays the release until the server notices.
    let _ = conn.close().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::migrate::MigrationType;

    #[test]
    fn migrator_locks_and_refuses_unknown_applied_migrations() {
        assert!(MIGRATOR.locking);
        assert!(!MIGRATOR.ignore_missing);
    }

    #[test]
    fn a_lock_wait_is_never_the_zero_that_disables_the_timeout() {
        assert_eq!(lock_timeout_setting(MIGRATE_LOCK_WAIT), "60000ms");
        assert_eq!(lock_timeout_setting(Duration::ZERO), "1ms");
        assert_eq!(lock_timeout_setting(Duration::from_micros(1)), "1ms");
    }

    /// Replaces comments, quoted strings and identifiers, and dollar-quoted
    /// bodies (such as PL/pgSQL functions) with a space, leaving SQL code.
    /// Nested block comments are not handled.
    fn code_only(sql: &str) -> String {
        let mut out = String::with_capacity(sql.len());
        let mut rest = sql;
        while let Some(c) = rest.chars().next() {
            let skip = if rest.starts_with("--") {
                rest.find('\n').unwrap_or(rest.len())
            } else if let Some(comment) = rest.strip_prefix("/*") {
                comment.find("*/").map_or(rest.len(), |i| i + 4)
            } else if c == '\'' || c == '"' {
                rest[1..].find(c).map_or(rest.len(), |i| i + 2)
            } else if let Some(tag) = dollar_tag(rest) {
                rest[tag.len()..]
                    .find(tag)
                    .map_or(rest.len(), |i| 2 * tag.len() + i)
            } else {
                0
            };
            if skip > 0 {
                out.push(' ');
                rest = &rest[skip..];
            } else {
                out.push(c);
                rest = &rest[c.len_utf8()..];
            }
        }
        out
    }

    /// The `$tag$` opening a dollar-quoted string at the start of `sql`.
    fn dollar_tag(sql: &str) -> Option<&str> {
        let end = sql.strip_prefix('$')?.find('$')? + 2;
        let tag = &sql[1..end - 1];
        let valid = tag
            .chars()
            .enumerate()
            .all(|(i, c)| c == '_' || c.is_ascii_alphabetic() || (i > 0 && c.is_ascii_digit()));
        valid.then(|| &sql[..end])
    }

    /// Top-level statements that would end or nest the transaction sqlx runs
    /// each migration in.
    fn transaction_control(sql: &str) -> Vec<String> {
        code_only(sql)
            .split(';')
            .filter_map(|statement| {
                let words: Vec<String> = statement
                    .split_whitespace()
                    .take(2)
                    .map(str::to_ascii_uppercase)
                    .collect();
                let words: Vec<&str> = words.iter().map(String::as_str).collect();
                match words.as_slice() {
                    ["BEGIN" | "COMMIT" | "ROLLBACK" | "END" | "ABORT", ..]
                    | ["SAVEPOINT" | "RELEASE", ..]
                    | ["START" | "PREPARE", "TRANSACTION"] => Some(words.join(" ")),
                    _ => None,
                }
            })
            .collect()
    }

    #[test]
    fn transaction_control_lint_finds_statements_outside_comments_and_strings() {
        let flagged = transaction_control(
            "create table t (x int);\ncommit;\n  Begin ; START transaction; End;
             -- COMMIT;\n/* ROLLBACK; */ select 'commit; abort'; select \"end\";
             create function f() returns int language plpgsql as $body$
             begin return 1; end; $body$; select $$ rollback; $$;",
        );
        assert_eq!(flagged, ["COMMIT", "BEGIN", "START TRANSACTION", "END"]);
    }

    /// Each migration must stay inside the transaction sqlx wraps it in, so
    /// a failure rolls the whole file back. This lint is a test-time rule
    /// over the embedded SQL, not a runtime guarantee: the runner itself
    /// would execute such a statement.
    #[test]
    fn migrations_contain_no_transaction_control() {
        for migration in MIGRATOR.iter() {
            let flagged = transaction_control(migration.sql.as_str());
            assert!(
                flagged.is_empty(),
                "migration {} contains {flagged:?}",
                migration.version
            );
        }
    }

    /// Like the transaction lint, a test-time rule: the runner would accept
    /// gaps, down migrations and `-- no-transaction` files. "Forward-only"
    /// here means no down migrations; it says nothing about amending an
    /// applied file, which is allowed before the first tagged release (module
    /// docs).
    #[test]
    fn migrations_are_forward_only_contiguous_and_transactional() {
        let migrations: Vec<_> = MIGRATOR.iter().collect();
        assert!(!migrations.is_empty());
        for (index, migration) in migrations.iter().enumerate() {
            let expected = i64::try_from(index).unwrap() + 1;
            assert_eq!(migration.version, expected, "versions must be 1, 2, 3, ...");
            assert_eq!(migration.migration_type, MigrationType::Simple);
            assert!(
                !migration.no_tx,
                "migration {} must be transactional",
                migration.version
            );
        }
    }
}
