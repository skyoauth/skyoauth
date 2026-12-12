//! Shared helper for the database integration tests.
//!
//! The tests need `SKYOAUTH_IT_DATABASE_URL`, a URL for a role that may
//! create databases (`CREATEDB`); each test creates and drops its own
//! database. Tests that create roles also need `CREATEROLE`, and the
//! replica-role tests `GRANT SET ON PARAMETER session_replication_role`
//! (PostgreSQL 15 or later). Seven tests need a superuser (the root
//! `README.md`'s superuser row lists them and why): one in
//! `runtime_privileges.rs`
//! (`the_runtime_role_check_refuses_members_of_a_superuser_role`) and six
//! in `start_checks.rs`, of which
//! `the_role_check_refuses_a_member_of_pg_maintain_from_postgresql_17_on`
//! returns before it asks on PostgreSQL 16 or earlier. Without one each
//! prints a notice and passes, unless `SKYOAUTH_IT_REQUIRE_SUPERUSER` is
//! set (CI sets it). Nextest and libtest capture a passing test's output,
//! so the notice shows only with nextest's `--no-capture` or
//! `--success-output` (libtest's `--nocapture` or `--show-output`). No
//! other test needs a superuser. The tests are
//! `#[ignore]`d, so runs without a database report them as ignored; run
//! them with `cargo nextest run --run-ignored all` (as the
//! `service-nextest` CI job does) or `cargo test -- --include-ignored`. An
//! ignored test that is run without the variable fails loudly instead of
//! passing vacuously.
//!
//! The runtime role (`docs/proposals/runtime-role-split.md`, R1 and
//! section 4; PR 2b of its rollout) is one per test database:
//! [`TestDb::runtime_role`] creates `<database>_runtime`, `NOLOGIN`, applies
//! the grants file (`service/src/persistence/runtime_privileges.sql`) to it
//! in the test's database with `persistence::check_runtime_role` and
//! `persistence::apply_runtime_privileges`, as `migrate` does with the
//! migrate URL set, and drops it after the database, so it never holds
//! privileges in another database of the cluster, which R8 refuses.
//! [`TestDb::runtime_pool`] connects as a fresh login role that inherits
//! it. A test asks for it after migrating. Those tests need `CREATEROLE`
//! (README.md). `tests/src/pg.rs` does the same in its copies.

use std::{
    collections::hash_map::RandomState,
    hash::BuildHasher,
    str::FromStr,
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use skyoauth_service::persistence::{self, DatabaseConfig, PgPool};
use sqlx::{AssertSqlSafe, Connection, PgConnection, postgres::PgConnectOptions};

const IT_DATABASE_URL_VAR: &str = "SKYOAUTH_IT_DATABASE_URL";

pub struct TestDb {
    admin_url: String,
    name: String,
    config: DatabaseConfig,
    /// The options of `config`: this test's database, as the role of
    /// `SKYOAUTH_IT_DATABASE_URL`.
    connect: PgConnectOptions,
    /// Roles created for this test; dropped after the database.
    roles: Vec<String>,
    /// Set by [`TestDb::drop`]; otherwise `Drop` cleans up.
    dropped: bool,
}

impl TestDb {
    /// Creates a fresh, empty database.
    ///
    /// # Panics
    ///
    /// When `SKYOAUTH_IT_DATABASE_URL` is unset or empty.
    pub async fn create() -> Self {
        let admin_url = std::env::var(IT_DATABASE_URL_VAR)
            .ok()
            .filter(|url| !url.is_empty())
            .unwrap_or_else(|| {
                panic!(
                    "{IT_DATABASE_URL_VAR} must be set to run this database test \
                     (a postgres:// URL for a role that may create databases)"
                )
            });
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let name = format!(
            "skyoauth_test_{}_{}_{nanos}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let mut admin = PgConnection::connect(&admin_url).await.unwrap();
        // The name is generated above from digits and underscores only.
        // UTF8 whatever the cluster's default encoding (inferred: the
        // multibyte tests count characters and bytes as UTF8 does). Only
        // `template0` may be copied with another encoding. The cluster's
        // locale is kept, so it must be a UTF-8 one (CI's en_US.utf8) or
        // C/POSIX.
        sqlx::raw_sql(AssertSqlSafe(format!(
            "CREATE DATABASE {name} TEMPLATE template0 ENCODING 'UTF8'"
        )))
        .execute(&mut admin)
        .await
        .unwrap_or_else(|err| {
            panic!(
                "CREATE DATABASE … ENCODING 'UTF8' failed: {err}; the \
                 cluster's locale must be a UTF-8 one or C/POSIX"
            )
        });
        let connect = PgConnectOptions::from_str(&admin_url)
            .unwrap()
            .database(&name);
        let config =
            DatabaseConfig::new(connect.clone(), None, 4, Duration::from_secs(10)).unwrap();
        Self {
            admin_url,
            name,
            config,
            connect,
            roles: Vec::new(),
            dropped: false,
        }
    }

    pub async fn pool(&self) -> PgPool {
        persistence::connect(&self.config).await.unwrap()
    }

    /// A pool for this test's database whose sessions start with
    /// `search_path` set to `search_path`.
    #[allow(dead_code, reason = "not every test binary sets a search_path")]
    pub async fn pool_with_search_path(&self, search_path: &str) -> PgPool {
        let connect = PgConnectOptions::from_str(&self.admin_url)
            .unwrap()
            .database(&self.name)
            .options([("search_path", search_path)]);
        let config = DatabaseConfig::new(connect, None, 4, Duration::from_secs(10)).unwrap();
        persistence::connect(&config).await.unwrap()
    }

    /// Creates a login role with no attributes (not a superuser, owns
    /// nothing) and returns its name and options to connect to this test's
    /// database as it. It gets only the privileges `PUBLIC` has; the test
    /// grants the rest. It is dropped with the database.
    ///
    /// # Panics
    ///
    /// When the role of `SKYOAUTH_IT_DATABASE_URL` may not create roles.
    #[allow(dead_code, reason = "not every test binary creates roles")]
    pub async fn create_login_role(&mut self) -> (String, PgConnectOptions) {
        // Roles are cluster-wide, so the name derives from the database's.
        let role = format!("{}_role{}", self.name, self.roles.len());
        let password = format!(
            "{:016x}{:016x}",
            RandomState::new().hash_one(&role),
            RandomState::new().hash_one(&self.name)
        );
        let mut admin = PgConnection::connect(&self.admin_url).await.unwrap();
        // The role name is digits and underscores, the password hex digits.
        sqlx::raw_sql(AssertSqlSafe(format!(
            "CREATE ROLE {role} LOGIN PASSWORD '{password}'"
        )))
        .execute(&mut admin)
        .await
        .unwrap_or_else(|err| {
            panic!(
                "CREATE ROLE failed: {err}; this test needs the role of \
                 {IT_DATABASE_URL_VAR} to have CREATEROLE (or be a superuser)"
            )
        });
        self.roles.push(role.clone());
        let connect = PgConnectOptions::from_str(&self.admin_url)
            .unwrap()
            .database(&self.name)
            .username(&role)
            .password(&password);
        (role, connect)
    }

    /// The options to connect to this test's database as the role of
    /// `SKYOAUTH_IT_DATABASE_URL`, for a pool of the size the test needs.
    #[allow(dead_code, reason = "not every test binary builds its own pools")]
    pub fn connect_options(&self) -> PgConnectOptions {
        self.connect.clone()
    }

    /// `SKYOAUTH_IT_DATABASE_URL` with this test's database in place of its
    /// own ([`url_with_database`]), for a subprocess such as
    /// `skyoauth-service migrate`. It carries the URL's password, if any:
    /// pass it only to a process of this test.
    ///
    /// # Panics
    ///
    /// When `SKYOAUTH_IT_DATABASE_URL` does not parse as a URL.
    #[allow(dead_code, reason = "not every test binary runs a subprocess")]
    pub fn database_url(&self) -> String {
        url_with_database(&self.admin_url, &self.name)
    }

    /// Creates a role with `attributes`, fixed SQL such as `NOLOGIN` or
    /// `NOLOGIN CREATEROLE`, and returns its name. It owns nothing and gets
    /// only what `PUBLIC` has; the test grants the rest. It is dropped with
    /// the database.
    ///
    /// # Panics
    ///
    /// When the role of `SKYOAUTH_IT_DATABASE_URL` may not create such a
    /// role.
    #[allow(dead_code, reason = "not every test binary creates roles")]
    pub async fn create_role(&mut self, attributes: &'static str) -> String {
        // Roles are cluster-wide, so the name derives from the database's.
        let role = format!("{}_role{}", self.name, self.roles.len());
        let mut admin = PgConnection::connect(&self.admin_url).await.unwrap();
        // The role name is digits and underscores; the attributes are a
        // constant of the test.
        sqlx::raw_sql(AssertSqlSafe(format!("CREATE ROLE {role} {attributes}")))
            .execute(&mut admin)
            .await
            .unwrap_or_else(|err| {
                panic!(
                    "CREATE ROLE … {attributes} failed: {err}; this test needs the \
                     role of {IT_DATABASE_URL_VAR} to have CREATEROLE (or be a superuser)"
                )
            });
        self.roles.push(role.clone());
        role
    }

    /// The name of this test's database's runtime role, `<database>_runtime`
    /// (digits and underscores, as the database's name), without creating
    /// or changing anything: [`TestDb::runtime_role`] reapplies the grants,
    /// which would repair what an assertion is meant to find.
    #[allow(dead_code, reason = "not every test binary uses the runtime role")]
    pub fn runtime_role_name(&self) -> String {
        format!("{}_runtime", self.name)
    }

    /// The runtime role of this test's database, `<database>_runtime`:
    /// created `NOLOGIN` with no other attribute on the first call and
    /// dropped after the database, with the grants file applied to it in
    /// this database on every call (the grants step converges), by
    /// `persistence::check_runtime_role` and
    /// `persistence::apply_runtime_privileges` as `migrate` applies it with
    /// the migrate URL set. It holds privileges in this database only.
    ///
    /// # Panics
    ///
    /// When the database is not fully migrated (the grants step refuses a
    /// table it does not classify, or an entry naming no table), or the
    /// role of `SKYOAUTH_IT_DATABASE_URL` may not create roles.
    #[allow(dead_code, reason = "not every test binary uses the runtime role")]
    pub async fn runtime_role(&mut self) -> String {
        let role = self.runtime_role_name();
        if !self.roles.contains(&role) {
            let mut admin = PgConnection::connect(&self.admin_url).await.unwrap();
            sqlx::raw_sql(AssertSqlSafe(format!("CREATE ROLE {role} NOLOGIN")))
                .execute(&mut admin)
                .await
                .unwrap_or_else(|err| {
                    panic!(
                        "CREATE ROLE {role} NOLOGIN failed: {err}; the runtime role needs \
                         the role of {IT_DATABASE_URL_VAR} to have CREATEROLE (or be a superuser)"
                    )
                });
            self.roles.push(role.clone());
            let _ = admin.close().await;
        }
        let owner = self.pool().await;
        persistence::check_runtime_role(&owner, &role)
            .await
            .unwrap_or_else(|err| panic!("the harness's runtime role {role}: {err}"));
        persistence::apply_runtime_privileges(&owner, &role)
            .await
            .unwrap_or_else(|err| {
                panic!(
                    "the grants step for {role} failed: {err}; the runtime role \
                     needs a fully migrated database"
                )
            });
        owner.close().await;
        role
    }

    /// Creates a login role (as [`TestDb::create_login_role`]) that is an
    /// inheriting member of [`TestDb::runtime_role`], as the server's login
    /// is (R1), and returns its name and options to connect to this test's
    /// database as it. It is dropped with the database.
    ///
    /// # Panics
    ///
    /// As [`TestDb::runtime_role`] and [`TestDb::create_login_role`].
    #[allow(dead_code, reason = "not every test binary uses the runtime role")]
    pub async fn runtime_login(&mut self) -> (String, PgConnectOptions) {
        let group = self.runtime_role().await;
        let (login, connect) = self.create_login_role().await;
        let mut admin = PgConnection::connect(&self.admin_url).await.unwrap();
        // Both names are generated: digits, hex and underscores. Without
        // WITH INHERIT, which PostgreSQL 15 lacks: the membership then
        // follows the login's INHERIT attribute, which it has by default.
        sqlx::raw_sql(AssertSqlSafe(format!("GRANT {group} TO {login}")))
            .execute(&mut admin)
            .await
            .unwrap_or_else(|err| panic!("GRANT {group} TO {login} failed: {err}"));
        let _ = admin.close().await;
        (login, connect)
    }

    /// A pool of 4 connections for this test's database as a fresh
    /// [`TestDb::runtime_login`]: the runtime role of section 4, as the
    /// server will connect. Call it after migrating.
    ///
    /// # Panics
    ///
    /// As [`TestDb::runtime_login`].
    #[allow(dead_code, reason = "not every test binary uses the runtime role")]
    pub async fn runtime_pool(&mut self) -> PgPool {
        let (_, connect) = self.runtime_login().await;
        let config = DatabaseConfig::new(connect, None, 4, Duration::from_secs(10)).unwrap();
        persistence::connect(&config).await.unwrap()
    }

    /// One statement each: `DROP DATABASE` cannot run in the implicit
    /// transaction of a multi-statement query.
    ///
    /// A role that is not a superuser needs `pg_signal_backend` for the
    /// `WITH (FORCE)`: without it, the cleanup can leave the database and
    /// roles behind if a session the cleanup role cannot signal remains
    /// connected through the five-second retry window (SQLSTATE 42501).
    /// The usual case is a failing role-based test whose login role (the
    /// member of its `<db>_runtime` group, see
    /// [`TestDb::runtime_login`]) still has a session connected. The
    /// README's `GRANT pg_signal_backend TO <role>` row lists the tests
    /// that hold such sessions.
    fn cleanup_statements(&self) -> Vec<String> {
        let database = format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.name);
        let roles = self
            .roles
            .iter()
            .map(|role| format!("DROP ROLE IF EXISTS {role}"));
        std::iter::once(database).chain(roles).collect()
    }

    pub async fn drop(mut self, pools: impl IntoIterator<Item = PgPool>) {
        for pool in pools {
            pool.close().await;
        }
        let mut admin = PgConnection::connect(&self.admin_url).await.unwrap();
        for statement in self.cleanup_statements() {
            execute_cleanup(&mut admin, statement).await.unwrap();
        }
        self.dropped = true;
    }
}

/// `admin_url` naming `database` instead of its own database: the path set
/// to `/{database}`, and every `dbname` query pair removed, because sqlx
/// lets a `dbname` pair override the path (the last one wins). A pair is
/// matched as sqlx matches it, on its decoded key and case-sensitively: an
/// encoded `db%6Eame` is removed, a `DBNAME`, which sqlx ignores, is kept.
/// The other pairs are kept as written, in their order.
///
/// # Panics
///
/// When `admin_url` does not parse as a URL.
#[allow(dead_code, reason = "not every test binary runs a subprocess")]
pub fn url_with_database(admin_url: &str, database: &str) -> String {
    let mut url = url::Url::parse(admin_url)
        .unwrap_or_else(|err| panic!("{IT_DATABASE_URL_VAR} is not a URL: {err}"));
    url.set_path(&format!("/{database}"));
    if let Some(query) = url.query() {
        // Split as `form_urlencoded::parse`, which sqlx uses, splits.
        let kept = query
            .split('&')
            .filter(|pair| {
                !url::form_urlencoded::parse(pair.as_bytes()).any(|(key, _)| key == "dbname")
            })
            .collect::<Vec<_>>()
            .join("&");
        url.set_query((!kept.is_empty()).then_some(kept.as_str()));
    }
    url.into()
}

/// How long a `DROP DATABASE … WITH (FORCE)` that PostgreSQL refuses with
/// SQLSTATE 42501 is retried, and how often: the bounds of the scenario
/// harness's `drop_database` (`tests/src/pg.rs`). The refusal comes while
/// the dropping role may not terminate a backend of another role still
/// connected to the database, such as an autovacuum worker, which exits by
/// itself; a backend that stays still fails the drop at the deadline.
const DROP_DEADLINE: Duration = Duration::from_secs(5);
const DROP_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Runs one cleanup statement, retrying a `DROP DATABASE` while it fails
/// with SQLSTATE 42501 until [`DROP_DEADLINE`] (the last retry runs at the
/// deadline). Any other error, and every error of another statement, is
/// returned at once.
async fn execute_cleanup(admin: &mut PgConnection, statement: String) -> sqlx::Result<()> {
    let deadline = if statement.starts_with("DROP DATABASE ") {
        DROP_DEADLINE
    } else {
        Duration::ZERO
    };
    let start = Instant::now();
    loop {
        let error = match sqlx::raw_sql(AssertSqlSafe(statement.clone()))
            .execute(&mut *admin)
            .await
        {
            Ok(_) => return Ok(()),
            Err(error) => error,
        };
        let elapsed = start.elapsed();
        let denied = error
            .as_database_error()
            .and_then(|error| error.code())
            .is_some_and(|code| code == "42501");
        if !denied || elapsed >= deadline {
            return Err(error);
        }
        tokio::time::sleep(DROP_POLL_INTERVAL.min(deadline - elapsed)).await;
    }
}

/// A test that panics before [`TestDb::drop`] would leave its database and
/// roles behind; this removes them on a separate thread with its own
/// runtime, since the test's runtime may be unwinding. Errors are ignored:
/// the test has already failed.
impl Drop for TestDb {
    fn drop(&mut self) {
        if self.dropped {
            return;
        }
        let admin_url = self.admin_url.clone();
        let statements = self.cleanup_statements();
        let cleanup = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()?;
            runtime.block_on(async {
                let mut admin = PgConnection::connect(&admin_url).await.ok()?;
                for statement in statements {
                    let _ = execute_cleanup(&mut admin, statement).await;
                }
                Some(())
            })
        });
        let _ = cleanup.join();
    }
}
