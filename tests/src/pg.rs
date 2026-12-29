//! PostgreSQL isolation for the `pg` target (conformance layout §1.1: a
//! template database per test).
//!
//! The tests need `SKYOAUTH_IT_DATABASE_URL`, a URL for a role that may
//! create databases (`CREATEDB`) and, for the tests that create roles, roles
//! (`CREATEROLE`): those that call [`TestDb::create_login_role`] (A24, A25
//! and the harness's teardown and runtime role tests),
//! [`TestDb::runtime_role`] or [`TestDb::runtime_pool`] (the harness's
//! runtime role tests, the A48 tests that run the startup policy mirror
//! as the runtime role, `security::a48_grants_tls` and `demo::m1a_1`,
//! `demo::m1a_2`, `demo::m1a_4` and `demo::m1a_6`). Without `CREATEROLE` such a test panics at its
//! first `CREATE ROLE` with a message that names the missing attribute; the
//! other tests need none. CI connects as a superuser (the `POSTGRES_USER`
//! of the PostgreSQL image). A role that is not one also needs membership in
//! `pg_signal_backend` (`GRANT pg_signal_backend TO <role>`): the harness
//! drops databases with `DROP DATABASE … WITH (FORCE)`, which terminates the
//! backends still connected to them, and without that membership PostgreSQL
//! refuses (SQLSTATE 42501, "permission denied to terminate process") while
//! a backend of another role is among them, such as an autovacuum worker or
//! a session of a login role of [`TestDb::create_login_role`].
//! [`drop_database`] retries that refusal until [`DROP_DEADLINE`], so a
//! backend that exits by itself (autovacuum on a small database) does not
//! fail the test, but one that stays fails it. The pools of [`TestDb::pool`]
//! and [`TestDb::pool_with_max_connections`], the replicas' included,
//! connect as that role, so a test may terminate their backends
//! ([`crate::rep::terminate`]) without `pg_signal_backend`. Without the
//! variable [`TestDb::create`] panics: a scenario test never passes
//! vacuously (layout §1.2, "Loud failure"), and scenario tests are never
//! `#[ignore]`d.
//!
//! Two tests of this package set `session_replication_role`
//! (`security::a53`, `a53_neg_the_database_refuses_to_store_an_active_record`,
//! and `security::a53_migration`,
//! `a53_pos_dormant_record_unchanged_across_a_forward_migration`), so a role
//! that is not a superuser needs `GRANT SET ON PARAMETER
//! session_replication_role TO <role>`, as the replica-role tests of
//! `service/tests` do; without it they fail with SQLSTATE 42501
//! (README.md).
//!
//! Timing. Retrying a refused `DROP DATABASE` has no event to wait on, so
//! [`drop_database`] polls every [`DROP_POLL_INTERVAL`] until
//! [`DROP_DEADLINE`], like [`crate::rep::wait_until_blocked`]: a bounded
//! wait on an observed condition (the statement succeeding), never a fixed
//! sleep that stands in for one, and the only other exception to the
//! no-sleep rule (layout §4).
//!
//! Every migration of `skyoauth-service` is applied once to a template
//! database, and each test gets a fresh copy of it (`CREATE DATABASE …
//! TEMPLATE …`), which is faster than migrating an empty database per test.
//! The template is named after a digest of the embedded migrations and a
//! digest of the connecting role (`current_user`): a role without
//! superuser may copy only a database it owns, so each role builds and
//! copies its own template. The template is built under a temporary name
//! and renamed when complete, so a crash mid-build never leaves a
//! half-migrated template behind. It stays in the cluster for later runs
//! with the same migrations and role; a changed migration set, another
//! role or another Rust release (which may change the digest) builds a new
//! one, and the old ones accumulate until dropped by hand
//! (`DROP DATABASE skyoauth_scn_tpl_…`). Concurrent test processes (nextest
//! runs each test in its own process) serialize the build and the copies on
//! a session-level advisory lock, because a database cannot be copied while
//! another session is connected to it.
//!
//! The runtime role (`docs/proposals/runtime-role-split.md`, R1 and
//! section 4; PR 2b of its rollout) is one per test database, not one
//! shared by the cluster: [`TestDb::runtime_role`] creates
//! `<database>_runtime`, `NOLOGIN`, in the test's copy, applies the grants
//! file (`service/src/persistence/runtime_privileges.sql`) to it there with
//! `persistence::check_runtime_role` and
//! `persistence::apply_runtime_privileges`, as `migrate` does with the
//! migrate URL set, and drops it after the database. The template holds no
//! runtime grants, so its copies, their sibling databases and a rebuilt
//! template hold no privileges of another database's runtime role, which
//! R8 refuses (a role that holds privileges in another database of the
//! cluster). [`TestDb::runtime_pool`] connects as a fresh login role that
//! inherits it, as the server's login will.
//!
//! Duplication: the per-test database, its cleanup on drop and the UTF8
//! encoding rule (and [`TestDb::create_login_role`] and the runtime role)
//! are adapted from
//! `service/tests/common/mod.rs`, which is a
//! test module of the service package and cannot be imported from here.
//! Keep the two in step until a shared test-support crate is justified.

use std::{
    collections::hash_map::RandomState,
    fmt,
    hash::{BuildHasher, DefaultHasher, Hash, Hasher},
    str::FromStr,
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use skyoauth_service::persistence::{self, DatabaseConfig, MIGRATOR, PgPool};
use sqlx::{AssertSqlSafe, Connection, PgConnection, postgres::PgConnectOptions};
use tokio::time::Instant;
use url::Url;

/// The variable that names the PostgreSQL server of the `pg` environment.
pub const IT_DATABASE_URL_VAR: &str = "SKYOAUTH_IT_DATABASE_URL";

/// How long [`drop_database`] retries a `DROP DATABASE … WITH (FORCE)`
/// that PostgreSQL refuses with SQLSTATE 42501 before it gives up: long
/// enough for an autovacuum worker on a test database to finish.
pub const DROP_DEADLINE: Duration = Duration::from_secs(5);

/// How often [`drop_database`] retries.
pub const DROP_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// SQLSTATE `insufficient_privilege`, which `DROP DATABASE … WITH (FORCE)`
/// returns when it may not terminate a backend connected to the database.
pub const INSUFFICIENT_PRIVILEGE: &str = "42501";

/// The advisory lock key that serializes template builds and copies across
/// test processes (an arbitrary constant; "skyoauth" in ASCII, truncated).
const TEMPLATE_LOCK_KEY: i64 = 0x736b_796f_6175_7468;

/// `admin_url` naming `database` and authenticating as `login` with
/// `password`, for a server binary run against a test's own database. sqlx
/// applies a `dbname`, `user` or `password` query pair after the path and
/// the user information, so every such pair is removed, matched as sqlx
/// matches it (on its decoded key, case-sensitively); the other pairs are
/// kept as written, in their order. The login goes in the user information,
/// or, for a URL without a host (`postgres:///db?host=/socket/dir`), which
/// cannot carry any, in `user` and `password` pairs appended to the query.
/// The service's `url_with_database` and `url_with_login` test helpers do
/// the same, each for its half.
///
/// # Panics
///
/// When `admin_url` does not parse as a URL.
pub fn login_url(admin_url: &str, database: &str, login: &str, password: &str) -> String {
    let mut url = Url::parse(admin_url)
        .unwrap_or_else(|err| panic!("{IT_DATABASE_URL_VAR} is not a URL: {err}"));
    url.set_path(&format!("/{database}"));
    if let Some(query) = url.query() {
        // Split as `form_urlencoded::parse`, which sqlx uses, splits.
        let kept = query
            .split('&')
            .filter(|pair| {
                !url::form_urlencoded::parse(pair.as_bytes())
                    .any(|(key, _)| matches!(&*key, "dbname" | "user" | "password"))
            })
            .collect::<Vec<_>>()
            .join("&");
        url.set_query((!kept.is_empty()).then_some(kept.as_str()));
    }
    if url.set_username(login).is_ok() {
        url.set_password(Some(password))
            .expect("a URL that takes a username takes a password");
    } else {
        url.query_pairs_mut()
            .append_pair("user", login)
            .append_pair("password", password);
    }
    url.into()
}

/// A fresh database, copied from the migrated template, for one test.
pub struct TestDb {
    admin_url: String,
    name: String,
    /// The template this database was copied from ([`TestDb::template`]).
    template: String,
    config: DatabaseConfig,
    /// Roles created for this test, its logins and its runtime role;
    /// dropped after the database.
    roles: Vec<String>,
    /// Set by [`TestDb::drop`]; otherwise `Drop` cleans up.
    dropped: bool,
}

impl TestDb {
    /// A fresh database with no migration applied, UTF8 as the template's,
    /// for a test that migrates it itself. [`TestDb::template`] is
    /// `template0`.
    ///
    /// # Panics
    ///
    /// As [`TestDb::create`].
    pub async fn create_unmigrated() -> Self {
        let (admin_url, name) = new_database();
        let mut admin = PgConnection::connect(&admin_url).await.unwrap();
        execute(
            &mut admin,
            format!("CREATE DATABASE {name} TEMPLATE template0 ENCODING 'UTF8'"),
        )
        .await;
        let _ = admin.close().await;
        Self {
            config: config_for(&admin_url, &name, 4),
            admin_url,
            name,
            template: "template0".into(),
            roles: Vec::new(),
            dropped: false,
        }
    }

    /// Creates a database with every migration applied.
    ///
    /// # Panics
    ///
    /// When `SKYOAUTH_IT_DATABASE_URL` is unset or empty, or the server
    /// refuses the template build or the copy.
    pub async fn create() -> Self {
        let (admin_url, name) = new_database();
        let mut admin = PgConnection::connect(&admin_url).await.unwrap();
        let role: String = sqlx::query_scalar("SELECT current_user::text")
            .fetch_one(&mut admin)
            .await
            .unwrap();
        let template = template_name(&role);
        execute(
            &mut admin,
            format!("SELECT pg_advisory_lock({TEMPLATE_LOCK_KEY})"),
        )
        .await;
        ensure_template(&mut admin, &admin_url, &template).await;
        execute(
            &mut admin,
            format!("CREATE DATABASE {name} TEMPLATE {template}"),
        )
        .await;
        execute(
            &mut admin,
            format!("SELECT pg_advisory_unlock({TEMPLATE_LOCK_KEY})"),
        )
        .await;
        let _ = admin.close().await;
        Self {
            config: config_for(&admin_url, &name, 4),
            admin_url,
            name,
            template,
            roles: Vec::new(),
            dropped: false,
        }
    }

    /// The name of the template database this test's database was copied
    /// from, `skyoauth_scn_tpl_<migrations>_<role>`: the template of the
    /// embedded migrations and the role of `SKYOAUTH_IT_DATABASE_URL`. The
    /// cluster may retain others (other roles, other migration sets); this
    /// is the one this test uses. Reads nothing and changes nothing.
    pub fn template(&self) -> &str {
        &self.template
    }

    /// The name of this database's runtime role, `<database>_runtime`
    /// (digits and underscores, as the database's name), without creating
    /// or changing anything: [`TestDb::runtime_role`] reapplies the grants.
    pub fn runtime_role_name(&self) -> String {
        format!("{}_runtime", self.name)
    }

    /// The runtime role of this test's database, `<database>_runtime`:
    /// created `NOLOGIN` with no other attribute on the first call and
    /// dropped after the database, with the grants file applied to it in
    /// this database on every call (the grants step converges), by
    /// `persistence::check_runtime_role` and
    /// `persistence::apply_runtime_privileges` as `migrate` applies it. It
    /// holds privileges in this database only.
    ///
    /// # Panics
    ///
    /// When the role of `SKYOAUTH_IT_DATABASE_URL` may not create roles
    /// (`CREATEROLE`), or the check or the grants step fails.
    pub async fn runtime_role(&mut self) -> String {
        let role = self.runtime_role_name();
        if !self.roles.contains(&role) {
            let mut admin = PgConnection::connect(&self.admin_url).await.unwrap();
            create_role(&mut admin, &role, format!("CREATE ROLE {role} NOLOGIN")).await;
            self.roles.push(role.clone());
            let _ = admin.close().await;
        }
        let pool = self.pool().await;
        if let Err(err) = persistence::check_runtime_role(&pool, &role).await {
            panic!("the harness's runtime role {role}: {err}");
        }
        if let Err(err) = persistence::apply_runtime_privileges(&pool, &role).await {
            panic!("the grants step for {role} failed: {err}");
        }
        pool.close().await;
        role
    }

    /// Creates a login role with no attributes that is an inheriting member
    /// of [`TestDb::runtime_role`], as the server's login will be (R1), and
    /// returns its name and a pool of `max_connections` connecting as it:
    /// the runtime role of section 4. Both are dropped after the database.
    ///
    /// # Panics
    ///
    /// As [`TestDb::runtime_role`] and [`TestDb::create_login_role`].
    pub async fn runtime_pool(&mut self, max_connections: u32) -> (String, PgPool) {
        let group = self.runtime_role().await;
        // Without WITH INHERIT, which PostgreSQL 15 lacks: the membership
        // follows the login's INHERIT attribute, which it has by default.
        self.create_login_role(&[group.as_str()], max_connections)
            .await
    }

    /// The `postgres://` URL of this database for a new login of the
    /// runtime role ([`TestDb::runtime_pool`]), for a test that gives the
    /// server binary its `SKYOAUTH_DATABASE_URL`. The login is dropped
    /// after the database.
    ///
    /// # Panics
    ///
    /// As [`TestDb::runtime_pool`], and when
    /// `SKYOAUTH_IT_DATABASE_URL` is not a URL.
    pub async fn runtime_login_url(&mut self) -> String {
        let (login, pool) = self.runtime_pool(1).await;
        // Hex digits only; the pool's own password is not readable.
        let password = format!("{:016x}", RandomState::new().hash_one(&login));
        sqlx::raw_sql(AssertSqlSafe(format!(
            "ALTER ROLE {login} PASSWORD '{password}'"
        )))
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;
        login_url(&self.admin_url, &self.name, &login, &password)
    }

    /// A new pool for this test's database.
    pub async fn pool(&self) -> PgPool {
        persistence::connect(&self.config).await.unwrap()
    }

    /// A new pool for this test's database with at most `max_connections`
    /// connections (1 to 100); [`TestDb::pool`] has 4. The replica harness
    /// ([`crate::rep`]) gives each replica a pool of 1.
    pub async fn pool_with_max_connections(&self, max_connections: u32) -> PgPool {
        let config = config_for(&self.admin_url, &self.name, max_connections);
        persistence::connect(&config).await.unwrap()
    }

    /// Creates a login role with no attributes (not a superuser, owns
    /// nothing), runs `GRANT {grant} TO {role}` in this test's database for
    /// each of `grants` (test-written SQL such as `"SELECT, UPDATE ON
    /// consumed_assertion"`, never input), and returns the role's name and
    /// a pool of `max_connections` connecting as it. Beyond `grants` it has
    /// only the privileges of `PUBLIC`. It is dropped after the database.
    ///
    /// # Panics
    ///
    /// When the role of `SKYOAUTH_IT_DATABASE_URL` may not create roles
    /// (`CREATEROLE`) or grant these privileges.
    pub async fn create_login_role(
        &mut self,
        grants: &[&str],
        max_connections: u32,
    ) -> (String, PgPool) {
        // Roles are cluster-wide, so the name derives from the database's:
        // digits and underscores; the password is hex digits.
        let role = format!("{}_role{}", self.name, self.roles.len());
        let password = format!("{:016x}", RandomState::new().hash_one(&role));
        let connect = PgConnectOptions::from_str(&self.admin_url)
            .unwrap()
            .database(&self.name);
        let mut admin = PgConnection::connect_with(&connect).await.unwrap();
        let create = format!("CREATE ROLE {role} LOGIN PASSWORD '{password}'");
        create_role(&mut admin, &role, create).await;
        self.roles.push(role.clone());
        for grant in grants {
            execute(&mut admin, format!("GRANT {grant} TO {role}")).await;
        }
        let _ = admin.close().await;
        let connect = connect.username(&role).password(&password);
        let config = DatabaseConfig::new(connect, None, max_connections, Duration::from_secs(10));
        (role, persistence::connect(&config.unwrap()).await.unwrap())
    }

    /// Closes `pools` and drops the database ([`drop_database`]), then the
    /// login roles.
    ///
    /// # Panics
    ///
    /// When the database or a role cannot be dropped.
    pub async fn drop(mut self, pools: impl IntoIterator<Item = PgPool>) {
        for pool in pools {
            pool.close().await;
        }
        let mut admin = PgConnection::connect(&self.admin_url).await.unwrap();
        if let Err(err) = drop_database(&mut admin, &self.name).await {
            panic!("{err}");
        }
        for statement in self.role_cleanup_statements() {
            execute(&mut admin, statement).await;
        }
        self.dropped = true;
    }

    /// One statement per role, run after the database is dropped: a role
    /// with privileges in a database cannot be dropped before it.
    fn role_cleanup_statements(&self) -> Vec<String> {
        (self.roles.iter())
            .map(|role| format!("DROP ROLE IF EXISTS {role}"))
            .collect()
    }
}

/// A test that panics before [`TestDb::drop`] would leave its database and
/// roles behind; this removes them on a separate thread with its own runtime, since
/// the test's runtime may be unwinding. Errors are ignored: the test has
/// already failed.
impl Drop for TestDb {
    fn drop(&mut self) {
        if self.dropped {
            return;
        }
        let admin_url = self.admin_url.clone();
        let name = self.name.clone();
        let statements = self.role_cleanup_statements();
        let cleanup = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()?;
            runtime.block_on(async {
                let mut admin = PgConnection::connect(&admin_url).await.ok()?;
                let _ = drop_database(&mut admin, &name).await;
                for statement in statements {
                    let _ = sqlx::raw_sql(AssertSqlSafe(statement))
                        .execute(&mut admin)
                        .await;
                }
                Some(())
            })
        });
        let _ = cleanup.join();
    }
}

/// The admin URL and the name of a new database of one test.
fn new_database() -> (String, String) {
    let admin_url = std::env::var(IT_DATABASE_URL_VAR)
        .ok()
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| {
            panic!(
                "{IT_DATABASE_URL_VAR} must be set to run the `pg` scenario tests \
                 (a postgres:// URL for a role with CREATEDB, and CREATEROLE for the tests that create roles)"
            )
        });
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    // Digits and underscores only, so it needs no quoting below.
    let name = format!(
        "skyoauth_scn_{}_{}_{nanos}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    (admin_url, name)
}

/// The template's name for `role`: `skyoauth_scn_tpl_<migrations>_<role>`,
/// two hex digests. The first covers every embedded migration's version and
/// checksum, so a changed or added migration gets a new template; the
/// second covers the role name, so the name stays a plain identifier (lower
/// hex and underscores, 42 bytes, well under PostgreSQL's 63-byte limit
/// even with the `_b<pid>` build suffix) whatever characters the role name
/// holds. The digests only have to agree between the processes of one
/// build.
fn template_name(role: &str) -> String {
    let mut migrations = DefaultHasher::new();
    for migration in MIGRATOR.iter() {
        migration.version.hash(&mut migrations);
        migration.checksum.hash(&mut migrations);
    }
    let mut owner = DefaultHasher::new();
    role.hash(&mut owner);
    format!(
        "skyoauth_scn_tpl_{:016x}_{:08x}",
        migrations.finish(),
        owner.finish() & 0xffff_ffff
    )
}

/// Builds the template unless it exists. The caller holds the advisory lock.
async fn ensure_template(admin: &mut PgConnection, admin_url: &str, template: &str) {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM pg_database WHERE datname = $1)")
            .bind(template)
            .fetch_one(&mut *admin)
            .await
            .unwrap();
    if exists {
        return;
    }
    // Leftovers of a build that crashed; no one else builds while we hold
    // the lock.
    let stale: Vec<String> =
        sqlx::query_scalar("SELECT datname::text FROM pg_database WHERE starts_with(datname, $1)")
            .bind(format!("{template}_b"))
            .fetch_all(&mut *admin)
            .await
            .unwrap();
    for name in stale {
        if let Err(err) = drop_database(admin, &name).await {
            panic!("{err}");
        }
    }
    let building = format!("{template}_b{}", std::process::id());
    // UTF8 whatever the cluster's default encoding, as in
    // service/tests/common/mod.rs; only `template0` may be copied with
    // another encoding, so the cluster's locale must be UTF-8 or C/POSIX.
    execute(
        admin,
        format!("CREATE DATABASE {building} TEMPLATE template0 ENCODING 'UTF8'"),
    )
    .await;
    let pool = persistence::connect(&config_for(admin_url, &building, 4))
        .await
        .unwrap();
    persistence::migrate(&pool).await.unwrap();
    pool.close().await;
    execute(
        admin,
        format!("ALTER DATABASE {building} RENAME TO {template}"),
    )
    .await;
}

fn config_for(admin_url: &str, database: &str, max_connections: u32) -> DatabaseConfig {
    let connect = PgConnectOptions::from_str(admin_url)
        .unwrap()
        .database(database);
    DatabaseConfig::new(connect, None, max_connections, Duration::from_secs(10)).unwrap()
}

/// Drops `database` with `DROP DATABASE IF EXISTS … WITH (FORCE)` through
/// `conn`, retrying while PostgreSQL refuses with SQLSTATE 42501
/// ([`retry_drop`] with [`DROP_DEADLINE`] and [`DROP_POLL_INTERVAL`]).
/// `database` is a generated name (digits, hex and underscores), never
/// input. Returns the number of attempts.
///
/// # Errors
///
/// Any other error at once, and SQLSTATE 42501 still at the deadline
/// ([`DropError`], which names the database).
pub async fn drop_database(conn: &mut PgConnection, database: &str) -> Result<u32, DropError> {
    retry_drop(database, DROP_DEADLINE, DROP_POLL_INTERVAL, async || {
        drop_database_once(&mut *conn, database).await
    })
    .await
}

/// One `DROP DATABASE IF EXISTS {database} WITH (FORCE)`, not retried.
/// `database` is as for [`drop_database`].
///
/// # Errors
///
/// What PostgreSQL returns.
pub async fn drop_database_once(conn: &mut PgConnection, database: &str) -> sqlx::Result<()> {
    let statement = format!("DROP DATABASE IF EXISTS {database} WITH (FORCE)");
    sqlx::raw_sql(AssertSqlSafe(statement))
        .execute(conn)
        .await
        .map(|_| ())
}

/// Runs `attempt`, the drop of `database`, until it succeeds, retrying
/// every `interval` while it fails with SQLSTATE 42501
/// ([`is_insufficient_privilege`]) and `deadline` has not passed since the
/// first attempt; the last retry runs at the deadline. Returns the number
/// of attempts. [`drop_database`] is this with the harness's bounds; the
/// parameters are for testing the retry itself.
///
/// # Errors
///
/// The first error that is not SQLSTATE 42501, at once; or the last 42501
/// error when it still fails at the deadline.
pub async fn retry_drop(
    database: &str,
    deadline: Duration,
    interval: Duration,
    mut attempt: impl AsyncFnMut() -> sqlx::Result<()>,
) -> Result<u32, DropError> {
    let start = Instant::now();
    let mut attempts = 0;
    loop {
        attempts += 1;
        let error = match attempt().await {
            Ok(()) => return Ok(attempts),
            Err(error) => error,
        };
        let elapsed = start.elapsed();
        let denied = is_insufficient_privilege(&error);
        if !denied || elapsed >= deadline {
            return Err(DropError {
                database: database.to_owned(),
                attempts,
                deadline: denied.then_some(deadline),
                error,
            });
        }
        tokio::time::sleep(interval.min(deadline - elapsed)).await;
    }
}

/// Whether `error` is PostgreSQL's SQLSTATE 42501 (`insufficient_privilege`).
pub fn is_insufficient_privilege(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(|db| db.code())
        .is_some_and(|code| code == INSUFFICIENT_PRIVILEGE)
}

/// A failed [`retry_drop`].
#[derive(Debug)]
pub struct DropError {
    /// The database that was not dropped.
    pub database: String,
    /// How many times the drop was tried.
    pub attempts: u32,
    /// The deadline, when the drop still failed with SQLSTATE 42501 at it;
    /// `None` when it failed with another error, which is never retried.
    pub deadline: Option<Duration>,
    /// The last error.
    pub error: sqlx::Error,
}

impl fmt::Display for DropError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            database,
            attempts,
            deadline,
            error,
        } = self;
        write!(f, "DROP DATABASE {database} WITH (FORCE) failed")?;
        if let Some(deadline) = deadline {
            write!(
                f,
                " with SQLSTATE {INSUFFICIENT_PRIVILEGE} for {deadline:?} ({attempts} attempts; \
                 a role that is not a superuser needs `GRANT pg_signal_backend TO <role>`)"
            )?;
        }
        write!(f, ": {error}")
    }
}

impl std::error::Error for DropError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// Runs `statement`, a `CREATE ROLE` of `role`; when it fails (the statement
/// is not printed: it may carry the role's password), says what the harness
/// needs.
async fn create_role(conn: &mut PgConnection, role: &str, statement: String) {
    if let Err(err) = sqlx::raw_sql(AssertSqlSafe(statement))
        .execute(&mut *conn)
        .await
    {
        panic!(
            "CREATE ROLE {role} failed: {err}; the tests that create roles need the role of \
             {IT_DATABASE_URL_VAR} to have CREATEROLE (or be a superuser)"
        );
    }
}

/// Runs one statement built from generated names only (digits, hex and
/// underscores) or test-written SQL ([`TestDb::create_login_role`]), never
/// from input.
async fn execute(conn: &mut PgConnection, statement: String) {
    if let Err(err) = sqlx::raw_sql(AssertSqlSafe(statement.clone()))
        .execute(&mut *conn)
        .await
    {
        panic!("{statement}: {err}");
    }
}
