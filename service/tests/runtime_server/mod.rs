//! Helpers for the tests that start the server binary against a database
//! (`serve_start.rs`, `shutdown.rs`). The server runs R8's start checks on
//! `SKYOAUTH_DATABASE_URL` before it binds (`persistence::connect_runtime`),
//! so these tests give it a migrated database and a login of the runtime
//! role, as a deployment does: `migrate` with the migrate URL grants the
//! runtime group role its privileges, and the login is an inheriting member
//! of it.
//!
//! Needs `SKYOAUTH_IT_DATABASE_URL` with `CREATEROLE` (see
//! `common/mod.rs`).

use std::{
    collections::hash_map::RandomState,
    hash::BuildHasher,
    io::{BufRead, BufReader},
    process::{Child, Command, ExitStatus, Output, Stdio},
};

use skyoauth_service::persistence::PgPool;
use sqlx::AssertSqlSafe;

use crate::common::TestDb;

/// The server binary with none of the database variables of the test
/// environment, on an ephemeral port, logging at INFO without colour.
/// `url`, when given, is its `SKYOAUTH_DATABASE_URL`.
pub fn server_command(url: Option<&str>) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_skyoauth-service"));
    command
        .env_remove("SKYOAUTH_DATABASE_URL")
        .env_remove("SKYOAUTH_DATABASE_MIGRATE_URL")
        .env_remove("SKYOAUTH_DATABASE_RUNTIME_ROLE")
        // As in `cli.rs`: the child dials the URL's own host.
        .env_remove("PGHOSTADDR")
        .env("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "30")
        .env("SKYOAUTH_ADDR", "127.0.0.1:0")
        .env("RUST_LOG", "info")
        .env("NO_COLOR", "1");
    if let Some(url) = url {
        command.env("SKYOAUTH_DATABASE_URL", url);
    }
    command
}

/// A spawned server, killed when dropped while still running, so a test
/// that fails does not leave it serving.
pub struct Server(Child);

impl Server {
    pub fn id(&self) -> u32 {
        self.0.id()
    }

    pub fn wait(&mut self) -> std::io::Result<ExitStatus> {
        self.0.wait()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// Spawns `command` with its stdout piped and reads its log lines up to and
/// including the `listening` line. Returns the server, still running, and
/// the lines read.
///
/// # Panics
///
/// When the server exits before it logs `listening`.
pub fn spawn_until_listening(mut command: Command) -> (Server, String) {
    let mut server = Server(command.stdout(Stdio::piped()).spawn().unwrap());
    let mut stdout = BufReader::new(server.0.stdout.take().unwrap());
    let mut lines = String::new();
    while !lines.contains("listening") {
        let read = stdout.read_line(&mut lines);
        if !matches!(read, Ok(n) if n > 0) {
            panic!("the server exited early: {lines}");
        }
    }
    (server, lines)
}

pub fn all_output(output: &Output) -> String {
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    text
}

/// Runs `sql`, fixed test SQL with role names spliced in, on `pool`.
pub async fn run(pool: &PgPool, sql: &str) {
    sqlx::raw_sql(AssertSqlSafe(sql.to_string()))
        .execute(pool)
        .await
        .unwrap_or_else(|err| panic!("{sql}: {err}"));
}

/// Creates a login role with a password, dropped with the database, and
/// returns its name, its password and a URL for this test's database as it.
/// It holds what `PUBLIC` has and nothing else.
pub async fn create_login(db: &mut TestDb, pool: &PgPool) -> (String, String, String) {
    let role = db.create_role("LOGIN").await;
    let password = format!(
        "{:016x}{:016x}",
        RandomState::new().hash_one(&role),
        RandomState::new().hash_one(db.database_url())
    );
    // The role name is digits and underscores, the password hex digits.
    run(pool, &format!("ALTER ROLE {role} PASSWORD '{password}'")).await;
    let mut url = url::Url::parse(&db.database_url()).unwrap();
    url.set_username(&role).unwrap();
    url.set_password(Some(&password)).unwrap();
    (role, password, url.into())
}

/// `skyoauth-service migrate` on this test's database with the migrate URL
/// (the role of `SKYOAUTH_IT_DATABASE_URL`, the owner) and the runtime
/// group role `runtime_role`.
pub fn migrate_with_runtime_role(db: &TestDb, runtime_role: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_skyoauth-service"))
        .arg("migrate")
        .env_remove("SKYOAUTH_DATABASE_URL")
        .env_remove("PGHOSTADDR")
        .env("SKYOAUTH_DATABASE_MIGRATE_URL", db.database_url())
        .env("SKYOAUTH_DATABASE_RUNTIME_ROLE", runtime_role)
        .env("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "30")
        .env("NO_COLOR", "1")
        .env("RUST_LOG", "info")
        .output()
        .unwrap()
}

/// A deployment's database: a fresh database migrated by `migrate` with a
/// runtime group role of its own, and an inheriting login member of it.
pub struct RuntimeDb {
    pub db: TestDb,
    /// A pool of the role of `SKYOAUTH_IT_DATABASE_URL` (the owner).
    pub pool: PgPool,
    /// The login, and the server's `SKYOAUTH_DATABASE_URL` for it.
    #[allow(dead_code, reason = "not every test binary reads the login's name")]
    pub login: String,
    pub url: String,
}

impl RuntimeDb {
    /// The login is an inheriting member of the runtime group role.
    pub async fn create() -> Self {
        Self::create_with(|runtime_role, login| format!("GRANT {runtime_role} TO {login}")).await
    }

    /// As [`RuntimeDb::create`], with the login made a member of the
    /// runtime group role by the SQL `membership` returns for the names of
    /// the runtime role and the login.
    pub async fn create_with(membership: impl Fn(&str, &str) -> String) -> Self {
        let mut db = TestDb::create().await;
        let pool = db.pool().await;
        let runtime_role = db.create_role("NOLOGIN").await;
        let output = migrate_with_runtime_role(&db, &runtime_role);
        assert!(output.status.success(), "{}", all_output(&output));
        let (login, _, url) = create_login(&mut db, &pool).await;
        run(&pool, &membership(&runtime_role, &login)).await;
        Self {
            db,
            pool,
            login,
            url,
        }
    }

    pub async fn drop(self) {
        self.db.drop([self.pool]).await;
    }
}
