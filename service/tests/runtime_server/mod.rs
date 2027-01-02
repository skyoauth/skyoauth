//! Helpers for the tests that start the server binary against a database
//! (`serve_start.rs`, `shutdown.rs`). The server runs R8's start checks on
//! `SKYOAUTH_DATABASE_URL` before it binds (`persistence::connect_runtime`),
//! so these tests give it a migrated database and a login of the runtime
//! role, as a deployment does: the runtime group role holds the grants
//! file's privileges (`TestDb::runtime_role`, the steps `migrate` runs with
//! the migrate URL), and the login is a member of it
//! (`TestDb::runtime_login`).
//!
//! Needs `SKYOAUTH_IT_DATABASE_URL` with `CREATEROLE` (see
//! `common/mod.rs`).
//!
//! The server also serves its deployment-local socket, at
//! `SKYOAUTH_LOCAL_SOCKET`, and refuses to start when it cannot bind it
//! (`docs/proposals/local-socket-binding.md`, section 3). A runner has no
//! `/run/skyoauth`, the default's directory, so [`server_command`] gives
//! each server a socket of its own in a private directory of the test
//! process ([`socket_dir`]).

use std::{
    collections::hash_map::RandomState,
    fs,
    hash::BuildHasher,
    io::{BufRead, BufReader, Read},
    os::unix::fs::{DirBuilderExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Output, Stdio},
    sync::{
        OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use skyoauth_service::persistence::{self, PgPool};
use sqlx::AssertSqlSafe;

use crate::common::TestDb;

/// The prefix of the name of [`socket_dir`], followed by the process ID.
const SOCKET_DIR_PREFIX: &str = "skyoauth-serve-";

/// The directory of this test process for its servers' sockets: a fresh
/// directory under the system's temporary directory, mode 0700, so that it
/// passes the server's check of the socket's directory (no group or other
/// write bit) and the transport's. It holds each socket's lock file after
/// the server stopped (the transport never removes one), so it is not
/// removed by this process; instead the first call removes the directories
/// of this prefix whose process has ended (where `/proc` lists processes),
/// left by earlier test processes.
fn socket_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let base = std::env::temp_dir();
        if Path::new("/proc/self").exists()
            && let Ok(entries) = fs::read_dir(&base)
        {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let ended = name
                    .to_str()
                    .and_then(|name| name.strip_prefix(SOCKET_DIR_PREFIX))
                    .and_then(|pid| pid.parse::<u32>().ok())
                    .is_some_and(|pid| !Path::new("/proc").join(pid.to_string()).exists());
                if ended {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        }
        let dir = base.join(format!("{SOCKET_DIR_PREFIX}{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        // Whatever the umask: exactly 0700.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    })
}

/// A fresh socket path in [`socket_dir`], for one server.
pub fn fresh_socket_path() -> PathBuf {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    socket_dir().join(format!("{}.sock", COUNTER.fetch_add(1, Ordering::Relaxed)))
}

/// The server binary with none of the database, audit sink, admin
/// listener, replay digest key or `SKYOAUTH_SINGLE_ACTOR_MODE` variables
/// of the test environment, on an
/// ephemeral port, its deployment-local socket at a fresh path
/// ([`fresh_socket_path`]), logging at INFO without colour. `url`, when
/// given, is its `SKYOAUTH_DATABASE_URL`.
pub fn server_command(url: Option<&str>) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_skyoauth-service"));
    command
        .env_remove("SKYOAUTH_DATABASE_URL")
        .env_remove("SKYOAUTH_DATABASE_MIGRATE_URL")
        .env_remove("SKYOAUTH_DATABASE_RUNTIME_ROLE")
        .env_remove("SKYOAUTH_AUDIT_SINK_ENDPOINT")
        .env_remove("SKYOAUTH_AUDIT_SINK_CA_FILE")
        .env_remove("SKYOAUTH_AUDIT_SINK_SERVER_NAME")
        .env_remove("SKYOAUTH_AUDIT_SINK_CLIENT_CERT_FILE")
        .env_remove("SKYOAUTH_AUDIT_SINK_CLIENT_KEY_FILE")
        .env_remove("SKYOAUTH_SINGLE_ACTOR_MODE")
        .env_remove("SKYOAUTH_SIGNATURE_ALGORITHMS")
        .env_remove("SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING")
        .env_remove("SKYOAUTH_SIGNING_KEY_DIR")
        .env_remove("SKYOAUTH_DATABASE_EXCHANGE_URL")
        .env_remove("SKYOAUTH_DATABASE_EXCHANGE_ROLE")
        .env_remove("SKYOAUTH_DATABASE_EXCHANGE_MAX_CONNECTIONS")
        .env_remove("SKYOAUTH_ADMIN_ADDR")
        .env_remove("SKYOAUTH_ADMIN_TLS_CERT_FILE")
        .env_remove("SKYOAUTH_ADMIN_TLS_KEY_FILE")
        .env_remove("SKYOAUTH_ADMIN_TRUST_ANCHORS_FILE")
        .env_remove("SKYOAUTH_ADMIN_MAX_CONNECTIONS")
        .env_remove("SKYOAUTH_ADMIN_LOCK_TIMEOUT_MS")
        .env_remove("SKYOAUTH_ADMIN_STATEMENT_TIMEOUT_MS")
        .env_remove("SKYOAUTH_REPLAY_KEYS_FILE")
        .env_remove("SKYOAUTH_ISSUANCE_MAX_BACKLOG_RECORDS")
        .env_remove("SKYOAUTH_ISSUANCE_MAX_BACKLOG_SECONDS")
        // As in `cli.rs`: the child dials the URL's own host.
        .env_remove("PGHOSTADDR")
        .env("SKYOAUTH_DATABASE_ACQUIRE_TIMEOUT_SECS", "30")
        .env("SKYOAUTH_ADDR", "127.0.0.1:0")
        // Read only by a server with a signing key directory.
        .env("SKYOAUTH_ISSUER_URL", "https://identity.example.com")
        .env("SKYOAUTH_LOCAL_SOCKET", fresh_socket_path())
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
    /// Spawns `command`, with the stdio it sets.
    #[allow(dead_code, reason = "not every test binary spawns a server itself")]
    pub fn spawn(mut command: Command) -> Self {
        Self(command.spawn().unwrap())
    }

    #[allow(dead_code, reason = "not every test binary uses the spawned server")]
    pub fn id(&self) -> u32 {
        self.0.id()
    }

    #[allow(dead_code, reason = "not every test binary uses the spawned server")]
    pub fn wait(&mut self) -> std::io::Result<ExitStatus> {
        self.0.wait()
    }

    #[allow(dead_code, reason = "not every test binary polls the server")]
    pub fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        self.0.try_wait()
    }

    /// Waits for the server to exit and returns its exit status and what it
    /// wrote to the pipes it was spawned with. A server still running after
    /// `deadline` is killed, so its status is death by signal.
    #[allow(dead_code, reason = "not every test binary reads a server's output")]
    pub fn wait_with_output_within(&mut self, deadline: Duration) -> Output {
        let start = Instant::now();
        while self.0.try_wait().unwrap().is_none() && start.elapsed() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        if self.0.try_wait().unwrap().is_none() {
            let _ = self.0.kill();
        }
        let status = self.0.wait().unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        if let Some(mut pipe) = self.0.stdout.take() {
            pipe.read_to_end(&mut stdout).unwrap();
        }
        if let Some(mut pipe) = self.0.stderr.take() {
            pipe.read_to_end(&mut stderr).unwrap();
        }
        Output {
            status,
            stdout,
            stderr,
        }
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
/// including the HTTP listener's `listening` line (not the admin listener's
/// `admin listener listening` lines, logged as it starts serving, before or
/// after the HTTP listener's). Returns the
/// server, still running, and the lines read.
///
/// # Panics
///
/// When the server exits before it logs `listening`.
#[allow(
    dead_code,
    reason = "not every test binary reads to the listening line"
)]
pub fn spawn_until_listening(mut command: Command) -> (Server, String) {
    let mut server = Server(command.stdout(Stdio::piped()).spawn().unwrap());
    let mut stdout = BufReader::new(server.0.stdout.take().unwrap());
    let mut lines = String::new();
    while !lines
        .lines()
        .any(|line| line.contains("listening") && !line.contains("admin listener"))
    {
        let read = stdout.read_line(&mut lines);
        if !matches!(read, Ok(n) if n > 0) {
            panic!("the server exited early: {lines}");
        }
    }
    (server, lines)
}

#[allow(
    dead_code,
    reason = "not every test binary reads a finished server's output"
)]
pub fn all_output(output: &Output) -> String {
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    text
}

/// `text` without the alert every server of [`server_command`] raises,
/// which names no audit sink; for tests that expect no other warning.
#[allow(dead_code, reason = "not every test binary expects a quiet start")]
pub fn without_sink_alert(text: &str) -> String {
    text.lines()
        .filter(|line| !line.contains("alert=\"audit_sink.not_configured\""))
        .map(|line| format!("{line}\n"))
        .collect()
}

/// Runs `sql`, fixed test SQL with role names spliced in, on `pool`.
pub async fn run(pool: &PgPool, sql: &str) {
    sqlx::raw_sql(AssertSqlSafe(sql.to_string()))
        .execute(pool)
        .await
        .unwrap_or_else(|err| panic!("{sql}: {err}"));
}

/// A URL for this test's database as `login`, a role of this test (from
/// `TestDb::create_login_role` or `TestDb::runtime_login`), and the password
/// in it, set here: the role's own password cannot be read back from its
/// connect options.
pub async fn login_url(db: &TestDb, pool: &PgPool, login: &str) -> (String, String) {
    let password = format!(
        "{:016x}{:016x}",
        RandomState::new().hash_one(login),
        RandomState::new().hash_one(db.database_url())
    );
    // The role name is digits and underscores, the password hex digits.
    run(pool, &format!("ALTER ROLE {login} PASSWORD '{password}'")).await;
    let url = url_with_login(&db.database_url(), login, &password);
    (password, url)
}

/// `database_url` with `login` and `password` as its credentials. Every
/// `user` and `password` query pair is removed, matched as sqlx matches
/// them, on the decoded key and case-sensitively, because sqlx applies such
/// a pair after the user information; the other pairs are kept as written,
/// in their order. The credentials go in the user information, or, for a
/// URL without a host (`postgres:///db?host=/socket/dir`), which cannot
/// carry any, in `user` and `password` pairs appended to the query.
///
/// # Panics
///
/// When `database_url` does not parse as a URL.
pub fn url_with_login(database_url: &str, login: &str, password: &str) -> String {
    let mut url = url::Url::parse(database_url).unwrap();
    if let Some(query) = url.query() {
        // Split as `form_urlencoded::parse`, which sqlx uses, splits.
        let kept = query
            .split('&')
            .filter(|pair| {
                !url::form_urlencoded::parse(pair.as_bytes())
                    .any(|(key, _)| key == "user" || key == "password")
            })
            .collect::<Vec<_>>()
            .join("&");
        url.set_query((!kept.is_empty()).then_some(kept.as_str()));
    }
    if url.set_username(login).is_ok() {
        url.set_password(Some(password)).unwrap();
    } else {
        url.query_pairs_mut()
            .append_pair("user", login)
            .append_pair("password", password);
    }
    url.into()
}

/// A deployment's database: a fresh database, migrated, with its runtime
/// role (`TestDb::runtime_role`, which applies the grants file as `migrate`
/// does with the migrate URL) and a login that is a member of it.
pub struct RuntimeDb {
    pub db: TestDb,
    /// A pool of the role of `SKYOAUTH_IT_DATABASE_URL` (the owner).
    pub pool: PgPool,
    /// The runtime group role.
    #[allow(
        dead_code,
        reason = "not every test binary reads the runtime role's name"
    )]
    pub runtime_role: String,
    /// The login, and the server's `SKYOAUTH_DATABASE_URL` for it.
    #[allow(dead_code, reason = "not every test binary reads the login's name")]
    pub login: String,
    pub url: String,
    /// The login's password, the one in `url`.
    #[allow(dead_code, reason = "not every test binary reads the login's password")]
    pub password: String,
}

impl RuntimeDb {
    /// The login is an inheriting member of the runtime group role
    /// (`TestDb::runtime_login`).
    pub async fn create() -> Self {
        let (mut db, pool) = Self::migrated().await;
        let (login, _) = db.runtime_login().await;
        let runtime_role = db.runtime_role_name();
        let (password, url) = login_url(&db, &pool, &login).await;
        Self {
            db,
            pool,
            runtime_role,
            login,
            url,
            password,
        }
    }

    /// As [`RuntimeDb::create`], with a login (`TestDb::create_login_role`)
    /// made a member of the runtime group role by the SQL `membership`
    /// returns for the names of the runtime role and the login.
    #[allow(dead_code, reason = "not every test binary sets the membership")]
    pub async fn create_with(membership: impl Fn(&str, &str) -> String) -> Self {
        let (mut db, pool) = Self::migrated().await;
        let runtime_role = db.runtime_role().await;
        let (login, _) = db.create_login_role().await;
        run(&pool, &membership(&runtime_role, &login)).await;
        let (password, url) = login_url(&db, &pool, &login).await;
        Self {
            db,
            pool,
            runtime_role,
            login,
            url,
            password,
        }
    }

    /// An exchange role as `migrate` grants it, on a login of its own, and
    /// the server's `SKYOAUTH_DATABASE_EXCHANGE_URL` for it.
    #[allow(dead_code, reason = "not every test binary issues tokens")]
    pub async fn exchange_url(&mut self) -> String {
        let (login, _) = self.db.create_login_role().await;
        persistence::apply_exchange_privileges(&self.pool, &login, &self.runtime_role)
            .await
            .unwrap();
        login_url(&self.db, &self.pool, &login).await.1
    }

    async fn migrated() -> (TestDb, PgPool) {
        let db = TestDb::create().await;
        let pool = db.pool().await;
        persistence::migrate(&pool).await.unwrap();
        (db, pool)
    }

    pub async fn drop(self) {
        self.db.drop([self.pool]).await;
    }
}
